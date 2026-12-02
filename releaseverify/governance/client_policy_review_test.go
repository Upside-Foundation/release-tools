package governance

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func adoptedPolicyReview(t *testing.T) (*policyFixture, []byte) {
	t.Helper()
	f := newPolicyFixture(t)
	ctx := context.Background()
	if err := f.client.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)); err != nil {
		t.Fatal(err)
	}
	raw, err := f.client.ExportPolicyReview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return f, raw
}

func TestPolicyReviewExportRetainsAuthorityWithoutIOOrMutation(t *testing.T) {
	f, raw := adoptedPolicyReview(t)
	ctx := context.Background()
	before, _ := f.client.Status()
	primary, witness := f.primaryCalls.Load(), f.witnessCalls.Load()
	f.primaryMode.Store(1)
	f.witnessMode.Store(1)
	s, err := rv.VerifyPolicyReviewState(ctx, raw, rv.Digest(raw), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	root, current, err := s.RegistryInputs()
	if err != nil {
		t.Fatal(err)
	}
	r, err := rp.ParseRecord(current)
	if err != nil || r.Sequence != 1 || rv.Digest(r.Policy) != before.Policy.PolicySHA256 || !bytes.Equal(s.Adoption.Candidate, f.candidate) {
		t.Fatal("snapshot lost authenticated authority", err)
	}
	b, _ := rp.ParseBootstrap(root)
	if bytes.Equal(b.Policy, r.Policy) || s.Checkpoint != before.Store.Checkpoint || s.ObservedAt != before.Store.ObservedAt {
		t.Fatal("snapshot substituted enrollment or retained checkpoint")
	}
	if _, err := f.client.ExportPolicyReview(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := f.client.Status()
	if before != after || primary != f.primaryCalls.Load() || witness != f.witnessCalls.Load() {
		t.Fatal("export performed I/O or mutated authority")
	}
}

func TestPolicyReviewSnapshotRejectsTamperingAndStaleness(t *testing.T) {
	_, raw := adoptedPolicyReview(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for name, mutate := range map[string]func(*rv.PolicyReviewState){
		"proof":             func(s *rv.PolicyReviewState) { s.Adoption.Evidence = []byte(`{}`) },
		"anchor":            func(s *rv.PolicyReviewState) { s.Adoption.Anchor.Hash = strings.Repeat("0", 64) },
		"checkpoint":        func(s *rv.PolicyReviewState) { s.Adoption.Checkpoint.Hash = strings.Repeat("0", 64) },
		"scope":             func(s *rv.PolicyReviewState) { s.Adoption.Deployment = "mainnet" },
		"export time":       func(s *rv.PolicyReviewState) { s.ExportedAt = now.Add(time.Minute).Format(time.RFC3339Nano) },
		"backdated export":  func(s *rv.PolicyReviewState) { s.ExportedAt = now.Add(-time.Hour).Format(time.RFC3339Nano) },
		"adoption time":     func(s *rv.PolicyReviewState) { s.Adoption.ObservedAt = now.Add(time.Minute).Format(time.RFC3339Nano) },
		"retained rollback": func(s *rv.PolicyReviewState) { s.Checkpoint = s.Adoption.Anchor },
		"enrollment":        func(s *rv.PolicyReviewState) { s.Bootstrap = []byte(`{}`) },
		"root":              func(s *rv.PolicyReviewState) { s.InitialRoot = []byte(`{}`) },
	} {
		t.Run(name, func(t *testing.T) {
			s := decode[rv.PolicyReviewState](t, raw)
			mutate(&s)
			changed := canonical(t, s)
			// Even with a recomputed transport hash, malformed proof cannot pass.
			if _, err := rv.VerifyPolicyReviewState(ctx, changed, rv.Digest(changed), now); err == nil {
				t.Fatal("tampered snapshot accepted")
			}
		})
	}
	for _, bad := range [][]byte{append(bytes.Clone(raw), '\n'), append(bytes.Clone(raw), raw...), []byte(`{}`)} {
		if _, err := rv.VerifyPolicyReviewState(ctx, bad, rv.Digest(bad), now); err == nil {
			t.Fatal("malformed snapshot accepted")
		}
	}
	if _, err := rv.VerifyPolicyReviewState(ctx, raw, strings.Repeat("0", 64), now); err == nil {
		t.Fatal("unauthenticated snapshot pin accepted")
	}
	if _, err := rv.VerifyPolicyReviewState(ctx, raw, rv.Digest(raw), now.Add(24*time.Hour)); err == nil {
		t.Fatal("stale evidence accepted")
	}
	snapshot := decode[rv.PolicyReviewState](t, raw)
	bootstrap := decode[rv.Bootstrap](t, snapshot.Bootstrap)
	proofTime, _ := time.Parse(time.RFC3339Nano, snapshot.Adoption.Checkpoint.Time)
	stale := proofTime.Add(time.Duration(bootstrap.MaxProofAgeSeconds)*time.Second + time.Nanosecond)
	if _, err := rv.VerifyPolicyReviewState(ctx, raw, rv.Digest(raw), stale); err == nil {
		t.Fatal("proof older than enrolled maximum age accepted")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := rv.VerifyPolicyReviewState(cancelled, raw, rv.Digest(raw), now); err == nil {
		t.Fatal("cancelled verification succeeded")
	}
}

func TestPolicyReviewExportRejectsUnresolvedState(t *testing.T) {
	f := newPolicyFixture(t)
	ctx := context.Background()
	if _, err := f.client.ExportPolicyReview(ctx); err == nil || !strings.Contains(err.Error(), "no authenticated registry adoption") {
		t.Fatal("unproven initial registry exported", err)
	}
	if err := f.client.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)); err != nil {
		t.Fatal(err)
	}
	m := f.client.monitor
	_, adoption, _, err := f.client.store.PolicyState()
	if err != nil {
		t.Fatal(err)
	}
	for name, mutation := range map[string]func(){
		"unacknowledged adoption": func() { m.state.policyReady = &policyReady{Adoption: *adoption} },
		"pending":                 func() { m.state.pending = &Attempt{} },
		"conflict":                func() { m.state.conflict = true },
		"poisoned":                func() { m.poisoned = true },
		"history mismatch":        func() { m.state.policyCandidate = nil },
		"clock rollback":          func() { m.clock = func() time.Time { return time.Now().Add(-time.Hour) } },
		"stale":                   func() { m.clock = func() time.Time { return time.Now().Add(24 * time.Hour) } },
	} {
		t.Run(name, func(t *testing.T) {
			state, clock, poisoned := m.state, m.clock, m.poisoned
			defer func() { m.state, m.clock, m.poisoned = state, clock, poisoned }()
			mutation()
			if raw, err := f.client.ExportPolicyReview(ctx); err == nil || len(raw) != 0 {
				t.Fatal("unresolved state exported", err)
			}
		})
	}
	if err := f.client.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.client.ExportPolicyReview(ctx); err == nil {
		t.Fatal("closed client exported")
	}
}
