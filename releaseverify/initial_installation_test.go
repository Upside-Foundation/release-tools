package releaseverify

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// The store tests its trusted adapter contract with synthetic checkpoints;
// governance and localnet tests supply actual consensus/completion proofs.
type completedCheckpointFixture struct {
	*checkpointFixture
	rejectAt int
}

func (v completedCheckpointFixture) VerifyCompletedUpgrade(ctx context.Context, req GovernanceRequest, tr ChainTrust, now time.Time) (Checkpoint, error) {
	value, err := v.VerifyCheckpoint(ctx, req, tr, now)
	if v.rejectAt > 0 && v.calls >= v.rejectAt {
		return Checkpoint{}, fmt.Errorf("latest completed upgrade not proven")
	}
	return value, err
}

func initialFixture(t *testing.T, channel, action string, gate bool) (*fixture, *tufFixture, *Store, string, string) {
	t.Helper()
	f := newFixture(t)
	f.p.TestnetGovernance = gate
	f.m.Channel, f.m.Action, f.m.Sequence, f.m.Previous = channel, action, 7, Digest([]byte("prior approved release"))
	if action == "software-upgrade" {
		f.p.Components = []ComponentRule{{Component: "network", Repository: "example/network", Network: true}}
		f.m.Sources[0].Component, f.m.Sources[0].Repository = "network", "example/network"
		f.m.Artifacts[0].Component = "network"
	}
	f.m.PolicySHA256 = Digest(canonical(t, f.p))
	f.resign(t)
	r := newTUF(t, f)
	s, path, pin := newStoreFixture(t, f, r)
	return f, r, s, path, pin
}

func TestInitialInstallationAndSuccessor(t *testing.T) {
	for _, channel := range []string{"main", "testnet"} {
		t.Run(channel, func(t *testing.T) {
			f, r, s, path, pin := initialFixture(t, channel, "software-upgrade", true)
			manifest := canonical(t, f.m)
			if err := s.Update(context.Background(), Digest(manifest), location(r), storeGovernance(t, s, f)); err == nil {
				t.Fatal("ordinary update skipped sequence")
			}
			v := completedCheckpointFixture{checkpointFixture: storeGovernance(t, s, f)}
			if err := s.InitialInstallation(context.Background(), manifest, location(r), v); err != nil {
				t.Fatal(err)
			}
			if v.calls != 2 {
				t.Fatal("completed authorization not rechecked")
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err := OpenStore(path, pin)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			st, err := s.Status()
			if err != nil || st.Sequence != 7 || st.ManifestSHA256 != Digest(manifest) {
				t.Fatal("initial baseline lost", err)
			}
			if err := s.InitialInstallation(context.Background(), manifest, location(r), v); err == nil {
				t.Fatal("existing store reset")
			}
			publishNext(t, f, r)
			if err := s.Update(context.Background(), Digest(canonical(t, f.m)), location(r), storeGovernance(t, s, f)); err != nil {
				t.Fatal("normal successor failed", err)
			}
			f.m.Sequence += 2
			f.resign(t)
			publishCandidate(t, f, r)
			if err := s.Update(context.Background(), Digest(canonical(t, f.m)), location(r), storeGovernance(t, s, f)); err == nil {
				t.Fatal("existing store skipped successors")
			}
			if err := s.InitialInstallation(context.Background(), canonical(t, f.m), location(r), v); err == nil {
				t.Fatal("initial route bypassed existing history")
			}
		})
	}
}

func TestInitialInstallationRejectsInvalidAuthority(t *testing.T) {
	for _, mode := range []string{"dev", "ungated-testnet", "component", "missing-proof", "reject-before-copy", "reject-after-copy", "expired", "wrong-policy", "substituted-manifest"} {
		t.Run(mode, func(t *testing.T) {
			channel, action, gate := "main", "software-upgrade", true
			if mode == "dev" {
				channel = "dev"
			}
			if mode == "ungated-testnet" {
				channel, gate = "testnet", false
			}
			if mode == "component" {
				action = "component-release"
			}
			f, r, s, _, _ := initialFixture(t, channel, action, gate)
			v := completedCheckpointFixture{checkpointFixture: storeGovernance(t, s, f)}
			var verifier CompletedUpgradeVerifier = v
			switch mode {
			case "missing-proof":
				verifier = nil
			case "reject-before-copy":
				v.rejectAt = 1
				verifier = v
			case "reject-after-copy":
				v.rejectAt = 2
				verifier = v
			case "expired":
				f.m.Expires = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
				f.resign(t)
				publishCandidate(t, f, r)
			case "wrong-policy":
				f.m.PolicySHA256 = Digest([]byte("retired"))
				f.resign(t)
				publishCandidate(t, f, r)
			case "substituted-manifest":
				f.m.Previous = Digest([]byte("unpublished selection"))
			}
			if err := s.InitialInstallation(context.Background(), canonical(t, f.m), location(r), verifier); err == nil {
				t.Fatal("invalid initial authority accepted")
			}
			st, err := s.Status()
			if err != nil || st.Sequence != 0 || st.ManifestSHA256 != "genesis" {
				t.Fatal("failed initial selection changed baseline", err)
			}
		})
	}
}

func TestInitialInstallationInterruptedStaging(t *testing.T) {
	f, r, s, path, pin := initialFixture(t, "main", "software-upgrade", true)
	manifest := canonical(t, f.m)
	v := completedCheckpointFixture{checkpointFixture: storeGovernance(t, s, f)}
	s.afterStep = func(stage string) {
		if stage == "artifacts-saved" {
			panic("interrupted before selection")
		}
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("fault not reached")
			}
		}()
		_ = s.InitialInstallation(context.Background(), manifest, location(r), v)
	}()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(path, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	st, _ := s.Status()
	if st.Sequence != 0 {
		t.Fatal("uncommitted initial baseline selected")
	}
	v = completedCheckpointFixture{checkpointFixture: storeGovernance(t, s, f)}
	if err := s.InitialInstallation(context.Background(), manifest, location(r), v); err != nil {
		t.Fatal(err)
	}
	if v.calls != 2 {
		t.Fatal("retry reused prior authorization")
	}
}
