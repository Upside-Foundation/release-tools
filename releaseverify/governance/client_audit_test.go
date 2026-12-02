package governance

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func reopenPolicyFixture(t *testing.T, f *policyFixture) {
	t.Helper()
	if err := f.client.Close(); err != nil {
		t.Fatal(err)
	}
	var err error
	f.client, err = OpenClient(f.profile, rv.Digest(f.profile))
	if err != nil {
		t.Fatal(err)
	}
}

func TestNewestTipStopsStalePrimaryPolicyAndRelease(t *testing.T) {
	for _, op := range []string{"release", "policy"} {
		t.Run(op, func(t *testing.T) {
			f := newChannelPolicyFixture(t, "testnet", false)
			ctx := context.Background()
			if err := f.client.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)); err != nil {
				t.Fatal(err)
			}
			policy, _, trust, _ := f.client.store.PolicyState()
			f.advancePolicy()      // witness now knows the enabled gate at height 12
			f.primaryMode.Store(4) // primary advertises the old ungated height 11
			var err error
			if op == "policy" {
				err = f.client.RefreshPolicy(ctx)
			} else {
				manifest, req := channelManifest(t, policy, "testnet")
				g, e := f.client.monitor.Verifier(f.client.profile.BootstrapSHA256, manifest, nil, 0, true)
				if e != nil {
					t.Fatal(e)
				}
				defer g.Close()
				_, err = g.VerifyCheckpoint(ctx, req, trust, time.Now().UTC())
			}
			if err == nil || !(strings.Contains(err.Error(), "registry") || strings.Contains(err.Error(), "history")) {
				t.Fatal("stale authority accepted or unrelated failure", err)
			}
		})
	}
}

func TestMovingTipsWithUnchangedPolicySucceed(t *testing.T) {
	f := newChannelPolicyFixture(t, "dev", false)
	ctx := context.Background()
	if err := f.client.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)); err != nil {
		t.Fatal(err)
	}
	f.advance()
	f.primaryMode.Store(4)
	if err := f.client.RefreshPolicy(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := f.client.Status()
	if err != nil || s.Store.Checkpoint.Height != 12 {
		t.Fatal("newest authenticated tip was not retained", err)
	}
}

func TestSupersedeExpiredPendingPolicy(t *testing.T) {
	for _, stage := range []string{"complete", "attempt", "outcome", "before-activation", "after-activation"} {
		t.Run(stage, func(t *testing.T) {
			f := newPolicyFixture(t, 5)
			ctx := context.Background()
			f.client.monitor.step = func(step string) {
				if step == "after-event-directory-sync" && f.client.monitor.state.sequence == 2 {
					panic("policy crash")
				}
			}
			catchPolicyCrash(t, func() { _ = f.client.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)) })
			reopenPolicyFixture(t, f)
			// Let the actual store clock expire this receipt while consensus
			// trust remains valid. The successor has a fresh signed header.
			time.Sleep(5 * time.Second)
			if err := f.client.ResumePolicy(ctx); err == nil {
				t.Fatal("expired pending proof committed")
			}
			next := f.advancePolicy()
			if err := f.client.RetryPolicy(ctx); err == nil {
				t.Fatal("obsolete candidate retry succeeded")
			}
			if err := f.client.AdoptPolicy(ctx, next, rv.Digest(next)); !errors.Is(err, ErrPolicyPending) {
				t.Fatal(err)
			}
			if _, err := f.client.Install(ctx, nil, "", "blocked"); !errors.Is(err, ErrPolicyPending) {
				t.Fatal(err)
			}
			before, _ := f.client.Status()
			if stage != "complete" {
				f.client.monitor.step = func(step string) {
					n := f.client.monitor.state.sequence - before.Monitor.Sequence
					if stage == "attempt" && step == "after-event-directory-sync" && n == 1 || stage == "outcome" && step == "after-event-directory-sync" && n == 2 || stage == "before-activation" && step == "before-event-write" && n == 2 || stage == "after-activation" && step == "after-event-directory-sync" && n == 3 {
						panic("policy crash")
					}
				}
				catchPolicyCrash(t, func() { _ = f.client.SupersedePolicy(ctx, next, rv.Digest(next)) })
				reopenPolicyFixture(t, f)
				if stage == "attempt" {
					s, err := f.client.Status()
					if err != nil || !s.Policy.Pending || !s.Monitor.Quarantined {
						t.Fatal("interrupted supersession lost quarantine or pending receipt", err)
					}
					if err := f.client.SupersedePolicy(ctx, next, rv.Digest(next)); !errors.Is(err, ErrQuarantined) {
						t.Fatal("interrupted supersession skipped recovery", err)
					}
					incident, err := f.client.Incident()
					if err != nil {
						t.Fatal(err)
					}
					report := []byte("Interrupted successor collection reviewed.\n")
					r := signedResolution(t, f.client.monitor, incident.RetainedTrust, time.Now().UTC(), f.oldKeys, incident.Sources, report)
					pack := canonical(t, ClientRecovery{Schema: ClientRecoverySchema, Record: canonical(t, r), Sources: incident.Sources, Investigation: report})
					if err := f.client.Recover(ctx, pack, rv.Digest(pack)); err != nil {
						t.Fatal(err)
					}
					if err := f.client.SupersedePolicy(ctx, next, rv.Digest(next)); err != nil {
						t.Fatal(err)
					}
				} else if stage != "after-activation" {
					if err := f.client.ResumePolicy(ctx); err != nil {
						t.Fatal(err)
					}
				}
			} else if err := f.client.SupersedePolicy(ctx, next, rv.Digest(next)); err != nil {
				t.Fatal(err)
			}
			s, err := f.client.Status()
			if err != nil || s.Policy.Pending || s.Policy.RegistrySequence != 2 {
				t.Fatal("successor not durable", err)
			}
			archive, err := f.client.ExportJournal(ctx, "superseded")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ReviewJournalArchive(ctx, archive.Directory, archive.ArchiveSHA256, f.client.profile.MonitorSHA256); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGuardedCollectorTypedNilReturnsError(t *testing.T) {
	for _, g := range []*GuardedCollector{nil, {}, {monitor: &Monitor{}}} {
		if _, err := g.VerifyCheckpoint(context.Background(), rv.GovernanceRequest{}, rv.ChainTrust{}, time.Now()); err == nil {
			t.Fatal("missing collector accepted")
		}
		g.Close()
	}
}

func TestRegistryBindingRejectsMatchingPolicyUnderWrongScope(t *testing.T) {
	for _, scope := range [][]string{{"mainnet", "main"}, {"localnet", "testnet"}} {
		p, b, req, now := registryFixture(t, false, scope...)
		a, _, _, _ := fixture(t)
		adapter, err := New(a.manifest, a.admission, canonical(t, p), b.Policy)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := adapter.VerifyCheckpoint(context.Background(), req, Trust(b), now); err == nil || !strings.Contains(err.Error(), "enrolled root or adopted history") {
			t.Fatal("wrong registry scope accepted", err)
		}
	}
	p, b, req, now := registryFixture(t, false)
	a, _, _, _ := fixture(t)
	adapter, err := New(a.manifest, a.admission, canonical(t, p), b.Policy)
	if err != nil {
		t.Fatal(err)
	}
	trust := Trust(b)
	trust.RegistryRecordSHA256 = strings.Repeat("a", 64)
	if _, err := adapter.VerifyCheckpoint(context.Background(), req, trust, now); err == nil {
		t.Fatal("wrong retained history accepted")
	}
}

func TestSupersedePendingRefreshRetainsHistory(t *testing.T) {
	// Leave enough time for the deliberately rejected attempts and repeated
	// history verification under the race detector on a two-CPU VM.
	f := newPolicyFixture(t, 20)
	ctx := context.Background()
	if err := f.client.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)); err != nil {
		t.Fatal(err)
	}
	f.client.monitor.step = func(step string) {
		if step == "after-event-directory-sync" && f.client.monitor.state.sequence == 5 {
			panic("policy crash")
		}
	}
	catchPolicyCrash(t, func() { _ = f.client.RefreshPolicy(ctx) })
	reopenPolicyFixture(t, f)
	time.Sleep(20 * time.Second)
	if err := f.client.ResumePolicy(ctx); err == nil {
		t.Fatal("expired refresh committed")
	}
	next := f.advancePolicy()
	if err := f.client.SupersedePolicy(ctx, f.candidate, rv.Digest(f.candidate)); err == nil {
		t.Fatal("non-successor accepted")
	}
	f.witnessMode.Store(1)
	if err := f.client.SupersedePolicy(ctx, next, rv.Digest(next)); err == nil {
		t.Fatal("missing witness accepted")
	}
	s, err := f.client.Status()
	if err != nil || !s.Policy.Pending || s.Policy.RegistrySequence != 1 {
		t.Fatal("failed supersession forgot pending refresh", err)
	}
	f.witnessMode.Store(0)
	if err := f.client.SupersedePolicy(ctx, next, rv.Digest(next)); err != nil {
		t.Fatal(err)
	}
	reopenPolicyFixture(t, f)
	s, err = f.client.Status()
	if err != nil || s.Policy.Pending || s.Policy.RegistrySequence != 2 {
		t.Fatal(err)
	}
}

func TestConcurrentClientResumeAndInstallComplete(t *testing.T) {
	f := newPolicyFixture(t)
	ctx := context.Background()
	f.client.monitor.step = func(step string) {
		if step == "after-event-directory-sync" && f.client.monitor.state.sequence == 2 {
			panic("policy crash")
		}
	}
	catchPolicyCrash(t, func() { _ = f.client.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)) })
	reopenPolicyFixture(t, f)
	start, done := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			switch i % 3 {
			case 0:
				_ = f.client.ResumePolicy(ctx)
			case 1:
				_, _ = f.client.Install(ctx, nil, "", "concurrent")
			case 2:
				_, _ = f.client.Status()
			}
		}(i)
	}
	go func() { wg.Wait(); close(done) }()
	close(start)
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("concurrent resume/install did not complete within the test bound")
	}
	s, err := f.client.Status()
	if err != nil || s.Policy.Pending || s.Policy.RegistrySequence != 1 {
		t.Fatal("resume did not complete", err)
	}
}
