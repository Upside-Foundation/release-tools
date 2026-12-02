package governance

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func adoptForRefresh(t *testing.T, f *policyFixture) {
	t.Helper()
	if err := f.client.AdoptPolicy(context.Background(), f.candidate, rv.Digest(f.candidate)); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyRefreshRenewsExpiredProofWithoutChangingAuthority(t *testing.T) {
	// Leave enough time for instrumented key validation and journal replay under
	// the race detector. This changes only the disposable fixture's trust bound.
	f := newPolicyFixture(t, 10)
	ctx := context.Background()
	adoptForRefresh(t, f)
	before, _ := f.client.Status()
	old, err := f.client.ExportPolicyReview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Real time advances only in this disposable test; no production clock flag.
	time.Sleep(10100 * time.Millisecond)
	if _, err := f.client.ExportPolicyReview(ctx); err == nil {
		t.Fatal("old proof remained fresh")
	}
	f.advance()
	if err := f.client.RefreshPolicy(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := f.client.Status()
	if err != nil || after.Policy != before.Policy || after.Store.Sequence != before.Store.Sequence || after.Store.ManifestSHA256 != before.Store.ManifestSHA256 || after.Store.Checkpoint.Height != 12 || after.Monitor.Sequence != before.Monitor.Sequence+3 || after.Monitor.Quarantined {
		t.Fatal("refresh changed authority or lost progress", after, err)
	}
	raw, err := f.client.ExportPolicyReview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s, err := rv.VerifyPolicyReviewState(ctx, raw, rv.Digest(raw), time.Now().UTC())
	if err != nil || s.Adoption.Anchor != before.Store.Checkpoint || s.Adoption.Checkpoint != after.Store.Checkpoint || !bytes.Equal(s.Adoption.Candidate, f.candidate) {
		t.Fatal("wrong refreshed proof", err)
	}
	if _, err := rv.VerifyPolicyReviewState(ctx, old, rv.Digest(old), time.Now().UTC()); err == nil {
		t.Fatal("refresh revived exported old evidence")
	}
	archive, err := f.client.ExportJournal(ctx, "refresh")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReviewJournalArchive(ctx, archive.Directory, archive.ArchiveSHA256, f.client.profile.MonitorSHA256); err != nil {
		t.Fatal(err)
	}
	if decode[JournalArchive](t, mustReadPolicy(t, filepath.Join(archive.Directory, "archive.json"))).Schema != PolicyRefreshJournalArchiveSchema {
		t.Fatal("missing refresh archive schema")
	}
	if err := f.client.Close(); err != nil {
		t.Fatal(err)
	}
	f.client, err = OpenClient(f.profile, rv.Digest(f.profile))
	if err != nil {
		t.Fatal(err)
	}
	if reopened, err := f.client.Status(); err != nil || reopened != after {
		t.Fatal("restart changed refreshed state", err)
	}
}

func TestPolicyRefreshFailurePreservesAuthority(t *testing.T) {
	for _, mode := range []string{"unenrolled", "witness-unavailable", "forged-registry", "witness-conflict", "expired-trust", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			f := newPolicyFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode != "unenrolled" {
				adoptForRefresh(t, f)
			}
			f.advance()
			switch mode {
			case "witness-unavailable":
				f.witnessMode.Store(1)
			case "forged-registry":
				f.primaryMode.Store(2)
			case "witness-conflict":
				f.witnessMode.Store(3)
			case "expired-trust":
				f.client.monitor.clock = func() time.Time { return time.Now().Add(366 * 24 * time.Hour) }
			case "canceled":
				cancel()
			}
			before, _ := f.client.Status()
			if err := f.client.RefreshPolicy(ctx); err == nil {
				t.Fatal("unsafe refresh accepted")
			}
			after, err := f.client.Status()
			if err != nil || after.Store != before.Store || after.Policy != before.Policy {
				t.Fatal("failed refresh changed authority", err)
			}
			if mode == "witness-conflict" {
				if !after.Monitor.Quarantined || after.Monitor.Reason != "authenticated-conflict" {
					t.Fatal("conflict not quarantined")
				}
				if _, err := f.client.ExportPolicyReview(ctx); !errors.Is(err, ErrQuarantined) {
					t.Fatal("conflict allowed review", err)
				}
				if err := f.client.RefreshPolicy(ctx); !errors.Is(err, ErrQuarantined) {
					t.Fatal("conflict allowed another refresh", err)
				}
			}
		})
	}
}

func TestPolicyRefreshCrashRecovery(t *testing.T) {
	for _, stage := range []string{"attempt", "outcome", "before-ack", "after-ack"} {
		t.Run(stage, func(t *testing.T) {
			f := newPolicyFixture(t)
			ctx := context.Background()
			adoptForRefresh(t, f)
			f.advance()
			before, _ := f.client.Status()
			f.client.monitor.step = func(step string) {
				n := f.client.monitor.state.sequence
				if stage == "attempt" && step == "after-event-directory-sync" && n == 4 || stage == "outcome" && step == "after-event-directory-sync" && n == 5 || stage == "before-ack" && step == "before-event-write" && n == 5 || stage == "after-ack" && step == "after-event-directory-sync" && n == 6 {
					panic("policy crash")
				}
			}
			catchPolicyCrash(t, func() { _ = f.client.RefreshPolicy(ctx) })
			f.client.Close()
			var err error
			f.client, err = OpenClient(f.profile, rv.Digest(f.profile))
			if err != nil {
				t.Fatal(err)
			}
			state, err := f.client.Status()
			if err != nil {
				t.Fatal(err)
			}
			switch stage {
			case "attempt":
				if !state.Monitor.Quarantined || state.Policy.Pending {
					t.Fatal("interrupted read not quarantined")
				}
				incident, err := f.client.Incident()
				if err != nil {
					t.Fatal(err)
				}
				report := []byte("Interrupted refresh reviewed; same retained trust.\n")
				r := signedResolution(t, f.client.monitor, incident.RetainedTrust, time.Now().UTC(), f.newKeys, incident.Sources, report)
				pack := canonical(t, ClientRecovery{Schema: ClientRecoverySchema, Record: canonical(t, r), Sources: incident.Sources, Investigation: report})
				if err := f.client.Recover(ctx, pack, rv.Digest(pack)); err != nil {
					t.Fatal(err)
				}
				if err := f.client.RefreshPolicy(ctx); err != nil {
					t.Fatal(err)
				}
			case "outcome", "before-ack":
				if !state.Policy.Pending {
					t.Fatal("lost pending receipt")
				}
				if _, err := f.client.ExportPolicyReview(ctx); !errors.Is(err, ErrPolicyPending) {
					t.Fatal("pending refresh allowed export", err)
				}
				if stage == "before-ack" {
					if err := f.client.RetryPolicy(ctx); err == nil {
						t.Fatal("committed refresh recollected")
					}
				} else {
					f.witnessMode.Store(1)
					if err := f.client.RetryPolicy(ctx); err == nil {
						t.Fatal("missing witness accepted on retry")
					}
					if s, _ := f.client.Status(); !s.Policy.Pending {
						t.Fatal("failed retry forgot receipt")
					}
					f.witnessMode.Store(0)
					if err := f.client.RetryPolicy(ctx); err != nil {
						t.Fatal(err)
					}
				}
				if stage == "before-ack" {
					if err := f.client.ResumePolicy(ctx); err != nil {
						t.Fatal(err)
					}
				}
			}
			after, err := f.client.Status()
			if err != nil || after.Policy != before.Policy || after.Store.Checkpoint.Height != 12 || after.Monitor.Quarantined {
				t.Fatal("refresh recovery failed", after, err)
			}
			archive, err := f.client.ExportJournal(ctx, "recovered-refresh")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ReviewJournalArchive(ctx, archive.Directory, archive.ArchiveSHA256, f.client.profile.MonitorSHA256); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStoreRefreshRejectsSubstitutionAndInvalidEvidence(t *testing.T) {
	f := newPolicyFixture(t)
	ctx := context.Background()
	adoptForRefresh(t, f)
	f.advance()
	f.client.monitor.step = func(step string) {
		if step == "after-event-directory-sync" && f.client.monitor.state.sequence == 5 {
			panic("policy crash")
		}
	}
	catchPolicyCrash(t, func() { _ = f.client.RefreshPolicy(ctx) })
	before, _ := f.client.store.Status()
	for _, mode := range []string{"candidate", "deployment", "proof", "anchor", "backdated", "checkpoint"} {
		t.Run(mode, func(t *testing.T) {
			a := f.client.monitor.state.policyReady.Adoption
			switch mode {
			case "candidate":
				a.Candidate = []byte(`{}`)
			case "deployment":
				a.Deployment = "mainnet"
			case "proof":
				a.Evidence = nil
			case "anchor":
				a.Anchor.Hash = rv.Digest([]byte("wrong"))
			case "backdated":
				a.ObservedAt = a.Anchor.Time
			case "checkpoint":
				a.Checkpoint.Hash = rv.Digest([]byte("wrong"))
			}
			if err := f.client.store.RefreshPolicy(ctx, a); err == nil {
				t.Fatal("invalid refresh receipt accepted")
			}
			if after, _ := f.client.store.Status(); after != before {
				t.Fatal("rejection changed store")
			}
		})
	}
}
