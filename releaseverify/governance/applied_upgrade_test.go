package governance

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
	ics23 "github.com/cosmos/ics23/go"
)

func TestAppliedUpgradeInstallationProof(t *testing.T) {
	for _, mode := range []string{"valid", "superseded", "wrong-name", "wrong-value", "not-yet-committed", "rotated-policy", "wrong-store", "tampered-neighbor", "missing-neighbor", "nonempty-value", "wrong-boundary", "pending-also", "stale", "checkpoint-mix"} {
		t.Run(mode, func(t *testing.T) {
			a, _, _, _ := fixture(t)
			p, b, req, now := registryUpgradeFixture(t, mode == "rotated-policy", mode)
			switch mode {
			case "wrong-store":
				p.CompletedPlan = p.PolicyRegistry
			case "pending-also":
				p.PendingPlan = p.CompletedPlan
			case "stale":
				now = now.Add(2 * time.Hour)
			case "checkpoint-mix":
				old, _, _, _ := registryFixture(t, false)
				p.PolicyRegistry = old.PolicyRegistry
			case "tampered-neighbor", "missing-neighbor", "nonempty-value", "wrong-boundary":
				e := decode[cp.Evidence](t, p.CompletedPlan)
				var q rpc.ResultABCIQuery
				if err := cmtjson.Unmarshal(e.Query, &q); err != nil {
					t.Fatal(err)
				}
				var proof ics23.CommitmentProof
				if err := proof.Unmarshal(q.Response.ProofOps.Ops[0].Data); err != nil {
					t.Fatal(err)
				}
				switch mode {
				case "tampered-neighbor":
					proof.GetNonexist().Left.Key[9] ^= 1
				case "missing-neighbor":
					proof.GetNonexist().Left = nil
				case "nonempty-value":
					q.Response.Value = []byte{1}
				case "wrong-boundary":
					q.Response.Key = []byte{3}
				}
				q.Response.ProofOps.Ops[0].Data, _ = proof.Marshal()
				e.Query, _ = cmtjson.Marshal(q)
				p.CompletedPlan, _ = json.Marshal(e)
			}
			v, err := New(a.manifest, a.admission, canonical(t, p), b.Policy)
			if err == nil {
				// Default/publication verifier must refuse even a fully valid proof.
				if _, e := v.VerifyCheckpoint(context.Background(), req, Trust(b), now); e == nil {
					t.Fatal("installation proof authorized publication")
				}
				v.installation = true
				_, err = v.VerifyCheckpoint(context.Background(), req, Trust(b), now)
			}
			if (err == nil) != (mode == "valid") {
				t.Fatalf("mode %s: %v", mode, err)
			}
		})
	}
}

func TestAppliedUpgradeCollectionAndJournalPurpose(t *testing.T) {
	t.Run("ordinary", func(t *testing.T) { appliedUpgradeCollectionAndJournalPurpose(t, false) })
	t.Run("initial", func(t *testing.T) { appliedUpgradeCollectionAndJournalPurpose(t, true) })
}

func appliedUpgradeCollectionAndJournalPurpose(t *testing.T, initial bool) {
	p, b, req, now := registryUpgradeFixture(t, false, "valid")
	a, _, _, _ := fixture(t)
	calls := new(atomic.Int32)
	primary, witness := fixtureServer(t, "", calls, p), fixtureServer(t, "", calls, p)
	sources := SourceSet{Schema: SourcesSchema, ChainID: req.ChainID, Primary: Endpoint{"primary", "a", primary.URL}, Witnesses: []Endpoint{{"witness", "b", witness.URL}}}
	raw := canonical(t, sources)
	c, err := NewCollector(a.manifest, a.admission, b.Policy, 1, raw, rv.Digest(raw), true)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	m, guard, dir, pin := monitorFixture(t, c, b, now)
	guard.collector.installation = true
	guard.collector.completedOnly = initial
	if _, err := guard.VerifyCheckpoint(context.Background(), req, Trust(b), now); err != nil {
		t.Fatal(err)
	}
	before, _ := m.Status()
	count := calls.Load()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenMonitor(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	after, err := reopened.Status()
	if err != nil || after != before || calls.Load() != count {
		t.Fatal("journal replay changed state or contacted RPC", err)
	}
	wantArchive, wantEvent := InstallationJournalArchiveSchema, InstallationEventSchema
	if initial {
		wantArchive, wantEvent = InitialInstallationJournalArchiveSchema, InitialInstallationEventSchema
	}
	if journalSchema(reopened) != wantArchive || reopened.eventSchema(MonitorEvent{}) != wantEvent {
		t.Fatal("installation history lost its version")
	}
	archiveParent := t.TempDir()
	if err := os.Chmod(archiveParent, 0700); err != nil {
		t.Fatal(err)
	}
	archive, err := reopened.ExportJournal(context.Background(), filepath.Join(archiveParent, "archive"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReviewJournalArchive(context.Background(), archive.Directory, archive.ArchiveSHA256, pin); err != nil {
		t.Fatal(err)
	}
	// Removing the purpose from a rehashed journal must not make an applied
	// proof a valid publication attempt. Test the replay boundary directly.
	guard.collector.clock = func() time.Time { return now }
	data, checkpoint, err := guard.collector.Collect(context.Background(), req, Trust(b), now)
	if err != nil {
		t.Fatal(err)
	}
	reopened.state.pending = &Attempt{Request: req, Trust: Trust(b), Manifest: a.manifest, Admission: a.admission, ProposalID: 1, RegistryRequired: true}
	if err := reopened.verifyOutcome(&Outcome{Result: "accepted", Checkpoint: checkpoint, Collection: data}, now); err == nil {
		t.Fatal("journal forgot installation purpose")
	}
	reopened.state.pending.Installation = true
	reopened.state.pending.CompletedOnly = initial
	if err := reopened.verifyOutcome(&Outcome{Result: "accepted", Checkpoint: checkpoint, Collection: data}, now); err != nil {
		t.Fatal(err)
	}
}

func TestInstallationSelectionStillRequiresPendingPlanBeforeHeight(t *testing.T) {
	c, b, req, now, _ := testCollector(t, "", "")
	c.installation = true
	data, _, err := c.Collect(context.Background(), req, Trust(b), now)
	if err != nil {
		t.Fatal(err)
	}
	collection := decode[Collection](t, data)
	p := decode[Proof](t, collection.Proof)
	if p.Schema != ProofSchema || len(p.CompletedPlan) != 0 {
		t.Fatal("pending upgrade bypassed scheduling")
	}
}

func TestInitialInstallationRequiresCompletedEvidence(t *testing.T) {
	c, b, req, now, _ := testCollector(t, "", "")
	c.installation, c.completedOnly = true, true
	if _, _, err := c.Collect(context.Background(), req, Trust(b), now); err == nil {
		t.Fatal("pending upgrade authorized initial baseline")
	}
	m, guard, _, _ := monitorFixture(t, c, b, now)
	defer m.Close()
	if _, err := guard.VerifyCompletedUpgrade(context.Background(), req, Trust(b), now); err == nil {
		t.Fatal("ordinary collector used for initial baseline")
	}
	guard.collector.installation, guard.collector.completedOnly = true, true
	if _, err := guard.VerifyCompletedUpgrade(context.Background(), req, Trust(b), now); err == nil {
		t.Fatal("pending plan accepted by completed-only monitor")
	}
	if journalSchema(m) != InitialInstallationJournalArchiveSchema {
		t.Fatal("initial purpose not versioned")
	}
}
