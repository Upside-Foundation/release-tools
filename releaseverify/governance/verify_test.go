package governance

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gov "cosmossdk.io/api/cosmos/gov/v1"
	upgrade "cosmossdk.io/api/cosmos/upgrade/v1beta1"
	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const captureDir = "testdata/consensus-status"

func readTest(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(captureDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func canonical(t *testing.T, v any) []byte {
	t.Helper()
	b, err := rv.Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func decode[T any](t *testing.T, b []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func fixture(t *testing.T) (*Adapter, rv.Bootstrap, rv.GovernanceRequest, time.Time) {
	t.Helper()
	b := decode[rv.Bootstrap](t, readTest(t, "installer-bootstrap.json"))
	manifest := readTest(t, "manifest.json")
	m, err := rv.ParseManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	// Legacy captured evidence is replayed only through the internal historical path.
	a, err := newAdapter(manifest, readTest(t, "admission.json"), readTest(t, "governance-proof.json"), b.Policy, true)
	if err != nil {
		t.Fatal(err)
	}
	c := decode[struct {
		ObservedAt time.Time `json:"observed_at"`
	}](t, readTest(t, "install-upgrade.json"))
	return a, b, rv.GovernanceRequest{ManifestSHA256: rv.Digest(manifest), PolicySHA256: m.PolicySHA256, ChainID: m.ChainID, Channel: m.Channel, Action: m.Action, Sequence: m.Sequence, Previous: m.Previous}, c.ObservedAt
}

func TestCapturedGovernanceAndEnrollment(t *testing.T) {
	a, b, req, now := fixture(t)
	anchor := decode[cp.Block](t, readTest(t, "anchor.json"))
	if _, err := VerifyHistoricalEnrollment(context.Background(), readTest(t, "installer-bootstrap.json"), readTest(t, "1.root.json"), rv.Digest(readTest(t, "installer-bootstrap.json")), anchor, now); err != nil {
		t.Fatal(err)
	}
	got, err := a.VerifyCheckpoint(context.Background(), req, Trust(b), now)
	if err != nil {
		t.Fatal(err)
	}
	report := decode[struct {
		Checkpoint rv.Checkpoint `json:"checkpoint"`
	}](t, readTest(t, "installer-report.json"))
	if got != report.Checkpoint {
		t.Fatal("checkpoint differs from actual stored installation")
	}
}

func TestPassedProposalAfterCancellationIsRejected(t *testing.T) {
	a, b, req, _ := fixture(t)
	a.proof = readTest(t, "canceled-governance-proof.json")
	final := decode[struct {
		ObservedAt time.Time `json:"observed_at"`
	}](t, readTest(t, "canceled-upgrade.json"))
	// First prove that the original vote remains successfully passed at the
	// later height. Rejection must come from current plan state, not stale data.
	p := decode[Proof](t, a.proof)
	pin, bounds, err := chainTrust(Trust(b))
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 9)
	key[8] = byte(p.ProposalID) // fixture proposal ID is one
	if p.ProposalID != 1 {
		t.Fatal("unexpected fixture ID")
	}
	value, cpin, err := cp.VerifyMembership(context.Background(), p.Proposal, req.ChainID, pin, bounds, final.ObservedAt, "gov", key)
	if err != nil {
		t.Fatal(err)
	}
	record := decode[rv.Admission](t, a.admission)
	if err := verifyProposal(value, p.ProposalID, record.Body, cpin); err != nil {
		t.Fatal(err)
	}
	if _, err := a.VerifyCheckpoint(context.Background(), req, Trust(b), final.ObservedAt); err == nil || !strings.Contains(err.Error(), "pending upgrade membership") {
		t.Fatalf("canceled plan accepted or wrong failure: %v", err)
	}
	// An authentic old plan proof cannot be attached to the new proposal proof.
	old := decode[Proof](t, readTest(t, "governance-proof.json"))
	p.PendingPlan = old.PendingPlan
	a.proof = canonical(t, p)
	// Permit a broader proof age solely for this historical mixing test. The
	// pinned runtime's 30-second freshness would already reject the old plan.
	tr := Trust(b)
	tr.MaxProofAge = tr.TrustPeriod
	if _, err := a.VerifyCheckpoint(context.Background(), req, tr, final.ObservedAt); err == nil || !strings.Contains(err.Error(), "different checkpoints") {
		t.Fatalf("mixed authenticated heights accepted: %v", err)
	}
}

func TestAdapterRejectsAlteredTrustAdmissionAndEvidence(t *testing.T) {
	for _, name := range []string{"chain", "channel", "digest", "policy", "sequence", "predecessor", "action", "expired admission", "expired trust", "stale proof", "future anchor", "anchor hash", "anchor height", "anchor time", "bad bounds", "missing admission", "one maintainer", "changed wallet", "wrong proposal id", "no proposal", "no plan", "plan uses proposal store", "plan value changed", "unknown schema", "extra field", "noncanonical", "oversized"} {
		t.Run(name, func(t *testing.T) {
			a, b, req, now := fixture(t)
			tr := Trust(b)
			p := decode[Proof](t, a.proof)
			switch name {
			case "chain":
				req.ChainID = "other-chain"
			case "channel":
				req.Channel = "testnet"
			case "digest":
				req.ManifestSHA256 = strings.Repeat("0", 64)
			case "policy":
				req.PolicySHA256 = strings.Repeat("0", 64)
			case "sequence":
				req.Sequence++
			case "predecessor":
				req.Previous = strings.Repeat("0", 64)
			case "action":
				req.Action = "component-release"
			case "expired admission":
				record := decode[rv.Admission](t, a.admission)
				now, _ = time.Parse(time.RFC3339Nano, record.Body.Expires)
			case "expired trust":
				pin, _ := time.Parse(time.RFC3339Nano, b.Checkpoint.Time)
				now = pin.Add(tr.TrustPeriod)
			case "stale proof":
				now = now.Add(tr.MaxProofAge)
			case "future anchor":
				pin, _ := time.Parse(time.RFC3339Nano, b.Checkpoint.Time)
				now = pin.Add(-tr.MaxClockDrift - time.Second)
			case "anchor hash":
				tr.Checkpoint.Hash = strings.Repeat("0", 64)
			case "anchor height":
				tr.Checkpoint.Height++
			case "anchor time":
				tr.Checkpoint.Time = now.Format(time.RFC3339Nano)
			case "bad bounds":
				tr.MaxProofAge = tr.TrustPeriod + time.Second
			case "missing admission":
				a.admission = nil
			case "one maintainer":
				record := decode[rv.Admission](t, a.admission)
				record.Signatures = record.Signatures[:1]
				a.admission = canonical(t, record)
			case "changed wallet":
				record := decode[rv.Admission](t, a.admission)
				record.Body.Submitter = record.Body.Proposal.Upgrade.Authority
				a.admission = canonical(t, record)
			case "wrong proposal id":
				p.ProposalID++
			case "no proposal":
				p.Proposal = nil
			case "no plan":
				p.PendingPlan = nil
			case "plan uses proposal store":
				p.PendingPlan = p.Proposal
			case "plan value changed":
				e := decode[cp.Evidence](t, p.PendingPlan)
				var q rpc.ResultABCIQuery
				if err := cmtjson.Unmarshal(e.Query, &q); err != nil {
					t.Fatal(err)
				}
				q.Response.Value[0] ^= 1
				e.Query, _ = cmtjson.Marshal(q)
				p.PendingPlan, _ = json.Marshal(e)
			case "unknown schema":
				p.Schema = "future"
			}
			a.proof = canonical(t, p)
			switch name {
			case "extra field":
				a.proof = append([]byte(`{"extra":true,`), a.proof[1:]...)
			case "noncanonical":
				a.proof = bytes.TrimSpace(a.proof)
			case "oversized":
				a.proof = make([]byte, MaxProof+1)
			}
			if _, err := a.VerifyCheckpoint(context.Background(), req, tr, now); err == nil {
				t.Fatal("accepted altered authorization")
			}
		})
	}
}

func TestEnrollmentRejectsInvalidInputs(t *testing.T) {
	for _, name := range []string{"pin", "root", "expired root", "wrong anchor", "unsigned anchor", "expired checkpoint", "zero clock", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			_, b, _, now := fixture(t)
			raw := readTest(t, "installer-bootstrap.json")
			root := readTest(t, "1.root.json")
			pin := rv.Digest(raw)
			anchor := decode[cp.Block](t, readTest(t, "anchor.json"))
			ctx := context.Background()
			switch name {
			case "pin":
				pin = strings.Repeat("0", 64)
			case "root":
				root[0] ^= 1
			case "expired root":
				now = now.Add(400 * 24 * time.Hour)
			case "wrong anchor":
				anchor = decode[cp.Block](t, readTest(t, "install-upgrade.json"))
			case "unsigned anchor":
				var c rpc.ResultCommit
				if err := cmtjson.Unmarshal(anchor.Commit, &c); err != nil {
					t.Fatal(err)
				}
				c.Commit.Signatures = nil
				anchor.Commit, _ = cmtjson.Marshal(c)
			case "expired checkpoint":
				tm, _ := time.Parse(time.RFC3339Nano, b.Checkpoint.Time)
				now = tm.Add(Trust(b).TrustPeriod)
			case "zero clock":
				now = time.Time{}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, err := VerifyEnrollment(ctx, raw, root, pin, anchor, now); err == nil {
				t.Fatal("invalid enrollment accepted")
			}
		})
	}
}

func TestAdapterCopiesInputsAndHonorsCancellation(t *testing.T) {
	p, b, req, now := registryFixture(t, false)
	a, err := New(readTest(t, "manifest.json"), readTest(t, "admission.json"), canonical(t, p), b.Policy)
	if err != nil {
		t.Fatal(err)
	}
	manifest, admission, proof := bytes.Clone(a.manifest), bytes.Clone(a.admission), bytes.Clone(a.proof)
	trust := Trust(b)
	other, err := New(manifest, admission, proof, b.Policy)
	if err != nil {
		t.Fatal(err)
	}
	manifest[0] ^= 1
	admission[0] ^= 1
	proof[0] ^= 1
	b.Policy.Maintainers[0].PublicKey = "changed"
	if _, err := other.VerifyCheckpoint(context.Background(), req, trust, now); err != nil {
		t.Fatal("borrowed mutable input", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.VerifyCheckpoint(ctx, req, Trust(b), now); err != context.Canceled {
		t.Fatal(err)
	}
	var absent *Adapter
	if _, err := absent.VerifyCheckpoint(context.Background(), req, Trust(b), now); err == nil {
		t.Fatal("nil adapter accepted")
	}
}

func TestAuthenticatedProposalSemantics(t *testing.T) {
	a, b, req, now := fixture(t)
	p := decode[Proof](t, a.proof)
	e := decode[cp.Evidence](t, p.Proposal)
	var q rpc.ResultABCIQuery
	if err := cmtjson.Unmarshal(e.Query, &q); err != nil {
		t.Fatal(err)
	}
	record := decode[rv.Admission](t, a.admission)
	checkpoint, err := a.VerifyCheckpoint(context.Background(), req, Trust(b), now)
	if err != nil {
		t.Fatal(err)
	}
	tm, _ := time.Parse(time.RFC3339Nano, checkpoint.Time)
	cpin := cp.Checkpoint{Height: uint64(checkpoint.Height), Hash: checkpoint.Hash, Time: tm}
	for _, name := range []string{"exact", "component", "wrong id", "failed", "failure reason", "unknown proposal", "wallet", "summary", "vote mode", "submission time", "missing end", "future end", "reversed interval", "parameter", "extra message", "unknown any", "authority", "wrong plan", "missing plan", "unknown message", "unknown plan", "legacy time", "legacy client", "reached height"} {
		t.Run(name, func(t *testing.T) {
			var proposal gov.Proposal
			if err := proto.Unmarshal(q.Response.Value, &proposal); err != nil {
				t.Fatal(err)
			}
			var msg upgrade.MsgSoftwareUpgrade
			if err := proto.Unmarshal(proposal.Messages[0].Value, &msg); err != nil {
				t.Fatal(err)
			}
			body := record.Body
			switch name {
			case "component":
				body.Action = "component-release"
				body.Proposal.Title = "Upside component release v1"
				body.Proposal.Upgrade = rv.UpgradeIntent{}
				proposal.Title = body.Proposal.Title
				proposal.Messages = nil
			case "wrong id":
				proposal.Id++
			case "failed":
				proposal.Status = gov.ProposalStatus_PROPOSAL_STATUS_FAILED
			case "failure reason":
				proposal.FailedReason = "execution failed"
			case "unknown proposal":
				proposal.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 0x01})
			case "wallet":
				proposal.Proposer = body.Proposal.Upgrade.Authority
			case "summary":
				proposal.Summary += " changed"
			case "vote mode":
				proposal.Expedited = !proposal.Expedited
			case "submission time":
				proposal.SubmitTime = timestamppb.New(now.Add(time.Hour))
			case "missing end":
				proposal.VotingEndTime = nil
			case "future end":
				proposal.VotingEndTime = timestamppb.New(now.Add(time.Hour))
			case "reversed interval":
				proposal.VotingStartTime = proposal.VotingEndTime
			case "parameter":
				proposal.Messages[0].TypeUrl = "/cosmos.bank.v1beta1.MsgUpdateParams"
			case "extra message":
				proposal.Messages = append(proposal.Messages, &anypb.Any{})
			case "unknown any":
				proposal.Messages[0].ProtoReflect().SetUnknown([]byte{0x18, 1})
			case "authority":
				msg.Authority = "outsider"
			case "wrong plan":
				msg.Plan.Info = "other"
			case "missing plan":
				msg.Plan = nil
			case "unknown message":
				msg.ProtoReflect().SetUnknown([]byte{0x18, 1})
			case "unknown plan":
				msg.Plan.ProtoReflect().SetUnknown([]byte{0x30, 1})
			case "legacy time":
				//lint:ignore SA1019 Test rejection of deprecated plan semantics.
				msg.Plan.Time = timestamppb.New(now)
			case "legacy client":
				//lint:ignore SA1019 Test rejection of deprecated plan semantics.
				msg.Plan.UpgradedClientState = &anypb.Any{TypeUrl: "other"}
			case "reached height":
				body.Proposal.Upgrade.Height = int64(cpin.Height)
				msg.Plan.Height = int64(cpin.Height)
			}
			if len(proposal.Messages) > 0 {
				proposal.Messages[0].Value, _ = proto.Marshal(&msg)
			}
			value, err := proto.Marshal(&proposal)
			if err != nil {
				t.Fatal(err)
			}
			err = verifyProposal(value, p.ProposalID, body, cpin)
			if (err == nil) != (name == "exact" || name == "component") {
				t.Fatalf("unexpected acceptance: %v", err)
			}
		})
	}
}
