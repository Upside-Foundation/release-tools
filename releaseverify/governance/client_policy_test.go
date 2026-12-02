package governance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	pp "github.com/Upside-Foundation/release-tools/releasestatus/policyproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	abci "github.com/cometbft/cometbft/abci/types"
	cmted "github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	pc "github.com/cometbft/cometbft/proto/tendermint/crypto"
	ct "github.com/cometbft/cometbft/proto/tendermint/types"
	cv "github.com/cometbft/cometbft/proto/tendermint/version"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"
	ics23 "github.com/cosmos/ics23/go"
)

// Synthetic current-time consensus/state proofs exercise crash and transport
// boundaries. They are not evidence that a real governance proposal executed;
// the separate three-validator localnet test covers that chain-side behavior.
type policyFixture struct {
	client                     *Client
	profile, candidate, proof  []byte
	oldKeys, newKeys           map[string]ed25519.PrivateKey
	primaryCalls, witnessCalls atomic.Int32
	primaryMode, witnessMode   atomic.Int32 // 1 unavailable, 2 forged value
	advance                    func()
	advancePolicy              func() []byte
}

func newPolicyFixture(t *testing.T, maxProofAge ...int64) *policyFixture {
	return newChannelPolicyFixture(t, "main", false, maxProofAge...)
}

func newChannelPolicyFixture(t *testing.T, channel string, enableGate bool, maxProofAge ...int64) *policyFixture {
	return newChannelPolicyTransitionFixture(t, channel, false, enableGate, maxProofAge...)
}

func newChannelPolicyTransitionFixture(t *testing.T, channel string, initialGate, enableGate bool, maxProofAge ...int64) *policyFixture {
	t.Helper()
	f := &policyFixture{oldKeys: map[string]ed25519.PrivateKey{}, newKeys: map[string]ed25519.PrivateKey{}}
	p, e := clientFixture(t)
	b := decode[rv.Bootstrap](t, e.Bootstrap)
	b.Channel, p.Channel = channel, channel
	b.RegistryRequired = true
	b.Policy.TestnetGovernance = initialGate
	if len(maxProofAge) > 0 {
		b.MaxProofAgeSeconds = maxProofAge[0]
	}
	for i, id := range b.Policy.Maintainers {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		b.Policy.Maintainers[i].PublicKey = hex.EncodeToString(pub)
		f.oldKeys[id.ID] = key
		f.newKeys[id.ID] = key
	}
	root := canonical(t, rp.Bootstrap{Schema: rp.BootstrapSchema, Deployment: "localnet", ChainID: b.Policy.ChainID, Channel: channel, Policy: canonical(t, b.Policy)})
	initial, err := rp.Initial(root)
	if err != nil {
		t.Fatal(err)
	}
	next := decode[rp.Policy](t, canonical(t, b.Policy))
	next.TestnetGovernance = enableGate
	next.Components[0].Repository = "Upside-Foundation/rotated-component"
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	next.Maintainers[0].PublicKey = hex.EncodeToString(pub)
	f.newKeys[next.Maintainers[0].ID] = key
	at := time.Now().UTC().Add(-2 * time.Second)
	change := rp.Change{Body: rp.Body{Schema: rp.ChangeSchema, BootstrapSHA256: rp.Digest(root), Sequence: 1, PreviousRecordSHA256: rp.Digest(initial), CurrentPolicySHA256: rp.Digest(canonical(t, b.Policy)), NextPolicy: canonical(t, next), Requester: b.Policy.Maintainers[0].ID, NotBefore: at.Add(-time.Minute).Format(time.RFC3339Nano), Expires: at.Add(time.Hour).Format(time.RFC3339Nano)}}
	message, err := rp.SigningMessage(change.Body)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range b.Policy.Maintainers[:2] {
		change.Signatures = append(change.Signatures, rp.Signature{Identity: id.ID, Value: hex.EncodeToString(ed25519.Sign(f.oldKeys[id.ID], message))})
	}
	changeBytes := canonical(t, change)
	record, err := rp.Next(root, initial, changeBytes, at)
	if err != nil {
		t.Fatal(err)
	}
	f.candidate, err = PolicyCandidate(root, [][]byte{canonical(t, rp.HistoryEntry{Change: changeBytes, AppliedAt: at.Format(time.RFC3339Nano)})})
	if err != nil {
		t.Fatal(err)
	}
	leaf := *ics23.IavlSpec.LeafSpec
	leaf.Prefix = []byte{0, 2, 2}
	valueProof := &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: &ics23.ExistenceProof{Key: []byte{rp.CurrentKey}, Value: record, Leaf: &leaf}}}
	storeRoot, err := valueProof.Calculate()
	if err != nil {
		t.Fatal(err)
	}
	storeProof := &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: &ics23.ExistenceProof{Key: []byte("upside"), Value: storeRoot, Leaf: ics23.TendermintSpec.LeafSpec}}}
	appHash, err := storeProof.Calculate()
	if err != nil {
		t.Fatal(err)
	}
	validators := []*types.Validator{}
	keys := map[string]cmted.PrivKey{}
	for i := 0; i < 3; i++ {
		key := cmted.GenPrivKey()
		keys[string(key.PubKey().Address())] = key
		validators = append(validators, types.NewValidator(key.PubKey(), 10))
	}
	set := types.NewValidatorSet(validators)
	block := func(height int64, when time.Time, fork ...bool) (cp.Block, rv.Checkpoint) {
		h := &types.Header{Version: cv.Consensus{Block: version.BlockProtocol}, ChainID: b.Policy.ChainID, Height: height, Time: when, ValidatorsHash: set.Hash(), NextValidatorsHash: set.Hash(), AppHash: []byte(appHash), ProposerAddress: set.Validators[0].Address}
		if len(fork) > 0 && fork[0] {
			h.AppHash = bytes.Repeat([]byte{9}, 32)
		}
		id := types.BlockID{Hash: h.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{2}, 32)}}
		commit := &types.Commit{Height: height, Round: 0, BlockID: id}
		for i, val := range set.Validators {
			vote := &types.Vote{ValidatorAddress: val.Address, ValidatorIndex: int32(i), Height: height, Round: 0, Timestamp: when, Type: ct.PrecommitType, BlockID: id}
			vote.Signature, err = keys[string(val.Address)].Sign(types.VoteSignBytes(h.ChainID, vote.ToProto()))
			if err != nil {
				t.Fatal(err)
			}
			commit.Signatures = append(commit.Signatures, vote.CommitSig())
		}
		rawCommit, err := cmtjson.Marshal(rpc.ResultCommit{SignedHeader: types.SignedHeader{Header: h, Commit: commit}, CanonicalCommit: true})
		if err != nil {
			t.Fatal(err)
		}
		rawValidators, err := cmtjson.Marshal(rpc.ResultValidators{BlockHeight: height, Validators: set.Validators, Count: 3, Total: 3})
		if err != nil {
			t.Fatal(err)
		}
		return cp.Block{Commit: rawCommit, Validators: rawValidators}, rv.Checkpoint{Height: height, Hash: hex.EncodeToString(h.Hash()), Time: when.Format(time.RFC3339Nano)}
	}
	anchor, pin := block(10, at.Add(-time.Second))
	final, _ := block(11, at.Add(time.Second))
	leafBytes, _ := valueProof.Marshal()
	outerBytes, _ := storeProof.Marshal()
	query, err := cmtjson.Marshal(rpc.ResultABCIQuery{Response: abci.ResponseQuery{Height: 10, Key: []byte{rp.CurrentKey}, Value: record, ProofOps: &pc.ProofOps{Ops: []pc.ProofOp{{Type: "ics23:iavl", Key: []byte{rp.CurrentKey}, Data: leafBytes}, {Type: "ics23:simple", Key: []byte("upside"), Data: outerBytes}}}}})
	if err != nil {
		t.Fatal(err)
	}
	f.proof, err = json.Marshal(cp.Evidence{Anchor: anchor, Headers: []cp.Block{final}, Query: query})
	if err != nil {
		t.Fatal(err)
	}
	var advanced atomic.Bool
	var fresh, fork cp.Block
	var freshQuery json.RawMessage
	advance := func(successor bool) []byte {
		t.Helper()
		if advanced.Load() {
			t.Fatal("fixture already advanced")
		}
		now := time.Now().UTC()
		var q rpc.ResultABCIQuery
		if err := cmtjson.Unmarshal(query, &q); err != nil {
			t.Fatal(err)
		}
		q.Response.Height = 11
		candidate := f.candidate
		if successor {
			nextPolicy := decode[rp.Policy](t, canonical(t, next))
			nextPolicy.Components[0].Repository = "Upside-Foundation/successor-component"
			// Testnet additionally enables governance, so old ungated release
			// authorization must stop as soon as the newer tip is selected.
			if channel == "testnet" {
				nextPolicy.TestnetGovernance = true
			}
			c := rp.Change{Body: rp.Body{Schema: rp.ChangeSchema, BootstrapSHA256: rp.Digest(root), Sequence: 2, PreviousRecordSHA256: rp.Digest(record), CurrentPolicySHA256: rp.Digest(canonical(t, next)), NextPolicy: canonical(t, nextPolicy), Requester: next.Maintainers[0].ID, NotBefore: now.Add(-time.Minute).Format(time.RFC3339Nano), Expires: now.Add(time.Hour).Format(time.RFC3339Nano)}}
			msg, e := rp.SigningMessage(c.Body)
			if e != nil {
				t.Fatal(e)
			}
			for _, id := range next.Maintainers[:2] {
				c.Signatures = append(c.Signatures, rp.Signature{Identity: id.ID, Value: hex.EncodeToString(ed25519.Sign(f.newKeys[id.ID], msg))})
			}
			updated, e := rp.Next(root, record, canonical(t, c), now)
			if e != nil {
				t.Fatal(e)
			}
			old := decode[pp.Candidate](t, f.candidate)
			candidate, e = PolicyCandidate(root, append(old.History, canonical(t, rp.HistoryEntry{Change: canonical(t, c), AppliedAt: now.Format(time.RFC3339Nano)})))
			if e != nil {
				t.Fatal(e)
			}
			inner := &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: &ics23.ExistenceProof{Key: []byte{rp.CurrentKey}, Value: updated, Leaf: &leaf}}}
			storeHash, e := inner.Calculate()
			if e != nil {
				t.Fatal(e)
			}
			outer := &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: &ics23.ExistenceProof{Key: []byte("upside"), Value: storeHash, Leaf: ics23.TendermintSpec.LeafSpec}}}
			appHash, e = outer.Calculate()
			if e != nil {
				t.Fatal(e)
			}
			innerBytes, _ := inner.Marshal()
			outerBytes, _ := outer.Marshal()
			q.Response.Value = updated
			q.Response.ProofOps.Ops[0].Data, q.Response.ProofOps.Ops[1].Data = innerBytes, outerBytes
		}
		fresh, _ = block(12, now)
		fork, _ = block(12, now, true)
		freshQuery, err = cmtjson.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		advanced.Store(true)
		return candidate
	}
	f.advance = func() { advance(false) }
	f.advancePolicy = func() []byte { return advance(true) }
	server := func(calls, mode *atomic.Int32) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if mode.Load() == 1 {
				http.Error(w, "offline", http.StatusServiceUnavailable)
				return
			}
			var result json.RawMessage
			switch r.URL.Path {
			case "/status":
				height := 11
				if advanced.Load() && mode.Load() != 4 {
					height = 12
				}
				result = json.RawMessage(fmt.Sprintf(`{"node_info":{"network":%q},"sync_info":{"latest_block_height":"%d","catching_up":false}}`, b.Policy.ChainID, height))
			case "/commit", "/validators":
				v := anchor
				if r.URL.Query().Get("height") == "11" {
					v = final
				} else if r.URL.Query().Get("height") == "12" && advanced.Load() {
					v = fresh
					if mode.Load() == 3 {
						v = fork
					}
				} else if r.URL.Query().Get("height") != "10" {
					t.Error("unexpected height")
					http.Error(w, "height", http.StatusBadRequest)
					return
				}
				result = v.Commit
				if r.URL.Path == "/validators" {
					result = v.Validators
				}
			case "/abci_query":
				q := r.URL.Query()
				if q.Get("path") != `"/store/upside/key"` || q.Get("data") != "0x0a" || (q.Get("height") != "10" && !(advanced.Load() && q.Get("height") == "11")) || q.Get("prove") != "true" {
					t.Error("wrong registry query")
				}
				result = query
				if advanced.Load() && q.Get("height") == "11" {
					result = freshQuery
				}
				if mode.Load() == 2 {
					var q rpc.ResultABCIQuery
					_ = cmtjson.Unmarshal(result, &q)
					q.Response.Value[0] ^= 1
					result, _ = cmtjson.Marshal(q)
				}
			default:
				t.Error("unexpected RPC path")
				http.Error(w, "path", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]json.RawMessage{"result": result})
		}))
		t.Cleanup(s.Close)
		return s
	}
	primary, witness := server(&f.primaryCalls, &f.primaryMode), server(&f.witnessCalls, &f.witnessMode)
	b.Checkpoint = pin
	e.Bootstrap = canonical(t, b)
	e.Anchor = anchor
	p.BootstrapSHA256 = rv.Digest(e.Bootstrap)
	p.LoopbackTest = true
	m := decode[MonitorConfig](t, e.Monitor)
	m.Policy = b.Policy
	m.Channel = channel
	m.StoreBootstrapSHA256 = p.BootstrapSHA256
	m.Sources = SourceSet{Schema: SourcesSchema, ChainID: b.Policy.ChainID, Primary: Endpoint{"primary", "foundation", primary.URL}, Witnesses: []Endpoint{{"witness", "observer", witness.URL}}}
	e.Monitor = canonical(t, m)
	p.MonitorSHA256 = rv.Digest(e.Monitor)
	f.profile = canonical(t, p)
	if err := EnrollClient(context.Background(), f.profile, rv.Digest(f.profile), canonical(t, e)); err != nil {
		t.Fatal(err)
	}
	f.client, err = OpenClient(f.profile, rv.Digest(f.profile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.client.Close() })
	return f
}

func TestPolicyAdoptionRotatesAuthorityAndSurvivesRestart(t *testing.T) {
	f := newPolicyFixture(t)
	c := f.client
	ctx := context.Background()
	before, err := c.Status()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)); err != nil {
		t.Fatal(err)
	}
	after, err := c.Status()
	if err != nil {
		t.Fatal(err)
	}
	if after.Policy.RegistrySequence != 1 || after.Policy.Pending || after.Policy.PolicySHA256 == before.Policy.PolicySHA256 || after.Store.Sequence != 0 || after.Store.ManifestSHA256 != "genesis" || after.Store.Checkpoint.Height != 11 || after.Monitor.Sequence != 3 || after.Monitor.Quarantined {
		t.Fatalf("wrong adopted state: %+v", after)
	}
	if f.primaryCalls.Load() != 6 || f.witnessCalls.Load() != 5 {
		t.Fatal("not all enrolled endpoints queried", f.primaryCalls.Load(), f.witnessCalls.Load())
	}
	if err := c.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)); err == nil {
		t.Fatal("replayed policy accepted")
	}
	if s, _ := c.Status(); s != after {
		t.Fatal("rejected replay wrote state")
	}
	retired := decode[rv.Manifest](t, readTest(t, "manifest.json"))
	retired.PolicySHA256 = before.Policy.PolicySHA256
	retiredCandidate := canonical(t, ClientCandidate{Schema: ClientCandidateSchema, Manifest: canonical(t, retired), ProposalID: 1})
	if err := c.Update(ctx, retiredCandidate, rv.Digest(retiredCandidate)); err == nil || !strings.Contains(err.Error(), "retired or unapproved") {
		t.Fatal("obsolete release candidate accepted", err)
	}
	if s, _ := c.Status(); s != after {
		t.Fatal("obsolete release changed state")
	}
	oldSigned := profileChangeFixture(t, c, f.oldKeys)
	if err := c.ChangeProfile(ctx, canonical(t, oldSigned), rv.Digest(canonical(t, oldSigned))); err == nil {
		t.Fatal("retired maintainer key authorized profile change")
	}
	newSigned := profileChangeFixture(t, c, f.newKeys)
	if _, err := c.ReviewProfileChange(ctx, canonical(t, newSigned), rv.Digest(canonical(t, newSigned))); err != nil {
		t.Fatal("current keys rejected", err)
	}
	archive, err := c.ExportJournal(ctx, "policy")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReviewJournalArchive(ctx, archive.Directory, archive.ArchiveSHA256, c.profile.MonitorSHA256); err != nil {
		t.Fatal(err)
	}
	if schema := decode[JournalArchive](t, mustReadPolicy(t, filepath.Join(archive.Directory, "archive.json"))).Schema; schema != PolicyJournalArchiveSchema {
		t.Fatal("wrong archive version")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	f.client, err = OpenClient(f.profile, rv.Digest(f.profile))
	if err != nil {
		t.Fatal(err)
	}
	if reopened, err := f.client.Status(); err != nil || reopened != after {
		t.Fatal("restart changed policy", err)
	}
}

func mustReadPolicy(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPolicyAdoptionRejectsUnauthorizedInputsAndMissingWitness(t *testing.T) {
	for _, mode := range []string{"pin", "single-signer", "self-appointed-root", "deployment", "no-witness", "forged-registry", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			f := newPolicyFixture(t)
			c := f.client
			candidate := decode[pp.Candidate](t, f.candidate)
			switch mode {
			case "single-signer":
				h := decode[rp.HistoryEntry](t, candidate.History[0])
				change := decode[rp.Change](t, h.Change)
				change.Signatures = change.Signatures[:1]
				h.Change = canonical(t, change)
				candidate.History[0] = canonical(t, h)
			case "self-appointed-root", "deployment":
				b := decode[rp.Bootstrap](t, candidate.Bootstrap)
				if mode == "deployment" {
					b.Deployment = "mainnet"
				} else {
					p := decode[rp.Policy](t, b.Policy)
					p.Components[0].Repository = "attacker/repo"
					b.Policy = canonical(t, p)
				}
				candidate.Bootstrap = canonical(t, b)
			case "no-witness":
				f.witnessMode.Store(1)
			case "forged-registry":
				f.primaryMode.Store(2)
			}
			raw := canonical(t, candidate)
			pin := rv.Digest(raw)
			if mode == "pin" {
				pin = strings.Repeat("0", 64)
			}
			before, _ := c.Status()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			if err := c.AdoptPolicy(ctx, raw, pin); err == nil {
				t.Fatal("unsafe policy accepted")
			}
			after, err := c.Status()
			if err != nil {
				t.Fatal(err)
			}
			if after.Store != before.Store || after.Policy != before.Policy {
				t.Fatal("failure changed authority")
			}
			if mode != "no-witness" && mode != "forged-registry" && after != before {
				t.Fatal("invalid input wrote journal")
			}
		})
	}
}

func catchPolicyCrash(t *testing.T, run func()) {
	t.Helper()
	defer func() {
		if recover() != "policy crash" {
			t.Fatal("missing injected crash")
		}
	}()
	run()
}

func TestPolicyAdoptionCrashRecovery(t *testing.T) {
	for _, stage := range []string{"attempt", "outcome", "before-activation", "after-activation"} {
		t.Run(stage, func(t *testing.T) {
			f := newPolicyFixture(t)
			c := f.client
			ctx := context.Background()
			c.monitor.step = func(step string) {
				n := c.monitor.state.sequence
				if stage == "attempt" && step == "after-event-directory-sync" && n == 1 || stage == "outcome" && step == "after-event-directory-sync" && n == 2 || stage == "before-activation" && step == "before-event-write" && n == 2 || stage == "after-activation" && step == "after-event-directory-sync" && n == 3 {
					panic("policy crash")
				}
			}
			catchPolicyCrash(t, func() { _ = c.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)) })
			c.Close()
			var err error
			f.client, err = OpenClient(f.profile, rv.Digest(f.profile))
			if err != nil {
				t.Fatal(err)
			}
			c = f.client
			s, err := c.Status()
			if err != nil {
				t.Fatal(err)
			}
			switch stage {
			case "attempt":
				if !s.Monitor.Quarantined || s.Policy.Pending || s.Policy.RegistrySequence != 0 {
					t.Fatal("incomplete attempt not quarantined")
				}
				if err := c.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)); !errors.Is(err, ErrQuarantined) {
					t.Fatal(err)
				}
				incident, err := c.Incident()
				if err != nil {
					t.Fatal(err)
				}
				report := []byte("Interrupted policy collection reviewed.\n")
				r := signedResolution(t, c.monitor, incident.RetainedTrust, time.Now().UTC(), f.oldKeys, incident.Sources, report)
				pack := canonical(t, ClientRecovery{Schema: ClientRecoverySchema, Record: canonical(t, r), Sources: incident.Sources, Investigation: report})
				if err := c.Recover(ctx, pack, rv.Digest(pack)); err != nil {
					t.Fatal(err)
				}
				if err := c.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)); err != nil {
					t.Fatal(err)
				}
			case "outcome", "before-activation":
				if !s.Policy.Pending {
					t.Fatal("lost pending adoption")
				}
				if err := c.Update(ctx, nil, ""); !errors.Is(err, ErrPolicyPending) {
					t.Fatal("pending adoption permitted update", err)
				}
				if err := c.ResumePolicy(ctx); err != nil {
					t.Fatal(err)
				}
			case "after-activation":
				if s.Policy.Pending || s.Policy.RegistrySequence != 1 {
					t.Fatal("completed adoption lost")
				}
			}
			s, err = c.Status()
			if err != nil || s.Policy.RegistrySequence != 1 || s.Policy.Pending || s.Monitor.Quarantined {
				t.Fatal("recovery did not finish", err)
			}
		})
	}
}

func TestPolicyRetryFailureCannotForgetKnownTransition(t *testing.T) {
	f := newPolicyFixture(t)
	c := f.client
	ctx := context.Background()
	c.monitor.step = func(step string) {
		if step == "after-event-directory-sync" && c.monitor.state.sequence == 2 {
			panic("policy crash")
		}
	}
	catchPolicyCrash(t, func() { _ = c.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)) })
	c.Close()
	var err error
	f.client, err = OpenClient(f.profile, rv.Digest(f.profile))
	if err != nil {
		t.Fatal(err)
	}
	c = f.client
	f.witnessMode.Store(1)
	if err := c.RetryPolicy(ctx); err == nil {
		t.Fatal("missing witness accepted")
	}
	s, err := c.Status()
	if err != nil || !s.Policy.Pending || s.Policy.RegistrySequence != 0 {
		t.Fatal("failed retry forgot transition", err)
	}
	if err := c.Update(ctx, nil, ""); !errors.Is(err, ErrPolicyPending) {
		t.Fatal("old authority usable", err)
	}
	f.witnessMode.Store(0)
	if err := c.RetryPolicy(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestStorePolicyAdoptionRejectsInvalidReceiptWithoutChangingState(t *testing.T) {
	f := newPolicyFixture(t)
	c := f.client
	c.monitor.step = func(step string) {
		if step == "after-event-directory-sync" && c.monitor.state.sequence == 2 {
			panic("policy crash")
		}
	}
	catchPolicyCrash(t, func() { _ = c.AdoptPolicy(context.Background(), f.candidate, rv.Digest(f.candidate)) })
	before, err := c.store.Status()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"backdated-observation", "missing-proof", "changed-checkpoint", "changed-anchor"} {
		t.Run(mode, func(t *testing.T) {
			a := c.monitor.state.policyReady.Adoption
			switch mode {
			case "backdated-observation":
				a.ObservedAt = a.Anchor.Time
			case "missing-proof":
				a.Evidence = nil
			case "changed-checkpoint":
				a.Checkpoint.Hash = strings.Repeat("0", 64)
			case "changed-anchor":
				a.Anchor.Height--
			}
			if err := c.store.AdoptPolicy(context.Background(), a); err == nil {
				t.Fatal("invalid receipt accepted")
			}
			if after, err := c.store.Status(); err != nil || after != before {
				t.Fatal("rejected receipt changed store", err)
			}
		})
	}
}

func TestPolicyProofRequiresFreshCurrentRegistry(t *testing.T) {
	f := newPolicyFixture(t)
	c := f.client
	_, _, tr, err := c.store.PolicyState()
	if err != nil {
		t.Fatal(err)
	}
	pin, bounds, err := chainTrust(tr)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"stale", "wrong-key", "no-evidence", "rollback", "wrong-chain"} {
		t.Run(mode, func(t *testing.T) {
			proof := bytes.Clone(f.proof)
			policy := c.monitor.config.Policy
			now := time.Now().UTC()
			var previous []byte
			switch mode {
			case "stale":
				now = now.Add(bounds.MaxAge)
			case "no-evidence":
				proof = nil
			case "rollback":
				previous = f.candidate
			case "wrong-chain":
				policy.ChainID = "other-chain"
			case "wrong-key":
				e := decode[cp.Evidence](t, proof)
				var q rpc.ResultABCIQuery
				_ = cmtjson.Unmarshal(e.Query, &q)
				q.Response.Key = []byte{9}
				e.Query, _ = cmtjson.Marshal(q)
				proof, _ = json.Marshal(e)
			}
			if _, _, err := pp.Verify(context.Background(), f.candidate, previous, proof, policy, "localnet", "main", pin, bounds, now); err == nil {
				t.Fatal("invalid policy proof accepted")
			}
		})
	}
}
