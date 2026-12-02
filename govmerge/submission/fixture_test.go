package submission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	abciapi "cosmossdk.io/api/cosmos/base/abci/v1beta1"
	gov "cosmossdk.io/api/cosmos/gov/v1"
	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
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
	"google.golang.org/protobuf/types/known/anypb"
)

// All signing keys in this file are public, deterministic TEST fixtures. The
// synthetic consensus tree is separate from the real three-validator localnet.
type outboxFixture struct {
	t                              *testing.T
	now                            time.Time
	profile                        Profile
	request                        Request
	rawProfile, rawRequest, signed []byte
	files                          map[string][]byte
	blocks                         map[uint64]cp.Block
	pins                           map[uint64]cp.Checkpoint
	query                          json.RawMessage
	accountQuery                   json.RawMessage
	included                       Inclusion
}

func canonical(t testing.TB, v any) []byte {
	t.Helper()
	b, e := rv.Canonical(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func fixtureDecode[T any](t testing.TB, b []byte) T {
	t.Helper()
	var v T
	if e := json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	return v
}
func newOutboxFixture(t *testing.T, codes ...uint32) *outboxFixture {
	return newOutboxActionFixture(t, 0, codes...)
}
func newOutboxActionFixture(t *testing.T, upgradeHeight int64, codes ...uint32) *outboxFixture {
	return newOutboxStateFixture(t, upgradeHeight, nil, codes...)
}
func newOutboxStateFixture(t *testing.T, upgradeHeight int64, account func(Profile, Request) []byte, codes ...uint32) *outboxFixture {
	return newOutboxHistoryFixture(t, upgradeHeight, account, 0, codes...)
}
func newOutboxHistoryFixture(t *testing.T, upgradeHeight int64, account func(Profile, Request) []byte, index int, codes ...uint32) *outboxFixture {
	t.Helper()
	f := &outboxFixture{t: t, now: time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC), blocks: map[uint64]cp.Block{}, pins: map[uint64]cp.Checkpoint{}, files: map[string][]byte{"upside-linux-arm64": []byte("test candidate; never executed")}}
	action, component := "component-release", "cli"
	if upgradeHeight > 0 {
		action, component = "software-upgrade", "network"
	}
	p, r, a, key := transactionFixture(t, action)
	r.AccountSequence += uint64(index)
	if upgradeHeight > 0 {
		a.Proposal.Upgrade.Height = upgradeHeight
	}
	policy := rv.Policy{Schema: rv.Schema, ChainID: a.ChainID, Components: []rv.ComponentRule{{Component: component, Repository: "example/cli", Network: upgradeHeight > 0}}}
	keys := map[string]ed25519.PrivateKey{}
	for _, group := range []struct {
		name   string
		count  int
		target *[]rv.Identity
	}{{"maintainer", 3, &policy.Maintainers}, {"builder", 2, &policy.Builders}} {
		for i := 1; i <= group.count; i++ {
			id := fmt.Sprintf("%s-%d", group.name, i)
			seed := bytes.Repeat([]byte{byte(i)}, 32)
			if group.name == "builder" {
				seed[0] += 10
			}
			k := ed25519.NewKeyFromSeed(seed)
			keys[id] = k
			*group.target = append(*group.target, rv.Identity{ID: id, Administrator: id, PublicKey: hex.EncodeToString(k.Public().(ed25519.PublicKey))})
		}
	}
	p.Policy = canonical(t, policy)
	p.Bootstrap = canonical(t, rp.Bootstrap{Schema: rp.BootstrapSchema, Deployment: "localnet", ChainID: a.ChainID, Channel: "main", Policy: p.Policy})
	p.Schema = "upside-submission-profile/1"
	p.RPC = []string{"http://127.0.0.1:21000", "http://127.0.0.1:21001"}
	p.LoopbackTest = true
	p.Bounds = cp.Bounds{TrustPeriod: time.Hour, MaxAge: time.Minute, MaxClockDrift: time.Second}
	p.MaxFee = "1000"
	p.MaxDeposit = "3000000"
	p.MaxGas = 500000
	p.MaxTimeoutBlocks = 1000
	p.Checks = []Check{{Name: "ecosystem-compatibility", Version: "1"}}
	artifact := f.files["upside-linux-arm64"]
	m := rv.Manifest{Schema: rv.Schema, ChainID: policy.ChainID, Channel: "main", Action: action, Sequence: 1, Previous: "genesis", PolicySHA256: rv.Digest(p.Policy), Expires: f.now.Add(time.Hour).Format(time.RFC3339), Authors: []string{"maintainer-1"}, Sources: []rv.Source{{Component: component, Repository: "example/cli", Commit: strings.Repeat("a", 40)}}, Inputs: []rv.Input{{Name: "source-closure", SHA256: rv.Digest([]byte("test inputs"))}}, Artifacts: []rv.Artifact{{Name: "upside-linux-arm64", Component: component, Platform: "linux-arm64", Length: int64(len(artifact)), SHA256: rv.Digest(artifact)}}}
	if index > 0 {
		m.Inputs[0].SHA256 = rv.Digest([]byte(fmt.Sprintf("history fixture candidate %d", index)))
	}
	r.Readiness = canonical(t, Readiness{Schema: "upside-submission-readiness/1", Sources: m.Sources, Artifacts: m.Artifacts, Checks: []ReadinessCheck{{Check: p.Checks[0], CompletedAt: f.now.Add(-time.Minute).Format(time.RFC3339), Passed: true}}})
	m.ReadinessSHA256 = rv.Digest(r.Readiness)
	r.Manifest = canonical(t, m)
	sign := func(domain, id, hash string) rv.Signature {
		msg, e := rv.SigningMessage(domain, hash)
		if e != nil {
			t.Fatal(e)
		}
		return rv.Signature{Identity: id, Value: hex.EncodeToString(ed25519.Sign(keys[id], msg))}
	}
	e := rv.Evidence{Schema: rv.Schema}
	for _, id := range []string{"maintainer-1", "maintainer-2"} {
		e.Maintainers = append(e.Maintainers, sign(rv.MaintainerDomain, id, rv.Digest(r.Manifest)))
	}
	for _, id := range []string{"builder-1", "builder-2"} {
		e.Builders = append(e.Builders, sign(rv.BuilderDomain, id, rv.Digest(r.Manifest)))
	}
	r.Evidence = canonical(t, e)
	a.Schema = rv.AdmissionSchema
	a.ManifestSHA256 = rv.Digest(r.Manifest)
	a.PolicySHA256 = m.PolicySHA256
	a.Channel = "main"
	a.Sequence = 1
	a.Previous = "genesis"
	a.Submitter = p.Wallet
	a.NotBefore = f.now.Add(-30 * time.Second).Format(time.RFC3339)
	a.Expires = m.Expires
	a.Proposal.Metadata = rv.Schema + " " + a.ManifestSHA256
	admission := rv.Admission{Body: a}
	for _, id := range []string{"maintainer-1", "maintainer-2"} {
		admission.Signatures = append(admission.Signatures, sign(rv.AdmissionDomain, id, rv.Digest(canonical(t, a))))
	}
	r.Schema = "upside-submission-request/1"
	r.Admission = canonical(t, admission)
	if account != nil {
		r.TimeoutHeight = 12
	}
	f.request = r
	f.rawRequest = canonical(t, r)
	f.signed = signedFixture(key, signingRequest(p, r, a, rv.Digest(f.rawRequest)))
	record, err := rp.Initial(p.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	leaf := *ics23.IavlSpec.LeafSpec
	leaf.Prefix = []byte{0, 2, 2}
	inner := &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: &ics23.ExistenceProof{Key: []byte{rp.CurrentKey}, Value: record, Leaf: &leaf}}}
	store, err := inner.Calculate()
	if err != nil {
		t.Fatal(err)
	}
	outer := &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: &ics23.ExistenceProof{Key: []byte("upside"), Value: store, Leaf: ics23.TendermintSpec.LeafSpec}}}
	if account != nil {
		accountKey, err := accountStoreKey(p)
		if err != nil {
			t.Fatal(err)
		}
		value := account(p, r)
		ai := &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: &ics23.ExistenceProof{Key: accountKey, Value: value, Leaf: &leaf}}}
		root, err := ai.Calculate()
		if err != nil {
			t.Fatal(err)
		}
		ao := &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: &ics23.ExistenceProof{Key: []byte("acc"), Value: root, Leaf: ics23.TendermintSpec.LeafSpec}}}
		left, err := ao.Calculate()
		if err != nil {
			t.Fatal(err)
		}
		right, err := outer.Calculate()
		if err != nil {
			t.Fatal(err)
		}
		ao.GetExist().Path = []*ics23.InnerOp{{Hash: ics23.HashOp_SHA256, Prefix: []byte{1}, Suffix: right}}
		outer.GetExist().Path = []*ics23.InnerOp{{Hash: ics23.HashOp_SHA256, Prefix: append([]byte{1}, left...)}}
		air, _ := ai.Marshal()
		aor, _ := ao.Marshal()
		f.accountQuery, err = cmtjson.Marshal(rpc.ResultABCIQuery{Response: abci.ResponseQuery{Height: 13, Key: accountKey, Value: value, ProofOps: &pc.ProofOps{Ops: []pc.ProofOp{{Type: "ics23:iavl", Key: accountKey, Data: air}, {Type: "ics23:simple", Key: []byte("acc"), Data: aor}}}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	appHash, err := outer.Calculate()
	if err != nil {
		t.Fatal(err)
	}
	validators := []*types.Validator{}
	validatorKeys := map[string]cmted.PrivKey{}
	for i := 0; i < 3; i++ {
		k := cmted.GenPrivKeyFromSecret([]byte(fmt.Sprintf("public submission unit test validator %d", i)))
		validatorKeys[string(k.PubKey().Address())] = k
		validators = append(validators, types.NewValidator(k.PubKey(), 10))
	}
	set := types.NewValidatorSet(validators)
	txs := types.Txs{types.Tx("unrelated transaction"), types.Tx(f.signed)}
	result := &abci.ExecTxResult{Data: marshal(&abciapi.TxMsgData{MsgResponses: []*anypb.Any{{TypeUrl: "/cosmos.gov.v1.MsgSubmitProposalResponse", Value: marshal(&gov.MsgSubmitProposalResponse{ProposalId: 7})}}}), GasWanted: 300000, GasUsed: 50000}
	if len(codes) > 0 {
		result.Code = codes[0]
		result.Data = nil
	}
	results := types.NewResults([]*abci.ExecTxResult{{Code: 1}, result})
	last := types.BlockID{}
	for height := uint64(10); height <= 14; height++ {
		at := f.now.Add(time.Duration(int64(height)-15) * time.Second)
		h := &types.Header{Version: cv.Consensus{Block: version.BlockProtocol}, ChainID: a.ChainID, Height: int64(height), Time: at, LastBlockID: last, ValidatorsHash: set.Hash(), NextValidatorsHash: set.Hash(), AppHash: []byte(appHash), ProposerAddress: set.Validators[0].Address}
		if height == 12 {
			h.DataHash = txs.Hash()
		}
		if height == 13 {
			h.LastResultsHash = results.Hash()
		}
		id := types.BlockID{Hash: h.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{2}, 32)}}
		commit := &types.Commit{Height: int64(height), BlockID: id}
		for i, v := range set.Validators {
			vote := &types.Vote{ValidatorAddress: v.Address, ValidatorIndex: int32(i), Height: int64(height), Timestamp: at, Type: ct.PrecommitType, BlockID: id}
			vote.Signature, err = validatorKeys[string(v.Address)].Sign(types.VoteSignBytes(h.ChainID, vote.ToProto()))
			if err != nil {
				t.Fatal(err)
			}
			commit.Signatures = append(commit.Signatures, vote.CommitSig())
		}
		rawCommit, err := cmtjson.Marshal(rpc.ResultCommit{SignedHeader: types.SignedHeader{Header: h, Commit: commit}, CanonicalCommit: true})
		if err != nil {
			t.Fatal(err)
		}
		rawVals, err := cmtjson.Marshal(rpc.ResultValidators{BlockHeight: int64(height), Validators: set.Validators, Count: 3, Total: 3})
		if err != nil {
			t.Fatal(err)
		}
		f.blocks[height] = cp.Block{Commit: rawCommit, Validators: rawVals}
		f.pins[height] = cp.Checkpoint{Height: height, Hash: hex.EncodeToString(h.Hash()), Time: at}
		last = id
	}
	innerRaw, _ := inner.Marshal()
	outerRaw, _ := outer.Marshal()
	f.query, err = cmtjson.Marshal(rpc.ResultABCIQuery{Response: abci.ResponseQuery{Height: 10, Key: []byte{rp.CurrentKey}, Value: record, ProofOps: &pc.ProofOps{Ops: []pc.ProofOp{{Type: "ics23:iavl", Key: []byte{rp.CurrentKey}, Data: innerRaw}, {Type: "ics23:simple", Key: []byte("upside"), Data: outerRaw}}}}})
	if err != nil {
		t.Fatal(err)
	}
	p.Checkpoint = f.pins[10]
	f.profile = p
	f.rawProfile = canonical(t, p)
	f.included = Inclusion{Chain: cp.HeaderChain{Anchor: f.blocks[11], Headers: []cp.Block{f.blocks[12], f.blocks[13], f.blocks[14]}}, Witnesses: []cp.HeaderChain{{Anchor: f.blocks[11], Headers: []cp.Block{f.blocks[14]}}}, Tx: txs.Proof(1), Result: result, ResultProof: results.ProveResult(1)}
	return f
}

type fixtureSource struct {
	f               *outboxFixture
	accepted        string
	broadcasts      int
	lost            bool
	mutateCurrent   func(*CurrentEvidence)
	mutateInclusion func(*Inclusion)
	afterCurrent    func()
}

func (s *fixtureSource) Current(_ context.Context, _ Profile, anchor cp.Checkpoint) (CurrentEvidence, error) {
	h := cp.HeaderChain{Anchor: s.f.blocks[anchor.Height], Headers: []cp.Block{s.f.blocks[11]}}
	e := CurrentEvidence{Primary: cp.Evidence{Anchor: h.Anchor, Headers: h.Headers, Query: s.f.query}, Witnesses: []cp.HeaderChain{h}}
	if s.mutateCurrent != nil {
		s.mutateCurrent(&e)
	}
	if s.afterCurrent != nil {
		s.afterCurrent()
	}
	return e, nil
}
func (s *fixtureSource) Lookup(_ context.Context, _ Profile, anchor cp.Checkpoint, hash string) (*Inclusion, error) {
	raw, err := os.ReadFile(s.accepted)
	if err != nil || rv.Digest(raw) != hash {
		return nil, fmt.Errorf("unknown fixture transaction")
	}
	e := fixtureDecode[Inclusion](s.f.t, canonical(s.f.t, s.f.included))
	e.Chain.Anchor = s.f.blocks[anchor.Height]
	for i := range e.Witnesses {
		e.Witnesses[i].Anchor = e.Chain.Anchor
	}
	if s.mutateInclusion != nil {
		s.mutateInclusion(&e)
	}
	return &e, nil
}
func (s *fixtureSource) Broadcast(_ context.Context, _ Profile, b []byte) (string, error) {
	s.broadcasts++
	if err := os.WriteFile(s.accepted, b, 0600); err != nil {
		return "", err
	}
	if s.lost {
		return "", fmt.Errorf("fixture connection lost after acceptance")
	}
	return rv.Digest(b), nil
}
func (f *outboxFixture) open(path string) *Store {
	f.t.Helper()
	s, e := Open(path, f.rawProfile, rv.Digest(f.rawProfile))
	if e != nil {
		f.t.Fatal(e)
	}
	s.clock = func() time.Time { return f.now }
	f.t.Cleanup(func() { s.Close() })
	return s
}
func (f *outboxFixture) initialize() (string, *fixtureSource) {
	f.t.Helper()
	parent := f.t.TempDir()
	if e := os.Chmod(parent, 0700); e != nil {
		f.t.Fatal(e)
	}
	path := filepath.Join(parent, "outbox")
	if e := Initialize(path, f.rawProfile, rv.Digest(f.rawProfile)); e != nil {
		f.t.Fatal(e)
	}
	return path, &fixtureSource{f: f, accepted: filepath.Join(parent, "accepted-transaction")}
}
