package governance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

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
)

// A synthetic consensus tree combines the original public proposal/admission
// with registry state. Its deterministic TEST validator keys never represent a
// live chain. The separate localnet exercises actual governance execution.
func registryFixture(t *testing.T, rotated bool, scope ...string) (Proof, rv.Bootstrap, rv.GovernanceRequest, time.Time) {
	return registryUpgradeFixture(t, rotated, "", scope...)
}

func registryUpgradeFixture(t *testing.T, rotated bool, appliedMode string, scope ...string) (Proof, rv.Bootstrap, rv.GovernanceRequest, time.Time) {
	t.Helper()
	a, b, req, now := fixture(t)
	b.Schema, b.Deployment, b.RegistryRequired = rv.BootstrapSchema, "localnet", true
	old := decode[Proof](t, a.proof)
	p := b.Policy
	if rotated {
		p = decode[rv.Policy](t, canonical(t, p))
		p.Components[0].Repository = "Upside-Foundation/replaced-repository"
	}
	deployment, channel := "localnet", "main"
	if len(scope) == 2 {
		deployment, channel = scope[0], scope[1]
	}
	root := canonical(t, rp.Bootstrap{Schema: rp.BootstrapSchema, Deployment: deployment, ChainID: p.ChainID, Channel: channel, Policy: canonical(t, p)})
	record, err := rp.Initial(root)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"gov", "upgrade", "upside"}
	keys := [][]byte{{0, 0, 0, 0, 0, 0, 0, 0, 1}, {0}, {rp.CurrentKey}}
	values := [][]byte{nil, nil, record}
	for i, evidence := range []json.RawMessage{old.Proposal, old.PendingPlan} {
		e := decode[cp.Evidence](t, evidence)
		var q rpc.ResultABCIQuery
		if err := cmtjson.Unmarshal(e.Query, &q); err != nil {
			t.Fatal(err)
		}
		values[i] = q.Response.Value
	}
	finalHeight := b.Checkpoint.Height + 1
	var doneKey, doneValue []byte
	if appliedMode != "" {
		admission := decode[rv.Admission](t, a.admission)
		plan := admission.Body.Proposal.Upgrade
		finalHeight = plan.Height + 2
		switch appliedMode {
		case "superseded":
			plan.Height++
			plan.Name += "-newer"
		case "wrong-name":
			plan.Name += "-wrong"
		case "not-yet-committed":
			finalHeight = plan.Height
		}
		doneKey, doneValue = completedPlanKey(plan), []byte{1}
		if appliedMode == "wrong-value" {
			doneValue = []byte{0}
		}
		keys[1], values[1] = []byte{2}, nil
	}
	leaves := make([]*ics23.CommitmentProof, 3)
	outer := make([]*ics23.ExistenceProof, 3)
	hashes := make([][]byte, 3)
	for i := range names {
		leaf := *ics23.IavlSpec.LeafSpec
		leaf.Prefix = []byte{0, 2, 2}
		leaves[i] = &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: &ics23.ExistenceProof{Key: keys[i], Value: values[i], Leaf: &leaf}}}
		if i == 1 && appliedMode != "" {
			leaves[i] = &ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Nonexist{Nonexist: &ics23.NonExistenceProof{Key: keys[i], Left: &ics23.ExistenceProof{Key: doneKey, Value: doneValue, Leaf: &leaf}}}}
		}
		store, err := leaves[i].Calculate()
		if err != nil {
			t.Fatal(err)
		}
		outer[i] = &ics23.ExistenceProof{Key: []byte(names[i]), Value: store, Leaf: ics23.TendermintSpec.LeafSpec}
		hashes[i], err = outer[i].Calculate()
		if err != nil {
			t.Fatal(err)
		}
	}
	branch := func(left, right []byte) []byte {
		h := sha256.Sum256(append(append([]byte{1}, left...), right...))
		return h[:]
	}
	left := branch(hashes[0], hashes[1])
	appHash := branch(left, hashes[2])
	outer[0].Path = []*ics23.InnerOp{{Hash: ics23.HashOp_SHA256, Prefix: []byte{1}, Suffix: hashes[1]}, {Hash: ics23.HashOp_SHA256, Prefix: []byte{1}, Suffix: hashes[2]}}
	outer[1].Path = []*ics23.InnerOp{{Hash: ics23.HashOp_SHA256, Prefix: append([]byte{1}, hashes[0]...)}, {Hash: ics23.HashOp_SHA256, Prefix: []byte{1}, Suffix: hashes[2]}}
	outer[2].Path = []*ics23.InnerOp{{Hash: ics23.HashOp_SHA256, Prefix: append([]byte{1}, left...)}}
	validators := []*types.Validator{}
	validatorKeys := map[string]cmted.PrivKey{}
	for i := 0; i < 3; i++ {
		key := cmted.GenPrivKeyFromSecret([]byte(fmt.Sprintf("disposable registry unit test validator %d", i)))
		validatorKeys[string(key.PubKey().Address())] = key
		validators = append(validators, types.NewValidator(key.PubKey(), 10))
	}
	set := types.NewValidatorSet(validators)
	block := func(height int64, at time.Time) (cp.Block, rv.Checkpoint) {
		h := &types.Header{Version: cv.Consensus{Block: version.BlockProtocol}, ChainID: b.Policy.ChainID, Height: height, Time: at, ValidatorsHash: set.Hash(), NextValidatorsHash: set.Hash(), AppHash: appHash, ProposerAddress: set.Validators[0].Address}
		id := types.BlockID{Hash: h.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{2}, 32)}}
		commit := &types.Commit{Height: height, Round: 0, BlockID: id}
		for i, v := range set.Validators {
			vote := &types.Vote{ValidatorAddress: v.Address, ValidatorIndex: int32(i), Height: height, Round: 0, Timestamp: at, Type: ct.PrecommitType, BlockID: id}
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
		rawValidators, err := cmtjson.Marshal(rpc.ResultValidators{BlockHeight: height, Validators: set.Validators, Count: 3, Total: 3})
		if err != nil {
			t.Fatal(err)
		}
		return cp.Block{Commit: rawCommit, Validators: rawValidators}, rv.Checkpoint{Height: height, Hash: hex.EncodeToString(h.Hash()), Time: at.Format(time.RFC3339Nano)}
	}
	at, _ := time.Parse(time.RFC3339Nano, b.Checkpoint.Time)
	anchor, pin := block(b.Checkpoint.Height, at)
	final, _ := block(finalHeight, now.Add(-time.Second))
	b.Checkpoint = pin
	proofs := make([]json.RawMessage, 3)
	for i := range names {
		innerBytes, _ := leaves[i].Marshal()
		outerBytes, _ := (&ics23.CommitmentProof{Proof: &ics23.CommitmentProof_Exist{Exist: outer[i]}}).Marshal()
		query, err := cmtjson.Marshal(rpc.ResultABCIQuery{Response: abci.ResponseQuery{Height: finalHeight - 1, Key: keys[i], Value: values[i], ProofOps: &pc.ProofOps{Ops: []pc.ProofOp{{Type: "ics23:iavl", Key: keys[i], Data: innerBytes}, {Type: "ics23:simple", Key: []byte(names[i]), Data: outerBytes}}}}})
		if err != nil {
			t.Fatal(err)
		}
		proofs[i], err = json.Marshal(cp.Evidence{Anchor: anchor, Headers: []cp.Block{final}, Query: query})
		if err != nil {
			t.Fatal(err)
		}
	}
	proof := Proof{Schema: ProofSchema, ProposalID: 1, Proposal: proofs[0], PendingPlan: proofs[1], PolicyRegistry: proofs[2]}
	if appliedMode != "" {
		proof.Schema, proof.PendingPlan, proof.CompletedPlan = AppliedUpgradeProofSchema, json.RawMessage("null"), proofs[1]
	}
	return proof, b, req, now
}

func TestCurrentPolicyRegistryIsRequired(t *testing.T) {
	a, _, _, _ := fixture(t)
	for _, mode := range []string{"current", "superseded", "missing", "wrong-store", "tampered", "different-checkpoint", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			p, b, req, now := registryFixture(t, mode == "superseded")
			switch mode {
			case "missing":
				p.PolicyRegistry = nil
			case "wrong-store":
				p.PolicyRegistry = p.Proposal
			case "tampered":
				e := decode[cp.Evidence](t, p.PolicyRegistry)
				var q rpc.ResultABCIQuery
				if err := cmtjson.Unmarshal(e.Query, &q); err != nil {
					t.Fatal(err)
				}
				q.Response.Value[0] ^= 1
				e.Query, _ = cmtjson.Marshal(q)
				p.PolicyRegistry, _ = json.Marshal(e)
			case "different-checkpoint":
				other, _, _, _ := registryFixture(t, true)
				p.PolicyRegistry = other.PolicyRegistry
			case "legacy":
				p.Schema = LegacyProofSchema
				p.PolicyRegistry = nil
			}
			adapter, err := New(a.manifest, a.admission, canonical(t, p), b.Policy)
			if err == nil {
				_, err = adapter.VerifyCheckpoint(context.Background(), req, Trust(b), now)
			}
			if mode == "current" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("invalid registry authorization accepted")
			}
			if mode == "superseded" && !strings.Contains(err.Error(), "differs from enrolled root or adopted history") {
				t.Fatal(err)
			}
		})
	}
}
