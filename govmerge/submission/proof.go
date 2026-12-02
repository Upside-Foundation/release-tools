package submission

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	abciapi "cosmossdk.io/api/cosmos/base/abci/v1beta1"
	gov "cosmossdk.io/api/cosmos/gov/v1"
	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/merkle"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
	"google.golang.org/protobuf/proto"
)

// Sources return untrusted evidence. No adapter is allowed to assert "approved"
// or "confirmed"; the outbox verifies the proof before changing durable state.
type CurrentEvidence struct {
	Primary   cp.Evidence      `json:"primary"`
	Witnesses []cp.HeaderChain `json:"witnesses"`
}
type Inclusion struct {
	Chain       cp.HeaderChain     `json:"chain"`
	Witnesses   []cp.HeaderChain   `json:"witnesses"`
	Tx          types.TxProof      `json:"tx"`
	Result      *abci.ExecTxResult `json:"result"`
	ResultProof merkle.Proof       `json:"result_proof"`
}
type Source interface {
	Current(context.Context, Profile, cp.Checkpoint) (CurrentEvidence, error)
	Lookup(context.Context, Profile, cp.Checkpoint, string) (*Inclusion, error)
	Broadcast(context.Context, Profile, []byte) (string, error)
}

func verifyCurrent(ctx context.Context, p Profile, anchor cp.Checkpoint, e CurrentEvidence, now time.Time) (cp.Checkpoint, error) {
	b, _ := rp.ParseBootstrap(p.Bootstrap)
	raw, err := json.Marshal(e.Primary)
	if err != nil {
		return cp.Checkpoint{}, err
	}
	value, next, err := cp.VerifyMembership(ctx, raw, b.ChainID, anchor, p.Bounds, now, "upside", []byte{rp.CurrentKey})
	if err != nil {
		return next, err
	}
	r, err := rp.ParseRecord(value)
	if err != nil || r.BootstrapSHA256 != rv.Digest(p.Bootstrap) || !bytes.Equal(r.Policy, p.Policy) {
		return next, fmt.Errorf("release policy is not the enrolled current policy")
	}
	if err = verifyWitnesses(ctx, p, anchor, e.Witnesses, next, now); err != nil {
		return next, err
	}
	return next, nil
}
func verifyWitnesses(ctx context.Context, p Profile, anchor cp.Checkpoint, all []cp.HeaderChain, want cp.Checkpoint, now time.Time) error {
	if len(all) != len(p.RPC)-1 {
		return fmt.Errorf("mandatory submission witness missing")
	}
	b, _ := rp.ParseBootstrap(p.Bootstrap)
	for _, h := range all {
		got, err := cp.VerifyHeaderChain(ctx, h, b.ChainID, anchor, p.Bounds, now)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("submission witnesses disagree")
		}
	}
	return nil
}

func verifyInclusion(ctx context.Context, p Profile, anchor cp.Checkpoint, signed []byte, e Inclusion, now time.Time) (uint64, uint64, uint32, error) {
	fail := func(err error) (uint64, uint64, uint32, error) { return 0, 0, 0, err }
	b, _ := rp.ParseBootstrap(p.Bootstrap)
	next, err := cp.VerifyHeaderChain(ctx, e.Chain, b.ChainID, anchor, p.Bounds, now)
	if err != nil {
		return fail(err)
	}
	if err = verifyWitnesses(ctx, p, anchor, e.Witnesses, next, now); err != nil {
		return fail(err)
	}
	// Require consecutive transaction and result-commit headers. Result H is
	// committed by LastResultsHash in H+1, never by an RPC's CheckTx response.
	if (len(e.Chain.Headers) != 2 && len(e.Chain.Headers) != 3) || e.Result == nil {
		return fail(fmt.Errorf("transaction/result header pair required"))
	}
	var h, after rpc.ResultCommit
	if cmtjson.Unmarshal(e.Chain.Headers[0].Commit, &h) != nil || cmtjson.Unmarshal(e.Chain.Headers[1].Commit, &after) != nil || h.Header == nil || after.Header == nil || after.Height != h.Height+1 || !bytes.Equal(after.Header.LastBlockID.Hash, h.Header.Hash()) || h.Height < 1 {
		return fail(fmt.Errorf("transaction and execution headers do not link"))
	}
	if !bytes.Equal(e.Tx.Data, signed) || e.Tx.Validate(h.Header.DataHash) != nil {
		return fail(fmt.Errorf("transaction inclusion differs from exact signed bytes"))
	}
	if e.ResultProof.Index != e.Tx.Proof.Index || e.ResultProof.Total != e.Tx.Proof.Total {
		return fail(fmt.Errorf("execution proof index differs from transaction"))
	}
	results := types.NewResults([]*abci.ExecTxResult{e.Result})
	resultBytes, err := results[0].Marshal()
	if err != nil {
		return fail(err)
	}
	if err = e.ResultProof.Verify(after.Header.LastResultsHash, resultBytes); err != nil {
		return fail(err)
	}
	if e.Result.Code != 0 {
		return 0, uint64(h.Height), e.Result.Code, nil
	}
	var data abciapi.TxMsgData
	if proto.Unmarshal(e.Result.Data, &data) != nil || len(data.MsgResponses) != 1 || data.MsgResponses[0].TypeUrl != "/cosmos.gov.v1.MsgSubmitProposalResponse" {
		return fail(fmt.Errorf("committed execution does not identify one proposal"))
	}
	var response gov.MsgSubmitProposalResponse
	if proto.Unmarshal(data.MsgResponses[0].Value, &response) != nil || response.ProposalId == 0 {
		return fail(fmt.Errorf("committed proposal ID missing"))
	}
	return response.ProposalId, uint64(h.Height), 0, nil
}
