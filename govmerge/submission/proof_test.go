package submission

import (
	"context"
	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
	"testing"
	"time"
)

func TestSubmissionConsensusAndExecutionProofs(t *testing.T) {
	f := newOutboxFixture(t)
	src := &fixtureSource{f: f}
	ctx := context.Background()
	e, _ := src.Current(ctx, f.profile, f.profile.Checkpoint)
	pin, err := verifyCurrent(ctx, f.profile, f.profile.Checkpoint, e, f.now)
	if err != nil || pin != f.pins[11] {
		t.Fatalf("current policy: %v", err)
	}
	id, h, code, err := verifyInclusion(ctx, f.profile, pin, f.signed, f.included, f.now)
	if err != nil || id != 7 || h != 12 || code != 0 {
		t.Fatalf("execution: %d/%d/%d %v", id, h, code, err)
	}
	for name, mutate := range map[string]func(*Inclusion){
		"changed-transaction":   func(e *Inclusion) { e.Tx.Data[0] ^= 1 },
		"changed-proposal-id":   func(e *Inclusion) { e.Result.Data[len(e.Result.Data)-1] ^= 1 },
		"changed-result-code":   func(e *Inclusion) { e.Result.Code = 12 },
		"changed-result-gas":    func(e *Inclusion) { e.Result.GasUsed++ },
		"wrong-index":           func(e *Inclusion) { e.ResultProof.Index = 0 },
		"wrong-total":           func(e *Inclusion) { e.ResultProof.Total++ },
		"missing-result-header": func(e *Inclusion) { e.Chain.Headers = e.Chain.Headers[:1] },
		"wrong-result-header":   func(e *Inclusion) { e.Chain.Headers[1] = f.blocks[14] },
		"witness-disagrees":     func(e *Inclusion) { e.Witnesses[0].Headers = []cp.Block{f.blocks[13]} },
		"missing-witness":       func(e *Inclusion) { e.Witnesses = nil },
		"forged-commit": func(e *Inclusion) {
			var r rpc.ResultCommit
			_ = cmtjson.Unmarshal(e.Chain.Headers[0].Commit, &r)
			r.Commit.Signatures[0].Signature[0] ^= 1
			e.Chain.Headers[0].Commit, _ = cmtjson.Marshal(r)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := fixtureDecode[Inclusion](t, canonical(t, f.included))
			mutate(&e)
			if _, _, _, err := verifyInclusion(ctx, f.profile, pin, f.signed, e, f.now); err == nil {
				t.Fatal("unauthenticated execution accepted")
			}
		})
	}
	if _, _, _, err := verifyInclusion(ctx, f.profile, pin, f.signed, f.included, f.now.Add(2*time.Minute)); err == nil {
		t.Fatal("stale evidence accepted")
	}
	for _, which := range []string{"policy", "query-key", "witness"} {
		t.Run(which, func(t *testing.T) {
			bad := fixtureDecode[CurrentEvidence](t, canonical(t, e))
			switch which {
			case "policy":
				var q rpc.ResultABCIQuery
				_ = cmtjson.Unmarshal(bad.Primary.Query, &q)
				q.Response.Value[0] ^= 1
				bad.Primary.Query, _ = cmtjson.Marshal(q)
			case "query-key":
				var q rpc.ResultABCIQuery
				_ = cmtjson.Unmarshal(bad.Primary.Query, &q)
				q.Response.Key = []byte{99}
				bad.Primary.Query, _ = cmtjson.Marshal(q)
			case "witness":
				bad.Witnesses[0].Headers = []cp.Block{f.blocks[12]}
			}
			if _, err := verifyCurrent(ctx, f.profile, f.profile.Checkpoint, bad, f.now); err == nil {
				t.Fatal("unapproved current policy accepted")
			}
		})
	}
}
