package cometproof

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	status "github.com/Upside-Foundation/release-tools/releasestatus"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
)

// Historical evidence is evaluated at its recorded header time, never as a
// fresh production checkpoint. The fixture contains no private keys.
func captured(t *testing.T) (Bootstrap, Evidence, time.Time) {
	t.Helper()
	raw, err := os.ReadFile("testdata/status-20261028/bootstrap.json")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseBootstrap(raw, status.Digest(raw))
	if err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile("testdata/status-20261028/allowed-evidence.json")
	if err != nil {
		t.Fatal(err)
	}
	var e Evidence
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatal(err)
	}
	var final rpc.ResultCommit
	if err := cmtjson.Unmarshal(e.Headers[len(e.Headers)-1].Commit, &final); err != nil {
		t.Fatal(err)
	}
	return b, e, final.Time.Add(time.Second)
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func editCommit(t *testing.T, raw *json.RawMessage, edit func(*rpc.ResultCommit)) {
	t.Helper()
	var c rpc.ResultCommit
	if err := cmtjson.Unmarshal(*raw, &c); err != nil {
		t.Fatal(err)
	}
	edit(&c)
	b, err := cmtjson.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	*raw = b
}
func editValidators(t *testing.T, raw *json.RawMessage, edit func(*rpc.ResultValidators)) {
	t.Helper()
	var v rpc.ResultValidators
	if err := cmtjson.Unmarshal(*raw, &v); err != nil {
		t.Fatal(err)
	}
	edit(&v)
	b, err := cmtjson.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	*raw = b
}
func editQuery(t *testing.T, e *Evidence, edit func(*rpc.ResultABCIQuery)) {
	t.Helper()
	var q rpc.ResultABCIQuery
	if err := cmtjson.Unmarshal(e.Query, &q); err != nil {
		t.Fatal(err)
	}
	edit(&q)
	b, err := cmtjson.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	e.Query = b
}

func TestCapturedCurrentPolicy(t *testing.T) {
	b, e, now := captured(t)
	o, err := Verify(context.Background(), encode(t, e), b.Authority, b.Checkpoint, b.Bounds(), now)
	if err != nil {
		t.Fatal(err)
	}
	if o.Envelope.Body.Policy.Revision != 1 || o.Checkpoint.Height <= b.Checkpoint.Height {
		t.Fatal("wrong policy revision or checkpoint")
	}
}

func TestRejectsForgedConsensusAndState(t *testing.T) {
	for _, name := range []string{
		"anchor hash", "anchor height", "anchor time", "wrong chain", "wrong authority",
		"altered header", "forged signature", "missing signatures", "insufficient signatures", "duplicate signatures", "nil validator",
		"duplicate validators", "wrong validator count", "zero voting power", "validator height",
		"query height", "query key", "query value", "query failure", "missing proof",
		"extra proof", "leaf type", "outer store", "altered leaf", "altered outer",
		"no headers", "too many headers", "backward header", "repeated header",
	} {
		t.Run(name, func(t *testing.T) {
			b, e, now := captured(t)
			switch name {
			case "anchor hash":
				b.Checkpoint.Hash = strings.Repeat("0", 64)
			case "anchor height":
				b.Checkpoint.Height++
			case "anchor time":
				b.Checkpoint.Time = b.Checkpoint.Time.Add(time.Second)
			case "wrong chain":
				b.Authority.Scope.ChainID = "different-chain"
			case "wrong authority":
				b.Authority.Maintainers[0].PublicKey = strings.Repeat("f", 64)
			case "altered header":
				editCommit(t, &e.Headers[0].Commit, func(c *rpc.ResultCommit) { c.AppHash[0] ^= 1 })
			case "forged signature":
				editCommit(t, &e.Headers[0].Commit, func(c *rpc.ResultCommit) {
					for i := range c.Commit.Signatures {
						if len(c.Commit.Signatures[i].Signature) > 0 {
							c.Commit.Signatures[i].Signature[0] ^= 1
						}
					}
				})
			case "missing signatures":
				editCommit(t, &e.Headers[0].Commit, func(c *rpc.ResultCommit) { c.Commit.Signatures = nil })
			case "insufficient signatures":
				editCommit(t, &e.Headers[0].Commit, func(c *rpc.ResultCommit) {
					// Exactly two of three equal-power validators is insufficient:
					// consensus requires strictly more than two thirds.
					sig := &c.Commit.Signatures[2]
					sig.BlockIDFlag = 1 // CometBFT BlockIDFlagAbsent.
					sig.ValidatorAddress = nil
					sig.Timestamp = time.Time{}
					sig.Signature = nil
				})
			case "duplicate signatures":
				editCommit(t, &e.Headers[0].Commit, func(c *rpc.ResultCommit) { c.Commit.Signatures[1] = c.Commit.Signatures[0] })
			case "nil validator":
				editValidators(t, &e.Headers[0].Validators, func(v *rpc.ResultValidators) { v.Validators[0] = nil })
			case "duplicate validators":
				editValidators(t, &e.Headers[0].Validators, func(v *rpc.ResultValidators) { v.Validators[1] = v.Validators[0] })
			case "wrong validator count":
				editValidators(t, &e.Headers[0].Validators, func(v *rpc.ResultValidators) { v.Total++ })
			case "zero voting power":
				editValidators(t, &e.Headers[0].Validators, func(v *rpc.ResultValidators) { v.Validators[0].VotingPower = 0 })
			case "validator height":
				editValidators(t, &e.Headers[0].Validators, func(v *rpc.ResultValidators) { v.BlockHeight++ })
			case "query height":
				editQuery(t, &e, func(q *rpc.ResultABCIQuery) { q.Response.Height++ })
			case "query key":
				editQuery(t, &e, func(q *rpc.ResultABCIQuery) { q.Response.Key[0] ^= 1 })
			case "query value":
				editQuery(t, &e, func(q *rpc.ResultABCIQuery) { q.Response.Value[0] ^= 1 })
			case "query failure":
				editQuery(t, &e, func(q *rpc.ResultABCIQuery) { q.Response.Code = 1 })
			case "missing proof":
				editQuery(t, &e, func(q *rpc.ResultABCIQuery) { q.Response.ProofOps = nil })
			case "extra proof":
				editQuery(t, &e, func(q *rpc.ResultABCIQuery) {
					q.Response.ProofOps.Ops = append(q.Response.ProofOps.Ops, q.Response.ProofOps.Ops[0])
				})
			case "leaf type":
				editQuery(t, &e, func(q *rpc.ResultABCIQuery) { q.Response.ProofOps.Ops[0].Type = "ics23:simple" })
			case "outer store":
				editQuery(t, &e, func(q *rpc.ResultABCIQuery) { q.Response.ProofOps.Ops[1].Key = []byte("bank") })
			case "altered leaf":
				editQuery(t, &e, func(q *rpc.ResultABCIQuery) { q.Response.ProofOps.Ops[0].Data[0] ^= 1 })
			case "altered outer":
				editQuery(t, &e, func(q *rpc.ResultABCIQuery) { q.Response.ProofOps.Ops[1].Data[0] ^= 1 })
			case "no headers":
				e.Headers = nil
			case "too many headers":
				for len(e.Headers) < 33 {
					e.Headers = append(e.Headers, e.Headers[0])
				}
			case "backward header":
				oldAnchor := e.Anchor
				e.Anchor = e.Headers[0]
				var final rpc.ResultCommit
				if err := cmtjson.Unmarshal(e.Anchor.Commit, &final); err != nil {
					t.Fatal(err)
				}
				b.Checkpoint.Height = uint64(final.Height)
				b.Checkpoint.Hash = strings.ToLower(final.Hash().String())
				b.Checkpoint.Time = final.Time
				e.Headers = []Block{oldAnchor}
			case "repeated header":
				e.Headers = append(e.Headers, e.Headers[0])
			}
			if _, err := Verify(context.Background(), encode(t, e), b.Authority, b.Checkpoint, b.Bounds(), now); err == nil {
				t.Fatal("accepted forged evidence")
			}
		})
	}
}

func TestProofTimeAndEncodingBoundaries(t *testing.T) {
	b, e, now := captured(t)
	raw := encode(t, e)
	for _, at := range []time.Time{b.Checkpoint.Time.Add(b.Bounds().TrustPeriod), now.Add(b.Bounds().MaxAge), b.Checkpoint.Time.Add(-b.Bounds().MaxClockDrift - time.Second)} {
		if _, err := Verify(context.Background(), raw, b.Authority, b.Checkpoint, b.Bounds(), at); err == nil {
			t.Fatal("accepted expired or future evidence")
		}
	}
	for _, bad := range [][]byte{nil, append(append([]byte{}, raw...), '\n'), append(append([]byte{}, raw...), raw...), make([]byte, MaxEvidence+1)} {
		if _, err := Verify(context.Background(), bad, b.Authority, b.Checkpoint, b.Bounds(), now); err == nil {
			t.Fatal("accepted invalid evidence encoding")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Verify(ctx, raw, b.Authority, b.Checkpoint, b.Bounds(), now); err != context.Canceled {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestBootstrapRejectsInvalidPinsAndBounds(t *testing.T) {
	for _, name := range []string{"pin", "authority", "max age", "trust period", "clock drift", "zero height", "uppercase hash", "unknown schema"} {
		t.Run(name, func(t *testing.T) {
			b, _, _ := captured(t)
			switch name {
			case "authority":
				b.Authority.Threshold = 1
			case "max age":
				b.MaxAgeSeconds = b.TrustPeriodSeconds + 1
			case "trust period":
				b.TrustPeriodSeconds = 1 << 62
			case "clock drift":
				b.MaxClockDriftSeconds = -1
			case "zero height":
				b.Checkpoint.Height = 0
			case "uppercase hash":
				b.Checkpoint.Hash = strings.ToUpper(b.Checkpoint.Hash)
			case "unknown schema":
				b.Schema = "unknown"
			}
			raw := encode(t, b)
			pin := status.Digest(raw)
			if name == "pin" {
				pin = strings.Repeat("0", 64)
			}
			if _, err := ParseBootstrap(raw, pin); err == nil {
				t.Fatal("accepted invalid bootstrap")
			}
		})
	}
}
