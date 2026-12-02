package governance

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	ct "github.com/cometbft/cometbft/proto/tendermint/types"
	cv "github.com/cometbft/cometbft/proto/tendermint/version"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"
)

// Serves the explicitly synthetic registry fixture with real test-validator
// signatures and membership proofs. Actual-chain behavior is covered separately.
func fixtureServer(t *testing.T, mode string, calls *atomic.Int32, selected ...Proof) *httptest.Server {
	t.Helper()
	p, _, _, _ := registryFixture(t, mode == "registry-rotated")
	if len(selected) == 1 {
		p = selected[0]
	}
	e := decode[cp.Evidence](t, p.Proposal)
	planRaw, planKey := p.PendingPlan, "0x00"
	if p.Schema == AppliedUpgradeProofSchema {
		planRaw, planKey = p.CompletedPlan, "0x02"
	}
	plan := decode[cp.Evidence](t, planRaw)
	registry := decode[cp.Evidence](t, p.PolicyRegistry)
	blocks := map[string]cp.Block{}
	var height int64
	var chainID string
	for _, b := range append([]cp.Block{e.Anchor}, e.Headers...) {
		var commit rpc.ResultCommit
		if err := cmtjson.Unmarshal(b.Commit, &commit); err != nil {
			t.Fatal(err)
		}
		blocks[strconv.FormatInt(commit.Height, 10)] = b
		height, chainID = commit.Height, commit.ChainID
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if mode == "timeout" {
			<-r.Context().Done()
			return
		}
		if mode == "unavailable" {
			http.Error(w, "offline", http.StatusServiceUnavailable)
			return
		}
		if mode == "redirect" {
			http.Redirect(w, r, "http://127.0.0.1:1/forbidden", http.StatusFound)
			return
		}
		if mode == "oversized" {
			_, _ = w.Write(bytes.Repeat([]byte("x"), cp.MaxEvidence+1))
			return
		}
		var result json.RawMessage
		switch r.URL.Path {
		case "/status":
			network, h, catching := chainID, height, false
			if mode == "wrong-chain" {
				network = "wrong"
			}
			if mode == "behind" || mode == "status-lag" {
				h = 2
			}
			if mode == "catching-up" {
				catching = true
			}
			result = json.RawMessage(fmt.Sprintf(`{"node_info":{"network":%q},"sync_info":{"latest_block_height":%q,"catching_up":%t}}`, network, strconv.FormatInt(h, 10), catching))
		case "/commit", "/validators":
			if mode == "behind" {
				http.Error(w, "not yet available", http.StatusServiceUnavailable)
				return
			}
			b, ok := blocks[r.URL.Query().Get("height")]
			if !ok {
				t.Errorf("unexpected height: %s", r.URL)
				http.Error(w, "height", 400)
				return
			}
			result = b.Commit
			if r.URL.Path == "/validators" {
				result = b.Validators
				if r.URL.Query().Get("per_page") != "100" || r.URL.Query().Get("page") != "1" {
					t.Error("unexpected pagination")
				}
			}
			if mode == "bad-signature" && r.URL.Path == "/commit" {
				var c rpc.ResultCommit
				if err := cmtjson.Unmarshal(result, &c); err != nil {
					t.Error(err)
					return
				}
				for i := range c.Commit.Signatures {
					if len(c.Commit.Signatures[i].Signature) > 0 {
						c.Commit.Signatures[i].Signature[0] ^= 0xff
					}
				}
				result, _ = cmtjson.Marshal(c)
			}
			if mode == "missing-validator" && r.URL.Path == "/validators" {
				result = json.RawMessage(`{"block_height":"22","validators":[],"count":"0","total":"3"}`)
			}
		case "/abci_query":
			q := r.URL.Query()
			if q.Get("height") != strconv.FormatInt(height-1, 10) || q.Get("prove") != "true" {
				t.Error("wrong proof height/options")
			}
			switch q.Get("path") {
			case `"/store/upside/key"`:
				if q.Get("data") != "0x0a" {
					t.Error("wrong registry key")
				}
				if mode == "registry-unavailable" {
					http.Error(w, "registry unavailable", http.StatusServiceUnavailable)
					return
				}
				result = registry.Query
			case `"/store/gov/key"`:
				if q.Get("data") != "0x000000000000000001" {
					t.Error("wrong proposal key")
				}
				result = e.Query
			case `"/store/upgrade/key"`:
				if q.Get("data") != planKey {
					t.Error("wrong plan key")
				}
				result = plan.Query
			default:
				t.Error("unrequested store")
				http.Error(w, "store", 400)
				return
			}
			if mode == "wrong-query" {
				result = plan.Query
			}
		default:
			t.Error("unrequested RPC method")
			http.Error(w, "method", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]json.RawMessage{"result": result})
	}))
	t.Cleanup(s.Close)
	return s
}

func testCollector(t *testing.T, primaryMode, witnessMode string) (*Collector, rv.Bootstrap, rv.GovernanceRequest, time.Time, *atomic.Int32) {
	t.Helper()
	a, b, req, now := fixture(t)
	_, b, req, now = registryFixture(t, false)
	calls := new(atomic.Int32)
	p, w := fixtureServer(t, primaryMode, calls), fixtureServer(t, witnessMode, calls)
	s := SourceSet{Schema: SourcesSchema, ChainID: req.ChainID, Primary: Endpoint{"primary", "foundation", p.URL}, Witnesses: []Endpoint{{"witness", "observer", w.URL}}}
	raw := canonical(t, s)
	c, err := NewCollector(a.manifest, a.admission, b.Policy, 1, raw, rv.Digest(raw), true)
	if err != nil {
		t.Fatal(err)
	}
	c.clock = func() time.Time { return now }
	t.Cleanup(c.Close)
	return c, b, req, now, calls
}

func TestCollectionAndOfflineReplay(t *testing.T) {
	c, b, req, now, calls := testCollector(t, "", "")
	data, got, err := c.Collect(context.Background(), req, Trust(b), now)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 13 {
		t.Fatalf("expected exact status/headers/queries on both nodes, got %d", calls.Load())
	}
	a, err := NewWitnessed(c.manifest, c.admission, data, c.policy, c.sourceBytes, c.sourcePin)
	if err != nil {
		t.Fatal(err)
	}
	want, err := a.VerifyCheckpoint(context.Background(), req, Trust(b), now)
	if err != nil || got != want {
		t.Fatalf("replay differs: %v", err)
	}
	// A retained checkpoint can advance to exactly the collected header.
	tr := Trust(b)
	tr.Checkpoint = got
	_, again, err := c.Collect(context.Background(), req, tr, now)
	if err != nil || again != got {
		t.Fatalf("same-height collection: %v", err)
	}
	// The prepared adapter owns its bytes.
	for i := range data {
		data[i] = 'x'
	}
	if _, err := a.VerifyCheckpoint(context.Background(), req, Trust(b), now); err != nil {
		t.Fatal(err)
	}
}

func TestCollectionFailures(t *testing.T) {
	for _, mode := range []string{"unavailable", "redirect", "oversized", "wrong-chain", "behind", "catching-up", "bad-signature", "missing-validator"} {
		t.Run(mode, func(t *testing.T) {
			c, b, req, now, _ := testCollector(t, "", mode)
			data, checkpoint, err := c.Collect(context.Background(), req, Trust(b), now)
			if err == nil || errors.Is(err, ErrWitnessConflict) || data != nil || checkpoint != (rv.Checkpoint{}) {
				t.Fatalf("invalid witness must fail without alleging authenticated conflict: %v", err)
			}
		})
	}
	for _, mode := range []string{"bad-signature", "wrong-query", "registry-unavailable", "registry-rotated"} {
		t.Run("primary-"+mode, func(t *testing.T) {
			c, b, req, now, _ := testCollector(t, mode, "")
			if _, _, err := c.Collect(context.Background(), req, Trust(b), now); err == nil {
				t.Fatal("accepted invalid primary")
			}
		})
	}
}

func TestWitnessTimeoutAndConcurrentCollection(t *testing.T) {
	c, b, req, now, _ := testCollector(t, "", "timeout")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, _, err := c.Collect(ctx, req, Trust(b), now); err == nil {
		t.Fatal("timed-out witness accepted")
	}
	c, b, req, now, _ = testCollector(t, "", "")
	var group sync.WaitGroup
	for i := 0; i < 4; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, _, err := c.Collect(context.Background(), req, Trust(b), now); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
}

func TestCollectorRechecksTimeAndAdmission(t *testing.T) {
	for _, mode := range []string{"clock-behind", "clock-backwards", "stale-after-io", "admission-expires-after-io", "expired-trust", "request", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			c, b, req, now, calls := testCollector(t, "", "")
			tr := Trust(b)
			ctx := context.Background()
			beforeNetwork := false
			invocations := 0
			c.clock = func() time.Time {
				invocations++
				if mode == "clock-behind" || mode == "clock-backwards" && invocations > 1 {
					return now.Add(-time.Second)
				}
				if invocations > 1 && mode == "stale-after-io" {
					return now.Add(time.Minute)
				}
				if invocations > 1 && mode == "admission-expires-after-io" {
					a := decode[rv.Admission](t, c.admission)
					end, _ := time.Parse(time.RFC3339Nano, a.Body.Expires)
					return end
				}
				return now
			}
			switch mode {
			case "clock-behind":
				beforeNetwork = true
			case "expired-trust":
				tr.TrustPeriod = time.Nanosecond
				beforeNetwork = true
			case "request":
				req.ManifestSHA256 = strings.Repeat("0", 64)
				beforeNetwork = true
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				beforeNetwork = true
			}
			if _, _, err := c.Collect(ctx, req, tr, now); err == nil {
				t.Fatal("unsafe observation accepted")
			}
			if beforeNetwork && calls.Load() != 0 {
				t.Fatal("network used before request/trust validation")
			}
		})
	}
}

func TestSourcesAndTranscriptBindings(t *testing.T) {
	c, b, req, now, _ := testCollector(t, "", "")
	for _, mode := range []string{"pin", "admin", "id", "host", "credentials", "query", "fragment", "http", "port", "path", "no-witness", "too-many", "noncanonical"} {
		t.Run(mode, func(t *testing.T) {
			s := decode[SourceSet](t, c.sourceBytes)
			switch mode {
			case "admin":
				s.Witnesses[0].Administrator = s.Primary.Administrator
			case "id":
				s.Witnesses[0].ID = s.Primary.ID
			case "host":
				s.Witnesses[0].URL = s.Primary.URL
			case "credentials":
				s.Primary.URL = "https://secret@example.org"
			case "query":
				s.Primary.URL = "https://example.org?token=secret"
			case "fragment":
				s.Primary.URL = "https://example.org#x"
			case "http":
				s.Primary.URL = "http://example.org"
			case "port":
				s.Primary.URL = "https://example.org:65536"
			case "path":
				s.Primary.URL = "https://example.org/rpc/../admin"
			case "no-witness":
				s.Witnesses = nil
			case "too-many":
				s.Witnesses = append(s.Witnesses, s.Witnesses[0], s.Witnesses[0], s.Witnesses[0])
			}
			raw := canonical(t, s)
			if mode == "noncanonical" {
				raw = append(raw, ' ')
			}
			pin := rv.Digest(raw)
			if mode == "pin" {
				pin = strings.Repeat("0", 64)
			}
			if _, err := parseSources(raw, pin); err == nil {
				t.Fatal("bad source configuration accepted")
			}
		})
	}
	if _, err := NewCollector(c.manifest, c.admission, b.Policy, 1, c.sourceBytes, c.sourcePin, false); err == nil {
		t.Fatal("HTTP enabled without opt-in")
	}
	data, _, err := c.Collect(context.Background(), req, Trust(b), now)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"missing", "duplicate", "identity", "source-pin", "signature", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			x := decode[Collection](t, data)
			switch mode {
			case "missing":
				x.Witnesses = nil
			case "duplicate":
				x.Witnesses = append(x.Witnesses, x.Witnesses[0])
			case "identity":
				x.Witnesses[0].SourceID = "different"
			case "source-pin":
				x.SourcesSHA256 = strings.Repeat("0", 64)
			case "signature":
				x.Witnesses[0].Chain.Headers[0].Commit = json.RawMessage(`{}`)
			}
			raw := canonical(t, x)
			if mode == "oversized" {
				raw = bytes.Repeat([]byte("x"), MaxCollection+1)
			}
			a, err := NewWitnessed(c.manifest, c.admission, raw, b.Policy, c.sourceBytes, c.sourcePin)
			if err == nil {
				_, err = a.VerifyCheckpoint(context.Background(), req, Trust(b), now)
			}
			if err == nil {
				t.Fatal("invalid transcript accepted")
			}
		})
	}
}

func TestAuthenticatedConflictingWitness(t *testing.T) {
	// Two valid commits for different headers at the same height and signed by
	// the same validator demonstrate equivocation; a corrupt signature does not.
	key := ed25519.GenPrivKey()
	set := types.NewValidatorSet([]*types.Validator{types.NewValidator(key.PubKey(), 10)})
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	makeBlock := func(height int64, tag byte) (cp.Block, cp.Checkpoint) {
		h := &types.Header{Version: cv.Consensus{Block: version.BlockProtocol}, ChainID: "witness-test", Height: height, Time: now.Add(time.Duration(height-4) * time.Second), ValidatorsHash: set.Hash(), NextValidatorsHash: set.Hash(), AppHash: bytes.Repeat([]byte{tag}, 32), ProposerAddress: set.Validators[0].Address}
		id := types.BlockID{Hash: h.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{1}, 32)}}
		v := &types.Vote{ValidatorAddress: key.PubKey().Address(), ValidatorIndex: 0, Height: height, Round: 0, Timestamp: h.Time, Type: ct.PrecommitType, BlockID: id}
		var err error
		v.Signature, err = key.Sign(types.VoteSignBytes(h.ChainID, v.ToProto()))
		if err != nil {
			t.Fatal(err)
		}
		commit := &types.Commit{Height: height, Round: 0, BlockID: id, Signatures: []types.CommitSig{v.CommitSig()}}
		c, err := cmtjson.Marshal(rpc.ResultCommit{SignedHeader: types.SignedHeader{Header: h, Commit: commit}, CanonicalCommit: true})
		if err != nil {
			t.Fatal(err)
		}
		validators, err := cmtjson.Marshal(rpc.ResultValidators{BlockHeight: height, Validators: set.Validators, Count: 1, Total: 1})
		if err != nil {
			t.Fatal(err)
		}
		return cp.Block{Commit: c, Validators: validators}, cp.Checkpoint{Height: uint64(height), Hash: hex.EncodeToString(h.Hash()), Time: h.Time}
	}
	anchor, pin := makeBlock(1, 1)
	primary, want := makeBlock(3, 2)
	fork, _ := makeBlock(3, 3)
	bounds := cp.Bounds{TrustPeriod: time.Hour, MaxAge: time.Minute, MaxClockDrift: time.Second}
	if _, err := cp.VerifyHeaderChain(context.Background(), cp.HeaderChain{Anchor: anchor, Headers: []cp.Block{primary}}, "witness-test", pin, bounds, now); err != nil {
		t.Fatal("primary not authentic", err)
	}
	checkpoint := rv.Checkpoint{Height: int64(want.Height), Hash: want.Hash, Time: want.Time.Format(time.RFC3339Nano)}
	err := verifyWitnesses(context.Background(), []Witness{{SourceID: "observer", Chain: cp.HeaderChain{Anchor: anchor, Headers: []cp.Block{fork}}}}, "witness-test", pin, bounds, now, checkpoint)
	var conflict *WitnessConflictError
	if !errors.Is(err, ErrWitnessConflict) || !errors.As(err, &conflict) || conflict.Primary.Hash == conflict.Witness.Hash || conflict.Primary.Height != conflict.Witness.Height {
		t.Fatalf("signed fork not detected: %v", err)
	}
	otherHeight, _ := makeBlock(4, 2)
	err = verifyWitnesses(context.Background(), []Witness{{SourceID: "observer", Chain: cp.HeaderChain{Anchor: anchor, Headers: []cp.Block{otherHeight}}}}, "witness-test", pin, bounds, now, checkpoint)
	if err == nil || errors.Is(err, ErrWitnessConflict) {
		t.Fatalf("different signed height is a failed request, not equivocation: %v", err)
	}
}
