package submission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	auth "cosmossdk.io/api/cosmos/auth/v1beta1"
	key "cosmossdk.io/api/cosmos/crypto/secp256k1"
	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/known/anypb"
)

func expirationFixture(t *testing.T, mutate func(*auth.BaseAccount)) *outboxFixture {
	return newOutboxStateFixture(t, 0, func(p Profile, r Request) []byte {
		a := &auth.BaseAccount{Address: p.Wallet, AccountNumber: p.AccountNumber, Sequence: r.AccountSequence, PubKey: &anypb.Any{TypeUrl: ethKeyType, Value: marshal(&key.PubKey{Key: p.PublicKey})}}
		if mutate != nil {
			mutate(a)
		}
		body := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), marshal(a))
		return marshal(&anypb.Any{TypeUrl: "/ethermint.types.v1.EthAccount", Value: body})
	})
}

type expirationFixtureSource struct {
	*fixtureSource
	height uint64
	known  bool
	change func(*CurrentEvidence)
	after  func()
}

func (s *expirationFixtureSource) Lookup(ctx context.Context, p Profile, a cp.Checkpoint, hash string) (*Inclusion, error) {
	if !s.known {
		return nil, fmt.Errorf("transaction index unavailable")
	}
	return s.fixtureSource.Lookup(ctx, p, a, hash)
}
func (s *expirationFixtureSource) Account(_ context.Context, _ Profile, anchor cp.Checkpoint) (CurrentEvidence, error) {
	h := cp.HeaderChain{Anchor: s.f.blocks[anchor.Height], Headers: []cp.Block{s.f.blocks[s.height]}}
	var q rpc.ResultABCIQuery
	if err := cmtjson.Unmarshal(s.f.accountQuery, &q); err != nil {
		return CurrentEvidence{}, err
	}
	q.Response.Height = int64(s.height) - 1
	raw, _ := cmtjson.Marshal(q)
	e := CurrentEvidence{Primary: cp.Evidence{Anchor: h.Anchor, Headers: h.Headers, Query: raw}, Witnesses: []cp.HeaderChain{h}}
	if s.change != nil {
		s.change(&e)
	}
	if s.after != nil {
		s.after()
	}
	return e, nil
}
func expirationStage(t *testing.T, f *outboxFixture, s *Store, src Source, phase string) {
	t.Helper()
	ctx := context.Background()
	if _, err := s.Prepare(ctx, f.rawRequest, rv.Digest(f.rawRequest), f.files, src); err != nil {
		t.Fatal(err)
	}
	if phase == "prepared" {
		return
	}
	if err := s.ImportSigned(ctx, f.signed, f.files, src); err != nil {
		t.Fatal(err)
	}
	if phase == "broadcast" {
		if err := s.Broadcast(ctx, f.files, src, false); err != nil {
			t.Fatal(err)
		}
	}
	if phase == "handoff" {
		if _, err := s.Handoff(ctx, rv.Digest(f.rawRequest), f.files, src); err != nil {
			t.Fatal(err)
		}
	}
}
func TestExpirationRetainsEveryPendingPhase(t *testing.T) {
	for _, phase := range []string{"prepared", "signed", "handoff", "broadcast"} {
		t.Run(phase, func(t *testing.T) {
			f := expirationFixture(t, nil)
			path, base := f.initialize()
			src := &expirationFixtureSource{fixtureSource: base, height: 14}
			s := f.open(path)
			pin := rv.Digest(f.rawRequest)
			expirationStage(t, f, s, src, phase)
			before := src.broadcasts
			r, err := s.ResolveExpired(context.Background(), pin, src)
			if err != nil || r.Phase != "expired" || r.Receipt != nil || r.Expiration == nil || r.Expiration.PriorPhase != phase || src.broadcasts != before {
				t.Fatal("expiration failed", err)
			}
			s.Close()
			s = f.open(path)
			state, _ := s.Status()
			if state.Pending != nil || len(state.History) != 1 {
				t.Fatal("expired job still pending")
			}
			again, err := s.ResolveExpired(context.Background(), pin, nil)
			if err != nil || !bytes.Equal(canonical(t, r), canonical(t, again)) {
				t.Fatal("expiration retry changed record", err)
			}
			if _, err = s.Prepare(context.Background(), f.rawRequest, pin, f.files, src); err == nil {
				t.Fatal("resubmitted expired manifest")
			}
			if _, err = s.Reconcile(context.Background(), src); err == nil {
				t.Fatal("expiration returned a successful execution receipt")
			}
			p := serviceProgress("worker", pin, state)
			if p.Phase != "expired" || p.ProposalID != 0 || p.ExecutionCode != 0 {
				t.Fatal("expiration reported as execution")
			}
		})
	}
}
func TestExpirationRejectsUnprovenOutcomes(t *testing.T) {
	for _, mode := range []string{"not-yet", "timeout-state", "advanced-sequence", "lower-sequence", "wrong-number", "wrong-wallet", "wrong-key", "missing-witness", "witness-disagrees", "forged-query", "stale-after-io", "cancel-after-io", "wrong-request", "nil-source"} {
		t.Run(mode, func(t *testing.T) {
			f := expirationFixture(t, func(a *auth.BaseAccount) {
				switch mode {
				case "advanced-sequence":
					a.Sequence++
				case "lower-sequence":
					a.Sequence--
				case "wrong-number":
					a.AccountNumber++
				case "wrong-wallet":
					a.Address = "up1wrong"
				case "wrong-key":
					a.PubKey.Value = marshal(&key.PubKey{Key: bytes.Repeat([]byte{7}, 33)})
				}
			})
			path, base := f.initialize()
			src := &expirationFixtureSource{fixtureSource: base, height: 14}
			s := f.open(path)
			expirationStage(t, f, s, src, "broadcast")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			pin := rv.Digest(f.rawRequest)
			var live ExpirationSource = src
			switch mode {
			case "not-yet":
				src.height = 12
			case "timeout-state":
				src.height = 13
			case "missing-witness":
				src.change = func(e *CurrentEvidence) { e.Witnesses = nil }
			case "witness-disagrees":
				src.change = func(e *CurrentEvidence) { e.Witnesses[0].Headers = []cp.Block{f.blocks[13]} }
			case "forged-query":
				src.change = func(e *CurrentEvidence) {
					var q rpc.ResultABCIQuery
					_ = cmtjson.Unmarshal(e.Primary.Query, &q)
					q.Response.Value[0] ^= 1
					e.Primary.Query, _ = cmtjson.Marshal(q)
				}
			case "stale-after-io":
				src.after = func() { s.clock = func() time.Time { return f.now.Add(2 * time.Minute) } }
			case "cancel-after-io":
				src.after = cancel
			case "wrong-request":
				pin = strings.Repeat("a", 64)
			case "nil-source":
				live = nil
			}
			before, _ := os.ReadFile(filepath.Join(path, "state.json"))
			_, err := s.ResolveExpired(ctx, pin, live)
			if err == nil {
				t.Fatal("unproven expiry accepted")
			}
			after, _ := os.ReadFile(filepath.Join(path, "state.json"))
			if !bytes.Equal(before, after) || src.broadcasts != 1 {
				t.Fatal("failed expiry changed outbox or sent")
			}
		})
	}
}
func TestExpirationPrefersCommittedReceipt(t *testing.T) {
	f := expirationFixture(t, nil)
	path, base := f.initialize()
	src := &expirationFixtureSource{fixtureSource: base, height: 14, known: true}
	s := f.open(path)
	expirationStage(t, f, s, src, "broadcast")
	r, err := s.ResolveExpired(context.Background(), rv.Digest(f.rawRequest), src)
	if err != nil || r.Phase != "confirmed" || r.Receipt == nil || r.Expiration != nil || src.broadcasts != 1 {
		t.Fatal("lost committed outcome", err)
	}
}

func TestExpiredServicesNeverSignOrSendAgain(t *testing.T) {
	f := expirationFixture(t, nil)
	path, base := f.initialize()
	src := &expirationFixtureSource{fixtureSource: base, height: 14}
	s := f.open(path)
	expirationStage(t, f, s, src, "signed")
	pin := rv.Digest(f.rawRequest)
	if _, err := s.ResolveExpired(context.Background(), pin, src); err != nil {
		t.Fatal(err)
	}
	box := testMailbox(t, filepath.Join(filepath.Dir(path), "mailbox"))
	if err := box.PublishRequest(rv.Digest(f.rawProfile), f.rawRequest, pin); err != nil {
		t.Fatal(err)
	}
	backend := &testSigner{signed: f.signed}
	p, err := WorkerStep(context.Background(), s, box, f.rawRequest, pin, nil, nil, true)
	if err != nil || p.Phase != "expired" {
		t.Fatal("worker retried expired job", err)
	}
	p, err = SignerStep(context.Background(), s, box, pin, nil, nil, backend)
	if err != nil || p.Phase != "expired" || backend.calls != 0 || src.broadcasts != 0 {
		t.Fatal("signer retried expired job", err)
	}
}

func TestExpirationAccountDecoder(t *testing.T) {
	f := expirationFixture(t, func(a *auth.BaseAccount) { a.PubKey = nil })
	path, base := f.initialize()
	src := &expirationFixtureSource{fixtureSource: base, height: 14}
	s := f.open(path)
	expirationStage(t, f, s, src, "prepared")
	if _, err := s.ResolveExpired(context.Background(), rv.Digest(f.rawRequest), src); err != nil {
		t.Fatal("unused account without an installed key", err)
	}
	a := &auth.BaseAccount{Address: f.profile.Wallet}
	valid := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), marshal(a))
	if decoded, err := expirationAccount(marshal(&anypb.Any{TypeUrl: "/cosmos.auth.v1beta1.BaseAccount", Value: marshal(a)})); err != nil || decoded.Address != a.Address {
		t.Fatal("SDK base account rejected", err)
	}
	for _, body := range [][]byte{nil, {0xff}, append(bytes.Clone(valid), valid...), protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1), protowire.AppendBytes(protowire.AppendTag(bytes.Clone(valid), 3, protowire.BytesType), nil)} {
		if _, err := expirationAccount(marshal(&anypb.Any{TypeUrl: "/ethermint.types.v1.EthAccount", Value: body})); err == nil {
			t.Fatal("malformed account wrapper accepted")
		}
	}
	if _, err := expirationAccount(marshal(&anypb.Any{TypeUrl: "/cosmos.auth.v1beta1.ModuleAccount", Value: valid})); err == nil {
		t.Fatal("module account accepted as submission wallet")
	}
}
func TestExpirationReopenRejectsModifiedEvidence(t *testing.T) {
	f := expirationFixture(t, nil)
	path, base := f.initialize()
	src := &expirationFixtureSource{fixtureSource: base, height: 14}
	s := f.open(path)
	expirationStage(t, f, s, src, "signed")
	if _, err := s.ResolveExpired(context.Background(), rv.Digest(f.rawRequest), src); err != nil {
		t.Fatal(err)
	}
	original := cloneState(s.state)
	s.Close()
	for _, mode := range []string{"proof", "sequence", "timeout", "checkpoint", "phase", "request", "receipt"} {
		t.Run(mode, func(t *testing.T) {
			state := cloneState(original)
			r := &state.History[0]
			switch mode {
			case "proof":
				r.Expiration.Evidence = []byte("{}\n")
			case "sequence":
				r.Expiration.AccountSequence++
			case "timeout":
				r.Expiration.TimeoutHeight--
			case "checkpoint":
				r.Expiration.Checkpoint.Hash = strings.Repeat("a", 64)
			case "phase":
				r.Expiration.PriorPhase = "broadcast"
			case "request":
				r.Expiration.RequestSHA256 = strings.Repeat("a", 64)
			case "receipt":
				r.Receipt = &Receipt{}
			}
			if err := os.WriteFile(filepath.Join(path, "state.json"), canonical(t, envelope{state, rv.Digest(canonical(t, state))}), 0600); err != nil {
				t.Fatal(err)
			}
			if opened, err := Open(path, f.rawProfile, rv.Digest(f.rawProfile)); err == nil {
				opened.Close()
				t.Fatal("modified expiration reopened")
			}
		})
	}
}
func TestExpirationProcessDeath(t *testing.T) {
	for _, phase := range []string{"prepared", "signed", "handoff", "broadcast"} {
		for _, point := range []string{"before-expiration", "before-rename", "after-rename", "after-sync", "expiration-durable"} {
			t.Run(phase+"/"+point, func(t *testing.T) {
				f := expirationFixture(t, nil)
				path, base := f.initialize()
				cmd := exec.Command(os.Args[0], "-test.run=^TestExpirationCrashChild$")
				cmd.Env = []string{"PATH=/usr/bin:/bin", "EXPIRATION_CRASH_PATH=" + path, "EXPIRATION_CRASH_PHASE=" + phase, "EXPIRATION_CRASH_POINT=" + point}
				out, err := cmd.CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 72 {
					t.Fatalf("missed crash point: %v %s", err, out)
				}
				s := f.open(path)
				src := &expirationFixtureSource{fixtureSource: base, height: 14}
				r, err := s.ResolveExpired(context.Background(), rv.Digest(f.rawRequest), src)
				if err != nil || r.Phase != "expired" || src.broadcasts != 0 {
					t.Fatal("unsafe crash recovery", err)
				}
				state, _ := s.Status()
				if state.Pending != nil || len(state.History) != 1 {
					t.Fatal("duplicate expiration")
				}
				s.Close()
				f.open(path)
			})
		}
	}
}
func TestExpirationCrashChild(t *testing.T) {
	path := os.Getenv("EXPIRATION_CRASH_PATH")
	if path == "" {
		t.Skip("process death helper")
	}
	f := expirationFixture(t, nil)
	s := f.open(path)
	src := &expirationFixtureSource{fixtureSource: &fixtureSource{f: f, accepted: filepath.Join(filepath.Dir(path), "accepted-transaction")}, height: 14}
	expirationStage(t, f, s, src, os.Getenv("EXPIRATION_CRASH_PHASE"))
	s.step = func(label string) {
		if label == os.Getenv("EXPIRATION_CRASH_POINT") {
			os.Exit(72)
		}
	}
	if _, err := s.ResolveExpired(context.Background(), rv.Digest(f.rawRequest), src); err != nil {
		t.Fatal(err)
	}
}
