package submission

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	auth "cosmossdk.io/api/cosmos/auth/v1beta1"
	key "cosmossdk.io/api/cosmos/crypto/secp256k1"
	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"github.com/cosmos/btcutil/bech32"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// ExpirationSource supplies untrusted account membership evidence. A missing
// transaction from an RPC index is never evidence of non-execution.
type ExpirationSource interface {
	Source
	Account(context.Context, Profile, cp.Checkpoint) (CurrentEvidence, error)
}

type ExpirationReceipt struct {
	Schema          string        `json:"schema"`
	RequestSHA256   string        `json:"request_sha256"`
	ManifestSHA256  string        `json:"manifest_sha256"`
	TxSHA256        string        `json:"tx_sha256"`
	PriorPhase      string        `json:"prior_phase"`
	TimeoutHeight   uint64        `json:"timeout_height"`
	AccountSequence uint64        `json:"account_sequence"`
	Anchor          cp.Checkpoint `json:"anchor"`
	Checkpoint      cp.Checkpoint `json:"checkpoint"`
	ObservedAt      time.Time     `json:"observed_at"`
	Evidence        []byte        `json:"evidence"`
}

func accountStoreKey(p Profile) ([]byte, error) {
	if err := walletKey(p.Wallet, p.PublicKey); err != nil {
		return nil, err
	}
	_, bits, err := bech32.Decode(p.Wallet, 90)
	if err != nil {
		return nil, err
	}
	address, err := bech32.ConvertBits(bits, 5, 8, false)
	if err != nil {
		return nil, err
	}
	// The pinned SDK stores accounts under acc / (0x01 || address).
	return append([]byte{1}, address...), nil
}

// Accept only the SDK BaseAccount and the pinned chain's EthAccount wrapper.
// Genesis accounts can use BaseAccount directly. EthAccount field 1 is the
// BaseAccount; field 2 is its code hash. Module and vesting accounts are refused.
func expirationAccount(raw []byte) (*auth.BaseAccount, error) {
	var wrapped anypb.Any
	if proto.Unmarshal(raw, &wrapped) != nil || len(wrapped.ProtoReflect().GetUnknown()) != 0 || (wrapped.TypeUrl != "/ethermint.types.v1.EthAccount" && wrapped.TypeUrl != "/cosmos.auth.v1beta1.BaseAccount") {
		return nil, fmt.Errorf("unsupported expiration account type")
	}
	var base []byte
	if wrapped.TypeUrl == "/cosmos.auth.v1beta1.BaseAccount" {
		base = wrapped.Value
	} else {
		seen := map[protowire.Number]bool{}
		for b := wrapped.Value; len(b) > 0; {
			n, kind, used := protowire.ConsumeTag(b)
			if used < 0 || kind != protowire.BytesType || (n != 1 && n != 2) || seen[n] {
				return nil, fmt.Errorf("invalid expiration account wrapper")
			}
			seen[n] = true
			b = b[used:]
			v, size := protowire.ConsumeBytes(b)
			if size < 0 {
				return nil, fmt.Errorf("truncated expiration account")
			}
			b = b[size:]
			if n == 1 {
				base = v
			}
		}
	}
	var a auth.BaseAccount
	if len(base) == 0 || proto.Unmarshal(base, &a) != nil || len(a.ProtoReflect().GetUnknown()) != 0 {
		return nil, fmt.Errorf("invalid expiration base account")
	}
	return &a, nil
}

func verifyExpiration(ctx context.Context, p Profile, r Request, anchor cp.Checkpoint, e CurrentEvidence, now time.Time) (cp.Checkpoint, error) {
	a, next, err := verifyAccount(ctx, p, anchor, e, now)
	if err != nil {
		return next, err
	}
	// Header H authenticates application state H-1.
	if r.TimeoutHeight == 0 || next.Height < 2 || next.Height-1 <= r.TimeoutHeight {
		return next, fmt.Errorf("committed account state has not passed transaction timeout")
	}
	if a.Sequence != r.AccountSequence {
		return next, fmt.Errorf("account sequence changed; submission outcome remains unresolved")
	}
	return next, nil
}

func verifyAccount(ctx context.Context, p Profile, anchor cp.Checkpoint, e CurrentEvidence, now time.Time) (*auth.BaseAccount, cp.Checkpoint, error) {
	b, _ := rp.ParseBootstrap(p.Bootstrap)
	storeKey, err := accountStoreKey(p)
	if err != nil {
		return nil, cp.Checkpoint{}, err
	}
	raw, err := json.Marshal(e.Primary)
	if err != nil {
		return nil, cp.Checkpoint{}, err
	}
	value, next, err := cp.VerifyMembership(ctx, raw, b.ChainID, anchor, p.Bounds, now, "acc", storeKey)
	if err != nil {
		return nil, next, err
	}
	if err = verifyWitnesses(ctx, p, anchor, e.Witnesses, next, now); err != nil {
		return nil, next, err
	}
	a, err := expirationAccount(value)
	if err != nil {
		return nil, next, err
	}
	if a.Address != p.Wallet || a.AccountNumber != p.AccountNumber {
		return nil, next, fmt.Errorf("account identity differs")
	}
	if a.PubKey != nil {
		var k key.PubKey
		if a.PubKey.TypeUrl != ethKeyType || len(a.PubKey.ProtoReflect().GetUnknown()) != 0 || proto.Unmarshal(a.PubKey.Value, &k) != nil || len(k.ProtoReflect().GetUnknown()) != 0 || !bytes.Equal(k.Key, p.PublicKey) {
			return nil, next, fmt.Errorf("account key differs")
		}
	}
	return a, next, nil
}

// ResolveExpired retains a terminal non-success record only after proving that
// the exact nonce remains unused after timeout. It neither signs nor broadcasts
// a replacement. A committed receipt takes precedence over expiration.
func (s *Store) ResolveExpired(ctx context.Context, pin string, src ExpirationSource) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.enter()
	if err != nil {
		return Record{}, err
	}
	defer release()
	if err := s.observationEnabled(); err != nil {
		return Record{}, err
	}
	if !digest(pin) {
		return Record{}, fmt.Errorf("exact selected request fingerprint required")
	}
	history, err := s.completeHistory()
	if err != nil {
		return Record{}, err
	}
	for _, r := range history {
		if r.RequestSHA256 == pin {
			return cloneRecord(r), nil
		}
	}
	p := s.state.Pending
	if p == nil || p.RequestSHA256 != pin {
		return Record{}, fmt.Errorf("no matching pending submission")
	}
	if !sourcePresent(src) {
		return Record{}, fmt.Errorf("authenticated expiration source required")
	}
	if p.Phase == "broadcast" || p.Phase == "handoff" {
		if _, err := s.reconcile(ctx, src); err == nil {
			return cloneRecord(s.state.History[len(s.state.History)-1]), nil
		}
		if s.poisoned {
			return Record{}, fmt.Errorf("receipt persistence uncertain; reopen required")
		}
	}
	var req Request
	if err := exact(p.Request, MaxDocument, &req); err != nil {
		return Record{}, err
	}
	anchor := s.state.Checkpoint
	e, err := src.Account(ctx, s.profile, anchor)
	if err != nil {
		return Record{}, err
	}
	now := s.clock().UTC()
	if now.Before(s.state.ObservedAt) {
		return Record{}, fmt.Errorf("outbox clock moved backward")
	}
	checkpoint, err := verifyExpiration(ctx, s.profile, req, anchor, e, now)
	if err != nil {
		return Record{}, err
	}
	if err = ctx.Err(); err != nil {
		return Record{}, err
	}
	raw, err := rv.Canonical(e)
	if err != nil || len(raw) > MaxDocument {
		return Record{}, fmt.Errorf("expiration evidence exceeds limit")
	}
	next := cloneState(s.state)
	done := *next.Pending
	done.Expiration = &ExpirationReceipt{Schema: "upside-submission-expiration/1", RequestSHA256: pin, ManifestSHA256: rv.Digest(req.Manifest), TxSHA256: p.TxSHA256, PriorPhase: p.Phase, TimeoutHeight: req.TimeoutHeight, AccountSequence: req.AccountSequence, Anchor: anchor, Checkpoint: checkpoint, ObservedAt: now, Evidence: raw}
	done.Phase = "expired"
	next.History = append(next.History, done)
	next.Pending = nil
	next.Checkpoint = checkpoint
	next.ObservedAt = now
	s.at("before-expiration")
	if err = s.save(next); err != nil {
		return Record{}, err
	}
	s.at("expiration-durable")
	return cloneRecord(done), nil
}

func cloneRecord(r Record) Record { return cloneState(State{History: []Record{r}}).History[0] }

func (s *Store) validateExpiration(r Record, req Request) error {
	e := r.Expiration
	if e == nil || r.Receipt != nil || e.Schema != "upside-submission-expiration/1" || e.RequestSHA256 != r.RequestSHA256 || e.ManifestSHA256 != rv.Digest(req.Manifest) || e.TxSHA256 != r.TxSHA256 || e.TimeoutHeight != req.TimeoutHeight || e.AccountSequence != req.AccountSequence || e.ObservedAt.Before(r.PreparedAt) || e.ObservedAt.After(s.state.ObservedAt) || e.Anchor.Height < s.profile.Checkpoint.Height || e.Anchor.Time.Before(s.profile.Checkpoint.Time) || e.Checkpoint.Height > s.state.Checkpoint.Height || e.Checkpoint.Time.After(s.state.Checkpoint.Time) {
		return fmt.Errorf("retained expiration identity or checkpoint changed")
	}
	prior := r
	prior.Phase = e.PriorPhase
	prior.Expiration = nil
	if err := validatePendingRecord(prior); err != nil {
		return err
	}
	var evidence CurrentEvidence
	if err := exact(e.Evidence, MaxDocument, &evidence); err != nil {
		return err
	}
	got, err := verifyExpiration(context.Background(), s.profile, req, e.Anchor, evidence, e.ObservedAt)
	if err != nil || got != e.Checkpoint {
		return fmt.Errorf("retained expiration does not match authenticated account state: %v", err)
	}
	return nil
}
