// Package cometproof verifies a current component-policy record against a
// separately authenticated CometBFT checkpoint. RPC responses supply evidence,
// never trust. Witness discovery and expired-checkpoint recovery are not provided.
package cometproof

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"time"

	status "github.com/Upside-Foundation/release-tools/releasestatus"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/light"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
	ics23 "github.com/cosmos/ics23/go"
)

const MaxEvidence = 1 << 20

var ErrProof = errors.New("current component policy is not authenticated")

type Checkpoint struct {
	Height uint64    `json:"height"`
	Hash   string    `json:"hash"`
	Time   time.Time `json:"time"`
}
type Block struct {
	Commit     json.RawMessage `json:"commit"`
	Validators json.RawMessage `json:"validators"`
}

// HeaderChain contains untrusted consensus evidence, without application state.
type HeaderChain struct {
	Anchor  Block   `json:"anchor"`
	Headers []Block `json:"headers"`
}
type Evidence struct {
	Anchor  Block           `json:"anchor"`
	Headers []Block         `json:"headers"`
	Query   json.RawMessage `json:"query"`
}
type Bounds struct {
	TrustPeriod   time.Duration
	MaxAge        time.Duration
	MaxClockDrift time.Duration
}
type Observation struct {
	Envelope   status.Envelope
	Checkpoint Checkpoint
}

func block(b Block, chainID string) (*types.LightBlock, error) {
	var commit rpc.ResultCommit
	var validators rpc.ResultValidators
	if err := cmtjson.Unmarshal(b.Commit, &commit); err != nil {
		return nil, ErrProof
	}
	if err := cmtjson.Unmarshal(b.Validators, &validators); err != nil {
		return nil, ErrProof
	}
	if commit.SignedHeader.Header == nil || commit.SignedHeader.Commit == nil || validators.Count < 1 || validators.Count > 1000 || validators.Total != validators.Count || len(validators.Validators) != validators.Count || validators.BlockHeight != commit.Height {
		return nil, ErrProof
	}
	seen := map[string]bool{}
	var power int64
	for _, v := range validators.Validators {
		if v == nil || v.ValidateBasic() != nil || v.VotingPower <= 0 || v.VotingPower > types.MaxTotalVotingPower-power || !bytes.Equal(v.Address, v.PubKey.Address()) || seen[string(v.Address)] {
			return nil, ErrProof
		}
		seen[string(v.Address)] = true
		power += v.VotingPower
	}
	result := &types.LightBlock{SignedHeader: &commit.SignedHeader, ValidatorSet: types.NewValidatorSet(validators.Validators)}
	if result.ValidateBasic(chainID) != nil {
		return nil, ErrProof
	}
	return result, nil
}
func validCheckpoint(c Checkpoint) bool {
	hash, err := hex.DecodeString(c.Hash)
	return c.Height > 0 && c.Height <= math.MaxInt64 && err == nil && len(hash) == 32 && hex.EncodeToString(hash) == c.Hash && !c.Time.IsZero() && c.Time.Location() == time.UTC
}
func (b Bounds) Validate() error {
	if b.MaxAge <= 0 || b.TrustPeriod < b.MaxAge || b.TrustPeriod > 365*24*time.Hour || b.MaxClockDrift < 0 || b.MaxClockDrift > 5*time.Minute {
		return ErrProof
	}
	return nil
}
func Verify(ctx context.Context, data []byte, authority status.Authority, pin Checkpoint, bounds Bounds, now time.Time) (Observation, error) {
	if err := ctx.Err(); err != nil {
		return Observation{}, err
	}
	if authority.Validate() != nil {
		return Observation{}, ErrProof
	}
	value, checkpoint, err := VerifyMembership(ctx, data, authority.Scope.ChainID, pin, bounds, now, status.StoreName, []byte{status.CurrentKey})
	if err != nil {
		return Observation{}, err
	}
	envelope, err := status.Verify(value, authority)
	if err != nil {
		return Observation{}, fmt.Errorf("%w: collective policy approval", ErrProof)
	}
	return Observation{Envelope: envelope, Checkpoint: checkpoint}, nil
}

// VerifyAnchor authenticates the complete validator set and commit against an
// independently enrolled block hash. It cannot establish the origin of that pin.
func VerifyAnchor(ctx context.Context, data Block, chainID string, pin Checkpoint, bounds Bounds, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if chainID == "" || len(chainID) > 50 || !validCheckpoint(pin) || bounds.Validate() != nil || now.IsZero() || !now.Before(pin.Time.Add(bounds.TrustPeriod)) || pin.Time.After(now.Add(bounds.MaxClockDrift)) || len(data.Commit)+len(data.Validators) > MaxEvidence {
		return ErrProof
	}
	anchor, err := block(data, chainID)
	if err != nil {
		return err
	}
	if uint64(anchor.Height) != pin.Height || hex.EncodeToString(anchor.Hash()) != pin.Hash || !anchor.Time.Equal(pin.Time) {
		return fmt.Errorf("%w: anchor mismatch", ErrProof)
	}
	if anchor.ValidatorSet.VerifyCommitLight(chainID, anchor.Commit.BlockID, anchor.Height, anchor.Commit) != nil {
		return ErrProof
	}
	return nil
}

// VerifyMembership authenticates bytes at an exact store/key under a fresh
// consensus header. Callers must separately validate those bytes' semantics.
// The store/key, checkpoint and bounds come from the application, never evidence.
func VerifyMembership(ctx context.Context, data []byte, chainID string, pin Checkpoint, bounds Bounds, now time.Time, store string, key []byte) ([]byte, Checkpoint, error) {
	return verifyStoreProof(ctx, data, chainID, pin, bounds, now, store, key, nil)
}

// VerifyPredecessor authenticates the immediate predecessor of an absent key.
// Both keys are supplied by the application. The ICS23 non-membership proof
// proves adjacency, not merely membership somewhere before the boundary.
func VerifyPredecessor(ctx context.Context, data []byte, chainID string, pin Checkpoint, bounds Bounds, now time.Time, store string, boundary, predecessor []byte) ([]byte, Checkpoint, error) {
	if len(predecessor) == 0 || len(predecessor) > 1024 || bytes.Compare(predecessor, boundary) >= 0 {
		return nil, Checkpoint{}, ErrProof
	}
	return verifyStoreProof(ctx, data, chainID, pin, bounds, now, store, boundary, predecessor)
}

func verifyStoreProof(ctx context.Context, data []byte, chainID string, pin Checkpoint, bounds Bounds, now time.Time, store string, key, predecessor []byte) ([]byte, Checkpoint, error) {
	fail := func(err error) ([]byte, Checkpoint, error) { return nil, Checkpoint{}, err }
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if len(data) == 0 || len(data) > MaxEvidence || len(store) == 0 || len(store) > 128 || len(key) == 0 || len(key) > 1024 {
		return fail(ErrProof)
	}
	var evidence Evidence
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&evidence) != nil || d.Decode(new(any)) != io.EOF || len(evidence.Headers) == 0 || len(evidence.Headers) > 32 {
		return fail(ErrProof)
	}
	canonical, err := json.Marshal(evidence)
	if err != nil || !bytes.Equal(canonical, data) {
		return fail(ErrProof)
	}
	final, err := verifyHeaders(ctx, HeaderChain{Anchor: evidence.Anchor, Headers: evidence.Headers}, chainID, pin, bounds, now)
	if err != nil {
		return fail(err)
	}
	var query rpc.ResultABCIQuery
	if cmtjson.Unmarshal(evidence.Query, &query) != nil {
		return fail(ErrProof)
	}
	q := query.Response
	if q.Code != 0 || q.Height != final.Height-1 || !bytes.Equal(q.Key, key) || len(q.Value) > status.MaxDocument || q.ProofOps == nil || len(q.ProofOps.Ops) != 2 {
		return fail(ErrProof)
	}
	leaf, outer := q.ProofOps.Ops[0], q.ProofOps.Ops[1]
	if leaf.Type != "ics23:iavl" || outer.Type != "ics23:simple" || !bytes.Equal(leaf.Key, key) || !bytes.Equal(outer.Key, []byte(store)) {
		return fail(ErrProof)
	}
	var valueProof, storeProof ics23.CommitmentProof
	if valueProof.Unmarshal(leaf.Data) != nil || storeProof.Unmarshal(outer.Data) != nil {
		return fail(ErrProof)
	}
	root, err := valueProof.Calculate()
	if err != nil || !ics23.VerifyMembership(ics23.TendermintSpec, ics23.CommitmentRoot(final.AppHash), &storeProof, []byte(store), root) {
		return fail(ErrProof)
	}
	value := q.Value
	if predecessor == nil {
		if len(value) == 0 || !ics23.VerifyMembership(ics23.IavlSpec, root, &valueProof, key, value) {
			return fail(ErrProof)
		}
	} else {
		absence := valueProof.GetNonexist()
		if len(value) != 0 || absence == nil || absence.Left == nil || !bytes.Equal(absence.Left.Key, predecessor) ||
			len(absence.Left.Value) == 0 || len(absence.Left.Value) > status.MaxDocument || !ics23.VerifyNonMembership(ics23.IavlSpec, root, &valueProof, key) {
			return fail(ErrProof)
		}
		value = absence.Left.Value
	}
	return bytes.Clone(value), Checkpoint{uint64(final.Height), hex.EncodeToString(final.Hash()), final.Time.UTC()}, nil
}

// VerifyHeaderChain authenticates a fresh checkpoint using the same consensus
// rules as application proofs. Matching an ordinary RPC hash is insufficient.
func VerifyHeaderChain(ctx context.Context, chain HeaderChain, chainID string, pin Checkpoint, bounds Bounds, now time.Time) (Checkpoint, error) {
	final, err := verifyHeaders(ctx, chain, chainID, pin, bounds, now)
	if err != nil {
		return Checkpoint{}, err
	}
	return Checkpoint{Height: uint64(final.Height), Hash: hex.EncodeToString(final.Hash()), Time: final.Time.UTC()}, nil
}

func verifyHeaders(ctx context.Context, chain HeaderChain, chainID string, pin Checkpoint, bounds Bounds, now time.Time) (*types.LightBlock, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(chain.Headers) == 0 || len(chain.Headers) > 32 {
		return nil, ErrProof
	}
	size := len(chain.Anchor.Commit) + len(chain.Anchor.Validators)
	for _, b := range chain.Headers {
		if len(b.Commit) > MaxEvidence || len(b.Validators) > MaxEvidence {
			return nil, ErrProof
		}
		size += len(b.Commit) + len(b.Validators)
		if size > MaxEvidence {
			return nil, ErrProof
		}
	}
	if err := VerifyAnchor(ctx, chain.Anchor, chainID, pin, bounds, now); err != nil {
		return nil, err
	}
	final, _ := block(chain.Anchor, chainID)
	for i, b := range chain.Headers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		next, err := block(b, chainID)
		if err != nil {
			return nil, err
		}
		if next.Height == final.Height {
			if i != 0 || len(chain.Headers) != 1 || !bytes.Equal(next.Hash(), final.Hash()) {
				return nil, ErrProof
			}
			if next.ValidatorSet.VerifyCommitLight(chainID, next.Commit.BlockID, next.Height, next.Commit) != nil {
				return nil, ErrProof
			}
		} else if err := light.Verify(final.SignedHeader, final.ValidatorSet, next.SignedHeader, next.ValidatorSet, bounds.TrustPeriod, now, bounds.MaxClockDrift, light.DefaultTrustLevel); err != nil {
			return nil, fmt.Errorf("%w: header transition", ErrProof)
		}
		final = next
	}
	if !now.Before(final.Time.Add(bounds.MaxAge)) || final.Time.After(now.Add(bounds.MaxClockDrift)) {
		return nil, fmt.Errorf("%w: stale header", ErrProof)
	}
	return final, nil
}
