package releaseverify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	pp "github.com/Upside-Foundation/release-tools/releasestatus/policyproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
)

const PolicyReviewStateSchema = "upside-policy-review-state/1"
const MaxPolicyReviewState = 24 << 20

// PolicyReviewState is a public snapshot of retained authority, not an approval
// or a new trust root. Its fingerprint must come directly from the operator's
// authenticated client. A hash supplied by the proposal author is insufficient.
type PolicyReviewState struct {
	Schema      string         `json:"schema"`
	Bootstrap   []byte         `json:"bootstrap"`
	InitialRoot []byte         `json:"initial_root"`
	Adoption    PolicyAdoption `json:"adoption"`
	Checkpoint  Checkpoint     `json:"checkpoint"`
	ObservedAt  string         `json:"observed_at"`
	ExportedAt  string         `json:"exported_at"`
}

// VerifyPolicyReviewState rechecks the retained proof at export time and now.
// The independently authenticated snapshot pin also binds the retained anchor;
// this is not a self-authenticating transcript or evidence of the latest height.
func VerifyPolicyReviewState(ctx context.Context, raw []byte, pin string, now time.Time) (PolicyReviewState, error) {
	var s PolicyReviewState
	if !hashRE.MatchString(pin) || Digest(raw) != pin || len(raw) == 0 || len(raw) > MaxPolicyReviewState {
		return s, fmt.Errorf("policy review state fingerprint or size mismatch")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return s, err
	}
	canonical, err := Canonical(s)
	if err != nil || d.Decode(new(any)) != io.EOF || !bytes.Equal(raw, canonical) || s.Schema != PolicyReviewStateSchema || len(s.Bootstrap) > MaxDocument {
		return s, fmt.Errorf("invalid canonical policy review state")
	}
	b, err := parseBootstrap(s.Bootstrap, s.InitialRoot, Digest(s.Bootstrap))
	if err != nil {
		return s, err
	}
	exported, err := parseUTC(s.ExportedAt)
	observed, observedErr := parseUTC(s.ObservedAt)
	adopted, adoptedErr := parseUTC(s.Adoption.ObservedAt)
	if err != nil || observedErr != nil || adoptedErr != nil || now.IsZero() || now.Before(exported) || exported.Before(observed) || observed.Before(adopted) {
		return s, fmt.Errorf("policy review observation or clock mismatch")
	}
	for _, pair := range [][2]Checkpoint{{b.Checkpoint, s.Adoption.Anchor}, {s.Adoption.Checkpoint, s.Checkpoint}} {
		if err := checkAdvance(pair[0], pair[1]); err != nil {
			return s, err
		}
	}
	if err := b.checkTrust(s.Checkpoint, now); err != nil {
		return s, err
	}
	for _, at := range []time.Time{adopted, exported, now} {
		if _, err := b.verifyPolicy(ctx, s.Adoption, nil, at); err != nil {
			return s, fmt.Errorf("policy review requires fresh retained registry proof: %w", err)
		}
	}
	return s, ctx.Err()
}

// RegistryInputs returns exact registry bytes after snapshot verification. The
// first transition still uses separately provisioned bootstrap inputs: the
// client has no adopted registry evidence to export before that transition.
func (s PolicyReviewState) RegistryInputs() (bootstrap, current []byte, err error) {
	c, err := pp.Parse(s.Adoption.Candidate)
	if err != nil {
		return nil, nil, err
	}
	current, err = rp.Replay(c.Bootstrap, c.History)
	return c.Bootstrap, current, err
}

// ExportPolicyReviewState writes no state and performs no network access. The
// client wrapper additionally checks journal agreement and quarantine.
func (s *Store) ExportPolicyReviewState(ctx context.Context) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return nil, err
	}
	now, err := s.now()
	if err != nil {
		return nil, err
	}
	if s.state.PolicyAdoption == nil {
		return nil, fmt.Errorf("no authenticated registry adoption; first transition requires independently provisioned bootstrap inputs")
	}
	raw, err := Canonical(PolicyReviewState{Schema: PolicyReviewStateSchema, Bootstrap: s.state.Bootstrap, InitialRoot: s.state.InitialRoot, Adoption: *s.state.PolicyAdoption, Checkpoint: s.state.Checkpoint, ObservedAt: s.state.ObservedAt, ExportedAt: now.Format(time.RFC3339Nano)})
	if err != nil {
		return nil, err
	}
	if _, err := VerifyPolicyReviewState(ctx, raw, Digest(raw), now); err != nil {
		return nil, err
	}
	return raw, nil
}
