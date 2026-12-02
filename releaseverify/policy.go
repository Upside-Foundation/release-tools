package releaseverify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	pp "github.com/Upside-Foundation/release-tools/releasestatus/policyproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
)

// PolicyAdoption retains the exact evidence and the checkpoint used to verify
// it. Reopening replays at ObservedAt; historical replay is not fresh authority.
type PolicyAdoption struct {
	Deployment string     `json:"deployment"`
	Candidate  []byte     `json:"candidate"`
	Evidence   []byte     `json:"evidence"`
	Anchor     Checkpoint `json:"anchor"`
	ObservedAt string     `json:"observed_at"`
	Checkpoint Checkpoint `json:"checkpoint"`
}

func (b Bootstrap) verifyPolicy(ctx context.Context, a PolicyAdoption, previous []byte, now time.Time) (Policy, error) {
	if b.Schema != LegacyBootstrapSchema && (b.StandaloneDev || a.Deployment != b.Deployment) {
		return Policy{}, fmt.Errorf("policy deployment differs from enrolled registry")
	}
	t, err := parseUTC(a.Anchor.Time)
	if err != nil || a.Anchor.validate() != nil {
		return Policy{}, fmt.Errorf("invalid policy anchor")
	}
	r, next, err := pp.Verify(ctx, a.Candidate, previous, a.Evidence, b.Policy, a.Deployment, b.Channel,
		cp.Checkpoint{Height: uint64(a.Anchor.Height), Hash: a.Anchor.Hash, Time: t},
		cp.Bounds{TrustPeriod: time.Duration(b.TrustPeriodSeconds) * time.Second, MaxAge: time.Duration(b.MaxProofAgeSeconds) * time.Second, MaxClockDrift: time.Duration(b.MaxClockDriftSeconds) * time.Second}, now)
	if err != nil {
		return Policy{}, err
	}
	got := Checkpoint{Height: int64(next.Height), Hash: next.Hash, Time: next.Time.UTC().Format(time.RFC3339Nano)}
	if got != a.Checkpoint {
		return Policy{}, fmt.Errorf("policy checkpoint differs from proof")
	}
	return ParsePolicy(r.Policy)
}

func (s *Store) activePolicy() (Policy, error) {
	if s.state.PolicyAdoption == nil {
		return s.bootstrap.Policy, nil
	}
	c, err := pp.Parse(s.state.PolicyAdoption.Candidate)
	if err != nil {
		return Policy{}, err
	}
	raw, err := rp.Replay(c.Bootstrap, c.History)
	if err != nil {
		return Policy{}, err
	}
	r, err := rp.ParseRecord(raw)
	if err != nil {
		return Policy{}, err
	}
	return ParsePolicy(r.Policy)
}

func (s *Store) knownPolicy(pin string) bool {
	initial, _ := Canonical(s.bootstrap.Policy)
	if Digest(initial) == pin {
		return true
	}
	if s.state.PolicyAdoption == nil {
		return false
	}
	c, err := pp.Parse(s.state.PolicyAdoption.Candidate)
	if err != nil {
		return false
	}
	for _, raw := range c.History {
		var h rp.HistoryEntry
		if json.Unmarshal(raw, &h) != nil {
			return false
		}
		var change rp.Change
		if json.Unmarshal(h.Change, &change) != nil {
			return false
		}
		if Digest(change.Body.NextPolicy) == pin {
			return true
		}
	}
	return false
}

// PolicyState returns copies so callers cannot mutate retained authority. The
// original bootstrap pin and TUF root never change during policy adoption.
func (s *Store) PolicyState() (Policy, *PolicyAdoption, ChainTrust, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return Policy{}, nil, ChainTrust{}, err
	}
	p, err := s.activePolicy()
	if err != nil {
		return Policy{}, nil, ChainTrust{}, err
	}
	praw, _ := Canonical(p)
	p, _ = ParsePolicy(praw)
	var a *PolicyAdoption
	if s.state.PolicyAdoption != nil {
		v := *s.state.PolicyAdoption
		v.Candidate = bytes.Clone(v.Candidate)
		v.Evidence = bytes.Clone(v.Evidence)
		a = &v
	}
	return p, a, s.currentTrust(), nil
}

func (s *Store) currentTrust() ChainTrust {
	t := s.bootstrap.trust(s.state.Checkpoint)
	if s.state.PolicyAdoption != nil {
		c, err := pp.Parse(s.state.PolicyAdoption.Candidate)
		if err == nil {
			r, err := rp.Replay(c.Bootstrap, c.History)
			if err == nil {
				t.RegistryRecordSHA256 = Digest(r)
			}
		}
	}
	return t
}

// AdoptPolicy is an atomic authority transition. The caller must collect all
// enrolled witnesses and synchronize its monitor before using the new policy.
// This lower-level store independently verifies real consensus/state evidence.
func (s *Store) AdoptPolicy(ctx context.Context, a PolicyAdoption) error {
	return s.commitPolicy(ctx, a, false)
}

// RefreshPolicy replaces only the proof receipt for the exact adopted history.
// It cannot enroll a registry, adopt a successor or change release authority.
func (s *Store) RefreshPolicy(ctx context.Context, a PolicyAdoption) error {
	return s.commitPolicy(ctx, a, true)
}

func (s *Store) commitPolicy(ctx context.Context, a PolicyAdoption, refresh bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return err
	}
	if err := s.bootstrap.liveEnrollment(); err != nil {
		return err
	}
	now, err := s.now()
	if err != nil {
		return err
	}
	observed, err := parseUTC(a.ObservedAt)
	previousObservation, _ := parseUTC(s.state.ObservedAt)
	if err != nil || now.Before(observed) || observed.Before(previousObservation) || a.Anchor != s.state.Checkpoint {
		return fmt.Errorf("policy observation or retained anchor mismatch")
	}
	var previous []byte
	if s.state.PolicyAdoption != nil {
		previous = s.state.PolicyAdoption.Candidate
	}
	if refresh {
		if s.state.PolicyAdoption == nil || a.Deployment != s.state.PolicyAdoption.Deployment || !bytes.Equal(previous, a.Candidate) {
			return fmt.Errorf("policy refresh must retain the exact adopted history and deployment")
		}
		// The complete history is still rooted in the immutable enrollment.
		// Equality above distinguishes a proof refresh from successor adoption.
		previous = nil
	}
	// The persisted receipt must replay at its own recorded observation as well
	// as remain fresh now; a caller cannot store an unusable backdated receipt.
	if _, err := s.bootstrap.verifyPolicy(ctx, a, previous, observed); err != nil {
		return err
	}
	if _, err := s.bootstrap.verifyPolicy(ctx, a, previous, now); err != nil {
		return err
	}
	if err := checkAdvance(s.state.Checkpoint, a.Checkpoint); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	a.Candidate = bytes.Clone(a.Candidate)
	a.Evidence = bytes.Clone(a.Evidence)
	next := s.state
	next.PolicyAdoption = &a
	next.Checkpoint = a.Checkpoint
	next.ObservedAt = now.Format(time.RFC3339Nano)
	return s.persist(next)
}
