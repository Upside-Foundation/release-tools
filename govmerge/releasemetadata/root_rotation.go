package releasemetadata

import (
	"bytes"
	"fmt"
	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"math"
	"time"
)

const maxRootRotations = 16

// RootRotation retains the complete old/new threshold signature proof. It changes
// metadata transport keys only; release-policy and governance authority are separate.
type RootRotation struct {
	SourceStateSHA256 string `json:"source_state_sha256"`
	ObservedAt        string `json:"observed_at"`
	PreviousRoot      []byte `json:"previous_root"`
	NextRoot          []byte `json:"next_root"`
}
type RootRotationResult struct {
	Schema      string `json:"schema"`
	RootSHA256  string `json:"root_sha256"`
	RootVersion int64  `json:"root_version"`
	StateSHA256 string `json:"state_sha256"`
}

func (m *Manager) currentRootPin() string {
	if n := len(m.state.RootRotations); n > 0 {
		return rv.Digest(m.state.RootRotations[n-1].NextRoot)
	}
	return m.config.RootSHA256
}
func (m *Manager) generationRootPin(p Plan) string {
	if p.RootSHA256 != "" {
		return p.RootSHA256
	}
	return m.config.RootSHA256
}
func (m *Manager) CurrentRootPin() (string, error) {
	if err := m.usable(); err != nil {
		return "", err
	}
	return m.currentRootPin(), nil
}

func verifyRootSuccessor(previous, next []byte, oldPin, newPin string, at time.Time) (int64, error) {
	old, err := checkedRoot(previous, oldPin, at, false)
	if err != nil {
		return 0, err
	}
	root, err := checkedRoot(next, newPin, at, true)
	if err != nil {
		return 0, err
	}
	if old.Signed.Version == math.MaxInt64 || root.Signed.Version != old.Signed.Version+1 {
		return 0, fmt.Errorf("root must be the exact next version")
	}
	if err = old.VerifyDelegate("root", root); err != nil {
		return 0, fmt.Errorf("current root quorum did not authorize successor: %w", err)
	}
	return root.Signed.Version, nil
}
func (m *Manager) validateRootRotations(state State) error {
	if len(state.RootRotations) > maxRootRotations {
		return fmt.Errorf("root rotation history bound exceeded")
	}
	pin := m.config.RootSHA256
	known := map[string]bool{pin: true}
	clock, err := time.Parse(time.RFC3339Nano, state.Clock)
	if err != nil {
		return err
	}
	var previousTime time.Time
	for _, r := range state.RootRotations {
		at, err := time.Parse(time.RFC3339Nano, r.ObservedAt)
		if !hf.Digest(r.SourceStateSHA256) || err != nil || at.UTC().Format(time.RFC3339Nano) != r.ObservedAt || at.Before(previousTime) || at.After(clock) {
			return fmt.Errorf("invalid retained root rotation identity")
		}
		if _, err = verifyRootSuccessor(r.PreviousRoot, r.NextRoot, pin, rv.Digest(r.NextRoot), at); err != nil {
			return err
		}
		previousTime, pin = at, rv.Digest(r.NextRoot)
		known[pin] = true
	}
	if state.Active != nil && !known[m.generationRootPin(state.Active.Plan)] {
		return fmt.Errorf("active generation root history missing")
	}
	if state.Pending != nil && m.generationRootPin(state.Pending.Plan) != pin {
		return fmt.Errorf("pending generation root changed")
	}
	return nil
}

func validateRootEvent(previous, next State) error {
	before, after := len(previous.RootRotations), len(next.RootRotations)
	if after < before || after > before+1 {
		return fmt.Errorf("root history removed or skipped")
	}
	prefix, _ := rv.Canonical(next.RootRotations[:before])
	want, _ := rv.Canonical(previous.RootRotations)
	// nil and empty slices both mean no predecessor rotations.
	if before > 0 && !bytes.Equal(prefix, want) {
		return fmt.Errorf("retained root history changed")
	}
	if after == before {
		return nil
	}
	raw, _ := rv.Canonical(previous)
	added := next.RootRotations[before]
	if previous.Event == 0 || previous.Pending != nil || added.SourceStateSHA256 != rv.Digest(raw) || added.ObservedAt != next.Clock {
		return fmt.Errorf("root rotation differs from source state")
	}
	unchanged := next
	unchanged.Event = previous.Event
	unchanged.PreviousEvent = previous.PreviousEvent
	unchanged.Clock = previous.Clock
	unchanged.RootRotations = previous.RootRotations
	same, _ := rv.Canonical(unchanged)
	if !bytes.Equal(raw, same) {
		return fmt.Errorf("root rotation changed release state or version floors")
	}
	return nil
}

// RotateRoot commits a pre-signed successor without resetting versions, release
// identity, private enrollment or history. Any pending generation, including an
// uncertain activation, must be reconciled or explicitly abandoned first.
func (m *Manager) RotateRoot(previous, next []byte, statePin, nextPin string, now time.Time) (RootRotationResult, error) {
	var result RootRotationResult
	state, err := m.Status()
	if err != nil {
		return result, err
	}
	if !hf.Digest(statePin) || !hf.Digest(nextPin) || rv.Digest(next) != nextPin {
		return result, fmt.Errorf("selected state and successor fingerprints required")
	}
	for _, r := range state.RootRotations {
		if r.SourceStateSHA256 == statePin {
			if !bytes.Equal(r.PreviousRoot, previous) || !bytes.Equal(r.NextRoot, next) {
				return result, fmt.Errorf("root rotation retry changed inputs")
			}
			root, err := metadata.Root().FromBytes(next)
			if err != nil {
				return result, err
			}
			if err = cf.Sync(m.records); err != nil {
				return result, err
			}
			if err = cf.Sync(m.root); err != nil {
				return result, err
			}
			raw, _ := rv.Canonical(state)
			return RootRotationResult{"upside-metadata-root-rotation/1", nextPin, root.Signed.Version, rv.Digest(raw)}, nil
		}
	}
	raw, _ := rv.Canonical(state)
	if rv.Digest(raw) != statePin {
		return result, fmt.Errorf("metadata source state changed")
	}
	if state.Pending != nil {
		return result, fmt.Errorf("pending metadata generation must be resolved before root rotation")
	}
	if len(state.RootRotations) >= maxRootRotations {
		return result, fmt.Errorf("root rotation history capacity reached")
	}
	version, err := verifyRootSuccessor(previous, next, m.currentRootPin(), nextPin, now)
	if err != nil {
		return result, err
	}
	state.RootRotations = append(state.RootRotations, RootRotation{statePin, now.UTC().Format(time.RFC3339Nano), bytes.Clone(previous), bytes.Clone(next)})
	if err = m.save(state, now); err != nil {
		return result, err
	}
	raw, _ = rv.Canonical(m.state)
	return RootRotationResult{"upside-metadata-root-rotation/1", nextPin, version, rv.Digest(raw)}, nil
}

func (m *Manager) repositoryFiles(i Inputs, documents [3][]byte, now time.Time) (map[string][]byte, error) {
	files, err := Repository(i, documents[0], documents[1], documents[2], now)
	if err != nil {
		return nil, err
	}
	// Readers enrolled at the original root need every consecutive successor.
	// These immutable roots are staged only alongside a fully signed generation.
	for _, rotation := range m.state.RootRotations {
		for _, raw := range [][]byte{rotation.PreviousRoot, rotation.NextRoot} {
			root, err := metadata.Root().FromBytes(raw)
			if err != nil {
				return nil, err
			}
			name := fmt.Sprintf("metadata/%d.root.json", root.Signed.Version)
			if prior, ok := files[name]; ok && !bytes.Equal(prior, raw) {
				return nil, fmt.Errorf("conflicting retained root version")
			}
			files[name] = raw
		}
	}
	return files, nil
}
