package governance

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const RecoverySchema = "upside-witness-recovery/1"
const RecoveryDomain = "upside/witness-recovery/v1\x00"

// Incident describes the exact pending attempt for offline investigation and
// signing. It is diagnostic data, not authorization to resume or install.
type Incident struct {
	ConfigSHA256  string        `json:"config_sha256"`
	HeadSHA256    string        `json:"head_sha256"`
	Sequence      uint64        `json:"sequence"`
	Reason        string        `json:"reason"`
	RetainedTrust rv.ChainTrust `json:"retained_trust"`
	Sources       []byte        `json:"sources"`
	Maintainers   []rv.Identity `json:"maintainers"`
}

func (m *Monitor) Incident() (Incident, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.usable(); err != nil {
		return Incident{}, err
	}
	if m.state.pending == nil {
		return Incident{}, fmt.Errorf("no quarantined incident")
	}
	reason := "incomplete-attempt"
	if m.state.conflict {
		reason = "authenticated-conflict"
	}
	return Incident{m.pin, m.state.head, m.state.sequence, reason, m.state.pending.Trust, bytes.Clone(m.state.sources), append([]rv.Identity(nil), m.activePolicy().Maintainers...)}, nil
}

// ReviewRecovery checks the complete signed decision without modifying state.
// Recover repeats these checks against the current head and time before writing.
func (m *Monitor) ReviewRecovery(record, sources, investigation []byte) (Recovery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.usable(); err != nil {
		return Recovery{}, err
	}
	if m.state.pending == nil {
		return Recovery{}, fmt.Errorf("no quarantined incident")
	}
	now, err := m.now()
	if err != nil {
		return Recovery{}, err
	}
	return verifyRecovery(record, m.activeConfig(), m.pin, m.state.head, m.state.pending.Trust, sources, investigation, now)
}

// Recovery allows collection to resume, not a release or a new trust root.
// It binds one journal head and is consumed by appending its signed resolution.
type Recovery struct {
	Body       RecoveryBody   `json:"body"`
	Signatures []rv.Signature `json:"signatures"`
}
type RecoveryBody struct {
	Schema              string        `json:"schema"`
	ConfigSHA256        string        `json:"config_sha256"`
	HeadSHA256          string        `json:"head_sha256"`
	SourcesSHA256       string        `json:"sources_sha256"`
	InvestigationSHA256 string        `json:"investigation_sha256"`
	RetainedTrust       rv.ChainTrust `json:"retained_trust"`
	Requester           string        `json:"requester"`
	NotBefore           string        `json:"not_before"`
	Expires             string        `json:"expires"`
}

func digestOK(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func exactTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.IsZero() || t.UTC().Format(time.RFC3339Nano) != s {
		return time.Time{}, fmt.Errorf("invalid canonical UTC time")
	}
	return t, nil
}
func (b RecoveryBody) validate() error {
	if b.Schema != RecoverySchema || !digestOK(b.ConfigSHA256) || !digestOK(b.HeadSHA256) || !digestOK(b.SourcesSHA256) || !digestOK(b.InvestigationSHA256) || len(b.Requester) == 0 || len(b.Requester) > 128 {
		return fmt.Errorf("invalid recovery identity")
	}
	start, err := exactTime(b.NotBefore)
	if err != nil {
		return err
	}
	end, err := exactTime(b.Expires)
	if err != nil || !end.After(start) || end.Sub(start) > 24*time.Hour {
		return fmt.Errorf("recovery window must be positive and at most 24 hours")
	}
	pin, bounds, err := chainTrust(b.RetainedTrust)
	if err != nil || !digestOK(pin.Hash) || bounds.Validate() != nil {
		return fmt.Errorf("invalid recovery trust")
	}
	return nil
}

func RecoverySigningMessage(b RecoveryBody) ([]byte, error) {
	if err := b.validate(); err != nil {
		return nil, err
	}
	raw, err := rv.Canonical(b)
	if err != nil {
		return nil, err
	}
	return []byte(RecoveryDomain + rv.Digest(raw)), nil
}

func verifyRecovery(raw []byte, config MonitorConfig, configPin, head string, tr rv.ChainTrust, sources, investigation []byte, now time.Time) (Recovery, error) {
	var r Recovery
	if err := decodeCanonicalDocument(raw, rv.MaxDocument, &r); err != nil {
		return r, err
	}
	msg, err := RecoverySigningMessage(r.Body)
	if err != nil {
		return r, err
	}
	b := r.Body
	start, _ := exactTime(b.NotBefore)
	end, _ := exactTime(b.Expires)
	if now.IsZero() || now.Before(start) || !now.Before(end) || b.ConfigSHA256 != configPin || b.HeadSHA256 != head || b.RetainedTrust != tr || b.SourcesSHA256 != rv.Digest(sources) || len(investigation) == 0 || len(investigation) > rv.MaxDocument || b.InvestigationSHA256 != rv.Digest(investigation) {
		return r, fmt.Errorf("recovery does not match current incident, retained trust, evidence or time")
	}
	s, err := parseSources(sources, b.SourcesSHA256)
	if err != nil || s.ChainID != config.Policy.ChainID || len(s.Witnesses) != len(config.Sources.Witnesses) {
		return r, fmt.Errorf("recovery cannot change chain or witness count")
	}
	known := map[string]rv.Identity{}
	for _, id := range config.Policy.Maintainers {
		known[id.ID] = id
	}
	if _, ok := known[b.Requester]; !ok {
		return r, fmt.Errorf("recovery requester must be enrolled")
	}
	if len(r.Signatures) < 2 || len(r.Signatures) > len(known) {
		return r, fmt.Errorf("two enrolled maintainers must approve recovery")
	}
	last := ""
	for _, sig := range r.Signatures {
		id, ok := known[sig.Identity]
		if !ok || sig.Identity <= last {
			return r, fmt.Errorf("unknown, duplicate or unordered recovery signer")
		}
		key, _ := hex.DecodeString(id.PublicKey)
		signature, err := hex.DecodeString(sig.Value)
		if err != nil || len(signature) != ed25519.SignatureSize || hex.EncodeToString(signature) != sig.Value || !ed25519.Verify(key, msg, signature) {
			return r, fmt.Errorf("invalid recovery signature")
		}
		last = sig.Identity
	}
	return r, nil
}
