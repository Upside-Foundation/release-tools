package releasepolicy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"time"
)

const BootstrapSchema = "upside-release-policy-bootstrap/1"
const ChangeSchema = "upside-release-policy-change/1"
const RecordSchema = "upside-release-policy-record/1"
const ChangeDomain = "upside/release-policy-change/v1\x00"
const MaxChange = 32 << 10
const MaxRecord = 32 << 10
const MaxHistory = 128
const BootstrapKey byte = 9
const CurrentKey byte = 10
const HistoryPrefix byte = 11

// Registry scope is independent of the component-withdrawal policy. Each chain
// has one enrolled channel; a policy replacement cannot change that scope.
type Bootstrap struct {
	Schema     string `json:"schema"`
	Deployment string `json:"deployment"`
	ChainID    string `json:"chain_id"`
	Channel    string `json:"channel"`
	Policy     []byte `json:"policy"`
}
type Body struct {
	Schema               string `json:"schema"`
	BootstrapSHA256      string `json:"bootstrap_sha256"`
	Sequence             uint64 `json:"sequence"`
	PreviousRecordSHA256 string `json:"previous_record_sha256"`
	CurrentPolicySHA256  string `json:"current_policy_sha256"`
	NextPolicy           []byte `json:"next_policy"`
	Requester            string `json:"requester"`
	NotBefore            string `json:"not_before"`
	Expires              string `json:"expires"`
}
type Change struct {
	Body       Body        `json:"body"`
	Signatures []Signature `json:"signatures"`
}
type Record struct {
	Schema               string `json:"schema"`
	BootstrapSHA256      string `json:"bootstrap_sha256"`
	Sequence             uint64 `json:"sequence"`
	PreviousRecordSHA256 string `json:"previous_record_sha256"`
	ChangeSHA256         string `json:"change_sha256"`
	Policy               []byte `json:"policy"`
	AppliedAt            string `json:"applied_at"`
}

// Live execution records consensus time, never a message caller's time. During
// import these entries are untrusted input; replay checks consistency only.
// Import must also bind the result to an independently agreed final record.
type HistoryEntry struct {
	Change    []byte `json:"change"`
	AppliedAt string `json:"applied_at"`
}

func exactTime(value string) (time.Time, error) {
	t, e := time.Parse(time.RFC3339Nano, value)
	if e != nil || t.IsZero() || t.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}, fmt.Errorf("invalid canonical UTC time")
	}
	return t, nil
}
func ParseBootstrap(raw []byte) (Bootstrap, error) {
	var b Bootstrap
	if err := decode(raw, MaxRecord, &b); err != nil {
		return b, err
	}
	p, err := ParsePolicy(b.Policy)
	if err != nil {
		return b, err
	}
	validScope := b.Deployment == "mainnet" && b.Channel == "main" ||
		b.Deployment == "testnet" && b.Channel == "testnet" ||
		b.Deployment == "devnet" && b.Channel == "dev" ||
		b.Deployment == "localnet" && (b.Channel == "main" || b.Channel == "testnet" || b.Channel == "dev")
	if b.Schema != BootstrapSchema || !validScope || b.ChainID != p.ChainID {
		return b, fmt.Errorf("unsupported registry scope")
	}
	return b, nil
}
func Initial(raw []byte) ([]byte, error) {
	b, err := ParseBootstrap(raw)
	if err != nil {
		return nil, err
	}
	return Canonical(Record{RecordSchema, Digest(raw), 0, "genesis", "genesis", bytes.Clone(b.Policy), ""})
}
func ParseRecord(raw []byte) (Record, error) {
	var r Record
	if err := decode(raw, MaxRecord, &r); err != nil {
		return r, err
	}
	if r.Schema != RecordSchema || !hashRE.MatchString(r.BootstrapSHA256) || r.Sequence > MaxHistory {
		return r, fmt.Errorf("invalid policy record")
	}
	if _, err := ParsePolicy(r.Policy); err != nil {
		return r, err
	}
	if r.Sequence == 0 {
		if r.PreviousRecordSHA256 != "genesis" || r.ChangeSHA256 != "genesis" || r.AppliedAt != "" {
			return r, fmt.Errorf("invalid initial record")
		}
	} else {
		if !hashRE.MatchString(r.PreviousRecordSHA256) || !hashRE.MatchString(r.ChangeSHA256) {
			return r, fmt.Errorf("invalid record predecessor")
		}
		if _, err := exactTime(r.AppliedAt); err != nil {
			return r, err
		}
	}
	return r, nil
}
func SigningMessage(b Body) ([]byte, error) {
	if b.Schema != ChangeSchema || !hashRE.MatchString(b.BootstrapSHA256) || !hashRE.MatchString(b.PreviousRecordSHA256) || !hashRE.MatchString(b.CurrentPolicySHA256) || b.Sequence == 0 || b.Sequence > MaxHistory || !nameRE.MatchString(b.Requester) {
		return nil, fmt.Errorf("invalid policy change identity")
	}
	if _, err := ParsePolicy(b.NextPolicy); err != nil {
		return nil, err
	}
	start, err := exactTime(b.NotBefore)
	if err != nil {
		return nil, err
	}
	end, err := exactTime(b.Expires)
	if err != nil || !end.After(start) || end.Sub(start) > 30*24*time.Hour {
		return nil, fmt.Errorf("approval interval must be positive and at most 30 days")
	}
	raw, err := Canonical(b)
	if err != nil {
		return nil, err
	}
	return []byte(ChangeDomain + Digest(raw)), nil
}

// ParseChange performs only stateless, canonical envelope validation. It does
// not authenticate signatures, establish a quorum, check the current registry,
// or decide whether the approval interval is live. Those checks belong to Next.
func ParseChange(raw []byte) (Change, error) {
	var c Change
	if err := decode(raw, MaxChange, &c); err != nil {
		return c, err
	}
	if _, err := SigningMessage(c.Body); err != nil {
		return c, err
	}
	if len(c.Signatures) == 0 || len(c.Signatures) > 3 {
		return c, fmt.Errorf("policy change requires one to three signature entries")
	}
	last := ""
	for _, s := range c.Signatures {
		sig, err := hex.DecodeString(s.Value)
		if !nameRE.MatchString(s.Identity) || s.Identity <= last || err != nil || len(sig) != ed25519.SignatureSize || hex.EncodeToString(sig) != s.Value {
			return c, fmt.Errorf("invalid, duplicate or unordered signature entry")
		}
		last = s.Identity
	}
	return c, nil
}

// Next verifies collective approval under CURRENT policy. The caller must also
// enforce RequiresGovernance. This pure function alone is never proof of a vote.
func Next(bootstrap, current, change []byte, now time.Time) ([]byte, error) {
	c, err := ParseChange(change)
	if err != nil {
		return nil, err
	}
	if err := validateReplacement(bootstrap, current, c.Body, now); err != nil {
		return nil, err
	}
	r, _ := ParseRecord(current)
	old, _ := ParsePolicy(r.Policy)
	msg, _ := SigningMessage(c.Body)
	known := map[string]Identity{}
	for _, id := range old.Maintainers {
		known[id.ID] = id
	}
	if len(c.Signatures) < 2 || len(c.Signatures) > len(known) {
		return nil, fmt.Errorf("two current maintainers required")
	}
	requesterSigned := false
	for _, s := range c.Signatures {
		id, ok := known[s.Identity]
		if !ok {
			return nil, fmt.Errorf("unknown current signer")
		}
		key, _ := hex.DecodeString(id.PublicKey)
		sig, e := hex.DecodeString(s.Value)
		if e != nil || len(sig) != ed25519.SignatureSize || hex.EncodeToString(sig) != s.Value || !ed25519.Verify(key, msg, sig) {
			return nil, fmt.Errorf("invalid current-maintainer signature")
		}
		requesterSigned = requesterSigned || s.Identity == c.Body.Requester
	}
	if !requesterSigned {
		return nil, fmt.Errorf("named requester must sign the policy change")
	}
	return Canonical(Record{RecordSchema, r.BootstrapSHA256, c.Body.Sequence, Digest(current), Digest(change), bytes.Clone(c.Body.NextPolicy), now.UTC().Format(time.RFC3339Nano)})
}

// Review and consensus execution share these checks. No signature or vote is
// implied by successfully validating a proposed replacement.
func currentPolicy(bootstrap, current []byte) (Bootstrap, Record, Policy, error) {
	b, err := ParseBootstrap(bootstrap)
	if err != nil {
		return b, Record{}, Policy{}, err
	}
	r, err := ParseRecord(current)
	if err != nil {
		return b, r, Policy{}, err
	}
	if r.BootstrapSHA256 != Digest(bootstrap) {
		return b, r, Policy{}, fmt.Errorf("wrong registry root")
	}
	if r.Sequence == 0 {
		initial, _ := Initial(bootstrap)
		if !bytes.Equal(initial, current) {
			return b, r, Policy{}, fmt.Errorf("substituted initial policy")
		}
	}
	p, _ := ParsePolicy(r.Policy)
	if p.ChainID != b.ChainID {
		return b, r, p, fmt.Errorf("current policy chain mismatch")
	}
	return b, r, p, nil
}

// RequiresGovernance evaluates only the retained CURRENT policy, never the
// proposed replacement. The caller must authenticate current from chain state or
// a verified history/proof; this function does not establish record provenance.
// An error never grants a vote-free path. Maintainer signatures remain mandatory.
func RequiresGovernance(bootstrap, current []byte) (bool, error) {
	b, _, p, err := currentPolicy(bootstrap, current)
	if err != nil {
		return true, err
	}
	return b.Channel == "main" || b.Channel == "testnet" && p.TestnetGovernance, nil
}

func validateReplacement(bootstrap, current []byte, v Body, now time.Time) error {
	b, r, old, err := currentPolicy(bootstrap, current)
	if err != nil {
		return err
	}
	_, err = SigningMessage(v)
	if err != nil {
		return err
	}
	if now.IsZero() || v.BootstrapSHA256 != r.BootstrapSHA256 || v.Sequence != r.Sequence+1 || v.PreviousRecordSHA256 != Digest(current) || v.CurrentPolicySHA256 != Digest(r.Policy) || bytes.Equal(v.NextPolicy, r.Policy) {
		return fmt.Errorf("policy predecessor, sequence or replacement mismatch")
	}
	start, _ := exactTime(v.NotBefore)
	end, _ := exactTime(v.Expires)
	if now.Before(start) || !now.Before(end) {
		return fmt.Errorf("policy approval not currently valid")
	}
	if r.Sequence > 0 {
		last, _ := exactTime(r.AppliedAt)
		if now.Before(last) {
			return fmt.Errorf("policy time rollback")
		}
	}
	next, _ := ParsePolicy(v.NextPolicy)
	if next.ChainID != b.ChainID || b.Channel != "testnet" && next.TestnetGovernance != old.TestnetGovernance {
		return fmt.Errorf("policy scope or delegated testnet setting changed")
	}
	known := map[string]Identity{}
	for _, id := range old.Maintainers {
		known[id.ID] = id
	}
	if _, ok := known[v.Requester]; !ok {
		return fmt.Errorf("requester not a current maintainer")
	}
	return nil
}

// Replay checks a history's internal consistency and maintainer signatures. A
// valid prefix or a signed but unexecuted successor can pass. It proves neither
// completeness nor governance execution; import callers must use ReplayExpected.
func Replay(bootstrap []byte, history [][]byte) ([]byte, error) {
	if len(bootstrap) == 0 {
		if len(history) > 0 {
			return nil, fmt.Errorf("policy history without bootstrap")
		}
		return nil, nil
	}
	if len(history) > MaxHistory {
		return nil, fmt.Errorf("policy history limit")
	}
	current, err := Initial(bootstrap)
	if err != nil {
		return nil, err
	}
	for _, raw := range history {
		var h HistoryEntry
		if err := decode(raw, 2*MaxChange, &h); err != nil {
			return nil, err
		}
		at, err := exactTime(h.AppliedAt)
		if err != nil {
			return nil, err
		}
		current, err = Next(bootstrap, current, h.Change, at)
		if err != nil {
			return nil, err
		}
	}
	return current, nil
}

// ReplayExpected checks replay against the caller-supplied final sequence/hash.
// The caller must obtain sequence and recordSHA256 independently of the supplied
// history (for example from the approved upgrade plan and authenticated state).
// This function does not verify that agreement. Replacing both history and its
// expectation can pass this check without proving authorization or execution.
func ReplayExpected(bootstrap []byte, history [][]byte, sequence uint64, recordSHA256 string) ([]byte, error) {
	if len(bootstrap) == 0 {
		if sequence != 0 || recordSHA256 != "" {
			return nil, fmt.Errorf("policy checkpoint without bootstrap")
		}
		return Replay(bootstrap, history)
	}
	if sequence > MaxHistory || !hashRE.MatchString(recordSHA256) {
		return nil, fmt.Errorf("explicit policy sequence and record SHA-256 required")
	}
	if uint64(len(history)) != sequence {
		return nil, fmt.Errorf("policy history differs from expected sequence")
	}
	current, err := Replay(bootstrap, history)
	if err != nil {
		return nil, err
	}
	r, err := ParseRecord(current)
	if err != nil || r.Sequence != sequence || Digest(current) != recordSHA256 {
		return nil, fmt.Errorf("policy history differs from expected final record")
	}
	return current, nil
}
