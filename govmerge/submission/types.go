// Package submission implements a durable outbox for exactly approved governance
// proposals. It holds no signing keys and never authorizes release publication.
package submission

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const MaxDocument = 8 << 20
const MaxTransaction = 64 << 10
const MaxHistory = 128

type Check struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}
type Profile struct {
	Schema           string             `json:"schema"`
	Bootstrap        []byte             `json:"bootstrap"`
	Policy           []byte             `json:"policy"`
	Wallet           string             `json:"wallet"`
	PublicKey        []byte             `json:"public_key"`
	AccountNumber    uint64             `json:"account_number"`
	RPC              []string           `json:"rpc"`
	Checkpoint       cp.Checkpoint      `json:"checkpoint"`
	Bounds           cp.Bounds          `json:"bounds"`
	LoopbackTest     bool               `json:"loopback_test"`
	Denom            string             `json:"denom"`
	MaxFee           string             `json:"max_fee"`
	MaxDeposit       string             `json:"max_deposit"`
	MaxGas           uint64             `json:"max_gas"`
	MaxTimeoutBlocks uint64             `json:"max_timeout_blocks"`
	Checks           []Check            `json:"checks"`
	Journal          *JournalEnrollment `json:"journal,omitempty"`
}
type ReadinessCheck struct {
	Check       Check  `json:"check"`
	CompletedAt string `json:"completed_at"`
	Passed      bool   `json:"passed"`
}
type Readiness struct {
	Schema    string           `json:"schema"`
	Sources   []rv.Source      `json:"sources"`
	Artifacts []rv.Artifact    `json:"artifacts"`
	Checks    []ReadinessCheck `json:"checks"`
}
type Request struct {
	Schema          string `json:"schema"`
	Manifest        []byte `json:"manifest"`
	Admission       []byte `json:"admission"`
	Evidence        []byte `json:"evidence"`
	Readiness       []byte `json:"readiness"`
	AccountSequence uint64 `json:"account_sequence"`
	Gas             uint64 `json:"gas"`
	Fee             string `json:"fee"`
	Deposit         string `json:"deposit"`
	TimeoutHeight   uint64 `json:"timeout_height"`
}
type SigningRequest struct {
	Schema        string `json:"schema"`
	RequestSHA256 string `json:"request_sha256"`
	ChainID       string `json:"chain_id"`
	AccountNumber uint64 `json:"account_number"`
	Body          []byte `json:"body_bytes"`
	AuthInfo      []byte `json:"auth_info_bytes"`
	SignDoc       []byte `json:"sign_doc"`
}
type Receipt struct {
	Schema         string    `json:"schema"`
	RequestSHA256  string    `json:"request_sha256"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	TxSHA256       string    `json:"tx_sha256"`
	ProposalID     uint64    `json:"proposal_id"`
	Height         uint64    `json:"height"`
	Code           uint32    `json:"code"`
	ObservedAt     time.Time `json:"observed_at"`
	Evidence       []byte    `json:"evidence"`
}

func exact(raw []byte, limit int, out any) error {
	if len(raw) == 0 || len(raw) > limit {
		return fmt.Errorf("document size outside limit")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return err
	}
	b, err := rv.Canonical(out)
	if err != nil || !bytes.Equal(raw, b) {
		return fmt.Errorf("noncanonical or unknown document fields")
	}
	return nil
}
func digest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func amount(s string) (*big.Int, error) {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok || n.Sign() <= 0 || n.String() != s || len(s) > 78 {
		return nil, fmt.Errorf("invalid positive amount")
	}
	return n, nil
}
func boundedAmount(s, limit string) error {
	n, e := amount(s)
	if e != nil {
		return e
	}
	l, e := amount(limit)
	if e != nil || n.Cmp(l) > 0 {
		return fmt.Errorf("spend exceeds enrolled limit")
	}
	return nil
}
func parseProfile(raw []byte, pin string) (Profile, error) {
	var p Profile
	if !digest(pin) || rv.Digest(raw) != pin {
		return p, fmt.Errorf("profile fingerprint mismatch")
	}
	if e := exact(raw, MaxDocument, &p); e != nil {
		return p, e
	}
	b, e := rp.ParseBootstrap(p.Bootstrap)
	if e != nil {
		return p, e
	}
	pol, e := rv.ParsePolicy(p.Policy)
	if e != nil {
		return p, e
	}
	if p.Schema != "upside-submission-profile/1" || b.ChainID != pol.ChainID || (b.Channel != "main" && !(b.Channel == "testnet" && pol.TestnetGovernance)) || len(p.RPC) < 2 || len(p.RPC) > 5 || p.Checkpoint.Height < 2 || !digest(p.Checkpoint.Hash) || p.Checkpoint.Time.IsZero() || p.Bounds.Validate() != nil || p.Bounds.MaxAge > 5*time.Minute || p.MaxGas == 0 || p.MaxGas > 100000000 || len(p.Denom) < 1 || len(p.Denom) > 128 || len(p.Checks) == 0 || len(p.Checks) > 32 {
		return p, fmt.Errorf("invalid submission profile scope or bounds")
	}
	if _, e = amount(p.MaxFee); e != nil {
		return p, e
	}
	if _, e = amount(p.MaxDeposit); e != nil {
		return p, e
	}
	if p.MaxTimeoutBlocks == 0 || p.MaxTimeoutBlocks > 10000 {
		return p, fmt.Errorf("invalid transaction lifetime bound")
	}
	if p.Journal != nil && !digest(p.Journal.ID) {
		return p, fmt.Errorf("invalid enrolled recovery journal identity")
	}
	if e = walletKey(p.Wallet, p.PublicKey); e != nil {
		return p, e
	}
	seen := map[string]bool{}
	for _, c := range p.Checks {
		if c.Name == "" || len(c.Name) > 128 || c.Version == "" || len(c.Version) > 128 || seen[c.Name] {
			return p, fmt.Errorf("invalid required readiness checks")
		}
		seen[c.Name] = true
	}
	for _, u := range p.RPC {
		if seen[u] {
			return p, fmt.Errorf("duplicate source")
		}
		seen[u] = true
		if e = endpoint(u, p.LoopbackTest); e != nil {
			return p, e
		}
	}
	return p, nil
}

func verifyRequest(p Profile, raw []byte, pin string, files map[string][]byte, now time.Time) (Request, rv.AdmissionBody, error) {
	var r Request
	var a rv.AdmissionBody
	if !digest(pin) || rv.Digest(raw) != pin {
		return r, a, fmt.Errorf("request fingerprint mismatch")
	}
	if e := exact(raw, MaxDocument, &r); e != nil {
		return r, a, e
	}
	if r.Schema != "upside-submission-request/1" || r.Gas == 0 || r.Gas > p.MaxGas || r.TimeoutHeight < 2 {
		return r, a, fmt.Errorf("invalid transaction limits")
	}
	if e := boundedAmount(r.Fee, p.MaxFee); e != nil {
		return r, a, e
	}
	if e := boundedAmount(r.Deposit, p.MaxDeposit); e != nil {
		return r, a, e
	}
	m, e := rv.ParseManifest(r.Manifest)
	if e != nil {
		return r, a, e
	}
	pol, e := rv.ParsePolicy(p.Policy)
	if e != nil {
		return r, a, e
	}
	b, _ := rp.ParseBootstrap(p.Bootstrap)
	evidence, e := rv.ParseEvidence(r.Evidence)
	if e != nil {
		return r, a, e
	}
	a, e = rv.VerifySubmissionApprovals(r.Manifest, r.Admission, pol, evidence, rv.Request{ChainID: b.ChainID, Channel: b.Channel, NextSequence: m.Sequence, Previous: m.Previous, Now: now})
	if e != nil {
		return r, a, e
	}
	if a.Submitter != p.Wallet {
		return r, a, fmt.Errorf("admission names another submission wallet")
	}
	if files != nil {
		if e = rv.VerifyArtifacts(m, files); e != nil {
			return r, a, e
		}
	}
	if e = verifyReadiness(p, r.Readiness, m, a); e != nil {
		return r, a, e
	}
	return r, a, nil
}

func verifyReadiness(p Profile, raw []byte, m rv.Manifest, a rv.AdmissionBody) error {
	var ready Readiness
	if e := exact(raw, rv.MaxDocument, &ready); e != nil {
		return e
	}
	s, _ := rv.Canonical(ready.Sources)
	ms, _ := rv.Canonical(m.Sources)
	art, _ := rv.Canonical(ready.Artifacts)
	ma, _ := rv.Canonical(m.Artifacts)
	if ready.Schema != "upside-submission-readiness/1" || rv.Digest(raw) != m.ReadinessSHA256 {
		return fmt.Errorf("readiness does not cover exact candidate")
	}
	if !bytes.Equal(s, ms) {
		return fmt.Errorf("readiness sources differ from candidate; include the exact companion components and commits from the completed report")
	}
	if !bytes.Equal(art, ma) {
		return fmt.Errorf("readiness artifacts differ from candidate; companion builds must match the exact reported names, hashes and lengths")
	}
	if len(ready.Checks) != len(p.Checks) {
		names := make([]string, 0, len(p.Checks))
		for _, c := range p.Checks {
			names = append(names, c.Name+"@"+c.Version)
		}
		return fmt.Errorf("readiness requires every enrolled check, in order: %s", strings.Join(names, ", "))
	}
	start, _ := time.Parse(time.RFC3339Nano, a.NotBefore)
	for i, c := range ready.Checks {
		at, e := time.Parse(time.RFC3339Nano, c.CompletedAt)
		if e != nil || at.IsZero() || at.UTC().Format(time.RFC3339Nano) != c.CompletedAt || at.After(start) || !c.Passed || c.Check != p.Checks[i] {
			return fmt.Errorf("required readiness check %q version %q is missing, failed or completed after approval window began", p.Checks[i].Name, p.Checks[i].Version)
		}
	}
	return nil
}
