// Package releasestatus defines the governance-controlled component status
// record. It grants no release, installation or transaction authority.
package releasestatus

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"time"
)

const (
	AuthoritySchema = "upside-status-authority/1"
	BodySchema      = "upside-component-status/1"
	SigningDomain   = "upside-component-status-maintainer/1\x00"
	MaxDocument     = 256 << 10
	StoreName       = "upside"
	// These prefixes are allocated in x/upside/types/keys.go.
	AuthorityKey byte = 7
	CurrentKey   byte = 8
)

var ErrInvalid = errors.New("invalid component status authority or policy")
var name = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$`)
var digest = regexp.MustCompile(`^[a-f0-9]{64}$`)

type Scope struct {
	Deployment string `json:"deployment"`
	ChainID    string `json:"chain_id"`
	Channel    string `json:"channel"`
}
type Component struct {
	Name           string `json:"name"`
	ManifestSHA256 string `json:"manifest_sha256"`
	ArtifactSHA256 string `json:"artifact_sha256"`
}
type Operation string

const (
	Sign   Operation = "sign"
	Submit Operation = "submit"
)

type Rule struct {
	Component           Component `json:"component"`
	Operation           Operation `json:"operation"`
	WithdrawAt          string    `json:"withdraw_at"`
	Reason              string    `json:"reason"`
	ReplacementManifest string    `json:"replacement_manifest"`
}
type Policy struct {
	Scope    Scope  `json:"scope"`
	Revision uint64 `json:"revision"`
	Rules    []Rule `json:"rules"`
}
type Identity struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
}
type Authority struct {
	Schema      string     `json:"schema"`
	Scope       Scope      `json:"scope"`
	Threshold   int        `json:"threshold"`
	Maintainers []Identity `json:"maintainers"`
}
type Body struct {
	Schema          string   `json:"schema"`
	AuthoritySHA256 string   `json:"authority_sha256"`
	PreviousSHA256  string   `json:"previous_sha256"`
	Authors         []string `json:"authors"`
	Policy          Policy   `json:"policy"`
}
type Signature struct {
	Identity string `json:"identity"`
	Value    string `json:"value"`
}
type Envelope struct {
	Body       Body        `json:"body"`
	Signatures []Signature `json:"signatures"`
}

// Canonical uses compact Go JSON in declared field order, without a newline.
// Re-encoding rejects duplicate/aliased/unknown fields and alternate encodings.
func Canonical(v any) ([]byte, error) { return json.Marshal(v) }
func Digest(b []byte) string          { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func Decode(b []byte, out any) error {
	if len(b) == 0 || len(b) > MaxDocument {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	canonical, err := Canonical(out)
	if err != nil || !bytes.Equal(canonical, b) {
		return ErrInvalid
	}
	return nil
}
func ValidScope(s Scope) bool {
	return name.MatchString(s.Deployment) && name.MatchString(s.ChainID) && (s.Channel == "main" || s.Channel == "testnet" || s.Channel == "dev")
}
func ValidComponent(c Component) bool {
	return name.MatchString(c.Name) && digest.MatchString(c.ManifestSHA256) && digest.MatchString(c.ArtifactSHA256)
}
func RuleKey(r Rule) string {
	return r.Component.Name + ":" + r.Component.ManifestSHA256 + ":" + r.Component.ArtifactSHA256 + ":" + string(r.Operation)
}
func ValidateRules(rules []Rule) error {
	if len(rules) > 1024 {
		return ErrInvalid
	}
	previous := ""
	for _, r := range rules {
		k := RuleKey(r)
		if !ValidComponent(r.Component) || (r.Operation != Sign && r.Operation != Submit) || k <= previous {
			return ErrInvalid
		}
		previous = k
		if r.WithdrawAt == "" {
			if r.Reason != "" || r.ReplacementManifest != "" {
				return ErrInvalid
			}
			continue
		}
		at, err := time.Parse(time.RFC3339, r.WithdrawAt)
		if err != nil || at.IsZero() || at.UTC().Format(time.RFC3339) != r.WithdrawAt || len(r.Reason) == 0 || len(r.Reason) > 512 || (r.ReplacementManifest != "" && !digest.MatchString(r.ReplacementManifest)) {
			return ErrInvalid
		}
		for _, c := range r.Reason {
			if c < 0x20 || c > 0x7e {
				return ErrInvalid
			}
		}
	}
	return nil
}
func (p Policy) Validate() error {
	if !ValidScope(p.Scope) || p.Revision == 0 || p.Revision > 1<<53 || len(p.Rules) == 0 {
		return ErrInvalid
	}
	return ValidateRules(p.Rules)
}
func (a Authority) Validate() error {
	// First rollout: exactly two of three independently enrolled maintainers.
	// Rotation/threshold changes need a separately authorized migration.
	if a.Schema != AuthoritySchema || !ValidScope(a.Scope) || a.Scope.Channel != "main" || a.Threshold != 2 || len(a.Maintainers) != 3 {
		return ErrInvalid
	}
	previous := ""
	keys := map[string]bool{}
	for _, id := range a.Maintainers {
		if !name.MatchString(id.ID) || id.ID <= previous || !digest.MatchString(id.PublicKey) || keys[id.PublicKey] {
			return ErrInvalid
		}
		keys[id.PublicKey] = true
		previous = id.ID
	}
	return nil
}
func ParseAuthority(b []byte) (Authority, error) {
	var a Authority
	if Decode(b, &a) != nil || a.Validate() != nil {
		return a, ErrInvalid
	}
	return a, nil
}
func (b Body) Validate(a Authority) error {
	raw, err := Canonical(a)
	if err != nil || a.Validate() != nil || b.Schema != BodySchema || b.AuthoritySHA256 != Digest(raw) || b.Policy.Scope != a.Scope || b.Policy.Validate() != nil || !(b.PreviousSHA256 == "genesis" || digest.MatchString(b.PreviousSHA256)) || len(b.Authors) == 0 || len(b.Authors) > 64 {
		return ErrInvalid
	}
	prev := ""
	for _, id := range b.Authors {
		if !name.MatchString(id) || id <= prev {
			return ErrInvalid
		}
		prev = id
	}
	return nil
}
func SigningMessage(b Body) ([]byte, error) {
	raw, err := Canonical(b)
	if err != nil || len(raw) > MaxDocument {
		return nil, ErrInvalid
	}
	return []byte(SigningDomain + Digest(raw)), nil
}
func Verify(data []byte, a Authority) (Envelope, error) {
	var e Envelope
	if Decode(data, &e) != nil || e.Body.Validate(a) != nil || len(e.Signatures) < a.Threshold || len(e.Signatures) > len(a.Maintainers) {
		return e, ErrInvalid
	}
	message, err := SigningMessage(e.Body)
	if err != nil {
		return e, err
	}
	keys := map[string]string{}
	for _, id := range a.Maintainers {
		keys[id.ID] = id.PublicKey
	}
	prev := ""
	nonAuthor := false
	for _, sig := range e.Signatures {
		pub, err := hex.DecodeString(keys[sig.Identity])
		if err != nil || len(pub) != ed25519.PublicKeySize || sig.Identity <= prev {
			return e, ErrInvalid
		}
		prev = sig.Identity
		b, err := hex.DecodeString(sig.Value)
		if err != nil || len(b) != ed25519.SignatureSize || hex.EncodeToString(b) != sig.Value || !ed25519.Verify(pub, message, b) {
			return e, ErrInvalid
		}
		if !slices.Contains(e.Body.Authors, sig.Identity) {
			nonAuthor = true
		}
	}
	if !nonAuthor {
		return e, ErrInvalid
	}
	return e, nil
}

// Next requires a complete ordered policy transition. Omitting a rule does not
// reinstate it on clients; use an explicit permitted rule for reinstatement.
func Next(data, previous []byte, a Authority) error {
	e, err := Verify(data, a)
	if err != nil {
		return err
	}
	revision := uint64(1)
	hash := "genesis"
	if len(previous) > 0 {
		old, err := Verify(previous, a)
		if err != nil {
			return err
		}
		revision = old.Body.Policy.Revision + 1
		hash = Digest(previous)
	}
	if e.Body.Policy.Revision != revision || e.Body.PreviousSHA256 != hash {
		return ErrInvalid
	}
	return nil
}
