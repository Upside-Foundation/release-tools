// Package releaseverify implements the ADR-009 release authorization contract.
// It performs no repository writes, chain transactions, or code execution.
package releaseverify

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"time"
)

const (
	MaxDocument = 1 << 20
	// The stripped Linux daemon exceeds 128 MiB. Keep explicit per-file and
	// aggregate bounds while accommodating a complete CLI/daemon bundle.
	MaxArtifact = 256 << 20
	MaxRelease  = 256 << 20
	Schema      = "upside-release/1"
)

var (
	hashRE   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	commitRE = regexp.MustCompile(`^[a-f0-9]{40}$`)
	nameRE   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,127}$`)
	repoRE   = regexp.MustCompile(`^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$`)
)

// All arrays are sorted by their documented identity; no JSON maps or optional
// fields occur in signed documents. Canonical wire bytes are Go JSON encoding of
// these structs followed by exactly one newline. This is a versioned application
// format, not a claim to implement RFC 8785 or TUF's canonical JSON format.
type Manifest struct {
	Schema          string     `json:"schema"`
	ChainID         string     `json:"chain_id"`
	Channel         string     `json:"channel"`
	Action          string     `json:"action"`
	Sequence        uint64     `json:"sequence"`
	Previous        string     `json:"previous"`
	PolicySHA256    string     `json:"policy_sha256"`
	Expires         string     `json:"expires"`
	Authors         []string   `json:"authors"`
	Sources         []Source   `json:"sources"`
	Inputs          []Input    `json:"inputs"`
	Artifacts       []Artifact `json:"artifacts"`
	ReadinessSHA256 string     `json:"readiness_sha256"`
}

type Source struct {
	Component  string `json:"component"`
	Repository string `json:"repository"`
	Commit     string `json:"commit"`
}

// Input identifies an exact byte stream, such as a source archive, toolchain
// archive, recipe, module graph, or vendored dependency closure. A digest does
// not prove completeness: trusted build/admission evidence must establish that.
type Input struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

type Artifact struct {
	Name      string `json:"name"`
	Component string `json:"component"`
	Platform  string `json:"platform"`
	Length    int64  `json:"length"`
	SHA256    string `json:"sha256"`
}

func Canonical(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func Digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Re-encoding and exact comparison reject duplicate/case-aliased fields, unknown
// fields, alternate numbers, whitespace, trailing objects and ambiguous escapes.
func decodeCanonical(b []byte, dst any) error {
	if len(b) == 0 || len(b) > MaxDocument {
		return fmt.Errorf("document size outside limit")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("trailing JSON")
	}
	canon, err := Canonical(dst)
	if err != nil || !bytes.Equal(canon, b) {
		return fmt.Errorf("document is not canonical %s JSON", Schema)
	}
	return nil
}

func ParseManifest(b []byte) (Manifest, error) {
	var m Manifest
	if err := decodeCanonical(b, &m); err != nil {
		return m, err
	}
	return m, m.Validate()
}

func ordered(values []string) bool {
	if len(values) == 0 || !slices.IsSorted(values) {
		return false
	}
	for i, v := range values {
		if v == "" || (i > 0 && values[i-1] == v) {
			return false
		}
	}
	return true
}

func (m Manifest) Validate() error {
	if m.Schema != Schema || !nameRE.MatchString(m.ChainID) || m.Sequence == 0 ||
		!(m.Previous == "genesis" || hashRE.MatchString(m.Previous)) ||
		!hashRE.MatchString(m.PolicySHA256) || !hashRE.MatchString(m.ReadinessSHA256) {
		return fmt.Errorf("invalid manifest identity or digest")
	}
	if m.Channel != "dev" && m.Channel != "testnet" && m.Channel != "main" {
		return fmt.Errorf("unknown release channel")
	}
	if m.Action != "component-release" && m.Action != "software-upgrade" {
		return fmt.Errorf("ineligible release action")
	}
	exp, err := time.Parse(time.RFC3339, m.Expires)
	if err != nil || exp.UTC().Format(time.RFC3339) != m.Expires {
		return fmt.Errorf("expiry must be canonical UTC seconds")
	}
	if !ordered(m.Authors) {
		return fmt.Errorf("authors must be unique and sorted")
	}
	for _, a := range m.Authors {
		if !nameRE.MatchString(a) {
			return fmt.Errorf("invalid author")
		}
	}
	var names []string
	components := map[string]bool{}
	for _, s := range m.Sources {
		if !nameRE.MatchString(s.Component) || !repoRE.MatchString(s.Repository) || !commitRE.MatchString(s.Commit) {
			return fmt.Errorf("invalid source")
		}
		if m.Action == "component-release" && s.Component == "network" {
			return fmt.Errorf("component release cannot promote the network")
		}
		components[s.Component] = true
		names = append(names, s.Component)
	}
	if !ordered(names) {
		return fmt.Errorf("sources must be unique and sorted by component")
	}
	if m.Action == "software-upgrade" && !components["network"] {
		return fmt.Errorf("software upgrade must identify network source")
	}
	names = nil
	for _, in := range m.Inputs {
		if !nameRE.MatchString(in.Name) || !hashRE.MatchString(in.SHA256) {
			return fmt.Errorf("invalid input")
		}
		names = append(names, in.Name)
	}
	if !ordered(names) {
		return fmt.Errorf("inputs must be unique and sorted")
	}
	names = nil
	var total int64
	for _, a := range m.Artifacts {
		if !nameRE.MatchString(a.Name) || !components[a.Component] || !nameRE.MatchString(a.Platform) ||
			!hashRE.MatchString(a.SHA256) || a.Length < 1 || a.Length > MaxArtifact {
			return fmt.Errorf("invalid artifact")
		}
		total += a.Length
		names = append(names, a.Name)
	}
	if !ordered(names) || total > MaxRelease {
		return fmt.Errorf("invalid artifact set or release size")
	}
	return nil
}

// ProposalMetadata binds an exact canonical manifest within Cosmos' 255-byte
// metadata limit. An eligible, authenticated proposal action is still required;
// this text alone never authorizes a release.
func ProposalMetadata(b []byte) (string, error) {
	if _, err := ParseManifest(b); err != nil {
		return "", err
	}
	return Schema + " " + Digest(b), nil
}
