// Package releasepolicy defines release authority shared by the chain registry
// and installer. It executes no side effects.
package releasepolicy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"

	"github.com/oasisprotocol/curve25519-voi/curve"
)

const PolicySchema = "upside-release/1"
const MaxPolicy = 16 << 10

var nameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,127}$`)
var repoRE = regexp.MustCompile(`^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$`)
var hashRE = regexp.MustCompile(`^[a-f0-9]{64}$`)

type Policy struct {
	Schema            string          `json:"schema"`
	ChainID           string          `json:"chain_id"`
	TestnetGovernance bool            `json:"testnet_governance"`
	Components        []ComponentRule `json:"components"`
	Maintainers       []Identity      `json:"maintainers"`
	Builders          []Identity      `json:"builders"`
}
type ComponentRule struct {
	Component  string `json:"component"`
	Repository string `json:"repository"`
	Network    bool   `json:"network"`
}
type Identity struct {
	ID            string `json:"id"`
	Administrator string `json:"administrator"`
	PublicKey     string `json:"public_key"`
}
type Signature struct {
	Identity string `json:"identity"`
	Value    string `json:"value"`
}

func ordered(values []string) bool {
	if len(values) == 0 || !slices.IsSorted(values) {
		return false
	}
	for i, v := range values {
		if v == "" || i > 0 && v == values[i-1] {
			return false
		}
	}
	return true
}
func (p Policy) Validate() error {
	if p.Schema != PolicySchema || !nameRE.MatchString(p.ChainID) || len(p.Maintainers) != 3 || len(p.Builders) < 2 {
		return fmt.Errorf("policy requires three maintainers and at least two builders")
	}
	var components []string
	for _, c := range p.Components {
		if !nameRE.MatchString(c.Component) || !repoRE.MatchString(c.Repository) || (c.Network && c.Component != "network") || (!c.Network && c.Component == "network") {
			return fmt.Errorf("invalid component policy")
		}
		components = append(components, c.Component)
	}
	if !ordered(components) {
		return fmt.Errorf("component policy must be unique and sorted")
	}
	allKeys := map[string]bool{}
	for _, group := range [][]Identity{p.Maintainers, p.Builders} {
		var ids []string
		admins := map[string]bool{}
		for _, id := range group {
			key, err := hex.DecodeString(id.PublicKey)
			if err != nil || len(key) != ed25519.PublicKeySize || !hashRE.MatchString(id.PublicKey) || allKeys[id.PublicKey] || !nameRE.MatchString(id.ID) || !nameRE.MatchString(id.Administrator) || admins[id.Administrator] {
				return fmt.Errorf("duplicate or invalid authority/key/administrator")
			}
			// Byte uniqueness alone is not key uniqueness. Reject alternate point
			// encodings and keys outside the nonidentity prime-order subgroup.
			// These checks operate only on public data, using the pinned curve
			// implementation already used by the consensus dependency tree.
			compressed, err := curve.NewCompressedEdwardsYFromBytes(key)
			if err != nil || !compressed.IsCanonicalVartime() {
				return fmt.Errorf("noncanonical authority key")
			}
			point, err := new(curve.EdwardsPoint).SetCompressedY(compressed)
			if err != nil || point.IsSmallOrder() || !point.IsTorsionFree() {
				return fmt.Errorf("invalid or weak authority key")
			}
			allKeys[id.PublicKey] = true
			admins[id.Administrator] = true
			ids = append(ids, id.ID)
		}
		if !ordered(ids) {
			return fmt.Errorf("authority identities must be unique and sorted")
		}
	}
	return nil
}
func Canonical(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
func Digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func decode(raw []byte, limit int, v any) error {
	if len(raw) == 0 || len(raw) > limit {
		return fmt.Errorf("document outside size bound")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	b, err := Canonical(v)
	if err != nil || d.Decode(new(any)) != io.EOF || !bytes.Equal(b, raw) {
		return fmt.Errorf("noncanonical document")
	}
	return nil
}
func ParsePolicy(raw []byte) (Policy, error) {
	var p Policy
	if err := decode(raw, MaxPolicy, &p); err != nil {
		return p, err
	}
	return p, p.Validate()
}
