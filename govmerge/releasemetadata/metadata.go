// Package releasemetadata prepares portable TUF signing requests from approved
// prepared candidate packages. It neither holds keys nor establishes current chain policy.
package releasemetadata

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type Inputs struct {
	Profile, Package, Root          []byte
	ProfilePin, PackagePin, RootPin string
	Files                           map[string][]byte
}
type Request struct {
	Schema        string `json:"schema"`
	PackageSHA256 string `json:"package_sha256"`
	ProfileSHA256 string `json:"profile_sha256"`
	RootSHA256    string `json:"root_sha256"`
	Role          string `json:"role"`
	Version       int64  `json:"version"`
	Expires       string `json:"expires"`
	Predecessor   []byte `json:"predecessor"`
	Unsigned      []byte `json:"unsigned"`
}

type document interface {
	ToBytes(bool) ([]byte, error)
	Sign(signature.Signer) (*metadata.Signature, error)
}

func exact(raw []byte, v any) error {
	if len(raw) == 0 || len(raw) > sub.MaxDocument {
		return fmt.Errorf("metadata document exceeds bound")
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return err
	}
	b, err := rv.Canonical(v)
	if err != nil || !bytes.Equal(b, raw) {
		return fmt.Errorf("metadata request must be canonical without unknown fields")
	}
	return nil
}
func (i Inputs) checked(now time.Time) (sub.PrereleasePackage, rv.Manifest, *metadata.Metadata[metadata.RootType], error) {
	p, m, err := sub.ReviewMetadataPackage(i.Profile, i.ProfilePin, i.Package, i.PackagePin, i.Files, now)
	if err != nil {
		return p, m, nil, err
	}
	root, err := checkedRoot(i.Root, i.RootPin, now, true)
	return p, m, root, err
}

func checkedRoot(raw []byte, pin string, now time.Time, requireCurrent bool) (*metadata.Metadata[metadata.RootType], error) {
	if len(raw) == 0 || len(raw) > rv.MaxDocument || len(pin) != 64 || rv.Digest(raw) != pin {
		return nil, fmt.Errorf("root fingerprint mismatch")
	}
	root, err := metadata.Root().FromBytes(raw)
	if err != nil {
		return nil, err
	}
	if !root.Signed.ConsistentSnapshot || root.Signed.Version < 1 || requireCurrent && !root.Signed.Expires.After(now) {
		return nil, fmt.Errorf("current consistent-snapshot root required")
	}
	for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
		v, ok := root.Signed.Roles[role]
		min := 1
		if role == "root" || role == "targets" {
			min = 2
		}
		if !ok || v.Threshold < min || v.Threshold > len(v.KeyIDs) {
			return nil, fmt.Errorf("insufficient root role threshold: %s", role)
		}
		seen := map[string]bool{}
		for _, id := range v.KeyIDs {
			key := root.Signed.Keys[id]
			if key == nil {
				return nil, fmt.Errorf("absent root role key")
			}
			actual, e := key.ID()
			if e != nil || actual != id {
				return nil, fmt.Errorf("root key ID differs from key material")
			}
			public, e := key.ToPublicKey()
			if e != nil {
				return nil, e
			}
			der, e := x509.MarshalPKIXPublicKey(public)
			if e != nil {
				return nil, e
			}
			fingerprint := rv.Digest(der)
			if seen[fingerprint] {
				return nil, fmt.Errorf("root role repeats the same public key")
			}
			seen[fingerprint] = true
		}
	}
	if err = root.VerifyDelegate("root", root); err != nil {
		return nil, err
	}
	return root, nil
}
func metaFile(version int64, raw []byte) *metadata.MetaFiles {
	hash, _ := hex.DecodeString(rv.Digest(raw))
	f := metadata.MetaFile(version)
	f.Length = int64(len(raw))
	f.Hashes = metadata.Hashes{"sha256": hash}
	return f
}

// Prepare emits no signatures. Snapshot and timestamp bind exact already signed
// predecessor bytes, so a partial or later changed signature set is rejected.
func Prepare(i Inputs, role string, version int64, expires string, predecessor []byte, now time.Time) ([]byte, error) {
	p, m, root, err := i.checked(now)
	if err != nil {
		return nil, err
	}
	end, err := time.Parse(time.RFC3339, expires)
	manifestEnd, _ := time.Parse(time.RFC3339, m.Expires)
	if err != nil || end.UTC().Format(time.RFC3339) != expires || !end.After(now) || end.After(manifestEnd) || end.After(root.Signed.Expires) || version < 1 {
		return nil, fmt.Errorf("invalid metadata version or expiry")
	}
	var d document
	switch role {
	case "targets":
		if len(predecessor) != 0 {
			return nil, fmt.Errorf("targets has no predecessor")
		}
		t := metadata.Targets(end)
		t.Signed.Version = version
		all := map[string][]byte{rv.Digest(p.Manifest) + ".manifest.json": p.Manifest, rv.Digest(p.Manifest) + ".evidence.json": p.Evidence}
		for name, data := range i.Files {
			if _, ok := all[name]; ok {
				return nil, fmt.Errorf("target name collision")
			}
			all[name] = data
		}
		for name, data := range all {
			target, e := metadata.TargetFile().FromBytes(name, data, "sha256")
			if e != nil {
				return nil, e
			}
			t.Signed.Targets[name] = target
		}
		d = t
	case "snapshot":
		t, err := validateTargets(i, predecessor, now)
		if err != nil {
			return nil, err
		}
		if end.After(t.Signed.Expires) {
			return nil, fmt.Errorf("snapshot outlives targets")
		}
		s := metadata.Snapshot(end)
		s.Signed.Version = version
		s.Signed.Meta = map[string]*metadata.MetaFiles{"targets.json": metaFile(t.Signed.Version, predecessor)}
		d = s
	case "timestamp":
		s, err := metadata.Snapshot().FromBytes(predecessor)
		if err != nil {
			return nil, err
		}
		if len(predecessor) > rv.MaxDocument || s.Signed.Type != "snapshot" || s.Signed.Version < 1 || len(s.Signed.Meta) != 1 || s.Signed.Meta["targets.json"] == nil || end.After(s.Signed.Expires) {
			return nil, fmt.Errorf("invalid snapshot predecessor")
		}
		if err = root.VerifyDelegate("snapshot", s); err != nil {
			return nil, err
		}
		ts := metadata.Timestamp(end)
		ts.Signed.Version = version
		ts.Signed.Meta = map[string]*metadata.MetaFiles{"snapshot.json": metaFile(s.Signed.Version, predecessor)}
		d = ts
	default:
		return nil, fmt.Errorf("unsupported metadata role")
	}
	unsigned, err := d.ToBytes(false)
	if err != nil {
		return nil, err
	}
	return rv.Canonical(Request{"upside-release-metadata-request/1", i.PackagePin, i.ProfilePin, i.RootPin, role, version, expires, predecessor, unsigned})
}

func validateRequest(i Inputs, raw []byte, pin string, now time.Time) (Request, error) {
	var r Request
	if len(pin) != 64 || rv.Digest(raw) != pin {
		return r, fmt.Errorf("approved metadata request fingerprint mismatch")
	}
	if err := exact(raw, &r); err != nil {
		return r, err
	}
	expected, err := Prepare(i, r.Role, r.Version, r.Expires, r.Predecessor, now)
	if err != nil {
		return r, err
	}
	if !bytes.Equal(raw, expected) {
		return r, fmt.Errorf("metadata request differs from selected inputs")
	}
	return r, nil
}

// Review validates before a command is allowed to load a private key.
func Review(i Inputs, raw []byte, pin string, now time.Time) error {
	_, err := validateRequest(i, raw, pin, now)
	return err
}

func parse(role string, raw []byte) (document, error) {
	if len(raw) == 0 || len(raw) > rv.MaxDocument {
		return nil, fmt.Errorf("bounded metadata required")
	}
	switch role {
	case "targets":
		return metadata.Targets().FromBytes(raw)
	case "snapshot":
		return metadata.Snapshot().FromBytes(raw)
	case "timestamp":
		return metadata.Timestamp().FromBytes(raw)
	}
	return nil, fmt.Errorf("unsupported role")
}
func signatures(d document) *[]metadata.Signature {
	switch v := d.(type) {
	case *metadata.Metadata[metadata.TargetsType]:
		return &v.Signatures
	case *metadata.Metadata[metadata.SnapshotType]:
		return &v.Signatures
	case *metadata.Metadata[metadata.TimestampType]:
		return &v.Signatures
	}
	panic("internal metadata type")
}

func Sign(i Inputs, raw []byte, pin string, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	r, err := validateRequest(i, raw, pin, now)
	if err != nil {
		return nil, err
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("Ed25519 signing key required")
	}
	root, _ := metadata.Root().FromBytes(i.Root)
	public, err := metadata.KeyFromPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	keyID, err := public.ID()
	if err != nil {
		return nil, err
	}
	allowed := false
	for _, id := range root.Signed.Roles[r.Role].KeyIDs {
		if id == keyID {
			allowed = true
		}
	}
	if !allowed {
		return nil, fmt.Errorf("key is not enrolled for metadata role")
	}
	d, err := parse(r.Role, r.Unsigned)
	if err != nil {
		return nil, err
	}
	signer, err := signature.LoadSigner(key, crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	if _, err = d.Sign(signer); err != nil {
		return nil, err
	}
	return d.ToBytes(false)
}

// Assemble verifies every submitted signature and the root's threshold. It never
// silently ignores an unauthorized, invalid, duplicate or changed response.
func Assemble(i Inputs, raw []byte, pin string, responses [][]byte, now time.Time) ([]byte, error) {
	r, err := validateRequest(i, raw, pin, now)
	if err != nil {
		return nil, err
	}
	if len(responses) == 0 || len(responses) > 32 {
		return nil, fmt.Errorf("bounded signature responses required")
	}
	root, _ := metadata.Root().FromBytes(i.Root)
	out, _ := parse(r.Role, r.Unsigned)
	seen := map[string]bool{}
	for _, response := range responses {
		d, err := parse(r.Role, response)
		if err != nil {
			return nil, err
		}
		sigs := append([]metadata.Signature{}, (*signatures(d))...)
		*signatures(d) = []metadata.Signature{}
		unsigned, err := d.ToBytes(false)
		if err != nil || !bytes.Equal(unsigned, r.Unsigned) || len(sigs) != 1 {
			return nil, fmt.Errorf("signature response changes selected metadata")
		}
		sig := sigs[0]
		allowed := false
		for _, id := range root.Signed.Roles[r.Role].KeyIDs {
			if id == sig.KeyID {
				allowed = true
			}
		}
		if !allowed || seen[sig.KeyID] {
			return nil, fmt.Errorf("duplicate or unauthorized metadata signer")
		}
		seen[sig.KeyID] = true
		// Verify each response with a one-key delegate, then the full root below.
		single, _ := metadata.Root().FromBytes(i.Root)
		single.Signed.Roles[r.Role].KeyIDs = []string{sig.KeyID}
		single.Signed.Roles[r.Role].Threshold = 1
		*signatures(d) = sigs
		if err = single.VerifyDelegate(r.Role, d); err != nil {
			return nil, err
		}
		*signatures(out) = append(*signatures(out), sig)
	}
	sort.Slice(*signatures(out), func(a, b int) bool { return (*signatures(out))[a].KeyID < (*signatures(out))[b].KeyID })
	if err = root.VerifyDelegate(r.Role, out); err != nil {
		return nil, err
	}
	return out.ToBytes(false)
}

func validateTargets(i Inputs, raw []byte, now time.Time) (*metadata.Metadata[metadata.TargetsType], error) {
	if len(raw) > rv.MaxDocument {
		return nil, fmt.Errorf("targets exceeds bound")
	}
	t, err := metadata.Targets().FromBytes(raw)
	if err != nil {
		return nil, err
	}
	expected, err := Prepare(i, "targets", t.Signed.Version, t.Signed.Expires.UTC().Format(time.RFC3339), nil, now)
	if err != nil {
		return nil, err
	}
	var r Request
	if err = exact(expected, &r); err != nil {
		return nil, err
	}
	unsigned := *t
	unsigned.Signatures = []metadata.Signature{}
	b, err := unsigned.ToBytes(false)
	if err != nil || !bytes.Equal(b, r.Unsigned) {
		return nil, fmt.Errorf("targets do not match approved package")
	}
	root, _ := metadata.Root().FromBytes(i.Root)
	if err = root.VerifyDelegate("targets", t); err != nil {
		return nil, err
	}
	return t, nil
}

// Repository returns a complete immutable repository generation for local staging.
// Activation and hosted transport are separate; clients still require live policy.
func Repository(i Inputs, targets, snapshot, timestamp []byte, now time.Time) (map[string][]byte, error) {
	p, _, root, err := i.checked(now)
	if err != nil {
		return nil, err
	}
	t, err := validateTargets(i, targets, now)
	if err != nil {
		return nil, err
	}
	s, err := metadata.Snapshot().FromBytes(snapshot)
	if err != nil {
		return nil, err
	}
	ts, err := metadata.Timestamp().FromBytes(timestamp)
	if err != nil {
		return nil, err
	}
	for _, v := range []struct {
		role      string
		version   int64
		expires   time.Time
		prev, raw []byte
	}{{"snapshot", s.Signed.Version, s.Signed.Expires, targets, snapshot}, {"timestamp", ts.Signed.Version, ts.Signed.Expires, snapshot, timestamp}} {
		request, err := Prepare(i, v.role, v.version, v.expires.UTC().Format(time.RFC3339), v.prev, now)
		if err != nil {
			return nil, err
		}
		var r Request
		if err = exact(request, &r); err != nil {
			return nil, err
		}
		d, err := parse(v.role, v.raw)
		if err != nil {
			return nil, err
		}
		if err = root.VerifyDelegate(v.role, d); err != nil {
			return nil, err
		}
		*signatures(d) = []metadata.Signature{}
		b, err := d.ToBytes(false)
		if err != nil || !bytes.Equal(b, r.Unsigned) {
			return nil, fmt.Errorf("metadata predecessor or content differs")
		}
	}
	result := map[string][]byte{fmt.Sprintf("metadata/%d.root.json", root.Signed.Version): i.Root, fmt.Sprintf("metadata/%d.targets.json", t.Signed.Version): targets, fmt.Sprintf("metadata/%d.snapshot.json", s.Signed.Version): snapshot, "metadata/timestamp.json": timestamp}
	add := func(name string, b []byte) { result["targets/"+rv.Digest(b)+"."+name] = b }
	add(rv.Digest(p.Manifest)+".manifest.json", p.Manifest)
	add(rv.Digest(p.Manifest)+".evidence.json", p.Evidence)
	for name, b := range i.Files {
		add(name, b)
	}
	return result, nil
}
