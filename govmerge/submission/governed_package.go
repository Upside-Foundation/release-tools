package submission

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	g "github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

const GovernedPackageSchema = "upside-governed-candidate-package/1"

// GovernedPackage freezes the submitted request and selected proposal for local
// metadata preparation. A proposal ID is selection, never proof of a passed vote.
// Official publication still requires the authenticated client/relay path.
type GovernedPackage struct {
	Schema          string `json:"schema"`
	ProfileSHA256   string `json:"profile_sha256"`
	RequestSHA256   string `json:"request_sha256"`
	Request         []byte `json:"request"`
	ClientCandidate []byte `json:"client_candidate"`
}

func PrepareGovernedPackage(profile []byte, profilePin string, request []byte, requestPin string, proposal uint64, files map[string][]byte, now time.Time) ([]byte, error) {
	p, err := parseProfile(profile, profilePin)
	if err != nil {
		return nil, err
	}
	r, _, err := verifyRequest(p, request, requestPin, files, now)
	if err != nil {
		return nil, err
	}
	if proposal == 0 {
		return nil, fmt.Errorf("explicit submitted proposal identity required")
	}
	c, err := rv.Canonical(g.ClientCandidate{Schema: g.ClientCandidateSchema, Manifest: r.Manifest, Admission: r.Admission, ProposalID: proposal})
	if err != nil {
		return nil, err
	}
	raw, err := rv.Canonical(GovernedPackage{GovernedPackageSchema, profilePin, requestPin, request, c})
	if err != nil {
		return nil, err
	}
	if _, _, err = ReviewMetadataPackage(profile, profilePin, raw, rv.Digest(raw), files, now); err != nil {
		return nil, err
	}
	return raw, nil
}

func governedPackage(raw []byte) (GovernedPackage, Request, g.ClientCandidate, error) {
	var p GovernedPackage
	var r Request
	var c g.ClientCandidate
	if err := exact(raw, MaxDocument, &p); err != nil {
		return p, r, c, err
	}
	if p.Schema != GovernedPackageSchema || !digest(p.ProfileSHA256) || !digest(p.RequestSHA256) || rv.Digest(p.Request) != p.RequestSHA256 {
		return p, r, c, fmt.Errorf("invalid governed candidate package")
	}
	if err := exact(p.Request, MaxDocument, &r); err != nil {
		return p, r, c, err
	}
	if err := exact(p.ClientCandidate, g.MaxClientCandidate, &c); err != nil {
		return p, r, c, err
	}
	if c.Schema != g.ClientCandidateSchema || c.ProposalID == 0 || !bytes.Equal(c.Manifest, r.Manifest) || !bytes.Equal(c.Admission, r.Admission) {
		return p, r, c, fmt.Errorf("client selection differs from submitted request")
	}
	return p, r, c, nil
}

// MetadataDocuments extracts typed public data; it does not validate approvals
// or current authority. ReviewMetadataPackage is required before using it.
func MetadataDocuments(raw []byte) (map[string][]byte, error) {
	var kind struct {
		Schema string `json:"schema"`
	}
	if len(raw) > MaxDocument || json.Unmarshal(raw, &kind) != nil {
		return nil, fmt.Errorf("invalid package")
	}
	if kind.Schema == "upside-prerelease-package/1" {
		return PrereleaseDocuments(raw)
	}
	p, r, _, err := governedPackage(raw)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{"package.json": raw, "release-manifest.json": r.Manifest, "release-evidence.json": r.Evidence, "readiness.json": r.Readiness, "client-candidate.json": p.ClientCandidate, "submission-request.json": p.Request}, nil
}

// ReviewMetadataPackage checks an enrolled preparation snapshot and exact bytes.
// The normalized result shares the prerelease transport fields for TUF assembly;
// its schema still identifies the governed path. It grants no live authority.
func ReviewMetadataPackage(profile []byte, profilePin string, raw []byte, pin string, files map[string][]byte, now time.Time) (PrereleasePackage, rv.Manifest, error) {
	var out PrereleasePackage
	var m rv.Manifest
	if !digest(pin) || rv.Digest(raw) != pin {
		return out, m, fmt.Errorf("package fingerprint mismatch")
	}
	var kind struct {
		Schema string `json:"schema"`
	}
	if len(raw) > MaxDocument || json.Unmarshal(raw, &kind) != nil {
		return out, m, fmt.Errorf("invalid package")
	}
	if kind.Schema == "upside-prerelease-package/1" {
		return ReviewPrereleasePackage(profile, profilePin, raw, pin, files, now)
	}
	p, r, _, err := governedPackage(raw)
	if err != nil {
		return out, m, err
	}
	if p.ProfileSHA256 != profilePin {
		return out, m, fmt.Errorf("governed package profile differs")
	}
	prepared, err := parseProfile(profile, profilePin)
	if err != nil {
		return out, m, err
	}
	if _, _, err = verifyRequest(prepared, p.Request, p.RequestSHA256, files, now); err != nil {
		return out, m, err
	}
	m, err = rv.ParseManifest(r.Manifest)
	if err != nil {
		return out, m, err
	}
	out = PrereleasePackage{Schema: p.Schema, CandidateSHA256: p.RequestSHA256, ProfileSHA256: p.ProfileSHA256, Manifest: r.Manifest, Evidence: r.Evidence, Readiness: r.Readiness, ClientCandidate: p.ClientCandidate}
	return out, m, rv.VerifyArtifacts(m, files)
}

func PreparationScope(profile []byte, pin string) (rp.Bootstrap, error) {
	p, err := parsePreparationProfile(profile, pin)
	if err != nil {
		return rp.Bootstrap{}, err
	}
	return rp.ParseBootstrap(p.Bootstrap)
}
