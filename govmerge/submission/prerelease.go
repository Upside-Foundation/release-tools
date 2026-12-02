package submission

import (
	"bytes"
	"encoding/json"
	"fmt"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	gov "github.com/Upside-Foundation/release-tools/releaseverify/governance"
	"time"
)

const PrereleaseProfileSchema = "upside-prerelease-profile/1"
const PrereleaseCandidateSchema = "upside-prerelease-candidate/1"

// PrereleaseProfile is an independently pinned preparation snapshot, not live
// registry proof. No submission wallet, RPC credential or transaction is needed.
type PrereleaseProfile struct {
	Schema    string  `json:"schema"`
	Bootstrap []byte  `json:"bootstrap"`
	Policy    []byte  `json:"policy"`
	Checks    []Check `json:"checks"`
}

func parsePreparationProfile(raw []byte, pin string) (Profile, error) {
	var kind struct {
		Schema string `json:"schema"`
	}
	if len(raw) > MaxDocument || json.Unmarshal(raw, &kind) != nil {
		return Profile{}, fmt.Errorf("invalid preparation profile")
	}
	if kind.Schema != PrereleaseProfileSchema {
		return parseProfile(raw, pin)
	}
	var p PrereleaseProfile
	if !digest(pin) || rv.Digest(raw) != pin {
		return Profile{}, fmt.Errorf("profile fingerprint mismatch")
	}
	if e := exact(raw, MaxDocument, &p); e != nil {
		return Profile{}, e
	}
	b, e := rp.ParseBootstrap(p.Bootstrap)
	if e != nil {
		return Profile{}, e
	}
	pol, e := rv.ParsePolicy(p.Policy)
	if e != nil {
		return Profile{}, e
	}
	if pol.ChainID != b.ChainID || (b.Channel != "dev" && !(b.Channel == "testnet" && !pol.TestnetGovernance)) {
		return Profile{}, fmt.Errorf("prerelease preparation requires dev or currently ungated testnet")
	}
	if len(p.Checks) < 1 || len(p.Checks) > 32 {
		return Profile{}, fmt.Errorf("required checks missing or too numerous")
	}
	seen := map[string]bool{}
	for _, c := range p.Checks {
		if c.Name == "" || len(c.Name) > 128 || c.Version == "" || len(c.Version) > 128 || seen[c.Name] {
			return Profile{}, fmt.Errorf("invalid required readiness checks")
		}
		seen[c.Name] = true
	}
	return Profile{Schema: p.Schema, Bootstrap: p.Bootstrap, Policy: p.Policy, Checks: p.Checks}, nil
}

func IsPrereleasePreparation(raw []byte, pin string) (bool, error) {
	p, e := parsePreparationProfile(raw, pin)
	return p.Schema == PrereleaseProfileSchema, e
}

func validatePrerelease(c Candidate, p Profile, m rv.Manifest, now time.Time) error {
	if c.Schema != PrereleaseCandidateSchema || c.Admission != (rv.AdmissionBody{}) || c.Transaction != (CandidateTransaction{}) {
		return fmt.Errorf("prerelease cannot contain proposal consent or a wallet transaction")
	}
	start, e := time.Parse(time.RFC3339, c.NotBefore)
	end, _ := time.Parse(time.RFC3339, m.Expires)
	if e != nil || start.IsZero() || start.UTC().Format(time.RFC3339) != c.NotBefore || start.After(now) || !end.After(start) {
		return fmt.Errorf("invalid prerelease approval window")
	}
	return verifyReadiness(p, candidateReadiness(c), m, rv.AdmissionBody{NotBefore: c.NotBefore})
}

// PrereleasePackage contains existing verifier documents. It is ready for the
// publication pipeline, not authorized by a current registry proof or TUF root.
type PrereleasePackage struct {
	Schema          string `json:"schema"`
	CandidateSHA256 string `json:"candidate_sha256"`
	ProfileSHA256   string `json:"profile_sha256"`
	Manifest        []byte `json:"manifest"`
	Evidence        []byte `json:"evidence"`
	Readiness       []byte `json:"readiness"`
	ClientCandidate []byte `json:"client_candidate"`
}

func assemblePrerelease(c Candidate, p Profile, pin string, files map[string][]byte, e rv.Evidence, now time.Time) ([]byte, error) {
	manifest := candidateManifest(c)
	m, err := rv.ParseManifest(manifest)
	if err != nil {
		return nil, err
	}
	pol, _ := rv.ParsePolicy(p.Policy)
	if _, err = rv.ReviewApprovals(manifest, pol, e, rv.Request{ChainID: m.ChainID, Channel: m.Channel, NextSequence: m.Sequence, Previous: m.Previous, Now: now}); err != nil {
		return nil, err
	}
	if err = rv.VerifyArtifacts(m, files); err != nil {
		return nil, err
	}
	evidence, _ := rv.Canonical(e)
	client, _ := rv.Canonical(gov.ClientCandidate{Schema: gov.ClientCandidateSchema, Manifest: manifest})
	return rv.Canonical(PrereleasePackage{"upside-prerelease-package/1", pin, c.ProfileSHA256, manifest, evidence, candidateReadiness(c), client})
}

// PrereleaseDocuments extracts public documents only from a canonical package.
// Callers must obtain the package from AssembleCandidate for the selected inputs.
func PrereleaseDocuments(raw []byte) (map[string][]byte, error) {
	var p PrereleasePackage
	if e := exact(raw, MaxDocument, &p); e != nil {
		return nil, e
	}
	if p.Schema != "upside-prerelease-package/1" || !digest(p.CandidateSHA256) || !digest(p.ProfileSHA256) {
		return nil, fmt.Errorf("invalid prerelease package")
	}
	var c gov.ClientCandidate
	if e := exact(p.ClientCandidate, gov.MaxClientCandidate, &c); e != nil {
		return nil, e
	}
	if c.Schema != gov.ClientCandidateSchema || len(c.Admission) != 0 || c.ProposalID != 0 || !bytes.Equal(c.Manifest, p.Manifest) {
		return nil, fmt.Errorf("prerelease client selection contains proposal authority")
	}
	return map[string][]byte{"package.json": raw, "release-manifest.json": p.Manifest, "release-evidence.json": p.Evidence, "readiness.json": p.Readiness, "client-candidate.json": p.ClientCandidate}, nil
}

// ReviewPrereleasePackage verifies the prepared bytes against an independently
// selected profile. It does not replace current registry verification.
func ReviewPrereleasePackage(profile []byte, profilePin string, raw []byte, pin string, files map[string][]byte, now time.Time) (PrereleasePackage, rv.Manifest, error) {
	var p PrereleasePackage
	var m rv.Manifest
	if !digest(pin) || rv.Digest(raw) != pin {
		return p, m, fmt.Errorf("package fingerprint mismatch")
	}
	if _, err := PrereleaseDocuments(raw); err != nil {
		return p, m, err
	}
	if err := exact(raw, MaxDocument, &p); err != nil {
		return p, m, err
	}
	profileValue, err := parsePreparationProfile(profile, profilePin)
	if err != nil {
		return p, m, err
	}
	if profileValue.Schema != PrereleaseProfileSchema || p.ProfileSHA256 != profilePin {
		return p, m, fmt.Errorf("package requires its selected prerelease profile")
	}
	m, err = rv.ParseManifest(p.Manifest)
	if err != nil {
		return p, m, err
	}
	b, _ := rp.ParseBootstrap(profileValue.Bootstrap)
	if m.ChainID != b.ChainID || m.Channel != b.Channel || m.PolicySHA256 != rv.Digest(profileValue.Policy) || m.ReadinessSHA256 != rv.Digest(p.Readiness) {
		return p, m, fmt.Errorf("package scope or readiness differs")
	}
	policy, _ := rv.ParsePolicy(profileValue.Policy)
	evidence, err := rv.ParseEvidence(p.Evidence)
	if err != nil {
		return p, m, err
	}
	if _, err = rv.ReviewApprovals(p.Manifest, policy, evidence, rv.Request{ChainID: m.ChainID, Channel: m.Channel, NextSequence: m.Sequence, Previous: m.Previous, Now: now}); err != nil {
		return p, m, err
	}
	if err = verifyReadiness(profileValue, p.Readiness, m, rv.AdmissionBody{NotBefore: now.UTC().Truncate(time.Second).Format(time.RFC3339)}); err != nil {
		return p, m, err
	}
	return p, m, rv.VerifyArtifacts(m, files)
}
