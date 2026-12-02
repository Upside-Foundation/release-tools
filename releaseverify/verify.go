package releaseverify

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
)

const (
	MaintainerDomain = "upside/maintainer-release/v1\x00"
	BuilderDomain    = "upside/builder-release/v1\x00"
	AdmissionDomain  = "upside/proposal-admission/v1\x00"
)

// Policy is an already authenticated local trust input. Never load it from a
// publisher merely because its self-declared digest matches the manifest.
// Replacing this policy requires the prior authority, outside this first slice.
type Policy = rp.Policy

// Repository identity and component meaning come from prior policy, not labels
// chosen by a candidate. This prevents relabeling network code as a CLI release.
type ComponentRule = rp.ComponentRule
type Identity = rp.Identity
type Signature = rp.Signature

type Evidence struct {
	Schema      string      `json:"schema"`
	Maintainers []Signature `json:"maintainers"`
	Builders    []Signature `json:"builders"`
}

// Request comes from trusted client state or an explicit operator selection,
// never from the candidate itself. Sequence and predecessor bind one transition.
type Request struct {
	ChainID      string
	Channel      string
	NextSequence uint64
	Previous     string
	Now          time.Time
}

type GovernanceRequest struct {
	ManifestSHA256 string
	PolicySHA256   string
	ChainID        string
	Channel        string
	Action         string
	Sequence       uint64
	Previous       string
}

// GovernanceVerifier authenticates current registry authority. When policy
// requires a vote, it also proves proposal success, Foundation admission and the
// exact eligible action/manifest. REST agreement or a publisher-supplied approval
// flag is insufficient. Nil is rejected whenever a vote is required; managed
// stores additionally require this adapter on channels without voting.
type GovernanceVerifier interface {
	VerifyGovernance(context.Context, GovernanceRequest) error
}

func ParsePolicy(b []byte) (Policy, error) {
	var p Policy
	if err := decodeCanonical(b, &p); err != nil {
		return p, err
	}
	return p, p.Validate()
}

func ParseEvidence(b []byte) (Evidence, error) {
	var e Evidence
	if err := decodeCanonical(b, &e); err != nil {
		return e, err
	}
	if e.Schema != Schema {
		return e, fmt.Errorf("unsupported evidence schema")
	}
	return e, nil
}

func SigningMessage(domain, digest string) ([]byte, error) {
	if (domain != MaintainerDomain && domain != BuilderDomain && domain != AdmissionDomain) || !hashRE.MatchString(digest) {
		return nil, fmt.Errorf("invalid signature domain or digest")
	}
	return []byte(domain + digest), nil
}

func checkSignatures(domain, digest string, sigs []Signature, ids []Identity) ([]string, error) {
	message, err := SigningMessage(domain, digest)
	if err != nil {
		return nil, err
	}
	known := map[string]Identity{}
	for _, id := range ids {
		known[id.ID] = id
	}
	var accepted []string
	for _, s := range sigs {
		id, ok := known[s.Identity]
		if !ok {
			return nil, fmt.Errorf("unknown or revoked %s", s.Identity)
		}
		key, _ := hex.DecodeString(id.PublicKey)
		sig, err := hex.DecodeString(s.Value)
		if err != nil || len(sig) != ed25519.SignatureSize || hex.EncodeToString(sig) != s.Value || !ed25519.Verify(key, message, sig) {
			return nil, fmt.Errorf("invalid signature from %s", s.Identity)
		}
		accepted = append(accepted, s.Identity)
	}
	if !ordered(accepted) || len(accepted) < 2 {
		return nil, fmt.Errorf("need two distinct authorized signatures in sorted order")
	}
	return accepted, nil
}

// VerifyAuthorization verifies the manifest, builder attestations and maintainer
// approvals against external policy and client state. Call VerifyArtifacts too,
// or use FetchRelease, which requires both layers before returning any payload.
func VerifyAuthorization(ctx context.Context, manifestBytes []byte, p Policy, e Evidence, req Request, gov GovernanceVerifier) (Manifest, error) {
	m, err := verifyCandidateApprovals(manifestBytes, p, e, req)
	if err != nil {
		return m, err
	}
	// A supplied adapter also authenticates current registry state on channels
	// without voting. Submission preparation never enters this authorization path.
	if gov != nil || m.Channel != "dev" {
		if gov == nil {
			return m, fmt.Errorf("authenticated governance verifier required")
		}
		g := GovernanceRequest{Digest(manifestBytes), m.PolicySHA256, m.ChainID, m.Channel, m.Action, m.Sequence, m.Previous}
		if err := gov.VerifyGovernance(ctx, g); err != nil {
			return m, fmt.Errorf("governance: %w", err)
		}
	}
	return m, nil
}

// VerifySubmissionApprovals verifies the pre-vote signatures and exact proposal
// consent. It does not authorize publication, installation, or policy adoption.
// Callers must separately establish current policy, readiness and actual bytes.
func VerifySubmissionApprovals(manifest, admission []byte, p Policy, e Evidence, req Request) (AdmissionBody, error) {
	m, err := verifyCandidateApprovals(manifest, p, e, req)
	if err != nil {
		return AdmissionBody{}, err
	}
	g := GovernanceRequest{Digest(manifest), m.PolicySHA256, m.ChainID, m.Channel, m.Action, m.Sequence, m.Previous}
	return VerifyAdmission(admission, manifest, p, g, req.Now)
}

func verifyCandidateApprovals(manifestBytes []byte, p Policy, e Evidence, req Request) (Manifest, error) {
	m, err := ReviewCandidate(manifestBytes, p, req)
	if err != nil {
		return m, err
	}
	if e.Schema != Schema {
		return m, fmt.Errorf("unsupported evidence schema")
	}
	digest := Digest(manifestBytes)
	if _, err := checkSignatures(BuilderDomain, digest, e.Builders, p.Builders); err != nil {
		return m, fmt.Errorf("builders: %w", err)
	}
	approvers, err := checkSignatures(MaintainerDomain, digest, e.Maintainers, p.Maintainers)
	if err != nil {
		return m, fmt.Errorf("maintainers: %w", err)
	}
	nonAuthor := false
	for _, id := range approvers {
		if !slices.Contains(m.Authors, id) {
			nonAuthor = true
		}
	}
	if !nonAuthor {
		return m, fmt.Errorf("at least one approver must not author the candidate")
	}
	return m, nil
}

// ReviewApprovals checks local release signatures against an independently
// selected policy snapshot. It does not authenticate current policy or authorize
// publication/installation; those callers must use VerifyAuthorization.
func ReviewApprovals(manifest []byte, p Policy, e Evidence, req Request) (Manifest, error) {
	return verifyCandidateApprovals(manifest, p, e, req)
}

// ReviewCandidate validates unsigned candidate structure against an independently
// selected policy and transition. It does not verify approvals or grant authority.
func ReviewCandidate(manifestBytes []byte, p Policy, req Request) (Manifest, error) {
	m, err := ParseManifest(manifestBytes)
	if err != nil {
		return m, err
	}
	if err := p.Validate(); err != nil {
		return m, err
	}
	policyBytes, _ := Canonical(p)
	if m.PolicySHA256 != Digest(policyBytes) || m.ChainID != p.ChainID || m.ChainID != req.ChainID ||
		m.Channel != req.Channel || m.Sequence != req.NextSequence || m.Previous != req.Previous || req.Now.IsZero() {
		return m, fmt.Errorf("candidate does not match trusted policy or requested transition")
	}
	components := map[string]ComponentRule{}
	for _, c := range p.Components {
		components[c.Component] = c
	}
	for _, source := range m.Sources {
		c, ok := components[source.Component]
		if !ok || c.Repository != source.Repository || (m.Action == "component-release" && c.Network) {
			return m, fmt.Errorf("candidate source is outside the approved component policy")
		}
	}
	exp, _ := time.Parse(time.RFC3339, m.Expires)
	if !req.Now.Before(exp) {
		return m, fmt.Errorf("manifest expired")
	}
	return m, nil
}

// VerifyArtifacts rejects incomplete, mixed, extra and changed files. The caller
// must install these same verified bytes, not reopen mutable publisher paths.
func VerifyArtifacts(m Manifest, files map[string][]byte) error {
	if err := m.Validate(); err != nil {
		return err
	}
	if len(files) != len(m.Artifacts) {
		return fmt.Errorf("incomplete or extra release members")
	}
	for _, a := range m.Artifacts {
		b, ok := files[a.Name]
		if !ok || int64(len(b)) != a.Length || Digest(b) != a.SHA256 {
			return fmt.Errorf("artifact %s differs from approved bytes", a.Name)
		}
	}
	return nil
}
