package submission

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"time"

	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const CandidateSchema = "upside-submission-candidate/1"
const CandidateReviewDomain = "upside/candidate-review/v1\x00"

// Candidate is a frozen unsigned preparation record. Its digest selects the
// review job; the existing release/admission signature domains remain unchanged.
// Neither this record nor its locally supplied profile establishes live policy.
type Candidate struct {
	Schema        string               `json:"schema"`
	ProfileSHA256 string               `json:"profile_sha256"`
	Manifest      json.RawMessage      `json:"manifest"`
	Readiness     json.RawMessage      `json:"readiness"`
	Admission     rv.AdmissionBody     `json:"admission,omitzero"`
	Transaction   CandidateTransaction `json:"transaction,omitzero"`
	NotBefore     string               `json:"not_before,omitempty"`
}

type CandidateTransaction struct {
	AccountSequence uint64 `json:"account_sequence"`
	Gas             uint64 `json:"gas"`
	Fee             string `json:"fee"`
	Deposit         string `json:"deposit"`
	TimeoutHeight   uint64 `json:"timeout_height"`
}

// CandidatePlan contains selected source/artifact identities and already
// completed readiness evidence. Preparation hashes the supplied artifact bytes;
// it never executes builds, infers passed checks, signs or uses network access.
type CandidatePlan struct {
	Action      string
	Sequence    uint64
	Previous    string
	Expires     string
	Authors     []string
	Sources     []rv.Source
	Inputs      []rv.Input
	Artifacts   []rv.Artifact
	Readiness   []byte
	NotBefore   string
	Summary     string
	Expedited   bool
	Upgrade     rv.UpgradeIntent
	Transaction CandidateTransaction
}

type CandidateMessage struct {
	Domain     string `json:"domain"`
	Digest     string `json:"digest"`
	MessageHex string `json:"message_hex"`
}
type CandidateSigningRequest struct {
	Schema          string             `json:"schema"`
	CandidateSHA256 string             `json:"candidate_sha256"`
	ProfileSHA256   string             `json:"profile_sha256"`
	Role            string             `json:"role"`
	Messages        []CandidateMessage `json:"messages"`
}
type CandidateResponse struct {
	Schema          string   `json:"schema"`
	CandidateSHA256 string   `json:"candidate_sha256"`
	ProfileSHA256   string   `json:"profile_sha256"`
	Role            string   `json:"role"`
	Identity        string   `json:"identity"`
	Signatures      []string `json:"signatures"`
}
type CandidateReview struct {
	Schema              string                    `json:"schema"`
	Scope               string                    `json:"scope"`
	CandidateSHA256     string                    `json:"candidate_sha256"`
	ProfileSHA256       string                    `json:"profile_sha256"`
	ManifestSHA256      string                    `json:"manifest_sha256"`
	AdmissionSHA256     string                    `json:"admission_sha256,omitempty"`
	Manifest            rv.Manifest               `json:"manifest"`
	Readiness           Readiness                 `json:"readiness"`
	Admission           rv.AdmissionBody          `json:"admission,omitzero"`
	Transaction         CandidateTransaction      `json:"transaction,omitzero"`
	Denom               string                    `json:"denom,omitempty"`
	MaxFee              string                    `json:"max_fee,omitempty"`
	MaxDeposit          string                    `json:"max_deposit,omitempty"`
	MaxGas              uint64                    `json:"max_gas,omitempty"`
	Maintainers         []string                  `json:"maintainers"`
	Builders            []string                  `json:"builders"`
	Signing             []CandidateSigningRequest `json:"signing"`
	Blockers            []string                  `json:"blockers"`
	ReadyForSubmission  bool                      `json:"ready_for_submission"`
	ReadyForPublication bool                      `json:"ready_for_publication,omitempty"`
	NotBefore           string                    `json:"not_before,omitempty"`
	Changes             []string                  `json:"changes"`
}

func PrepareCandidate(profile []byte, profilePin string, plan CandidatePlan, files map[string][]byte, now time.Time) ([]byte, error) {
	p, err := parsePreparationProfile(profile, profilePin)
	if err != nil {
		return nil, err
	}
	b, _ := rp.ParseBootstrap(p.Bootstrap)
	m := rv.Manifest{Schema: rv.Schema, ChainID: b.ChainID, Channel: b.Channel, Action: plan.Action, Sequence: plan.Sequence, Previous: plan.Previous, PolicySHA256: rv.Digest(p.Policy), Expires: plan.Expires, Authors: slices.Clone(plan.Authors), Sources: slices.Clone(plan.Sources), Inputs: slices.Clone(plan.Inputs), Artifacts: slices.Clone(plan.Artifacts), ReadinessSHA256: rv.Digest(plan.Readiness)}
	sort.Strings(m.Authors)
	sort.Slice(m.Sources, func(i, j int) bool { return m.Sources[i].Component < m.Sources[j].Component })
	sort.Slice(m.Inputs, func(i, j int) bool { return m.Inputs[i].Name < m.Inputs[j].Name })
	sort.Slice(m.Artifacts, func(i, j int) bool { return m.Artifacts[i].Name < m.Artifacts[j].Name })
	for i := range m.Artifacts {
		a := &m.Artifacts[i]
		data, ok := files[a.Name]
		if !ok {
			return nil, fmt.Errorf("artifact %s is missing", a.Name)
		}
		a.Length = int64(len(data))
		a.SHA256 = rv.Digest(data)
	}
	manifest, err := rv.Canonical(m)
	if err != nil {
		return nil, err
	}
	if p.Schema == PrereleaseProfileSchema {
		if plan.Summary != "" || plan.Expedited || plan.Upgrade != (rv.UpgradeIntent{}) || plan.Transaction != (CandidateTransaction{}) {
			return nil, fmt.Errorf("prerelease preparation does not accept proposal or transaction options")
		}
		raw, err := rv.Canonical(Candidate{Schema: PrereleaseCandidateSchema, ProfileSHA256: profilePin, Manifest: manifest, Readiness: bytes.Clone(plan.Readiness), NotBefore: plan.NotBefore})
		if err != nil {
			return nil, err
		}
		_, _, _, err = validateCandidate(profile, profilePin, raw, rv.Digest(raw), files, now)
		return raw, err
	}
	metadata, err := rv.ProposalMetadata(manifest)
	if err != nil {
		return nil, err
	}
	title := "Upside component release v1"
	if plan.Action == "software-upgrade" {
		title = "Upside software upgrade v1"
	}
	a := rv.AdmissionBody{Schema: rv.AdmissionSchema, ManifestSHA256: rv.Digest(manifest), PolicySHA256: m.PolicySHA256, ChainID: m.ChainID, Channel: m.Channel, Action: m.Action, Sequence: m.Sequence, Previous: m.Previous, Submitter: p.Wallet, NotBefore: plan.NotBefore, Expires: plan.Expires, Proposal: rv.ProposalIntent{Title: title, Summary: plan.Summary, Metadata: metadata, Expedited: plan.Expedited, Upgrade: plan.Upgrade}}
	c := Candidate{Schema: CandidateSchema, ProfileSHA256: profilePin, Manifest: json.RawMessage(manifest), Readiness: json.RawMessage(bytes.Clone(plan.Readiness)), Admission: a, Transaction: plan.Transaction}
	raw, err := rv.Canonical(c)
	if err != nil {
		return nil, err
	}
	if _, _, _, err = validateCandidate(profile, profilePin, raw, rv.Digest(raw), files, now); err != nil {
		return nil, err
	}
	return raw, nil
}

// RawMessage loses surrounding whitespace in its container. Restore the one
// canonical newline when using the existing signed document formats.
func candidateManifest(c Candidate) []byte  { return append(bytes.Clone(c.Manifest), '\n') }
func candidateReadiness(c Candidate) []byte { return append(bytes.Clone(c.Readiness), '\n') }

func validateCandidate(profile []byte, profilePin string, raw []byte, pin string, files map[string][]byte, now time.Time) (Candidate, Profile, rv.Manifest, error) {
	var c Candidate
	var m rv.Manifest
	p, err := parsePreparationProfile(profile, profilePin)
	if err != nil {
		return c, p, m, err
	}
	if !digest(pin) || rv.Digest(raw) != pin {
		return c, p, m, fmt.Errorf("candidate fingerprint differs from selected review; do not reuse prior responses")
	}
	if err = exact(raw, MaxDocument, &c); err != nil {
		return c, p, m, err
	}
	if c.ProfileSHA256 != profilePin || (p.Schema == PrereleaseProfileSchema && c.Schema != PrereleaseCandidateSchema) || (p.Schema != PrereleaseProfileSchema && (c.Schema != CandidateSchema || c.NotBefore != "")) {
		return c, p, m, fmt.Errorf("candidate profile or schema changed")
	}
	b, _ := rp.ParseBootstrap(p.Bootstrap)
	pol, _ := rv.ParsePolicy(p.Policy)
	manifest := candidateManifest(c)
	m, err = rv.ParseManifest(manifest)
	if err != nil {
		return c, p, m, err
	}
	_, err = rv.ReviewCandidate(manifest, pol, rv.Request{ChainID: b.ChainID, Channel: b.Channel, NextSequence: m.Sequence, Previous: m.Previous, Now: now})
	if err != nil {
		return c, p, m, err
	}
	if p.Schema == PrereleaseProfileSchema {
		if err = validatePrerelease(c, p, m, now); err != nil {
			return c, p, m, err
		}
		if files == nil {
			return c, p, m, fmt.Errorf("complete artifact bytes required")
		}
		return c, p, m, rv.VerifyArtifacts(m, files)
	}
	g := rv.GovernanceRequest{ManifestSHA256: rv.Digest(manifest), PolicySHA256: m.PolicySHA256, ChainID: m.ChainID, Channel: m.Channel, Action: m.Action, Sequence: m.Sequence, Previous: m.Previous}
	if err = rv.ReviewAdmission(c.Admission, manifest, pol, g, now); err != nil {
		return c, p, m, err
	}
	if c.Admission.Submitter != p.Wallet {
		return c, p, m, fmt.Errorf("candidate names a different submission wallet")
	}
	t := c.Transaction
	if t.Gas == 0 || t.Gas > p.MaxGas || t.TimeoutHeight < 2 {
		return c, p, m, fmt.Errorf("candidate transaction limits invalid")
	}
	if err = boundedAmount(t.Fee, p.MaxFee); err != nil {
		return c, p, m, err
	}
	if err = boundedAmount(t.Deposit, p.MaxDeposit); err != nil {
		return c, p, m, err
	}
	if m.Action == "software-upgrade" && t.TimeoutHeight >= uint64(c.Admission.Proposal.Upgrade.Height) {
		return c, p, m, fmt.Errorf("transaction timeout must precede upgrade height")
	}
	if err = verifyReadiness(p, candidateReadiness(c), m, c.Admission); err != nil {
		return c, p, m, err
	}
	if files == nil {
		return c, p, m, fmt.Errorf("complete artifact bytes required for candidate review")
	}
	if err = rv.VerifyArtifacts(m, files); err != nil {
		return c, p, m, err
	}
	return c, p, m, nil
}

func candidateSigning(c Candidate, pin, role string) (CandidateSigningRequest, error) {
	manifest := candidateManifest(c)
	body, _ := rv.Canonical(c.Admission)
	var domains, hashes []string
	switch role {
	case "maintainer":
		domains = []string{rv.MaintainerDomain, rv.AdmissionDomain}
		hashes = []string{rv.Digest(manifest), rv.Digest(body)}
		if c.Schema == PrereleaseCandidateSchema {
			domains = domains[:1]
			hashes = hashes[:1]
		}
	case "builder":
		domains = []string{rv.BuilderDomain}
		hashes = []string{rv.Digest(manifest)}
	default:
		return CandidateSigningRequest{}, fmt.Errorf("role must be maintainer or builder")
	}
	r := CandidateSigningRequest{Schema: "upside-candidate-signing/1", CandidateSHA256: pin, ProfileSHA256: c.ProfileSHA256, Role: role, Messages: []CandidateMessage{}}
	for i, d := range domains {
		msg, err := rv.SigningMessage(d, hashes[i])
		if err != nil {
			return r, err
		}
		r.Messages = append(r.Messages, CandidateMessage{d, hashes[i], hex.EncodeToString(msg)})
	}
	// This extra signature protects the portable review job, including fees,
	// sequence and profile. It does not extend chain release authorization;
	// downstream submission keeps the existing manifest/admission signatures.
	r.Messages = append(r.Messages, CandidateMessage{CandidateReviewDomain, pin, hex.EncodeToString([]byte(CandidateReviewDomain + role + "\x00" + pin))})
	return r, nil
}

func verifyCandidateResponse(c Candidate, p Profile, pin string, raw []byte) (CandidateResponse, error) {
	var r CandidateResponse
	if err := exact(raw, 16384, &r); err != nil {
		return r, err
	}
	if r.Schema != "upside-candidate-response/1" || r.CandidateSHA256 != pin || r.ProfileSHA256 != c.ProfileSHA256 {
		return r, fmt.Errorf("approval belongs to a different candidate/profile; new review required")
	}
	req, err := candidateSigning(c, pin, r.Role)
	if err != nil {
		return r, err
	}
	pol, _ := rv.ParsePolicy(p.Policy)
	ids := pol.Maintainers
	if r.Role == "builder" {
		ids = pol.Builders
	}
	var pub []byte
	for _, id := range ids {
		if id.ID == r.Identity {
			pub, _ = hex.DecodeString(id.PublicKey)
		}
	}
	if len(pub) != ed25519.PublicKeySize || len(r.Signatures) != len(req.Messages) {
		return r, fmt.Errorf("unknown %s identity or incomplete response", r.Role)
	}
	for i, encoded := range r.Signatures {
		sig, err := hex.DecodeString(encoded)
		msg, _ := hex.DecodeString(req.Messages[i].MessageHex)
		if err != nil || len(sig) != ed25519.SignatureSize || hex.EncodeToString(sig) != encoded || !ed25519.Verify(pub, msg, sig) {
			return r, fmt.Errorf("invalid %s signature from %s for selected candidate", r.Role, r.Identity)
		}
	}
	return r, nil
}

func ReviewPreparedCandidate(profile []byte, profilePin string, raw []byte, pin string, files map[string][]byte, responses [][]byte, now time.Time) (CandidateReview, error) {
	var out CandidateReview
	c, p, m, err := validateCandidate(profile, profilePin, raw, pin, files, now)
	if err != nil {
		return out, err
	}
	body, _ := rv.Canonical(c.Admission)
	var ready Readiness
	_ = json.Unmarshal(c.Readiness, &ready)
	out = CandidateReview{Schema: "upside-candidate-review/1", Scope: "local-preparation-only", CandidateSHA256: pin, ProfileSHA256: profilePin, ManifestSHA256: rv.Digest(candidateManifest(c)), AdmissionSHA256: rv.Digest(body), Manifest: m, Readiness: ready, Admission: c.Admission, Transaction: c.Transaction, Denom: p.Denom, MaxFee: p.MaxFee, MaxDeposit: p.MaxDeposit, MaxGas: p.MaxGas, Maintainers: []string{}, Builders: []string{}, Signing: []CandidateSigningRequest{}, Blockers: []string{}, Changes: []string{}}
	for _, role := range []string{"maintainer", "builder"} {
		req, e := candidateSigning(c, pin, role)
		if e != nil {
			return out, e
		}
		out.Signing = append(out.Signing, req)
	}
	if c.Schema == PrereleaseCandidateSchema {
		out.AdmissionSHA256 = ""
		out.NotBefore = c.NotBefore
	}
	if len(responses) > 64 {
		return out, fmt.Errorf("too many approval responses")
	}
	seen := map[string]bool{}
	for _, raw := range responses {
		r, e := verifyCandidateResponse(c, p, pin, raw)
		if e != nil {
			return out, e
		}
		id := r.Role + ":" + r.Identity
		if seen[id] {
			return out, fmt.Errorf("duplicate approval response from %s", id)
		}
		seen[id] = true
		if r.Role == "maintainer" {
			out.Maintainers = append(out.Maintainers, r.Identity)
		} else {
			out.Builders = append(out.Builders, r.Identity)
		}
	}
	sort.Strings(out.Maintainers)
	sort.Strings(out.Builders)
	if len(out.Builders) < 2 {
		out.Blockers = append(out.Blockers, fmt.Sprintf("Builder signatures: %d of 2 distinct authorized identities.", len(out.Builders)))
	}
	if len(out.Maintainers) < 2 {
		out.Blockers = append(out.Blockers, fmt.Sprintf("Maintainer approvals: %d of 2 distinct authorized identities.", len(out.Maintainers)))
	}
	nonAuthor := false
	for _, id := range out.Maintainers {
		if !slices.Contains(m.Authors, id) {
			nonAuthor = true
		}
	}
	if !nonAuthor {
		out.Blockers = append(out.Blockers, "At least one approving maintainer must not be an author.")
	}
	out.ReadyForSubmission = len(out.Blockers) == 0 && c.Schema == CandidateSchema
	out.ReadyForPublication = len(out.Blockers) == 0 && c.Schema == PrereleaseCandidateSchema
	if out.ReadyForSubmission || out.ReadyForPublication {
		if _, e := assembleCandidate(c, p, pin, files, responses, now); e != nil {
			return out, e
		}
	}
	return out, nil
}

// CandidateReceipt wraps externally produced signatures after full local review.
// It never loads a private key. Maintainers supply release, admission, then review;
// builders supply manifest then review. The final signature binds this exact job.
func CandidateReceipt(profile []byte, profilePin string, raw []byte, pin string, files map[string][]byte, role, identity string, signatures []string, now time.Time) ([]byte, error) {
	c, p, _, err := validateCandidate(profile, profilePin, raw, pin, files, now)
	if err != nil {
		return nil, err
	}
	r := CandidateResponse{"upside-candidate-response/1", pin, profilePin, role, identity, signatures}
	encoded, err := rv.Canonical(r)
	if err != nil {
		return nil, err
	}
	if _, err = verifyCandidateResponse(c, p, pin, encoded); err != nil {
		return nil, err
	}
	return encoded, nil
}

func AssembleCandidate(profile []byte, profilePin string, raw []byte, pin string, files map[string][]byte, responses [][]byte, now time.Time) ([]byte, error) {
	review, err := ReviewPreparedCandidate(profile, profilePin, raw, pin, files, responses, now)
	if err != nil {
		return nil, err
	}
	if !review.ReadyForSubmission && !review.ReadyForPublication {
		return nil, fmt.Errorf("candidate still requires approvals: %v", review.Blockers)
	}
	c, p, _, err := validateCandidate(profile, profilePin, raw, pin, files, now)
	if err != nil {
		return nil, err
	}
	return assembleCandidate(c, p, pin, files, responses, now)
}

func assembleCandidate(c Candidate, p Profile, pin string, files map[string][]byte, responses [][]byte, now time.Time) ([]byte, error) {
	e := rv.Evidence{Schema: rv.Schema, Maintainers: []rv.Signature{}, Builders: []rv.Signature{}}
	a := rv.Admission{Body: c.Admission, Signatures: []rv.Signature{}}
	for _, raw := range responses {
		r, err := verifyCandidateResponse(c, p, pin, raw)
		if err != nil {
			return nil, err
		}
		if r.Role == "maintainer" {
			e.Maintainers = append(e.Maintainers, rv.Signature{Identity: r.Identity, Value: r.Signatures[0]})
			if c.Schema == CandidateSchema {
				a.Signatures = append(a.Signatures, rv.Signature{Identity: r.Identity, Value: r.Signatures[1]})
			}
		} else {
			e.Builders = append(e.Builders, rv.Signature{Identity: r.Identity, Value: r.Signatures[0]})
		}
	}
	for _, group := range [][]rv.Signature{e.Maintainers, e.Builders, a.Signatures} {
		sort.Slice(group, func(i, j int) bool { return group[i].Identity < group[j].Identity })
	}
	if c.Schema == PrereleaseCandidateSchema {
		return assemblePrerelease(c, p, pin, files, e, now)
	}
	admission, _ := rv.Canonical(a)
	evidence, _ := rv.Canonical(e)
	t := c.Transaction
	raw, err := rv.Canonical(Request{Schema: "upside-submission-request/1", Manifest: candidateManifest(c), Admission: admission, Evidence: evidence, Readiness: candidateReadiness(c), AccountSequence: t.AccountSequence, Gas: t.Gas, Fee: t.Fee, Deposit: t.Deposit, TimeoutHeight: t.TimeoutHeight})
	if err != nil {
		return nil, err
	}
	if _, _, err = verifyRequest(p, raw, rv.Digest(raw), files, now); err != nil {
		return nil, err
	}
	return raw, nil
}

// CompareCandidates is informational. Both pins are selected by the reviewer;
// the old candidate may be expired. It cannot carry approvals into a new job.
func CompareCandidates(before []byte, beforePin string, after []byte, afterPin string) ([]string, error) {
	var a, b Candidate
	for _, v := range []struct {
		raw []byte
		pin string
		dst *Candidate
	}{{before, beforePin, &a}, {after, afterPin, &b}} {
		if !digest(v.pin) || rv.Digest(v.raw) != v.pin {
			return nil, fmt.Errorf("comparison fingerprint mismatch")
		}
		if err := exact(v.raw, MaxDocument, v.dst); err != nil {
			return nil, err
		}
		if v.dst.Schema != CandidateSchema && v.dst.Schema != PrereleaseCandidateSchema {
			return nil, fmt.Errorf("comparison schema mismatch")
		}
	}
	ma, err := rv.ParseManifest(candidateManifest(a))
	if err != nil {
		return nil, err
	}
	mb, err := rv.ParseManifest(candidateManifest(b))
	if err != nil {
		return nil, err
	}
	changes := []string{}
	if a.Schema != b.Schema || a.NotBefore != b.NotBefore {
		changes = append(changes, "Preparation path or approval window changed.")
	}
	for _, item := range []struct {
		name     string
		old, new any
	}{
		{"Profile", a.ProfileSHA256, b.ProfileSHA256}, {"Release identity or policy", []any{ma.ChainID, ma.Channel, ma.Action, ma.Sequence, ma.Previous, ma.PolicySHA256}, []any{mb.ChainID, mb.Channel, mb.Action, mb.Sequence, mb.Previous, mb.PolicySHA256}},
		{"Authors", ma.Authors, mb.Authors}, {"Sources and commits", ma.Sources, mb.Sources}, {"Build inputs", ma.Inputs, mb.Inputs}, {"Artifacts", ma.Artifacts, mb.Artifacts}, {"Readiness", a.Readiness, b.Readiness}, {"Expiry", ma.Expires, mb.Expires}, {"Proposal consent", a.Admission, b.Admission}, {"Transaction limits or sequence", a.Transaction, b.Transaction},
	} {
		old, _ := rv.Canonical(item.old)
		next, _ := rv.Canonical(item.new)
		if !bytes.Equal(old, next) {
			changes = append(changes, item.name+" changed.")
		}
	}
	if beforePin != afterPin {
		changes = append(changes, "Candidate changed: prior portable approval responses cannot be reused; request a new review.")
	}
	return changes, nil
}
