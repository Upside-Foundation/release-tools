package releaseverify

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const AdmissionSchema = "upside-proposal-admission/1"

// Admission is pre-submission consent from the already enrolled maintainers.
// It does not prove readiness, a successful vote, inclusion, or an installation.
// Release approvals and builder signatures remain independently required.
type Admission struct {
	Body       AdmissionBody `json:"body"`
	Signatures []Signature   `json:"signatures"`
}

type AdmissionBody struct {
	Schema         string         `json:"schema"`
	ManifestSHA256 string         `json:"manifest_sha256"`
	PolicySHA256   string         `json:"policy_sha256"`
	ChainID        string         `json:"chain_id"`
	Channel        string         `json:"channel"`
	Action         string         `json:"action"`
	Sequence       uint64         `json:"sequence"`
	Previous       string         `json:"previous"`
	Submitter      string         `json:"submitter"`
	NotBefore      string         `json:"not_before"`
	Expires        string         `json:"expires"`
	Proposal       ProposalIntent `json:"proposal"`
}

// ProposalIntent describes the only supported proposal semantics. Component
// releases require no messages; software upgrades require exactly one modern
// MsgSoftwareUpgrade. The chain adapter must enforce message count/type, reject
// legacy/unknown fields, and compare the authenticated fields to this intent.
// Deposits and fees are intentionally outside release authorization.
type ProposalIntent struct {
	Title     string        `json:"title"`
	Summary   string        `json:"summary"`
	Metadata  string        `json:"metadata"`
	Expedited bool          `json:"expedited"`
	Upgrade   UpgradeIntent `json:"upgrade"`
}

type UpgradeIntent struct {
	Authority string `json:"authority"`
	Name      string `json:"name"`
	Height    int64  `json:"height"`
}

// Bounded canonical Bech32 spelling, not checksum or account-existence proof.
// Actual account identities must come from authenticated chain data. Exact
// matching prevents a different (even syntactically valid) wallet from borrowing
// approval. No caller-supplied address is a trust root.
var accountSpelling = regexp.MustCompile(`^[a-z0-9]{1,32}1[023456789acdefghjklmnpqrstuvwxyz]{6,83}$`)

func validAccountSpelling(s string) bool { return len(s) <= 90 && accountSpelling.MatchString(s) }

func (b AdmissionBody) validate() error {
	if b.Schema != AdmissionSchema || !hashRE.MatchString(b.ManifestSHA256) || !hashRE.MatchString(b.PolicySHA256) ||
		!nameRE.MatchString(b.ChainID) || (b.Channel != "main" && b.Channel != "testnet") || b.Sequence == 0 ||
		(b.Previous != "genesis" && !hashRE.MatchString(b.Previous)) || !validAccountSpelling(b.Submitter) {
		return fmt.Errorf("invalid admission identity")
	}
	start, err := parseUTC(b.NotBefore)
	if err != nil {
		return err
	}
	end, err := parseUTC(b.Expires)
	if err != nil || !end.After(start) {
		return fmt.Errorf("invalid admission window")
	}
	p := b.Proposal
	if len(p.Summary) == 0 || len(p.Summary) > 4096 || !utf8.ValidString(p.Summary) || strings.ContainsRune(p.Summary, '\x00') || p.Metadata != Schema+" "+b.ManifestSHA256 {
		return fmt.Errorf("invalid admission proposal description")
	}
	switch b.Action {
	case "component-release":
		if p.Title != "Upside component release v1" || p.Upgrade != (UpgradeIntent{}) {
			return fmt.Errorf("component admission must not carry an upgrade")
		}
	case "software-upgrade":
		if p.Title != "Upside software upgrade v1" || !validAccountSpelling(p.Upgrade.Authority) || !nameRE.MatchString(p.Upgrade.Name) || p.Upgrade.Height < 1 {
			return fmt.Errorf("invalid admission upgrade plan")
		}
	default:
		return fmt.Errorf("ineligible admission action")
	}
	return nil
}

// AdmissionSigningMessage is separate from the manifest-signature domain. An
// ordinary release signature cannot be reused as consent to a proposal or wallet.
func AdmissionSigningMessage(b AdmissionBody) ([]byte, error) {
	if err := b.validate(); err != nil {
		return nil, err
	}
	raw, err := Canonical(b)
	if err != nil {
		return nil, err
	}
	return SigningMessage(AdmissionDomain, Digest(raw))
}

// VerifyAdmission checks the exact candidate and transition against previously
// authenticated policy/client state. The manifest need not be embedded in the
// record because its exact digest is signed. No candidate may enroll a new key.
// A chain adapter must additionally authenticate a passed proposal and match its
// submitter, submission time and full supported intent with MatchProposal.
func VerifyAdmission(data, manifest []byte, p Policy, req GovernanceRequest, now time.Time) (AdmissionBody, error) {
	var record Admission
	fail := func(err error) (AdmissionBody, error) { return AdmissionBody{}, err }
	if err := decodeCanonical(data, &record); err != nil {
		return fail(err)
	}
	b := record.Body
	if err := ReviewAdmission(b, manifest, p, req, now); err != nil {
		return fail(err)
	}
	m, _ := ParseManifest(manifest)
	body, _ := Canonical(b)
	approvers, err := checkSignatures(AdmissionDomain, Digest(body), record.Signatures, p.Maintainers)
	if err != nil {
		return fail(fmt.Errorf("admission maintainers: %w", err))
	}
	for _, id := range approvers {
		if !slices.Contains(m.Authors, id) {
			return b, nil
		}
	}
	return fail(fmt.Errorf("admission requires a non-author approver"))
}

// ReviewAdmission checks unsigned proposal consent against independently selected
// authority. Success is not approval, a passed vote or release authorization.
func ReviewAdmission(b AdmissionBody, manifest []byte, p Policy, req GovernanceRequest, now time.Time) error {
	if err := b.validate(); err != nil {
		return err
	}
	if err := p.Validate(); err != nil {
		return err
	}
	m, err := ParseManifest(manifest)
	if err != nil {
		return err
	}
	pb, _ := Canonical(p)
	want := GovernanceRequest{Digest(manifest), Digest(pb), m.ChainID, m.Channel, m.Action, m.Sequence, m.Previous}
	got := GovernanceRequest{b.ManifestSHA256, b.PolicySHA256, b.ChainID, b.Channel, b.Action, b.Sequence, b.Previous}
	if req != want || got != want || m.PolicySHA256 != want.PolicySHA256 || p.ChainID != m.ChainID ||
		(m.Channel != "main" && !(m.Channel == "testnet" && p.TestnetGovernance)) {
		return fmt.Errorf("admission differs from trusted policy or governed transition")
	}
	components := map[string]ComponentRule{}
	for _, c := range p.Components {
		components[c.Component] = c
	}
	for _, s := range m.Sources {
		c, ok := components[s.Component]
		if !ok || s.Repository != c.Repository || (m.Action == "component-release" && c.Network) {
			return fmt.Errorf("admission source outside policy")
		}
	}
	start, _ := parseUTC(b.NotBefore)
	end, _ := parseUTC(b.Expires)
	manifestEnd, _ := time.Parse(time.RFC3339, m.Expires)
	if now.IsZero() || now.Before(start) || !now.Before(end) || end.After(manifestEnd) {
		return fmt.Errorf("admission not current or exceeds manifest lifetime")
	}
	return nil
}

// MatchProposal accepts only fields extracted AFTER authenticating proposal
// state and successful execution. It is not a proof verifier. Proposal ID is
// assigned on chain after admission; replay is rejected by the release store's
// exact next-sequence/predecessor rule, not by inventing an ID before submission.
func (b AdmissionBody) MatchProposal(submitter string, submittedAt time.Time, intent ProposalIntent) error {
	if err := b.validate(); err != nil {
		return err
	}
	start, _ := parseUTC(b.NotBefore)
	end, _ := parseUTC(b.Expires)
	if submitter != b.Submitter || submittedAt.IsZero() || submittedAt.Before(start) || !submittedAt.Before(end) || intent != b.Proposal {
		return fmt.Errorf("authenticated proposal differs from signed admission")
	}
	return nil
}
