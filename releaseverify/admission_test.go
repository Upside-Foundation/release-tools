package releaseverify

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

const admissionWallet = "up1vmkh5nuvwf2dd30cw558pt2vh75ycqlxlkgang"
const admissionGov = "up10d07y265gmmuvt4z0w9aw880jnsr700jwh8mz8"

func admissionFixture(t *testing.T, upgrade bool) (*fixture, Admission, GovernanceRequest) {
	t.Helper()
	f := newFixture(t)
	f.m.Channel = "main"
	f.req.Channel = "main"
	intent := ProposalIntent{Title: "Upside component release v1", Summary: "Review the exact manifest and published build evidence.", Expedited: true}
	if upgrade {
		f.p.Components = append(f.p.Components, ComponentRule{Component: "network", Repository: "example/network", Network: true})
		f.m.Sources = append(f.m.Sources, Source{"network", "example/network", strings.Repeat("c", 40)})
		f.m.PolicySHA256 = Digest(canonical(t, f.p))
		f.m.Action = "software-upgrade"
		intent.Title = "Upside software upgrade v1"
		intent.Upgrade = UpgradeIntent{Authority: admissionGov, Name: "v1.2.3", Height: 100000}
	}
	g := f.governance(t).expected
	intent.Metadata = Schema + " " + g.ManifestSHA256
	a := Admission{Body: AdmissionBody{Schema: AdmissionSchema, ManifestSHA256: g.ManifestSHA256, PolicySHA256: g.PolicySHA256, ChainID: g.ChainID, Channel: g.Channel, Action: g.Action, Sequence: g.Sequence, Previous: g.Previous, Submitter: admissionWallet, NotBefore: f.req.Now.Add(-time.Minute).Format(time.RFC3339), Expires: f.m.Expires, Proposal: intent}}
	signAdmissionFixture(t, f, &a)
	return f, a, g
}

func signAdmissionFixture(t *testing.T, f *fixture, a *Admission) {
	t.Helper()
	msg, err := SigningMessage(AdmissionDomain, Digest(canonical(t, a.Body)))
	if err != nil {
		t.Fatal(err)
	}
	a.Signatures = nil
	for _, id := range []string{"maintainer-1", "maintainer-2"} {
		a.Signatures = append(a.Signatures, Signature{Identity: id, Value: hex.EncodeToString(ed25519.Sign(f.keys[id], msg))})
	}
}

func TestAdmissionRequiresCollectiveConsentForExactProposal(t *testing.T) {
	for _, upgrade := range []bool{false, true} {
		f, a, g := admissionFixture(t, upgrade)
		body, err := VerifyAdmission(canonical(t, a), canonical(t, f.m), f.p, g, f.req.Now)
		if err != nil {
			t.Fatal(err)
		}
		if err := body.MatchProposal(a.Body.Submitter, f.req.Now, a.Body.Proposal); err != nil {
			t.Fatal(err)
		}
		msg, err := AdmissionSigningMessage(a.Body)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(msg, []byte(AdmissionDomain)) {
			t.Fatal("wrong signature domain")
		}
		for _, domain := range []string{MaintainerDomain, BuilderDomain} {
			other, _ := SigningMessage(domain, Digest(canonical(t, a.Body)))
			if bytes.Equal(msg, other) {
				t.Fatal("cross-role signature collision")
			}
		}
	}
}

func TestAdmissionRejectsSubstitutionAndQuorumLoss(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*fixture, *Admission, *GovernanceRequest, *time.Time)
	}{
		{"one-signer", func(_ *fixture, a *Admission, _ *GovernanceRequest, _ *time.Time) { a.Signatures = a.Signatures[:1] }},
		{"duplicate-signer", func(_ *fixture, a *Admission, _ *GovernanceRequest, _ *time.Time) { a.Signatures[1] = a.Signatures[0] }},
		{"unknown-signer", func(_ *fixture, a *Admission, _ *GovernanceRequest, _ *time.Time) {
			a.Signatures[0].Identity = "former-maintainer"
		}},
		{"builder-signature", func(f *fixture, a *Admission, _ *GovernanceRequest, _ *time.Time) { a.Signatures[0] = f.e.Builders[0] }},
		{"release-signature", func(f *fixture, a *Admission, _ *GovernanceRequest, _ *time.Time) {
			a.Signatures[0] = f.e.Maintainers[0]
		}},
		{"bad-signature", func(_ *fixture, a *Admission, _ *GovernanceRequest, _ *time.Time) {
			a.Signatures[0].Value = strings.Repeat("0", 128)
		}},
		{"wallet-substitution", func(_ *fixture, a *Admission, _ *GovernanceRequest, _ *time.Time) { a.Body.Submitter = admissionGov }},
		{"plan-substitution", func(_ *fixture, a *Admission, _ *GovernanceRequest, _ *time.Time) { a.Body.Proposal.Upgrade.Height++ }},
		{"summary-substitution", func(_ *fixture, a *Admission, _ *GovernanceRequest, _ *time.Time) {
			a.Body.Proposal.Summary = "Different explanation"
		}},
		{"vote-mode-substitution", func(_ *fixture, a *Admission, _ *GovernanceRequest, _ *time.Time) { a.Body.Proposal.Expedited = false }},
		{"expiry-substitution", func(_ *fixture, a *Admission, _ *GovernanceRequest, _ *time.Time) {
			a.Body.Expires = time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339)
		}},
		{"changed-manifest", func(f *fixture, _ *Admission, _ *GovernanceRequest, _ *time.Time) {
			f.m.Sources[0].Commit = strings.Repeat("d", 40)
		}},
		{"changed-policy", func(f *fixture, _ *Admission, _ *GovernanceRequest, _ *time.Time) { f.p.TestnetGovernance = true }},
		{"changed-chain", func(_ *fixture, _ *Admission, g *GovernanceRequest, _ *time.Time) { g.ChainID = "other" }},
		{"replayed-sequence", func(_ *fixture, _ *Admission, g *GovernanceRequest, _ *time.Time) { g.Sequence++ }},
		{"changed-predecessor", func(_ *fixture, _ *Admission, g *GovernanceRequest, _ *time.Time) {
			g.Previous = strings.Repeat("f", 64)
		}},
		{"expired", func(_ *fixture, a *Admission, _ *GovernanceRequest, now *time.Time) {
			*now, _ = parseUTC(a.Body.Expires)
		}},
		{"not-yet-valid", func(_ *fixture, a *Admission, _ *GovernanceRequest, now *time.Time) {
			*now, _ = parseUTC(a.Body.NotBefore)
			*now = now.Add(-time.Nanosecond)
		}},
		{"missing-clock", func(_ *fixture, _ *Admission, _ *GovernanceRequest, now *time.Time) { *now = time.Time{} }},
		{"one-administrator", func(f *fixture, _ *Admission, _ *GovernanceRequest, _ *time.Time) {
			f.p.Maintainers[1].Administrator = f.p.Maintainers[0].Administrator
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, a, g := admissionFixture(t, true)
			now := f.req.Now
			tc.mutate(f, &a, &g, &now)
			if _, err := VerifyAdmission(canonical(t, a), canonical(t, f.m), f.p, g, now); err == nil {
				t.Fatal("invalid admission accepted")
			}
		})
	}
}

func TestAdmissionRejectsInvalidIntentDespiteValidSignatures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*AdmissionBody)
	}{
		{"parameter-action", func(b *AdmissionBody) { b.Action = "parameter-change" }},
		{"copied-metadata", func(b *AdmissionBody) { b.Proposal.Metadata = Schema + " " + strings.Repeat("b", 64) }},
		{"wrong-title", func(b *AdmissionBody) { b.Proposal.Title = "Parameter proposal" }},
		{"empty-summary", func(b *AdmissionBody) { b.Proposal.Summary = "" }},
		{"oversize-summary", func(b *AdmissionBody) { b.Proposal.Summary = strings.Repeat("x", 4097) }},
		{"nul-summary", func(b *AdmissionBody) { b.Proposal.Summary = "bad\x00description" }},
		{"bad-wallet", func(b *AdmissionBody) { b.Submitter = "UP1INVALID" }},
		{"empty-authority", func(b *AdmissionBody) { b.Proposal.Upgrade.Authority = "" }},
		{"empty-name", func(b *AdmissionBody) { b.Proposal.Upgrade.Name = "" }},
		{"zero-height", func(b *AdmissionBody) { b.Proposal.Upgrade.Height = 0 }},
		{"reverse-window", func(b *AdmissionBody) { b.Expires = b.NotBefore }},
		{"beyond-manifest", func(b *AdmissionBody) {
			end, _ := parseUTC(b.Expires)
			b.Expires = end.Add(time.Second).Format(time.RFC3339)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, a, g := admissionFixture(t, true)
			tc.mutate(&a.Body)
			signAdmissionFixture(t, f, &a)
			if _, err := VerifyAdmission(canonical(t, a), canonical(t, f.m), f.p, g, f.req.Now); err == nil {
				t.Fatal("invalid intent accepted")
			}
		})
	}
	f, a, g := admissionFixture(t, false)
	a.Body.Proposal.Upgrade = UpgradeIntent{Authority: admissionGov, Name: "x", Height: 1}
	signAdmissionFixture(t, f, &a)
	if _, err := VerifyAdmission(canonical(t, a), canonical(t, f.m), f.p, g, f.req.Now); err == nil {
		t.Fatal("component admission carried upgrade")
	}
}

func TestAdmissionRetainsNonAuthorAndTestnetRules(t *testing.T) {
	f, a, _ := admissionFixture(t, false)
	f.m.Authors = []string{"maintainer-1", "maintainer-2"}
	g := f.governance(t).expected
	a.Body.ManifestSHA256 = g.ManifestSHA256
	a.Body.Proposal.Metadata = Schema + " " + g.ManifestSHA256
	signAdmissionFixture(t, f, &a)
	if _, err := VerifyAdmission(canonical(t, a), canonical(t, f.m), f.p, g, f.req.Now); err == nil {
		t.Fatal("all approvers authored")
	}
	for _, gate := range []bool{false, true} {
		f, a, _ := admissionFixture(t, false)
		f.p.TestnetGovernance = gate
		f.m.Channel = "testnet"
		f.m.PolicySHA256 = Digest(canonical(t, f.p))
		g := f.governance(t).expected
		a.Body.Channel = g.Channel
		a.Body.ManifestSHA256 = g.ManifestSHA256
		a.Body.PolicySHA256 = g.PolicySHA256
		a.Body.Proposal.Metadata = Schema + " " + g.ManifestSHA256
		signAdmissionFixture(t, f, &a)
		_, err := VerifyAdmission(canonical(t, a), canonical(t, f.m), f.p, g, f.req.Now)
		if (err == nil) != gate {
			t.Fatalf("testnet gate=%v: %v", gate, err)
		}
	}
}

func TestAdmissionMatchesAuthenticatedProposalFields(t *testing.T) {
	f, a, _ := admissionFixture(t, true)
	for _, tc := range []struct {
		name   string
		mutate func(*string, *time.Time, *ProposalIntent)
	}{
		{"outsider", func(s *string, _ *time.Time, _ *ProposalIntent) { *s = admissionGov }},
		{"old-submission", func(_ *string, at *time.Time, _ *ProposalIntent) {
			*at, _ = parseUTC(a.Body.NotBefore)
			*at = at.Add(-time.Nanosecond)
		}},
		{"late-submission", func(_ *string, at *time.Time, _ *ProposalIntent) { *at, _ = parseUTC(a.Body.Expires) }},
		{"missing-submission-time", func(_ *string, at *time.Time, _ *ProposalIntent) { *at = time.Time{} }},
		{"title", func(_ *string, _ *time.Time, p *ProposalIntent) { p.Title = "different" }},
		{"summary", func(_ *string, _ *time.Time, p *ProposalIntent) { p.Summary += " changed" }},
		{"metadata", func(_ *string, _ *time.Time, p *ProposalIntent) { p.Metadata = "different" }},
		{"vote-mode", func(_ *string, _ *time.Time, p *ProposalIntent) { p.Expedited = !p.Expedited }},
		{"authority", func(_ *string, _ *time.Time, p *ProposalIntent) { p.Upgrade.Authority = admissionWallet }},
		{"name", func(_ *string, _ *time.Time, p *ProposalIntent) { p.Upgrade.Name = "other" }},
		{"height", func(_ *string, _ *time.Time, p *ProposalIntent) { p.Upgrade.Height++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, at, p := a.Body.Submitter, f.req.Now, a.Body.Proposal
			tc.mutate(&s, &at, &p)
			if err := a.Body.MatchProposal(s, at, p); err == nil {
				t.Fatal("different proposal accepted")
			}
		})
	}
}

func TestAdmissionCanonicalEncodingAndSize(t *testing.T) {
	f, a, g := admissionFixture(t, false)
	raw := canonical(t, a)
	for _, input := range [][]byte{
		append(append([]byte(nil), raw...), '\n'),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"Schema":`), 1),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"unknown":0,"schema":`), 1),
		bytes.Replace(raw, []byte(`"sequence":1`), []byte(`"sequence":1,"sequence":1`), 1),
		bytes.Repeat([]byte("x"), MaxDocument+1),
	} {
		if _, err := VerifyAdmission(input, canonical(t, f.m), f.p, g, f.req.Now); err == nil {
			t.Fatal("ambiguous/oversize admission accepted")
		}
	}
}
