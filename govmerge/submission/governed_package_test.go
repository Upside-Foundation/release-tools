package submission

import (
	"bytes"
	"strings"
	"testing"
	"time"

	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	g "github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

func TestGovernedPackageRetainsSubmittedSelection(t *testing.T) {
	f := newOutboxFixture(t)
	raw, err := PrepareGovernedPackage(f.rawProfile, rv.Digest(f.rawProfile), f.rawRequest, rv.Digest(f.rawRequest), 7, f.files, f.now)
	if err != nil {
		t.Fatal(err)
	}
	p, m, err := ReviewMetadataPackage(f.rawProfile, rv.Digest(f.rawProfile), raw, rv.Digest(raw), f.files, f.now)
	if err != nil || p.Schema != GovernedPackageSchema || !bytes.Equal(p.Manifest, f.request.Manifest) || m.Channel != "main" {
		t.Fatal(err)
	}
	docs, err := MetadataDocuments(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(docs["submission-request.json"], f.rawRequest) || !bytes.Equal(docs["release-evidence.json"], f.request.Evidence) {
		t.Fatal("submitted inputs changed")
	}
	c := fixtureDecode[g.ClientCandidate](t, docs["client-candidate.json"])
	if c.ProposalID != 7 || !bytes.Equal(c.Admission, f.request.Admission) {
		t.Fatal("proposal selection changed")
	}
	if _, err = PrereleaseDocuments(raw); err == nil {
		t.Fatal("governed package confused with vote-free path")
	}
}

func TestGovernedPackageTestnetKeepsVoteRequirement(t *testing.T) {
	f := newOutboxFixture(t)
	plan := fixturePlan(t, f)
	policy := fixtureDecode[rv.Policy](t, f.profile.Policy)
	policy.TestnetGovernance = true
	f.profile.Policy = canonical(t, policy)
	b := fixtureDecode[rp.Bootstrap](t, f.profile.Bootstrap)
	b.Channel, b.Policy = "testnet", f.profile.Policy
	f.profile.Bootstrap = canonical(t, b)
	f.rawProfile = canonical(t, f.profile)
	candidate := fixtureCandidate(t, f, plan)
	request, err := AssembleCandidate(f.rawProfile, rv.Digest(f.rawProfile), candidate, rv.Digest(candidate), f.files, fixtureResponses(t, f, candidate), f.now)
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := PrepareGovernedPackage(f.rawProfile, rv.Digest(f.rawProfile), request, rv.Digest(request), 7, f.files, f.now)
	if err != nil {
		t.Fatal(err)
	}
	normalized, m, err := ReviewMetadataPackage(f.rawProfile, rv.Digest(f.rawProfile), pkg, rv.Digest(pkg), f.files, f.now)
	if err != nil || m.Channel != "testnet" {
		t.Fatal(err)
	}
	e := fixtureDecode[rv.Evidence](t, normalized.Evidence)
	if _, err = rv.VerifyAuthorization(t.Context(), normalized.Manifest, policy, e, rv.Request{ChainID: m.ChainID, Channel: m.Channel, NextSequence: m.Sequence, Previous: m.Previous, Now: f.now}, nil); err == nil {
		t.Fatal("metadata package authorized release without passed testnet vote")
	}
	policy.TestnetGovernance = false
	f.profile.Policy = canonical(t, policy)
	b.Policy = f.profile.Policy
	f.profile.Bootstrap = canonical(t, b)
	f.rawProfile = canonical(t, f.profile)
	if _, err = PrepareGovernedPackage(f.rawProfile, rv.Digest(f.rawProfile), request, rv.Digest(request), 7, f.files, f.now); err == nil {
		t.Fatal("governed submission accepted in ungated profile")
	}
}

func TestGovernedPackageRejectsUnboundOrIncompleteInputs(t *testing.T) {
	for _, mode := range []string{"request-pin", "profile-pin", "zero-proposal", "artifact", "missing-artifacts", "expired", "admission", "client-manifest", "client-proposal", "unknown-field", "package-pin"} {
		t.Run(mode, func(t *testing.T) {
			f := newOutboxFixture(t)
			raw, err := PrepareGovernedPackage(f.rawProfile, rv.Digest(f.rawProfile), f.rawRequest, rv.Digest(f.rawRequest), 7, f.files, f.now)
			if err != nil {
				t.Fatal(err)
			}
			p := fixtureDecode[GovernedPackage](t, raw)
			c := fixtureDecode[g.ClientCandidate](t, p.ClientCandidate)
			profilePin := rv.Digest(f.rawProfile)
			now := f.now
			files := f.files
			switch mode {
			case "request-pin":
				p.RequestSHA256 = strings.Repeat("a", 64)
			case "profile-pin":
				profilePin = strings.Repeat("a", 64)
			case "zero-proposal":
				c.ProposalID = 0
			case "artifact":
				for name := range files {
					files[name] = []byte("changed")
					break
				}
			case "missing-artifacts":
				files = nil
			case "expired":
				now = now.Add(48 * time.Hour)
			case "admission":
				c.Admission = []byte("{}")
			case "client-manifest":
				c.Manifest = []byte("{}")
			case "client-proposal":
				c.Schema = "unrecognized"
			}
			p.ClientCandidate = canonical(t, c)
			raw = canonical(t, p)
			if mode == "unknown-field" {
				raw = append(bytes.TrimSuffix(raw, []byte("}\n")), []byte(",\"approved\":true}\n")...)
			}
			pin := rv.Digest(raw)
			if mode == "package-pin" {
				pin = strings.Repeat("a", 64)
			}
			if _, _, err = ReviewMetadataPackage(f.rawProfile, profilePin, raw, pin, files, now); err == nil {
				t.Fatal("unsafe package accepted")
			}
		})
	}
}
