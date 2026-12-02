package submission

import (
	"bytes"
	"fmt"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	gov "github.com/Upside-Foundation/release-tools/releaseverify/governance"
	"testing"
	"time"
)

func prereleaseFixture(t *testing.T, channel string, height int64) (*outboxFixture, CandidatePlan) {
	t.Helper()
	f := newOutboxActionFixture(t, height)
	plan := fixturePlan(t, f)
	b := fixtureDecode[rp.Bootstrap](t, f.profile.Bootstrap)
	pol := fixtureDecode[rv.Policy](t, f.profile.Policy)
	pol.TestnetGovernance = false
	b.Channel = channel
	b.Policy = canonical(t, pol)
	f.rawProfile = canonical(t, PrereleaseProfile{PrereleaseProfileSchema, canonical(t, b), b.Policy, f.profile.Checks})
	plan.Summary = ""
	plan.Expedited = false
	plan.Upgrade = rv.UpgradeIntent{}
	plan.Transaction = CandidateTransaction{}
	return f, plan
}

func TestPrereleasePreparationAndApprovalBoundaries(t *testing.T) {
	for _, channel := range []string{"dev", "testnet"} {
		for _, height := range []int64{0, 100000} {
			t.Run(fmt.Sprintf("%s/%d", channel, height), func(t *testing.T) {
				f, plan := prereleaseFixture(t, channel, height)
				raw := fixtureCandidate(t, f, plan)
				pin := rv.Digest(raw)
				if bytes.Contains(raw, []byte(`"admission"`)) || bytes.Contains(raw, []byte(`"transaction"`)) {
					t.Fatal("prerelease carries wallet/governance fields")
				}
				review, e := ReviewPreparedCandidate(f.rawProfile, rv.Digest(f.rawProfile), raw, pin, f.files, nil, f.now)
				if e != nil {
					t.Fatal(e)
				}
				if review.ReadyForSubmission || review.ReadyForPublication || len(review.Blockers) != 3 {
					t.Fatal("unsigned release ready", review)
				}
				for _, s := range review.Signing {
					if len(s.Messages) != 2 {
						t.Fatal("unexpected signing domains")
					}
					for _, m := range s.Messages {
						if m.Domain == rv.AdmissionDomain {
							t.Fatal("proposal consent requested")
						}
					}
				}
				if _, e = AssembleCandidate(f.rawProfile, rv.Digest(f.rawProfile), raw, pin, f.files, nil, f.now); e == nil {
					t.Fatal("unsigned assembly")
				}
				responses := fixtureResponses(t, f, raw)
				for _, subset := range [][][]byte{responses[:1], responses[:3], {responses[0], responses[0], responses[2], responses[3]}} {
					if _, e = AssembleCandidate(f.rawProfile, rv.Digest(f.rawProfile), raw, pin, f.files, subset, f.now); e == nil {
						t.Fatal("missing/duplicate approvals accepted")
					}
				}
				assembled, e := AssembleCandidate(f.rawProfile, rv.Digest(f.rawProfile), raw, pin, f.files, responses, f.now)
				if e != nil {
					t.Fatal(e)
				}
				review, e = ReviewPreparedCandidate(f.rawProfile, rv.Digest(f.rawProfile), raw, pin, f.files, responses, f.now)
				if e != nil || !review.ReadyForPublication || review.ReadyForSubmission {
					t.Fatal(review, e)
				}
				pkg := fixtureDecode[PrereleasePackage](t, assembled)
				c := fixtureDecode[gov.ClientCandidate](t, pkg.ClientCandidate)
				if c.ProposalID != 0 || len(c.Admission) > 0 || !bytes.Equal(c.Manifest, pkg.Manifest) {
					t.Fatal("proposal data in publication selection")
				}
				docs, e := PrereleaseDocuments(assembled)
				if e != nil || len(docs) != 5 {
					t.Fatal(e)
				}
				if _, e = parseProfile(f.rawProfile, rv.Digest(f.rawProfile)); e == nil {
					t.Fatal("submission accepted wallet-free profile")
				}
				if Preflight(f.rawProfile, rv.Digest(f.rawProfile), assembled, rv.Digest(assembled), f.files, f.now).LocalChecksPassed {
					t.Fatal("package accepted as submission")
				}
				if _, e = AssembleCandidate(f.rawProfile, rv.Digest(f.rawProfile), raw, pin, f.files, responses, f.now.Add(48*time.Hour)); e == nil {
					t.Fatal("expired candidate")
				}
			})
		}
	}
}

func TestPrereleaseRejectsGateScopeAndSmuggledAuthority(t *testing.T) {
	for _, mode := range []string{"main", "testnet-gate", "wallet-field", "check-missing", "wrong-pin", "proposal-plan", "wallet-plan", "admission", "transaction", "future", "backdated-check", "changed-artifact", "all-authors"} {
		t.Run(mode, func(t *testing.T) {
			f, plan := prereleaseFixture(t, "testnet", 0)
			p := fixtureDecode[PrereleaseProfile](t, f.rawProfile)
			switch mode {
			case "main":
				b := fixtureDecode[rp.Bootstrap](t, p.Bootstrap)
				b.Channel = "main"
				p.Bootstrap = canonical(t, b)
			case "testnet-gate":
				pol := fixtureDecode[rv.Policy](t, p.Policy)
				pol.TestnetGovernance = true
				p.Policy = canonical(t, pol)
			case "check-missing":
				p.Checks = nil
			case "proposal-plan":
				plan.Summary = "unexpected proposal"
			case "wallet-plan":
				plan.Transaction.Gas = 1
			case "future":
				plan.NotBefore = f.now.Add(time.Hour).Format(time.RFC3339)
			case "backdated-check":
				plan.NotBefore = f.now.Add(-24 * time.Hour).Format(time.RFC3339)
			case "all-authors":
				plan.Authors = []string{"maintainer-1", "maintainer-2"}
			}
			f.rawProfile = canonical(t, p)
			profilePin := rv.Digest(f.rawProfile)
			if mode == "wallet-field" {
				f.rawProfile = bytes.Replace(f.rawProfile, []byte(`"checks":`), []byte(`"wallet":"unexpected","checks":`), 1)
				profilePin = rv.Digest(f.rawProfile)
			}
			if mode == "wrong-pin" {
				profilePin = rv.Digest([]byte("other"))
			}
			raw, e := PrepareCandidate(f.rawProfile, profilePin, plan, f.files, f.now)
			if e != nil {
				if mode == "admission" || mode == "transaction" || mode == "changed-artifact" || mode == "all-authors" {
					t.Fatal(e)
				}
				return
			}
			if mode == "admission" || mode == "transaction" {
				c := fixtureDecode[Candidate](t, raw)
				if mode == "admission" {
					c.Admission.Submitter = "unexpected"
				} else {
					c.Transaction.Gas = 1
				}
				raw = canonical(t, c)
			} else if mode == "changed-artifact" {
				for n := range f.files {
					f.files[n] = []byte("changed")
					break
				}
			}
			var responses [][]byte
			if mode == "all-authors" {
				responses = fixtureResponses(t, f, raw)
			}
			if _, e = AssembleCandidate(f.rawProfile, profilePin, raw, rv.Digest(raw), f.files, responses, f.now); e == nil {
				t.Fatal("unsafe prerelease accepted")
			}
		})
	}
}
