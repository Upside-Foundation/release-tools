package submission

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func fixturePlan(t *testing.T, f *outboxFixture) CandidatePlan {
	m := fixtureDecode[rv.Manifest](t, f.request.Manifest)
	a := fixtureDecode[rv.Admission](t, f.request.Admission).Body
	r := f.request
	return CandidatePlan{Action: m.Action, Sequence: m.Sequence, Previous: m.Previous, Expires: m.Expires, Authors: m.Authors, Sources: m.Sources, Inputs: m.Inputs, Artifacts: m.Artifacts, Readiness: r.Readiness, NotBefore: a.NotBefore, Summary: a.Proposal.Summary, Expedited: a.Proposal.Expedited, Upgrade: a.Proposal.Upgrade, Transaction: CandidateTransaction{AccountSequence: r.AccountSequence, Gas: r.Gas, Fee: r.Fee, Deposit: r.Deposit, TimeoutHeight: r.TimeoutHeight}}
}
func fixtureCandidate(t *testing.T, f *outboxFixture, plan CandidatePlan) []byte {
	t.Helper()
	b, e := PrepareCandidate(f.rawProfile, rv.Digest(f.rawProfile), plan, f.files, f.now)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func fixtureResponses(t *testing.T, f *outboxFixture, raw []byte) [][]byte {
	t.Helper()
	var out [][]byte
	r, e := ReviewPreparedCandidate(f.rawProfile, rv.Digest(f.rawProfile), raw, rv.Digest(raw), f.files, nil, f.now)
	if e != nil {
		t.Fatal(e)
	}
	for _, req := range r.Signing {
		for i := 1; i <= 2; i++ {
			seed := bytes.Repeat([]byte{byte(i)}, 32)
			if req.Role == "builder" {
				seed[0] += 10
			}
			key := ed25519.NewKeyFromSeed(seed)
			sigs := []string{}
			for _, msg := range req.Messages {
				b, e := hex.DecodeString(msg.MessageHex)
				if e != nil {
					t.Fatal(e)
				}
				sigs = append(sigs, hex.EncodeToString(ed25519.Sign(key, b)))
			}
			response, e := CandidateReceipt(f.rawProfile, rv.Digest(f.rawProfile), raw, rv.Digest(raw), f.files, req.Role, fmt.Sprintf("%s-%d", req.Role, i), sigs, f.now)
			if e != nil {
				t.Fatal(e)
			}
			out = append(out, response)
		}
	}
	return out
}
func TestCandidatePreparationToExistingSubmission(t *testing.T) {
	for _, height := range []int64{0, 100000} {
		t.Run(fmt.Sprint(height), func(t *testing.T) {
			f := newOutboxActionFixture(t, height)
			plan := fixturePlan(t, f)
			raw := fixtureCandidate(t, f, plan)
			pin := rv.Digest(raw)
			r, e := ReviewPreparedCandidate(f.rawProfile, rv.Digest(f.rawProfile), raw, pin, f.files, nil, f.now)
			if e != nil || r.ReadyForSubmission || len(r.Blockers) != 3 {
				t.Fatalf("unsigned review: %+v %v", r, e)
			}
			if _, e = AssembleCandidate(f.rawProfile, rv.Digest(f.rawProfile), raw, pin, f.files, nil, f.now); e == nil {
				t.Fatal("unsigned candidate assembled")
			}
			responses := fixtureResponses(t, f, raw)
			assembled, e := AssembleCandidate(f.rawProfile, rv.Digest(f.rawProfile), raw, pin, f.files, responses, f.now)
			if e != nil {
				t.Fatal(e)
			}
			if !bytes.Equal(assembled, f.rawRequest) {
				t.Fatal("preparation altered the existing approved request format")
			}
			if !Preflight(f.rawProfile, rv.Digest(f.rawProfile), assembled, rv.Digest(assembled), f.files, f.now).LocalChecksPassed {
				t.Fatal("assembled request did not pass existing preflight")
			}
			c := fixtureDecode[Candidate](t, raw)
			// The pre-vote file never passes release authorization without a vote.
			pol, _ := rv.ParsePolicy(f.profile.Policy)
			ev := fixtureDecode[rv.Evidence](t, f.request.Evidence)
			m := fixtureDecode[rv.Manifest](t, f.request.Manifest)
			if _, e = rv.VerifyAuthorization(t.Context(), candidateManifest(c), pol, ev, rv.Request{ChainID: m.ChainID, Channel: m.Channel, NextSequence: m.Sequence, Previous: m.Previous, Now: f.now}, nil); e == nil {
				t.Fatal("candidate authorized publication without governance")
			}
		})
	}
}
func TestCandidateRejectsUnsafeOrIncompletePreparation(t *testing.T) {
	for name, mutate := range map[string]func(*outboxFixture, *CandidatePlan){
		"wrong repository":   func(f *outboxFixture, p *CandidatePlan) { p.Sources[0].Repository = "attacker/repo" },
		"missing source":     func(f *outboxFixture, p *CandidatePlan) { p.Sources = nil },
		"duplicate author":   func(f *outboxFixture, p *CandidatePlan) { p.Authors = append(p.Authors, p.Authors[0]) },
		"duplicate artifact": func(f *outboxFixture, p *CandidatePlan) { p.Artifacts = append(p.Artifacts, p.Artifacts[0]) },
		"changed artifact":   func(f *outboxFixture, p *CandidatePlan) { f.files[p.Artifacts[0].Name] = []byte("changed") },
		"extra artifact":     func(f *outboxFixture, p *CandidatePlan) { f.files["extra"] = []byte("extra") },
		"failed readiness": func(f *outboxFixture, p *CandidatePlan) {
			r := fixtureDecode[Readiness](t, p.Readiness)
			r.Checks[0].Passed = false
			p.Readiness = canonical(t, r)
		},
		"missing compatibility check": func(f *outboxFixture, p *CandidatePlan) {
			r := fixtureDecode[Readiness](t, p.Readiness)
			r.Checks = nil
			p.Readiness = canonical(t, r)
		},
		"late readiness": func(f *outboxFixture, p *CandidatePlan) {
			r := fixtureDecode[Readiness](t, p.Readiness)
			r.Checks[0].CompletedAt = f.now.Format(time.RFC3339)
			p.Readiness = canonical(t, r)
		},
		"too much fee":       func(f *outboxFixture, p *CandidatePlan) { p.Transaction.Fee = "1001" },
		"too much deposit":   func(f *outboxFixture, p *CandidatePlan) { p.Transaction.Deposit = "999999999" },
		"too much gas":       func(f *outboxFixture, p *CandidatePlan) { p.Transaction.Gas = f.profile.MaxGas + 1 },
		"expired":            func(f *outboxFixture, p *CandidatePlan) { p.Expires = f.now.Add(-time.Second).Format(time.RFC3339) },
		"future consent":     func(f *outboxFixture, p *CandidatePlan) { p.NotBefore = f.now.Add(time.Minute).Format(time.RFC3339) },
		"parameter proposal": func(f *outboxFixture, p *CandidatePlan) { p.Action = "parameter-change" },
		"component with upgrade": func(f *outboxFixture, p *CandidatePlan) {
			p.Upgrade = rv.UpgradeIntent{Authority: f.profile.Wallet, Name: "bad", Height: 10000}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOutboxFixture(t)
			p := fixturePlan(t, f)
			mutate(f, &p)
			if b, e := PrepareCandidate(f.rawProfile, rv.Digest(f.rawProfile), p, f.files, f.now); e == nil || len(b) != 0 {
				t.Fatalf("unsafe preparation emitted bytes: %v", e)
			}
		})
	}
	f := newOutboxActionFixture(t, 500)
	if _, e := PrepareCandidate(f.rawProfile, rv.Digest(f.rawProfile), fixturePlan(t, f), f.files, f.now); e == nil {
		t.Fatal("timeout at activation height accepted")
	}
}
func TestCandidateApprovalRejectionAndChanges(t *testing.T) {
	f := newOutboxFixture(t)
	plan := fixturePlan(t, f)
	raw := fixtureCandidate(t, f, plan)
	responses := fixtureResponses(t, f, raw)
	pin := rv.Digest(raw)
	for name, mutate := range map[string]func(*CandidateResponse){
		"unknown identity":           func(r *CandidateResponse) { r.Identity = "unknown" },
		"role substitution":          func(r *CandidateResponse) { r.Role = "builder" },
		"wrong candidate":            func(r *CandidateResponse) { r.CandidateSHA256 = strings.Repeat("0", 64) },
		"wrong profile":              func(r *CandidateResponse) { r.ProfileSHA256 = strings.Repeat("0", 64) },
		"missing proposal signature": func(r *CandidateResponse) { r.Signatures = r.Signatures[:1] },
		"swapped domains":            func(r *CandidateResponse) { r.Signatures[0], r.Signatures[1] = r.Signatures[1], r.Signatures[0] },
		"bad signature":              func(r *CandidateResponse) { r.Signatures[0] = strings.Repeat("0", 128) },
	} {
		t.Run(name, func(t *testing.T) {
			r := fixtureDecode[CandidateResponse](t, responses[0])
			mutate(&r)
			if _, e := ReviewPreparedCandidate(f.rawProfile, rv.Digest(f.rawProfile), raw, pin, f.files, [][]byte{canonical(t, r)}, f.now); e == nil {
				t.Fatal("bad response accepted")
			}
		})
	}
	if _, e := ReviewPreparedCandidate(f.rawProfile, rv.Digest(f.rawProfile), raw, pin, f.files, append(responses, responses[0]), f.now); e == nil {
		t.Fatal("duplicate response accepted")
	}
	if _, e := ReviewPreparedCandidate(f.rawProfile, rv.Digest(f.rawProfile), append(raw, ' '), pin, f.files, nil, f.now); e == nil {
		t.Fatal("changed candidate accepted")
	}
	for name, change := range map[string]func(*CandidatePlan){"proposal": func(p *CandidatePlan) { p.Summary += " changed" }, "fee": func(p *CandidatePlan) { p.Transaction.Fee = "101" }, "authors": func(p *CandidatePlan) { p.Authors = []string{"maintainer-1", "maintainer-2"} }} {
		t.Run(name, func(t *testing.T) {
			p := fixturePlan(t, f)
			change(&p)
			next := fixtureCandidate(t, f, p)
			if _, e := ReviewPreparedCandidate(f.rawProfile, rv.Digest(f.rawProfile), next, rv.Digest(next), f.files, responses, f.now); e == nil {
				t.Fatal("old responses reused")
			}
			for _, response := range responses {
				forged := fixtureDecode[CandidateResponse](t, response)
				forged.CandidateSHA256 = rv.Digest(next)
				if _, e := ReviewPreparedCandidate(f.rawProfile, rv.Digest(f.rawProfile), next, rv.Digest(next), f.files, [][]byte{canonical(t, forged)}, f.now); e == nil {
					t.Fatal("relabelled old response reused")
				}
			}
			changes, e := CompareCandidates(raw, pin, next, rv.Digest(next))
			if e != nil || len(changes) < 2 {
				t.Fatal(changes, e)
			}
		})
	}
	plan.Authors = []string{"maintainer-1", "maintainer-2"}
	raw = fixtureCandidate(t, f, plan)
	responses = fixtureResponses(t, f, raw)
	r, e := ReviewPreparedCandidate(f.rawProfile, rv.Digest(f.rawProfile), raw, rv.Digest(raw), f.files, responses, f.now)
	if e != nil || r.ReadyForSubmission || len(r.Blockers) != 1 {
		t.Fatal("author-only quorum", r.Blockers, e)
	}
}
func TestCandidateGovernedTestnetAndChannelSeparation(t *testing.T) {
	f := newOutboxFixture(t)
	p := fixturePlan(t, f)
	pol := fixtureDecode[rv.Policy](t, f.profile.Policy)
	pol.TestnetGovernance = true
	f.profile.Policy = canonical(t, pol)
	b := fixtureDecode[rp.Bootstrap](t, f.profile.Bootstrap)
	b.Channel = "testnet"
	b.Policy = f.profile.Policy
	f.profile.Bootstrap = canonical(t, b)
	f.rawProfile = canonical(t, f.profile)
	raw := fixtureCandidate(t, f, p)
	responses := fixtureResponses(t, f, raw)
	if _, e := AssembleCandidate(f.rawProfile, rv.Digest(f.rawProfile), raw, rv.Digest(raw), f.files, responses, f.now); e != nil {
		t.Fatal(e)
	}
	main := newOutboxFixture(t)
	if _, e := ReviewPreparedCandidate(main.rawProfile, rv.Digest(main.rawProfile), raw, rv.Digest(raw), f.files, responses, f.now); e == nil {
		t.Fatal("testnet candidate accepted in main profile")
	}
	pol.TestnetGovernance = false
	f.profile.Policy = canonical(t, pol)
	b.Policy = f.profile.Policy
	f.profile.Bootstrap = canonical(t, b)
	f.rawProfile = canonical(t, f.profile)
	if _, e := PrepareCandidate(f.rawProfile, rv.Digest(f.rawProfile), p, f.files, f.now); e == nil {
		t.Fatal("nongoverned channel became submission")
	}
}
func TestCandidatePublicCommandFixture(t *testing.T) {
	dir := os.Getenv("UPSIDE_CANDIDATE_FIXTURE_OUT")
	if dir == "" {
		t.Skip("explicit public fixture export only")
	}
	if !filepath.IsAbs(dir) {
		t.Fatal("absolute new fixture directory required")
	}
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	for _, height := range []int64{0, 100000} {
		f := newOutboxActionFixture(t, height)
		m := fixtureDecode[rv.Manifest](t, f.request.Manifest)
		target := filepath.Join(dir, m.Action)
		if e := os.Mkdir(target, 0700); e != nil {
			t.Fatal(e)
		}
		files := map[string][]byte{"profile.json": f.rawProfile, "request.json": f.rawRequest, "readiness.json": f.request.Readiness, "source-closure": []byte("test inputs")}
		for k, b := range f.files {
			files[k] = b
		}
		for name, b := range files {
			if e := os.WriteFile(filepath.Join(target, name), b, 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
}

func TestCandidateRequiresCompanionBuildFromReadiness(t *testing.T) {
	f := newOutboxActionFixture(t, 100000)
	plan := fixturePlan(t, f)
	pol := fixtureDecode[rv.Policy](t, f.profile.Policy)
	pol.Components = append([]rv.ComponentRule{{Component: "cli", Repository: "example/companion-cli"}}, pol.Components...)
	f.profile.Policy = canonical(t, pol)
	boot := fixtureDecode[rp.Bootstrap](t, f.profile.Bootstrap)
	boot.Policy = f.profile.Policy
	f.profile.Bootstrap = canonical(t, boot)
	f.profile.Checks = append(f.profile.Checks, Check{Name: "cli-message-compatibility", Version: "2"})
	f.rawProfile = canonical(t, f.profile)
	if _, err := PrepareCandidate(f.rawProfile, rv.Digest(f.rawProfile), plan, f.files, f.now); err == nil || !strings.Contains(err.Error(), "cli-message-compatibility") {
		t.Fatal("missing CLI check not identified", err)
	}
	ready := fixtureDecode[Readiness](t, plan.Readiness)
	ready.Checks = append(ready.Checks, ReadinessCheck{Check: f.profile.Checks[1], CompletedAt: ready.Checks[0].CompletedAt, Passed: true})
	cli := rv.Source{Component: "cli", Repository: "example/companion-cli", Commit: strings.Repeat("b", 40)}
	ready.Sources = append(ready.Sources, cli)
	sort.Slice(ready.Sources, func(i, j int) bool { return ready.Sources[i].Component < ready.Sources[j].Component })
	b := []byte("public companion CLI fixture")
	art := rv.Artifact{Name: "cli-linux-arm64", Component: "cli", Platform: "linux-arm64", SHA256: rv.Digest(b), Length: int64(len(b))}
	ready.Artifacts = append(ready.Artifacts, art)
	sort.Slice(ready.Artifacts, func(i, j int) bool { return ready.Artifacts[i].Name < ready.Artifacts[j].Name })
	plan.Readiness = canonical(t, ready)
	if _, err := PrepareCandidate(f.rawProfile, rv.Digest(f.rawProfile), plan, f.files, f.now); err == nil || !strings.Contains(err.Error(), "companion components") {
		t.Fatal("omitted companion source accepted", err)
	}
	plan.Sources = append(plan.Sources, cli)
	plan.Artifacts = append(plan.Artifacts, art)
	if _, err := PrepareCandidate(f.rawProfile, rv.Digest(f.rawProfile), plan, f.files, f.now); err == nil || !strings.Contains(err.Error(), "cli-linux-arm64 is missing") {
		t.Fatal("missing CLI bytes accepted", err)
	}
	f.files[art.Name] = b
	if _, err := PrepareCandidate(f.rawProfile, rv.Digest(f.rawProfile), plan, f.files, f.now); err != nil {
		t.Fatal(err)
	}
}
