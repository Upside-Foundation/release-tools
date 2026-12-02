package submission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"strings"
	"testing"
	"time"
)

func ciFixture(t *testing.T, f *outboxFixture) (CIBundle, CandidateSigningInput) {
	plan := fixturePlan(t, f)
	pp := rv.Digest(f.rawProfile)
	m := CIMaterial{Schema: "upside-ci-material/1", ProfileSHA256: pp, Action: plan.Action, Sources: plan.Sources, Inputs: plan.Inputs, Artifacts: plan.Artifacts}
	cfg := CIConfig{Schema: "upside-ci-config/1", ProfileSHA256: pp, Recipes: []CIRecipe{}}
	for _, check := range f.profile.Checks {
		cfg.Recipes = append(cfg.Recipes, CIRecipe{Check: check, Program: "/trusted/check", ProgramSHA256: strings.Repeat("a", 64), Arguments: []string{}, TimeoutSeconds: 30})
	}
	cp := rv.Digest(canonical(t, cfg))
	mp := rv.Digest(canonical(t, m))
	b := CIBundle{Schema: "upside-ci-bundle/1", Material: m, Config: cfg, Results: []CIResult{}}
	for _, recipe := range cfg.Recipes {
		b.Results = append(b.Results, CIResult{recipe.Check, mp, cp, f.now.Add(-2 * time.Minute).Format(time.RFC3339Nano), f.now.Add(-2 * time.Minute).Format(time.RFC3339Nano), 0, rv.Digest([]byte("passed"))})
	}
	raw := canonical(t, b)
	ci, e := CIPlan(f.rawProfile, pp, raw, rv.Digest(raw), cp, f.files, f.now)
	if e != nil {
		t.Fatal(e)
	}
	plan.Inputs = ci.Inputs
	plan.Readiness = ci.Readiness
	cand := fixtureCandidate(t, f, plan)
	return b, CandidateSigningInput{f.rawProfile, pp, cand, rv.Digest(cand), f.files, raw, rv.Digest(raw), cp, "maintainer", "maintainer-1"}
}
func TestCIAndSignerEndToEnd(t *testing.T) {
	for _, height := range []int64{0, 100000} {
		t.Run(fmt.Sprint(height), func(t *testing.T) {
			f := newOutboxActionFixture(t, height)
			_, in := ciFixture(t, f)
			var responses [][]byte
			for _, role := range []string{"maintainer", "builder"} {
				for i := 1; i <= 2; i++ {
					in.Role = role
					in.Identity = fmt.Sprintf("%s-%d", role, i)
					r, e := ReviewCandidateSigning(in, f.now)
					if e != nil {
						t.Fatal(e)
					}
					seed := bytes.Repeat([]byte{byte(i)}, 32)
					if role == "builder" {
						seed[0] += 10
					}
					key := ed25519.NewKeyFromSeed(seed)
					n := 0
					response, e := CandidateSign(t.Context(), in, rv.Digest(canonical(t, r)), func() time.Time { return f.now }, func(_ context.Context, m []byte) ([]byte, error) { n++; return ed25519.Sign(key, m), nil })
					if e != nil || n < 2 {
						t.Fatal(n, e)
					}
					responses = append(responses, response)
				}
			}
			request, e := AssembleCandidate(in.Profile, in.ProfileSHA256, in.Candidate, in.CandidateSHA256, in.Files, responses, f.now)
			if e != nil {
				t.Fatal(e)
			}
			if !Preflight(in.Profile, in.ProfileSHA256, request, rv.Digest(request), in.Files, f.now).LocalChecksPassed {
				t.Fatal("request failed existing preflight")
			}
			if bytes.Equal(request, f.rawRequest) {
				t.Fatal("CI evidence was not bound")
			}
		})
	}
}
func TestCICannotBackdateSubsecondCompletion(t *testing.T) {
	f := newOutboxFixture(t)
	b, in := ciFixture(t, f)
	plan := fixturePlan(t, f)
	nb, _ := time.Parse(time.RFC3339, plan.NotBefore)
	for i := range b.Results {
		b.Results[i].StartedAt = nb.Add(100 * time.Millisecond).Format(time.RFC3339Nano)
		b.Results[i].CompletedAt = nb.Add(200 * time.Millisecond).Format(time.RFC3339Nano)
	}
	raw := canonical(t, b)
	ci, e := CIPlan(in.Profile, in.ProfileSHA256, raw, rv.Digest(raw), in.CIConfigSHA256, in.Files, f.now)
	if e != nil {
		t.Fatal(e)
	}
	plan.Inputs = ci.Inputs
	plan.Readiness = ci.Readiness
	if _, e = PrepareCandidate(in.Profile, in.ProfileSHA256, plan, in.Files, f.now); e == nil {
		t.Fatal("subsecond result was backdated to earlier consent")
	}
	plan.NotBefore = nb.Add(time.Second).Format(time.RFC3339)
	if _, e = PrepareCandidate(in.Profile, in.ProfileSHA256, plan, in.Files, f.now); e != nil {
		t.Fatal(e)
	}
}
func TestCIRejectsAlteredReports(t *testing.T) {
	cases := map[string]func(*CIBundle){
		"missing":            func(b *CIBundle) { b.Results = nil },
		"extra":              func(b *CIBundle) { b.Results = append(b.Results, b.Results[0]) },
		"failed":             func(b *CIBundle) { b.Results[0].ExitCode = 1 },
		"wrong check":        func(b *CIBundle) { b.Results[0].Check.Version = "wrong" },
		"wrong material":     func(b *CIBundle) { b.Results[0].MaterialSHA256 = strings.Repeat("0", 64) },
		"wrong config":       func(b *CIBundle) { b.Results[0].ConfigSHA256 = strings.Repeat("0", 64) },
		"wrong output":       func(b *CIBundle) { b.Results[0].OutputSHA256 = "" },
		"future":             func(b *CIBundle) { b.Results[0].CompletedAt = "2099-01-01T00:00:00Z" },
		"negative duration":  func(b *CIBundle) { b.Results[0].StartedAt = "2099-01-01T00:00:00Z" },
		"unapproved recipe":  func(b *CIBundle) { b.Config.Recipes[0].Program = "/untrusted/check" },
		"unapproved timeout": func(b *CIBundle) { b.Config.Recipes[0].TimeoutSeconds = 0 },
		"relabel source":     func(b *CIBundle) { b.Material.Sources[0].Repository = "attacker/repo" },
		"reserved input":     func(b *CIBundle) { b.Material.Inputs[0].Name = "ci-results" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newOutboxFixture(t)
			b, in := ciFixture(t, f)
			mutate(&b)
			raw := canonical(t, b)
			if _, e := CIPlan(in.Profile, in.ProfileSHA256, raw, rv.Digest(raw), in.CIConfigSHA256, in.Files, f.now); e == nil {
				t.Fatal("bad CI accepted")
			}
		})
	}
}
func TestSignerRejectsBeforeKeyUseAndPartialResults(t *testing.T) {
	for _, kind := range []string{"approved pin", "candidate pin", "profile pin", "ci pin", "config pin", "role", "identity", "artifact", "ci substitution", "expired"} {
		t.Run(kind, func(t *testing.T) {
			f := newOutboxFixture(t)
			b, in := ciFixture(t, f)
			r, e := ReviewCandidateSigning(in, f.now)
			if e != nil {
				t.Fatal(e)
			}
			approval := rv.Digest(canonical(t, r))
			at := f.now
			switch kind {
			case "approved pin":
				approval = strings.Repeat("0", 64)
			case "candidate pin":
				in.CandidateSHA256 = strings.Repeat("0", 64)
			case "profile pin":
				in.ProfileSHA256 = strings.Repeat("0", 64)
			case "ci pin":
				in.CIBundleSHA256 = strings.Repeat("0", 64)
			case "config pin":
				in.CIConfigSHA256 = strings.Repeat("0", 64)
			case "role":
				in.Role = "wallet"
			case "identity":
				in.Identity = "unknown"
			case "artifact":
				in.Files["upside-linux-arm64"] = []byte("changed")
			case "ci substitution":
				b.Results[0].OutputSHA256 = strings.Repeat("0", 64)
				in.CIBundle = canonical(t, b)
				in.CIBundleSHA256 = rv.Digest(in.CIBundle)
			case "expired":
				at = f.now.Add(48 * time.Hour)
			}
			called := false
			raw, e := CandidateSign(t.Context(), in, approval, func() time.Time { return at }, func(context.Context, []byte) ([]byte, error) { called = true; return nil, errors.New("must not sign") })
			if e == nil || len(raw) > 0 || called {
				t.Fatal("invalid approval reached key", e, called)
			}
		})
	}
	for _, kind := range []string{"wrong key", "provider error", "expired mid-sign", "cancelled", "partial"} {
		t.Run(kind, func(t *testing.T) {
			f := newOutboxFixture(t)
			_, in := ciFixture(t, f)
			r, _ := ReviewCandidateSigning(in, f.now)
			key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
			at := f.now
			n := 0
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			raw, e := CandidateSign(ctx, in, rv.Digest(canonical(t, r)), func() time.Time { return at }, func(_ context.Context, m []byte) ([]byte, error) {
				n++
				switch kind {
				case "wrong key":
					return make([]byte, 64), nil
				case "provider error":
					return nil, errors.New("offline")
				case "expired mid-sign":
					at = at.Add(48 * time.Hour)
				case "cancelled":
					cancel()
				case "partial":
					if n == 2 {
						return nil, errors.New("interrupted")
					}
				}
				return ed25519.Sign(key, m), nil
			})
			if e == nil || len(raw) > 0 {
				t.Fatal("partial approval escaped", hex.EncodeToString(raw), e)
			}
		})
	}
}
