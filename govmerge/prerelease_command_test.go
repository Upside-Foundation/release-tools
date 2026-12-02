package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func prereleaseCommandProfile(t *testing.T, source, channel string) []byte {
	t.Helper()
	p := candidateTestDecode[sub.Profile](t, candidateTestRead(t, filepath.Join(source, "profile.json")))
	b := candidateTestDecode[rp.Bootstrap](t, p.Bootstrap)
	pol := candidateTestDecode[rv.Policy](t, p.Policy)
	pol.TestnetGovernance = false
	b.Channel = channel
	b.Policy = prereleaseCanonical(t, pol)
	return prereleaseCanonical(t, sub.PrereleaseProfile{Schema: sub.PrereleaseProfileSchema, Bootstrap: prereleaseCanonical(t, b), Policy: b.Policy, Checks: p.Checks})
}
func prereleaseCanonical(t *testing.T, v any) []byte {
	t.Helper()
	b, e := rv.Canonical(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestPrereleaseCommandRefusesTransactionFlags(t *testing.T) {
	source, r, m, a, now := candidateTestFixture(t, "component-release")
	tmp := t.TempDir()
	p := prereleaseCommandProfile(t, source, "dev")
	profile := filepath.Join(tmp, "profile.json")
	candidateTestWrite(t, profile, p)
	args := candidateTestArgs(t, source, filepath.Join(tmp, "candidate"), "", r, m, a)
	var clean []string
	for i := 0; i < len(args); i += 2 {
		switch args[i] {
		case "--profile":
			args[i+1] = profile
		case "--profile-sha256":
			args[i+1] = rv.Digest(p)
		case "--summary-file", "--account-sequence", "--gas", "--fee", "--deposit", "--timeout-height":
			continue
		}
		clean = append(clean, args[i], args[i+1])
	}
	for _, flag := range []string{"--expedited=false", "--gas=0", "--account-sequence=0", "--upgrade-height=0", "--fee=", "--deposit=", "--summary-file="} {
		if e := cmdCandidate("candidate-prepare", append(append([]string{}, clean...), flag), &bytes.Buffer{}, now); e == nil {
			t.Fatal("ignored transaction flag", flag)
		}
	}
	if e := cmdCandidate("candidate-prepare", clean, &bytes.Buffer{}, now); e != nil {
		t.Fatal(e)
	}
}

// Run actual compiled commands inside the offline VM. No RPC, real keys or
// publication service is involved; deterministic fixture keys stay in TempDir.
func TestCapturePrereleaseCandidateCommands(t *testing.T) {
	capture := os.Getenv("PRERELEASE_CAPTURE_DIR")
	if capture == "" {
		t.Skip("explicit offline command rehearsal")
	}
	relay, ci, signer := os.Getenv("PRERELEASE_RELAY_BINARY"), os.Getenv("PRERELEASE_CI_BINARY"), os.Getenv("PRERELEASE_SIGNER_BINARY")
	for _, v := range []string{capture, relay, ci, signer} {
		if !filepath.IsAbs(v) {
			t.Fatal("absolute rehearsal paths required")
		}
	}
	if e := os.Mkdir(capture, 0700); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	run := func(log, program string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, program, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "GOPROXY=off", "GOTOOLCHAIN=local"}
		b, e := cmd.CombinedOutput()
		candidateTestWrite(t, log, b)
		if e != nil {
			t.Fatalf("command %v: %v\n%s", args, e, b)
		}
		return b
	}
	mkdir := func(path string) {
		t.Helper()
		if e := os.Mkdir(path, 0700); e != nil {
			t.Fatal(e)
		}
	}
	for _, channel := range []string{"dev", "testnet"} {
		for _, action := range []string{"component-release", "software-upgrade"} {
			t.Run(channel+"/"+action, func(t *testing.T) {
				source, _, m, _, _ := candidateTestFixture(t, action)
				dir := filepath.Join(capture, channel+"-"+action)
				mkdir(dir)
				p := prereleaseCommandProfile(t, source, channel)
				pub := candidateTestDecode[sub.PrereleaseProfile](t, p)
				pub.Checks = []sub.Check{{Name: "fixture-artifact-input-integrity", Version: "1"}}
				p = prereleaseCanonical(t, pub)
				pp := rv.Digest(p)
				profile := filepath.Join(dir, "profile.json")
				candidateTestWrite(t, profile, p)
				inputDir, artifactDir := filepath.Join(dir, "inputs"), filepath.Join(dir, "artifacts")
				mkdir(inputDir)
				mkdir(artifactDir)
				for _, in := range m.Inputs {
					candidateTestWrite(t, filepath.Join(inputDir, in.Name), candidateTestRead(t, filepath.Join(source, in.Name)))
				}
				for _, art := range m.Artifacts {
					candidateTestWrite(t, filepath.Join(artifactDir, art.Name), candidateTestRead(t, filepath.Join(source, art.Name)))
				}
				script := []byte("#!/bin/sh\nset -eu\ntest -d artifacts\ntest -d inputs\nprintf 'fixture input and artifact integrity only\\n'\n")
				program := filepath.Join(dir, "fixture-check.sh")
				candidateTestWrite(t, program, script)
				if e := os.Chmod(program, 0700); e != nil {
					t.Fatal(e)
				}
				config := sub.CIConfig{Schema: "upside-ci-config/1", ProfileSHA256: pp, Recipes: []sub.CIRecipe{}}
				for _, check := range pub.Checks {
					config.Recipes = append(config.Recipes, sub.CIRecipe{Check: check, Program: program, ProgramSHA256: rv.Digest(script), Arguments: []string{}, TimeoutSeconds: 10})
				}
				cfg := prereleaseCanonical(t, config)
				cfgPin := rv.Digest(cfg)
				cfgPath := filepath.Join(dir, "ci.json")
				candidateTestWrite(t, cfgPath, cfg)
				material := prereleaseCanonical(t, sub.CIMaterial{Schema: "upside-ci-material/1", ProfileSHA256: pp, Action: action, Sources: m.Sources, Inputs: m.Inputs, Artifacts: m.Artifacts})
				materialPath := filepath.Join(dir, "material.json")
				candidateTestWrite(t, materialPath, material)
				bundleDir := filepath.Join(dir, "bundle")
				run(filepath.Join(dir, "ci.txt"), ci, "--profile", profile, "--profile-sha256", pp, "--config", cfgPath, "--config-sha256", cfgPin, "--material", materialPath, "--material-sha256", rv.Digest(material), "--inputs", inputDir, "--artifacts", artifactDir, "--out", bundleDir)
				bundle := candidateTestRead(t, filepath.Join(bundleDir, "bundle.json"))
				bp := rv.Digest(bundle)
				// CI completion rounds up to whole seconds. Wait for that actual boundary.
				ciBundle := candidateTestDecode[sub.CIBundle](t, bundle)
				last, _ := time.Parse(time.RFC3339Nano, ciBundle.Results[len(ciBundle.Results)-1].CompletedAt)
				start := last.Truncate(time.Second).Add(time.Second)
				if wait := time.Until(start); wait > 0 {
					select {
					case <-time.After(wait):
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
				}
				candidateDir := filepath.Join(dir, "candidate")
				prepare := []string{"candidate-prepare", "--profile", profile, "--profile-sha256", pp, "--ci-bundle", bundleDir, "--ci-sha256", bp, "--ci-config-sha256", cfgPin, "--action", action, "--sequence", "1", "--previous", "genesis", "--expires", start.Add(time.Hour).Format(time.RFC3339), "--not-before", start.Format(time.RFC3339), "--author", "maintainer-1", "--out", candidateDir}
				run(filepath.Join(dir, "prepare.txt"), relay, prepare...)
				raw := candidateTestRead(t, filepath.Join(candidateDir, "candidate.json"))
				pin := rv.Digest(raw)
				collect, jobs, status := filepath.Join(dir, "approvals"), filepath.Join(dir, "publication-jobs"), filepath.Join(dir, "transport-status")
				mkdir(collect)
				mkdir(jobs)
				mkdir(status)
				transport := hf.CandidateTransport{Schema: "upside-prerelease-transport/1", ProfileSHA256: pp, CandidateSHA256: pin, CIBundleSHA256: bp, CIConfigSHA256: cfgPin, ApprovalsDirectory: collect, PublicationJobs: []string{jobs}, StatusDirectory: status}
				for _, role := range []string{"maintainer", "builder"} {
					for i := 1; i <= 2; i++ {
						id := fmt.Sprintf("%s-%d", role, i)
						in, out := filepath.Join(dir, id+"-in"), filepath.Join(dir, id+"-out")
						mkdir(in)
						mkdir(out)
						transport.Reviewers = append(transport.Reviewers, hf.Reviewer{Role: role, Identity: id, Inbox: in, Outbox: out})
					}
				}
				routing := prereleaseCanonical(t, transport)
				routingPath := filepath.Join(dir, "transport.json")
				candidateTestWrite(t, routingPath, routing)
				transportArgs := []string{"release-transport", "--config", routingPath, "--config-sha256", rv.Digest(routing), "--profile", profile, "--candidate", candidateDir, "--ci-bundle", filepath.Join(bundleDir, "bundle.json"), "--once"}
				run(filepath.Join(dir, "awaiting.json"), relay, transportArgs...)
				var approvalArgs []string
				for index, dest := range transport.Reviewers {
					delivered := filepath.Join(dest.Inbox, pin)
					base := []string{"--profile", profile, "--profile-sha256", pp, "--candidate", delivered, "--candidate-sha256", pin, "--ci-bundle", filepath.Join(delivered, "ci.json"), "--ci-sha256", bp, "--ci-config-sha256", cfgPin, "--role", dest.Role, "--identity", dest.Identity}
					reviewPath := filepath.Join(dir, dest.Identity+"-review.json")
					run(filepath.Join(dir, dest.Identity+"-review.txt"), signer, append([]string{"review"}, append(append([]string{}, base...), "--out", reviewPath)...)...)
					review := candidateTestRead(t, reviewPath)
					seed := bytes.Repeat([]byte{byte(index%2 + 1)}, 32)
					if dest.Role == "builder" {
						seed[0] += 10
					}
					key := ed25519.NewKeyFromSeed(seed)
					der, e := x509.MarshalPKCS8PrivateKey(key)
					if e != nil {
						t.Fatal(e)
					}
					keyPath := filepath.Join(t.TempDir(), "fixture.pem")
					candidateTestWrite(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
					response := filepath.Join(dest.Outbox, hf.ResponseName(pin, dest.Role, dest.Identity))
					run(filepath.Join(dir, dest.Identity+"-sign.txt"), signer, append([]string{"sign"}, append(append([]string{}, base...), "--approved-review-sha256", rv.Digest(review), "--key-file", keyPath, "--out", response)...)...)
					approvalArgs = append(approvalArgs, "--approval", response)
				}
				run(filepath.Join(dir, "delivered.json"), relay, transportArgs...)
				delivered := filepath.Join(jobs, pin)
				pkg := candidateTestRead(t, filepath.Join(delivered, "package.json"))
				if _, e := os.Stat(filepath.Join(delivered, "request.json")); !os.IsNotExist(e) {
					t.Fatal("submission job emitted")
				}
				if e := os.Remove(filepath.Join(collect, pin+".selection.json")); e != nil {
					t.Fatal(e)
				}
				run(filepath.Join(dir, "restored.json"), relay, transportArgs...)
				if !bytes.Equal(pkg, candidateTestRead(t, filepath.Join(delivered, "package.json"))) {
					t.Fatal("selection changed during restoration")
				}
				manual := filepath.Join(dir, "assembled")
				args := []string{"candidate-assemble", "--profile", profile, "--profile-sha256", pp, "--candidate", candidateDir, "--candidate-sha256", pin, "--out", manual}
				args = append(args, approvalArgs...)
				run(filepath.Join(dir, "assemble.txt"), relay, args...)
				if !bytes.Equal(pkg, candidateTestRead(t, filepath.Join(manual, "package.json"))) {
					t.Fatal("manual and transported package differ")
				}
				statusArgs := []string{"release-status", "--profile", profile, "--profile-sha256", pp, "--candidate", candidateDir, "--candidate-sha256", pin, "--approvals", collect, "--transport-status", filepath.Join(status, "release-transport.json")}
				run(filepath.Join(dir, "status.txt"), relay, statusArgs...)
				b := run(filepath.Join(dir, "status.json"), relay, append(statusArgs, "--json")...)
				var result releaseStatus
				if e := json.Unmarshal(b, &result); e != nil {
					t.Fatal(e)
				}
				if result.RequestSHA256 != "" || result.PackageSHA256 != rv.Digest(pkg) {
					t.Fatal("wrong preparation status")
				}
				for _, stage := range result.Stages {
					if strings.HasPrefix(stage.Name, "Submission ") && stage.State != "not applicable" {
						t.Fatal("submission stage on prerelease", stage)
					}
					if stage.Name == "Governance" && stage.State != "vote not required by selected policy" {
						t.Fatal(stage)
					}
					if stage.Name == "Installation" && stage.State != "unobserved" {
						t.Fatal(stage)
					}
				}
				// Wrong route cannot silently turn an approved prerelease into a submission.
				wrong := transport
				wrong.Schema = "upside-candidate-transport/1"
				wrong.SubmissionJobs = wrong.PublicationJobs
				wrong.PublicationJobs = nil
				candidateFiles := map[string][]byte{}
				for _, art := range m.Artifacts {
					candidateFiles[art.Name] = candidateTestRead(t, filepath.Join(artifactDir, art.Name))
				}
				archiveArgs := []string{"candidate-archive-reviews", "--config", routingPath, "--config-sha256", rv.Digest(routing), "--profile", profile, "--candidate", candidateDir, "--ci-bundle", filepath.Join(bundleDir, "bundle.json")}
				archived := run(filepath.Join(dir, "review-archive.json"), relay, archiveArgs...)
				if !bytes.Equal(archived, run(filepath.Join(dir, "review-archive-retry.json"), relay, archiveArgs...)) {
					t.Fatal("review archive retry changed receipt")
				}
				for _, reviewer := range transport.Reviewers {
					if _, e := os.Lstat(filepath.Join(reviewer.Inbox, pin)); !os.IsNotExist(e) {
						t.Fatal("review inbox still active")
					}
				}
				run(filepath.Join(dir, "delivery-after-review-archive.json"), relay, transportArgs...)
				if !bytes.Equal(pkg, candidateTestRead(t, filepath.Join(delivered, "package.json"))) {
					t.Fatal("review archive changed selected publication inputs")
				}
				if _, e := hf.CandidateStep(wrong, p, raw, bundle, candidateFiles, time.Now().UTC()); e == nil {
					t.Fatal("prerelease sent to submission route")
				}
				if channel == "testnet" {
					changed := pub
					policy := candidateTestDecode[rv.Policy](t, changed.Policy)
					policy.TestnetGovernance = true
					changed.Policy = prereleaseCanonical(t, policy)
					changedBytes := prereleaseCanonical(t, changed)
					changedPath := filepath.Join(dir, "gate-enabled-profile.json")
					candidateTestWrite(t, changedPath, changedBytes)
					cmd := exec.CommandContext(ctx, signer, "sign", "--profile", changedPath, "--profile-sha256", rv.Digest(changedBytes), "--candidate", candidateDir, "--candidate-sha256", pin, "--ci-bundle", filepath.Join(bundleDir, "bundle.json"), "--ci-sha256", bp, "--ci-config-sha256", cfgPin, "--role", "maintainer", "--identity", "maintainer-1", "--approved-review-sha256", strings.Repeat("a", 64), "--key-file", "/must-not-open", "--out", filepath.Join(dir, "must-not-sign.json"))
					cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent"}
					rejected, e := cmd.CombinedOutput()
					candidateTestWrite(t, filepath.Join(dir, "gate-enabled-signer-rejection.txt"), rejected)
					if e == nil || !bytes.Contains(rejected, []byte("currently ungated testnet")) {
						t.Fatalf("gate did not reject before key access: %v %s", e, rejected)
					}
					if _, e = os.Stat(filepath.Join(dir, "must-not-sign.json")); !os.IsNotExist(e) {
						t.Fatal("approval emitted after gate changed")
					}
				}
			})
		}
	}
}
