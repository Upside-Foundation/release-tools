package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func read(t *testing.T, p string) []byte {
	t.Helper()
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func write(t *testing.T, p string, b []byte) {
	t.Helper()
	if e := os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
}
func canon(t *testing.T, v any) []byte {
	t.Helper()
	b, e := rv.Canonical(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func signerArgs(t *testing.T) ([]string, string, time.Time) {
	root, e := filepath.Abs("../../testdata/candidate/component-release")
	if e != nil {
		t.Fatal(e)
	}
	profile := read(t, filepath.Join(root, "profile.json"))
	var p sub.Profile
	json.Unmarshal(profile, &p)
	var request sub.Request
	json.Unmarshal(read(t, filepath.Join(root, "request.json")), &request)
	var m rv.Manifest
	json.Unmarshal(request.Manifest, &m)
	var a rv.Admission
	json.Unmarshal(request.Admission, &a)
	nb, _ := time.Parse(time.RFC3339, a.Body.NotBefore)
	now := nb.Add(30 * time.Second)
	mat := sub.CIMaterial{Schema: "upside-ci-material/1", ProfileSHA256: rv.Digest(profile), Action: m.Action, Sources: m.Sources, Inputs: m.Inputs, Artifacts: m.Artifacts}
	cfg := sub.CIConfig{Schema: "upside-ci-config/1", ProfileSHA256: rv.Digest(profile), Recipes: []sub.CIRecipe{}}
	for _, check := range p.Checks {
		cfg.Recipes = append(cfg.Recipes, sub.CIRecipe{Check: check, Program: "/fixture/check", ProgramSHA256: strings.Repeat("a", 64), Arguments: []string{}, TimeoutSeconds: 30})
	}
	cp := rv.Digest(canon(t, cfg))
	b := sub.CIBundle{Schema: "upside-ci-bundle/1", Material: mat, Config: cfg, Results: []sub.CIResult{}}
	for _, r := range cfg.Recipes {
		b.Results = append(b.Results, sub.CIResult{Check: r.Check, MaterialSHA256: rv.Digest(canon(t, mat)), ConfigSHA256: cp, StartedAt: nb.Add(-time.Minute).Format(time.RFC3339), CompletedAt: nb.Add(-time.Minute).Format(time.RFC3339), ExitCode: 0, OutputSHA256: rv.Digest([]byte("fixture"))})
	}
	bundle := canon(t, b)
	files := map[string][]byte{}
	for _, a := range m.Artifacts {
		files[a.Name] = read(t, filepath.Join(root, a.Name))
	}
	plan, e := sub.CIPlan(profile, rv.Digest(profile), bundle, rv.Digest(bundle), cp, files, now)
	if e != nil {
		t.Fatal(e)
	}
	plan.Sequence = m.Sequence
	plan.Previous = m.Previous
	plan.Expires = m.Expires
	plan.Authors = m.Authors
	plan.NotBefore = a.Body.NotBefore
	plan.Summary = a.Body.Proposal.Summary
	plan.Transaction = sub.CandidateTransaction{AccountSequence: request.AccountSequence, Gas: request.Gas, Fee: request.Fee, Deposit: request.Deposit, TimeoutHeight: request.TimeoutHeight}
	candidate, e := sub.PrepareCandidate(profile, rv.Digest(profile), plan, files, now)
	if e != nil {
		t.Fatal(e)
	}
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "candidate")
	r, e := cf.NewDirectory(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	if e = cf.WriteSet(r, "artifacts", files); e != nil {
		t.Fatal(e)
	}
	if e = cf.WriteAt(r, "candidate.json", candidate); e != nil {
		t.Fatal(e)
	}
	write(t, filepath.Join(tmp, "bundle.json"), bundle)
	// Public deterministic fixture keys only; never export real custody material.
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	der, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	write(t, filepath.Join(tmp, "fixture-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return []string{"--profile", filepath.Join(root, "profile.json"), "--profile-sha256", rv.Digest(profile), "--candidate", dir, "--candidate-sha256", rv.Digest(candidate), "--ci-bundle", filepath.Join(tmp, "bundle.json"), "--ci-sha256", rv.Digest(bundle), "--ci-config-sha256", cp, "--role", "maintainer", "--identity", "maintainer-1"}, tmp, now
}
func TestSignerReviewThenSign(t *testing.T) {
	args, tmp, now := signerArgs(t)
	clock := func() time.Time { return now }
	review := filepath.Join(tmp, "review.json")
	output := filepath.Join(tmp, "response.json")
	reviewArgs := append([]string{"review"}, args...)
	reviewArgs = append(reviewArgs, "--out", review)
	if e := run(t.Context(), reviewArgs, &bytes.Buffer{}, clock); e != nil {
		t.Fatal(e)
	}
	pin := rv.Digest(read(t, review))
	sign := append([]string{"sign"}, args...)
	sign = append(sign, "--approved-review-sha256", pin, "--key-file", filepath.Join(tmp, "fixture-key.pem"), "--out", output)
	if e := run(t.Context(), sign, &bytes.Buffer{}, clock); e != nil {
		t.Fatal(e)
	}
	var response sub.CandidateResponse
	json.Unmarshal(read(t, output), &response)
	if len(response.Signatures) != 3 || response.Identity != "maintainer-1" {
		t.Fatal("incomplete response")
	}
	if e := run(t.Context(), sign, &bytes.Buffer{}, clock); e == nil {
		t.Fatal("response overwritten")
	}
}
func TestSignerRejectsBeforeOpeningKey(t *testing.T) {
	args, tmp, now := signerArgs(t)
	clock := func() time.Time { return now }
	// Missing key proves a bad review pin is rejected before any custody access.
	sign := append([]string{"sign"}, args...)
	sign = append(sign, "--approved-review-sha256", strings.Repeat("0", 64), "--key-file", filepath.Join(tmp, "missing.pem"), "--out", filepath.Join(tmp, "response.json"))
	e := run(t.Context(), sign, &bytes.Buffer{}, clock)
	if e == nil || !strings.Contains(e.Error(), "approved review") {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(tmp, "response.json")); !os.IsNotExist(e) {
		t.Fatal("invalid approval wrote output")
	}
}
func TestKeyFileConstraints(t *testing.T) {
	_, tmp, _ := signerArgs(t)
	path := filepath.Join(tmp, "fixture-key.pem")
	if _, e := readKey(path); e != nil {
		t.Fatal(e)
	}
	os.Chmod(path, 0644)
	if _, e := readKey(path); e == nil {
		t.Fatal("public key permissions")
	}
	os.Chmod(path, 0600)
	link := filepath.Join(tmp, "link")
	os.Symlink(path, link)
	if _, e := readKey(link); e == nil {
		t.Fatal("key symlink")
	}
	raw := read(t, path)
	write(t, path, append(raw, raw...))
	if _, e := readKey(path); e == nil {
		t.Fatal("multiple keys")
	}
	write(t, path, []byte("not a key"))
	if _, e := readKey(path); e == nil {
		t.Fatal("invalid key")
	}
}
