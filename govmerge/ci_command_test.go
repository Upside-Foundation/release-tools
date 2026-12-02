package main

import (
	"bytes"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCandidateCIOptionsBindInputsAndRejectOverrides(t *testing.T) {
	root, r, m, a, now := candidateTestFixture(t, "component-release")
	praw := candidateTestRead(t, filepath.Join(root, "profile.json"))
	p := candidateTestDecode[sub.Profile](t, praw)
	tmp := t.TempDir()
	bundleDir := filepath.Join(tmp, "ci")
	os.Mkdir(bundleDir, 0700)
	os.Mkdir(filepath.Join(bundleDir, "artifacts"), 0700)
	for _, art := range m.Artifacts {
		candidateTestWrite(t, filepath.Join(bundleDir, "artifacts", art.Name), candidateTestRead(t, filepath.Join(root, art.Name)))
	}
	mat := sub.CIMaterial{Schema: "upside-ci-material/1", ProfileSHA256: rv.Digest(praw), Action: m.Action, Sources: m.Sources, Inputs: m.Inputs, Artifacts: m.Artifacts}
	cfg := sub.CIConfig{Schema: "upside-ci-config/1", ProfileSHA256: rv.Digest(praw), Recipes: []sub.CIRecipe{}}
	for _, c := range p.Checks {
		cfg.Recipes = append(cfg.Recipes, sub.CIRecipe{Check: c, Program: "/fixture/check", ProgramSHA256: strings.Repeat("a", 64), Arguments: []string{}, TimeoutSeconds: 30})
	}
	cfgRaw, _ := rv.Canonical(cfg)
	matRaw, _ := rv.Canonical(mat)
	b := sub.CIBundle{Schema: "upside-ci-bundle/1", Material: mat, Config: cfg, Results: []sub.CIResult{}}
	for _, c := range p.Checks {
		b.Results = append(b.Results, sub.CIResult{Check: c, MaterialSHA256: rv.Digest(matRaw), ConfigSHA256: rv.Digest(cfgRaw), StartedAt: now.Add(-time.Minute).Format(time.RFC3339), CompletedAt: now.Add(-time.Minute).Format(time.RFC3339), ExitCode: 0, OutputSHA256: rv.Digest(nil)})
	}
	raw, _ := rv.Canonical(b)
	candidateTestWrite(t, filepath.Join(bundleDir, "bundle.json"), raw)
	summary := filepath.Join(tmp, "summary.txt")
	candidateTestWrite(t, summary, []byte(a.Body.Proposal.Summary))
	old := candidateTestArgs(t, root, filepath.Join(tmp, "candidate"), summary, r, m, a)
	args := []string{}
	for i := 0; i < len(old); i += 2 {
		switch old[i] {
		case "--readiness", "--source", "--input", "--artifact":
			continue
		}
		args = append(args, old[i:i+2]...)
	}
	args = append(args, "--ci-bundle", bundleDir, "--ci-sha256", rv.Digest(raw), "--ci-config-sha256", rv.Digest(cfgRaw))
	for _, extra := range [][]string{{"--readiness", filepath.Join(root, "readiness.json")}, {"--source", "cli=" + strings.Repeat("b", 40)}, {"--input", "closure=/bad"}, {"--artifact", "cli:linux-arm64:x=/bad"}, {"--ci-config-sha256", strings.Repeat("0", 64)}, {"--action", "software-upgrade"}} {
		if e := cmdCandidate("candidate-prepare", append(append([]string{}, args...), extra...), &bytes.Buffer{}, now); e == nil {
			t.Fatal("override accepted", extra)
		}
		if _, e := os.Stat(filepath.Join(tmp, "candidate")); !os.IsNotExist(e) {
			t.Fatal("invalid candidate output")
		}
	}
	if e := cmdCandidate("candidate-prepare", args, &bytes.Buffer{}, now); e != nil {
		t.Fatal(e)
	}
	c := candidateTestDecode[sub.Candidate](t, candidateTestRead(t, filepath.Join(tmp, "candidate", "candidate.json")))
	made := candidateTestDecode[rv.Manifest](t, c.Manifest)
	if len(made.Inputs) != len(m.Inputs)+3 {
		t.Fatal("missing CI commitment")
	}
}
