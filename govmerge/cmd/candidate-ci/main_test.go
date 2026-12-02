//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
func ciArgs(t *testing.T, script string) ([]string, string) {
	t.Helper()
	root, e := filepath.Abs("../../testdata/candidate/component-release")
	if e != nil {
		t.Fatal(e)
	}
	profile := read(t, filepath.Join(root, "profile.json"))
	var p sub.Profile
	json.Unmarshal(profile, &p)
	var req sub.Request
	json.Unmarshal(read(t, filepath.Join(root, "request.json")), &req)
	var manifest rv.Manifest
	json.Unmarshal(req.Manifest, &manifest)
	tmp := t.TempDir()
	for _, d := range []string{"artifacts", "inputs"} {
		if e := os.Mkdir(filepath.Join(tmp, d), 0700); e != nil {
			t.Fatal(e)
		}
	}
	for _, a := range manifest.Artifacts {
		write(t, filepath.Join(tmp, "artifacts", a.Name), read(t, filepath.Join(root, a.Name)))
	}
	for _, in := range manifest.Inputs {
		write(t, filepath.Join(tmp, "inputs", in.Name), read(t, filepath.Join(root, in.Name)))
	}
	m := sub.CIMaterial{Schema: "upside-ci-material/1", ProfileSHA256: rv.Digest(profile), Action: manifest.Action, Sources: manifest.Sources, Inputs: manifest.Inputs, Artifacts: manifest.Artifacts}
	material := canon(t, m)
	write(t, filepath.Join(tmp, "material.json"), material)
	program := []byte("#!/bin/sh\nset -eu\n" + script + "\n")
	path := filepath.Join(tmp, "check.sh")
	write(t, path, program)
	cfg := sub.CIConfig{Schema: "upside-ci-config/1", ProfileSHA256: rv.Digest(profile), Recipes: []sub.CIRecipe{}}
	for _, check := range p.Checks {
		cfg.Recipes = append(cfg.Recipes, sub.CIRecipe{Check: check, Program: path, ProgramSHA256: rv.Digest(program), Arguments: []string{}, TimeoutSeconds: 1})
	}
	config := canon(t, cfg)
	write(t, filepath.Join(tmp, "config.json"), config)
	args := []string{"--profile", filepath.Join(root, "profile.json"), "--profile-sha256", rv.Digest(profile), "--material", filepath.Join(tmp, "material.json"), "--material-sha256", rv.Digest(material), "--config", filepath.Join(tmp, "config.json"), "--config-sha256", rv.Digest(config), "--artifacts", filepath.Join(tmp, "artifacts"), "--inputs", filepath.Join(tmp, "inputs"), "--out", filepath.Join(tmp, "bundle")}
	return args, tmp
}
func TestCIRunnerSuccessAndSnapshot(t *testing.T) {
	t.Setenv("UPSIDE_SECRET_SENTINEL", "must-not-leak")
	args, tmp := ciArgs(t, "test -z \"${UPSIDE_SECRET_SENTINEL:-}\"\ntest \"$GOPROXY\" = off\ntest -f \"$UPSIDE_CI_SNAPSHOT/artifacts/upside-linux-arm64\"\nsha256sum \"$UPSIDE_CI_SNAPSHOT/artifacts/upside-linux-arm64\"")
	var output bytes.Buffer
	if e := run(t.Context(), args, &output); e != nil {
		t.Fatal(e)
	}
	var b sub.CIBundle
	json.Unmarshal(read(t, filepath.Join(tmp, "bundle", "bundle.json")), &b)
	if len(b.Results) == 0 || b.Results[0].ExitCode != 0 {
		t.Fatal("missing results")
	}
	for i, r := range b.Results {
		_ = i
		if r.MaterialSHA256 != args[7] || r.ConfigSHA256 != args[11] {
			t.Fatal("results not bound")
		}
	}
	if e := run(t.Context(), args, &output); e == nil {
		t.Fatal("overwrote bundle")
	}
}
func TestCIRunnerFailuresHaveNoBundle(t *testing.T) {
	for name, script := range map[string]string{
		"failed":              "exit 7",
		"timedout":            "sleep 30",
		"output flood":        "head -c 2000000 /dev/zero",
		"changed artifact":    "printf changed > artifacts/upside-linux-arm64",
		"extra artifact":      "printf extra > artifacts/extra",
		"changed input":       "printf changed > inputs/source-closure",
		"redirected artifact": "rm artifacts/upside-linux-arm64; ln -s /etc/passwd artifacts/upside-linux-arm64",
		"descendant pipes":    "sleep 30 & exit 0",
	} {
		t.Run(name, func(t *testing.T) {
			args, tmp := ciArgs(t, script)
			start := time.Now()
			if e := run(t.Context(), args, &bytes.Buffer{}); e == nil {
				t.Fatal("bad check succeeded")
			}
			if time.Since(start) > 5*time.Second {
				t.Fatal("timeout did not bound check")
			}
			if _, e := os.Stat(filepath.Join(tmp, "bundle", "bundle.json")); !os.IsNotExist(e) {
				t.Fatal("failed run emitted bundle")
			}
		})
	}
	for _, kind := range []string{"program", "config", "material", "input", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			args, tmp := ciArgs(t, "exit 0")
			switch kind {
			case "program":
				write(t, filepath.Join(tmp, "check.sh"), []byte("changed"))
			case "config":
				args[11] = strings.Repeat("0", 64)
			case "material":
				args[7] = strings.Repeat("0", 64)
			case "input":
				write(t, filepath.Join(tmp, "inputs", "source-closure"), []byte("changed"))
			case "symlink":
				os.Remove(filepath.Join(tmp, "artifacts", "upside-linux-arm64"))
				os.Symlink("/etc/passwd", filepath.Join(tmp, "artifacts", "upside-linux-arm64"))
			}
			if e := run(t.Context(), args, &bytes.Buffer{}); e == nil {
				t.Fatal("unapproved inputs executed")
			}
			if _, e := os.Stat(filepath.Join(tmp, "bundle")); !os.IsNotExist(e) {
				t.Fatal("invalid input produced output")
			}
		})
	}
}
