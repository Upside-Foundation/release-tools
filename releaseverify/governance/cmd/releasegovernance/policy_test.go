package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
)

func policyInputs(t *testing.T) ([]string, rp.Change, time.Time) {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/policy-adoption/policy-scenario.json")
	if err != nil {
		t.Fatal(err)
	}
	var scenario struct {
		Bootstrap []byte `json:"bootstrap"`
		Cases     []struct {
			Change []byte `json:"change"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &scenario); err != nil {
		t.Fatal(err)
	}
	var c rp.Change
	if err := json.Unmarshal(scenario.Cases[0].Change, &c); err != nil {
		t.Fatal(err)
	}
	current, err := rp.Initial(scenario.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := rp.ParseBootstrap(scenario.Bootstrap)
	body, _ := rp.Canonical(c.Body)
	dir := t.TempDir()
	for name, data := range map[string][]byte{"bootstrap.json": scenario.Bootstrap, "history.json": []byte("[]\n"), "body.json": body} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	now, _ := time.Parse(time.RFC3339Nano, c.Body.NotBefore)
	return []string{"review-policy", "--bootstrap", filepath.Join(dir, "bootstrap.json"), "--bootstrap-sha256", rp.Digest(scenario.Bootstrap), "--history", filepath.Join(dir, "history.json"), "--current-record-sha256", rp.Digest(current), "--body", filepath.Join(dir, "body.json"), "--body-sha256", rp.Digest(body), "--chain", b.ChainID, "--deployment", b.Deployment}, c, now.Add(time.Second)
}

func TestPolicyReviewAssemblyCommands(t *testing.T) {
	args, change, now := policyInputs(t)
	var out bytes.Buffer
	if err := run(args, &out, now); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Status string    `json:"status"`
		Pin    string    `json:"review_sha256"`
		Review rp.Review `json:"review"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	raw, _ := rp.Canonical(result.Review)
	if result.Pin != rp.Digest(raw) || result.Status != "policy-signing-review-not-governance-authorization" {
		t.Fatal("wrong review")
	}
	sigs, _ := rp.Canonical(change.Signatures)
	path := filepath.Join(t.TempDir(), "signatures.json")
	if err := os.WriteFile(path, sigs, 0600); err != nil {
		t.Fatal(err)
	}
	args[0] = "assemble-policy"
	args = append(args, "--review-sha256", result.Pin, "--signatures", path)
	out.Reset()
	if err := run(args, &out, now); err != nil {
		t.Fatal(err)
	}
	want, _ := rp.Canonical(change)
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatal("changed approval bytes")
	}
	for _, extra := range [][]string{{"--review-sha256", result.Pin}, {"--private-key", "not-read"}, {"--passed", "true"}, {"--now", "2026-10-30"}} {
		out.Reset()
		if err := run(append(append([]string(nil), args...), extra...), &out, now); err == nil || out.Len() != 0 {
			t.Fatal("override accepted", extra)
		}
	}
}

func TestPolicyReviewRejectsUntrustedInputs(t *testing.T) {
	for _, flag := range []string{"--bootstrap-sha256", "--current-record-sha256", "--body-sha256", "--chain", "--deployment"} {
		t.Run(flag, func(t *testing.T) {
			args, _, now := policyInputs(t)
			for i := range args {
				if args[i] == flag {
					args[i+1] = "wrong"
				}
			}
			var out bytes.Buffer
			if err := run(args, &out, now); err == nil || out.Len() != 0 {
				t.Fatal("wrong selection accepted")
			}
		})
	}
	args, _, now := policyInputs(t)
	var out bytes.Buffer
	if err := run(args, &out, now.Add(48*time.Hour)); err == nil || out.Len() != 0 {
		t.Fatal("expired approval window accepted")
	}
	for i := 1; i < len(args); i += 2 {
		out.Reset()
		missing := append(append([]string(nil), args[:i]...), args[i+2:]...)
		if err := run(missing, &out, now); err == nil || out.Len() != 0 {
			t.Fatal("missing required input accepted")
		}
	}
}
