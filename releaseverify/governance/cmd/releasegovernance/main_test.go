package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func inputs(t *testing.T) ([]string, time.Time) {
	t.Helper()
	dir := "../../testdata/consensus-status"
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var anchor cp.Block
	if err := json.Unmarshal(read("anchor.json"), &anchor); err != nil {
		t.Fatal(err)
	}
	raw, err := rv.Canonical(anchor)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "anchor.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var final struct {
		ObservedAt time.Time `json:"observed_at"`
	}
	if err := json.Unmarshal(read("install-upgrade.json"), &final); err != nil {
		t.Fatal(err)
	}
	args := []string{"verify-proof", "--bootstrap", filepath.Join(dir, "installer-bootstrap.json"), "--bootstrap-sha256", rv.Digest(read("installer-bootstrap.json")), "--root", filepath.Join(dir, "1.root.json"), "--anchor", path, "--chain", "upside_61879-1", "--channel", "main", "--manifest", filepath.Join(dir, "manifest.json"), "--admission", filepath.Join(dir, "admission.json"), "--proof", filepath.Join(dir, "governance-proof.json"), "--digest", rv.Digest(read("manifest.json")), "--action", "software-upgrade", "--sequence", "1", "--previous", "genesis"}
	// A separately pinned current-format test enrollment around recorded public
	// chain data; this is not a claim that the archived enrollment was version 2.
	var bootstrap rv.Bootstrap
	if err := json.Unmarshal(read("installer-bootstrap.json"), &bootstrap); err != nil {
		t.Fatal(err)
	}
	bootstrap.Schema, bootstrap.Deployment = rv.BootstrapSchema, "localnet"
	current, err := rv.Canonical(bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	currentPath := filepath.Join(t.TempDir(), "bootstrap-v2.json")
	if err := os.WriteFile(currentPath, current, 0600); err != nil {
		t.Fatal(err)
	}
	args[2], args[4] = currentPath, rv.Digest(current)
	return args, final.ObservedAt
}
func TestReviewCommands(t *testing.T) {
	args, now := inputs(t)
	var out bytes.Buffer
	if err := run(args, &out, now); err == nil || !strings.Contains(err.Error(), "current policy registry proof required") || out.Len() != 0 {
		t.Fatalf("legacy proof accepted by current verifier: %v %s", err, out.String())
	}
	args = args[:13]
	args[0] = "review-bootstrap"
	out.Reset()
	if err := run(args, &out, now); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "bootstrap-verified-not-enrolled") {
		t.Fatal(out.String())
	}
	if !strings.Contains(out.String(), "pinned-bootstrap-policy") || !strings.Contains(out.String(), "evaluated_policy_sha256") {
		t.Fatal("bootstrap review hides evaluated authority", out.String())
	}
}
func TestRejectsWrongSelectionAndOverrides(t *testing.T) {
	for _, flag := range []string{"--bootstrap-sha256", "--chain", "--channel", "--digest", "--action", "--sequence", "--previous", "--now", "--allow-expired", "--passed", "--install"} {
		t.Run(flag, func(t *testing.T) {
			args, now := inputs(t)
			found := false
			for i := range args {
				if args[i] == flag {
					args[i+1] = "wrong"
					found = true
					break
				}
			}
			if !found {
				args = append(args, flag, "true")
			}
			var out bytes.Buffer
			if err := run(args, &out, now); err == nil || out.Len() != 0 {
				t.Fatalf("accepted override or emitted success: %v %s", err, out.String())
			}
		})
	}
	args, now := inputs(t)
	if err := run(args, &bytes.Buffer{}, now.Add(24*time.Hour)); err == nil {
		t.Fatal("expired evidence accepted")
	}
	args[0] = "review-bootstrap"
	if err := run(args, &bytes.Buffer{}, now); err == nil {
		t.Fatal("bootstrap review accepted proposal flags")
	}
}
