//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rs "github.com/Upside-Foundation/release-tools/releasestatus"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// This is a real executable CI gate, with disposable policy identities and
// declared source commits. It does not attest builder provenance or authorize
// release. Judge/CAPE/WASM runtime coverage must use additional adapters.
func TestRealEcosystemGateBeforeCandidate(t *testing.T) {
	checker, node, cli := os.Getenv("ECOSYSTEM_CHECK_BINARY"), os.Getenv("UPSIDE_TEST_BINARY"), os.Getenv("UPSIDE_TEST_CLI")
	cliLock, networkLock := os.Getenv("ECOSYSTEM_CLI_LOCK"), os.Getenv("ECOSYSTEM_NETWORK_LOCK")
	if checker == "" || node == "" || cli == "" || cliLock == "" || networkLock == "" {
		t.Skip("explicit isolated ecosystem rehearsal")
	}
	for _, kind := range []string{"valid", "valid CLI-only", "missing CLI", "changed input", "full ecosystem unavailable", "baseline profile mismatch", "baseline substitution", "CLI-only network promotion"} {
		t.Run(kind, func(t *testing.T) {
			baselineMode := kind == "valid CLI-only" || strings.HasPrefix(kind, "baseline ") || kind == "CLI-only network promotion"
			if baselineMode && (os.Getenv("ECOSYSTEM_BASELINE_PACKAGE") == "" || os.Getenv("ECOSYSTEM_BASELINE_RECEIPT") == "") {
				t.Skip("explicit verified-installation baseline required")
			}
			tmp := t.TempDir()
			for _, d := range []string{"artifacts", "inputs"} {
				if e := os.Mkdir(filepath.Join(tmp, d), 0700); e != nil {
					t.Fatal(e)
				}
			}
			var old sub.Profile
			json.Unmarshal(read(t, "../../testdata/candidate/software-upgrade/profile.json"), &old)
			bootstrap, e := rp.ParseBootstrap(old.Bootstrap)
			if e != nil {
				t.Fatal(e)
			}
			policy, e := rp.ParsePolicy(old.Policy)
			if e != nil {
				t.Fatal(e)
			}
			policy.Components = []rp.ComponentRule{{Component: "cli", Repository: "Upside-Foundation/cli"}, {Component: "network", Repository: "Upside-Foundation/upside-network", Network: true}}
			bootstrap.Channel = "dev"
			bootstrap.Policy = canon(t, policy)
			check := sub.Check{Name: "cli-node-compatibility", Version: "2"}
			profile := canon(t, sub.PrereleaseProfile{Schema: sub.PrereleaseProfileSchema, Bootstrap: canon(t, bootstrap), Policy: bootstrap.Policy, Checks: []sub.Check{check}})
			write(t, filepath.Join(tmp, "profile.json"), profile)
			scope := "network-cli"
			if kind == "full ecosystem unavailable" {
				scope = "full-ecosystem"
			}
			catalog := []byte(`{"schema":"upside-ecosystem-catalog/1","scope":"` + scope + `","components":[{"name":"cli","repository":"Upside-Foundation/cli","requires":["network"],"inputs":["cli-go-sum"]},{"name":"network","repository":"Upside-Foundation/upside-network","requires":[],"inputs":["network-go-sum"]}]}`)
			inputs := map[string][]byte{"ecosystem-catalog": catalog, "cli-go-sum": read(t, cliLock), "network-go-sum": read(t, networkLock)}
			material := sub.CIMaterial{Schema: "upside-ci-material/1", ProfileSHA256: rv.Digest(profile), Action: "software-upgrade", Sources: []rv.Source{}, Inputs: []rv.Input{}, Artifacts: []rv.Artifact{}}
			if baselineMode {
				material.Action = "component-release"
				var pkg sub.PrereleasePackage
				if e = json.Unmarshal(read(t, os.Getenv("ECOSYSTEM_BASELINE_PACKAGE")), &pkg); e != nil {
					t.Fatal(e)
				}
				manifest, err := rv.ParseManifest(pkg.Manifest)
				if err != nil {
					t.Fatal(err)
				}
				receiptBytes := read(t, os.Getenv("ECOSYSTEM_BASELINE_RECEIPT"))
				var receipt rs.Installation
				if e = rs.Decode(receiptBytes, &receipt); e != nil {
					t.Fatal(e)
				}
				var baselineSource rv.Source
				var baselineArtifact rv.Artifact
				for _, s := range manifest.Sources {
					if s.Component == "network" {
						baselineSource = s
					}
				}
				for _, a := range manifest.Artifacts {
					if a.Component == "network" && a.Platform == "linux-"+runtime.GOARCH {
						baselineArtifact = a
					}
				}
				if baselineSource.Component == "" || baselineArtifact.Component == "" {
					t.Fatal("baseline has no selected network")
				}
				catalogProfile := rv.Digest(profile)
				if kind == "baseline profile mismatch" {
					catalogProfile = rv.Digest([]byte("other profile"))
				}
				catalog = canon(t, map[string]any{"schema": "upside-ecosystem-catalog/1", "scope": "cli-against-network", "components": []any{map[string]any{"name": "cli", "repository": "Upside-Foundation/cli", "requires": []string{"network"}, "inputs": []string{"cli-go-sum"}}}, "network_baseline": map[string]any{"candidate_profile_sha256": catalogProfile, "scope": receipt.Scope, "manifest_sha256": rv.Digest(pkg.Manifest), "receipt_sha256": rv.Digest(receiptBytes), "source": baselineSource, "artifact": baselineArtifact}})
				delete(inputs, "network-go-sum")
				inputs["ecosystem-catalog"] = catalog
				inputs["network-baseline-manifest"] = pkg.Manifest
				inputs["network-baseline-receipt"] = receiptBytes
				baselineBinary := os.Getenv("ECOSYSTEM_BASELINE_BINARY")
				if baselineBinary == "" {
					baselineBinary = node
				}
				inputs["network-baseline-binary"] = read(t, baselineBinary)
				if kind == "baseline substitution" {
					inputs["network-baseline-binary"] = []byte("substituted executable")
				}
			}
			files := map[string][]byte{}
			for _, component := range []string{"cli", "network"} {
				if baselineMode && component == "network" && kind != "CLI-only network promotion" {
					continue
				}
				if component == "cli" && kind == "missing CLI" {
					continue
				}
				path, repo := cli, "Upside-Foundation/cli"
				if component == "network" {
					path, repo = node, "Upside-Foundation/upside-network"
				}
				b := read(t, path)
				name := component + "-linux-" + runtime.GOARCH
				files[name] = b
				write(t, filepath.Join(tmp, "artifacts", name), b)
				material.Sources = append(material.Sources, rv.Source{Component: component, Repository: repo, Commit: strings.Repeat("a", 40)})
				material.Artifacts = append(material.Artifacts, rv.Artifact{Name: name, Component: component, Platform: "linux-" + runtime.GOARCH, Length: int64(len(b)), SHA256: rv.Digest(b)})
			}
			for name, b := range inputs {
				write(t, filepath.Join(tmp, "inputs", name), b)
				material.Inputs = append(material.Inputs, rv.Input{Name: name, SHA256: rv.Digest(b)})
			}
			sort.Slice(material.Inputs, func(i, j int) bool { return material.Inputs[i].Name < material.Inputs[j].Name })
			mat := canon(t, material)
			write(t, filepath.Join(tmp, "material.json"), mat)
			config := canon(t, sub.CIConfig{Schema: "upside-ci-config/1", ProfileSHA256: rv.Digest(profile), Recipes: []sub.CIRecipe{{Check: check, Program: checker, ProgramSHA256: rv.Digest(read(t, checker)), Arguments: []string{"--catalog-sha256", rv.Digest(catalog), "--rpc-contract"}, TimeoutSeconds: 240}}})
			write(t, filepath.Join(tmp, "config.json"), config)
			if kind == "changed input" {
				write(t, filepath.Join(tmp, "inputs", "cli-go-sum"), []byte("tampered"))
			}
			args := []string{"--profile", filepath.Join(tmp, "profile.json"), "--profile-sha256", rv.Digest(profile), "--material", filepath.Join(tmp, "material.json"), "--material-sha256", rv.Digest(mat), "--config", filepath.Join(tmp, "config.json"), "--config-sha256", rv.Digest(config), "--artifacts", filepath.Join(tmp, "artifacts"), "--inputs", filepath.Join(tmp, "inputs"), "--out", filepath.Join(tmp, "bundle")}
			var out bytes.Buffer
			e = run(t.Context(), args, &out)
			if kind != "valid" && kind != "valid CLI-only" {
				if e == nil {
					t.Fatal("incomplete ecosystem passed")
				}
				if _, e = os.Stat(filepath.Join(tmp, "bundle", "bundle.json")); !os.IsNotExist(e) {
					t.Fatal("failed check emitted bundle")
				}
				t.Log(kind, "blocked")
				return
			}
			if e != nil {
				t.Fatal(e, out.String())
			}
			bundle := read(t, filepath.Join(tmp, "bundle", "bundle.json"))
			time.Sleep(time.Second)
			now := time.Now().UTC().Truncate(time.Second)
			plan, e := sub.CIPlan(profile, rv.Digest(profile), bundle, rv.Digest(bundle), rv.Digest(config), files, now)
			if e != nil {
				t.Fatal(e)
			}
			plan.Sequence = 1
			plan.Previous = "genesis"
			plan.Expires = now.Add(time.Hour).Format(time.RFC3339)
			plan.NotBefore = now.Format(time.RFC3339)
			plan.Authors = []string{policy.Maintainers[0].ID}
			candidate, e := sub.PrepareCandidate(profile, rv.Digest(profile), plan, files, now)
			if e != nil {
				t.Fatal(e)
			}
			review, e := sub.ReviewPreparedCandidate(profile, rv.Digest(profile), candidate, rv.Digest(candidate), files, nil, now)
			if e != nil || review.ReadyForPublication {
				t.Fatal("CI bypassed signatures", e, review)
			}
			if baselineMode {
				var prepared sub.Candidate
				var selected rv.Manifest
				if json.Unmarshal(candidate, &prepared) != nil || json.Unmarshal(prepared.Manifest, &selected) != nil || selected.Action != "component-release" || len(selected.Sources) != 1 || selected.Sources[0].Component != "cli" || len(selected.Artifacts) != 1 || selected.Artifacts[0].Component != "cli" || prepared.Transaction != (sub.CandidateTransaction{}) {
					t.Fatal("baseline became a network release or transaction")
				}
			}
			if dest := os.Getenv("ECOSYSTEM_CAPTURE_DIR"); dest != "" {
				dest = filepath.Join(dest, strings.ReplaceAll(kind, " ", "-"))
				if e = os.MkdirAll(dest, 0700); e != nil {
					t.Fatal(e)
				}
				for name, b := range map[string][]byte{"bundle.json": bundle, "candidate.json": candidate, "profile.json": profile, "material.json": mat, "config.json": config, "catalog.json": catalog} {
					write(t, filepath.Join(dest, name), b)
				}
				entries, e := os.ReadDir(filepath.Join(tmp, "bundle"))
				if e != nil {
					t.Fatal(e)
				}
				for _, v := range entries {
					if strings.HasPrefix(v.Name(), "check-") && !v.IsDir() {
						write(t, filepath.Join(dest, v.Name()), read(t, filepath.Join(tmp, "bundle", v.Name())))
					}
				}
			}
			t.Log("real node codec, CLI RPC and transactions, exact inputs and required source set passed; candidate still requires approvals")
		})
	}
}
