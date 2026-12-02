package releaseverify

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// Optional integration with the real reviewed CLI. It uses throwaway signing
// keys and a test-only governance adapter; it does not claim independent builders
// or finalized Cosmos governance, and never executes the downloaded binary.
func TestRealCLICandidate(t *testing.T) {
	dir := os.Getenv("RELEASE_PILOT_DIR")
	if dir == "" {
		t.Skip("set RELEASE_PILOT_DIR to build_cli_pilot.py output")
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	reportBytes := read("build-report.json")
	var report struct {
		CLIRepository string `json:"cli_repository"`
		CLICommit     string `json:"cli_commit"`
		Independent   bool   `json:"independent_administration"`
		RecipeSHA     string `json:"recipe_sha256"`
		SourceSHA     string `json:"source_archive_sha256"`
		Builds        []struct {
			CLISHA           string `json:"cli_sha256"`
			DependencySHA    string `json:"dependency_sha256"`
			DependencyCommit string `json:"dependency_commit"`
			ModuleSHA        string `json:"module_graph_sha256"`
			ModSHA           string `json:"go_mod_sha256"`
			SumSHA           string `json:"go_sum_sha256"`
			CompilerSHA      string `json:"compiler_sha256"`
			LinkerSHA        string `json:"linker_sha256"`
		} `json:"builds"`
	}
	if err := json.Unmarshal(reportBytes, &report); err != nil {
		t.Fatal(err)
	}
	if report.Independent || len(report.Builds) != 2 || report.Builds[0] != report.Builds[1] {
		t.Fatal("unexpected local experiment report")
	}
	b := report.Builds[0]
	f := newFixture(t)
	f.m.Channel = "main"
	f.req.Channel = "main"
	f.m.Sources = []Source{{"btcutil", "cosmos/btcutil", b.DependencyCommit}, {"cli", report.CLIRepository, report.CLICommit}}
	f.p.Components = []ComponentRule{{Component: "btcutil", Repository: "cosmos/btcutil", Network: false}, {Component: "cli", Repository: report.CLIRepository, Network: false}}
	f.m.PolicySHA256 = Digest(canonical(t, f.p))
	f.m.Inputs = []Input{{"build-recipe", report.RecipeSHA}, {"compiler", b.CompilerSHA}, {"dependency-closure", b.ModuleSHA}, {"go-mod", b.ModSHA}, {"go-sum", b.SumSHA}, {"linker", b.LinkerSHA}, {"source-archive", report.SourceSHA}}
	f.m.ReadinessSHA256 = Digest(reportBytes)
	f.files = map[string][]byte{"upside-linux-amd64": read("builder-a/upside-linux-amd64"), "btcutil-v1.0.5.zip": read("builder-a/btcutil-v1.0.5.zip")}
	if Digest(f.files["upside-linux-amd64"]) != b.CLISHA || Digest(read("builder-b/upside-linux-amd64")) != b.CLISHA || Digest(f.files["btcutil-v1.0.5.zip"]) != b.DependencySHA || Digest(read("builder-b/btcutil-v1.0.5.zip")) != b.DependencySHA {
		t.Fatal("local build bytes do not match report")
	}
	f.m.Artifacts = nil
	for name, data := range f.files {
		component, platform := "cli", "linux-amd64"
		if name == "btcutil-v1.0.5.zip" {
			component, platform = "btcutil", "source"
		}
		f.m.Artifacts = append(f.m.Artifacts, Artifact{name, component, platform, int64(len(data)), Digest(data)})
	}
	sort.Slice(f.m.Artifacts, func(i, j int) bool { return f.m.Artifacts[i].Name < f.m.Artifacts[j].Name })
	f.resign(t)
	r := newTUF(t, f)
	client, err := r.open(t, filepath.Join(t.TempDir(), "cache"))
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes := canonical(t, f.m)
	digest := Digest(manifestBytes)
	if _, files, err := client.FetchRelease(context.Background(), digest, f.p, f.req, nil); err == nil || files != nil {
		t.Fatal("main candidate accepted without authenticated governance adapter")
	}
	_, verified, err := client.FetchRelease(context.Background(), digest, f.p, f.req, f.governance(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyArtifacts(f.m, verified); err != nil {
		t.Fatal(err)
	}
	// Persist public test evidence only; all private keys stay in test memory.
	for name, data := range map[string][]byte{"pilot.manifest.json": manifestBytes, "pilot.policy.json": canonical(t, f.p), "pilot.evidence.json": canonical(t, f.e), "pilot.root.json": r.rootBytes} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	result := map[string]any{"manifest_sha256": digest, "verified_artifacts": len(verified), "local_reproducibility": true, "tuf_verification": true, "real_governance_verified": false, "independent_administration": false, "installed_or_executed": false, "production_authorized": false}
	if err := os.WriteFile(filepath.Join(dir, "verification-report.json"), canonical(t, result), 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("verified real CLI + dependency: manifest=%s cli=%s (test governance only; not installed)", digest, b.CLISHA)
}
