package releaseverify

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	status "github.com/Upside-Foundation/release-tools/releasestatus"
)

func compositionFixture(t *testing.T) (*fixture, *Store, InstallRequest) {
	t.Helper()
	old := installationFixture(t)
	repo := newTUF(t, old)
	store, _, _ := newStoreFixture(t, old, repo)
	if e := updateFixture(t, store, old, repo, nil); e != nil {
		t.Fatal(e)
	}
	installed, e := store.Install(context.Background(), installRequest(t))
	if e != nil {
		t.Fatal(e)
	}
	store.Close()
	f := newFixture(t)
	req := installRequest(t)
	req.Baseline = &InstallBaseline{Directory: installed.Directory, ReceiptSHA256: installed.ReceiptSHA256, Manifest: canonical(t, old.m)}
	b := &compatibilityBaseline{CandidateProfileSHA256: strings.Repeat("a", 64), Scope: status.Scope{Deployment: req.Deployment, ChainID: f.m.ChainID, Channel: f.m.Channel}, ManifestSHA256: Digest(req.Baseline.Manifest), ReceiptSHA256: installed.ReceiptSHA256, Source: old.m.Sources[1], Artifact: old.m.Artifacts[1]}
	c := compatibilityCatalog{Schema: "upside-ecosystem-catalog/1", Scope: "cli-against-network", Components: []compatibilityComponent{{Name: "cli", Repository: f.m.Sources[0].Repository, Requires: []string{"network"}, Inputs: []string{"source-and-dependency-closure"}}}, NetworkBaseline: b}
	req.Baseline.Catalog = canonical(t, c)
	f.m.Inputs = append(f.m.Inputs, Input{"ecosystem-catalog", Digest(req.Baseline.Catalog)}, Input{"network-baseline-binary", b.Artifact.SHA256}, Input{"network-baseline-manifest", b.ManifestSHA256}, Input{"network-baseline-receipt", b.ReceiptSHA256})
	sort.Slice(f.m.Inputs, func(i, j int) bool { return f.m.Inputs[i].Name < f.m.Inputs[j].Name })
	f.resign(t)
	repo = newTUF(t, f)
	store, _, _ = newStoreFixture(t, f, repo)
	if e = updateFixture(t, store, f, repo, nil); e != nil {
		t.Fatal(e)
	}
	return f, store, req
}

func TestInstallComposition(t *testing.T) {
	f, s, req := compositionFixture(t)
	defer s.Close()
	before, _ := s.Status()
	got, e := s.Install(context.Background(), req)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(got.ReceiptPath)
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := status.ParseInstallation(raw, got.ReceiptSHA256)
	if e != nil {
		t.Fatal(e)
	}
	if receipt.Schema != status.ComposedInstallationSchema || receipt.Composition == nil || receipt.Composition.BaselineReceiptSHA256 != req.Baseline.ReceiptSHA256 || receipt.Artifacts[0].Component.ManifestSHA256 != Digest(canonical(t, f.m)) || receipt.Artifacts[1].Component.ManifestSHA256 != Digest(req.Baseline.Manifest) {
		t.Fatal("composition lost original authorization identities", receipt)
	}
	for _, a := range receipt.Artifacts {
		b, e := os.ReadFile(filepath.Join(got.Directory, a.Path))
		if e != nil || Digest(b) != a.Component.ArtifactSHA256 {
			t.Fatal("composition bytes differ", e)
		}
	}
	after, _ := s.Status()
	if before != after {
		t.Fatal("reuse changed release authority or sequence")
	}
	if _, e = s.Install(context.Background(), req); e == nil {
		t.Fatal("composition overwrote existing destination")
	}
	// Original node receipt remains usable and unchanged.
	raw, e = os.ReadFile(filepath.Join(req.Baseline.Directory, "installation.json"))
	if e != nil || Digest(raw) != req.Baseline.ReceiptSHA256 {
		t.Fatal("baseline modified", e)
	}
}

func TestCompositionRejectsChangedInputs(t *testing.T) {
	for _, name := range []string{"catalog bytes", "manifest bytes", "receipt pin", "receipt bytes", "daemon bytes", "missing daemon", "symlink daemon", "symlink files", "symlink directory", "public directory", "wrong deployment", "wrong platform", "relative path", "canceled", "retired policy"} {
		t.Run(name, func(t *testing.T) {
			_, s, req := compositionFixture(t)
			defer s.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			daemon := filepath.Join(req.Baseline.Directory, "files", "upsided-linux-amd64")
			switch name {
			case "catalog bytes":
				req.Baseline.Catalog = append(req.Baseline.Catalog, ' ')
			case "manifest bytes":
				req.Baseline.Manifest = append(req.Baseline.Manifest, ' ')
			case "receipt pin":
				req.Baseline.ReceiptSHA256 = strings.Repeat("0", 64)
			case "receipt bytes":
				os.Chmod(filepath.Join(req.Baseline.Directory, "installation.json"), 0600)
				os.WriteFile(filepath.Join(req.Baseline.Directory, "installation.json"), []byte("{}"), 0600)
			case "daemon bytes":
				os.Chmod(daemon, 0600)
				os.WriteFile(daemon, []byte("changed"), 0600)
			case "missing daemon":
				os.Remove(daemon)
			case "symlink daemon":
				os.Rename(daemon, daemon+".old")
				os.Symlink(daemon+".old", daemon)
			case "symlink files":
				os.Rename(filepath.Dir(daemon), filepath.Dir(daemon)+"-old")
				os.Symlink("files-old", filepath.Dir(daemon))
			case "symlink directory":
				os.Symlink(req.Baseline.Directory, req.Baseline.Directory+"-link")
				req.Baseline.Directory += "-link"
			case "public directory":
				os.Chmod(req.Baseline.Directory, 0755)
			case "wrong deployment":
				req.Deployment = "other"
			case "wrong platform":
				req.Platform = "linux-arm64"
			case "relative path":
				req.Baseline.Directory = "relative"
			case "canceled":
				cancel()
			case "retired policy":
				s.bootstrap.Policy.Components[0].Repository = "other/cli"
			}
			if _, e := s.Install(ctx, req); e == nil {
				t.Fatal("unsafe composition accepted")
			}
			if _, e := os.Stat(filepath.Join(req.Destination, "installation.json")); !os.IsNotExist(e) {
				t.Fatal("failed composition published receipt", e)
			}
		})
	}
}

func TestCompositionChecksApprovedCatalogSemantics(t *testing.T) {
	for _, name := range []string{"wrong scope", "wrong chain", "wrong source", "wrong artifact", "wrong baseline manifest", "wrong baseline receipt", "wrong platform", "wrong profile", "network promotion", "no dependency", "missing input", "duplicate input", "different CLI", "missing baseline", "duplicate field", "case alias", "unknown field", "wrong binary input", "non CLI source"} {
		t.Run(name, func(t *testing.T) {
			f, s, req := compositionFixture(t)
			defer s.Close()
			var c compatibilityCatalog
			if e := json.Unmarshal(req.Baseline.Catalog, &c); e != nil {
				t.Fatal(e)
			}
			switch name {
			case "wrong scope":
				c.Scope = "network-cli"
			case "wrong chain":
				c.NetworkBaseline.Scope.ChainID = "other"
			case "wrong source":
				c.NetworkBaseline.Source.Commit = strings.Repeat("f", 40)
			case "wrong artifact":
				c.NetworkBaseline.Artifact.SHA256 = strings.Repeat("f", 64)
			case "wrong baseline manifest":
				c.NetworkBaseline.ManifestSHA256 = strings.Repeat("f", 64)
			case "wrong baseline receipt":
				c.NetworkBaseline.ReceiptSHA256 = strings.Repeat("f", 64)
			case "wrong platform":
				c.NetworkBaseline.Artifact.Platform = "linux-arm64"
			case "wrong profile":
				c.NetworkBaseline.CandidateProfileSHA256 = ""
			case "network promotion":
				f.m.Action = "software-upgrade"
			case "no dependency":
				c.Components[0].Requires = []string{}
			case "missing input":
				c.Components[0].Inputs = []string{"not-bound"}
			case "duplicate input":
				c.Components[0].Inputs = append(c.Components[0].Inputs, c.Components[0].Inputs[0])
			case "different CLI":
				c.Components[0].Repository = "other/cli"
			case "missing baseline":
				c.NetworkBaseline = nil
			case "non CLI source":
				f.m.Sources[0].Component = "tool"
			}
			req.Baseline.Catalog = canonical(t, c)
			switch name {
			case "duplicate field":
				req.Baseline.Catalog = []byte(strings.Replace(string(req.Baseline.Catalog), `"scope":`, `"scope":"cli-against-network","scope":`, 1))
			case "case alias":
				req.Baseline.Catalog = []byte(strings.Replace(string(req.Baseline.Catalog), `"scope":`, `"Scope":`, 1))
			case "unknown field":
				req.Baseline.Catalog = []byte(strings.Replace(string(req.Baseline.Catalog), `"scope":`, `"extra":true,"scope":`, 1))
			}
			for j := range f.m.Inputs {
				if f.m.Inputs[j].Name == "ecosystem-catalog" {
					f.m.Inputs[j].SHA256 = Digest(req.Baseline.Catalog)
				}
				if name == "wrong binary input" && f.m.Inputs[j].Name == "network-baseline-binary" {
					f.m.Inputs[j].SHA256 = strings.Repeat("0", 64)
				}
			}
			// Test the planning boundary with an otherwise approved input set.
			receipt, selected, e := installationPlan(f.m, Digest(canonical(t, f.m)), req)
			if e == nil {
				var b *installationBaseline
				b, e = prepareInstallationBaseline(f.m, req, &receipt, &selected)
				if b != nil {
					b.root.Close()
				}
			}
			if e == nil {
				t.Fatal("invalid approved catalog interpreted as composition")
			}
		})
	}
}

func TestCompositionRechecksBeforeReceipt(t *testing.T) {
	_, s, req := compositionFixture(t)
	defer s.Close()
	s.afterStep = func(step string) {
		if step == "installation-files-saved" {
			path := filepath.Join(req.Baseline.Directory, "installation.json")
			os.Chmod(path, 0600)
			os.WriteFile(path, []byte("replaced"), 0600)
		}
	}
	if _, e := s.Install(context.Background(), req); e == nil {
		t.Fatal("receipt mutation during copy ignored")
	}
	if _, e := os.Stat(filepath.Join(req.Destination, "installation.json")); !os.IsNotExist(e) {
		t.Fatal("changed baseline published receipt", e)
	}
}

func TestCompositionCrashProcess(t *testing.T) {
	if os.Getenv("RELEASE_COMPOSITION_CRASH") != "1" {
		t.Skip("subprocess helper")
	}
	_, s, req := compositionFixture(t)
	// The parent chooses only a private new destination; all artifacts/keys are fixtures.
	req.Destination = os.Getenv("RELEASE_COMPOSITION_DEST")
	s.afterStep = func(step string) {
		if step == "installation-files-saved" {
			os.Exit(29)
		}
	}
	_, e := s.Install(context.Background(), req)
	t.Fatal("crash not reached", e)
}

func TestCompositionProcessCrash(t *testing.T) {
	req := installRequest(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestCompositionCrashProcess$")
	cmd.Env = append(os.Environ(), "RELEASE_COMPOSITION_CRASH=1", "RELEASE_COMPOSITION_DEST="+req.Destination)
	out, e := cmd.CombinedOutput()
	if exit, ok := e.(*exec.ExitError); !ok || exit.ExitCode() != 29 {
		t.Fatalf("expected crash: %v %s", e, out)
	}
	if _, e := os.Stat(filepath.Join(req.Destination, "installation.json")); !os.IsNotExist(e) {
		t.Fatal("crash published receipt", e)
	}
	_, s, next := compositionFixture(t)
	defer s.Close()
	next.Destination = req.Destination
	if _, e := s.Install(context.Background(), next); e == nil {
		t.Fatal("crash destination reused")
	}
	next.Destination = filepath.Join(filepath.Dir(req.Destination), "recovered")
	if _, e := s.Install(context.Background(), next); e != nil {
		t.Fatal("fresh destination recovery failed", e)
	}
}
