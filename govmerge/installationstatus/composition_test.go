package installationstatus

import (
	"context"
	rs "github.com/Upside-Foundation/release-tools/releasestatus"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestObserveComposedInstallation(t *testing.T) {
	c, _, _ := fixture(t, []byte("old daemon"))
	raw, e := os.ReadFile(filepath.Join(c.InstallationDirectory, "installation.json"))
	if e != nil {
		t.Fatal(e)
	}
	var receipt rs.Installation
	if e = rs.Decode(raw, &receipt); e != nil {
		t.Fatal(e)
	}
	baseline := receipt.Artifacts[0].Component.ManifestSHA256
	c.ManifestSHA256 = strings.Repeat("b", 64)
	cli := []byte("new CLI")
	if e = os.WriteFile(filepath.Join(c.InstallationDirectory, "files", "cli"), cli, 0500); e != nil {
		t.Fatal(e)
	}
	receipt.Schema = rs.ComposedInstallationSchema
	receipt.Artifacts = append([]rs.InstalledArtifact{{Component: rs.Component{Name: "cli", ManifestSHA256: c.ManifestSHA256, ArtifactSHA256: rv.Digest(cli)}, Path: "files/cli", Length: int64(len(cli))}}, receipt.Artifacts...)
	receipt.Composition = &rs.InstallationComposition{CatalogSHA256: strings.Repeat("c", 64), CLIManifestSHA256: c.ManifestSHA256, BaselineManifestSHA256: baseline, BaselineReceiptSHA256: c.ReceiptSHA256}
	raw, _ = rs.Canonical(receipt)
	c.ReceiptSHA256 = rv.Digest(raw)
	if e = os.WriteFile(filepath.Join(c.InstallationDirectory, "installation.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	raw, _ = rv.Canonical(c)
	pin := rv.Digest(raw)
	report, e := Observe(context.Background(), raw, pin, nil)
	if e != nil || report.Installation != "verified bytes" || report.Composition == nil {
		t.Fatal(report, e)
	}
	if e = CheckReport(report, pin, c.ManifestSHA256, c.Scope, time.Now(), time.Minute); e != nil {
		t.Fatal(e)
	}
	report.Composition.BaselineManifestSHA256 = strings.Repeat("d", 64)
	if e = CheckReport(report, pin, c.ManifestSHA256, c.Scope, time.Now(), time.Minute); e == nil {
		t.Fatal("changed baseline observation accepted")
	}
}
