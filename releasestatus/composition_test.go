package releasestatus

import (
	"strings"
	"testing"
)

func TestComposedReceiptRetainsBothManifestIdentities(t *testing.T) {
	for _, kind := range []string{"valid", "missing provenance", "plain schema", "artifact schema", "wrong CLI", "wrong node", "empty baseline pin", "same manifest", "extra component"} {
		t.Run(kind, func(t *testing.T) {
			i := testInstallation()
			i.Schema = ComposedInstallationSchema
			i.Artifacts[1].Component.ManifestSHA256 = strings.Repeat("d", 64)
			i.Composition = &InstallationComposition{CatalogSHA256: strings.Repeat("e", 64), CLIManifestSHA256: i.Artifacts[0].Component.ManifestSHA256, BaselineManifestSHA256: i.Artifacts[1].Component.ManifestSHA256, BaselineReceiptSHA256: strings.Repeat("f", 64)}
			switch kind {
			case "missing provenance":
				i.Composition = nil
			case "plain schema":
				i.Schema = InstallationSchema
			case "artifact schema":
				i.Schema = ArtifactInstallationSchema
			case "wrong CLI":
				i.Composition.CLIManifestSHA256 = strings.Repeat("c", 64)
			case "wrong node":
				i.Composition.BaselineManifestSHA256 = strings.Repeat("c", 64)
			case "empty baseline pin":
				i.Composition.BaselineReceiptSHA256 = ""
			case "same manifest":
				i.Composition.BaselineManifestSHA256 = i.Composition.CLIManifestSHA256
				i.Artifacts[1].Component.ManifestSHA256 = i.Composition.CLIManifestSHA256
			case "extra component":
				i.Artifacts = append(i.Artifacts, InstalledArtifact{Component: Component{Name: "library", ManifestSHA256: strings.Repeat("a", 64), ArtifactSHA256: strings.Repeat("b", 64)}, Path: "library", Length: 1})
			}
			raw, _ := Canonical(i)
			_, err := ParseInstallation(raw, Digest(raw))
			if (err == nil) != (kind == "valid") {
				t.Fatal(kind, err)
			}
		})
	}
}
