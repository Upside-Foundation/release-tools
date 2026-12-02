package main

import (
	obs "github.com/Upside-Foundation/release-tools/govmerge/installationstatus"
	rs "github.com/Upside-Foundation/release-tools/releasestatus"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"strings"
	"testing"
)

func TestStatusCompositionRequiresApprovedBaseline(t *testing.T) {
	for _, mode := range []string{"valid", "catalog", "receipt", "manifest", "binary", "missing-input", "extra-artifact", "promotes-network", "software-upgrade", "missing-composition"} {
		t.Run(mode, func(t *testing.T) {
			pin := strings.Repeat("a", 64)
			c := rs.InstallationComposition{CatalogSHA256: strings.Repeat("b", 64), CLIManifestSHA256: pin, BaselineManifestSHA256: strings.Repeat("c", 64), BaselineReceiptSHA256: strings.Repeat("d", 64)}
			m := rv.Manifest{Action: "component-release", Sources: []rv.Source{{Component: "cli"}}, Artifacts: []rv.Artifact{{Name: "cli", Component: "cli", SHA256: strings.Repeat("e", 64), Length: 12}}, Inputs: []rv.Input{{Name: "ecosystem-catalog", SHA256: c.CatalogSHA256}, {Name: "network-baseline-receipt", SHA256: c.BaselineReceiptSHA256}, {Name: "network-baseline-manifest", SHA256: c.BaselineManifestSHA256}, {Name: "network-baseline-binary", SHA256: strings.Repeat("f", 64)}}}
			r := obs.Report{Composition: &c, Artifacts: []rs.InstalledArtifact{{Component: rs.Component{Name: "cli", ManifestSHA256: pin, ArtifactSHA256: m.Artifacts[0].SHA256}, Path: "files/cli", Length: 12}, {Component: rs.Component{Name: "daemon", ManifestSHA256: c.BaselineManifestSHA256, ArtifactSHA256: strings.Repeat("f", 64)}, Path: "files/prior-node", Length: 24}}}
			switch mode {
			case "catalog":
				c.CatalogSHA256 = strings.Repeat("1", 64)
			case "receipt":
				c.BaselineReceiptSHA256 = strings.Repeat("1", 64)
			case "manifest":
				c.BaselineManifestSHA256 = strings.Repeat("1", 64)
			case "binary":
				r.Artifacts[1].Component.ArtifactSHA256 = strings.Repeat("1", 64)
			case "missing-input":
				m.Inputs = m.Inputs[:3]
			case "extra-artifact":
				r.Artifacts = append(r.Artifacts, r.Artifacts[0])
			case "promotes-network":
				m.Sources = append(m.Sources, rv.Source{Component: "network"})
			case "software-upgrade":
				m.Action = "software-upgrade"
			case "missing-composition":
				r.Composition = nil
			}
			err := observedCandidateArtifacts(m, pin, r)
			if (err == nil) != (mode == "valid") {
				t.Fatal(mode, err)
			}
		})
	}
}
