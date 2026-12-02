package releasestatus

import (
	"path"
	"strings"
)

const InstallationSchema = "upside-verified-installation/1"

// ArtifactInstallationSchema records a verified subset such as a CLI-only
// release. It cannot enroll the combined CLI/daemon transaction status gate.
const ArtifactInstallationSchema = "upside-verified-artifacts/1"

// ComposedInstallationSchema reuses an already installed node with a newly
// verified CLI. The approved compatibility input identifies the exact baseline.
const ComposedInstallationSchema = "upside-composed-installation/1"

type InstallationComposition struct {
	CatalogSHA256          string `json:"catalog_sha256"`
	CLIManifestSHA256      string `json:"cli_manifest_sha256"`
	BaselineManifestSHA256 string `json:"baseline_manifest_sha256"`
	BaselineReceiptSHA256  string `json:"baseline_receipt_sha256"`
}

// Installation is an exact receipt produced by the verified installer. Its
// SHA256 must be authenticated independently of the distribution server. This
// package validates the receipt; it does not grant release/install authority.
type Installation struct {
	Schema      string                   `json:"schema"`
	Scope       Scope                    `json:"scope"`
	Artifacts   []InstalledArtifact      `json:"artifacts"`
	Composition *InstallationComposition `json:"composition,omitempty"`
}
type InstalledArtifact struct {
	Component Component `json:"component"`
	Path      string    `json:"path"`
	Length    int64     `json:"length"`
}

func (i Installation) Validate() error {
	return i.validate(true)
}

func (i Installation) ValidateArtifacts() error { return i.validate(false) }

func (i Installation) validate(combined bool) error {
	want, minimum := ArtifactInstallationSchema, 1
	if combined {
		want, minimum = InstallationSchema, 2
	}
	if combined && i.Schema == ComposedInstallationSchema {
		want = ComposedInstallationSchema
		c := i.Composition
		if c == nil || len(i.Artifacts) != 2 || !digest.MatchString(c.CatalogSHA256) || !digest.MatchString(c.CLIManifestSHA256) || !digest.MatchString(c.BaselineManifestSHA256) || !digest.MatchString(c.BaselineReceiptSHA256) || c.CLIManifestSHA256 == c.BaselineManifestSHA256 {
			return ErrInvalid
		}
	} else if i.Composition != nil {
		return ErrInvalid
	}
	if i.Schema != want || !ValidScope(i.Scope) || len(i.Artifacts) < minimum || len(i.Artifacts) > 128 {
		return ErrInvalid
	}
	previous := ""
	paths := map[string]bool{}
	required := map[string]bool{"cli": false, "daemon": false}
	for _, a := range i.Artifacts {
		if !ValidComponent(a.Component) || a.Component.Name <= previous || a.Length <= 0 || a.Length > 512<<20 || a.Path == "" || len(a.Path) > 512 || path.Clean(a.Path) != a.Path || path.IsAbs(a.Path) || strings.ContainsAny(a.Path, "\\\x00") || paths[a.Path] {
			return ErrInvalid
		}
		for _, part := range strings.Split(a.Path, "/") {
			if part == "." || part == ".." || !name.MatchString(part) {
				return ErrInvalid
			}
		}
		paths[a.Path] = true
		previous = a.Component.Name
		if _, ok := required[a.Component.Name]; ok {
			required[a.Component.Name] = true
		}
		if c := i.Composition; c != nil {
			if a.Component.Name == "cli" && a.Component.ManifestSHA256 != c.CLIManifestSHA256 || a.Component.Name == "daemon" && a.Component.ManifestSHA256 != c.BaselineManifestSHA256 {
				return ErrInvalid
			}
		}
	}
	if combined && (!required["cli"] || !required["daemon"]) {
		return ErrInvalid
	}
	return nil
}
func ParseInstallation(data []byte, pin string) (Installation, error) {
	var i Installation
	if !digest.MatchString(pin) || Digest(data) != pin || Decode(data, &i) != nil || i.Validate() != nil {
		return i, ErrInvalid
	}
	return i, nil
}
