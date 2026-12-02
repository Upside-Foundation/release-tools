package releaseverify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	status "github.com/Upside-Foundation/release-tools/releasestatus"
)

// InstallBaseline reuses local verified bytes, never a downloaded executable.
// ReceiptSHA256 is independently provisioned from the earlier installer result.
// Catalog and Manifest must be exact inputs bound by the new approved release.
// Reuse does not authorize a chain upgrade or renew the old release; current
// status checks on both identities remain mandatory before sensitive CLI use.
type InstallBaseline struct {
	Directory     string
	ReceiptSHA256 string
	Catalog       []byte
	Manifest      []byte
}

type compatibilityCatalog struct {
	Schema          string                   `json:"schema"`
	Scope           string                   `json:"scope"`
	Components      []compatibilityComponent `json:"components"`
	NetworkBaseline *compatibilityBaseline   `json:"network_baseline,omitempty"`
}
type compatibilityComponent struct {
	Name       string   `json:"name"`
	Repository string   `json:"repository"`
	Requires   []string `json:"requires"`
	Inputs     []string `json:"inputs"`
}
type compatibilityBaseline struct {
	CandidateProfileSHA256 string       `json:"candidate_profile_sha256"`
	Scope                  status.Scope `json:"scope"`
	ManifestSHA256         string       `json:"manifest_sha256"`
	ReceiptSHA256          string       `json:"receipt_sha256"`
	Source                 Source       `json:"source"`
	Artifact               Artifact     `json:"artifact"`
}
type installationBaseline struct {
	root       *os.Root
	directory  string
	receiptPin string
	path       string
	artifact   Artifact
}

func privateInstallationRoot(path string) (*os.Root, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("baseline directory must be absolute and canonical")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, fmt.Errorf("baseline path redirected")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.IsDir() || before.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("baseline must be a private directory")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		root.Close()
		return nil, fmt.Errorf("baseline directory changed")
	}
	return root, nil
}

// Catalogs are hash-bound CI inputs, whose JSON key order is not prescribed.
// Reject duplicate keys, unknown fields and case aliases before interpreting one.
func decodeCompatibility(raw []byte, target any) error {
	if len(raw) == 0 || len(raw) > MaxDocument {
		return fmt.Errorf("compatibility catalog exceeds bounds")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > 16 {
			return fmt.Errorf("compatibility catalog nesting exceeds bounds")
		}
		token, err := d.Token()
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				key, err := d.Token()
				if err != nil {
					return err
				}
				k, ok := key.(string)
				if !ok || seen[k] {
					return fmt.Errorf("duplicate compatibility field")
				}
				seen[k] = true
				if err := value(depth + 1); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		case json.Delim('['):
			for d.More() {
				if err := value(depth + 1); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		}
		return nil
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("trailing compatibility document")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return err
	}
	var original, typed any
	if err := json.Unmarshal(raw, &original); err != nil {
		return err
	}
	encoded, err := json.Marshal(target)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(encoded, &typed); err != nil {
		return err
	}
	a, _ := json.Marshal(original)
	b, _ := json.Marshal(typed)
	if !bytes.Equal(a, b) {
		return fmt.Errorf("compatibility fields differ from schema")
	}
	return nil
}

func prepareInstallationBaseline(m Manifest, req InstallRequest, receipt *status.Installation, selected *[]Artifact) (_ *installationBaseline, err error) {
	in := req.Baseline
	if m.Action != "component-release" || len(m.Sources) != 1 || m.Sources[0].Component != "cli" || len(*selected) != 1 || (*selected)[0].Component != "cli" || !hashRE.MatchString(in.ReceiptSHA256) {
		return nil, fmt.Errorf("baseline composition requires a CLI-only component release and trusted receipt pin")
	}
	inputs := map[string]string{}
	for _, input := range m.Inputs {
		inputs[input.Name] = input.SHA256
	}
	if inputs["ecosystem-catalog"] != Digest(in.Catalog) || inputs["network-baseline-manifest"] != Digest(in.Manifest) || inputs["network-baseline-receipt"] != in.ReceiptSHA256 {
		return nil, fmt.Errorf("baseline was not bound by the approved release inputs")
	}
	var c compatibilityCatalog
	if err := decodeCompatibility(in.Catalog, &c); err != nil {
		return nil, err
	}
	b := c.NetworkBaseline
	if c.Schema != "upside-ecosystem-catalog/1" || c.Scope != "cli-against-network" || b == nil || len(c.Components) != 1 {
		return nil, fmt.Errorf("unsupported runtime composition catalog")
	}
	component := c.Components[0]
	if component.Name != "cli" || component.Repository != m.Sources[0].Repository || len(component.Requires) != 1 || component.Requires[0] != "network" || len(component.Inputs) == 0 {
		return nil, fmt.Errorf("catalog does not identify the CLI and its network baseline")
	}
	seen := map[string]bool{}
	for _, name := range component.Inputs {
		if seen[name] || inputs[name] == "" {
			return nil, fmt.Errorf("catalog input missing or duplicated")
		}
		seen[name] = true
	}
	if !hashRE.MatchString(b.CandidateProfileSHA256) || b.Scope != receipt.Scope || b.ManifestSHA256 != Digest(in.Manifest) || b.ReceiptSHA256 != in.ReceiptSHA256 || b.Source.Component != "network" || b.Artifact.Component != "network" || b.Artifact.Platform != req.Platform || b.Artifact.Length < 1 || b.Artifact.Length > MaxArtifact || inputs["network-baseline-binary"] != b.Artifact.SHA256 {
		return nil, fmt.Errorf("baseline identity, scope or platform mismatch")
	}
	old, err := ParseManifest(in.Manifest)
	if err != nil {
		return nil, err
	}
	if old.ChainID != m.ChainID || old.Channel != m.Channel {
		return nil, fmt.Errorf("baseline manifest scope mismatch")
	}
	sourceFound, artifactFound := false, false
	for _, source := range old.Sources {
		if source == b.Source {
			sourceFound = true
		}
	}
	for _, artifact := range old.Artifacts {
		if artifact == b.Artifact {
			artifactFound = true
		}
	}
	if !sourceFound || !artifactFound {
		return nil, fmt.Errorf("baseline source or artifact differs from its manifest")
	}
	root, err := privateInstallationRoot(in.Directory)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			root.Close()
		}
	}()
	raw, err := readRegular(root, "installation.json", status.MaxDocument)
	if err != nil || Digest(raw) != in.ReceiptSHA256 {
		return nil, fmt.Errorf("baseline receipt differs from trusted enrollment")
	}
	var installed status.Installation
	if err = status.Decode(raw, &installed); err != nil {
		return nil, err
	}
	err = installed.Validate()
	if installed.Schema == status.ArtifactInstallationSchema {
		err = installed.ValidateArtifacts()
	}
	if err != nil || installed.Scope != receipt.Scope {
		return nil, fmt.Errorf("baseline receipt shape or scope mismatch")
	}
	var daemon *status.InstalledArtifact
	for _, a := range installed.Artifacts {
		if a.Component.Name == "daemon" {
			copy := a
			daemon = &copy
		}
	}
	if daemon == nil || daemon.Component.ManifestSHA256 != b.ManifestSHA256 || daemon.Component.ArtifactSHA256 != b.Artifact.SHA256 || daemon.Length != b.Artifact.Length || daemon.Path != "files/"+b.Artifact.Name {
		return nil, fmt.Errorf("baseline receipt does not identify approved daemon")
	}
	baseline := &installationBaseline{root: root, directory: in.Directory, receiptPin: in.ReceiptSHA256, path: daemon.Path, artifact: b.Artifact}
	if err = baseline.recheck(); err != nil {
		return nil, err
	}
	if receipt.Artifacts[0].Path == daemon.Path || receipt.Artifacts[0].Length+daemon.Length > MaxRelease {
		return nil, fmt.Errorf("composition path collision or total size exceeds bound")
	}
	receipt.Schema = status.ComposedInstallationSchema
	receipt.Composition = &status.InstallationComposition{CatalogSHA256: Digest(in.Catalog), CLIManifestSHA256: receipt.Artifacts[0].Component.ManifestSHA256, BaselineManifestSHA256: b.ManifestSHA256, BaselineReceiptSHA256: b.ReceiptSHA256}
	receipt.Artifacts = append(receipt.Artifacts, *daemon)
	*selected = append(*selected, b.Artifact)
	if err = receipt.Validate(); err != nil {
		return nil, err
	}
	return baseline, nil
}

func (b *installationBaseline) recheck() error {
	current, err := privateInstallationRoot(b.directory)
	if err != nil {
		return err
	}
	defer current.Close()
	before, e1 := b.root.Stat(".")
	after, e2 := current.Stat(".")
	if e1 != nil || e2 != nil || !os.SameFile(before, after) {
		return fmt.Errorf("baseline directory replaced")
	}
	raw, err := readRegular(b.root, "installation.json", status.MaxDocument)
	if err != nil || Digest(raw) != b.receiptPin {
		return fmt.Errorf("baseline receipt changed")
	}
	// Reject an intermediate symlink, even when its target stays inside os.Root.
	path := filepath.Join(b.directory, filepath.FromSlash(b.path))
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || path != resolved {
		return fmt.Errorf("baseline executable path redirected")
	}
	raw, err = readRegular(b.root, b.path, b.artifact.Length)
	if err != nil || int64(len(raw)) != b.artifact.Length || Digest(raw) != b.artifact.SHA256 {
		return fmt.Errorf("baseline executable changed")
	}
	return nil
}
