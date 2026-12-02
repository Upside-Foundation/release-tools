package releaseverify

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	status "github.com/Upside-Foundation/release-tools/releasestatus"
)

// InstallRequest selects a platform from the store's active verified release.
// Deployment is an operator-provisioned identity, not a claim from a publisher.
// Destination must be new and its parent must be private, canonical and trusted.
type InstallRequest struct {
	Destination string
	Deployment  string
	Platform    string
	// Governance is selected by the trusted host application, never by release
	// data. Governed channels require it even after a successful Store.Update.
	// Use the governance monitor's guarded collector for live incident handling.
	Governance CheckpointVerifier
	// Baseline is optional and only valid for a CLI-only component release.
	// Its receipt pin must come from trusted local installer enrollment.
	Baseline *InstallBaseline
}

// InstalledRelease is returned only after files and receipt have been synced.
// The caller must carry ReceiptSHA256 through its trusted configuration path;
// obtaining the receipt and its hash from a download server establishes no trust.
type InstalledRelease struct {
	Directory     string `json:"directory"`
	ReceiptPath   string `json:"receipt_path"`
	ReceiptSHA256 string `json:"receipt_sha256"`
}

// Install copies all selected-platform artifacts from the active verified store.
// A combined CLI/daemon bundle receives the runtime enrollment receipt; a
// component-only installation receives a distinct artifact receipt.
// It never accepts caller-supplied manifests, artifact hashes or payload bytes,
// executes files, replaces an existing installation, or changes PATH/config.
// A receipt is published last. On failure the new directory may contain partial
// files; callers must not select it, retry over it, or infer success from files.
// Local operator compromise, concurrent writers outside this Store, and filesystem
// rollback remain outside the same trusted-local-state boundary as OpenStore.
func (s *Store) Install(ctx context.Context, req InstallRequest) (InstalledRelease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result InstalledRelease
	if err := s.usable(); err != nil {
		return result, err
	}
	if err := s.bootstrap.liveEnrollment(); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if s.state.Sequence == 0 {
		return result, fmt.Errorf("no verified active release")
	}
	if err := s.validateState(); err != nil {
		return result, err
	}
	m, err := ParseManifest(s.state.Manifest)
	if err != nil {
		return result, err
	}
	policy, err := s.activePolicy()
	if err != nil {
		return result, err
	}
	policyBytes, _ := Canonical(policy)
	if m.PolicySHA256 != Digest(policyBytes) {
		return result, fmt.Errorf("selected release uses a retired policy; select a release under current authority before installing")
	}
	receipt, selected, err := installationPlan(m, s.state.ManifestSHA256, req)
	if err != nil {
		return result, err
	}
	var baseline *installationBaseline
	if req.Baseline != nil {
		baseline, err = prepareInstallationBaseline(m, req, &receipt, &selected)
		if err != nil {
			return result, err
		}
		defer baseline.root.Close()
	}
	data, err := status.Canonical(receipt)
	if err != nil || len(data) > status.MaxDocument {
		return result, fmt.Errorf("installation receipt exceeds bounds")
	}
	parentPath, name := filepath.Dir(req.Destination), filepath.Base(req.Destination)
	if !filepath.IsAbs(req.Destination) || filepath.Clean(req.Destination) != req.Destination || !nameRE.MatchString(name) || name == "." || name == ".." {
		return result, fmt.Errorf("installation destination must be a canonical absolute path")
	}
	resolved, err := filepath.EvalSymlinks(parentPath)
	if err != nil || resolved != parentPath {
		return result, fmt.Errorf("installation parent must exist without symlinks")
	}
	parent, err := os.OpenRoot(parentPath)
	if err != nil {
		return result, err
	}
	defer parent.Close()
	info, err := parent.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return result, fmt.Errorf("installation parent must be private")
	}
	if err := s.authorizeInstallation(ctx, m, req.Governance); err != nil {
		return result, err
	}
	// Mkdir is the exclusive reservation: even an existing empty directory or
	// symlink is rejected. There is no rename over an operator's destination.
	if err := parent.Mkdir(name, 0700); err != nil {
		return result, err
	}
	dst, err := parent.OpenRoot(name)
	if err != nil {
		return result, err
	}
	defer dst.Close()
	if err := dst.Mkdir("files", 0700); err != nil {
		return result, err
	}
	for i, a := range selected {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		root, source := s.root, "releases/"+s.state.ManifestSHA256+"/"+a.Name
		if baseline != nil && a.Component == "network" {
			root, source = baseline.root, baseline.path
		}
		b, err := readRegular(root, source, a.Length)
		if err != nil || int64(len(b)) != a.Length || Digest(b) != a.SHA256 {
			return result, fmt.Errorf("approved artifact changed during installation: %s", a.Name)
		}
		mode := os.FileMode(0400)
		if receipt.Artifacts[i].Component.Name == "cli" || receipt.Artifacts[i].Component.Name == "daemon" {
			mode = 0500
		}
		if err := writeSynced(dst, receipt.Artifacts[i].Path, b, mode); err != nil {
			return result, err
		}
	}
	s.step("installation-files-saved")
	// Verify the destination, not just the source. Receipt publication is the
	// completion marker; all freshness/cancellation checks still apply here.
	for _, a := range receipt.Artifacts {
		b, err := readRegular(dst, a.Path, a.Length)
		if err != nil || int64(len(b)) != a.Length || Digest(b) != a.Component.ArtifactSHA256 {
			return result, fmt.Errorf("installed artifact differs from approved bytes: %s", a.Path)
		}
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := syncWithin(dst, "files"); err != nil {
		return result, err
	}
	if err := writeSynced(dst, "receipt-pending.json", data, 0400); err != nil {
		return result, err
	}
	if err := syncWithin(dst, "."); err != nil {
		return result, err
	}
	// Recollect after copying and syncing, before publishing the receipt.
	if err := s.authorizeInstallation(ctx, m, req.Governance); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if baseline != nil {
		if err := baseline.recheck(); err != nil {
			return result, err
		}
	}
	if err := dst.Rename("receipt-pending.json", "installation.json"); err != nil {
		return result, err
	}
	if err := syncWithin(dst, "."); err != nil {
		return result, err
	}
	if err := syncWithin(parent, "."); err != nil {
		return result, err
	}
	return InstalledRelease{Directory: req.Destination, ReceiptPath: filepath.Join(req.Destination, "installation.json"), ReceiptSHA256: status.Digest(data)}, nil
}

func (s *Store) installFresh(m Manifest) error {
	now, err := s.now()
	if err != nil {
		return err
	}
	return s.installFreshAt(m, s.state.Checkpoint, now)
}

func (s *Store) installValidity(m Manifest, now time.Time) error {
	expires, _ := time.Parse(time.RFC3339, m.Expires)
	if !now.Before(expires) {
		return fmt.Errorf("release expired before installation")
	}
	return validateMetadata(s.state.Metadata, now)
}

func (s *Store) installFreshAt(m Manifest, checkpoint Checkpoint, now time.Time) error {
	if err := s.installValidity(m, now); err != nil {
		return err
	}
	if s.chainRequired() {
		if err := s.bootstrap.checkTrust(checkpoint, now); err != nil {
			return err
		}
		at, err := parseUTC(checkpoint.Time)
		if err != nil || !now.Before(at.Add(time.Duration(s.bootstrap.MaxProofAgeSeconds)*time.Second)) {
			return fmt.Errorf("release authorization too old for a new installation")
		}
	}
	return nil
}

// authorizeInstallation refreshes authority for the already selected release,
// not its next transition. An authenticated newer checkpoint is retained even
// if a later copy fails. Neither the active manifest nor its sequence changes.
func (s *Store) authorizeInstallation(ctx context.Context, m Manifest, verifier CheckpointVerifier) error {
	now, err := s.now()
	if err != nil {
		return err
	}
	if err := s.installValidity(m, now); err != nil {
		return err
	}
	if !s.chainRequired() {
		return ctx.Err()
	}
	g := &stateGovernance{s.bootstrap, s.state.Checkpoint, s.state.Checkpoint, now, verifier, s.currentTrust()}
	req := GovernanceRequest{s.state.ManifestSHA256, m.PolicySHA256, m.ChainID, m.Channel, m.Action, m.Sequence, m.Previous}
	if err := g.VerifyGovernance(ctx, req); err != nil {
		return fmt.Errorf("installation governance: %w", err)
	}
	finished, err := s.now()
	if err != nil {
		return err
	}
	if finished.Before(now) {
		return fmt.Errorf("clock moved backwards during installation authorization")
	}
	// The original anchor must remain valid throughout verification. A fresh
	// returned checkpoint cannot silently rescue already expired trust.
	if err := s.bootstrap.checkTrust(g.anchor, finished); err != nil {
		return err
	}
	if err := s.installFreshAt(m, g.next, finished); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	next := s.state
	next.Checkpoint = g.next
	next.ObservedAt = finished.Format(time.RFC3339Nano)
	if err := s.persist(next); err != nil {
		return err
	}
	s.step("installation-authorization-saved")
	// Storage latency must not turn an expired observation into permission.
	return s.installFresh(m)
}

func installationPlan(m Manifest, digest string, req InstallRequest) (status.Installation, []Artifact, error) {
	i := status.Installation{Schema: status.InstallationSchema, Scope: status.Scope{Deployment: req.Deployment, ChainID: m.ChainID, Channel: m.Channel}}
	if !status.ValidScope(i.Scope) || !nameRE.MatchString(req.Platform) || req.Platform == "source" {
		return i, nil, fmt.Errorf("invalid installation scope or platform")
	}
	byComponent := map[string]Artifact{}
	for _, a := range m.Artifacts {
		if a.Platform != req.Platform && a.Platform != "source" {
			continue
		}
		component := a.Component
		// The release manifest calls the chain implementation "network"; the
		// client status contract names its local signing executable "daemon".
		if component == "network" {
			component = "daemon"
		}
		if _, exists := byComponent[component]; exists || ((component == "cli" || component == "daemon") && a.Platform == "source") {
			return i, nil, fmt.Errorf("ambiguous or non-executable component: %s", component)
		}
		byComponent[component] = a
	}
	for _, source := range m.Sources {
		component := source.Component
		if component == "network" {
			component = "daemon"
		}
		if _, exists := byComponent[component]; !exists {
			return i, nil, fmt.Errorf("component unavailable for selected platform: %s", component)
		}
	}
	names := make([]string, 0, len(byComponent))
	for name := range byComponent {
		names = append(names, name)
	}
	sort.Strings(names)
	selected := make([]Artifact, 0, len(names))
	for _, name := range names {
		a := byComponent[name]
		i.Artifacts = append(i.Artifacts, status.InstalledArtifact{Component: status.Component{Name: name, ManifestSHA256: digest, ArtifactSHA256: a.SHA256}, Path: "files/" + a.Name, Length: a.Length})
		selected = append(selected, a)
	}
	_, cli := byComponent["cli"]
	_, daemon := byComponent["daemon"]
	validate := i.Validate
	if !cli || !daemon {
		i.Schema = status.ArtifactInstallationSchema
		validate = i.ValidateArtifacts
	}
	if err := validate(); err != nil {
		return i, nil, fmt.Errorf("release must supply an unambiguous artifact set: %w", err)
	}
	return i, selected, nil
}
