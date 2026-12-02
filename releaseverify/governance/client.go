package governance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	status "github.com/Upside-Foundation/release-tools/releasestatus"
	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const ClientProfileSchema = "upside-release-client/1"
const ClientEnrollmentSchema = "upside-release-enrollment/1"
const ClientCandidateSchema = "upside-release-candidate/1"
const MaxClientEnrollment = 4*rv.MaxDocument + cp.MaxEvidence
const MaxClientCandidate = 3 * rv.MaxDocument

var installationName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

// ClientProfile is independently provisioned, not downloaded with a candidate.
// Its fingerprint binds local state, scope, publication endpoints and the exact
// initial monitor configuration. Signed endpoint migrations are replayed from
// the monitor; this client never adopts unrecorded changes or creates state on open.
type ClientProfile struct {
	Schema          string `json:"schema"`
	StateDirectory  string `json:"state_directory"`
	Deployment      string `json:"deployment"`
	ChainID         string `json:"chain_id"`
	Channel         string `json:"channel"`
	Platform        string `json:"platform"`
	BootstrapSHA256 string `json:"bootstrap_sha256"`
	MonitorSHA256   string `json:"monitor_sha256"`
	MetadataURL     string `json:"metadata_url"`
	TargetsURL      string `json:"targets_url"`
	LoopbackTest    bool   `json:"loopback_test"`
}

// Byte fields preserve the exact independently pinned input documents.
type ClientEnrollment struct {
	Schema    string   `json:"schema"`
	Bootstrap []byte   `json:"bootstrap"`
	Root      []byte   `json:"root"`
	Anchor    cp.Block `json:"anchor"`
	Monitor   []byte   `json:"monitor"`
}

// Candidate selection is distinct from trust enrollment. Signed admission,
// release approvals, live consensus and the store's transition rules still apply.
type ClientCandidate struct {
	Schema     string `json:"schema"`
	Manifest   []byte `json:"manifest"`
	Admission  []byte `json:"admission"`
	ProposalID uint64 `json:"proposal_id"`
}

func parseClientProfile(raw []byte, pin string) (ClientProfile, error) {
	var p ClientProfile
	if !digestOK(pin) || rv.Digest(raw) != pin {
		return p, fmt.Errorf("client profile fingerprint mismatch")
	}
	if err := decodeCanonicalDocument(raw, rv.MaxDocument, &p); err != nil {
		return p, err
	}
	if p.Schema != ClientProfileSchema || !digestOK(p.BootstrapSHA256) || !digestOK(p.MonitorSHA256) || !status.ValidScope(status.Scope{Deployment: p.Deployment, ChainID: p.ChainID, Channel: p.Channel}) || !sourceName.MatchString(p.Platform) || p.Platform == "source" || !canonicalClientPath(p.StateDirectory) {
		return p, fmt.Errorf("invalid governed client profile")
	}
	for _, address := range []string{p.MetadataURL, p.TargetsURL} {
		u, err := endpointURL(address)
		if err != nil || !p.LoopbackTest && u.Scheme != "https" {
			return p, fmt.Errorf("invalid client repository URL or transport")
		}
	}
	return p, nil
}

func canonicalClientPath(path string) bool {
	return len(path) <= 4096 && filepath.IsAbs(path) && filepath.Clean(path) == path && installationName.MatchString(filepath.Base(path))
}

func privateClientDirectory(path string) (*os.Root, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, fmt.Errorf("client directory must exist without symlinks")
	}
	i, err := os.Lstat(path)
	if err != nil || !i.IsDir() || i.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("client directory must be private")
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	opened, err := r.Stat(".")
	if err != nil || !os.SameFile(i, opened) {
		r.Close()
		return nil, fmt.Errorf("client directory changed while opening")
	}
	return r, nil
}

func validateClientEnrollment(ctx context.Context, p ClientProfile, raw []byte, now time.Time) (ClientEnrollment, error) {
	var e ClientEnrollment
	if err := decodeCanonicalDocument(raw, MaxClientEnrollment, &e); err != nil {
		return e, err
	}
	if e.Schema != ClientEnrollmentSchema || len(e.Bootstrap) > rv.MaxDocument || len(e.Root) > rv.MaxDocument {
		return e, fmt.Errorf("invalid client enrollment")
	}
	b, err := VerifyEnrollment(ctx, e.Bootstrap, e.Root, p.BootstrapSHA256, e.Anchor, now)
	if err != nil {
		return e, err
	}
	if !releaseVoteRequired(b.Policy, b.Channel) && !b.RegistryRequired {
		return e, fmt.Errorf("client bootstrap must require current registry verification")
	}
	m, err := parseMonitor(e.Monitor, p.MonitorSHA256)
	if err != nil {
		return e, err
	}
	bp, _ := rv.Canonical(b.Policy)
	mp, _ := rv.Canonical(m.Policy)
	if b.Deployment != p.Deployment || b.Channel != p.Channel || b.Policy.ChainID != p.ChainID || m.Channel != p.Channel || m.StoreBootstrapSHA256 != p.BootstrapSHA256 || !bytes.Equal(bp, mp) {
		return e, fmt.Errorf("client enrollment scope or policy mismatch")
	}
	for _, endpoint := range append([]Endpoint{m.Sources.Primary}, m.Sources.Witnesses...) {
		u, _ := endpointURL(endpoint.URL) // parseMonitor already validated every URL.
		if !p.LoopbackTest && u.Scheme != "https" {
			return e, fmt.Errorf("loopback sources require a pinned test profile")
		}
	}
	return e, nil
}

// EnrollClient validates all trust inputs before reserving a NEW state directory.
// A completion marker is synced last. Partial initialization is preserved and
// cannot be reopened or overwritten. This is not a reset or recovery operation.
func EnrollClient(ctx context.Context, profile []byte, pin string, enrollment []byte) error {
	p, err := parseClientProfile(profile, pin)
	if err != nil {
		return err
	}
	e, err := validateClientEnrollment(ctx, p, enrollment, time.Now().UTC())
	if err != nil {
		return err
	}
	parent, err := privateClientDirectory(filepath.Dir(p.StateDirectory))
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	name := filepath.Base(p.StateDirectory)
	if err := parent.Mkdir(name, 0700); err != nil {
		return err
	}
	r, err := parent.OpenRoot(name)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := rv.InitializeStore(filepath.Join(p.StateDirectory, "store"), e.Bootstrap, e.Root, p.BootstrapSHA256); err != nil {
		return err
	}
	if err := InitializeMonitor(filepath.Join(p.StateDirectory, "monitor"), e.Monitor, p.MonitorSHA256); err != nil {
		return err
	}
	if err := r.Mkdir("installations", 0700); err != nil {
		return err
	}
	if err := monitorSync(r, "installations"); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := monitorWrite(r, "enrollment-pending", []byte(pin+"\n")); err != nil {
		return err
	}
	if err := r.Rename("enrollment-pending", "enrolled"); err != nil {
		return err
	}
	if err := monitorSync(r, "."); err != nil {
		return err
	}
	return monitorSync(parent, ".")
}

type Client struct {
	mu      sync.Mutex // serializes complete public operations, including Close
	profile ClientProfile
	pin     string
	root    *os.Root
	store   *rv.Store
	monitor *Monitor
}

type ClientStatus struct {
	ProfileSHA256 string             `json:"profile_sha256"`
	Store         rv.Status          `json:"store"`
	Monitor       MonitorStatus      `json:"monitor"`
	Policy        ClientPolicyStatus `json:"policy"`
}

// OpenClient takes the store process lock before the monitor process lock.
// Public operations on the returned handle are serialized; internal store and
// monitor handles are private and must not be used outside those operations.
func OpenClient(profile []byte, pin string) (*Client, error) {
	p, err := parseClientProfile(profile, pin)
	if err != nil {
		return nil, err
	}
	r, err := privateClientDirectory(p.StateDirectory)
	if err != nil {
		return nil, err
	}
	c := &Client{profile: p, pin: pin, root: r}
	fail := func(err error) (*Client, error) { c.Close(); return nil, err }
	marker, err := monitorFile(r, "enrolled", 65)
	if err != nil || len(marker) != 65 || marker[64] != '\n' || !digestOK(string(marker[:64])) {
		return fail(fmt.Errorf("client enrollment absent, incomplete or belongs to another profile"))
	}
	c.store, err = rv.OpenStore(filepath.Join(p.StateDirectory, "store"), p.BootstrapSHA256)
	if err != nil {
		return fail(err)
	}
	c.monitor, err = OpenMonitor(filepath.Join(p.StateDirectory, "monitor"), p.MonitorSHA256)
	if err != nil {
		return fail(err)
	}
	if c.monitor.config.StoreBootstrapSHA256 != p.BootstrapSHA256 || c.monitor.config.Channel != p.Channel || c.monitor.config.Policy.ChainID != p.ChainID {
		return fail(fmt.Errorf("client monitor scope mismatch"))
	}
	origin, current := c.monitor.state.profileOrigin, c.monitor.state.profileCurrent
	if origin == "" {
		origin, current = string(marker[:64]), string(marker[:64])
	}
	if origin != string(marker[:64]) || current != pin {
		return fail(fmt.Errorf("profile is not the latest authorized successor of enrollment"))
	}
	if _, err := c.policyAgreement(); err != nil {
		return fail(err)
	}
	return c, nil
}

func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var err error
	if c.monitor != nil {
		err = errors.Join(err, c.monitor.Close())
		c.monitor = nil
	}
	if c.store != nil {
		err = errors.Join(err, c.store.Close())
		c.store = nil
	}
	if c.root != nil {
		err = errors.Join(err, c.root.Close())
		c.root = nil
	}
	return err
}

func (c *Client) Status() (ClientStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var result ClientStatus
	if c.store == nil || c.monitor == nil {
		return result, fmt.Errorf("client closed")
	}
	s, err := c.store.Status()
	if err != nil {
		return result, err
	}
	m, err := c.monitor.Status()
	if err != nil {
		return result, err
	}
	p, err := c.policyAgreement()
	if err != nil {
		return result, err
	}
	return ClientStatus{ProfileSHA256: c.pin, Store: s, Monitor: m, Policy: p}, nil
}

func (c *Client) candidate(raw []byte, pin string) (ClientCandidate, *GuardedCollector, error) {
	return c.candidateForPurpose(raw, pin, false)
}

func (c *Client) candidateForPurpose(raw []byte, pin string, installation bool) (ClientCandidate, *GuardedCollector, error) {
	var v ClientCandidate
	if err := c.requirePolicyAgreement(); err != nil {
		return v, nil, err
	}
	if c.store == nil || c.monitor == nil {
		return v, nil, fmt.Errorf("client closed")
	}
	if !digestOK(pin) || rv.Digest(raw) != pin {
		return v, nil, fmt.Errorf("candidate fingerprint mismatch")
	}
	if err := decodeCanonicalDocument(raw, MaxClientCandidate, &v); err != nil {
		return v, nil, err
	}
	if v.Schema != ClientCandidateSchema {
		return v, nil, fmt.Errorf("invalid client candidate")
	}
	m, err := rv.ParseManifest(v.Manifest)
	if err != nil {
		return v, nil, err
	}
	if m.ChainID != c.profile.ChainID || m.Channel != c.profile.Channel {
		return v, nil, fmt.Errorf("candidate differs from client scope")
	}
	policy, _, _, err := c.store.PolicyState()
	if err != nil {
		return v, nil, err
	}
	policyBytes, _ := rv.Canonical(policy)
	if m.PolicySHA256 != rv.Digest(policyBytes) {
		return v, nil, fmt.Errorf("candidate uses a retired or unapproved release policy")
	}
	g, err := c.monitor.verifierForPurpose(c.profile.BootstrapSHA256, v.Manifest, v.Admission, v.ProposalID, c.profile.LoopbackTest, installation)
	return v, g, err
}

func (c *Client) Update(ctx context.Context, candidate []byte, pin string) error {
	return c.update(ctx, candidate, pin, false)
}

// UpdateForInstallation selects an installation candidate, including the latest
// authenticated completed upgrade. It never grants publication permission:
// Publication recollects pending-plan evidence through its separate verifier.
func (c *Client) UpdateForInstallation(ctx context.Context, candidate []byte, pin string) error {
	return c.update(ctx, candidate, pin, true)
}

func (c *Client) update(ctx context.Context, candidate []byte, pin string, installation bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, g, err := c.candidateForPurpose(candidate, pin, installation)
	if err != nil {
		return err
	}
	defer g.Close()
	location := rv.RepositoryLocation{MetadataURL: c.profile.MetadataURL, TargetsURL: c.profile.TargetsURL, AllowLoopbackHTTP: c.profile.LoopbackTest}
	if installation {
		current, err := c.store.Status()
		if err != nil {
			return err
		}
		manifest, err := rv.ParseManifest(v.Manifest)
		if err != nil {
			return err
		}
		if current.Sequence == 0 && manifest.Sequence > 1 {
			g.collector.completedOnly = true
			return c.store.InitialInstallation(ctx, v.Manifest, location, g)
		}
	}
	return c.store.Update(ctx, rv.Digest(v.Manifest), location, g)
}

func (c *Client) Install(ctx context.Context, candidate []byte, pin, name string) (rv.InstalledRelease, error) {
	return c.install(ctx, candidate, pin, name, nil)
}

// InstallWithBaseline composes a verified CLI with the exact previously
// installed daemon bound by its approved compatibility inputs.
func (c *Client) InstallWithBaseline(ctx context.Context, candidate []byte, pin, name string, baseline rv.InstallBaseline) (rv.InstalledRelease, error) {
	return c.install(ctx, candidate, pin, name, &baseline)
}

func (c *Client) install(ctx context.Context, candidate []byte, pin, name string, baseline *rv.InstallBaseline) (rv.InstalledRelease, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var result rv.InstalledRelease
	if !installationName.MatchString(name) {
		return result, fmt.Errorf("invalid installation name")
	}
	v, g, err := c.candidateForPurpose(candidate, pin, true)
	if err != nil {
		return result, err
	}
	defer g.Close()
	s, err := c.store.Status()
	if err != nil {
		return result, err
	}
	if s.Sequence == 0 || s.ManifestSHA256 != rv.Digest(v.Manifest) {
		return result, fmt.Errorf("candidate is not the selected release")
	}
	return c.store.Install(ctx, rv.InstallRequest{Destination: filepath.Join(c.profile.StateDirectory, "installations", name), Deployment: c.profile.Deployment, Platform: c.profile.Platform, Governance: g, Baseline: baseline})
}

// Publication uses the same pinned candidate, current policy, durable witness
// monitor and consensus/state proofs as installation. The caller must first
// select the candidate with Update, and repeat this check before remote writes.
func (c *Client) Publication(ctx context.Context, candidate []byte, pin string) (rv.Publication, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, g, err := c.candidate(candidate, pin)
	if err != nil {
		return rv.Publication{}, err
	}
	defer g.Close()
	return c.store.Publication(ctx, rv.Digest(v.Manifest), g)
}
