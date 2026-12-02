package releaseverify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const BootstrapSchema = "upside-bootstrap/2"
const LegacyBootstrapSchema = "upside-bootstrap/1"
const MaxLiveProofAgeSeconds int64 = 300
const stateSchema = "upside-client-state/1"
const maxState = 16 << 20

// Checkpoint identifies an authenticated finalized header, not an RPC claim.
// Hash is the lowercase hex block hash; Time is canonical UTC RFC3339Nano.
type Checkpoint struct {
	Height int64  `json:"height"`
	Hash   string `json:"hash"`
	Time   string `json:"time"`
}

// Bootstrap is authenticated out of band by its exact canonical SHA256. The
// publisher cannot choose this pin. TrustPeriodSeconds must be shorter than
// the chain's unbonding period; this library cannot infer chain parameters.
// Governed replacements retain this original enrollment unchanged.
type Bootstrap struct {
	Schema               string     `json:"schema"`
	Policy               Policy     `json:"policy"`
	Channel              string     `json:"channel"`
	RootSHA256           string     `json:"root_sha256"`
	Checkpoint           Checkpoint `json:"checkpoint"`
	TrustPeriodSeconds   int64      `json:"trust_period_seconds"`
	MaxProofAgeSeconds   int64      `json:"max_proof_age_seconds"`
	MaxClockDriftSeconds int64      `json:"max_clock_drift_seconds"`
	// Managed clients pin this requirement even when their channel needs no vote.
	RegistryRequired bool   `json:"registry_required,omitempty"`
	StandaloneDev    bool   `json:"standalone_dev,omitempty"`
	Deployment       string `json:"deployment,omitempty"`
}

// ChainTrust is supplied from pinned/persisted client state, never from a
// candidate. A production adapter must authenticate the header transition and
// current registry. Governed channels additionally require proposal membership,
// success, admission and exact action/manifest binding.
type ChainTrust struct {
	Checkpoint           Checkpoint
	TrustPeriod          time.Duration
	MaxProofAge          time.Duration
	MaxClockDrift        time.Duration
	Deployment           string `json:"Deployment,omitempty"`
	RegistryRootSHA256   string `json:"RegistryRootSHA256,omitempty"`
	RegistryRecordSHA256 string `json:"RegistryRecordSHA256,omitempty"`
}

// CheckpointVerifier is a cryptographic adapter boundary, not an approval
// callback. The separate governance module implements a proof adapter. There is
// no caller-supplied "passed" switch; a nil adapter fails closed.
type CheckpointVerifier interface {
	VerifyCheckpoint(context.Context, GovernanceRequest, ChainTrust, time.Time) (Checkpoint, error)
}

// CompletedUpgradeVerifier is the stricter initial-installation boundary. It
// must prove the exact admitted upgrade is the latest completed upgrade, never
// merely pending. Like CheckpointVerifier, it comes from trusted application
// wiring rather than a downloaded candidate or an approval flag.
type CompletedUpgradeVerifier interface {
	VerifyCompletedUpgrade(context.Context, GovernanceRequest, ChainTrust, time.Time) (Checkpoint, error)
}

type completedUpgradeVerifier struct{ verifier CompletedUpgradeVerifier }

func (v completedUpgradeVerifier) VerifyCheckpoint(ctx context.Context, req GovernanceRequest, trust ChainTrust, now time.Time) (Checkpoint, error) {
	if v.verifier == nil {
		return Checkpoint{}, fmt.Errorf("completed-upgrade verifier required")
	}
	return v.verifier.VerifyCompletedUpgrade(ctx, req, trust, now)
}

type cachedMetadata struct {
	Name  string `json:"name"`
	Bytes []byte `json:"bytes"`
}

type clientState struct {
	Schema         string           `json:"schema"`
	Bootstrap      []byte           `json:"bootstrap"`
	InitialRoot    []byte           `json:"initial_root"`
	Metadata       []cachedMetadata `json:"metadata"`
	Sequence       uint64           `json:"sequence"`
	ManifestSHA256 string           `json:"manifest_sha256"`
	Manifest       []byte           `json:"manifest"`
	Checkpoint     Checkpoint       `json:"checkpoint"`
	ObservedAt     string           `json:"observed_at"`
	PolicyAdoption *PolicyAdoption  `json:"policy_adoption,omitempty"`
}

// Store serializes writers, persists trust and selects only complete verified
// releases. Its directory and ancestors must be controlled by the operator.
// Filesystem rollback, a compromised local user/clock, and durability guarantees
// beyond the filesystem's fsync/rename contract are outside this boundary.
type Store struct {
	mu        sync.Mutex
	root      *os.Root
	lock      *os.File
	path      string
	bootstrap Bootstrap
	state     clientState
	clock     func() time.Time
	poisoned  bool
	// Test-only injection point. Never configured by a command or environment.
	afterStep func(string)
}

type Status struct {
	Sequence       uint64
	ManifestSHA256 string
	Checkpoint     Checkpoint
	ObservedAt     string
	Directory      string
}

// RepositoryLocation is an operator-selected distribution source. Trust still
// comes from Bootstrap, regardless of which host serves these bytes.
type RepositoryLocation struct {
	MetadataURL       string
	TargetsURL        string
	AllowLoopbackHTTP bool // disposable local tests only
}

func parseUTC(value string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || t.IsZero() || t.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}, fmt.Errorf("time must be canonical nonzero UTC")
	}
	return t, nil
}

func (c Checkpoint) validate() error {
	if c.Height < 1 || !hashRE.MatchString(c.Hash) {
		return fmt.Errorf("invalid checkpoint")
	}
	_, err := parseUTC(c.Time)
	return err
}

func parseBootstrap(b, initialRoot []byte, pin string) (Bootstrap, error) {
	var v Bootstrap
	if !hashRE.MatchString(pin) || Digest(b) != pin {
		return v, fmt.Errorf("bootstrap fingerprint mismatch")
	}
	if err := decodeCanonical(b, &v); err != nil {
		return v, err
	}
	if (v.Schema != BootstrapSchema && v.Schema != LegacyBootstrapSchema) || (v.Channel != "dev" && v.Channel != "testnet" && v.Channel != "main") ||
		v.TrustPeriodSeconds < 1 || v.TrustPeriodSeconds > 365*24*60*60 ||
		v.MaxProofAgeSeconds < 1 || v.MaxProofAgeSeconds > v.TrustPeriodSeconds ||
		v.MaxClockDriftSeconds < 1 || v.MaxClockDriftSeconds > 300 {
		return v, fmt.Errorf("invalid bootstrap bounds/channel")
	}
	if err := v.Policy.Validate(); err != nil {
		return v, err
	}
	if err := v.Checkpoint.validate(); err != nil {
		return v, err
	}
	if len(initialRoot) == 0 || len(initialRoot) > MaxDocument || !hashRE.MatchString(v.RootSHA256) || Digest(initialRoot) != v.RootSHA256 {
		return v, fmt.Errorf("initial TUF root fingerprint mismatch")
	}
	r, err := metadata.Root().FromBytes(initialRoot)
	if err != nil {
		return v, err
	}
	if err := r.VerifyDelegate("root", r); err != nil {
		return v, fmt.Errorf("initial TUF root: %w", err)
	}
	return v, nil
}

// VerifyBootstrap checks an independently enrolled fingerprint, policy, TUF root
// and time bounds without writing state. It does not authenticate consensus
// signatures or establish the source of the fingerprint; the governance adapter
// additionally verifies the checkpoint's signed header before enrollment.
func VerifyBootstrap(data, initialRoot []byte, pin string, now time.Time) (Bootstrap, error) {
	b, err := VerifyHistoricalBootstrap(data, initialRoot, pin, now)
	if err != nil {
		return Bootstrap{}, err
	}
	if err := b.liveEnrollment(); err != nil {
		return Bootstrap{}, err
	}
	return b, nil
}

// VerifyHistoricalBootstrap validates an archived enrollment at its recorded
// time. Legacy or ambiguous enrollment cannot be initialized or opened for use.
func VerifyHistoricalBootstrap(data, initialRoot []byte, pin string, now time.Time) (Bootstrap, error) {
	b, err := parseBootstrap(data, initialRoot, pin)
	if err != nil {
		return Bootstrap{}, err
	}
	root, err := metadata.Root().FromBytes(initialRoot)
	if err != nil || now.IsZero() || !now.Before(root.Signed.Expires) {
		return Bootstrap{}, fmt.Errorf("initial TUF root expired or clock unavailable")
	}
	if b.governed() || b.RegistryRequired {
		if err := b.checkTrust(b.Checkpoint, now); err != nil {
			return Bootstrap{}, err
		}
	}
	return b, nil
}

// InitializeStore creates a NEW private directory. It never resets an existing
// store, even if state is absent/corrupt. Re-enrollment needs an explicit future
// recovery procedure, not deletion followed by a publisher-chosen bootstrap.
func InitializeStore(path string, bootstrap, initialRoot []byte, pin string) error {
	now := time.Now().UTC()
	b, err := VerifyBootstrap(bootstrap, initialRoot, pin, now)
	if err != nil {
		return err
	}
	if err := os.Mkdir(path, 0700); err != nil {
		return err
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := r.Mkdir("releases", 0700); err != nil {
		return err
	}
	s := &Store{root: r, state: clientState{Schema: stateSchema, Bootstrap: bytes.Clone(bootstrap), InitialRoot: bytes.Clone(initialRoot),
		ManifestSHA256: "genesis", Checkpoint: b.Checkpoint, ObservedAt: now.Format(time.RFC3339Nano)}}
	if err := s.persist(s.state); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

// OpenStore requires the same independently trusted bootstrap fingerprint on
// every restart. It checks the active payload before returning and holds an OS
// process lock until Close. Missing or damaged state always fails closed.
func OpenStore(path, pin string) (*Store, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("store must be a private directory")
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	s := &Store{root: r, path: path, clock: time.Now}
	fail := func(err error) (*Store, error) { s.Close(); return nil, err }
	if err := requireRegularOrAbsent(r, "lock"); err != nil {
		return fail(err)
	}
	s.lock, err = r.OpenFile("lock", os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return fail(err)
	}
	if err := lockStore(s.lock); err != nil {
		return fail(err)
	}
	data, err := readRegular(r, "state.json", maxState)
	if err != nil {
		return fail(err)
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&s.state); err != nil {
		return fail(err)
	}
	canon, err := Canonical(s.state)
	if err != nil || !bytes.Equal(canon, data) {
		return fail(fmt.Errorf("invalid canonical state"))
	}
	s.bootstrap, err = parseBootstrap(s.state.Bootstrap, s.state.InitialRoot, pin)
	if err != nil {
		return fail(err)
	}
	if err := s.validateState(); err != nil {
		return fail(err)
	}
	return s, nil
}

func (s *Store) validateState() error {
	v := s.state
	if v.Schema != stateSchema {
		return fmt.Errorf("unsupported state schema")
	}
	if _, err := parseUTC(v.ObservedAt); err != nil {
		return err
	}
	if err := checkAdvance(s.bootstrap.Checkpoint, v.Checkpoint); err != nil {
		return err
	}
	if err := validateMetadata(v.Metadata, time.Time{}); err != nil {
		return err
	}
	if a := v.PolicyAdoption; a != nil {
		at, err := parseUTC(a.ObservedAt)
		last, _ := parseUTC(v.ObservedAt)
		if err != nil || at.After(last) {
			return fmt.Errorf("invalid policy observation time")
		}
		if err := checkAdvance(s.bootstrap.Checkpoint, a.Anchor); err != nil {
			return err
		}
		if err := checkAdvance(a.Checkpoint, v.Checkpoint); err != nil {
			return err
		}
		if _, err := s.bootstrap.verifyPolicy(context.Background(), *a, nil, at); err != nil {
			return err
		}
	}
	if v.Sequence == 0 {
		if v.ManifestSHA256 != "genesis" || len(v.Manifest) != 0 || (v.PolicyAdoption == nil && v.Checkpoint != s.bootstrap.Checkpoint) {
			return fmt.Errorf("invalid initial state")
		}
		return nil
	}
	m, err := ParseManifest(v.Manifest)
	if err != nil {
		return err
	}
	if len(v.Metadata) == 0 || m.Sequence != v.Sequence || Digest(v.Manifest) != v.ManifestSHA256 ||
		m.ChainID != s.bootstrap.Policy.ChainID || m.Channel != s.bootstrap.Channel || !s.knownPolicy(m.PolicySHA256) {
		return fmt.Errorf("active release does not match state")
	}
	return s.verifyDirectory("releases/"+v.ManifestSHA256, m)
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if s.lock != nil {
		err = s.lock.Close()
		s.lock = nil
	}
	if s.root != nil {
		err = errors.Join(err, s.root.Close())
		s.root = nil
	}
	return err
}

func (s *Store) Status() (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return Status{}, err
	}
	v := s.state
	out := Status{Sequence: v.Sequence, ManifestSHA256: v.ManifestSHA256, Checkpoint: v.Checkpoint, ObservedAt: v.ObservedAt}
	if v.Sequence > 0 {
		if err := s.validateState(); err != nil {
			return Status{}, err
		}
		out.Directory = filepath.Join(s.path, "releases", v.ManifestSHA256)
	}
	return out, nil
}

func (s *Store) usable() error {
	if s.root == nil || s.poisoned {
		return fmt.Errorf("store closed or persistence uncertain; reopen required")
	}
	return nil
}

func (s *Store) now() (time.Time, error) {
	now := s.clock().UTC()
	last, err := parseUTC(s.state.ObservedAt)
	if err != nil || now.IsZero() || now.Before(last) {
		return time.Time{}, fmt.Errorf("clock moved behind persisted observation")
	}
	return now, nil
}

func (b Bootstrap) governed() bool {
	return b.Channel == "main" || (b.Channel == "testnet" && b.Policy.TestnetGovernance)
}

func (s *Store) chainRequired() bool {
	return s.bootstrap.RegistryRequired || s.bootstrap.governed() || s.state.PolicyAdoption != nil
}
func (b Bootstrap) trust(c Checkpoint) ChainTrust {
	return b.ChainTrust(c)
}

// ChainTrust binds consensus to the independently enrolled registry root and
// initial record. An adopted store replaces only the expected record digest.
func (b Bootstrap) ChainTrust(c Checkpoint) ChainTrust {
	t := ChainTrust{Checkpoint: c, TrustPeriod: time.Duration(b.TrustPeriodSeconds) * time.Second, MaxProofAge: time.Duration(b.MaxProofAgeSeconds) * time.Second, MaxClockDrift: time.Duration(b.MaxClockDriftSeconds) * time.Second}
	if b.Schema == BootstrapSchema && !b.StandaloneDev {
		p, _ := Canonical(b.Policy)
		root, _ := rp.Canonical(rp.Bootstrap{Schema: rp.BootstrapSchema, Deployment: b.Deployment, ChainID: b.Policy.ChainID, Channel: b.Channel, Policy: p})
		record, err := rp.Initial(root)
		if err == nil {
			t.Deployment, t.RegistryRootSHA256, t.RegistryRecordSHA256 = b.Deployment, Digest(root), Digest(record)
		}
	}
	return t
}

func (b Bootstrap) liveEnrollment() error {
	if b.Schema != BootstrapSchema {
		return fmt.Errorf("legacy enrollment is historical only; explicit current enrollment required")
	}
	if b.StandaloneDev {
		if b.Channel != "dev" || b.RegistryRequired || b.Deployment != "" {
			return fmt.Errorf("standalone mode is exclusively offline dev")
		}
		return nil
	}
	if (!b.RegistryRequired && !b.governed()) || b.MaxProofAgeSeconds > MaxLiveProofAgeSeconds {
		return fmt.Errorf("managed enrollment requires registry verification and proof age at most five minutes")
	}
	if b.ChainTrust(b.Checkpoint).RegistryRootSHA256 == "" {
		return fmt.Errorf("explicit registry deployment/channel enrollment required")
	}
	return nil
}
func (b Bootstrap) checkTrust(c Checkpoint, now time.Time) error {
	t, err := parseUTC(c.Time)
	if err != nil || !now.Before(t.Add(time.Duration(b.TrustPeriodSeconds)*time.Second)) || t.After(now.Add(time.Duration(b.MaxClockDriftSeconds)*time.Second)) {
		return fmt.Errorf("trusted checkpoint expired or in the future; independent recovery required")
	}
	return nil
}
func checkAdvance(old, next Checkpoint) error {
	if err := next.validate(); err != nil {
		return err
	}
	a, _ := parseUTC(old.Time)
	b, _ := parseUTC(next.Time)
	if next.Height < old.Height || (next.Height == old.Height && next != old) ||
		(next.Height > old.Height && !b.After(a)) {
		return fmt.Errorf("checkpoint rollback or conflict")
	}
	return nil
}

type stateGovernance struct {
	b       Bootstrap
	anchor  Checkpoint
	next    Checkpoint
	now     time.Time
	adapter CheckpointVerifier
	trust   ChainTrust
}

func (g *stateGovernance) VerifyGovernance(ctx context.Context, req GovernanceRequest) error {
	if g.adapter == nil {
		return fmt.Errorf("authenticated checkpoint verifier required")
	}
	if err := g.b.checkTrust(g.anchor, g.now); err != nil {
		return err
	}
	c, err := g.adapter.VerifyCheckpoint(ctx, req, g.trust, g.now)
	if err != nil {
		return err
	}
	if err := checkAdvance(g.next, c); err != nil {
		return err
	}
	t, err := parseUTC(c.Time)
	if err != nil || !g.now.Before(t.Add(time.Duration(g.b.MaxProofAgeSeconds)*time.Second)) || t.After(g.now.Add(time.Duration(g.b.MaxClockDriftSeconds)*time.Second)) {
		return fmt.Errorf("governance checkpoint stale or in the future")
	}
	g.next = c
	return nil
}

// Update fetches and verifies an exact next release, saves its bytes, then
// atomically advances the active digest, sequence and chain checkpoint together.
// It never executes an artifact or alters a PATH installation. Fully refreshed
// TUF metadata is committed separately before payload download, retaining its
// rollback floor even if the candidate or download is later rejected.
func (s *Store) Update(ctx context.Context, digest string, location RepositoryLocation, verifier CheckpointVerifier) error {
	return s.update(ctx, digest, location, verifier, nil)
}

// InitialInstallation selects an authenticated current baseline in an EMPTY,
// independently enrolled managed store. It cannot reset an existing selection,
// skip an existing store's successors or initialize missing state. The signed
// manifest's sequence/predecessor establish the initial baseline only after the
// stricter completed-upgrade verifier and ordinary artifact approvals both pass.
func (s *Store) InitialInstallation(ctx context.Context, manifest []byte, location RepositoryLocation, verifier CompletedUpgradeVerifier) error {
	m, err := ParseManifest(manifest)
	if err != nil {
		return err
	}
	if verifier == nil {
		return fmt.Errorf("completed-upgrade verifier required")
	}
	return s.update(ctx, Digest(manifest), location, completedUpgradeVerifier{verifier}, &m)
}

func (s *Store) update(ctx context.Context, digest string, location RepositoryLocation, verifier CheckpointVerifier, initial *Manifest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return err
	}
	if err := s.bootstrap.liveEnrollment(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !hashRE.MatchString(digest) || s.state.Sequence == math.MaxUint64 {
		return fmt.Errorf("invalid selection or exhausted sequence")
	}
	if initial != nil {
		policy, err := s.activePolicy()
		if err != nil {
			return err
		}
		governed := s.bootstrap.Channel == "main" || s.bootstrap.Channel == "testnet" && policy.TestnetGovernance
		if s.state.Sequence != 0 || s.state.ManifestSHA256 != "genesis" || initial.Sequence < 2 || initial.Action != "software-upgrade" ||
			initial.ChainID != s.bootstrap.Policy.ChainID || initial.Channel != s.bootstrap.Channel || !governed || !s.chainRequired() {
			return fmt.Errorf("initial installation requires an empty governed store and a completed software-upgrade baseline")
		}
	}
	now, err := s.now()
	if err != nil {
		return err
	}
	if s.chainRequired() {
		if verifier == nil {
			return fmt.Errorf("authenticated checkpoint verifier required")
		}
		if err := s.bootstrap.checkTrust(s.state.Checkpoint, now); err != nil {
			return err
		}
	}
	cache, err := s.makeCache()
	if err != nil {
		return err
	}
	defer s.root.RemoveAll(cache)
	r, err := OpenRepository(location.MetadataURL, location.TargetsURL, filepath.Join(s.path, cache), s.state.InitialRoot, s.bootstrap.RootSHA256, location.AllowLoopbackHTTP)
	if err != nil {
		return err
	}
	meta, err := s.readMetadata(cache)
	if err != nil {
		return err
	}
	now, err = s.now()
	if err != nil {
		return err
	}
	if err := validateMetadata(meta, now); err != nil {
		return err
	}
	refreshed := s.state
	refreshed.Metadata = meta
	refreshed.ObservedAt = now.Format(time.RFC3339Nano)
	if err := s.persist(refreshed); err != nil {
		return err
	}
	g := &stateGovernance{s.bootstrap, s.state.Checkpoint, s.state.Checkpoint, now, verifier, s.currentTrust()}
	var authorization GovernanceVerifier
	if s.chainRequired() {
		authorization = g
	}
	policy, err := s.activePolicy()
	if err != nil {
		return err
	}
	req := Request{s.bootstrap.Policy.ChainID, s.bootstrap.Channel, s.state.Sequence + 1, s.state.ManifestSHA256, now}
	if initial != nil {
		req.NextSequence, req.Previous = initial.Sequence, initial.Previous
	}
	b, err := r.fetchRelease(ctx, digest, policy, req, authorization)
	if err != nil {
		return err
	}
	if err := s.stage(digest, b.manifest, b.files); err != nil {
		return err
	}
	s.step("artifacts-saved")
	// Recheck at commit time, after network and disk work. The adapter must
	// authenticate fresh chain evidence against the original trusted anchor.
	now, err = s.now()
	if err != nil {
		return err
	}
	if now.Before(req.Now) {
		return fmt.Errorf("clock moved backwards during update")
	}
	req.Now = now
	g.now = now
	if _, err := VerifyAuthorization(ctx, b.bytes, policy, b.evidence, req, authorization); err != nil {
		return err
	}
	meta, err = s.readMetadata(cache)
	if err != nil {
		return err
	}
	if err := validateMetadata(meta, now); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	next := s.state
	next.Metadata = meta
	next.Sequence = b.manifest.Sequence
	next.ManifestSHA256 = digest
	next.Manifest = bytes.Clone(b.bytes)
	next.Checkpoint = g.next
	next.ObservedAt = now.Format(time.RFC3339Nano)
	return s.persist(next)
}

func (s *Store) step(name string) {
	if s.afterStep != nil {
		s.afterStep(name)
	}
}
