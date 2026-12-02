package governance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	pp "github.com/Upside-Foundation/release-tools/releasestatus/policyproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const MonitorSchema = "upside-witness-monitor/1"
const EventSchema = "upside-witness-event/1"
const RegistryEventSchema = "upside-witness-event/6"
const RegistryJournalArchiveSchema = "upside-witness-archive/6"
const PolicySupersedeEventSchema = "upside-witness-event/7"
const PolicySupersedeJournalArchiveSchema = "upside-witness-archive/7"
const InstallationEventSchema = "upside-witness-event/8"
const InstallationJournalArchiveSchema = "upside-witness-archive/8"
const InitialInstallationEventSchema = "upside-witness-event/9"
const InitialInstallationJournalArchiveSchema = "upside-witness-archive/9"
const MaxMonitorEvents = 128
const MaxMonitorSegments = 8
const MaxJournalEvents = MaxMonitorEvents * MaxMonitorSegments
const maxMonitorEvent = 16 << 20

var ErrQuarantined = errors.New("governance collection quarantined; signed recovery required")

// MonitorConfig is independently enrolled, including a unique random instance
// identity and the corresponding release store's bootstrap fingerprint.
type MonitorConfig struct {
	Schema               string    `json:"schema"`
	InstanceID           string    `json:"instance_id"`
	StoreBootstrapSHA256 string    `json:"store_bootstrap_sha256"`
	Policy               rv.Policy `json:"policy"`
	Channel              string    `json:"channel"`
	Sources              SourceSet `json:"sources"`
}

func parseMonitor(raw []byte, pin string) (MonitorConfig, error) {
	var c MonitorConfig
	if !digestOK(pin) || rv.Digest(raw) != pin {
		return c, fmt.Errorf("monitor fingerprint mismatch")
	}
	if err := decodeCanonicalDocument(raw, rv.MaxDocument, &c); err != nil {
		return c, err
	}
	if c.Schema != MonitorSchema || !digestOK(c.InstanceID) || !digestOK(c.StoreBootstrapSHA256) || c.Policy.Validate() != nil || (c.Channel != "main" && c.Channel != "testnet" && c.Channel != "dev") || c.Sources.ChainID != c.Policy.ChainID {
		return c, fmt.Errorf("invalid governed monitor configuration")
	}
	s, _ := rv.Canonical(c.Sources)
	if _, err := parseSources(s, rv.Digest(s)); err != nil {
		return c, err
	}
	return c, nil
}

// Attempt is synced before any collector I/O. A missing completion is a durable
// quarantine, even when the process died before it could save a detected fork.
type Attempt struct {
	Request          rv.GovernanceRequest `json:"request"`
	Trust            rv.ChainTrust        `json:"trust"`
	Manifest         []byte               `json:"manifest"`
	Admission        []byte               `json:"admission"`
	ProposalID       uint64               `json:"proposal_id"`
	SourcesSHA256    string               `json:"sources_sha256"`
	PolicyCandidate  []byte               `json:"policy_candidate,omitempty"`
	PolicyRefresh    bool                 `json:"policy_refresh,omitempty"`
	RegistryRequired bool                 `json:"registry_required,omitempty"`
	Installation     bool                 `json:"installation,omitempty"`
	CompletedOnly    bool                 `json:"completed_only,omitempty"`
}
type Outcome struct {
	Result     string        `json:"result"`
	Checkpoint rv.Checkpoint `json:"checkpoint"`
	Collection []byte        `json:"collection"`
	Reason     string        `json:"reason"`
}
type Resolution struct {
	Record        []byte `json:"record"`
	Sources       []byte `json:"sources"`
	Investigation []byte `json:"investigation"`
}
type MonitorEvent struct {
	Schema          string             `json:"schema"`
	Sequence        uint64             `json:"sequence"`
	Previous        string             `json:"previous"`
	ObservedAt      string             `json:"observed_at"`
	Attempt         *Attempt           `json:"attempt"`
	Outcome         *Outcome           `json:"outcome"`
	Resolution      *Resolution        `json:"resolution"`
	Rotation        []byte             `json:"rotation,omitempty"`
	ProfileChange   []byte             `json:"profile_change,omitempty"`
	PolicyActivate  *rv.PolicyAdoption `json:"policy_activate,omitempty"`
	PolicyRetry     bool               `json:"policy_retry,omitempty"`
	PolicySupersede *Attempt           `json:"policy_supersede,omitempty"`
}
type MonitorStatus struct {
	ConfigSHA256  string `json:"config_sha256"`
	HeadSHA256    string `json:"head_sha256"`
	Sequence      uint64 `json:"sequence"`
	SourcesSHA256 string `json:"sources_sha256"`
	Quarantined   bool   `json:"quarantined"`
	Reason        string `json:"reason"`
}
type monitorState struct {
	head                      string
	sequence                  uint64
	observed                  time.Time
	sources                   []byte
	pending                   *Attempt
	conflict                  bool
	resumeTrust               *rv.ChainTrust
	segmentStart              uint64
	rotations                 uint64
	files                     []JournalFile
	profileOrigin             string
	profileCurrent            string
	policyCandidate           []byte
	policyReady               *policyReady
	policyEvents              bool
	policyRefreshEvents       bool
	registryEvents            bool
	policySupersedeEvents     bool
	installationEvents        bool
	initialInstallationEvents bool
}

// Monitor serializes collection/recovery and holds an OS process lock. The
// directory must be under trusted exclusive custody, like the release store.
// Hash chaining detects damage; it is not protection from a privileged actor
// rewriting/deleting the complete local history. There is no automatic reset.
type Monitor struct {
	mu       sync.Mutex
	root     *os.Root
	lock     *os.File
	config   MonitorConfig
	pin      string
	state    monitorState
	poisoned bool
	clock    func() time.Time
	step     func(string) // test-only crash/fault seam; never exposed by configuration
}

func (m *Monitor) usable() error {
	if m.root == nil || m.poisoned {
		return fmt.Errorf("monitor closed or persistence uncertain; reopen required")
	}
	return nil
}
func (m *Monitor) Status() (MonitorStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.usable(); err != nil {
		return MonitorStatus{}, err
	}
	return journalStatus(m), nil
}
func (m *Monitor) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var err error
	if m.lock != nil {
		err = m.lock.Close()
		m.lock = nil
	}
	if m.root != nil {
		err = errors.Join(err, m.root.Close())
		m.root = nil
	}
	return err
}
func (m *Monitor) now() (time.Time, error) {
	now := m.clock().UTC()
	if now.IsZero() || now.Before(m.state.observed) {
		return time.Time{}, fmt.Errorf("clock behind persisted monitor observation")
	}
	return now, nil
}

// Verifier binds the monitor to a specific store and creates a real Collector.
// Prepared verifiers become invalid after a recovery changes the source set.
func (m *Monitor) Verifier(storeBootstrapPin string, manifest, admission []byte, proposalID uint64, allowLoopbackHTTP bool) (*GuardedCollector, error) {
	return m.verifierForPurpose(storeBootstrapPin, manifest, admission, proposalID, allowLoopbackHTTP, false)
}

func (m *Monitor) verifierForPurpose(storeBootstrapPin string, manifest, admission []byte, proposalID uint64, allowLoopbackHTTP, installation bool) (*GuardedCollector, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.usable(); err != nil {
		return nil, err
	}
	if m.state.pending != nil || m.state.policyReady != nil {
		return nil, ErrQuarantined
	}
	if storeBootstrapPin != m.config.StoreBootstrapSHA256 {
		return nil, fmt.Errorf("monitor belongs to a different store")
	}
	c, err := NewCollector(manifest, admission, m.activePolicy(), proposalID, m.state.sources, rv.Digest(m.state.sources), allowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	c.installation = installation
	return &GuardedCollector{monitor: m, collector: c, collect: c.Collect}, nil
}

type GuardedCollector struct {
	monitor   *Monitor
	collector *Collector
	collect   func(context.Context, rv.GovernanceRequest, rv.ChainTrust, time.Time) ([]byte, rv.Checkpoint, error)
}

var _ rv.CheckpointVerifier = (*GuardedCollector)(nil)

func (g *GuardedCollector) VerifyCompletedUpgrade(ctx context.Context, req rv.GovernanceRequest, tr rv.ChainTrust, now time.Time) (rv.Checkpoint, error) {
	if g == nil || g.collector == nil || !g.collector.completedOnly || !g.collector.installation {
		return rv.Checkpoint{}, fmt.Errorf("initial installation requires a completed-only collector")
	}
	return g.VerifyCheckpoint(ctx, req, tr, now)
}

func (g *GuardedCollector) Close() {
	if g != nil && g.collector != nil {
		g.collector.Close()
	}
}
func (g *GuardedCollector) VerifyCheckpoint(ctx context.Context, req rv.GovernanceRequest, tr rv.ChainTrust, now time.Time) (rv.Checkpoint, error) {
	if g == nil || g.monitor == nil || g.collector == nil || g.collect == nil {
		return rv.Checkpoint{}, fmt.Errorf("missing guarded collector")
	}
	m := g.monitor
	m.mu.Lock()
	defer m.mu.Unlock()
	fail := func(err error) (rv.Checkpoint, error) { return rv.Checkpoint{}, err }
	if err := m.usable(); err != nil {
		return fail(err)
	}
	if m.state.pending != nil || m.state.policyReady != nil {
		return fail(ErrQuarantined)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	started, err := m.now()
	if err != nil {
		return fail(err)
	}
	if now.IsZero() || started.Before(now) || req.Channel != m.config.Channel || g.collector.sourcePin != rv.Digest(m.state.sources) || m.state.resumeTrust != nil && tr != *m.state.resumeTrust {
		return fail(fmt.Errorf("request, sources or retained recovery trust differ"))
	}
	if _, err := verifyReleaseInput(g.collector.manifest, g.collector.admission, m.activePolicy(), req, g.collector.proposalID, started); err != nil {
		return fail(err)
	}
	// Reserve room for intent, outcome and one possible recovery record.
	if m.remainingEvents() < 3 {
		return fail(fmt.Errorf("monitor journal full in current segment; signed journal rotation required"))
	}
	a := &Attempt{Request: req, Trust: tr, Manifest: bytes.Clone(g.collector.manifest), Admission: bytes.Clone(g.collector.admission), ProposalID: g.collector.proposalID, SourcesSHA256: g.collector.sourcePin, RegistryRequired: true, Installation: g.collector.installation, CompletedOnly: g.collector.completedOnly}
	if err := m.append(MonitorEvent{Attempt: a}, started); err != nil {
		return fail(err)
	}
	data, checkpoint, collectErr := g.collect(ctx, req, tr, started)
	finished, err := m.now()
	if err != nil {
		m.poisoned = true
		return fail(err)
	}
	o := &Outcome{Result: "accepted", Checkpoint: checkpoint, Collection: bytes.Clone(data)}
	if collectErr != nil {
		o = &Outcome{Result: "rejected", Reason: "collection rejected; no checkpoint accepted"}
		if errors.Is(collectErr, ErrWitnessConflict) {
			o.Result = "conflict"
			o.Reason = "authenticated witness conflict"
			var conflict *WitnessConflictError
			if errors.As(collectErr, &conflict) {
				o.Collection = bytes.Clone(conflict.Collection)
			}
		}
	}
	if err := m.append(MonitorEvent{Outcome: o}, finished); err != nil {
		return fail(err)
	}
	if collectErr != nil {
		return fail(collectErr)
	}
	// A slow disk can consume the proof's remaining lifetime. The saved outcome
	// describes its recorded observation; it is not itself release authorization.
	current, err := m.now()
	if err != nil {
		return fail(err)
	}
	audit, err := witnessedForPurpose(g.collector.manifest, g.collector.admission, data, m.activePolicy(), m.state.sources, rv.Digest(m.state.sources), false, g.collector.installation)
	if err != nil {
		return fail(err)
	}
	audit.base.completedOnly = g.collector.completedOnly
	if _, err := audit.VerifyCheckpoint(ctx, req, tr, current); err != nil {
		return fail(err)
	}
	return checkpoint, nil
}

// Recover consumes two maintainer signatures for this exact journal head. It
// changes only the pinned sources and quarantine state. It cannot change release
// policy, witness count, checkpoint, trust/freshness bounds, or a release store.
func (m *Monitor) Recover(record, sources, investigation []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.usable(); err != nil {
		return err
	}
	if m.state.pending == nil {
		return fmt.Errorf("no quarantined incident")
	}
	now, err := m.now()
	if err != nil {
		return err
	}
	if _, err := verifyRecovery(record, m.activeConfig(), m.pin, m.state.head, m.state.pending.Trust, sources, investigation, now); err != nil {
		return err
	}
	return m.append(MonitorEvent{Resolution: &Resolution{bytes.Clone(record), bytes.Clone(sources), bytes.Clone(investigation)}}, now)
}

// apply validates replayed transitions, including cryptographic proof replay at
// each recorded observation time. Historical replay never authorizes execution.
func (m *Monitor) apply(e MonitorEvent, raw []byte) error {
	now, err := exactTime(e.ObservedAt)
	schema := m.eventSchema(e)
	if err != nil || now.Before(m.state.observed) || e.Schema != schema || e.Sequence != m.state.sequence+1 || e.Sequence > MaxJournalEvents || e.Previous != m.state.head {
		return fmt.Errorf("damaged journal sequence, hash or time")
	}
	if e.Rotation == nil && m.remainingEvents() == 0 {
		return fmt.Errorf("monitor segment exceeds event limit")
	}
	kinds := 0
	for _, has := range []bool{e.Attempt != nil, e.Outcome != nil, e.Resolution != nil, e.Rotation != nil, e.ProfileChange != nil, e.PolicyActivate != nil, e.PolicyRetry, e.PolicySupersede != nil} {
		if has {
			kinds++
		}
	}
	if kinds != 1 {
		return fmt.Errorf("ambiguous journal transition")
	}
	if m.state.policyReady != nil && e.PolicyActivate == nil && !e.PolicyRetry && e.PolicySupersede == nil && e.Rotation == nil && e.Outcome == nil && e.Resolution == nil {
		return fmt.Errorf("policy adoption must be synchronized first")
	}
	if a := e.Attempt; a != nil {
		if a.CompletedOnly && (!a.Installation || !a.RegistryRequired || a.PolicyCandidate != nil || a.Request.Action != "software-upgrade" || !releaseVoteRequired(m.activePolicy(), a.Request.Channel)) {
			return fmt.Errorf("invalid initial installation attempt")
		}
		if a.RegistryRequired && a.PolicyCandidate != nil {
			return fmt.Errorf("release registry flag on a policy adoption attempt")
		}
		m.state.registryEvents = m.state.registryEvents || a.RegistryRequired
		m.state.installationEvents = m.state.installationEvents || a.Installation
		m.state.initialInstallationEvents = m.state.initialInstallationEvents || a.CompletedOnly
		if m.state.pending != nil || a.Request.Channel != m.config.Channel || a.SourcesSHA256 != rv.Digest(m.state.sources) || m.state.resumeTrust != nil && a.Trust != *m.state.resumeTrust {
			return fmt.Errorf("invalid attempt transition")
		}
		if a.PolicyCandidate != nil {
			c, err := pp.Parse(a.PolicyCandidate)
			if err != nil {
				return err
			}
			b, err := rp.ParseBootstrap(c.Bootstrap)
			if err != nil {
				return err
			}
			if a.Installation || a.Request != (rv.GovernanceRequest{ChainID: m.config.Policy.ChainID, Channel: m.config.Channel}) || a.ProposalID != 0 || len(a.Manifest) != 0 || len(a.Admission) != 0 {
				return fmt.Errorf("ambiguous policy attempt")
			}
			previous := m.state.policyCandidate
			if a.PolicyRefresh {
				if len(previous) == 0 || !bytes.Equal(a.PolicyCandidate, previous) {
					return fmt.Errorf("policy refresh cannot change adopted history")
				}
				previous = nil
			}
			if _, _, err := pp.Successor(a.PolicyCandidate, previous, m.config.Policy, b.Deployment, m.config.Channel); err != nil {
				return err
			}
			m.state.policyEvents = true
			m.state.policyRefreshEvents = m.state.policyRefreshEvents || a.PolicyRefresh
		} else {
			if a.PolicyRefresh || a.Installation && !a.RegistryRequired || (!a.RegistryRequired && !releaseVoteRequired(m.activePolicy(), a.Request.Channel)) {
				return fmt.Errorf("invalid release attempt")
			}
			if _, err := verifyReleaseInput(a.Manifest, a.Admission, m.activePolicy(), a.Request, a.ProposalID, now); err != nil {
				return err
			}
		}
		pin, bounds, err := chainTrust(a.Trust)
		if err != nil || !digestOK(pin.Hash) || bounds.Validate() != nil {
			return fmt.Errorf("invalid attempt trust")
		}
		m.state.pending = a
	} else if o := e.Outcome; o != nil {
		if m.state.pending == nil || m.state.conflict || len(o.Collection) > MaxCollection || len(o.Reason) > 256 {
			return fmt.Errorf("invalid outcome transition")
		}
		switch o.Result {
		case "accepted":
			if len(o.Collection) == 0 || !digestOK(o.Checkpoint.Hash) || o.Checkpoint.Height < 1 || o.Reason != "" {
				return fmt.Errorf("invalid accepted outcome")
			}
			if _, err := exactTime(o.Checkpoint.Time); err != nil {
				return err
			}
			if err := m.verifyOutcome(o, now); err != nil {
				return err
			}
			if m.state.pending.PolicyCandidate != nil {
				a, err := m.verifyPolicyCollection(context.Background(), m.state.pending.PolicyCandidate, o.Collection, m.state.pending.Trust, now, m.state.pending.PolicyRefresh, true)
				if err != nil {
					return err
				}
				m.state.policyReady = &policyReady{Adoption: a, Attempt: m.state.pending}
			}
			m.state.pending = nil
			m.state.resumeTrust = nil
		case "rejected":
			if len(o.Collection) != 0 || o.Checkpoint != (rv.Checkpoint{}) || o.Reason == "" {
				return fmt.Errorf("invalid rejected outcome")
			}
			m.state.pending = nil
		case "conflict":
			if o.Checkpoint != (rv.Checkpoint{}) || o.Reason == "" {
				return fmt.Errorf("invalid conflict outcome")
			}
			if err := m.verifyOutcome(o, now); err != nil {
				return err
			}
			m.state.conflict = true
		default:
			return fmt.Errorf("unknown outcome")
		}
	} else if e.PolicySupersede != nil {
		if err := m.validatePolicySupersession(e.PolicySupersede); err != nil {
			return err
		}
		m.state.pending = e.PolicySupersede
		m.state.policySupersedeEvents = true
	} else if e.PolicyRetry {
		if m.state.pending != nil || m.state.policyReady == nil {
			return fmt.Errorf("no policy available to retry")
		}
		m.state.pending = m.state.policyReady.Attempt
	} else if e.PolicyActivate != nil {
		if m.state.pending != nil || m.state.policyReady == nil {
			return fmt.Errorf("no policy ready for activation")
		}
		want, _ := rv.Canonical(m.state.policyReady.Adoption)
		got, _ := rv.Canonical(e.PolicyActivate)
		if !bytes.Equal(want, got) {
			return fmt.Errorf("policy activation differs from witnessed outcome")
		}
		m.state.policyCandidate = bytes.Clone(e.PolicyActivate.Candidate)
		m.state.policyReady = nil
		m.state.policyEvents = true
	} else if e.ProfileChange != nil {
		r, err := m.verifyProfileChange(e.ProfileChange, now)
		if err != nil {
			return err
		}
		if m.state.profileOrigin == "" {
			m.state.profileOrigin = rv.Digest(r.Body.PreviousProfile)
		}
		m.state.profileCurrent = rv.Digest(r.Body.NextProfile)
	} else if e.Rotation != nil {
		if _, err := m.verifyRotation(e.Rotation, now); err != nil {
			return err
		}
		// A rotation consumes the first slot of a new segment. It deliberately
		// leaves pending/conflict, retained trust and source bytes untouched.
		m.state.segmentStart = m.state.sequence
		m.state.rotations++
	} else {
		r := e.Resolution
		if m.state.pending == nil {
			return fmt.Errorf("unexpected recovery")
		}
		if _, err := verifyRecovery(r.Record, m.activeConfig(), m.pin, m.state.head, m.state.pending.Trust, r.Sources, r.Investigation, now); err != nil {
			return err
		}
		tr := m.state.pending.Trust
		m.state.resumeTrust = &tr
		m.state.sources = bytes.Clone(r.Sources)
		m.state.pending = nil
		m.state.conflict = false
	}
	m.state.sequence = e.Sequence
	m.state.head = rv.Digest(raw)
	m.state.observed = now
	m.state.files = append(append([]JournalFile(nil), m.state.files...), JournalFile{fmt.Sprintf("%06d.json", e.Sequence), rv.Digest(raw), len(raw)})
	return nil
}

func (m *Monitor) verifyOutcome(o *Outcome, now time.Time) error {
	p := m.state.pending
	if p.PolicyCandidate != nil {
		a, err := m.verifyPolicyCollection(context.Background(), p.PolicyCandidate, o.Collection, p.Trust, now, p.PolicyRefresh, true)
		if o.Result == "conflict" {
			if !errors.Is(err, ErrWitnessConflict) {
				return fmt.Errorf("policy conflict lacks authenticated evidence")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if a.Checkpoint != o.Checkpoint {
			return fmt.Errorf("policy outcome checkpoint mismatch")
		}
		return nil
	}
	a, err := witnessedForPurpose(p.Manifest, p.Admission, o.Collection, m.activePolicy(), m.state.sources, rv.Digest(m.state.sources), true, p.Installation)
	if err != nil {
		return err
	}
	a.base.completedOnly = p.CompletedOnly
	proof, err := decodeProof(a.base.proof)
	if err != nil || p.RegistryRequired && proof.Schema == LegacyProofSchema {
		return fmt.Errorf("required registry evidence absent from journal outcome")
	}
	checkpoint, err := a.VerifyCheckpoint(context.Background(), p.Request, p.Trust, now)
	if o.Result == "conflict" {
		if !errors.Is(err, ErrWitnessConflict) {
			return fmt.Errorf("journal conflict lacks authenticated conflicting evidence")
		}
		return nil
	}
	if err != nil {
		return err
	}
	if checkpoint != o.Checkpoint {
		return fmt.Errorf("journal checkpoint differs from proof")
	}
	return nil
}
