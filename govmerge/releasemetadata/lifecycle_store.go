package releasemetadata

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const maxLifecycle = 8 << 20
const maxRecords = 4096

type Config struct {
	Schema               string `json:"schema"`
	Deployment           string `json:"deployment"`
	ChainID              string `json:"chain_id"`
	Channel              string `json:"channel"`
	ProfileSHA256        string `json:"profile_sha256"`
	RootSHA256           string `json:"root_sha256"`
	TargetsSeconds       int64  `json:"targets_seconds"`
	SnapshotSeconds      int64  `json:"snapshot_seconds"`
	TimestampSeconds     int64  `json:"timestamp_seconds"`
	RefreshBeforeSeconds int64  `json:"refresh_before_seconds"`
}
type Plan struct {
	Schema             string    `json:"schema"`
	ConfigSHA256       string    `json:"config_sha256"`
	PackageSHA256      string    `json:"package_sha256"`
	ManifestSHA256     string    `json:"manifest_sha256"`
	ReleaseSequence    uint64    `json:"release_sequence"`
	PreviousManifest   string    `json:"previous_manifest"`
	PreviousGeneration string    `json:"previous_generation"`
	Created            string    `json:"created"`
	FirstRole          int       `json:"first_role"`
	Versions           [3]int64  `json:"versions"`
	Expires            [3]string `json:"expires"`
	RootSHA256         string    `json:"root_sha256,omitempty"`
	ScheduleRevision   uint64    `json:"schedule_revision,omitempty"`
}
type Generation struct {
	Plan       Plan      `json:"plan"`
	Documents  [3][]byte `json:"documents"`
	Activating bool      `json:"activating"`
}
type State struct {
	Schema          string           `json:"schema"`
	ConfigSHA256    string           `json:"config_sha256"`
	Event           uint64           `json:"event"`
	PreviousEvent   string           `json:"previous_event"`
	Clock           string           `json:"clock"`
	Floors          [3]int64         `json:"floors"`
	Active          *Generation      `json:"active"`
	Pending         *Generation      `json:"pending"`
	RootRotations   []RootRotation   `json:"root_rotations,omitempty"`
	ScheduleChanges []ScheduleChange `json:"schedule_changes,omitempty"`
}
type head struct {
	Event  uint64 `json:"event"`
	SHA256 string `json:"sha256"`
}
type recordEnvelope struct {
	State  State  `json:"state"`
	SHA256 string `json:"sha256"`
}

// Manager owns one local metadata repository. A checksum/append history detects
// accidental loss, not a privileged operator rolling back every retained copy.
type Manager struct {
	root, records *os.Root
	lock          *os.File
	config        Config
	pin           string
	state         State
	head          []byte
	archive       *historyCheckpoint
	archiveBytes  []byte
	closed        bool
	step          func(string) error // internal tests only; never configured by CLI/env
}

func ParseConfig(raw []byte, pin string) (Config, error) {
	var c Config
	if !hf.Digest(pin) || rv.Digest(raw) != pin {
		return c, fmt.Errorf("metadata config fingerprint mismatch")
	}
	if err := hf.Exact(raw, rv.MaxDocument, &c); err != nil {
		return c, err
	}
	if c.Schema != "upside-metadata-lifecycle/1" || c.Deployment == "" || c.ChainID == "" || (c.Channel != "dev" && c.Channel != "testnet" && c.Channel != "main") || !hf.Digest(c.ProfileSHA256) || !hf.Digest(c.RootSHA256) || c.RefreshBeforeSeconds < 1 || c.TimestampSeconds <= c.RefreshBeforeSeconds || c.SnapshotSeconds < c.TimestampSeconds || c.TargetsSeconds < c.SnapshotSeconds || c.TargetsSeconds > 31*24*3600 {
		return c, fmt.Errorf("invalid metadata lifecycle configuration")
	}
	return c, nil
}
func planPin(p Plan) string { b, _ := rv.Canonical(p); return rv.Digest(b) }
func (m *Manager) Close() {
	if m.records != nil {
		m.records.Close()
	}
	if m.lock != nil {
		_ = syscall.Flock(int(m.lock.Fd()), syscall.LOCK_UN)
		m.lock.Close()
	}
	if m.root != nil {
		m.root.Close()
	}
	m.closed = true
}
func lockManager(path string, raw []byte, pin string, create bool) (*Manager, error) {
	c, err := ParseConfig(raw, pin)
	if err != nil {
		return nil, err
	}
	if err = hf.SafeDirectory(path); err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	m := &Manager{root: r, config: c, pin: pin}
	fail := func(e error) (*Manager, error) { m.Close(); return nil, e }
	flags := os.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if create {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := r.OpenFile("lock", flags, 0600)
	if err != nil {
		return fail(err)
	}
	m.lock = f
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return fail(fmt.Errorf("invalid metadata lock"))
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fail(fmt.Errorf("metadata manager already active: %w", err))
	}
	return m, nil
}
func child(r *os.Root, name string) (*os.Root, error) {
	i, err := r.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !i.IsDir() || i.Mode()&os.ModeSymlink != 0 || i.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("metadata directory missing, public or redirected")
	}
	return r.OpenRoot(name)
}
func replace(r *os.Root, name string, b []byte) error {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	tmp := ".pending-" + hex.EncodeToString(id[:])
	defer r.Remove(tmp)
	if err := cf.WriteAt(r, tmp, b); err != nil {
		return err
	}
	if i, err := r.Lstat(name); err == nil && !i.Mode().IsRegular() {
		return fmt.Errorf("mutable metadata redirected")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := r.Rename(tmp, name); err != nil {
		return err
	}
	return cf.Sync(r)
}

// Initialize only creates a new repository. It cannot reset an existing manager.
func Initialize(path string, raw []byte, pin string, now time.Time) error {
	if _, err := ParseConfig(raw, pin); err != nil {
		return err
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("canonical new state directory required")
	}
	if err := os.Mkdir(path, 0700); err != nil {
		return err
	}
	m, err := lockManager(path, raw, pin, true)
	if err != nil {
		return err
	}
	defer m.Close()
	if err = hf.Put(m.root, "config.json", raw, rv.MaxDocument, nil); err != nil {
		return err
	}
	for _, dir := range []string{"records", "repository"} {
		if err = m.root.Mkdir(dir, 0700); err != nil {
			return err
		}
	}
	repo, err := child(m.root, "repository")
	if err != nil {
		return err
	}
	defer repo.Close()
	for _, dir := range []string{"metadata", "targets"} {
		if err = repo.Mkdir(dir, 0700); err != nil {
			return err
		}
	}
	if err = cf.Sync(repo); err != nil {
		return err
	}
	if err = cf.Sync(m.root); err != nil {
		return err
	}
	m.records, err = child(m.root, "records")
	if err != nil {
		return err
	}
	initial := State{Schema: "upside-metadata-state/1", ConfigSHA256: pin, Clock: now.UTC().Format(time.RFC3339Nano)}
	return m.save(initial, now)
}

func OpenManager(path string, raw []byte, pin string) (*Manager, error) {
	m, err := lockManager(path, raw, pin, false)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (*Manager, error) { m.Close(); return nil, e }
	cfg, err := cf.ReadAt(m.root, "config.json", rv.MaxDocument)
	if err != nil || !bytes.Equal(cfg, raw) {
		return fail(fmt.Errorf("manager enrollment missing or changed"))
	}
	m.records, err = child(m.root, "records")
	if err != nil {
		return fail(err)
	}
	if err = m.loadHistoryCheckpoint(); err != nil {
		return fail(err)
	}
	m.head, err = cf.ReadAt(m.root, "head.json", 4096)
	if err != nil {
		return fail(fmt.Errorf("metadata head missing or damaged: %w", err))
	}
	var h head
	if err = hf.Exact(m.head, 4096, &h); err != nil || h.Event < 1 || !hf.Digest(h.SHA256) {
		return fail(fmt.Errorf("invalid metadata head"))
	}
	f, err := m.records.Open(".")
	if err != nil {
		return fail(err)
	}
	names, err := f.Readdirnames(2*maxRecords + 1)
	f.Close()
	if err != nil && err != io.EOF {
		return fail(err)
	}
	events := []string{}
	for _, name := range names {
		if strings.HasPrefix(name, ".handoff-") {
			continue
		}
		if len(name) != 21 || !strings.HasSuffix(name, ".json") {
			return fail(fmt.Errorf("unknown metadata history member"))
		}
		n, e := strconv.ParseUint(strings.TrimSuffix(name, ".json"), 10, 64)
		if e != nil || n == 0 || name != fmt.Sprintf("%016d.json", n) {
			return fail(fmt.Errorf("invalid metadata history filename"))
		}
		if n <= m.archiveEvent() {
			continue
		}
		events = append(events, name)
	}
	sort.Strings(events)
	if len(names) > 2*maxRecords || len(events) > maxRecords || uint64(len(events))+m.archiveEvent() < h.Event || h.Event < m.archiveEvent() {
		return fail(fmt.Errorf("metadata history lost or capacity reached"))
	}
	previous := ""
	var last State
	if m.archive != nil {
		var envelope recordEnvelope
		_ = hf.Exact(m.archive.Record, maxLifecycle, &envelope)
		last, previous = envelope.State, rv.Digest(m.archive.Record)
		if h.Event == last.Event && h.SHA256 != previous {
			return fail(fmt.Errorf("metadata head differs from archive checkpoint"))
		}
	}
	for n, name := range events {
		event := uint64(n+1) + m.archiveEvent()
		if name != fmt.Sprintf("%016d.json", event) {
			return fail(fmt.Errorf("metadata history gap"))
		}
		b, e := cf.ReadAt(m.records, name, maxLifecycle)
		if e != nil {
			return fail(e)
		}
		var envelope recordEnvelope
		if e = hf.Exact(b, maxLifecycle, &envelope); e != nil {
			return fail(e)
		}
		s := envelope.State
		stateBytes, e := rv.Canonical(s)
		if e != nil || rv.Digest(stateBytes) != envelope.SHA256 {
			return fail(fmt.Errorf("metadata record checksum mismatch"))
		}
		if s.Schema != "upside-metadata-state/1" || s.ConfigSHA256 != pin || s.Event != event || s.PreviousEvent != previous {
			return fail(fmt.Errorf("metadata history mismatch"))
		}
		if e = validateRootEvent(last, s); e != nil {
			return fail(e)
		}
		if e = validateScheduleEvent(last, s); e != nil {
			return fail(e)
		}
		for role := range s.Floors {
			if s.Floors[role] < 0 || (last.Event > 0 && s.Floors[role] < last.Floors[role]) {
				return fail(fmt.Errorf("metadata version rollback"))
			}
		}
		if last.Event > 0 {
			a, _ := time.Parse(time.RFC3339Nano, s.Clock)
			b, _ := time.Parse(time.RFC3339Nano, last.Clock)
			if a.Before(b) {
				return fail(fmt.Errorf("metadata clock rollback"))
			}
		}
		if at, e := time.Parse(time.RFC3339Nano, s.Clock); e != nil || at.UTC().Format(time.RFC3339Nano) != s.Clock {
			return fail(fmt.Errorf("invalid metadata clock"))
		}
		previous = rv.Digest(b)
		if s.Event == h.Event && previous != h.SHA256 {
			return fail(fmt.Errorf("metadata head differs from history"))
		}
		last = s
	}
	m.state = last
	if err = m.validateRootRotations(last); err != nil {
		return fail(err)
	}
	if err = m.validateScheduleChanges(last); err != nil {
		return fail(err)
	}
	// A fully synced reservation may precede a crashed head replacement. Recover
	// its existing bytes; never allocate another version for the same operation.
	recovered, _ := rv.Canonical(head{last.Event, previous})
	if !bytes.Equal(m.head, recovered) {
		if err = replace(m.root, "head.json", recovered); err != nil {
			return fail(err)
		}
		m.head = recovered
	}
	return m, nil
}
func (m *Manager) usable() error {
	if m.closed {
		return fmt.Errorf("metadata manager closed or uncertain; reopen")
	}
	if err := m.checkHistoryCheckpoint(); err != nil {
		return err
	}
	held, err := m.lock.Stat()
	if err != nil {
		return err
	}
	current, err := m.root.Lstat("lock")
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(held, current) {
		return fmt.Errorf("metadata lock lost or changed")
	}
	cfg, err := cf.ReadAt(m.root, "config.json", rv.MaxDocument)
	if err != nil || rv.Digest(cfg) != m.pin {
		return fmt.Errorf("metadata enrollment lost or changed")
	}
	b, err := cf.ReadAt(m.root, "head.json", 4096)
	if err != nil || !bytes.Equal(b, m.head) {
		return fmt.Errorf("metadata head lost or changed; no automatic reset")
	}
	var h head
	if err = hf.Exact(b, 4096, &h); err != nil {
		return err
	}
	var record []byte
	if m.archive != nil && h.Event == m.archive.Event {
		record = m.archive.Record
	} else {
		record, err = cf.ReadAt(m.records, fmt.Sprintf("%016d.json", h.Event), maxLifecycle)
	}
	if err != nil || rv.Digest(record) != h.SHA256 {
		return fmt.Errorf("metadata history lost or changed")
	}
	return nil
}
func (m *Manager) save(next State, now time.Time) error {
	if m.state.Event > 0 {
		if err := m.usable(); err != nil {
			return err
		}
	}
	at, err := time.Parse(time.RFC3339Nano, m.state.Clock)
	if m.state.Event > 0 && (err != nil || now.Before(at)) {
		return fmt.Errorf("metadata clock moved backwards")
	}
	if m.state.Event-m.archiveEvent() >= maxRecords {
		return fmt.Errorf("metadata history capacity reached; preserve and migrate state")
	}
	next.Event = m.state.Event + 1
	next.Clock = now.UTC().Format(time.RFC3339Nano)
	next.PreviousEvent = ""
	if m.state.Event > 0 {
		var h head
		_ = hf.Exact(m.head, 4096, &h)
		next.PreviousEvent = h.SHA256
	}
	if err := validateRootEvent(m.state, next); err != nil {
		return err
	}
	if err := m.validateRootRotations(next); err != nil {
		return err
	}
	if err := validateScheduleEvent(m.state, next); err != nil {
		return err
	}
	if err := m.validateScheduleChanges(next); err != nil {
		return err
	}
	stateBytes, err := rv.Canonical(next)
	if err != nil {
		return err
	}
	b, err := rv.Canonical(recordEnvelope{next, rv.Digest(stateBytes)})
	if err != nil || len(b) > maxLifecycle {
		return fmt.Errorf("metadata state exceeds bound")
	}
	if err = hf.Put(m.records, fmt.Sprintf("%016d.json", next.Event), b, maxLifecycle, nil); err != nil {
		m.closed = true
		return err
	}
	if m.step != nil {
		if err = m.step("record-synced"); err != nil {
			m.closed = true
			return err
		}
	}
	h, _ := rv.Canonical(head{next.Event, rv.Digest(b)})
	if err = replace(m.root, "head.json", h); err != nil {
		m.closed = true
		return err
	}
	m.state = next
	m.head = h
	if m.step != nil {
		if err = m.step("head-synced"); err != nil {
			m.closed = true
			return err
		}
	}
	return nil
}
func (m *Manager) Status() (State, error) {
	if err := m.usable(); err != nil {
		return State{}, err
	}
	b, _ := rv.Canonical(m.state)
	var out State
	if err := hf.Exact(b, maxLifecycle, &out); err != nil {
		return out, err
	}
	return out, nil
}
func versionName(version int64, role string) string {
	return strconv.FormatInt(version, 10) + "." + role + ".json"
}
