package governance

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const JournalArchiveSchema = "upside-witness-archive/1"
const RotatedJournalArchiveSchema = "upside-witness-archive/2"
const ProfileJournalArchiveSchema = "upside-witness-archive/3"

type JournalFile struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

// JournalArchive binds a complete prefix, never a pruned or resumable snapshot.
// Its fingerprint must be retained separately to detect substitution/truncation.
type JournalArchive struct {
	Schema     string        `json:"schema"`
	Monitor    MonitorStatus `json:"monitor"`
	ObservedAt string        `json:"observed_at"`
	Files      []JournalFile `json:"files"`
}

type JournalArchiveResult struct {
	Directory       string        `json:"directory"`
	ArchiveSHA256   string        `json:"archive_sha256"`
	Monitor         MonitorStatus `json:"monitor"`
	ObservedAt      string        `json:"observed_at"`
	RemainingEvents uint64        `json:"remaining_events"`
	NextSegment     uint64        `json:"next_segment"`
}

func journalStatus(m *Monitor) MonitorStatus {
	reason := ""
	if m.state.pending != nil {
		reason = "incomplete-attempt"
	}
	if m.state.conflict {
		reason = "authenticated-conflict"
	}
	if m.state.policyReady != nil && m.state.pending == nil {
		reason = "policy-adoption-pending"
	}
	return MonitorStatus{m.pin, m.state.head, m.state.sequence, rv.Digest(m.state.sources), m.state.pending != nil || m.state.policyReady != nil, reason}
}

func journalTime(m *Monitor) string {
	if m.state.observed.IsZero() {
		return ""
	}
	return m.state.observed.UTC().Format("2006-01-02T15:04:05.999999999Z07:00")
}

func journalEntries(r *os.Root, path string, limit int) ([]string, error) {
	d, err := r.Open(path)
	if err != nil {
		return nil, err
	}
	entries, err := d.ReadDir(limit + 1)
	closed := d.Close()
	if err != nil && err != io.EOF {
		return nil, err
	}
	if closed != nil {
		return nil, closed
	}
	if len(entries) > limit {
		return nil, fmt.Errorf("journal directory exceeds entry bound")
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	sort.Strings(names)
	return names, nil
}

func newJournalReplay(config []byte, pin string) (*Monitor, error) {
	c, err := parseMonitor(config, pin)
	if err != nil {
		return nil, err
	}
	m := &Monitor{config: c, pin: pin}
	m.state.head = pin
	m.state.sources, _ = rv.Canonical(c.Sources)
	return m, nil
}

func replayJournalEvent(ctx context.Context, m *Monitor, raw []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var event MonitorEvent
	if err := decodeCanonicalDocument(raw, maxMonitorEvent, &event); err != nil {
		return err
	}
	if err := m.apply(event, raw); err != nil {
		return err
	}
	return ctx.Err()
}

// ExportJournal holds the monitor lock, copies only configuration/events and
// replays every event before publishing archive.json last. No live state is
// written or pruned. A failed export preserves its partial directory for diagnosis.
func (m *Monitor) ExportJournal(ctx context.Context, destination string) (JournalArchiveResult, error) {
	return m.exportJournal(ctx, destination, func(string) error { return nil })
}

func (m *Monitor) exportJournal(ctx context.Context, destination string, step func(string) error) (JournalArchiveResult, error) {
	var result JournalArchiveResult
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.usable(); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if !canonicalClientPath(destination) {
		return result, fmt.Errorf("invalid archive destination")
	}
	parent, err := privateClientDirectory(filepath.Dir(destination))
	if err != nil {
		return result, err
	}
	defer parent.Close()
	config, err := monitorFile(m.root, "config.json", rv.MaxDocument)
	if err != nil {
		return result, err
	}
	replay, err := newJournalReplay(config, m.pin)
	if err != nil {
		return result, err
	}
	names, err := journalEntries(m.root, "events", MaxJournalEvents)
	if err != nil {
		return result, err
	}
	if uint64(len(names)) != m.state.sequence {
		return result, fmt.Errorf("journal changed since open")
	}
	for i, name := range names {
		if name != fmt.Sprintf("%06d.json", i+1) {
			return result, fmt.Errorf("missing or unexpected journal event")
		}
	}
	name := filepath.Base(destination)
	if err := parent.Mkdir(name, 0700); err != nil {
		return result, err
	}
	r, err := parent.OpenRoot(name)
	if err != nil {
		return result, err
	}
	defer r.Close()
	archive := JournalArchive{Schema: JournalArchiveSchema, Monitor: journalStatus(m), ObservedAt: journalTime(m), Files: []JournalFile{}}
	archive.Schema = journalSchema(m)
	copyFile := func(name string, raw []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := monitorWrite(r, name, raw); err != nil {
			return err
		}
		archive.Files = append(archive.Files, JournalFile{name, rv.Digest(raw), len(raw)})
		return step("after-archive-file-sync")
	}
	if err := copyFile("config.json", config); err != nil {
		return result, err
	}
	for _, name := range names {
		raw, err := monitorFile(m.root, "events/"+name, maxMonitorEvent)
		if err != nil {
			return result, err
		}
		if err := replayJournalEvent(ctx, replay, raw); err != nil {
			return result, err
		}
		if err := copyFile(name, raw); err != nil {
			return result, err
		}
	}
	if journalStatus(replay) != archive.Monitor || journalTime(replay) != archive.ObservedAt || journalFingerprint(replay) != journalFingerprint(m) {
		return result, fmt.Errorf("archive replay differs from open journal")
	}
	if err := monitorSync(r, "."); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	raw, err := rv.Canonical(archive)
	if err != nil || len(raw) > rv.MaxDocument {
		return result, fmt.Errorf("archive manifest exceeds bound")
	}
	if err := monitorWrite(r, "archive-pending", raw); err != nil {
		return result, err
	}
	if err := step("before-archive-marker"); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := r.Rename("archive-pending", "archive.json"); err != nil {
		return result, err
	}
	if err := step("after-archive-marker"); err != nil {
		return result, err
	}
	if err := monitorSync(r, "."); err != nil {
		return result, err
	}
	if err := monitorSync(parent, "."); err != nil {
		return result, err
	}
	return JournalArchiveResult{destination, rv.Digest(raw), archive.Monitor, archive.ObservedAt, replay.remainingEvents(), replay.nextSegment()}, nil
}

// Archive inputs may be shared read-only. Paths and all files must be real,
// bounded filesystem entries; no symlinks or special files are accepted.
func openJournalArchive(path string) (*os.Root, error) {
	if !canonicalClientPath(path) {
		return nil, fmt.Errorf("invalid archive directory")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, fmt.Errorf("archive directory must have no symlinks")
	}
	i, err := os.Lstat(path)
	if err != nil || !i.IsDir() {
		return nil, fmt.Errorf("archive directory missing")
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	opened, err := r.Stat(".")
	if err != nil || !os.SameFile(i, opened) {
		r.Close()
		return nil, fmt.Errorf("archive changed while opening")
	}
	return r, nil
}

func archiveFile(r *os.Root, name string, limit int) ([]byte, error) {
	i, err := r.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !i.Mode().IsRegular() || i.Size() < 1 || i.Size() > int64(limit) {
		return nil, fmt.Errorf("invalid bounded archive file: %s", name)
	}
	f, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(i, opened) {
		return nil, fmt.Errorf("archive file changed while opening")
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(raw) > limit {
		return nil, fmt.Errorf("archive file unavailable or oversized")
	}
	return raw, nil
}

// ReviewJournalArchive performs historical replay only. Authenticate BOTH pins
// independently; a hash supplied by the archive itself proves no provenance.
// No network, store, lock file, artifact or private key is used or created.
func ReviewJournalArchive(ctx context.Context, directory, archivePin, monitorPin string) (JournalArchiveResult, error) {
	var result JournalArchiveResult
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if !digestOK(archivePin) || !digestOK(monitorPin) {
		return result, fmt.Errorf("archive and monitor fingerprints required")
	}
	r, err := openJournalArchive(directory)
	if err != nil {
		return result, err
	}
	defer r.Close()
	raw, err := archiveFile(r, "archive.json", rv.MaxDocument)
	if err != nil {
		return result, err
	}
	if rv.Digest(raw) != archivePin {
		return result, fmt.Errorf("archive fingerprint mismatch")
	}
	var a JournalArchive
	if err := decodeCanonicalDocument(raw, rv.MaxDocument, &a); err != nil {
		return result, err
	}
	if (a.Schema != JournalArchiveSchema && a.Schema != RotatedJournalArchiveSchema && a.Schema != ProfileJournalArchiveSchema && a.Schema != PolicyJournalArchiveSchema && a.Schema != PolicyRefreshJournalArchiveSchema && a.Schema != RegistryJournalArchiveSchema && a.Schema != PolicySupersedeJournalArchiveSchema && a.Schema != InstallationJournalArchiveSchema && a.Schema != InitialInstallationJournalArchiveSchema) || a.Monitor.ConfigSHA256 != monitorPin || a.Monitor.Sequence > MaxJournalEvents || len(a.Files) != int(a.Monitor.Sequence)+1 {
		return result, fmt.Errorf("invalid archive scope or count")
	}
	names, err := journalEntries(r, ".", MaxJournalEvents+2)
	if err != nil {
		return result, err
	}
	want := []string{"archive.json", "config.json"}
	for i := uint64(1); i <= a.Monitor.Sequence; i++ {
		want = append(want, fmt.Sprintf("%06d.json", i))
	}
	sort.Strings(want)
	if len(names) != len(want) {
		return result, fmt.Errorf("missing or unexpected archive file")
	}
	for i := range want {
		if want[i] != names[i] {
			return result, fmt.Errorf("missing or unexpected archive file")
		}
	}
	var replay *Monitor
	for i, file := range a.Files {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		name, limit := "config.json", rv.MaxDocument
		if i > 0 {
			name, limit = fmt.Sprintf("%06d.json", i), maxMonitorEvent
		}
		if file.Name != name || !digestOK(file.SHA256) || file.Size < 1 || file.Size > limit {
			return result, fmt.Errorf("invalid archive file binding")
		}
		content, err := archiveFile(r, name, limit)
		if err != nil {
			return result, err
		}
		if len(content) != file.Size || rv.Digest(content) != file.SHA256 {
			return result, fmt.Errorf("archive file fingerprint or size mismatch")
		}
		if i == 0 {
			replay, err = newJournalReplay(content, monitorPin)
		} else {
			err = replayJournalEvent(ctx, replay, content)
		}
		if err != nil {
			return result, err
		}
	}
	if journalStatus(replay) != a.Monitor || journalTime(replay) != a.ObservedAt || journalFingerprint(replay) != archivePin {
		return result, fmt.Errorf("archive replay differs from declared state")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	return JournalArchiveResult{directory, archivePin, a.Monitor, a.ObservedAt, replay.remainingEvents(), replay.nextSegment()}, nil
}

// ExportJournal creates a new, named snapshot beside the enrolled store. It
// cannot overwrite state, free journal capacity, clear quarantine or restore it.
func (c *Client) ExportJournal(ctx context.Context, name string) (JournalArchiveResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.root == nil || c.store == nil || c.monitor == nil {
		return JournalArchiveResult{}, fmt.Errorf("client closed")
	}
	if !installationName.MatchString(name) {
		return JournalArchiveResult{}, fmt.Errorf("invalid journal archive name")
	}
	return c.monitor.ExportJournal(ctx, filepath.Join(c.profile.StateDirectory, "journal-"+name))
}
