package releasemetadata

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const maxHistoryArchive = 64 << 20

// Each archive preserves the exact records and the previous checkpoint. Public
// audit can follow ArchiveSHA256 links; ordinary open verifies the latest segment.
type historyArchive struct {
	Schema             string   `json:"schema"`
	ConfigSHA256       string   `json:"config_sha256"`
	PreviousCheckpoint []byte   `json:"previous_checkpoint"`
	Records            [][]byte `json:"records"`
}
type historyCheckpoint struct {
	Schema        string `json:"schema"`
	ConfigSHA256  string `json:"config_sha256"`
	Event         uint64 `json:"event"`
	ArchiveSHA256 string `json:"archive_sha256"`
	Record        []byte `json:"record"`
}
type HistoryArchiveResult struct {
	Schema           string `json:"schema"`
	Event            uint64 `json:"event"`
	ArchiveSHA256    string `json:"archive_sha256"`
	CheckpointSHA256 string `json:"checkpoint_sha256"`
}

func (m *Manager) archiveEvent() uint64 {
	if m.archive == nil {
		return 0
	}
	return m.archive.Event
}
func parseHistoryCheckpoint(raw []byte, pin string) (historyCheckpoint, State, error) {
	var c historyCheckpoint
	var envelope recordEnvelope
	if err := hf.Exact(raw, 2*maxLifecycle, &c); err != nil {
		return c, State{}, err
	}
	if c.Schema != "upside-metadata-history-checkpoint/1" || c.ConfigSHA256 != pin || c.Event == 0 || !hf.Digest(c.ArchiveSHA256) {
		return c, State{}, fmt.Errorf("invalid metadata archive checkpoint")
	}
	if err := hf.Exact(c.Record, maxLifecycle, &envelope); err != nil {
		return c, State{}, err
	}
	encoded, _ := rv.Canonical(envelope.State)
	s := envelope.State
	at, err := time.Parse(time.RFC3339Nano, s.Clock)
	if rv.Digest(encoded) != envelope.SHA256 || s.Schema != "upside-metadata-state/1" || s.ConfigSHA256 != pin || s.Event != c.Event || err != nil || at.UTC().Format(time.RFC3339Nano) != s.Clock {
		return c, s, fmt.Errorf("invalid archived metadata state")
	}
	for _, floor := range s.Floors {
		if floor < 0 {
			return c, s, fmt.Errorf("invalid archived metadata floor")
		}
	}
	return c, s, nil
}
func validateHistoryArchive(raw []byte, c historyCheckpoint, pin string) error {
	if rv.Digest(raw) != c.ArchiveSHA256 {
		return fmt.Errorf("metadata archive fingerprint mismatch")
	}
	var a historyArchive
	if err := hf.Exact(raw, maxHistoryArchive, &a); err != nil {
		return err
	}
	if a.Schema != "upside-metadata-history-archive/1" || a.ConfigSHA256 != pin || len(a.Records) == 0 || len(a.Records) > maxRecords {
		return fmt.Errorf("invalid metadata archive")
	}
	var last State
	previous := ""
	if len(a.PreviousCheckpoint) > 0 {
		anchor, s, err := parseHistoryCheckpoint(a.PreviousCheckpoint, pin)
		if err != nil {
			return err
		}
		last, previous = s, rv.Digest(anchor.Record)
	}
	for _, record := range a.Records {
		var e recordEnvelope
		if err := hf.Exact(record, maxLifecycle, &e); err != nil {
			return err
		}
		s := e.State
		encoded, _ := rv.Canonical(s)
		if e.SHA256 != rv.Digest(encoded) || s.Schema != "upside-metadata-state/1" || s.ConfigSHA256 != pin || s.Event != last.Event+1 || s.PreviousEvent != previous {
			return fmt.Errorf("metadata archive history gap or changed record")
		}
		if err := validateRootEvent(last, s); err != nil {
			return err
		}
		if err := validateScheduleEvent(last, s); err != nil {
			return err
		}
		at, err := time.Parse(time.RFC3339Nano, s.Clock)
		before, _ := time.Parse(time.RFC3339Nano, last.Clock)
		if err != nil || at.UTC().Format(time.RFC3339Nano) != s.Clock || last.Event > 0 && at.Before(before) {
			return fmt.Errorf("metadata archive clock rollback")
		}
		for role, floor := range s.Floors {
			if floor < last.Floors[role] || floor < 0 {
				return fmt.Errorf("metadata archive version rollback")
			}
		}
		last, previous = s, rv.Digest(record)
	}
	if last.Event != c.Event || !bytes.Equal(a.Records[len(a.Records)-1], c.Record) {
		return fmt.Errorf("metadata checkpoint differs from archived head")
	}
	return nil
}
func (m *Manager) loadHistoryCheckpoint() error {
	raw, err := cf.ReadAt(m.root, "history-checkpoint.json", 2*maxLifecycle)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	c, _, err := parseHistoryCheckpoint(raw, m.pin)
	if err != nil {
		return err
	}
	archives, err := child(m.root, "archives")
	if err != nil {
		return err
	}
	defer archives.Close()
	data, err := cf.ReadAt(archives, c.ArchiveSHA256+".json", maxHistoryArchive)
	if err != nil {
		return err
	}
	if err = validateHistoryArchive(data, c, m.pin); err != nil {
		return err
	}
	m.archive, m.archiveBytes = &c, raw
	return nil
}
func (m *Manager) checkHistoryCheckpoint() error {
	raw, err := cf.ReadAt(m.root, "history-checkpoint.json", 2*maxLifecycle)
	if m.archive == nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("metadata history checkpoint appeared or cannot be inspected; reopen")
	}
	if err != nil || !bytes.Equal(raw, m.archiveBytes) {
		return fmt.Errorf("metadata history checkpoint missing or changed")
	}
	archives, err := child(m.root, "archives")
	if err != nil {
		return err
	}
	defer archives.Close()
	data, err := cf.ReadAt(archives, m.archive.ArchiveSHA256+".json", maxHistoryArchive)
	if err != nil || rv.Digest(data) != m.archive.ArchiveSHA256 {
		return fmt.Errorf("metadata archive missing or changed")
	}
	return nil
}
func (m *Manager) historyStep(name string) error {
	if m.step != nil {
		if err := m.step(name); err != nil {
			m.closed = true
			return err
		}
	}
	return nil
}

// ArchiveHistory copies the completed history segment before atomically selecting
// its checkpoint. It preserves active/pending generations, expiry, uncertainty,
// global event numbers and every reserved version. No authority is refreshed.
// Pruning only removes redundant active-directory records already in the synced
// archive. Archives themselves are retained, including all previous links.
func (m *Manager) ArchiveHistory() (HistoryArchiveResult, error) {
	var result HistoryArchiveResult
	if err := m.usable(); err != nil {
		return result, err
	}
	if m.state.Event > m.archiveEvent() {
		archive := historyArchive{Schema: "upside-metadata-history-archive/1", ConfigSHA256: m.pin, PreviousCheckpoint: bytes.Clone(m.archiveBytes), Records: [][]byte{}}
		total := len(archive.PreviousCheckpoint)
		for n := m.archiveEvent() + 1; n <= m.state.Event; n++ {
			b, err := cf.ReadAt(m.records, fmt.Sprintf("%016d.json", n), maxLifecycle)
			if err != nil {
				return result, err
			}
			total += len(b)
			// JSON byte arrays use base64. Leave room for the envelope.
			if total > maxHistoryArchive/2 {
				return result, fmt.Errorf("metadata archive exceeds bound; archive more frequently")
			}
			archive.Records = append(archive.Records, b)
		}
		raw, err := rv.Canonical(archive)
		if err != nil || len(raw) > maxHistoryArchive {
			return result, fmt.Errorf("metadata archive exceeds bound")
		}
		checkpoint := historyCheckpoint{Schema: "upside-metadata-history-checkpoint/1", ConfigSHA256: m.pin, Event: m.state.Event, ArchiveSHA256: rv.Digest(raw), Record: archive.Records[len(archive.Records)-1]}
		if err = validateHistoryArchive(raw, checkpoint, m.pin); err != nil {
			return result, err
		}
		var current head
		if err = hf.Exact(m.head, 4096, &current); err != nil || current.Event != checkpoint.Event || current.SHA256 != rv.Digest(checkpoint.Record) {
			return result, fmt.Errorf("archive differs from current metadata head")
		}
		if err = m.root.Mkdir("archives", 0700); err != nil && !os.IsExist(err) {
			return result, err
		}
		archives, err := child(m.root, "archives")
		if err != nil {
			return result, err
		}
		err = hf.Put(archives, checkpoint.ArchiveSHA256+".json", raw, maxHistoryArchive, nil)
		archives.Close()
		if err != nil {
			return result, err
		}
		if err = cf.Sync(m.root); err != nil {
			return result, err
		}
		if err = m.historyStep("history-archive-synced"); err != nil {
			return result, err
		}
		encoded, err := rv.Canonical(checkpoint)
		if err != nil {
			return result, err
		}
		if err = replace(m.root, "history-checkpoint.json", encoded); err != nil {
			m.closed = true
			return result, err
		}
		m.archive, m.archiveBytes = &checkpoint, encoded
		if err = m.historyStep("history-checkpoint-synced"); err != nil {
			return result, err
		}
	}
	if err := m.pruneArchivedRecords(); err != nil {
		m.closed = true
		return result, err
	}
	if err := m.historyStep("history-records-pruned"); err != nil {
		return result, err
	}
	return HistoryArchiveResult{Schema: "upside-metadata-history-result/1", Event: m.archive.Event, ArchiveSHA256: m.archive.ArchiveSHA256, CheckpointSHA256: rv.Digest(m.archiveBytes)}, nil
}
func (m *Manager) pruneArchivedRecords() error {
	f, err := m.records.Open(".")
	if err != nil {
		return err
	}
	names, err := f.Readdirnames(2*maxRecords + 1)
	f.Close()
	if err != nil && err != io.EOF {
		return err
	}
	if len(names) > 2*maxRecords {
		return fmt.Errorf("metadata record directory exceeds bounds")
	}
	for _, name := range names {
		if strings.HasPrefix(name, ".handoff-") {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSuffix(name, ".json"), 10, 64)
		if err != nil || name != fmt.Sprintf("%016d.json", n) || n == 0 {
			return fmt.Errorf("unknown metadata record during archival")
		}
		if n > m.archiveEvent() {
			continue
		}
		info, err := m.records.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("archived active record redirected")
		}
		if err = m.records.Remove(name); err != nil {
			return err
		}
	}
	return cf.Sync(m.records)
}
