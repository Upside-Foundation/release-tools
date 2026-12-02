package governance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func archiveDestination(t *testing.T, name string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, name)
}

func recordedJournal(t *testing.T) (*Monitor, string) {
	t.Helper()
	source := "testdata/recovery-status"
	config, err := os.ReadFile(filepath.Join(source, "monitor-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "monitor")
	pin := rv.Digest(config)
	if err := InitializeMonitor(dir, config, pin); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 14; i++ {
		name := fmt.Sprintf("monitor-event-%06d.json", i)
		if i == 11 {
			name = "client-interrupted-event.json"
		}
		if i > 11 {
			name = fmt.Sprintf("client-recovery-event-%06d.json", i)
		}
		raw, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "events", fmt.Sprintf("%06d.json", i)), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := OpenMonitor(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m, dir
}

func TestArchiveReplaysCompleteRecordedHistoryWithoutChangingState(t *testing.T) {
	m, dir := recordedJournal(t)
	before, _ := m.Status()
	destination := archiveDestination(t, "archive")
	result, err := m.ExportJournal(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	if result.Monitor != before || result.RemainingEvents != 114 {
		t.Fatalf("wrong export: %+v", result)
	}
	after, _ := m.Status()
	if after != before {
		t.Fatal("export changed monitor")
	}
	_ = m.Close()
	reopened, err := OpenMonitor(dir, before.ConfigSHA256)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	status, _ := reopened.Status()
	if status != before {
		t.Fatal("export changed persisted monitor")
	}
	// Shared read-only evidence does not require access to the private live state.
	if err := os.Chmod(destination, 0555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(destination, 0700)
	reviewed, err := ReviewJournalArchive(context.Background(), destination, result.ArchiveSHA256, before.ConfigSHA256)
	if err != nil || reviewed != result {
		t.Fatalf("review: %+v %v", reviewed, err)
	}
	if _, err := m.ExportJournal(context.Background(), destination); err == nil {
		t.Fatal("closed monitor exported")
	}
}

func TestArchivePreservesIncidentAndRecovery(t *testing.T) {
	m, _, _, tr, now, _, pin, keys := controlledRecoveryFixture(t)
	before, _ := m.Status()
	first, err := m.ExportJournal(context.Background(), archiveDestination(t, "incident"))
	if err != nil {
		t.Fatal(err)
	}
	if first.Monitor != before || !first.Monitor.Quarantined {
		t.Fatal("export cleared incident")
	}
	reviewed, err := ReviewJournalArchive(context.Background(), first.Directory, first.ArchiveSHA256, pin)
	if err != nil || reviewed.Monitor != before {
		t.Fatalf("incident review: %v", err)
	}
	sources := bytes.Clone(m.state.sources)
	report := []byte("Investigated disposable interruption; retain trust.")
	record := signedResolution(t, m, tr, now, keys, sources, report)
	if err := m.Recover(canonical(t, record), sources, report); err != nil {
		t.Fatal(err)
	}
	second, err := m.ExportJournal(context.Background(), archiveDestination(t, "recovered"))
	if err != nil {
		t.Fatal(err)
	}
	if second.Monitor.Quarantined || second.Monitor.Sequence != 2 {
		t.Fatal("resolution missing")
	}
	if _, err := ReviewJournalArchive(context.Background(), second.Directory, second.ArchiveSHA256, pin); err != nil {
		t.Fatal(err)
	}
	if _, err := ReviewJournalArchive(context.Background(), first.Directory, second.ArchiveSHA256, pin); err == nil || !strings.Contains(err.Error(), "archive fingerprint mismatch") {
		t.Fatalf("truncated archive accepted: %v", err)
	}
}

func TestArchiveRejectsTamperingAndUnsafeInputs(t *testing.T) {
	for _, mode := range []string{"pin", "monitor", "config", "event", "missing", "extra", "symlink", "directory", "path", "size", "oversized", "schema", "noncanonical", "summary", "time", "signature", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			m, _ := recordedJournal(t)
			r, err := m.ExportJournal(context.Background(), archiveDestination(t, "archive"))
			if err != nil {
				t.Fatal(err)
			}
			before, _ := m.Status()
			manifestPath := filepath.Join(r.Directory, "archive.json")
			b, err := os.ReadFile(manifestPath)
			if err != nil {
				t.Fatal(err)
			}
			a := decode[JournalArchive](t, b)
			write := func(name string, raw []byte) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(r.Directory, name), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			pin, monitorPin := r.ArchiveSHA256, r.Monitor.ConfigSHA256
			ctx := context.Background()
			want := ""
			switch mode {
			case "pin":
				pin = rv.Digest([]byte("other"))
				want = "archive fingerprint mismatch"
			case "monitor":
				monitorPin = rv.Digest([]byte("other"))
				want = "invalid archive scope"
			case "config":
				write("config.json", []byte("{}"))
				want = "fingerprint or size"
			case "event":
				write("000001.json", []byte("{}"))
				want = "fingerprint or size"
			case "missing":
				if err := os.Remove(filepath.Join(r.Directory, "000001.json")); err != nil {
					t.Fatal(err)
				}
				want = "missing or unexpected archive file"
			case "extra":
				write("private-key", []byte("should never be included"))
				want = "missing or unexpected archive file"
			case "symlink":
				if err := os.Remove(filepath.Join(r.Directory, "000001.json")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("config.json", filepath.Join(r.Directory, "000001.json")); err != nil {
					t.Fatal(err)
				}
				want = "invalid bounded archive file"
			case "directory":
				if err := os.Remove(filepath.Join(r.Directory, "000001.json")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(filepath.Join(r.Directory, "000001.json"), 0700); err != nil {
					t.Fatal(err)
				}
				want = "invalid bounded archive file"
			case "path":
				a.Files[1].Name = "../outside"
				want = "invalid archive file binding"
			case "size":
				a.Files[1].Size = maxMonitorEvent + 1
				want = "invalid archive file binding"
			case "oversized":
				if err := os.Truncate(filepath.Join(r.Directory, "000001.json"), maxMonitorEvent+1); err != nil {
					t.Fatal(err)
				}
				want = "invalid bounded archive file"
			case "schema":
				a.Schema = "other"
				want = "invalid archive scope"
			case "summary":
				a.Monitor.Quarantined = true
				want = "replay differs"
			case "time":
				a.ObservedAt = "2020-01-01T00:00:00Z"
				want = "replay differs"
			case "noncanonical":
				b = append(b, ' ')
				write("archive.json", b)
				pin = rv.Digest(b)
				want = "canonical"
			case "signature":
				eventRaw, err := os.ReadFile(filepath.Join(r.Directory, "000001.json"))
				if err != nil {
					t.Fatal(err)
				}
				e := decode[MonitorEvent](t, eventRaw)
				admission := decode[rv.Admission](t, e.Attempt.Admission)
				admission.Signatures[0].Value = strings.Repeat("0", 128)
				e.Attempt.Admission = canonical(t, admission)
				changed := canonical(t, e)
				write("000001.json", changed)
				a.Files[1].SHA256 = rv.Digest(changed)
				a.Files[1].Size = len(changed)
				want = "signature"
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				want = "context canceled"
			}
			switch mode {
			case "path", "size", "schema", "summary", "time", "signature":
				b = canonical(t, a)
				write("archive.json", b)
				pin = rv.Digest(b)
			}
			if _, err := ReviewJournalArchive(ctx, r.Directory, pin, monitorPin); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("%s: expected %q, got %v", mode, want, err)
			}
			after, _ := m.Status()
			if after != before {
				t.Fatal("review altered live state")
			}
		})
	}
}

func TestArchiveRejectsCancellationAndSourceDamage(t *testing.T) {
	for _, mode := range []string{"canceled", "changed-source", "symlink-parent"} {
		t.Run(mode, func(t *testing.T) {
			m, source := recordedJournal(t)
			before, _ := m.Status()
			destination := archiveDestination(t, "rejected")
			ctx := context.Background()
			if mode == "canceled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if mode == "changed-source" {
				if err := os.WriteFile(filepath.Join(source, "events/000001.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "symlink-parent" {
				alias := filepath.Join(t.TempDir(), "alias")
				if err := os.Symlink(filepath.Dir(destination), alias); err != nil {
					t.Fatal(err)
				}
				destination = filepath.Join(alias, "rejected")
			}
			if _, err := m.ExportJournal(ctx, destination); err == nil {
				t.Fatal("invalid export accepted")
			}
			if _, err := os.Stat(filepath.Join(destination, "archive.json")); !os.IsNotExist(err) {
				t.Fatal("invalid export produced a completed manifest", err)
			}
			after, _ := m.Status()
			if after != before {
				t.Fatal("failed export changed monitor state")
			}
		})
	}
}

func TestArchiveFailuresKeepLiveJournalAndNeverReplaceOutput(t *testing.T) {
	for _, stage := range []string{"after-archive-file-sync", "before-archive-marker", "after-archive-marker"} {
		t.Run(stage, func(t *testing.T) {
			m, _ := recordedJournal(t)
			before, _ := m.Status()
			dir := archiveDestination(t, "partial")
			_, err := m.exportJournal(context.Background(), dir, func(at string) error {
				if at == stage {
					return errors.New("injected disk failure")
				}
				return nil
			})
			if err == nil || !strings.Contains(err.Error(), "injected disk failure") {
				t.Fatal(err)
			}
			after, _ := m.Status()
			if after != before {
				t.Fatal("failed export altered monitor")
			}
			if _, err := m.ExportJournal(context.Background(), dir); err == nil {
				t.Fatal("partial export overwritten")
			}
			manifest, readErr := os.ReadFile(filepath.Join(dir, "archive.json"))
			if stage == "after-archive-marker" {
				// A complete snapshot may survive a final sync error. It is usable
				// only after a fresh full review; the failed exporter reports no pin.
				if readErr != nil {
					t.Fatal(readErr)
				}
				if _, err := ReviewJournalArchive(context.Background(), dir, rv.Digest(manifest), before.ConfigSHA256); err != nil {
					t.Fatal(err)
				}
			} else if readErr == nil {
				t.Fatal("partial export has completion marker")
			}
			if _, err := m.ExportJournal(context.Background(), archiveDestination(t, "retry")); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestClientArchivePreservesStoreAndQuarantine(t *testing.T) {
	c, profile, pin, _, _ := clientIncidentFixture(t)
	before, _ := c.Status()
	for _, name := range []string{"../outside", "/absolute", "..", ""} {
		if _, err := c.ExportJournal(context.Background(), name); err == nil {
			t.Fatal("unsafe archive name accepted")
		}
	}
	r, err := c.ExportJournal(context.Background(), "incident-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReviewJournalArchive(context.Background(), r.Directory, r.ArchiveSHA256, before.Monitor.ConfigSHA256); err != nil {
		t.Fatal(err)
	}
	after, _ := c.Status()
	if after != before {
		t.Fatal("archive changed store or quarantine")
	}
	_ = c.Close()
	reopened, err := OpenClient(profile, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	after, _ = reopened.Status()
	if after != before {
		t.Fatal("archive changed persisted client")
	}
	if _, err := reopened.ExportJournal(context.Background(), "incident-1"); err == nil {
		t.Fatal("archive replaced")
	}
}

func TestArchiveWorksAtCapacityWithoutFreeingSpace(t *testing.T) {
	c, b, req, now, _ := testCollector(t, "", "")
	m, _, _, pin := monitorFixture(t, c, b, now)
	// Replay authentic admitted attempts and ordinary outages to the bound.
	a := &Attempt{Request: req, Trust: Trust(b), Manifest: c.manifest, Admission: c.admission, ProposalID: c.proposalID, SourcesSHA256: c.sourcePin}
	for i := 0; i < MaxMonitorEvents/2; i++ {
		if err := m.append(MonitorEvent{Attempt: a}, now); err != nil {
			t.Fatal(err)
		}
		if err := m.append(MonitorEvent{Outcome: &Outcome{Result: "rejected", Reason: "test outage"}}, now); err != nil {
			t.Fatal(err)
		}
	}
	r, err := m.ExportJournal(context.Background(), archiveDestination(t, "full"))
	if err != nil || r.RemainingEvents != 0 {
		t.Fatalf("full export: %+v %v", r, err)
	}
	if _, err := ReviewJournalArchive(context.Background(), r.Directory, r.ArchiveSHA256, pin); err != nil {
		t.Fatal(err)
	}
	g, err := m.Verifier(m.config.StoreBootstrapSHA256, c.manifest, c.admission, c.proposalID, true)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if _, err := g.VerifyCheckpoint(context.Background(), req, Trust(b), now); err == nil || !strings.Contains(err.Error(), "journal full") {
		t.Fatalf("export freed journal capacity: %v", err)
	}
}

func TestArchiveEmptyAndAuthenticatedConflict(t *testing.T) {
	c, b, req, now, calls := testCollector(t, "", "")
	m, g, _, pin := monitorFixture(t, c, b, now)
	empty, err := m.ExportJournal(context.Background(), archiveDestination(t, "empty"))
	if err != nil || empty.Monitor.Sequence != 0 || empty.ObservedAt != "" {
		t.Fatalf("empty: %+v %v", empty, err)
	}
	if _, err := ReviewJournalArchive(context.Background(), empty.Directory, empty.ArchiveSHA256, pin); err != nil {
		t.Fatal(err)
	}
	data, tr := conflictCollection(t, c, b)
	a, err := NewWitnessed(c.manifest, c.admission, data, c.policy, c.sourceBytes, c.sourcePin)
	if err != nil {
		t.Fatal(err)
	}
	g.collect = func(ctx context.Context, r rv.GovernanceRequest, tr rv.ChainTrust, now time.Time) ([]byte, rv.Checkpoint, error) {
		checkpoint, err := a.VerifyCheckpoint(ctx, r, tr, now)
		return nil, checkpoint, err
	}
	if _, err := g.VerifyCheckpoint(context.Background(), req, tr, now); !errors.Is(err, ErrWitnessConflict) {
		t.Fatal(err)
	}
	conflict, err := m.ExportJournal(context.Background(), archiveDestination(t, "conflict"))
	if err != nil || conflict.Monitor.Reason != "authenticated-conflict" {
		t.Fatalf("conflict: %+v %v", conflict, err)
	}
	reviewed, err := ReviewJournalArchive(context.Background(), conflict.Directory, conflict.ArchiveSHA256, pin)
	if err != nil || !reviewed.Monitor.Quarantined || calls.Load() != 0 {
		t.Fatalf("conflict review: %+v %v", reviewed, err)
	}
}
