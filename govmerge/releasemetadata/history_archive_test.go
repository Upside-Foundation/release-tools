package releasemetadata

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func TestHistoryArchivePreservesPendingAndVersionFloors(t *testing.T) {
	i, keys, cfg, now := lifecycleFixture(t)
	path, m := newManager(t, cfg, now)
	p, e := m.Reserve(i, now)
	if e != nil {
		t.Fatal(e)
	}
	before, _ := m.Status()
	first, e := m.ArchiveHistory()
	if e != nil {
		t.Fatal(e)
	}
	after, _ := m.Status()
	if !bytes.Equal(canon(t, before), canon(t, after)) {
		t.Fatal("archive changed operational state")
	}
	repeated, e := m.ArchiveHistory()
	if e != nil || repeated != first {
		t.Fatal("archive retry changed identity", e)
	}
	m.Close()
	m, e = OpenManager(path, cfg, rv.Digest(cfg))
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	retried, e := m.Reserve(i, now)
	if e != nil || retried.RequestSHA256 != p.RequestSHA256 {
		t.Fatal("pending signing request changed", e)
	}
	p = completeSignatures(t, m, i, keys, p, now)
	if _, e = m.Activate(i, p.PlanSHA256, now); e != nil {
		t.Fatal(e)
	}
	second, e := m.ArchiveHistory()
	if e != nil || second.Event <= first.Event || second.ArchiveSHA256 == first.ArchiveSHA256 {
		t.Fatal("archive chain did not advance", e)
	}
	archived := decodeTest[historyArchive](t, readTest(t, filepath.Join(path, "archives", second.ArchiveSHA256+".json")))
	previous, _, e := parseHistoryCheckpoint(archived.PreviousCheckpoint, rv.Digest(cfg))
	if e != nil || previous.ArchiveSHA256 != first.ArchiveSHA256 {
		t.Fatal("archive chain lost", e)
	}
	m.Close()
	m, e = OpenManager(path, cfg, rv.Digest(cfg))
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if _, e = m.Reserve(i, now.Add(51*time.Second)); e != nil || m.state.Floors != [3]int64{1, 1, 2} {
		t.Fatal("archival reused a reserved metadata version", e)
	}
	if _, e = os.Stat(filepath.Join(path, "repository", "metadata", "1.targets.json")); e != nil {
		t.Fatal("archival removed public metadata", e)
	}
}

func TestHistoryArchivePreservesUncertainActivation(t *testing.T) {
	i, keys, cfg, now := lifecycleFixture(t)
	path, m := newManager(t, cfg, now)
	p, e := m.Reserve(i, now)
	if e != nil {
		t.Fatal(e)
	}
	p = completeSignatures(t, m, i, keys, p, now)
	m.Close()
	crash(t, path, i, cfg, "activate", "timestamp-activated", now)
	m, e = OpenManager(path, cfg, rv.Digest(cfg))
	if e != nil {
		t.Fatal(e)
	}
	if m.state.Pending == nil || !m.state.Pending.Activating {
		t.Fatal("lost uncertain effect")
	}
	if _, e = m.ArchiveHistory(); e != nil {
		t.Fatal(e)
	}
	m.Close()
	m, e = OpenManager(path, cfg, rv.Digest(cfg))
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if e = m.Abandon(p.PlanSHA256, now); e == nil {
		t.Fatal("archive cleared activation uncertainty")
	}
	if _, e = m.Activate(i, p.PlanSHA256, now.Add(2*time.Hour)); e != nil {
		t.Fatal("historical reconciliation failed", e)
	}
	if _, e = m.Reserve(i, now.Add(2*time.Hour)); e == nil {
		t.Fatal("archival renewed expired authority")
	}
}

func TestHistoryArchiveCrashProcess(t *testing.T) {
	path := os.Getenv("METADATA_ARCHIVE_TEST_STATE")
	if path == "" {
		t.Skip("subprocess helper")
	}
	cfg := readTest(t, filepath.Join(filepath.Dir(path), "config.json"))
	m, e := OpenManager(path, cfg, rv.Digest(cfg))
	if e != nil {
		t.Fatal(e)
	}
	m.step = func(step string) error {
		if step == os.Getenv("METADATA_ARCHIVE_TEST_PHASE") {
			os.Exit(88)
		}
		return nil
	}
	_, e = m.ArchiveHistory()
	t.Fatal("crash not reached", e)
}
func TestHistoryArchiveProcessDeath(t *testing.T) {
	for _, phase := range []string{"history-archive-synced", "history-checkpoint-synced", "history-records-pruned"} {
		t.Run(phase, func(t *testing.T) {
			i, _, cfg, now := lifecycleFixture(t)
			path, m := newManager(t, cfg, now)
			p, e := m.Reserve(i, now)
			if e != nil {
				t.Fatal(e)
			}
			before, _ := m.Status()
			m.Close()
			writeTest(t, filepath.Join(filepath.Dir(path), "config.json"), cfg)
			cmd := exec.Command(os.Args[0], "-test.run=^TestHistoryArchiveCrashProcess$")
			cmd.Env = append(os.Environ(), "METADATA_ARCHIVE_TEST_STATE="+path, "METADATA_ARCHIVE_TEST_PHASE="+phase)
			out, e := cmd.CombinedOutput()
			if exit, ok := e.(*exec.ExitError); !ok || exit.ExitCode() != 88 {
				t.Fatalf("unexpected crash: %v %s", e, out)
			}
			m, e = OpenManager(path, cfg, rv.Digest(cfg))
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close()
			after, _ := m.Status()
			if !bytes.Equal(canon(t, before), canon(t, after)) {
				t.Fatal("crash recovery changed pending authority")
			}
			if _, e = m.ArchiveHistory(); e != nil {
				t.Fatal("archive resume failed", e)
			}
			got, e := m.Reserve(i, now)
			if e != nil || got.RequestSHA256 != p.RequestSHA256 {
				t.Fatal("resume allocated new signing request", e)
			}
			names, e := os.ReadDir(filepath.Join(path, "records"))
			if e != nil || len(names) != 0 {
				t.Fatal("redundant records not pruned", e)
			}
		})
	}
}
func TestHistoryArchiveLossAndSubstitutionFailClosed(t *testing.T) {
	for _, kind := range []string{"checkpoint missing", "checkpoint changed", "archive missing", "archive changed", "archive symlink", "head rollback", "next record missing"} {
		t.Run(kind, func(t *testing.T) {
			i, _, cfg, now := lifecycleFixture(t)
			path, m := newManager(t, cfg, now)
			oldHead := readTest(t, filepath.Join(path, "head.json"))
			if _, e := m.Reserve(i, now); e != nil {
				t.Fatal(e)
			}
			result, e := m.ArchiveHistory()
			if e != nil {
				t.Fatal(e)
			}
			archive := filepath.Join(path, "archives", result.ArchiveSHA256+".json")
			switch kind {
			case "checkpoint missing":
				os.Remove(filepath.Join(path, "history-checkpoint.json"))
			case "checkpoint changed":
				writeTest(t, filepath.Join(path, "history-checkpoint.json"), []byte("{}"))
			case "archive missing":
				os.Remove(archive)
			case "archive changed":
				writeTest(t, archive, []byte("{}"))
			case "archive symlink":
				os.Rename(archive, archive+".old")
				os.Symlink(archive+".old", archive)
			case "head rollback":
				writeTest(t, filepath.Join(path, "head.json"), oldHead)
			case "next record missing":
				if e = m.Abandon(planPin(m.state.Pending.Plan), now); e != nil {
					t.Fatal(e)
				}
				os.Remove(filepath.Join(path, "records", fmt.Sprintf("%016d.json", m.state.Event)))
			}
			if _, e = m.Status(); e == nil {
				t.Fatal("active manager ignored state loss")
			}
			m.Close()
			if other, e := OpenManager(path, cfg, rv.Digest(cfg)); e == nil {
				other.Close()
				t.Fatal("damaged archived state reopened")
			}
		})
	}
}
func TestHistoryArchiveContinuesPastActiveRecordLimit(t *testing.T) {
	_, _, cfg, now := lifecycleFixture(t)
	path, m := newManager(t, cfg, now)
	// Generate a contiguous inert history with a nonzero floor, using the same
	// persisted record format. No release effect is fabricated.
	state := m.state
	h := decodeTest[head](t, m.head)
	for n := uint64(2); n <= maxRecords; n++ {
		state.Event = n
		state.PreviousEvent = h.SHA256
		state.Floors = [3]int64{7, 8, 9}
		b := canon(t, recordEnvelope{state, rv.Digest(canon(t, state))})
		if e := hf.Put(m.records, fmt.Sprintf("%016d.json", n), b, maxLifecycle, nil); e != nil {
			t.Fatal(e)
		}
		h = head{n, rv.Digest(b)}
	}
	if e := replace(m.root, "head.json", canon(t, h)); e != nil {
		t.Fatal(e)
	}
	m.Close()
	m, e := OpenManager(path, cfg, rv.Digest(cfg))
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if e = m.save(m.state, now); e == nil {
		t.Fatal("unarchived capacity limit bypassed")
	}
	if _, e = m.ArchiveHistory(); e != nil {
		t.Fatal(e)
	}
	if e = m.save(m.state, now); e != nil {
		t.Fatal("archive failed to release active capacity", e)
	}
	if m.state.Event != maxRecords+1 || m.state.Floors != [3]int64{7, 8, 9} {
		t.Fatal("event or floors reset")
	}
	m.Close()
	m, e = OpenManager(path, cfg, rv.Digest(cfg))
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if m.state.Event != maxRecords+1 {
		t.Fatal("continuation lost")
	}
}
