package submission

import (
	"bytes"
	"context"
	"errors"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func historyFixture(t *testing.T, count int) (*outboxFixture, string, string, *Store, []Record) {
	t.Helper()
	var records []Record
	var f *outboxFixture
	var checkpoint State
	for n := 0; n < count; n++ {
		candidate := newOutboxHistoryFixture(t, 0, nil, n)
		path, source := candidate.initialize()
		store := candidate.open(path)
		expirationStage(t, candidate, store, source, "broadcast")
		if _, err := store.Reconcile(context.Background(), source); err != nil {
			t.Fatal(err)
		}
		records = append(records, cloneRecord(store.state.History[0]))
		if n == 0 {
			f = candidate
			checkpoint = cloneState(store.state)
		}
		store.Close()
	}
	f.profile.Journal = &JournalEnrollment{ID: rv.Digest([]byte("history archive test")), InitialSequence: f.request.AccountSequence}
	f.rawProfile = canonical(t, f.profile)
	path, journal, _ := f.initializeJournal("worker")
	store := f.openJournal(path, journal)
	release, err := store.enter()
	if err != nil {
		t.Fatal(err)
	}
	next := cloneState(store.state)
	next.History = records
	next.Checkpoint = checkpoint.Checkpoint
	next.ObservedAt = f.now
	if err = store.save(next); err != nil {
		t.Fatal(err)
	}
	release()
	if err = store.validate(); err != nil {
		t.Fatal(err)
	}
	return f, path, journal, store, records
}
func historyPin(t *testing.T, s *Store) string { t.Helper(); return rv.Digest(canonical(t, s.state)) }

func TestHistoryArchivePreservesProofsReplayAndRecovery(t *testing.T) {
	f, path, journal, s, records := historyFixture(t, 3)
	before := cloneState(s.state)
	pin := historyPin(t, s)
	result, err := s.ArchiveHistory(context.Background(), pin)
	if err != nil {
		t.Fatal(err)
	}
	if result.Archived != 2 || result.Retained != 3 || len(s.state.History) != 1 || s.state.HistoryLength() != 3 {
		t.Fatal(result)
	}
	complete, err := s.completeHistory()
	if err != nil || !bytes.Equal(canonical(t, complete), canonical(t, records)) {
		t.Fatal("lost terminal proofs", err)
	}
	if s.state.Checkpoint != before.Checkpoint || s.state.ObservedAt != before.ObservedAt || s.state.Journal.Epoch != before.Journal.Epoch {
		t.Fatal("archive changed authority")
	}
	again, err := s.ArchiveHistory(context.Background(), pin)
	if err != nil || again != result {
		t.Fatal("exact retry", err)
	}
	for _, record := range records {
		p := serviceProgress("worker", record.RequestSHA256, s.state)
		if p.Phase != "confirmed" || p.ProposalID != record.Receipt.ProposalID || p.TxSHA256 != record.TxSHA256 {
			t.Fatal("archived service outcome lost", p)
		}
		if err = s.WithTerminalRequest(record.RequestSHA256, func(got Record) error {
			if !bytes.Equal(canonical(t, got), canonical(t, record)) {
				t.Fatal("retirement changed proof")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	source := &fixtureSource{f: f, accepted: filepath.Join(t.TempDir(), "accepted")}
	if _, err = s.Prepare(context.Background(), f.rawRequest, rv.Digest(f.rawRequest), f.files, source); err == nil {
		t.Fatal("archived candidate resubmitted")
	}
	s.Close()
	s = f.openJournal(path, journal)
	if s.state.HistoryLength() != 3 {
		t.Fatal("reopen lost archive")
	}
	s.Close()
	restored := filepath.Join(filepath.Dir(path), "restored")
	f.recoverJournal(restored, journal)
	recovered := f.openJournal(restored, journal)
	complete, err = recovered.completeHistory()
	if err != nil || !bytes.Equal(canonical(t, complete), canonical(t, records)) || recovered.state.Recovery.Phase != "restored" {
		t.Fatal("journal loss recovery dropped history", err)
	}
	if sequence, err := recovered.recoverySequence(complete); err != nil || sequence != f.request.AccountSequence+3 {
		t.Fatal("recovery account sequence changed", sequence, err)
	}
	if _, err = recovered.ArchiveHistory(context.Background(), historyPin(t, recovered)); err == nil {
		t.Fatal("unactivated recovery archived")
	}
}

func TestHistoryArchiveExtendsActiveCapacity(t *testing.T) {
	f, _, _, s, records := historyFixture(t, MaxHistory)
	next := newOutboxHistoryFixture(t, 0, nil, MaxHistory)
	source := &fixtureSource{f: f, accepted: filepath.Join(t.TempDir(), "accepted")}
	if _, err := s.Prepare(context.Background(), next.rawRequest, rv.Digest(next.rawRequest), next.files, source); err == nil {
		t.Fatal("full active history accepted new work")
	}
	if _, err := s.ArchiveHistory(context.Background(), historyPin(t, s)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Prepare(context.Background(), next.rawRequest, rv.Digest(next.rawRequest), next.files, source); err != nil {
		t.Fatal("archive did not reopen active capacity", err)
	}
	if s.state.Pending == nil || s.state.Pending.RequestSHA256 != rv.Digest(next.rawRequest) || s.state.HistoryLength() != MaxHistory {
		t.Fatal("request/history changed")
	}
	if complete, err := s.completeHistory(); err != nil || !bytes.Equal(canonical(t, complete), canonical(t, records)) {
		t.Fatal("capacity reset history", err)
	}
}

func TestHistoryArchiveRejectsLostChangedAndUnenrolledState(t *testing.T) {
	for _, which := range []string{"local-missing", "journal-missing", "local-changed", "journal-changed", "index", "source-pin", "standalone"} {
		t.Run(which, func(t *testing.T) {
			f, path, journal, s, _ := historyFixture(t, 3)
			if which == "source-pin" {
				if _, err := s.ArchiveHistory(context.Background(), rv.Digest([]byte("wrong"))); err == nil {
					t.Fatal("wrong source accepted")
				}
				return
			}
			if which == "standalone" {
				s.state.Journal = nil
				if _, err := s.ArchiveHistory(context.Background(), historyPin(t, s)); err == nil {
					t.Fatal("unreplicated archive accepted")
				}
				return
			}
			result, err := s.ArchiveHistory(context.Background(), historyPin(t, s))
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(path, historyArchiveName(result.ArchiveSHA256))
			if which == "journal-missing" || which == "journal-changed" {
				target = filepath.Join(journal, historyArchiveName(result.ArchiveSHA256))
			}
			switch which {
			case "local-missing", "journal-missing":
				if err = os.Remove(target); err != nil {
					t.Fatal(err)
				}
			case "local-changed", "journal-changed":
				if err = os.WriteFile(target, []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "index":
				s.state.HistoryArchives[0].Members[0].Progress.ProposalID++
			}
			if _, err = s.Status(); err == nil {
				t.Fatal("active process accepted damaged history")
			}
			if which == "index" {
				return
			}
			s.Close()
			if other, err := OpenJournaled(path, journal, f.rawProfile, rv.Digest(f.rawProfile)); err == nil {
				other.Close()
				t.Fatal("reopen accepted damaged history")
			}
		})
	}
}

func TestHistoryArchiveRetainsUncertainPending(t *testing.T) {
	f, _, _, s, _ := historyFixture(t, 3)
	next := newOutboxHistoryFixture(t, 0, nil, 3)
	source := &fixtureSource{f: f, accepted: filepath.Join(t.TempDir(), "accepted")}
	if _, err := s.Prepare(context.Background(), next.rawRequest, rv.Digest(next.rawRequest), next.files, source); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportSigned(context.Background(), next.signed, next.files, source); err != nil {
		t.Fatal(err)
	}
	source.lost = true
	if err := s.Broadcast(context.Background(), next.files, source, false); err == nil {
		t.Fatal("fixture did not lose broadcast response")
	}
	if s.state.Pending.Phase != "broadcast" || s.state.Pending.Attempts != 1 {
		t.Fatal("uncertain broadcast was not retained")
	}
	before := canonical(t, s.state.Pending)
	if _, err := s.ArchiveHistory(context.Background(), historyPin(t, s)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, canonical(t, s.state.Pending)) {
		t.Fatal("archival changed pending request")
	}
}

func TestHistoryArchiveProcessDeath(t *testing.T) {
	for _, point := range []string{"history-journal-copy-durable", "history-local-copy-durable", "before-journal-rename", "after-journal-rename", "after-journal-sync", "journal-durable", "before-rename", "after-rename", "after-sync", "history-state-durable"} {
		t.Run(point, func(t *testing.T) {
			f, path, journal, s, records := historyFixture(t, 3)
			pin := historyPin(t, s)
			profile := filepath.Join(filepath.Dir(path), "profile.json")
			if err := os.WriteFile(profile, f.rawProfile, 0600); err != nil {
				t.Fatal(err)
			}
			s.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestHistoryArchiveCrashChild$")
			cmd.Env = []string{"PATH=/usr/bin:/bin", "HISTORY_CRASH_PATH=" + path, "HISTORY_CRASH_JOURNAL=" + journal, "HISTORY_CRASH_PROFILE=" + profile, "HISTORY_CRASH_POINT=" + point, "HISTORY_CRASH_PIN=" + pin}
			output, err := cmd.CombinedOutput()
			var exited *exec.ExitError
			if !errors.As(err, &exited) || exited.ExitCode() != 74 {
				t.Fatalf("missed process death: %v %s", err, output)
			}
			// Before journal commit, retry the exact operation. Between journal and
			// outbox commits, the old process must be fenced rather than silently fixed.
			s, err = OpenJournaled(path, journal, f.rawProfile, rv.Digest(f.rawProfile))
			gap := point == "after-journal-rename" || point == "after-journal-sync" || point == "journal-durable" || point == "before-rename"
			if gap {
				if err == nil {
					s.Close()
					t.Fatal("stale outbox reopened during archive commit gap")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				result, e := s.ArchiveHistory(context.Background(), pin)
				if e != nil || result.Archived != 2 || result.Retained != 3 {
					t.Fatal("exact retry failed", result, e)
				}
				s.Close()
			}
			dest := filepath.Join(filepath.Dir(path), "recovered")
			f.recoverJournal(dest, journal)
			s = f.openJournal(dest, journal)
			complete, err := s.completeHistory()
			if err != nil || !bytes.Equal(canonical(t, complete), canonical(t, records)) || s.state.HistoryLength() != 3 {
				t.Fatal("process death lost proofs", err)
			}
			if s.state.Recovery.Phase != "restored" || s.submissionEnabled() == nil {
				t.Fatal("recovery resumed submission")
			}
			if prior, e := OpenJournaled(path, journal, f.rawProfile, rv.Digest(f.rawProfile)); e == nil {
				prior.Close()
				t.Fatal("pre-recovery outbox retained authority")
			}
		})
	}
}

func TestHistoryArchiveCrashChild(t *testing.T) {
	path := os.Getenv("HISTORY_CRASH_PATH")
	if path == "" {
		t.Skip("process death helper")
	}
	profile, err := os.ReadFile(os.Getenv("HISTORY_CRASH_PROFILE"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := OpenJournaled(path, os.Getenv("HISTORY_CRASH_JOURNAL"), profile, rv.Digest(profile))
	if err != nil {
		t.Fatal(err)
	}
	s.step = func(point string) {
		if point == os.Getenv("HISTORY_CRASH_POINT") {
			os.Exit(74)
		}
	}
	if _, err = s.ArchiveHistory(context.Background(), os.Getenv("HISTORY_CRASH_PIN")); err != nil {
		t.Fatal(err)
	}
	t.Fatal("crash boundary not reached")
}

func TestHistoryArchiveRejectsRehashedForgedProof(t *testing.T) {
	f, path, journal, s, _ := historyFixture(t, 3)
	result, err := s.ArchiveHistory(context.Background(), historyPin(t, s))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(path, historyArchiveName(result.ArchiveSHA256)))
	if err != nil {
		t.Fatal(err)
	}
	archive := fixtureDecode[historyArchive](t, raw)
	archive.Records[0].Receipt.ProposalID++
	next := cloneState(s.state)
	next.HistoryArchives[0].Members[0], err = historyMember(archive.Records[0])
	if err != nil {
		t.Fatal(err)
	}
	raw = canonical(t, archive)
	next.HistoryArchives[0].SHA256 = rv.Digest(raw)
	s.Close()
	// An attacker who recomputes every plain checksum still cannot manufacture
	// an authenticated receipt for a different governance proposal.
	for _, dir := range []string{path, journal} {
		if err = os.WriteFile(filepath.Join(dir, historyArchiveName(rv.Digest(raw))), raw, 0600); err != nil {
			t.Fatal(err)
		}
		state, err := stateBytes(next)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "state.json"), state, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if other, err := OpenJournaled(path, journal, f.rawProfile, rv.Digest(f.rawProfile)); err == nil {
		other.Close()
		t.Fatal("rehashed forged execution proof accepted")
	}
}
