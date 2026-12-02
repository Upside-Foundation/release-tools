package submission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// This opt-in harness uses ONLY dedicated disposable roots. The orchestrator
// must stop the source VM and attach the surviving journal volume to a new VM
// without the source outbox disk. It never formats, deletes or detaches storage.
// A passing test establishes observed filesystem behavior, not provider custody.
func TestQualificationStorage(t *testing.T) {
	phase := os.Getenv("SUBMISSION_STORAGE_PHASE")
	if phase == "" {
		t.Skip("requires disposable storage qualification roots and an explicit phase")
	}
	out, journal := os.Getenv("SUBMISSION_STORAGE_OUTBOX"), os.Getenv("SUBMISSION_STORAGE_JOURNAL")
	if !filepath.IsAbs(out) || !filepath.IsAbs(journal) || filepath.Clean(out) != out || filepath.Clean(journal) != journal || out == "/" || journal == "/" {
		t.Fatal("explicit canonical disposable roots required")
	}
	f := journalFixture(t)
	if phase == "denied" {
		if _, err := os.ReadFile(filepath.Join(journal, "worker", "state.json")); !errors.Is(err, os.ErrPermission) {
			t.Fatal("unrelated identity did not receive permission denial", err)
		}
		t.Log("journal read denied to unrelated UID")
		return
	}
	var osfs, jsfs syscall.Statfs_t
	if err := syscall.Statfs(out, &osfs); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Statfs(journal, &jsfs); err != nil {
		t.Fatal(err)
	}
	if osfs.Fsid == jsfs.Fsid {
		t.Fatal("qualification requires distinct outbox and journal filesystems")
	}
	t.Logf("phase=%s outbox_fs=%x journal_fs=%x outbox_type=%x journal_type=%x", phase, osfs.Fsid, jsfs.Fsid, osfs.Type, jsfs.Type)
	for _, role := range []string{"worker", "signer"} {
		path, jp := filepath.Join(out, role), filepath.Join(journal, role)
		src := &fixtureSource{f: f, accepted: filepath.Join(out, role+"-accepted")}
		switch phase {
		case "initialize":
			if err := InitializeJournaled(path, jp, role, f.rawProfile, rv.Digest(f.rawProfile)); err != nil {
				t.Fatal(err)
			}
			s := f.openJournal(path, jp)
			stage := "signed"
			if role == "signer" {
				stage = "handoff"
			}
			expirationStage(t, f, s, src, stage)
			// Validate OS locking from a second process, not a goroutine.
			release, err := s.journal.take()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestQualificationStorageLockChild$", "-test.v")
			cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=/tmp", "QUALIFICATION_LOCK_PATH=" + jp}
			b, err := cmd.CombinedOutput()
			release()
			if err != nil {
				t.Fatalf("lock child: %v %s", err, b)
			}
			t.Log(strings.TrimSpace(string(b)))
			s.Close()
		case "recover":
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("replacement outbox must be absent; never reuse source disk")
			}
			head := f.recoverJournal(path, jp)
			if head.Binding.Epoch != 1 {
				t.Fatal("unexpected source generation")
			}
			s := f.openJournal(path, jp)
			if s.state.Pending == nil || !bytes.Equal(s.state.Pending.Signed, f.signed) || s.submissionEnabled() == nil {
				t.Fatal("pending bytes lost or recovery enabled sending")
			}
			proof := &recoverySource{&expirationFixtureSource{fixtureSource: src, height: 14}}
			if _, err := s.ActivateRecovery(context.Background(), recoveryPin(t, s), proof); err == nil {
				t.Fatal("unresolved signature activated")
			}
			if _, err := s.ResolveExpired(context.Background(), rv.Digest(f.rawRequest), proof); err != nil {
				t.Fatal(err)
			}
			if _, err := s.ActivateRecovery(context.Background(), recoveryPin(t, s), proof); err != nil {
				t.Fatal(err)
			}
			if len(s.state.History) != 1 || s.state.Pending != nil || src.broadcasts != 0 {
				t.Fatal("recovery lost history or sent transaction")
			}
			s.Close()
		case "fenced":
			s, err := OpenJournaled(path, jp, f.rawProfile, rv.Digest(f.rawProfile))
			if err == nil {
				s.Close()
				t.Fatal("original outbox regained authority")
			}
			if !strings.Contains(err.Error(), "stale or fenced") {
				t.Fatal("unexpected old outbox error", err)
			}
		case "read-only":
			s, err := OpenJournaled(path, jp, f.rawProfile, rv.Digest(f.rawProfile))
			if err == nil {
				s.Close()
				t.Fatal("read-only journal enabled operation")
			}
			if !errors.Is(err, syscall.EROFS) {
				t.Fatal("not a filesystem read-only refusal", err)
			}
		case "verify":
			s := f.openJournal(path, jp)
			if s.state.Journal.Epoch != 2 || len(s.state.History) != 1 || s.state.Recovery.Phase != "active" || s.state.Pending != nil {
				t.Fatal("reboot lost recovered state")
			}
			if _, err := s.Prepare(context.Background(), f.rawRequest, rv.Digest(f.rawRequest), f.files, src); err == nil {
				t.Fatal("terminal request replayed")
			}
			s.Close()
		default:
			t.Fatal("unknown phase", phase)
		}
		t.Logf("%s %s passed; production/provider qualification remains pending", phase, role)
	}
}

func TestQualificationStorageLockChild(t *testing.T) {
	path := os.Getenv("QUALIFICATION_LOCK_PATH")
	if path == "" {
		t.Skip("lock helper")
	}
	f := journalFixture(t)
	if _, err := InspectJournal(path, f.rawProfile, rv.Digest(f.rawProfile)); err == nil || !strings.Contains(err.Error(), "already open") {
		t.Fatal("second process did not receive lock refusal", err)
	}
	fmt.Println("exclusive journal lock confirmed across processes")
}
