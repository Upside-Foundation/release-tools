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
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func journalFixture(t *testing.T) *outboxFixture {
	f := expirationFixture(t, nil)
	f.profile.Journal = &JournalEnrollment{ID: rv.Digest([]byte("public test recovery journal")), InitialSequence: f.request.AccountSequence}
	f.rawProfile = canonical(t, f.profile)
	return f
}
func (f *outboxFixture) initializeJournal(role string) (string, string, *fixtureSource) {
	f.t.Helper()
	parent := f.t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		f.t.Fatal(err)
	}
	path, journal := filepath.Join(parent, "outbox"), filepath.Join(parent, "journal")
	if err := InitializeJournaled(path, journal, role, f.rawProfile, rv.Digest(f.rawProfile)); err != nil {
		f.t.Fatal(err)
	}
	return path, journal, &fixtureSource{f: f, accepted: filepath.Join(parent, "accepted")}
}
func (f *outboxFixture) openJournal(path, journal string) *Store {
	f.t.Helper()
	s, err := OpenJournaled(path, journal, f.rawProfile, rv.Digest(f.rawProfile))
	if err != nil {
		f.t.Fatal(err)
	}
	s.clock = func() time.Time { return f.now }
	f.t.Cleanup(func() { s.Close() })
	return s
}
func (f *outboxFixture) recoverJournal(path, journal string) JournalHead {
	f.t.Helper()
	head, err := InspectJournal(journal, f.rawProfile, rv.Digest(f.rawProfile))
	if err != nil {
		f.t.Fatal(err)
	}
	if err := recoverJournal(context.Background(), path, journal, f.rawProfile, rv.Digest(f.rawProfile), head.SHA256, func() time.Time { return f.now }, nil); err != nil {
		f.t.Fatal(err)
	}
	return head
}

func TestJournalRecoversLostActiveStateAndFencesOldInstance(t *testing.T) {
	for _, phase := range []string{"prepared", "signed", "handoff", "broadcast"} {
		t.Run(phase, func(t *testing.T) {
			f := journalFixture(t)
			role := "worker"
			if phase == "handoff" {
				role = "signer"
			}
			path, journal, base := f.initializeJournal(role)
			old := f.openJournal(path, journal)
			expirationStage(t, f, old, base, phase)
			original := cloneRecord(*old.state.Pending)
			// Preserve the lost directory, but leave the live process holding its old
			// descriptor. Recovery must fence it through the surviving journal.
			if err := os.Rename(path, path+"-lost"); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(filepath.Dir(path), "restored")
			head := f.recoverJournal(dest, journal)
			if _, err := old.Status(); err == nil {
				t.Fatal("old live instance retained authority")
			}
			if err := old.Broadcast(context.Background(), f.files, base, true); err == nil {
				t.Fatal("old instance sent after fencing")
			}
			if _, err := old.Prepare(context.Background(), f.rawRequest, rv.Digest(f.rawRequest), f.files, base); err == nil {
				t.Fatal("old instance exported another signing request")
			}
			old.Close()
			if opened, err := OpenJournaled(path+"-lost", journal, f.rawProfile, rv.Digest(f.rawProfile)); err == nil {
				opened.Close()
				t.Fatal("stale disk copy reopened")
			}
			s := f.openJournal(dest, journal)
			if s.state.Journal.Epoch != head.Binding.Epoch+1 || !bytes.Equal(canonical(t, original), canonical(t, *s.state.Pending)) {
				t.Fatal("lost request identity")
			}
			backend := &testSigner{signed: f.signed}
			if _, err := SignerStep(context.Background(), s, nil, rv.Digest(f.rawRequest), nil, nil, backend); err == nil || backend.calls != 0 {
				t.Fatal("recovery signed again")
			}
			src := &recoverySource{&expirationFixtureSource{fixtureSource: base, height: 14}}
			if _, err := s.ActivateRecovery(context.Background(), recoveryPin(t, s), src); err == nil {
				t.Fatal("activated unresolved state")
			}
			if _, err := s.ResolveExpired(context.Background(), rv.Digest(f.rawRequest), src); err != nil {
				t.Fatal(err)
			}
			if _, err := s.ActivateRecovery(context.Background(), recoveryPin(t, s), src); err != nil {
				t.Fatal(err)
			}
			if s.state.Recovery.Phase != "active" || len(s.state.History) != 1 || base.broadcasts != beforeCount(phase) {
				t.Fatal("incorrect recovery outcome")
			}
			s.Close()
			s = f.openJournal(dest, journal)
			if _, err := s.Prepare(context.Background(), f.rawRequest, rv.Digest(f.rawRequest), f.files, src); err == nil {
				t.Fatal("history forgotten")
			}
		})
	}
}

func TestJournalPersistsBeforeLocalFailure(t *testing.T) {
	f := journalFixture(t)
	path, journal, base := f.initializeJournal("worker")
	s := f.openJournal(path, journal)
	s.step = func(label string) {
		if label == "journal-durable" {
			if err := os.Chmod(path, 0500); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := s.Prepare(context.Background(), f.rawRequest, rv.Digest(f.rawRequest), f.files, base); err == nil {
		t.Fatal("expected local persistence failure")
	}
	if !s.poisoned {
		t.Fatal("uncertain store remained usable")
	}
	s.Close()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	if opened, err := OpenJournaled(path, journal, f.rawProfile, rv.Digest(f.rawProfile)); err == nil {
		opened.Close()
		t.Fatal("older local state accepted")
	}
	dest := filepath.Join(filepath.Dir(path), "restored")
	f.recoverJournal(dest, journal)
	s = f.openJournal(dest, journal)
	if s.state.Pending == nil || s.state.Pending.Phase != "prepared" || s.state.Pending.RequestSHA256 != rv.Digest(f.rawRequest) || base.broadcasts != 0 {
		t.Fatal("journal did not retain conservative signing intent")
	}
}

func TestJournalMissingOrChangedStopsEffects(t *testing.T) {
	for _, mode := range []string{"missing-state", "changed-state", "replaced-directory", "missing-lock"} {
		t.Run(mode, func(t *testing.T) {
			f := journalFixture(t)
			path, journal, base := f.initializeJournal("signer")
			s := f.openJournal(path, journal)
			signing, err := s.Prepare(context.Background(), f.rawRequest, rv.Digest(f.rawRequest), f.files, base)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "missing-state":
				if err := os.Rename(filepath.Join(journal, "state.json"), filepath.Join(journal, "retained-state.json")); err != nil {
					t.Fatal(err)
				}
			case "changed-state":
				if err := os.WriteFile(filepath.Join(journal, "state.json"), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "replaced-directory":
				if err := os.Rename(journal, journal+"-old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(journal, 0700); err != nil {
					t.Fatal(err)
				}
			case "missing-lock":
				if err := os.Rename(filepath.Join(journal, "lock"), filepath.Join(journal, "retained-lock")); err != nil {
					t.Fatal(err)
				}
			}
			backend := &testSigner{signed: f.signed}
			if _, err = s.signWithBackend(context.Background(), backend, signing); err == nil || backend.calls != 0 {
				t.Fatal("signed without durable journal")
			}
			if err = s.ImportSigned(context.Background(), f.signed, f.files, base); err == nil {
				t.Fatal("imported without journal")
			}
			if _, err = s.Status(); err == nil {
				t.Fatal("reported usable journal")
			}
		})
	}
}

type blockingJournalSigner struct {
	entered, release chan struct{}
	signed           []byte
}

func (b *blockingJournalSigner) Sign(context.Context, SigningRequest) ([]byte, error) {
	close(b.entered)
	<-b.release
	return b.signed, nil
}

func TestJournalRecoveryCannotRaceSigningCall(t *testing.T) {
	f := journalFixture(t)
	path, journal, base := f.initializeJournal("signer")
	s := f.openJournal(path, journal)
	signing, err := s.Prepare(context.Background(), f.rawRequest, rv.Digest(f.rawRequest), f.files, base)
	if err != nil {
		t.Fatal(err)
	}
	head, err := InspectJournal(journal, f.rawProfile, rv.Digest(f.rawProfile))
	if err != nil {
		t.Fatal(err)
	}
	backend := &blockingJournalSigner{entered: make(chan struct{}), release: make(chan struct{}), signed: f.signed}
	done := make(chan error, 1)
	go func() { _, err := s.signWithBackend(context.Background(), backend, signing); done <- err }()
	<-backend.entered
	dest := filepath.Join(filepath.Dir(path), "restored")
	err = recoverJournal(context.Background(), dest, journal, f.rawProfile, rv.Digest(f.rawProfile), head.SHA256, func() time.Time { return f.now }, nil)
	close(backend.release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if err == nil {
		t.Fatal("recovery raced an in-flight signer")
	}
	f.recoverJournal(dest, journal)
	if err := s.ImportSigned(context.Background(), f.signed, f.files, base); err == nil {
		t.Fatal("old signer imported response after recovery")
	}
	s.Close()
	restored := f.openJournal(dest, journal)
	if restored.state.Pending.Phase != "prepared" {
		t.Fatal("unrecorded device response guessed")
	}
}

type blockingJournalSource struct {
	*fixtureSource
	entered, release chan struct{}
}

func (b *blockingJournalSource) Broadcast(ctx context.Context, p Profile, raw []byte) (string, error) {
	hash, err := b.fixtureSource.Broadcast(ctx, p, raw)
	close(b.entered)
	<-b.release
	return hash, err
}

func TestJournalRecoveryCannotRaceBroadcast(t *testing.T) {
	f := journalFixture(t)
	path, journal, base := f.initializeJournal("worker")
	s := f.openJournal(path, journal)
	expirationStage(t, f, s, base, "signed")
	head, err := InspectJournal(journal, f.rawProfile, rv.Digest(f.rawProfile))
	if err != nil {
		t.Fatal(err)
	}
	src := &blockingJournalSource{fixtureSource: base, entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- s.Broadcast(context.Background(), f.files, src, false) }()
	<-src.entered
	dest := filepath.Join(filepath.Dir(path), "restored")
	err = recoverJournal(context.Background(), dest, journal, f.rawProfile, rv.Digest(f.rawProfile), head.SHA256, func() time.Time { return f.now }, nil)
	close(src.release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if err == nil || !strings.Contains(err.Error(), "already open") {
		t.Fatal("recovery did not respect in-flight send lock", err)
	}
	f.recoverJournal(dest, journal)
	if err := s.Broadcast(context.Background(), f.files, src, true); err == nil {
		t.Fatal("stale broadcaster retried")
	}
	s.Close()
	restored := f.openJournal(dest, journal)
	if _, err := restored.Reconcile(context.Background(), base); err != nil {
		t.Fatal(err)
	}
	if base.broadcasts != 1 || len(restored.state.History) != 1 || restored.state.History[0].Receipt.ProposalID != 7 {
		t.Fatal("lost or duplicated committed submission")
	}
}

func TestJournalExternalEffectsRecheckFreshness(t *testing.T) {
	f := journalFixture(t)
	path, journal, base := f.initializeJournal("signer")
	s := f.openJournal(path, journal)
	signing, err := s.Prepare(context.Background(), f.rawRequest, rv.Digest(f.rawRequest), f.files, base)
	if err != nil {
		t.Fatal(err)
	}
	s.clock = func() time.Time { return f.now.Add(2 * time.Minute) }
	backend := &testSigner{signed: f.signed}
	if _, err := s.signWithBackend(context.Background(), backend, signing); err == nil || backend.calls != 0 {
		t.Fatal("stale observation reached signing device")
	}
	s.clock = func() time.Time { return f.now }
	if err := s.ImportSigned(context.Background(), f.signed, f.files, base); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Handoff(context.Background(), rv.Digest(f.rawRequest), f.files, base); err != nil {
		t.Fatal(err)
	}
	s.clock = func() time.Time { return f.now.Add(2 * time.Minute) }
	box := testMailbox(t, filepath.Join(filepath.Dir(path), "mailbox"))
	if err := s.publishSigned(context.Background(), box, rv.Digest(f.rawRequest), f.signed); err == nil {
		t.Fatal("stale handoff reached mailbox")
	}
	if _, err := box.ReadSigned(rv.Digest(f.rawRequest)); !errors.Is(err, ErrAwaitingSignature) {
		t.Fatal("signature escaped after expiry", err)
	}
}

func TestJournalEnrollmentAndRoleCannotBeDowngraded(t *testing.T) {
	f := journalFixture(t)
	path, journal, base := f.initializeJournal("worker")
	if opened, err := Open(path, f.rawProfile, rv.Digest(f.rawProfile)); err == nil {
		opened.Close()
		t.Fatal("journal omitted")
	}
	if err := Initialize(filepath.Join(filepath.Dir(path), "unreplicated"), f.rawProfile, rv.Digest(f.rawProfile)); err == nil {
		t.Fatal("enrolled profile initialized without journal")
	}
	s := f.openJournal(path, journal)
	expirationStage(t, f, s, base, "signed")
	if _, err := s.Handoff(context.Background(), rv.Digest(f.rawRequest), f.files, base); err == nil {
		t.Fatal("worker used signer role")
	}
	if _, err := s.Seal(context.Background(), recoveryPin(t, s)); err == nil {
		t.Fatal("journal authority replaced by sealed snapshot")
	}
	wrong := f.profile
	wrong.Journal = &JournalEnrollment{ID: strings.Repeat("a", 64), InitialSequence: f.request.AccountSequence}
	raw := canonical(t, wrong)
	if _, err := InspectJournal(journal, raw, rv.Digest(raw)); err == nil {
		t.Fatal("journal enrollment substituted")
	}
	if err := journalPaths(path, path); err == nil {
		t.Fatal("shared outbox and journal path")
	}
}

func TestJournalRecoveryRetriesAndEmptyOutbox(t *testing.T) {
	f := journalFixture(t)
	path, journal, base := f.initializeJournal("worker")
	s := f.openJournal(path, journal)
	before, err := InspectJournal(journal, f.rawProfile, rv.Digest(f.rawProfile))
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(filepath.Dir(path), "restored")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := recoverJournal(ctx, dest, journal, f.rawProfile, rv.Digest(f.rawProfile), before.SHA256, func() time.Time { return f.now }, nil); err == nil {
		t.Fatal("canceled recovery")
	}
	after, _ := InspectJournal(journal, f.rawProfile, rv.Digest(f.rawProfile))
	if after != before {
		t.Fatal("canceled recovery fenced writer")
	}
	f.recoverJournal(dest, journal)
	if err := recoverJournal(context.Background(), dest, journal, f.rawProfile, rv.Digest(f.rawProfile), before.SHA256, func() time.Time { return f.now }, nil); err != nil {
		t.Fatal("lost response retry", err)
	}
	s.Close()
	s = f.openJournal(dest, journal)
	src := &recoverySource{&expirationFixtureSource{fixtureSource: base, height: 14}}
	if _, err := s.ActivateRecovery(context.Background(), recoveryPin(t, s), src); err != nil {
		t.Fatal("empty recovery uses enrolled initial sequence", err)
	}
	s.Close()
	if err := recoverJournal(context.Background(), dest, journal, f.rawProfile, rv.Digest(f.rawProfile), before.SHA256, func() time.Time { return f.now }, nil); err != nil {
		t.Fatal("retry overwrote progressed recovery", err)
	}
	if err := recoverJournal(context.Background(), dest+"-clone", journal, f.rawProfile, rv.Digest(f.rawProfile), before.SHA256, func() time.Time { return f.now }, nil); err == nil {
		t.Fatal("old recovery pin created an active clone")
	}
}

func TestJournalProcessDeath(t *testing.T) {
	for _, op := range []string{"prepare", "import", "handoff", "broadcast", "receipt", "device", "recover"} {
		points := []string{"before-journal-rename", "after-journal-rename", "after-journal-sync", "journal-durable", "before-rename", "after-rename", "after-sync"}
		if op == "device" {
			points = []string{"after-device-sign"}
		}
		if op == "broadcast" {
			points = append(points, "after-broadcast")
		}
		if op == "recover" {
			points = []string{"before-journal-rename", "after-journal-rename", "after-journal-sync", "fence-durable", "before-destination-rename", "after-destination-rename", "after-destination-sync"}
		}
		for _, point := range points {
			t.Run(op+"/"+point, func(t *testing.T) {
				f := journalFixture(t)
				role := "worker"
				if op == "handoff" || op == "device" {
					role = "signer"
				}
				path, journal, base := f.initializeJournal(role)
				s := f.openJournal(path, journal)
				stage := "prepared"
				if op == "handoff" || op == "broadcast" {
					stage = "signed"
				}
				if op == "receipt" {
					stage = "broadcast"
				}
				if op != "prepare" {
					expirationStage(t, f, s, base, stage)
				}
				s.Close()
				cmd := exec.Command(os.Args[0], "-test.run=^TestJournalCrashChild$")
				cmd.Env = []string{"PATH=/usr/bin:/bin", "JOURNAL_CRASH_PATH=" + path, "JOURNAL_CRASH_JOURNAL=" + journal, "JOURNAL_CRASH_OPERATION=" + op, "JOURNAL_CRASH_POINT=" + point}
				out, err := cmd.CombinedOutput()
				var exited *exec.ExitError
				if !errors.As(err, &exited) || exited.ExitCode() != 74 {
					t.Fatalf("missed crash: %v %s", err, out)
				}
				head, err := InspectJournal(journal, f.rawProfile, rv.Digest(f.rawProfile))
				if err != nil {
					t.Fatal(err)
				}
				dest := filepath.Join(filepath.Dir(path), "recovered-after-crash")
				if err := recoverJournal(context.Background(), dest, journal, f.rawProfile, rv.Digest(f.rawProfile), head.SHA256, func() time.Time { return f.now }, nil); err != nil {
					t.Fatal(err)
				}
				s = f.openJournal(dest, journal)
				if s.submissionEnabled() == nil {
					t.Fatal("recovery resumed sending")
				}
				if op != "prepare" || point != "before-journal-rename" {
					if s.state.Pending == nil && len(s.state.History) == 0 {
						t.Fatal("lost signing intent")
					}
				}
				if op == "device" && s.state.Pending.Phase != "prepared" {
					t.Fatal("guessed missing device response")
				}
				if op == "broadcast" && point == "after-broadcast" {
					if s.state.Pending.Phase != "broadcast" || s.state.Pending.Attempts != 1 {
						t.Fatal("lost send intent")
					}
					if _, err := s.Reconcile(context.Background(), base); err != nil {
						t.Fatal("lost receipt recovery", err)
					}
				}
				if base.broadcasts != beforeCount(stage) {
					t.Fatal("recovery sent another transaction")
				}
			})
		}
	}
}

func TestJournalCrashChild(t *testing.T) {
	path, journal := os.Getenv("JOURNAL_CRASH_PATH"), os.Getenv("JOURNAL_CRASH_JOURNAL")
	if path == "" {
		t.Skip("process death helper")
	}
	f := journalFixture(t)
	s := f.openJournal(path, journal)
	step := func(label string) {
		if label == os.Getenv("JOURNAL_CRASH_POINT") {
			os.Exit(74)
		}
	}
	s.step = step
	base := &fixtureSource{f: f, accepted: filepath.Join(filepath.Dir(path), "accepted")}
	ctx := context.Background()
	var err error
	switch os.Getenv("JOURNAL_CRASH_OPERATION") {
	case "prepare":
		_, err = s.Prepare(ctx, f.rawRequest, rv.Digest(f.rawRequest), f.files, base)
	case "import":
		err = s.ImportSigned(ctx, f.signed, f.files, base)
	case "handoff":
		_, err = s.Handoff(ctx, rv.Digest(f.rawRequest), f.files, base)
	case "broadcast":
		err = s.Broadcast(ctx, f.files, base, false)
	case "receipt":
		_, err = s.Reconcile(ctx, base)
	case "device":
		box := testMailbox(t, filepath.Join(filepath.Dir(path), "mailbox"))
		if err := box.PublishRequest(rv.Digest(f.rawProfile), f.rawRequest, rv.Digest(f.rawRequest)); err != nil {
			t.Fatal(err)
		}
		_, err = SignerStep(ctx, s, box, rv.Digest(f.rawRequest), f.files, base, &testSigner{signed: f.signed})
	case "recover":
		s.Close()
		head, e := InspectJournal(journal, f.rawProfile, rv.Digest(f.rawProfile))
		if e != nil {
			t.Fatal(e)
		}
		err = recoverJournal(ctx, filepath.Join(filepath.Dir(path), "interrupted-recovery"), journal, f.rawProfile, rv.Digest(f.rawProfile), head.SHA256, func() time.Time { return f.now }, step)
	default:
		err = fmt.Errorf("unknown crash operation")
	}
	if err != nil {
		t.Fatal(err)
	}
}
