package submission

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// JournalEnrollment is part of the independently pinned profile. Omitting the
// journal at runtime cannot downgrade an enrolled outbox to local-only storage.
type JournalEnrollment struct {
	ID              string `json:"id"`
	InitialSequence uint64 `json:"initial_sequence"`
}
type JournalBinding struct {
	ID       string `json:"id"`
	Role     string `json:"role"`
	Epoch    uint64 `json:"epoch"`
	Revision uint64 `json:"revision"`
}
type JournalHead struct {
	SHA256        string         `json:"sha256"`
	Binding       JournalBinding `json:"binding"`
	Pending       bool           `json:"pending"`
	HistoryLength int            `json:"history_length"`
}
type recoveryJournal struct {
	root     *os.Root
	path     string
	identity os.FileInfo
	lock     *os.File
	profile  Profile
	pin      string
}

func (s *Store) validateJournalBinding() error {
	j, enrolled := s.state.Journal, s.profile.Journal
	if enrolled == nil {
		if j != nil {
			return fmt.Errorf("journal binding without enrolled profile")
		}
		return nil
	}
	if j == nil || j.ID != enrolled.ID || (j.Role != "worker" && j.Role != "signer") || j.Epoch == 0 || j.Revision == 0 {
		return fmt.Errorf("missing or changed journal binding")
	}
	return nil
}

func journalPaths(outbox, journal string) error {
	for _, p := range []string{outbox, journal} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return fmt.Errorf("canonical absolute outbox and journal paths required")
		}
		parent, err := filepath.EvalSymlinks(filepath.Dir(p))
		if err != nil || parent != filepath.Dir(p) {
			return fmt.Errorf("journal paths must not contain symlink aliases")
		}
	}
	if outbox == journal || strings.HasPrefix(outbox, journal+string(os.PathSeparator)) || strings.HasPrefix(journal, outbox+string(os.PathSeparator)) {
		return fmt.Errorf("journal must be separate from the outbox")
	}
	return nil
}

func openJournal(path string, p Profile, pin string) (*recoveryJournal, error) {
	if p.Journal == nil {
		return nil, fmt.Errorf("profile does not enroll a recovery journal")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("absolute journal path required")
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real != path {
		return nil, fmt.Errorf("journal must exist without symlink aliases")
	}
	r, err := privateRoot(path)
	if err != nil {
		return nil, err
	}
	i, err := r.Stat(".")
	if err != nil {
		r.Close()
		return nil, err
	}
	return &recoveryJournal{root: r, path: path, identity: i, profile: p, pin: pin}, nil
}

func (j *recoveryJournal) take() (func(), error) {
	if j.lock != nil {
		return nil, fmt.Errorf("journal operation already holds its lock")
	}
	i, err := os.Lstat(j.path)
	if err != nil || !os.SameFile(i, j.identity) {
		return nil, fmt.Errorf("journal directory missing or replaced")
	}
	i, err = j.root.Lstat("lock")
	if err != nil || !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("journal lock missing or unsafe")
	}
	f, err := j.root.OpenFile("lock", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(i, after) {
		f.Close()
		return nil, fmt.Errorf("journal lock changed")
	}
	if err = lockFile(f); err != nil {
		f.Close()
		return nil, err
	}
	j.lock = f
	return func() { f.Close(); j.lock = nil }, nil
}
func (j *recoveryJournal) close() {
	if j.lock != nil {
		j.lock.Close()
		j.lock = nil
	}
	if j.root != nil {
		j.root.Close()
		j.root = nil
	}
}

func (j *recoveryJournal) read() (State, []byte, error) {
	if j.lock == nil {
		return State{}, nil, fmt.Errorf("journal lock required")
	}
	raw, err := readFile(j.root, "state.json", maxState)
	if err != nil {
		return State{}, nil, err
	}
	var env envelope
	if err = exact(raw, maxState, &env); err != nil {
		return State{}, nil, err
	}
	want, err := stateBytes(env.State)
	if err != nil || !bytes.Equal(raw, want) || env.State.Schema != "upside-submission-state/1" || env.State.ProfileSHA256 != j.pin || len(env.State.History) > MaxHistory {
		return State{}, nil, fmt.Errorf("journal state or checksum changed")
	}
	probe := Store{root: j.root, profile: j.profile, state: env.State}
	if err = probe.validate(); err != nil {
		return State{}, nil, err
	}
	return env.State, raw, nil
}

func persistJournalState(root *os.Root, state State, label string, step func(string)) error {
	raw, err := stateBytes(state)
	if err != nil {
		return err
	}
	if len(raw) > maxState {
		return fmt.Errorf("journal capacity exhausted")
	}
	at := func(s string) {
		if step != nil {
			step(s)
		}
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	name := "pending-" + hex.EncodeToString(nonce[:])
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(name)
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	at("before-" + label + "-rename")
	if err = root.Rename(name, "state.json"); err != nil {
		return err
	}
	at("after-" + label + "-rename")
	if err = syncRoot(root); err != nil {
		return err
	}
	at("after-" + label + "-sync")
	return nil
}
func (j *recoveryJournal) write(state State, step func(string)) error {
	if j.lock == nil {
		return fmt.Errorf("journal persistence requires lock")
	}
	return persistJournalState(j.root, state, "journal", step)
}

// enter is called under the outbox mutex, before every observable action.
// The independent lock spans the action, including signing and network sends.
func (s *Store) enter() (func(), error) {
	if err := s.usable(); err != nil {
		return nil, err
	}
	if s.state.Journal == nil {
		return func() {}, nil
	}
	if s.journal == nil {
		return nil, fmt.Errorf("enrolled recovery journal unavailable")
	}
	release, err := s.journal.take()
	if err != nil {
		return nil, err
	}
	authority, _, err := s.journal.read()
	if err == nil {
		local, _ := stateBytes(s.state)
		current, _ := stateBytes(authority)
		if !bytes.Equal(local, current) {
			err = fmt.Errorf("outbox is stale or fenced; recover from current journal")
		}
		if err == nil {
			_, err = readArchivedHistory(s.root, s.state)
		}
	}
	if err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func OpenJournaled(path, journal string, profile []byte, pin string) (*Store, error) {
	if journal == "" {
		return Open(path, profile, pin)
	}
	if err := journalPaths(path, journal); err != nil {
		return nil, err
	}
	s, err := openStore(path, profile, pin, true)
	if err != nil {
		return nil, err
	}
	s.journal, err = openJournal(journal, s.profile, pin)
	if err != nil {
		s.Close()
		return nil, err
	}
	if _, err = s.Status(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func makePrivateDirectory(path string) (*os.Root, error) {
	parent, err := privateRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if err = parent.Mkdir(filepath.Base(path), 0700); err != nil {
		return nil, err
	}
	r, err := parent.OpenRoot(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	if err = syncRoot(parent); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

func InitializeJournaled(path, journal, role string, profile []byte, pin string) error {
	p, err := parseProfile(profile, pin)
	if err != nil {
		return err
	}
	if p.Journal == nil || (role != "worker" && role != "signer") {
		return fmt.Errorf("journal enrollment and explicit service role required")
	}
	if err = journalPaths(path, journal); err != nil {
		return err
	}
	if _, err = os.Lstat(path); !os.IsNotExist(err) {
		return fmt.Errorf("outbox destination must not exist")
	}
	r, err := makePrivateDirectory(journal)
	if err != nil {
		return err
	}
	defer r.Close()
	f, err := r.OpenFile("lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = lockFile(f); err != nil {
		return err
	}
	state := State{Schema: "upside-submission-state/1", ProfileSHA256: pin, Checkpoint: p.Checkpoint, ObservedAt: p.Checkpoint.Time, History: []Record{}, Journal: &JournalBinding{ID: p.Journal.ID, Role: role, Epoch: 1, Revision: 1}}
	if err = persistJournalState(r, state, "journal", nil); err != nil {
		return err
	}
	return installJournalState(path, state, nil)
}

// A destination is new or exactly current. Never overwrite damaged/stale state.
func installJournalState(path string, state State, step func(string), archiveSource ...*os.Root) error {
	r, err := makePrivateDirectory(path)
	if err != nil {
		return err
	}
	defer r.Close()
	f, err := r.OpenFile("lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = lockFile(f); err != nil {
		return err
	}
	if len(state.HistoryArchives) > 0 {
		if len(archiveSource) != 1 {
			return fmt.Errorf("retained journal history required")
		}
		if err = copyHistoryArchives(archiveSource[0], r, state); err != nil {
			return err
		}
	}
	return persistJournalState(r, state, "destination", step)
}

func InspectJournal(path string, profile []byte, pin string) (JournalHead, error) {
	p, err := parseProfile(profile, pin)
	if err != nil {
		return JournalHead{}, err
	}
	j, err := openJournal(path, p, pin)
	if err != nil {
		return JournalHead{}, err
	}
	defer j.close()
	release, err := j.take()
	if err != nil {
		return JournalHead{}, err
	}
	defer release()
	state, raw, err := j.read()
	if err != nil {
		return JournalHead{}, err
	}
	return JournalHead{SHA256: rv.Digest(raw), Binding: *state.Journal, Pending: state.Pending != nil, HistoryLength: state.HistoryLength()}, nil
}

// RecoverJournal fences the previous epoch before creating an observation-only
// destination. This recovers unexpected local loss, provided the independently
// stored journal survived intact and has never been rolled back.
func RecoverJournal(ctx context.Context, path, journal string, profile []byte, pin, head string) error {
	return recoverJournal(ctx, path, journal, profile, pin, head, time.Now, nil)
}
func recoverJournal(ctx context.Context, path, journal string, profile []byte, pin, head string, clock func() time.Time, step func(string)) error {
	p, err := parseProfile(profile, pin)
	if err != nil {
		return err
	}
	if !digest(head) {
		return fmt.Errorf("exact current journal fingerprint required")
	}
	if err = journalPaths(path, journal); err != nil {
		return err
	}
	j, err := openJournal(journal, p, pin)
	if err != nil {
		return err
	}
	defer j.close()
	release, err := j.take()
	if err != nil {
		return err
	}
	defer release()
	state, raw, err := j.read()
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if r := state.Recovery; r != nil && r.Origin == "journal" && r.BackupSHA256 == head {
		// A repeat after progress may confirm only an existing exact destination.
		if _, err = os.Lstat(path); err == nil {
			s, e := openStore(path, profile, pin, true)
			if e != nil {
				return e
			}
			defer s.Close()
			b, e := stateBytes(s.state)
			if e != nil || !bytes.Equal(b, raw) {
				return fmt.Errorf("recovery destination differs; preserve it")
			}
			if e = s.syncRecovery(); e != nil {
				return e
			}
			return syncRoot(j.root)
		}
		if state.Recovery.Phase != "restored" {
			return fmt.Errorf("journal advanced after recovery; select its current fingerprint for a new recovery")
		}
		// Re-sync a possibly interrupted journal rename before exporting state.
		if err = j.write(state, step); err != nil {
			return err
		}
		return installJournalState(path, state, step, j.root)
	}
	if rv.Digest(raw) != head {
		return fmt.Errorf("journal fingerprint changed")
	}
	if _, err = os.Lstat(path); !os.IsNotExist(err) {
		return fmt.Errorf("new recovery destination required; existing evidence is preserved")
	}
	if state.Journal.Epoch == ^uint64(0) || state.Journal.Revision == ^uint64(0) {
		return fmt.Errorf("journal generation exhausted")
	}
	now := clock().UTC()
	if now.Before(state.ObservedAt) {
		return fmt.Errorf("recovery clock moved backward")
	}
	source, _ := rv.Canonical(state)
	state = cloneState(state)
	state.Journal.Epoch++
	state.Journal.Revision++
	state.Recovery = &Recovery{Schema: "upside-submission-recovery/1", Phase: "restored", SourceStateSHA256: rv.Digest(source), BackupSHA256: head, SealedAt: now, Origin: "journal"}
	state.ObservedAt = now
	if err = j.write(state, step); err != nil {
		return err
	}
	if step != nil {
		step("fence-durable")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return installJournalState(path, state, step, j.root)
}
