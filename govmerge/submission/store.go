package submission

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const maxState = 32 << 20

type Record struct {
	Request       []byte             `json:"request"`
	RequestSHA256 string             `json:"request_sha256"`
	PreparedAt    time.Time          `json:"prepared_at"`
	Signing       SigningRequest     `json:"signing"`
	Phase         string             `json:"phase"`
	Signed        []byte             `json:"signed"`
	TxSHA256      string             `json:"tx_sha256"`
	Attempts      uint64             `json:"attempts"`
	Anchor        cp.Checkpoint      `json:"anchor"`
	Receipt       *Receipt           `json:"receipt"`
	Expiration    *ExpirationReceipt `json:"expiration,omitempty"`
}
type State struct {
	Schema          string              `json:"schema"`
	ProfileSHA256   string              `json:"profile_sha256"`
	Checkpoint      cp.Checkpoint       `json:"checkpoint"`
	ObservedAt      time.Time           `json:"observed_at"`
	Pending         *Record             `json:"pending"`
	History         []Record            `json:"history"`
	HistoryArchives []HistoryArchiveRef `json:"history_archives,omitempty"`
	Recovery        *Recovery           `json:"recovery,omitempty"`
	Journal         *JournalBinding     `json:"journal,omitempty"`
}
type Store struct {
	mu       sync.Mutex
	root     *os.Root
	lock     *os.File
	profile  Profile
	state    State
	poisoned bool
	clock    func() time.Time
	step     func(string) // test-only process crash points, absent from command flags
	journal  *recoveryJournal
}
type envelope struct {
	State  State  `json:"state"`
	SHA256 string `json:"sha256"`
}

func Initialize(path string, profile []byte, pin string) error {
	p, e := parseProfile(profile, pin)
	if e != nil {
		return e
	}
	if p.Journal != nil {
		return fmt.Errorf("enrolled profile requires submit-journal-init")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("absolute canonical outbox path required")
	}
	parent, e := privateRoot(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer parent.Close()
	if e = parent.Mkdir(filepath.Base(path), 0700); e != nil {
		return e
	}
	r, e := parent.OpenRoot(filepath.Base(path))
	if e != nil {
		return e
	}
	defer r.Close()
	s := Store{root: r, state: State{Schema: "upside-submission-state/1", ProfileSHA256: pin, Checkpoint: p.Checkpoint, ObservedAt: p.Checkpoint.Time, History: []Record{}}}
	if e = s.save(s.state); e != nil {
		return e
	}
	return syncRoot(parent)
}
func privateRoot(path string) (*os.Root, error) {
	i, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !i.IsDir() || i.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("private real outbox directory required")
	}
	r, e := os.OpenRoot(path)
	if e != nil {
		return nil, e
	}
	o, e := r.Stat(".")
	if e != nil || !os.SameFile(i, o) {
		r.Close()
		return nil, fmt.Errorf("outbox changed while opening")
	}
	return r, nil
}
func Open(path string, profile []byte, pin string) (*Store, error) {
	return openStore(path, profile, pin, false)
}

func openStore(path string, profile []byte, pin string, journaled bool) (*Store, error) {
	p, e := parseProfile(profile, pin)
	if e != nil {
		return nil, e
	}
	if p.Journal != nil && !journaled {
		return nil, fmt.Errorf("enrolled recovery journal required; unreplicated opening refused")
	}
	r, e := privateRoot(path)
	if e != nil {
		return nil, e
	}
	s := &Store{root: r, profile: p, clock: time.Now}
	fail := func(e error) (*Store, error) { s.Close(); return nil, e }
	i, e := r.Lstat("lock")
	if e != nil && !os.IsNotExist(e) {
		return fail(e)
	}
	if e == nil && !i.Mode().IsRegular() {
		return fail(fmt.Errorf("invalid outbox lock"))
	}
	s.lock, e = r.OpenFile("lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return fail(e)
	}
	if e = lockFile(s.lock); e != nil {
		return fail(e)
	}
	raw, e := readFile(r, "state.json", maxState)
	if e != nil {
		return fail(e)
	}
	var env envelope
	if e = exact(raw, maxState, &env); e != nil {
		return fail(e)
	}
	b, _ := rv.Canonical(env.State)
	if rv.Digest(b) != env.SHA256 || env.State.Schema != "upside-submission-state/1" || env.State.ProfileSHA256 != pin || len(env.State.History) > MaxHistory {
		return fail(fmt.Errorf("outbox checksum, profile or history mismatch"))
	}
	s.state = env.State
	if e = s.validate(); e != nil {
		return fail(e)
	}
	return s, nil
}
func readFile(root *os.Root, name string, max int) ([]byte, error) {
	i, e := root.Lstat(name)
	if e != nil {
		return nil, e
	}
	if !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 || i.Size() < 1 || i.Size() > int64(max) {
		return nil, fmt.Errorf("invalid private regular outbox file")
	}
	f, e := root.Open(name)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	j, e := f.Stat()
	if e != nil || !os.SameFile(i, j) {
		return nil, fmt.Errorf("outbox file changed")
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if len(b) > max {
		return nil, fmt.Errorf("outbox file exceeds limit")
	}
	return b, e
}
func syncRoot(r *os.Root) error {
	f, e := r.Open(".")
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func (s *Store) at(label string) {
	if s.step != nil {
		s.step(label)
	}
}
func (s *Store) save(next State) (err error) {
	if s.poisoned {
		return fmt.Errorf("outbox persistence uncertain; reopen required")
	}
	defer func() {
		if err != nil {
			s.poisoned = true
		}
	}()
	if next.Journal != nil {
		if s.journal == nil || s.journal.lock == nil {
			return fmt.Errorf("journal lock required before outbox persistence")
		}
		if s.state.Journal == nil || next.Journal.Epoch != s.state.Journal.Epoch || next.Journal.Revision != s.state.Journal.Revision || next.Journal.Revision == ^uint64(0) {
			return fmt.Errorf("invalid journal state transition")
		}
		next.Journal.Revision++
		if err = s.journal.write(next, s.step); err != nil {
			return err
		}
		s.at("journal-durable")
	}
	b, err := rv.Canonical(next)
	if err != nil {
		return err
	}
	b, err = rv.Canonical(envelope{next, rv.Digest(b)})
	if err != nil {
		return err
	}
	if len(b) > maxState {
		return fmt.Errorf("outbox capacity exhausted")
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	name := "pending-" + hex.EncodeToString(nonce[:])
	f, err := s.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer s.root.Remove(name)
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	s.at("before-rename")
	if err = s.root.Rename(name, "state.json"); err != nil {
		return err
	}
	s.at("after-rename")
	if err = syncRoot(s.root); err != nil {
		return err
	}
	s.state = next
	s.at("after-sync")
	return nil
}
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.journal != nil {
		s.journal.close()
		s.journal = nil
	}
	if s.lock != nil {
		s.lock.Close()
		s.lock = nil
	}
	if s.root != nil {
		e := s.root.Close()
		s.root = nil
		return e
	}
	return nil
}
func (s *Store) usable() error {
	if s.root == nil || s.poisoned {
		return fmt.Errorf("outbox closed or persistence uncertain; reopen required")
	}
	if s.clock().Before(s.state.ObservedAt) {
		return fmt.Errorf("outbox clock moved backward")
	}
	return nil
}
func cloneState(v State) State {
	b, _ := json.Marshal(v)
	var out State
	_ = json.Unmarshal(b, &out)
	return out
}
func (s *Store) Status() (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, e := s.enter()
	if e != nil {
		return State{}, e
	}
	defer release()
	return cloneState(s.state), nil
}
func (s *Store) validate() error {
	if err := s.validateJournalBinding(); err != nil {
		return err
	}
	if !digest(s.state.Checkpoint.Hash) || s.state.Checkpoint.Height < s.profile.Checkpoint.Height || s.state.Checkpoint.Time.Before(s.profile.Checkpoint.Time) || s.state.ObservedAt.Before(s.state.Checkpoint.Time) {
		return fmt.Errorf("invalid retained consensus state")
	}
	seen := map[string]bool{}
	history, err := s.completeHistory()
	if err != nil {
		return err
	}
	all := append([]Record(nil), history...)
	if s.state.Pending != nil {
		all = append(all, *s.state.Pending)
	}
	for i, r := range all {
		req, a, e := verifyRequest(s.profile, r.Request, r.RequestSHA256, nil, r.PreparedAt)
		if e != nil {
			return e
		}
		id := rv.Digest(req.Manifest)
		if seen[id] || r.PreparedAt.After(s.state.ObservedAt) || r.Attempts > 32 {
			return fmt.Errorf("duplicate candidate or invalid preparation time")
		}
		seen[id] = true
		want, _ := rv.Canonical(signingRequest(s.profile, req, a, r.RequestSHA256))
		got, _ := rv.Canonical(r.Signing)
		if !bytes.Equal(want, got) {
			return fmt.Errorf("saved signing request changed")
		}
		if len(r.Signed) > 0 {
			if verifySigned(s.profile, r.Signing, r.Signed) != nil || rv.Digest(r.Signed) != r.TxSHA256 {
				return fmt.Errorf("saved transaction changed")
			}
		}
		if i < len(history) {
			if r.Phase == "expired" {
				if err := s.validateExpiration(r, req); err != nil {
					return err
				}
				continue
			}
			if r.Expiration != nil {
				return fmt.Errorf("execution receipt cannot carry expiration")
			}
			if r.Receipt == nil || r.Phase != "confirmed" && r.Phase != "failed" || len(r.Signed) == 0 || r.Attempts == 0 {
				return fmt.Errorf("incomplete submission history")
			}
			receipt := r.Receipt
			if receipt.Schema != "upside-submission-receipt/1" || receipt.TxSHA256 != r.TxSHA256 || receipt.RequestSHA256 != r.RequestSHA256 || receipt.ManifestSHA256 != id || receipt.ObservedAt.Before(r.PreparedAt) || receipt.ObservedAt.After(s.state.ObservedAt) || (receipt.Code == 0) != (r.Phase == "confirmed") {
				return fmt.Errorf("retained receipt identity or observation changed")
			}
			var evidence Inclusion
			if err := exact(receipt.Evidence, MaxDocument, &evidence); err != nil {
				return err
			}
			proposal, height, code, err := verifyInclusion(context.Background(), s.profile, r.Anchor, r.Signed, evidence, receipt.ObservedAt)
			if err != nil || proposal != receipt.ProposalID || height != receipt.Height || code != receipt.Code {
				return fmt.Errorf("retained receipt does not match authenticated execution")
			}
		} else {
			if err := validatePendingRecord(r); err != nil {
				return err
			}
		}
	}
	return s.validateRecovery()
}

func validatePendingRecord(r Record) error {
	if r.Receipt != nil || r.Expiration != nil {
		return fmt.Errorf("pending transaction already carries a receipt")
	}
	if len(r.Signed) == 0 && r.TxSHA256 != "" {
		return fmt.Errorf("unsigned record carries transaction hash")
	}
	switch r.Phase {
	case "prepared":
		if len(r.Signed) != 0 || r.Attempts != 0 {
			return fmt.Errorf("invalid prepared state")
		}
	case "signed":
		if len(r.Signed) == 0 || r.Attempts != 0 {
			return fmt.Errorf("invalid signed state")
		}
	case "broadcast", "handoff":
		if len(r.Signed) == 0 || r.Attempts == 0 || r.Anchor.Height < 2 {
			return fmt.Errorf("invalid broadcast state")
		}
		if r.Phase == "handoff" && r.Attempts != 1 {
			return fmt.Errorf("invalid signer handoff count")
		}
	default:
		return fmt.Errorf("unknown pending phase")
	}
	return nil
}
