package submission

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const MaxBackup = maxState

// Recovery is local custody state, not governance or signing authority. A seal
// stops this outbox; operators must separately fence other machines, credentials
// and older copies, and retain the latest backup pin outside this failure domain.
type Recovery struct {
	Schema            string              `json:"schema"`
	Phase             string              `json:"phase"`
	SourceStateSHA256 string              `json:"source_state_sha256"`
	SealedAt          time.Time           `json:"sealed_at"`
	BackupSHA256      string              `json:"backup_sha256,omitempty"`
	Activation        *RecoveryActivation `json:"activation,omitempty"`
	Origin            string              `json:"origin,omitempty"`
}

type RecoveryActivation struct {
	StateSHA256     string        `json:"state_sha256"`
	HistoryLength   int           `json:"history_length"`
	AccountSequence uint64        `json:"account_sequence"`
	Anchor          cp.Checkpoint `json:"anchor"`
	Checkpoint      cp.Checkpoint `json:"checkpoint"`
	ObservedAt      time.Time     `json:"observed_at"`
	Evidence        []byte        `json:"evidence"`
}

func (s *Store) submissionEnabled() error {
	if r := s.state.Recovery; r != nil && r.Phase != "active" {
		return fmt.Errorf("submission disabled while outbox is %s", r.Phase)
	}
	return nil
}

func (s *Store) observationEnabled() error {
	if r := s.state.Recovery; r != nil && r.Phase == "sealed" {
		return fmt.Errorf("sealed source is immutable; restore its pinned backup to reconcile")
	}
	return nil
}

func stateBytes(state State) ([]byte, error) {
	b, err := rv.Canonical(state)
	if err != nil {
		return nil, err
	}
	return rv.Canonical(envelope{State: state, SHA256: rv.Digest(b)})
}

// A replay may follow a crash after rename but before the directory sync.
// Re-establish durability before reporting an already completed transition.
func (s *Store) syncRecovery() (err error) {
	defer func() {
		if err != nil {
			s.poisoned = true
		}
	}()
	f, err := s.root.Open("state.json")
	if err != nil {
		return err
	}
	err = f.Sync()
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return syncRoot(s.root)
}

// Seal permanently freezes this source before returning its exact backup bytes.
// An exact retry after a lost response returns the same bytes. Only a separately
// restored destination can become active; there is no source-unseal operation.
func (s *Store) Seal(ctx context.Context, pin string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.profile.Journal != nil {
		return nil, fmt.Errorf("journaled outbox uses submit-journal-recover; sealed export cannot replace its authority")
	}
	if err := s.usable(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !digest(pin) {
		return nil, fmt.Errorf("exact source state fingerprint required")
	}
	if r := s.state.Recovery; r != nil && r.Phase == "sealed" {
		if r.SourceStateSHA256 != pin {
			return nil, fmt.Errorf("source seal fingerprint differs")
		}
		if err := s.syncRecovery(); err != nil {
			return nil, err
		}
		return stateBytes(s.state)
	}
	if err := s.submissionEnabled(); err != nil {
		return nil, err
	}
	b, err := rv.Canonical(s.state)
	if err != nil || rv.Digest(b) != pin {
		return nil, fmt.Errorf("source state fingerprint changed")
	}
	if s.state.Pending == nil && len(s.state.History) == 0 {
		return nil, fmt.Errorf("empty outbox has no recovery history")
	}
	next := cloneState(s.state)
	now := s.clock().UTC()
	next.Recovery = &Recovery{Schema: "upside-submission-recovery/1", Phase: "sealed", SourceStateSHA256: pin, SealedAt: now}
	next.ObservedAt = now
	s.at("before-seal")
	if err = s.save(next); err != nil {
		return nil, err
	}
	s.at("seal-durable")
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return stateBytes(s.state)
}

// WriteBackup never replaces a different file. A lost response can repeat an
// exact export and re-sync it. No profile, key or artifact is embedded separately.
func WriteBackup(path string, raw []byte) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(raw) == 0 || len(raw) > MaxBackup {
		return fmt.Errorf("canonical backup path and bounded bytes required")
	}
	r, err := privateRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer r.Close()
	name := filepath.Base(path)
	f, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		old, e := readFile(r, name, MaxBackup)
		if e != nil || !bytes.Equal(old, raw) {
			return fmt.Errorf("existing backup differs or is unsafe")
		}
		f, err = r.Open(name)
	} else if err == nil {
		_, err = f.Write(raw)
	}
	if f == nil {
		return err
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return syncRoot(r)
}

// Restore accepts only an independently pinned, sealed snapshot. It never
// overwrites state or enables signing. Lost state without such a snapshot is
// intentionally unsupported; absence is not permission to initialize again.
func Restore(ctx context.Context, path string, profile []byte, profilePin string, raw []byte, backupPin string) error {
	return restore(ctx, path, profile, profilePin, raw, backupPin, nil)
}

func restore(ctx context.Context, path string, profile []byte, profilePin string, raw []byte, backupPin string, step func(string)) error {
	p, err := parseProfile(profile, profilePin)
	if err != nil {
		return err
	}
	if p.Journal != nil {
		return fmt.Errorf("journaled outbox requires recovery from its current journal")
	}
	if !digest(backupPin) || len(raw) > MaxBackup || rv.Digest(raw) != backupPin {
		return fmt.Errorf("independent backup fingerprint mismatch")
	}
	var env envelope
	if err = exact(raw, MaxBackup, &env); err != nil {
		return err
	}
	b, err := stateBytes(env.State)
	if err != nil || !bytes.Equal(b, raw) || env.State.ProfileSHA256 != profilePin || env.State.Schema != "upside-submission-state/1" || len(env.State.History) > MaxHistory || env.State.Recovery == nil || env.State.Recovery.Phase != "sealed" {
		return fmt.Errorf("canonical sealed backup required")
	}
	probe := Store{profile: p, state: env.State}
	if err = probe.validate(); err != nil {
		return err
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("absolute canonical destination required")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	parent, err := privateRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer parent.Close()
	if err = parent.Mkdir(filepath.Base(path), 0700); err != nil {
		if !os.IsExist(err) {
			return err
		}
		// Idempotence may observe a progressed recovery, never replace it.
		existing, e := Open(path, profile, profilePin)
		if e != nil {
			return fmt.Errorf("destination exists; preserve it for inspection: %w", e)
		}
		defer existing.Close()
		r := existing.state.Recovery
		if r == nil || r.BackupSHA256 != backupPin || r.Phase == "sealed" {
			return fmt.Errorf("destination belongs to a different recovery")
		}
		if err := existing.syncRecovery(); err != nil {
			return err
		}
		return syncRoot(parent)
	}
	r, err := parent.OpenRoot(filepath.Base(path))
	if err != nil {
		return err
	}
	s := &Store{root: r, profile: p, state: cloneState(env.State), step: step}
	defer s.Close()
	s.lock, err = r.OpenFile("lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	if err = lockFile(s.lock); err != nil {
		return err
	}
	s.state.Recovery.Phase = "restored"
	s.state.Recovery.BackupSHA256 = backupPin
	s.at("before-restore")
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = s.save(s.state); err != nil {
		return err
	}
	if err = syncRoot(parent); err != nil {
		return err
	}
	s.at("restore-durable")
	return nil
}

// Require a continuous, fully resolved history. Failed execution can fail
// before or after nonce consumption, so that case needs a separate recovery
// decision rather than guessing an account sequence here.
func recoverySequence(history []Record) (uint64, error) {
	if len(history) == 0 {
		return 0, fmt.Errorf("resolved submission history required")
	}
	var expected uint64
	for i, record := range history {
		var request Request
		if err := exact(record.Request, MaxDocument, &request); err != nil {
			return 0, err
		}
		if i == 0 {
			expected = request.AccountSequence
		}
		if request.AccountSequence != expected {
			return 0, fmt.Errorf("submission history has a sequence gap")
		}
		switch record.Phase {
		case "confirmed":
			if expected == ^uint64(0) {
				return 0, fmt.Errorf("account sequence exhausted")
			}
			expected++
		case "expired":
		default:
			return 0, fmt.Errorf("failed or unresolved sequence requires separate recovery")
		}
	}
	return expected, nil
}

// ActivateRecovery requires the selected restored state, no pending work and
// fresh witnessed account evidence matching the complete retained history.
// It does not establish external fencing or choose which backup is latest.
func (s *Store) ActivateRecovery(ctx context.Context, pin string, src ExpirationSource) (*RecoveryActivation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.enter()
	if err != nil {
		return nil, err
	}
	defer release()
	if !digest(pin) {
		return nil, fmt.Errorf("exact restored state fingerprint required")
	}
	r := s.state.Recovery
	if r != nil && r.Phase == "active" && r.Activation.StateSHA256 == pin {
		if err := s.syncRecovery(); err != nil {
			return nil, err
		}
		return cloneState(s.state).Recovery.Activation, nil
	}
	if r == nil || r.Phase != "restored" || s.state.Pending != nil {
		return nil, fmt.Errorf("restored outbox must resolve every pending request before activation")
	}
	b, err := rv.Canonical(s.state)
	if err != nil || rv.Digest(b) != pin {
		return nil, fmt.Errorf("restored state fingerprint changed")
	}
	history, err := s.completeHistory()
	if err != nil {
		return nil, err
	}
	expected, err := s.recoverySequence(history)
	if err != nil {
		return nil, err
	}
	checkpoint, err := s.current(ctx, src)
	if err != nil {
		return nil, err
	}
	evidence, err := src.Account(ctx, s.profile, checkpoint)
	if err != nil {
		return nil, err
	}
	now := s.clock().UTC()
	if now.Before(s.state.ObservedAt) {
		return nil, fmt.Errorf("outbox clock moved backward")
	}
	if !now.Before(checkpoint.Time.Add(s.profile.Bounds.MaxAge)) {
		return nil, fmt.Errorf("release policy observation expired during recovery")
	}
	account, nextCheckpoint, err := verifyAccount(ctx, s.profile, checkpoint, evidence, now)
	if err != nil {
		return nil, err
	}
	if account.Sequence != expected {
		return nil, fmt.Errorf("account sequence differs from complete recovery history")
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	raw, err := rv.Canonical(evidence)
	if err != nil || len(raw) > MaxDocument {
		return nil, fmt.Errorf("recovery evidence exceeds limit")
	}
	next := cloneState(s.state)
	next.Recovery.Phase = "active"
	next.Recovery.Activation = &RecoveryActivation{StateSHA256: pin, HistoryLength: s.state.HistoryLength(), AccountSequence: expected, Anchor: checkpoint, Checkpoint: nextCheckpoint, ObservedAt: now, Evidence: raw}
	next.Checkpoint, next.ObservedAt = nextCheckpoint, now
	s.at("before-activation")
	if err = s.save(next); err != nil {
		return nil, err
	}
	s.at("activation-durable")
	return cloneState(s.state).Recovery.Activation, nil
}

func (s *Store) validateRecovery() error {
	r := s.state.Recovery
	if r == nil {
		return nil
	}
	if r.Origin != "" && (r.Origin != "journal" || s.profile.Journal == nil || r.Phase == "sealed") {
		return fmt.Errorf("invalid recovery origin")
	}
	if r.Schema != "upside-submission-recovery/1" || !digest(r.SourceStateSHA256) || r.SealedAt.IsZero() || r.SealedAt.After(s.state.ObservedAt) {
		return fmt.Errorf("invalid recovery identity")
	}
	if r.Phase == "sealed" {
		if r.BackupSHA256 != "" || r.Activation != nil || !r.SealedAt.Equal(s.state.ObservedAt) {
			return fmt.Errorf("invalid sealed source")
		}
		return nil
	}
	if !digest(r.BackupSHA256) {
		return fmt.Errorf("restored backup fingerprint missing")
	}
	if r.Phase == "restored" && r.Activation == nil {
		return nil
	}
	a := r.Activation
	if r.Phase != "active" || a == nil || !digest(a.StateSHA256) || a.ObservedAt.Before(r.SealedAt) || a.ObservedAt.After(s.state.ObservedAt) || a.Anchor.Height < s.profile.Checkpoint.Height || a.Anchor.Time.Before(s.profile.Checkpoint.Time) || a.Checkpoint.Height > s.state.Checkpoint.Height || a.Checkpoint.Time.After(s.state.Checkpoint.Time) {
		return fmt.Errorf("invalid recovery activation")
	}
	history, err := s.completeHistory()
	if err != nil {
		return err
	}
	if a.HistoryLength < 0 || a.HistoryLength > len(history) {
		return fmt.Errorf("recovery history missing")
	}
	expected, err := s.recoverySequence(history[:a.HistoryLength])
	if err != nil || expected != a.AccountSequence {
		return fmt.Errorf("recovery history sequence changed")
	}
	var evidence CurrentEvidence
	if err := exact(a.Evidence, MaxDocument, &evidence); err != nil {
		return err
	}
	account, checkpoint, err := verifyAccount(context.Background(), s.profile, a.Anchor, evidence, a.ObservedAt)
	if err != nil || checkpoint != a.Checkpoint || account.Sequence != a.AccountSequence {
		return fmt.Errorf("retained recovery account proof invalid")
	}
	return nil
}

func (s *Store) recoverySequence(history []Record) (uint64, error) {
	if len(history) == 0 && s.profile.Journal != nil && s.state.Recovery != nil && s.state.Recovery.Origin == "journal" {
		return s.profile.Journal.InitialSequence, nil
	}
	expected, err := recoverySequence(history)
	if err == nil && s.profile.Journal != nil {
		var first Request
		if e := exact(history[0].Request, MaxDocument, &first); e != nil {
			return 0, e
		}
		if first.AccountSequence != s.profile.Journal.InitialSequence {
			return 0, fmt.Errorf("history does not start at enrolled account sequence")
		}
	}
	return expected, err
}
