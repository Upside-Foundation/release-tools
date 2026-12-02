package submission

import (
	"context"
	"fmt"
	"reflect"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// ProfileChangeReview describes one role's observed state. It cannot activate a
// profile. Both roles retain their independently enrolled journals and locks.
type ProfileChangeReview struct {
	Schema           string        `json:"schema"`
	Role             string        `json:"role"`
	JournalHead      string        `json:"journal_head_sha256"`
	CurrentProfile   string        `json:"current_profile_sha256"`
	NextProfile      string        `json:"next_profile_sha256"`
	CurrentWallet    string        `json:"current_wallet"`
	NextWallet       string        `json:"next_wallet"`
	CurrentSequence  uint64        `json:"current_sequence"`
	NextSequence     uint64        `json:"next_sequence"`
	TerminalRequests int           `json:"terminal_requests"`
	ChangedFields    []string      `json:"changed_fields"`
	Checkpoint       cp.Checkpoint `json:"checkpoint"`
}

func profileChanges(old, next Profile) ([]string, error) {
	var changes []string
	if old.Journal == nil || next.Journal == nil || old.Journal.ID != next.Journal.ID {
		return nil, fmt.Errorf("existing journal enrollment required")
	}
	if old.Wallet != next.Wallet {
		changes = append(changes, "wallet")
	} else if old.AccountNumber != next.AccountNumber || !reflect.DeepEqual(old.PublicKey, next.PublicKey) || old.Journal.InitialSequence != next.Journal.InitialSequence {
		return nil, fmt.Errorf("same wallet account identity or initial sequence changed")
	}
	if old.MaxFee != next.MaxFee {
		changes = append(changes, "max_fee")
	}
	if old.MaxDeposit != next.MaxDeposit {
		changes = append(changes, "max_deposit")
	}
	if old.MaxGas != next.MaxGas {
		changes = append(changes, "max_gas")
	}
	if old.MaxTimeoutBlocks != next.MaxTimeoutBlocks {
		changes = append(changes, "max_timeout_blocks")
	}
	old.Wallet, old.PublicKey, old.AccountNumber, old.Journal = next.Wallet, next.PublicKey, next.AccountNumber, next.Journal
	old.MaxFee, old.MaxDeposit, old.MaxGas, old.MaxTimeoutBlocks = next.MaxFee, next.MaxDeposit, next.MaxGas, next.MaxTimeoutBlocks
	if !reflect.DeepEqual(old, next) {
		return nil, fmt.Errorf("custody review requires the same policy, readiness checks, consensus enrollment and denomination")
	}
	if len(changes) == 0 {
		return nil, fmt.Errorf("profile is unchanged")
	}
	return changes, nil
}

type ProfileReviewSource interface {
	Source
	AccountAt(context.Context, Profile, cp.Checkpoint, uint64) (CurrentEvidence, error)
}

func (s *Store) ReviewProfileChange(ctx context.Context, raw []byte, pin string, src ProfileReviewSource) (ProfileChangeReview, error) {
	var report ProfileChangeReview
	next, err := parseProfile(raw, pin)
	if err != nil {
		return report, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.enter()
	if err != nil {
		return report, err
	}
	defer release()
	if err = s.submissionEnabled(); err != nil {
		return report, err
	}
	if s.state.Journal == nil || s.state.Pending != nil {
		return report, fmt.Errorf("journaled outbox with no pending submission required")
	}
	changes, err := profileChanges(s.profile, next)
	if err != nil {
		return report, err
	}
	history, err := s.completeHistory()
	if err != nil {
		return report, err
	}
	sequence := s.profile.Journal.InitialSequence
	if len(history) > 0 {
		sequence, err = s.recoverySequence(history)
		if err != nil {
			return report, err
		}
	}
	checkpoint, err := s.current(ctx, src)
	if err != nil {
		return report, err
	}
	checkAccount := func(p Profile, expected uint64) (cp.Checkpoint, error) {
		evidence, e := src.AccountAt(ctx, p, s.state.Checkpoint, checkpoint.Height)
		if e != nil {
			return cp.Checkpoint{}, e
		}
		now := s.clock().UTC()
		if now.Before(s.state.ObservedAt) || !now.Before(checkpoint.Time.Add(p.Bounds.MaxAge)) {
			return cp.Checkpoint{}, fmt.Errorf("policy observation expired during review")
		}
		account, at, e := verifyAccount(ctx, p, s.state.Checkpoint, evidence, now)
		if e != nil {
			return at, e
		}
		if at != checkpoint {
			return at, fmt.Errorf("account observation differs from selected policy checkpoint")
		}
		if account.Sequence != expected {
			return at, fmt.Errorf("wallet account sequence differs from enrollment or retained history")
		}
		return at, ctx.Err()
	}
	at, err := checkAccount(s.profile, sequence)
	if err != nil {
		return report, err
	}
	nextSequence := sequence
	if s.profile.Wallet != next.Wallet {
		nextSequence = next.Journal.InitialSequence
		// Authenticate both accounts at the same chain state.
		nextAt, e := checkAccount(next, nextSequence)
		if e != nil {
			return report, e
		}
		if nextAt != at {
			return report, fmt.Errorf("wallet observations must refer to the same checkpoint; retry review")
		}
	}
	encoded, err := stateBytes(s.state)
	if err != nil {
		return report, err
	}
	return ProfileChangeReview{"upside-submission-profile-review/1", s.state.Journal.Role, rv.Digest(encoded), s.state.ProfileSHA256, pin, s.profile.Wallet, next.Wallet, sequence, nextSequence, len(history), changes, at}, nil
}
