package submission

import (
	"bytes"
	"context"
	"fmt"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func (s *Store) journalRole(role string) error {
	if s.state.Journal != nil && s.state.Journal.Role != role {
		return fmt.Errorf("recovery journal belongs to another service role")
	}
	return nil
}

// Journal verification can take time. Recheck the approval and observation
// windows after that I/O, immediately before an external effect.
func (s *Store) effectWindow() error {
	p := s.state.Pending
	if p == nil {
		return fmt.Errorf("pending request required")
	}
	now := s.clock().UTC()
	if now.Before(s.state.ObservedAt) || !now.Before(s.state.Checkpoint.Time.Add(s.profile.Bounds.MaxAge)) {
		return fmt.Errorf("submission observation expired before external effect")
	}
	_, _, err := verifyRequest(s.profile, p.Request, p.RequestSHA256, nil, now)
	return err
}

func (s *Store) publishRequest(ctx context.Context, box *Mailbox, raw []byte, pin string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.enter()
	if err != nil {
		return err
	}
	defer release()
	if err = s.submissionEnabled(); err != nil {
		return err
	}
	if err = s.journalRole("worker"); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	p := s.state.Pending
	if p == nil || p.Phase != "prepared" || p.RequestSHA256 != pin || !bytes.Equal(p.Request, raw) {
		return fmt.Errorf("prepared request changed before mailbox publication")
	}
	if err = s.effectWindow(); err != nil {
		return err
	}
	return box.PublishRequest(s.state.ProfileSHA256, raw, pin)
}

func (s *Store) signWithBackend(ctx context.Context, backend SigningBackend, signing SigningRequest) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.enter()
	if err != nil {
		return nil, err
	}
	defer release()
	if err = s.submissionEnabled(); err != nil {
		return nil, err
	}
	if err = s.journalRole("signer"); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	p := s.state.Pending
	if p == nil || p.Phase != "prepared" || backend == nil {
		return nil, fmt.Errorf("prepared request and signer required")
	}
	want, _ := rv.Canonical(p.Signing)
	got, _ := rv.Canonical(signing)
	if !bytes.Equal(want, got) {
		return nil, fmt.Errorf("signing request changed before device call")
	}
	if err = s.effectWindow(); err != nil {
		return nil, err
	}
	return backend.Sign(ctx, signing)
}

func (s *Store) publishSigned(ctx context.Context, box *Mailbox, pin string, signed []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.enter()
	if err != nil {
		return err
	}
	defer release()
	if err = s.submissionEnabled(); err != nil {
		return err
	}
	if err = s.journalRole("signer"); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	p := s.state.Pending
	if p == nil || p.Phase != "handoff" || p.RequestSHA256 != pin || !bytes.Equal(p.Signed, signed) {
		return fmt.Errorf("signature changed before mailbox publication")
	}
	if err = s.effectWindow(); err != nil {
		return err
	}
	return box.PublishSigned(pin, signed)
}
