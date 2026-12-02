package submission

import (
	"bytes"
	"context"
	"fmt"
	"reflect"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func sourcePresent(src Source) bool {
	if src == nil {
		return false
	}
	v := reflect.ValueOf(src)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Func, reflect.Slice, reflect.Chan:
		return !v.IsNil()
	default:
		return true
	}
}
func (s *Store) current(ctx context.Context, src Source) (cp.Checkpoint, error) {
	if !sourcePresent(src) {
		return cp.Checkpoint{}, fmt.Errorf("authenticated chain source required")
	}
	e, err := src.Current(ctx, s.profile, s.state.Checkpoint)
	if err != nil {
		return cp.Checkpoint{}, err
	}
	return verifyCurrent(ctx, s.profile, s.state.Checkpoint, e, s.clock().UTC())
}
func (s *Store) liveRequest(raw []byte, pin string, files map[string][]byte) (Request, rv.AdmissionBody, error) {
	if files == nil {
		return Request{}, rv.AdmissionBody{}, fmt.Errorf("complete candidate artifacts required")
	}
	return verifyRequest(s.profile, raw, pin, files, s.clock().UTC())
}
func (s *Store) lifetime(r Request, a rv.AdmissionBody, at cp.Checkpoint) error {
	if r.TimeoutHeight <= at.Height || r.TimeoutHeight-at.Height > s.profile.MaxTimeoutBlocks {
		return fmt.Errorf("transaction timeout is expired or exceeds enrolled bound")
	}
	if a.Action == "software-upgrade" && (a.Proposal.Upgrade.Height < 1 || uint64(a.Proposal.Upgrade.Height) <= at.Height) {
		return fmt.Errorf("upgrade height already reached; a new approved candidate and proposal are required")
	}
	return nil
}

// Prepare durably reserves the wallet and exports exact DIRECT signing bytes.
// Signing occurs outside this process. No key, signer command or treasury token
// is accepted. The same candidate cannot create a second deposit through this
// outbox, including after a failed execution; replacement needs explicit review.
func (s *Store) Prepare(ctx context.Context, raw []byte, pin string, files map[string][]byte, src Source) (SigningRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var empty SigningRequest
	release, err := s.enter()
	if err != nil {
		return empty, err
	}
	defer release()
	if err := s.submissionEnabled(); err != nil {
		return empty, err
	}
	if s.state.Pending != nil && s.state.Pending.RequestSHA256 != pin {
		return empty, fmt.Errorf("submission wallet has an unresolved candidate")
	}
	if s.state.Pending != nil && s.state.Pending.Phase != "prepared" {
		return empty, fmt.Errorf("transaction already signed; use status or reconcile, not a new signing request")
	}
	r, a, err := s.liveRequest(raw, pin, files)
	if err != nil {
		return empty, err
	}
	history, err := s.completeHistory()
	if err != nil {
		return empty, err
	}
	for _, old := range history {
		var prior Request
		_ = exact(old.Request, MaxDocument, &prior)
		if rv.Digest(prior.Manifest) == rv.Digest(r.Manifest) {
			return empty, fmt.Errorf("candidate already has a terminal submission receipt")
		}
	}
	if len(s.state.History) >= MaxHistory {
		return empty, fmt.Errorf("submission history capacity reached")
	}
	// Reserve enough serialized space for a maximum-size receipt before any
	// signing request can lead to a deposit. Do not discover capacity at receipt.
	stored, err := rv.Canonical(s.state)
	if err != nil || len(stored)+len(raw)*2+2*MaxDocument > maxState {
		return empty, fmt.Errorf("insufficient outbox capacity for another receipt; operator review required")
	}
	checkpoint, err := s.current(ctx, src)
	if err != nil {
		return empty, err
	}
	if err = s.lifetime(r, a, checkpoint); err != nil {
		return empty, err
	}
	// Recheck wall-clock windows after network collection, before exporting bytes.
	if _, _, err = s.liveRequest(raw, pin, files); err != nil {
		return empty, err
	}
	next := cloneState(s.state)
	next.Checkpoint = checkpoint
	next.ObservedAt = s.clock().UTC()
	if next.Pending == nil {
		next.Pending = &Record{Request: bytes.Clone(raw), RequestSHA256: pin, PreparedAt: next.ObservedAt, Signing: signingRequest(s.profile, r, a, pin), Phase: "prepared"}
	}
	if err = s.save(next); err != nil {
		return empty, err
	}
	s.at("prepared-durable")
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	if _, _, err = s.liveRequest(raw, pin, files); err != nil {
		return empty, err
	}
	if !s.clock().UTC().Before(checkpoint.Time.Add(s.profile.Bounds.MaxAge)) {
		return empty, fmt.Errorf("chain observation expired before signing request export")
	}
	return cloneState(s.state).Pending.Signing, nil
}

func (s *Store) ImportSigned(ctx context.Context, raw []byte, files map[string][]byte, src Source) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.enter()
	if err != nil {
		return err
	}
	defer release()
	if err := s.submissionEnabled(); err != nil {
		return err
	}
	p := s.state.Pending
	if p == nil {
		return fmt.Errorf("no reserved signing request")
	}
	if len(p.Signed) > 0 {
		if bytes.Equal(p.Signed, raw) {
			return nil
		}
		return fmt.Errorf("signed transaction already fixed; replacement refused")
	}
	if p.Phase != "prepared" {
		return fmt.Errorf("unexpected submission phase")
	}
	r, a, err := s.liveRequest(p.Request, p.RequestSHA256, files)
	if err != nil {
		return err
	}
	if err = verifySigned(s.profile, p.Signing, raw); err != nil {
		return err
	}
	checkpoint, err := s.current(ctx, src)
	if err != nil {
		return err
	}
	if err = s.lifetime(r, a, checkpoint); err != nil {
		return err
	}
	if _, _, err = s.liveRequest(p.Request, p.RequestSHA256, files); err != nil {
		return err
	}
	next := cloneState(s.state)
	next.Pending.Signed = bytes.Clone(raw)
	next.Pending.TxSHA256 = rv.Digest(raw)
	next.Pending.Phase = "signed"
	next.Checkpoint = checkpoint
	next.ObservedAt = s.clock().UTC()
	if err = s.save(next); err != nil {
		return err
	}
	s.at("signed-durable")
	return nil
}

// Reconcile only observes and verifies committed execution. Not-found, HTTP
// errors, CheckTx success and a proposer-supplied proposal ID prove nothing.
func (s *Store) Reconcile(ctx context.Context, src Source) (*Receipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.enter()
	if err != nil {
		return nil, err
	}
	defer release()
	return s.reconcile(ctx, src)
}
func (s *Store) reconcile(ctx context.Context, src Source) (*Receipt, error) {
	if err := s.observationEnabled(); err != nil {
		return nil, err
	}
	p := s.state.Pending
	if p == nil {
		if len(s.state.History) == 0 {
			return nil, fmt.Errorf("no transaction to reconcile")
		}
		if s.state.History[len(s.state.History)-1].Receipt == nil {
			return nil, fmt.Errorf("expired submission has no committed execution receipt")
		}
		return cloneState(s.state).History[len(s.state.History)-1].Receipt, nil
	}
	if (p.Phase != "broadcast" && p.Phase != "handoff") || !sourcePresent(src) {
		return nil, fmt.Errorf("no broadcast to reconcile or source missing")
	}
	e, err := src.Lookup(ctx, s.profile, p.Anchor, p.TxSHA256)
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, fmt.Errorf("transaction outcome remains unknown")
	}
	id, height, code, err := verifyInclusion(ctx, s.profile, p.Anchor, p.Signed, *e, s.clock().UTC())
	if err != nil {
		return nil, err
	}
	raw, err := rv.Canonical(e)
	if err != nil || len(raw) > MaxDocument {
		return nil, fmt.Errorf("receipt evidence exceeds limit")
	}
	var req Request
	_ = exact(p.Request, MaxDocument, &req)
	next := cloneState(s.state)
	done := *next.Pending
	done.Phase = "confirmed"
	if code != 0 {
		done.Phase = "failed"
	}
	done.Receipt = &Receipt{Schema: "upside-submission-receipt/1", RequestSHA256: p.RequestSHA256, ManifestSHA256: rv.Digest(req.Manifest), TxSHA256: p.TxSHA256, ProposalID: id, Height: height, Code: code, ObservedAt: s.clock().UTC(), Evidence: raw}
	next.History = append(next.History, done)
	next.Pending = nil
	next.ObservedAt = s.clock().UTC()
	s.at("before-receipt")
	if err = s.save(next); err != nil {
		return nil, err
	}
	s.at("receipt-durable")
	return cloneState(s.state).History[len(s.state.History)-1].Receipt, nil
}

// Handoff records that a separately protected signer is releasing exact signed
// bytes to a broadcaster. It never sends a transaction. The retained anchor lets
// this signer authenticate execution before accepting another candidate.
func (s *Store) Handoff(ctx context.Context, pin string, files map[string][]byte, src Source) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.enter()
	if err != nil {
		return nil, err
	}
	defer release()
	if err := s.journalRole("signer"); err != nil {
		return nil, err
	}
	if err := s.submissionEnabled(); err != nil {
		return nil, err
	}
	p := s.state.Pending
	if p == nil || p.RequestSHA256 != pin || (p.Phase != "signed" && p.Phase != "handoff") {
		return nil, fmt.Errorf("no matching signed candidate for handoff")
	}
	r, a, err := s.liveRequest(p.Request, pin, files)
	if err != nil {
		return nil, err
	}
	checkpoint, err := s.current(ctx, src)
	if err != nil {
		return nil, err
	}
	if err = s.lifetime(r, a, checkpoint); err != nil {
		return nil, err
	}
	if _, _, err = s.liveRequest(p.Request, pin, files); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	next := cloneState(s.state)
	next.Checkpoint, next.ObservedAt = checkpoint, s.clock().UTC()
	if p.Phase == "signed" {
		next.Pending.Phase = "handoff"
		next.Pending.Attempts = 1 // one possible external submission, not a send count
		next.Pending.Anchor = checkpoint
	}
	if err = s.save(next); err != nil {
		return nil, err
	}
	s.at("handoff-durable")
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if _, _, err = s.liveRequest(p.Request, pin, files); err != nil {
		return nil, err
	}
	if !s.clock().UTC().Before(checkpoint.Time.Add(s.profile.Bounds.MaxAge)) {
		return nil, fmt.Errorf("chain observation expired before signature handoff")
	}
	return bytes.Clone(s.state.Pending.Signed), nil
}

// Broadcast sends at most once per call. An explicit retry always attempts
// reconciliation first and can resend ONLY the retained bytes. It never changes
// fees, nonce, timeout, admission or signatures. A response is not a receipt.
func (s *Store) Broadcast(ctx context.Context, files map[string][]byte, src Source, retryExact bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.enter()
	if err != nil {
		return err
	}
	defer release()
	if err := s.journalRole("worker"); err != nil {
		return err
	}
	if err := s.submissionEnabled(); err != nil {
		return err
	}
	p := s.state.Pending
	if p == nil {
		return fmt.Errorf("no pending signed proposal")
	}
	if p.Phase == "broadcast" {
		if _, err := s.reconcile(ctx, src); err == nil {
			return nil
		} else if !retryExact {
			return fmt.Errorf("outcome unresolved; exact-byte retry requires explicit selection: %w", err)
		}
		if s.poisoned {
			return fmt.Errorf("receipt persistence uncertain; reopen required")
		}
	} else if p.Phase != "signed" {
		return fmt.Errorf("transaction has not been imported and verified")
	}
	if p.Attempts >= 32 {
		return fmt.Errorf("broadcast attempt limit reached; operator review required")
	}
	r, a, err := s.liveRequest(p.Request, p.RequestSHA256, files)
	if err != nil {
		return err
	}
	checkpoint, err := s.current(ctx, src)
	if err != nil {
		return err
	}
	if err = s.lifetime(r, a, checkpoint); err != nil {
		return err
	}
	if _, _, err = s.liveRequest(p.Request, p.RequestSHA256, files); err != nil {
		return err
	}
	next := cloneState(s.state)
	next.Checkpoint = checkpoint
	next.ObservedAt = s.clock().UTC()
	next.Pending.Phase = "broadcast"
	next.Pending.Attempts++
	if p.Attempts == 0 {
		next.Pending.Anchor = checkpoint
	}
	if err = s.save(next); err != nil {
		return err
	}
	s.at("broadcast-intent-durable")
	if err = ctx.Err(); err != nil {
		return err
	}
	// A slow fsync or scheduling pause must not extend a signed admission or
	// consensus freshness window. The retained intent stays reconcilable.
	if _, _, err = s.liveRequest(p.Request, p.RequestSHA256, files); err != nil {
		return err
	}
	if !s.clock().UTC().Before(checkpoint.Time.Add(s.profile.Bounds.MaxAge)) {
		return fmt.Errorf("chain observation expired before broadcast; reconcile before retry")
	}
	hash, err := src.Broadcast(ctx, s.profile, bytes.Clone(s.state.Pending.Signed))
	s.at("after-broadcast")
	if err != nil {
		return err
	}
	if hash != s.state.Pending.TxSHA256 {
		return fmt.Errorf("RPC acknowledged a different transaction; outcome unresolved")
	}
	return nil
}
