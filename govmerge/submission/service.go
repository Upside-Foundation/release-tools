package submission

import (
	"context"
	"errors"
	"fmt"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// Progress is suitable for service monitoring. It carries neither keys nor
// signing bytes. A confirmed receipt describes submission, not a passed vote.
type Progress struct {
	Schema        string `json:"schema"`
	Role          string `json:"role"`
	Phase         string `json:"phase"`
	RequestSHA256 string `json:"request_sha256"`
	TxSHA256      string `json:"tx_sha256,omitempty"`
	Attempts      uint64 `json:"attempts"`
	ProposalID    uint64 `json:"proposal_id,omitempty"`
	ExecutionCode uint32 `json:"execution_code,omitempty"`
}

type SigningBackend interface {
	// The implementation must use the request digest as an idempotency key and
	// return the exact signed TxRaw. A lost response can repeat this same call;
	// it cannot change nonce, fee, timeout, messages or candidate.
	Sign(context.Context, SigningRequest) ([]byte, error)
}

func serviceProgress(role, pin string, state State) Progress {
	p := Progress{Schema: "upside-submission-progress/1", Role: role, Phase: "idle", RequestSHA256: pin}
	if r := state.Recovery; r != nil && r.Phase != "active" {
		p.Phase = "recovery-required"
		if r.Phase == "sealed" {
			p.Phase = "sealed"
		}
		return p
	}
	for _, r := range state.History {
		if r.RequestSHA256 == pin {
			p.Phase, p.TxSHA256, p.Attempts = r.Phase, r.TxSHA256, r.Attempts
			if r.Receipt != nil {
				p.ProposalID, p.ExecutionCode = r.Receipt.ProposalID, r.Receipt.Code
			}
			return p
		}
	}
	for _, ref := range state.HistoryArchives {
		for _, member := range ref.Members {
			if member.Progress.RequestSHA256 == pin {
				p = member.Progress
				p.Role = role
				return p
			}
		}
	}
	if r := state.Pending; r != nil {
		p.Phase, p.TxSHA256, p.Attempts = r.Phase, r.TxSHA256, r.Attempts
	}
	return p
}

// WorkerStep advances one explicitly selected job. The outbox lock is held by
// its sole service process for the job lifetime. A response from the mailbox is
// always verified; possession of mailbox write access is not signing authority.
func WorkerStep(ctx context.Context, s *Store, box *Mailbox, raw []byte, pin string, files map[string][]byte, src Source, retryExact bool) (Progress, error) {
	state, err := s.Status()
	p := serviceProgress("worker", pin, state)
	if err != nil {
		return p, err
	}
	if p.Phase == "sealed" || p.Phase == "recovery-required" {
		return p, fmt.Errorf("outbox recovery requires operator action")
	}
	if !digest(pin) || rv.Digest(raw) != pin {
		return p, fmt.Errorf("selected worker job fingerprint changed")
	}
	if p.Phase == "confirmed" || p.Phase == "failed" || p.Phase == "expired" {
		return p, nil
	}
	if state.Pending != nil && state.Pending.RequestSHA256 != pin {
		return p, fmt.Errorf("worker has another unresolved job")
	}
	if state.Pending != nil && state.Pending.Phase == "handoff" {
		return p, fmt.Errorf("signer state cannot be used as a worker outbox")
	}
	// Reconcile an ambiguous broadcast before accessing artifacts or signer.
	if state.Pending != nil && state.Pending.Phase == "broadcast" {
		if _, err = s.Reconcile(ctx, src); err == nil {
			state, err = s.Status()
			return serviceProgress("worker", pin, state), err
		}
		if !retryExact {
			p.Phase = "awaiting-receipt"
			return p, err
		}
		if err = s.Broadcast(ctx, files, src, true); err != nil {
			return p, err
		}
		state, err = s.Status()
		return serviceProgress("worker", pin, state), err
	}
	if state.Pending == nil || state.Pending.Phase == "prepared" {
		if _, err = s.Prepare(ctx, raw, pin, files, src); err != nil {
			return p, err
		}
		if err = s.publishRequest(ctx, box, raw, pin); err != nil {
			return p, err
		}
		var signed []byte
		signed, err = box.ReadSigned(pin)
		if errors.Is(err, ErrAwaitingSignature) {
			p.Phase = "awaiting-signature"
			return p, nil
		}
		if err != nil {
			return p, err
		}
		if err = s.ImportSigned(ctx, signed, files, src); err != nil {
			return p, err
		}
	}
	if err = s.Broadcast(ctx, files, src, false); err != nil {
		if latest, e := s.Status(); e == nil {
			p = serviceProgress("worker", pin, latest)
		}
		return p, err
	}
	state, err = s.Status()
	return serviceProgress("worker", pin, state), err
}

// SignerStep runs with separately provisioned profile, state, artifacts and
// backend. It rebuilds signing bytes from the approved candidate; it never
// trusts worker-supplied SignDoc bytes and never broadcasts a transaction.
func SignerStep(ctx context.Context, s *Store, box *Mailbox, pin string, files map[string][]byte, src Source, backend SigningBackend) (Progress, error) {
	state, err := s.Status()
	p := serviceProgress("signer", pin, state)
	if err != nil {
		return p, err
	}
	if p.Phase == "sealed" || p.Phase == "recovery-required" {
		return p, fmt.Errorf("outbox recovery requires operator action")
	}
	if !digest(pin) || backend == nil {
		return p, fmt.Errorf("selected signer job and backend required")
	}
	raw, err := box.ReadRequest(state.ProfileSHA256, pin)
	if err != nil {
		return p, err
	}
	if p.Phase == "confirmed" || p.Phase == "failed" || p.Phase == "expired" {
		return p, nil
	}
	if state.Pending != nil && state.Pending.Phase == "broadcast" {
		return p, fmt.Errorf("worker state cannot be used as a signer outbox")
	}
	if state.Pending != nil && state.Pending.Phase == "handoff" {
		if _, err = s.Reconcile(ctx, src); err == nil {
			state, err = s.Status()
			if err != nil {
				return p, err
			}
			p = serviceProgress("signer", pin, state)
			if p.Phase == "confirmed" || p.Phase == "failed" {
				return p, nil
			}
		} else if state.Pending.RequestSHA256 != pin {
			return p, fmt.Errorf("previous signature outcome unresolved: %w", err)
		}
	}
	if state.Pending != nil && state.Pending.RequestSHA256 != pin {
		return p, fmt.Errorf("signer has another unresolved job")
	}
	if state.Pending == nil || state.Pending.Phase == "prepared" {
		var signing SigningRequest
		signing, err = s.Prepare(ctx, raw, pin, files, src)
		if err != nil {
			return p, err
		}
		s.at("before-device-sign")
		var signed []byte
		signed, err = s.signWithBackend(ctx, backend, signing)
		s.at("after-device-sign")
		if errors.Is(err, ErrAwaitingSignature) {
			p.Phase = "awaiting-device"
			return p, nil
		}
		if err != nil {
			return p, err
		}
		if err = s.ImportSigned(ctx, signed, files, src); err != nil {
			return p, err
		}
	}
	signed, err := s.Handoff(ctx, pin, files, src)
	if err != nil {
		return p, err
	}
	if err = s.publishSigned(ctx, box, pin, signed); err != nil {
		return p, err
	}
	s.at("signature-response-durable")
	state, err = s.Status()
	return serviceProgress("signer", pin, state), err
}
