package governance

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	pp "github.com/Upside-Foundation/release-tools/releasestatus/policyproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

var ErrPolicyPending = errors.New("policy adoption pending; resume-policy required")

type ClientPolicyStatus struct {
	PolicySHA256     string `json:"policy_sha256"`
	RegistrySequence uint64 `json:"registry_sequence"`
	CandidateSHA256  string `json:"candidate_sha256,omitempty"`
	Pending          bool   `json:"pending"`
}

func (c *Client) policyAgreement() (ClientPolicyStatus, error) {
	var result ClientPolicyStatus
	if c.store == nil || c.monitor == nil {
		return result, fmt.Errorf("client closed")
	}
	p, a, trust, err := c.store.PolicyState()
	if err != nil {
		return result, err
	}
	if trust.Deployment != "" && trust.Deployment != c.profile.Deployment {
		return result, fmt.Errorf("registry deployment differs from client enrollment")
	}
	raw, _ := rv.Canonical(p)
	result.PolicySHA256 = rv.Digest(raw)
	var candidate []byte
	if a != nil {
		if a.Deployment != c.profile.Deployment {
			return result, fmt.Errorf("stored policy deployment mismatch")
		}
		candidate = a.Candidate
		v, err := pp.Parse(candidate)
		if err != nil {
			return result, err
		}
		result.RegistrySequence = uint64(len(v.History))
		result.CandidateSHA256 = rv.Digest(candidate)
	}
	m := c.monitor
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.usable(); err != nil {
		return result, err
	}
	result.Pending = m.state.policyReady != nil
	if ready := m.state.policyReady; ready != nil {
		if ready.Adoption.Deployment != c.profile.Deployment {
			return result, fmt.Errorf("pending policy deployment mismatch")
		}
		if bytes.Equal(candidate, ready.Adoption.Candidate) {
			if samePolicyReceipt(a, &ready.Adoption) {
				return result, nil
			}
			// Before a refresh commits, the candidate is already active but its
			// old receipt remains. Accept that state only at the recorded anchor.
			if ready.Attempt == nil || !ready.Attempt.PolicyRefresh || trust.Checkpoint != ready.Attempt.Trust.Checkpoint {
				return result, fmt.Errorf("store policy receipt differs from journal")
			}
		}
	}
	if !bytes.Equal(candidate, m.state.policyCandidate) {
		return result, fmt.Errorf("store and monitor policy histories differ")
	}
	monitorPolicy, _ := rv.Canonical(m.activePolicy())
	if !bytes.Equal(raw, monitorPolicy) {
		return result, fmt.Errorf("store and monitor authority differ")
	}
	return result, nil
}

func samePolicyReceipt(a, b *rv.PolicyAdoption) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	x, _ := rv.Canonical(a)
	y, _ := rv.Canonical(b)
	return bytes.Equal(x, y)
}

func (c *Client) requirePolicyAgreement() error {
	s, err := c.policyAgreement()
	if err != nil {
		return err
	}
	if s.Pending {
		return ErrPolicyPending
	}
	_, _, trust, err := c.store.PolicyState()
	if err != nil {
		return err
	}
	if trust.RegistryRootSHA256 == "" {
		return fmt.Errorf("legacy enrollment permits status and journal export only")
	}
	return nil
}

// AdoptPolicy selects an exact candidate, obtains live registry and witness
// evidence, and then commits store authority before activating monitor authority.
// No change to a local JSON configuration or uploaded transcript can authorize it.
func (c *Client) AdoptPolicy(ctx context.Context, candidate []byte, pin string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requirePolicyAgreement(); err != nil {
		return err
	}
	if !digestOK(pin) || rv.Digest(candidate) != pin {
		return fmt.Errorf("policy candidate fingerprint mismatch")
	}
	return c.collectPolicyChange(ctx, candidate, false)
}

// RefreshPolicy reads the current registry through the enrolled witnesses. It
// accepts only the exact already-adopted policy; no candidate or trust override
// is accepted. Expired consensus trust still requires independent recovery.
func (c *Client) RefreshPolicy(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requirePolicyAgreement(); err != nil {
		return err
	}
	_, a, _, err := c.store.PolicyState()
	if err != nil {
		return err
	}
	if a == nil {
		return fmt.Errorf("no adopted policy to refresh")
	}
	return c.collectPolicyChange(ctx, a.Candidate, true)
}

func (c *Client) collectPolicyChange(ctx context.Context, candidate []byte, refresh bool) error {
	_, previous, trust, err := c.store.PolicyState()
	if err != nil {
		return err
	}
	var prior []byte
	if previous != nil {
		prior = previous.Candidate
	}
	if refresh {
		if len(prior) == 0 || !bytes.Equal(candidate, prior) {
			return fmt.Errorf("policy refresh history mismatch")
		}
		prior = nil
	}
	if _, _, err := pp.Successor(candidate, prior, c.monitor.config.Policy, c.profile.Deployment, c.profile.Channel); err != nil {
		return err
	}
	store, err := c.store.Status()
	if err != nil {
		return err
	}
	m := c.monitor
	err = func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		if err := m.usable(); err != nil {
			return err
		}
		if m.state.pending != nil || m.state.policyReady != nil {
			return ErrQuarantined
		}
		if m.state.resumeTrust != nil && trust != *m.state.resumeTrust {
			return fmt.Errorf("policy trust differs from retained recovery trust")
		}
		if m.remainingEvents() < 4 {
			return fmt.Errorf("policy adoption requires four journal slots; rotate first")
		}
		now, err := m.now()
		if err != nil {
			return err
		}
		observed, err := exactTime(store.ObservedAt)
		if err != nil || now.Before(observed) {
			return fmt.Errorf("clock behind store observation")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		a := &Attempt{Request: rv.GovernanceRequest{ChainID: c.profile.ChainID, Channel: c.profile.Channel}, Trust: trust, SourcesSHA256: rv.Digest(m.state.sources), PolicyCandidate: bytes.Clone(candidate), PolicyRefresh: refresh}
		if err := m.append(MonitorEvent{Attempt: a}, now); err != nil {
			return err
		}
		return c.finishPolicyCollection(ctx, a)
	}()
	if err != nil {
		return err
	}
	return c.resumePolicy(ctx)
}

// Called with the monitor mutex held, after a durable attempt exists.
func (c *Client) finishPolicyCollection(ctx context.Context, a *Attempt) error {
	m := c.monitor
	data, checkpoint, collectErr := m.collectPolicy(ctx, a.PolicyCandidate, a.Trust, c.profile.LoopbackTest, a.PolicyRefresh)
	now, err := m.now()
	if err != nil {
		m.poisoned = true
		return err
	}
	o := &Outcome{Result: "accepted", Checkpoint: checkpoint, Collection: data}
	if collectErr != nil {
		o = &Outcome{Result: "rejected", Reason: "policy collection rejected; no authority changed"}
		var conflict *WitnessConflictError
		if errors.As(collectErr, &conflict) {
			o.Result = "conflict"
			o.Reason = "authenticated policy witness conflict"
			o.Collection = bytes.Clone(conflict.Collection)
		}
	}
	if err := m.append(MonitorEvent{Outcome: o}, now); err != nil {
		return err
	}
	return collectErr
}

// ResumePolicy completes only the recorded candidate. If the store already
// committed, it repairs only the journal acknowledgement, without a new trust
// decision. If it did not, fresh proof is required and expiry fails closed.
func (c *Client) ResumePolicy(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.resumePolicy(ctx)
}

func (c *Client) resumePolicy(ctx context.Context) error {
	s, err := c.policyAgreement()
	if err != nil {
		return err
	}
	if !s.Pending {
		return fmt.Errorf("no pending policy adoption")
	}
	_, stored, _, err := c.store.PolicyState()
	if err != nil {
		return err
	}
	m := c.monitor
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.state.pending != nil || m.state.policyReady == nil {
		return ErrQuarantined
	}
	a := m.state.policyReady.Adoption
	if !samePolicyReceipt(stored, &a) {
		commit := c.store.AdoptPolicy
		if m.state.policyReady.Attempt.PolicyRefresh {
			commit = c.store.RefreshPolicy
		}
		if err := commit(ctx, a); err != nil {
			return err
		}
	}
	now, err := m.now()
	if err != nil {
		return err
	}
	return m.append(MonitorEvent{PolicyActivate: &a}, now)
}

// RetryPolicy refreshes expired collection evidence for exactly the pending
// candidate, with the same retained trust and sources. After store activation,
// only ResumePolicy is allowed; retry cannot roll authority back.
func (c *Client) RetryPolicy(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.policyAgreement()
	if err != nil {
		return err
	}
	if !s.Pending {
		return fmt.Errorf("no pending policy adoption")
	}
	_, stored, _, err := c.store.PolicyState()
	if err != nil {
		return err
	}
	m := c.monitor
	err = func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.state.pending != nil || m.state.policyReady == nil {
			return ErrQuarantined
		}
		if samePolicyReceipt(stored, &m.state.policyReady.Adoption) {
			return fmt.Errorf("policy already stored; resume acknowledgement")
		}
		if m.remainingEvents() < 4 {
			return fmt.Errorf("policy retry requires four journal slots; rotate first")
		}
		now, err := m.now()
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := m.append(MonitorEvent{PolicyRetry: true}, now); err != nil {
			return err
		}
		return c.finishPolicyCollection(ctx, m.state.pending)
	}()
	if err != nil {
		return err
	}
	return c.resumePolicy(ctx)
}

// PolicyCandidate creates the canonical selection document from public registry
// history. This helper supplies no authorization; clients still verify execution.
func PolicyCandidate(bootstrap []byte, history [][]byte) ([]byte, error) {
	raw, err := rp.Canonical(pp.Candidate{Schema: pp.Schema, Bootstrap: bootstrap, History: history})
	if err != nil {
		return nil, err
	}
	_, err = pp.Parse(raw)
	return raw, err
}
