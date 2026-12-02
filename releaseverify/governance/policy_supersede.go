package governance

import (
	"bytes"
	"context"
	"fmt"

	pp "github.com/Upside-Foundation/release-tools/releasestatus/policyproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// SupersedePolicy replaces an uncommitted ready candidate with a strict,
// authenticated successor. It preserves the old receipt in the journal, uses
// the same retained trust and currently approved sources, and keeps installation blocked until
// the store commit and monitor acknowledgement both complete. It cannot repair
// expired consensus trust or skip signed incident recovery.
func (c *Client) SupersedePolicy(ctx context.Context, candidate []byte, pin string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.policyAgreement()
	if err != nil {
		return err
	}
	if !s.Pending || !digestOK(pin) || rv.Digest(candidate) != pin {
		return fmt.Errorf("pending policy and exact successor fingerprint required")
	}
	_, stored, trust, err := c.store.PolicyState()
	if err != nil {
		return err
	}
	var prior []byte
	if stored != nil {
		prior = stored.Candidate
	}
	if _, _, err := pp.Successor(candidate, prior, c.monitor.config.Policy, c.profile.Deployment, c.profile.Channel); err != nil {
		return err
	}
	m := c.monitor
	err = func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		if err := m.usable(); err != nil {
			return err
		}
		if m.state.policyReady == nil || m.state.pending != nil {
			return ErrQuarantined
		}
		if samePolicyReceipt(stored, &m.state.policyReady.Adoption) {
			return fmt.Errorf("policy already stored; resume acknowledgement before adopting a successor")
		}
		a := *m.state.policyReady.Attempt
		a.PolicyCandidate, a.PolicyRefresh = bytes.Clone(candidate), false
		a.SourcesSHA256 = rv.Digest(m.state.sources)
		if trust != a.Trust {
			return fmt.Errorf("supersession must retain the store checkpoint and trust bounds")
		}
		if err := m.validatePolicySupersession(&a); err != nil {
			return err
		}
		if m.remainingEvents() < 4 {
			return fmt.Errorf("policy supersession requires four journal slots; rotate first")
		}
		now, err := m.now()
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := m.append(MonitorEvent{PolicySupersede: &a}, now); err != nil {
			return err
		}
		return c.finishPolicyCollection(ctx, &a)
	}()
	if err != nil {
		return err
	}
	return c.resumePolicy(ctx)
}

func (m *Monitor) validatePolicySupersession(a *Attempt) error {
	if m.state.pending != nil || m.state.policyReady == nil || m.state.policyReady.Attempt == nil || m.state.conflict {
		return ErrQuarantined
	}
	old := m.state.policyReady.Attempt
	if a.Trust != old.Trust || a.Request != old.Request || a.SourcesSHA256 != rv.Digest(m.state.sources) ||
		m.state.resumeTrust != nil && a.Trust != *m.state.resumeTrust ||
		a.PolicyRefresh || a.RegistryRequired || a.ProposalID != 0 || len(a.Manifest) != 0 || len(a.Admission) != 0 {
		return fmt.Errorf("policy supersession changes retained scope, trust or sources")
	}
	c, err := pp.Parse(old.PolicyCandidate)
	if err != nil {
		return err
	}
	b, err := rp.ParseBootstrap(c.Bootstrap)
	if err != nil {
		return err
	}
	_, _, err = pp.Successor(a.PolicyCandidate, old.PolicyCandidate, m.config.Policy, b.Deployment, m.config.Channel)
	return err
}
