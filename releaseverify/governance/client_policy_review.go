package governance

import (
	"context"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// ExportPolicyReview returns public retained authority for an offline reviewer.
// It cannot clear quarantine, finish adoption, refresh proof or authorize a vote.
func (c *Client) ExportPolicyReview(ctx context.Context) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requirePolicyAgreement(); err != nil {
		return nil, err
	}
	m := c.monitor
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.usable(); err != nil {
		return nil, err
	}
	if m.state.pending != nil || m.state.policyReady != nil || m.state.conflict {
		return nil, ErrQuarantined
	}
	if _, err := m.now(); err != nil {
		return nil, err
	}
	raw, err := c.store.ExportPolicyReviewState(ctx)
	if err != nil {
		return nil, err
	}
	s, err := rv.VerifyPolicyReviewState(ctx, raw, rv.Digest(raw), m.clock().UTC())
	if err != nil {
		return nil, err
	}
	if m.state.resumeTrust != nil && s.Checkpoint != m.state.resumeTrust.Checkpoint {
		return nil, ErrQuarantined
	}
	return raw, nil
}
