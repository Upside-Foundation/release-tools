package governance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const ProfileChangeSchema = "upside-client-profile-change/1"
const ProfileChangeDomain = "upside/client-profile-change/v1\x00"
const ProfileEventSchema = "upside-witness-event/3"
const MaxProfileChange = 4*rv.MaxDocument + 1024

// ProfileChange changes only the two publication URLs. It cannot change the
// release policy, trust, transport permission, chain, channel or local state path.
type ProfileChange struct {
	Body       ProfileChangeBody `json:"body"`
	Signatures []rv.Signature    `json:"signatures"`
}

type ProfileChangeBody struct {
	Schema          string `json:"schema"`
	ConfigSHA256    string `json:"config_sha256"`
	HeadSHA256      string `json:"head_sha256"`
	Sequence        uint64 `json:"sequence"`
	StoreSHA256     string `json:"store_sha256"`
	PreviousProfile []byte `json:"previous_profile"`
	NextProfile     []byte `json:"next_profile"`
	Requester       string `json:"requester"`
	NotBefore       string `json:"not_before"`
	Expires         string `json:"expires"`
}

func profileEndpoints(previous, next []byte) (ClientProfile, ClientProfile, error) {
	old, err := parseClientProfile(previous, rv.Digest(previous))
	if err != nil {
		return old, ClientProfile{}, err
	}
	p, err := parseClientProfile(next, rv.Digest(next))
	if err != nil {
		return old, p, err
	}
	unchanged := p
	unchanged.MetadataURL = old.MetadataURL
	unchanged.TargetsURL = old.TargetsURL
	if unchanged != old || p == old {
		return old, p, fmt.Errorf("profile change must change only publication URLs")
	}
	return old, p, nil
}

func ProfileChangeSigningMessage(b ProfileChangeBody) ([]byte, error) {
	if b.Schema != ProfileChangeSchema || !digestOK(b.ConfigSHA256) || !digestOK(b.HeadSHA256) || !digestOK(b.StoreSHA256) || b.Sequence >= MaxJournalEvents || len(b.Requester) == 0 || len(b.Requester) > 128 {
		return nil, fmt.Errorf("invalid profile change identity")
	}
	if _, _, err := profileEndpoints(b.PreviousProfile, b.NextProfile); err != nil {
		return nil, err
	}
	start, err := exactTime(b.NotBefore)
	if err != nil {
		return nil, err
	}
	end, err := exactTime(b.Expires)
	if err != nil || !end.After(start) || end.Sub(start) > 24*time.Hour {
		return nil, fmt.Errorf("profile change window must be positive and at most 24 hours")
	}
	raw, err := rv.Canonical(b)
	if err != nil {
		return nil, err
	}
	return []byte(ProfileChangeDomain + rv.Digest(raw)), nil
}

func (m *Monitor) verifyProfileChange(raw []byte, now time.Time) (ProfileChange, error) {
	var r ProfileChange
	if err := decodeCanonicalDocument(raw, MaxProfileChange, &r); err != nil {
		return r, err
	}
	msg, err := ProfileChangeSigningMessage(r.Body)
	if err != nil {
		return r, err
	}
	b := r.Body
	old, _, _ := profileEndpoints(b.PreviousProfile, b.NextProfile)
	start, _ := exactTime(b.NotBefore)
	end, _ := exactTime(b.Expires)
	if now.IsZero() || now.Before(start) || !now.Before(end) || b.ConfigSHA256 != m.pin || b.HeadSHA256 != m.state.head || b.Sequence != m.state.sequence || old.MonitorSHA256 != m.pin || old.BootstrapSHA256 != m.config.StoreBootstrapSHA256 || old.Channel != m.config.Channel || old.ChainID != m.config.Policy.ChainID || (m.state.profileCurrent != "" && rv.Digest(b.PreviousProfile) != m.state.profileCurrent) {
		return r, fmt.Errorf("profile change differs from current journal, scope, profile or time")
	}
	// Leave a slot for recovery even while applying an endpoint change to a
	// quarantined client. Rotation remains a separate signed operation.
	if m.remainingEvents() < 2 {
		return r, fmt.Errorf("insufficient segment capacity for profile change and recovery")
	}
	known := map[string]rv.Identity{}
	for _, id := range m.activePolicy().Maintainers {
		known[id.ID] = id
	}
	if _, ok := known[b.Requester]; !ok {
		return r, fmt.Errorf("profile change requester must be enrolled")
	}
	if len(r.Signatures) < 2 || len(r.Signatures) > len(known) {
		return r, fmt.Errorf("two enrolled maintainers must approve profile change")
	}
	last := ""
	for _, sig := range r.Signatures {
		id, ok := known[sig.Identity]
		if !ok || sig.Identity <= last {
			return r, fmt.Errorf("unknown, duplicate or unordered profile signer")
		}
		key, _ := hex.DecodeString(id.PublicKey)
		signature, err := hex.DecodeString(sig.Value)
		if err != nil || len(signature) != ed25519.SignatureSize || hex.EncodeToString(signature) != sig.Value || !ed25519.Verify(key, msg, signature) {
			return r, fmt.Errorf("invalid profile change signature")
		}
		last = sig.Identity
	}
	return r, nil
}

// The enrollment marker remains immutable. The monitor is the sole commit
// record for successor profiles, so no two-file profile/pointer update is needed.
func (c *Client) changeProfile(ctx context.Context, raw []byte, pin string, apply bool) (ProfileChange, error) {
	if err := c.requirePolicyAgreement(); err != nil {
		return ProfileChange{}, err
	}
	if c.root == nil || c.store == nil || c.monitor == nil {
		return ProfileChange{}, fmt.Errorf("client closed")
	}
	if err := ctx.Err(); err != nil {
		return ProfileChange{}, err
	}
	if len(raw) > MaxProfileChange || !digestOK(pin) || rv.Digest(raw) != pin {
		return ProfileChange{}, fmt.Errorf("profile change fingerprint mismatch or size exceeded")
	}
	s, err := c.store.Status()
	if err != nil {
		return ProfileChange{}, err
	}
	storeBytes, err := rv.Canonical(s)
	if err != nil {
		return ProfileChange{}, err
	}
	m := c.monitor
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.usable(); err != nil {
		return ProfileChange{}, err
	}
	now, err := m.now()
	if err != nil {
		return ProfileChange{}, err
	}
	r, err := m.verifyProfileChange(raw, now)
	if err != nil {
		return r, err
	}
	if rv.Digest(r.Body.PreviousProfile) != c.pin || r.Body.StoreSHA256 != rv.Digest(storeBytes) {
		return r, fmt.Errorf("profile change differs from selected client or retained store")
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	if !apply {
		return r, nil
	}
	now, err = m.now()
	if err != nil {
		return r, err
	}
	if err := m.append(MonitorEvent{ProfileChange: bytes.Clone(raw)}, now); err != nil {
		return r, err
	}
	c.profile, err = parseClientProfile(r.Body.NextProfile, rv.Digest(r.Body.NextProfile))
	if err != nil {
		return r, err
	} // Already validated before persistence.
	c.pin = rv.Digest(r.Body.NextProfile)
	return r, nil
}

// ReviewProfileChange is read-only. Apply repeats the checks against the then
// current store, monitor head and time. Review grants no reusable permission.
func (c *Client) ReviewProfileChange(ctx context.Context, raw []byte, pin string) (ProfileChange, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changeProfile(ctx, raw, pin, false)
}

func (c *Client) ChangeProfile(ctx context.Context, raw []byte, pin string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.changeProfile(ctx, raw, pin, true)
	return err
}
