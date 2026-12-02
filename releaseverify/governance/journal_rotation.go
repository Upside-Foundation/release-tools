package governance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const RotationSchema = "upside-witness-rotation/1"
const RotationEventSchema = "upside-witness-event/2"
const RotationDomain = "upside/witness-rotation/v1\x00"

// Rotation approves capacity only. No replacement state, checkpoint, sources,
// policy, retention/deletion instruction or private key is accepted.
type Rotation struct {
	Body       RotationBody   `json:"body"`
	Signatures []rv.Signature `json:"signatures"`
}
type RotationBody struct {
	Schema        string `json:"schema"`
	ConfigSHA256  string `json:"config_sha256"`
	HeadSHA256    string `json:"head_sha256"`
	Sequence      uint64 `json:"sequence"`
	ArchiveSHA256 string `json:"archive_sha256"`
	NextSegment   uint64 `json:"next_segment"`
	Requester     string `json:"requester"`
	NotBefore     string `json:"not_before"`
	Expires       string `json:"expires"`
}

func (m *Monitor) remainingEvents() uint64 {
	used := m.state.sequence - m.state.segmentStart
	if used >= MaxMonitorEvents || m.state.sequence >= MaxJournalEvents {
		return 0
	}
	return min(MaxMonitorEvents-used, MaxJournalEvents-m.state.sequence)
}

func (m *Monitor) nextSegment() uint64 {
	if m.state.rotations+1 >= MaxMonitorSegments {
		return 0
	}
	return m.state.rotations + 2
}

// Reconstruct the exact complete-prefix archive from replayed bytes, including
// all predecessor rotations. The archive summary alone never supplies state.
func journalSchema(m *Monitor) string {
	if m.state.initialInstallationEvents {
		return InitialInstallationJournalArchiveSchema
	}
	if m.state.installationEvents {
		return InstallationJournalArchiveSchema
	}
	if m.state.policySupersedeEvents {
		return PolicySupersedeJournalArchiveSchema
	}
	if m.state.registryEvents {
		return RegistryJournalArchiveSchema
	}
	if m.state.policyRefreshEvents {
		return PolicyRefreshJournalArchiveSchema
	}
	if m.state.policyEvents {
		return PolicyJournalArchiveSchema
	}
	if m.state.profileOrigin != "" {
		return ProfileJournalArchiveSchema
	}
	schema := JournalArchiveSchema
	if m.state.rotations > 0 {
		schema = RotatedJournalArchiveSchema
	}
	return schema
}

func journalFingerprint(m *Monitor) string {
	config, _ := rv.Canonical(m.config)
	schema := journalSchema(m)
	files := append([]JournalFile{{"config.json", m.pin, len(config)}}, m.state.files...)
	raw, _ := rv.Canonical(JournalArchive{schema, journalStatus(m), journalTime(m), files})
	return rv.Digest(raw)
}

func RotationSigningMessage(b RotationBody) ([]byte, error) {
	if b.Schema != RotationSchema || !digestOK(b.ConfigSHA256) || !digestOK(b.HeadSHA256) || !digestOK(b.ArchiveSHA256) || b.Sequence == 0 || b.Sequence >= MaxJournalEvents || b.NextSegment < 2 || b.NextSegment > MaxMonitorSegments || len(b.Requester) == 0 || len(b.Requester) > 128 {
		return nil, fmt.Errorf("invalid rotation identity or capacity")
	}
	start, err := exactTime(b.NotBefore)
	if err != nil {
		return nil, err
	}
	end, err := exactTime(b.Expires)
	if err != nil || !end.After(start) || end.Sub(start) > 24*time.Hour {
		return nil, fmt.Errorf("rotation window must be positive and at most 24 hours")
	}
	raw, err := rv.Canonical(b)
	if err != nil {
		return nil, err
	}
	return []byte(RotationDomain + rv.Digest(raw)), nil
}

func (m *Monitor) verifyRotation(raw []byte, now time.Time) (Rotation, error) {
	var r Rotation
	if err := decodeCanonicalDocument(raw, rv.MaxDocument, &r); err != nil {
		return r, err
	}
	msg, err := RotationSigningMessage(r.Body)
	if err != nil {
		return r, err
	}
	b := r.Body
	start, _ := exactTime(b.NotBefore)
	end, _ := exactTime(b.Expires)
	// Do not permit empty or consecutive rotations to spend the finite segment
	// allowance. A segment must include at least one non-rotation event.
	minimum := uint64(1)
	if m.state.rotations > 0 {
		minimum = 2
	}
	if now.IsZero() || now.Before(start) || !now.Before(end) || b.ConfigSHA256 != m.pin || b.HeadSHA256 != m.state.head || b.Sequence != m.state.sequence || b.ArchiveSHA256 != journalFingerprint(m) || b.NextSegment != m.state.rotations+2 || m.state.sequence-m.state.segmentStart < minimum {
		return r, fmt.Errorf("rotation differs from current journal, archive, segment or time")
	}
	known := map[string]rv.Identity{}
	for _, id := range m.activePolicy().Maintainers {
		known[id.ID] = id
	}
	if _, ok := known[b.Requester]; !ok {
		return r, fmt.Errorf("rotation requester must be enrolled")
	}
	if len(r.Signatures) < 2 || len(r.Signatures) > len(known) {
		return r, fmt.Errorf("two enrolled maintainers must approve rotation")
	}
	last := ""
	for _, sig := range r.Signatures {
		id, ok := known[sig.Identity]
		if !ok || sig.Identity <= last {
			return r, fmt.Errorf("unknown, duplicate or unordered rotation signer")
		}
		key, _ := hex.DecodeString(id.PublicKey)
		signature, err := hex.DecodeString(sig.Value)
		if err != nil || len(signature) != ed25519.SignatureSize || hex.EncodeToString(signature) != sig.Value || !ed25519.Verify(key, msg, signature) {
			return r, fmt.Errorf("invalid rotation signature")
		}
		last = sig.Identity
	}
	return r, nil
}

func (m *Monitor) reviewRotation(ctx context.Context, record []byte, directory string) (Rotation, error) {
	if err := m.usable(); err != nil {
		return Rotation{}, err
	}
	if err := ctx.Err(); err != nil {
		return Rotation{}, err
	}
	now, err := m.now()
	if err != nil {
		return Rotation{}, err
	}
	r, err := m.verifyRotation(record, now)
	if err != nil {
		return r, err
	}
	archive, err := ReviewJournalArchive(ctx, directory, r.Body.ArchiveSHA256, m.pin)
	if err != nil {
		return r, err
	}
	if archive.Monitor != journalStatus(m) || archive.ObservedAt != journalTime(m) {
		return r, fmt.Errorf("rotation archive differs from current journal")
	}
	// The separately exported copy is not a substitute for retained local
	// predecessors. Detect damage even if it happened after this handle opened.
	config, err := monitorFile(m.root, "config.json", rv.MaxDocument)
	if err != nil {
		return r, err
	}
	replay, err := newJournalReplay(config, m.pin)
	if err != nil {
		return r, err
	}
	names, err := journalEntries(m.root, "events", MaxJournalEvents)
	if err != nil {
		return r, err
	}
	if uint64(len(names)) != m.state.sequence {
		return r, fmt.Errorf("retained journal count changed")
	}
	for i, name := range names {
		if name != fmt.Sprintf("%06d.json", i+1) {
			return r, fmt.Errorf("missing retained predecessor")
		}
		raw, err := monitorFile(m.root, "events/"+name, maxMonitorEvent)
		if err != nil {
			return r, err
		}
		if err := replayJournalEvent(ctx, replay, raw); err != nil {
			return r, err
		}
	}
	if journalFingerprint(replay) != r.Body.ArchiveSHA256 {
		return r, fmt.Errorf("retained journal differs from archive")
	}
	// Review may take time; freshness must still hold immediately before append.
	now, err = m.now()
	if err != nil {
		return r, err
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	return m.verifyRotation(record, now)
}

func (m *Monitor) ReviewRotation(ctx context.Context, record []byte, directory string) (Rotation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reviewRotation(ctx, record, directory)
}

// RotateJournal appends one durable boundary and retains every prior event in
// place. Reopening replays the full prefix; no pointer swap or pruning occurs.
// A pending incident remains pending, requiring a recovery signed for its NEW
// head. External archive availability is checked here, not assumed at replay.
func (m *Monitor) RotateJournal(ctx context.Context, record []byte, directory string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := m.reviewRotation(ctx, record, directory); err != nil {
		return err
	}
	now, err := m.now()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.append(MonitorEvent{Rotation: bytes.Clone(record)}, now)
}

func (c *Client) rotationInputs(raw []byte, pin, name string) (string, error) {
	if _, err := c.policyAgreement(); err != nil {
		return "", err
	}
	if c.root == nil || c.store == nil || c.monitor == nil {
		return "", fmt.Errorf("client closed")
	}
	if !digestOK(pin) || rv.Digest(raw) != pin {
		return "", fmt.Errorf("rotation fingerprint mismatch")
	}
	if !installationName.MatchString(name) {
		return "", fmt.Errorf("invalid journal archive name")
	}
	directory := filepath.Join(c.profile.StateDirectory, "journal-"+name)
	if !canonicalClientPath(directory) {
		return "", fmt.Errorf("invalid journal archive path")
	}
	return directory, nil
}

func (c *Client) ReviewRotation(ctx context.Context, raw []byte, pin, archiveName string) (Rotation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	directory, err := c.rotationInputs(raw, pin, archiveName)
	if err != nil {
		return Rotation{}, err
	}
	return c.monitor.ReviewRotation(ctx, raw, directory)
}

func (c *Client) RotateJournal(ctx context.Context, raw []byte, pin, archiveName string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	directory, err := c.rotationInputs(raw, pin, archiveName)
	if err != nil {
		return err
	}
	return c.monitor.RotateJournal(ctx, raw, directory)
}
