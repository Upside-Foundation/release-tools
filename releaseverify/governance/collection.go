package governance

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const SourcesSchema = "upside-governance-sources/1"
const CollectionSchema = "upside-governance-collection/1"
const MaxCollection = MaxProof + 4*cp.MaxEvidence

var ErrWitnessConflict = errors.New("authenticated witness disagrees with primary; independent investigation required")
var sourceName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

// WitnessConflictError contains public evidence for incident retention. A caller
// must durably quarantine the source set before retrying after this error.
// Collection is a fresh copy; editing it cannot change the verifier's inputs.
type WitnessConflictError struct {
	SourceID         string
	Primary, Witness rv.Checkpoint
	Collection       []byte
}

func (e *WitnessConflictError) Error() string {
	return fmt.Sprintf("%s: %s", ErrWitnessConflict, e.SourceID)
}
func (e *WitnessConflictError) Unwrap() error { return ErrWitnessConflict }

type Endpoint struct {
	ID            string `json:"id"`
	Administrator string `json:"administrator"`
	URL           string `json:"url"`
}

// SourceSet must be enrolled separately from candidate data. Administrator
// independence is an operator assertion, not something a hostname can prove.
// Every configured witness is mandatory. No peer discovery or fallback exists.
type SourceSet struct {
	Schema    string     `json:"schema"`
	ChainID   string     `json:"chain_id"`
	Primary   Endpoint   `json:"primary"`
	Witnesses []Endpoint `json:"witnesses"`
}

func decodeCanonicalDocument(raw []byte, limit int, target any) error {
	if len(raw) == 0 || len(raw) > limit {
		return fmt.Errorf("document outside size bound")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return err
	}
	canonical, err := rv.Canonical(target)
	if err != nil || d.Decode(new(any)) != io.EOF || !bytes.Equal(raw, canonical) {
		return fmt.Errorf("document is not canonical")
	}
	return nil
}

func parseSources(data []byte, pin string) (SourceSet, error) {
	var s SourceSet
	if len(pin) != 64 || rv.Digest(data) != pin {
		return s, fmt.Errorf("source-set fingerprint mismatch")
	}
	if err := decodeCanonicalDocument(data, rv.MaxDocument, &s); err != nil {
		return s, err
	}
	if s.Schema != SourcesSchema || len(s.ChainID) == 0 || len(s.ChainID) > 50 || len(s.Witnesses) < 1 || len(s.Witnesses) > 3 {
		return s, fmt.Errorf("one primary and one to three witnesses required")
	}
	ids, administrators, hosts := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, e := range append([]Endpoint{s.Primary}, s.Witnesses...) {
		u, err := endpointURL(e.URL)
		if err != nil || !sourceName.MatchString(e.ID) || !sourceName.MatchString(e.Administrator) {
			return SourceSet{}, fmt.Errorf("invalid source identity or URL")
		}
		host := strings.ToLower(u.Hostname())
		// Multiple local ports exist only to exercise separate test validators.
		// Production HTTPS witnesses cannot reuse the same hostname at new paths.
		if u.Scheme == "http" {
			host = u.Host
		}
		if ids[e.ID] || administrators[e.Administrator] || hosts[host] {
			return SourceSet{}, fmt.Errorf("source identities, administrators and hosts must be distinct")
		}
		ids[e.ID], administrators[e.Administrator], hosts[host] = true, true, true
	}
	return s, nil
}

func endpointURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || u.Opaque != "" || len(raw) > 2048 || strings.HasSuffix(u.Hostname(), ".") || u.Host != strings.ToLower(u.Host) {
		return nil, fmt.Errorf("invalid endpoint URL")
	}
	if u.Path != "" && u.Path != "/" && path.Clean(u.Path) != u.Path {
		return nil, fmt.Errorf("noncanonical endpoint path")
	}
	if u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return nil, fmt.Errorf("missing host or port")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return nil, fmt.Errorf("invalid port")
		}
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("HTTPS required except explicit loopback tests")
		}
	}
	return u, nil
}

type Witness struct {
	SourceID string         `json:"source_id"`
	Chain    cp.HeaderChain `json:"chain"`
}

// Collection preserves checked bytes. Chain signatures authenticate headers;
// this transcript alone cannot prove which server supplied them. Runtime source
// provenance relies on the pinned endpoints and authenticated HTTPS transport.
type Collection struct {
	Schema        string          `json:"schema"`
	SourcesSHA256 string          `json:"sources_sha256"`
	Proof         json.RawMessage `json:"proof"`
	Witnesses     []Witness       `json:"witnesses"`
}

type WitnessedAdapter struct {
	base       *Adapter
	sources    SourceSet
	witnesses  []Witness
	collection []byte
}

var _ rv.CheckpointVerifier = (*WitnessedAdapter)(nil)

// NewWitnessed prepares offline replay of a bounded, complete transcript. The
// source pin and chain trust must come from independently enrolled client state.
func NewWitnessed(manifest, admission, collection []byte, policy rv.Policy, sources []byte, sourcePin string) (*WitnessedAdapter, error) {
	return newWitnessed(manifest, admission, collection, policy, sources, sourcePin, false)
}

func newWitnessed(manifest, admission, collection []byte, policy rv.Policy, sources []byte, sourcePin string, historical bool) (*WitnessedAdapter, error) {
	return witnessedForPurpose(manifest, admission, collection, policy, sources, sourcePin, historical, historical)
}

func witnessedForPurpose(manifest, admission, collection []byte, policy rv.Policy, sources []byte, sourcePin string, historical, installation bool) (*WitnessedAdapter, error) {
	s, err := parseSources(sources, sourcePin)
	if err != nil {
		return nil, err
	}
	var c Collection
	if err := decodeCanonicalDocument(collection, MaxCollection, &c); err != nil {
		return nil, err
	}
	if c.Schema != CollectionSchema || c.SourcesSHA256 != sourcePin || s.ChainID != policy.ChainID || len(c.Witnesses) != len(s.Witnesses) {
		return nil, fmt.Errorf("collection does not match enrolled sources")
	}
	for i, w := range c.Witnesses {
		if w.SourceID != s.Witnesses[i].ID {
			return nil, fmt.Errorf("missing, reordered or duplicate witness")
		}
	}
	// RawMessage is compacted inside outer canonical JSON; the standalone proof
	// format requires its final newline, restored only at this format boundary.
	proof := append(bytes.Clone(c.Proof), '\n')
	a, err := newAdapter(manifest, admission, proof, policy, historical)
	if err != nil {
		return nil, err
	}
	a.installation = installation
	return &WitnessedAdapter{base: a, sources: s, witnesses: c.Witnesses, collection: bytes.Clone(collection)}, nil
}

// VerifyHistoricalCollection replays a recorded transcript without returning a
// live authorization adapter. Legacy proofs omit the current policy registry.
func VerifyHistoricalCollection(ctx context.Context, manifest, admission, collection []byte, policy rv.Policy, sources []byte, sourcePin string, req rv.GovernanceRequest, tr rv.ChainTrust, observedAt time.Time) (rv.Checkpoint, error) {
	a, err := newWitnessed(manifest, admission, collection, policy, sources, sourcePin, true)
	if err != nil {
		return rv.Checkpoint{}, err
	}
	return a.VerifyCheckpoint(ctx, req, tr, observedAt)
}

func (a *WitnessedAdapter) VerifyCheckpoint(ctx context.Context, req rv.GovernanceRequest, tr rv.ChainTrust, now time.Time) (rv.Checkpoint, error) {
	if a == nil {
		return rv.Checkpoint{}, fmt.Errorf("missing witnessed adapter")
	}
	checkpoint, err := a.base.VerifyCheckpoint(ctx, req, tr, now)
	if err != nil {
		return rv.Checkpoint{}, err
	}
	if req.ChainID != a.sources.ChainID {
		return rv.Checkpoint{}, fmt.Errorf("source chain mismatch")
	}
	pin, bounds, err := chainTrust(tr)
	if err != nil {
		return rv.Checkpoint{}, err
	}
	if err := verifyWitnesses(ctx, a.witnesses, req.ChainID, pin, bounds, now, checkpoint); err != nil {
		var conflict *WitnessConflictError
		if errors.As(err, &conflict) {
			conflict.Collection = bytes.Clone(a.collection)
		}
		return rv.Checkpoint{}, err
	}
	return checkpoint, nil
}

func verifyWitnesses(ctx context.Context, witnesses []Witness, chainID string, pin cp.Checkpoint, bounds cp.Bounds, now time.Time, checkpoint rv.Checkpoint) error {
	for _, w := range witnesses {
		got, err := cp.VerifyHeaderChain(ctx, w.Chain, chainID, pin, bounds, now)
		if err != nil {
			return fmt.Errorf("witness %s: %w", w.SourceID, err)
		}
		observed := rv.Checkpoint{Height: int64(got.Height), Hash: got.Hash, Time: got.Time.UTC().Format(time.RFC3339Nano)}
		if observed.Height != checkpoint.Height {
			return fmt.Errorf("witness %s returned a different height", w.SourceID)
		}
		if observed != checkpoint {
			return &WitnessConflictError{SourceID: w.SourceID, Primary: checkpoint, Witness: observed}
		}
	}
	return nil
}

// Collector queries only an independently pinned source set. It is a live
// CheckpointVerifier: each Store.Update check recollects proofs and all witnesses.
// It writes no trust state and never resets an expired checkpoint or removes a
// failing witness. Use Monitor.Verifier to retain evidence and durably quarantine
// conflicts/incomplete attempts; this bare collector has no persistent state.
type Collector struct {
	sources             SourceSet
	sourceBytes         []byte
	sourcePin           string
	manifest, admission []byte
	policy              rv.Policy
	primary             *cp.Source
	witnesses           []*cp.Source
	proposalID          uint64
	installation        bool
	completedOnly       bool
	clock               func() time.Time // fixed to time.Now in production; tests supply history
}

var _ rv.CheckpointVerifier = (*Collector)(nil)

func NewCollector(manifest, admission []byte, policy rv.Policy, proposalID uint64, sources []byte, sourcePin string, allowLoopbackHTTP bool) (*Collector, error) {
	s, err := parseSources(sources, sourcePin)
	if err != nil {
		return nil, err
	}
	pb, err := rv.Canonical(policy)
	if err != nil {
		return nil, err
	}
	p, err := rv.ParsePolicy(pb)
	if err != nil {
		return nil, err
	}
	if s.ChainID != p.ChainID || len(manifest) > rv.MaxDocument || len(admission) > rv.MaxDocument {
		return nil, fmt.Errorf("invalid collector scope")
	}
	m, err := rv.ParseManifest(manifest)
	if err != nil {
		return nil, err
	}
	if releaseVoteRequired(p, m.Channel) {
		if proposalID == 0 || len(admission) == 0 {
			return nil, fmt.Errorf("proposal and admission required by current policy")
		}
	} else if proposalID != 0 || len(admission) != 0 {
		return nil, fmt.Errorf("ungated release must not claim proposal authorization")
	}
	c := &Collector{sources: s, sourceBytes: bytes.Clone(sources), sourcePin: sourcePin, manifest: bytes.Clone(manifest), admission: bytes.Clone(admission), policy: p, proposalID: proposalID, clock: time.Now}
	for i, e := range append([]Endpoint{s.Primary}, s.Witnesses...) {
		u, _ := endpointURL(e.URL)
		if u.Scheme != "https" && !allowLoopbackHTTP {
			c.Close()
			return nil, fmt.Errorf("loopback HTTP requires explicit test opt-in")
		}
		src, err := cp.NewSource(e.URL)
		if err != nil {
			c.Close()
			return nil, err
		}
		if i == 0 {
			c.primary = src
		} else {
			c.witnesses = append(c.witnesses, src)
		}
	}
	return c, nil
}

func (c *Collector) Close() {
	if c.primary != nil {
		c.primary.Close()
	}
	for _, s := range c.witnesses {
		s.Close()
	}
}

func (c *Collector) VerifyCheckpoint(ctx context.Context, req rv.GovernanceRequest, tr rv.ChainTrust, now time.Time) (rv.Checkpoint, error) {
	_, checkpoint, err := c.Collect(ctx, req, tr, now)
	return checkpoint, err
}

// Collect returns a successful transcript and checkpoint only after rechecking
// admission/proof freshness with the clock at completion, after all network I/O.
func (c *Collector) Collect(ctx context.Context, req rv.GovernanceRequest, tr rv.ChainTrust, now time.Time) ([]byte, rv.Checkpoint, error) {
	fail := func(err error) ([]byte, rv.Checkpoint, error) { return nil, rv.Checkpoint{}, err }
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if c == nil {
		return fail(fmt.Errorf("missing collector"))
	}
	started := c.clock().UTC()
	if now.IsZero() || started.Before(now) {
		return fail(fmt.Errorf("clock behind store observation"))
	}
	admission, err := verifyReleaseInput(c.manifest, c.admission, c.policy, req, c.proposalID, started)
	if err != nil {
		return fail(err)
	}
	pin, bounds, err := chainTrust(tr)
	if err != nil {
		return fail(err)
	}
	hash, err := hex.DecodeString(pin.Hash)
	if err != nil || len(hash) != 32 || hex.EncodeToString(hash) != pin.Hash || bounds.Validate() != nil || !started.Before(pin.Time.Add(bounds.TrustPeriod)) || pin.Time.After(started.Add(bounds.MaxClockDrift)) {
		return fail(fmt.Errorf("invalid or expired retained trust; independent recovery required"))
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	height, err := newestHeight(ctx, append([]*cp.Source{c.primary}, c.witnesses...), req.ChainID)
	if err != nil {
		return fail(fmt.Errorf("primary status: %w", err))
	}
	chain, err := c.primary.Headers(ctx, pin, height)
	if err != nil {
		return fail(fmt.Errorf("primary headers: %w", err))
	}
	// Reject unauthenticated primary hints before further collection.
	if _, err := cp.VerifyHeaderChain(ctx, chain, req.ChainID, pin, bounds, started); err != nil {
		return fail(err)
	}
	governed := releaseVoteRequired(c.policy, req.Channel)
	if c.completedOnly && (!c.installation || !governed || req.Action != "software-upgrade" || admission.Proposal.Upgrade.Height < 1 || height <= uint64(admission.Proposal.Upgrade.Height)) {
		return fail(fmt.Errorf("initial installation requires the latest completed upgrade"))
	}
	proof := Proof{Schema: RegistryProofSchema, Proposal: json.RawMessage("null"), PendingPlan: json.RawMessage("null")}
	if governed {
		proof.Schema, proof.ProposalID = ProofSchema, c.proposalID
		key := make([]byte, 9)
		binary.BigEndian.PutUint64(key[1:], c.proposalID)
		query, err := c.primary.StoreQuery(ctx, "gov", key, height-1)
		if err != nil {
			return fail(err)
		}
		proof.Proposal, err = json.Marshal(cp.Evidence{Anchor: chain.Anchor, Headers: chain.Headers, Query: query})
		if err != nil {
			return fail(err)
		}
	}
	query, err := c.primary.StoreQuery(ctx, "upside", []byte{rp.CurrentKey}, height-1)
	if err != nil {
		return fail(fmt.Errorf("current policy registry query: %w", err))
	}
	proof.PolicyRegistry, err = json.Marshal(cp.Evidence{Anchor: chain.Anchor, Headers: chain.Headers, Query: query})
	if err != nil {
		return fail(err)
	}
	if governed && req.Action == "software-upgrade" {
		applied := c.installation && admission.Proposal.Upgrade.Height > 0 && height > uint64(admission.Proposal.Upgrade.Height)
		key := []byte{0}
		if applied {
			key = []byte{2}
		}
		query, err = c.primary.StoreQuery(ctx, "upgrade", key, height-1)
		if err != nil {
			return fail(err)
		}
		plan, marshalErr := json.Marshal(cp.Evidence{Anchor: chain.Anchor, Headers: chain.Headers, Query: query})
		err = marshalErr
		if err != nil {
			return fail(err)
		}
		if applied {
			proof.Schema, proof.CompletedPlan = AppliedUpgradeProofSchema, plan
		} else {
			proof.PendingPlan = plan
		}
	}
	proofBytes, err := rv.Canonical(proof)
	if err != nil {
		return fail(err)
	}
	collection := Collection{Schema: CollectionSchema, SourcesSHA256: c.sourcePin, Proof: proofBytes}
	for i, source := range c.witnesses {
		e := c.sources.Witnesses[i]
		witness, err := source.Headers(ctx, pin, height)
		if err != nil {
			return fail(fmt.Errorf("witness %s headers: %w", e.ID, err))
		}
		collection.Witnesses = append(collection.Witnesses, Witness{SourceID: e.ID, Chain: witness})
	}
	finished := c.clock().UTC()
	if finished.Before(started) {
		return fail(fmt.Errorf("clock moved backwards during collection"))
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	data, err := rv.Canonical(collection)
	if err != nil {
		return fail(err)
	}
	a, err := witnessedForPurpose(c.manifest, c.admission, data, c.policy, c.sourceBytes, c.sourcePin, false, c.installation)
	if err != nil {
		return fail(err)
	}
	a.base.completedOnly = c.completedOnly
	checkpoint, err := a.VerifyCheckpoint(ctx, req, tr, finished)
	if err != nil {
		return fail(err)
	}
	return data, checkpoint, nil
}

// newestHeight samples every mandatory endpoint before selecting a checkpoint.
// Status is only a hint: every endpoint must subsequently supply authenticated
// headers at the maximum advertised height. A stale primary cannot truncate a
// newer witness's view. Normal moving tips are allowed when all sources can
// serve the selected height; unavailable sources fail closed without fallback.
func newestHeight(ctx context.Context, sources []*cp.Source, chainID string) (uint64, error) {
	var height uint64
	for i, source := range sources {
		latest, err := source.LatestHeight(ctx, chainID)
		if err != nil {
			return 0, fmt.Errorf("source %d status: %w", i, err)
		}
		if latest > height {
			height = latest
		}
	}
	return height, nil
}
