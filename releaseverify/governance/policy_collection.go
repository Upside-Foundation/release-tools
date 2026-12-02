package governance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	pp "github.com/Upside-Foundation/release-tools/releasestatus/policyproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const PolicyCollectionSchema = "upside-policy-collection/1"
const PolicyEventSchema = "upside-witness-event/4"
const PolicyJournalArchiveSchema = "upside-witness-archive/4"
const PolicyRefreshEventSchema = "upside-witness-event/5"
const PolicyRefreshJournalArchiveSchema = "upside-witness-archive/5"

type policyCollection struct {
	Schema          string          `json:"schema"`
	SourcesSHA256   string          `json:"sources_sha256"`
	CandidateSHA256 string          `json:"candidate_sha256"`
	Proof           json.RawMessage `json:"proof"`
	Witnesses       []Witness       `json:"witnesses"`
}

type policyReady struct {
	Adoption rv.PolicyAdoption
	Attempt  *Attempt
}

func (m *Monitor) activePolicy() rv.Policy {
	if m.state.policyCandidate == nil {
		return m.config.Policy
	}
	c, _ := pp.Parse(m.state.policyCandidate)
	raw, _ := rp.Replay(c.Bootstrap, c.History)
	r, _ := rp.ParseRecord(raw)
	p, _ := rp.ParsePolicy(r.Policy)
	return p
}
func (m *Monitor) activeConfig() MonitorConfig {
	c := m.config
	c.Policy = m.activePolicy()
	return c
}

func (m *Monitor) verifyPolicyCollection(ctx context.Context, candidate, data []byte, tr rv.ChainTrust, now time.Time, refresh, historical bool) (rv.PolicyAdoption, error) {
	var c policyCollection
	fail := func(err error) (rv.PolicyAdoption, error) { return rv.PolicyAdoption{}, err }
	if err := decodeCanonicalDocument(data, MaxCollection, &c); err != nil {
		return fail(err)
	}
	s, err := parseSources(m.state.sources, rv.Digest(m.state.sources))
	if err != nil {
		return fail(err)
	}
	if c.Schema != PolicyCollectionSchema || c.SourcesSHA256 != rv.Digest(m.state.sources) || c.CandidateSHA256 != rv.Digest(candidate) || len(c.Witnesses) != len(s.Witnesses) {
		return fail(fmt.Errorf("policy collection differs from enrolled sources or candidate"))
	}
	for i, w := range c.Witnesses {
		if w.SourceID != s.Witnesses[i].ID {
			return fail(fmt.Errorf("policy witness missing or reordered"))
		}
	}
	pin, bounds, err := chainTrust(tr)
	if err != nil {
		return fail(err)
	}
	can, err := pp.Parse(candidate)
	if err != nil {
		return fail(err)
	}
	b, err := rp.ParseBootstrap(can.Bootstrap)
	if err != nil {
		return fail(err)
	}
	if !historical && (tr.RegistryRootSHA256 == "" || tr.MaxProofAge > time.Duration(rv.MaxLiveProofAgeSeconds)*time.Second) {
		return fail(fmt.Errorf("current registry enrollment and bounded proof age required"))
	}
	if tr.RegistryRootSHA256 != "" && (rv.Digest(can.Bootstrap) != tr.RegistryRootSHA256 || b.Deployment != tr.Deployment) {
		return fail(fmt.Errorf("policy root differs from enrolled registry scope"))
	}
	previous := m.state.policyCandidate
	if refresh {
		if len(previous) == 0 || !bytes.Equal(candidate, previous) {
			return fail(fmt.Errorf("policy refresh must retain the exact adopted history"))
		}
		previous = nil
	}
	_, checkpoint, err := pp.Verify(ctx, candidate, previous, c.Proof, m.config.Policy, b.Deployment, m.config.Channel, pin, bounds, now)
	if err != nil {
		return fail(err)
	}
	next := rv.Checkpoint{Height: int64(checkpoint.Height), Hash: checkpoint.Hash, Time: checkpoint.Time.UTC().Format(time.RFC3339Nano)}
	if err := verifyWitnesses(ctx, c.Witnesses, m.config.Policy.ChainID, pin, bounds, now, next); err != nil {
		var conflict *WitnessConflictError
		if errors.As(err, &conflict) {
			conflict.Collection = bytes.Clone(data)
		}
		return fail(err)
	}
	return rv.PolicyAdoption{Deployment: b.Deployment, Candidate: bytes.Clone(candidate), Evidence: bytes.Clone(c.Proof), Anchor: tr.Checkpoint, ObservedAt: now.UTC().Format(time.RFC3339Nano), Checkpoint: next}, nil
}

// collectPolicy queries each enrolled endpoint itself. Uploaded transcripts can
// be replayed for audit, but cannot stand in for live witness collection.
func (m *Monitor) collectPolicy(ctx context.Context, candidate []byte, tr rv.ChainTrust, allowHTTP, refresh bool) ([]byte, rv.Checkpoint, error) {
	fail := func(err error) ([]byte, rv.Checkpoint, error) { return nil, rv.Checkpoint{}, err }
	s, err := parseSources(m.state.sources, rv.Digest(m.state.sources))
	if err != nil {
		return fail(err)
	}
	var sources []*cp.Source
	defer func() {
		for _, source := range sources {
			source.Close()
		}
	}()
	for _, endpoint := range append([]Endpoint{s.Primary}, s.Witnesses...) {
		u, _ := endpointURL(endpoint.URL)
		if !allowHTTP && u.Scheme != "https" {
			return fail(fmt.Errorf("loopback policy collection requires test profile"))
		}
		source, err := cp.NewSource(endpoint.URL)
		if err != nil {
			return fail(err)
		}
		sources = append(sources, source)
	}
	pin, bounds, err := chainTrust(tr)
	if err != nil {
		return fail(err)
	}
	started, err := m.now()
	if err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	height, err := newestHeight(ctx, sources, s.ChainID)
	if err != nil {
		return fail(err)
	}
	chain, err := sources[0].Headers(ctx, pin, height)
	if err != nil {
		return fail(err)
	}
	if _, err := cp.VerifyHeaderChain(ctx, chain, s.ChainID, pin, bounds, started); err != nil {
		return fail(err)
	}
	query, err := sources[0].StoreQuery(ctx, "upside", []byte{rp.CurrentKey}, height-1)
	if err != nil {
		return fail(err)
	}
	proof, err := json.Marshal(cp.Evidence{Anchor: chain.Anchor, Headers: chain.Headers, Query: query})
	if err != nil {
		return fail(err)
	}
	c := policyCollection{Schema: PolicyCollectionSchema, SourcesSHA256: rv.Digest(m.state.sources), CandidateSHA256: rv.Digest(candidate), Proof: proof}
	for i, endpoint := range s.Witnesses {
		chain, err := sources[i+1].Headers(ctx, pin, height)
		if err != nil {
			return fail(err)
		}
		c.Witnesses = append(c.Witnesses, Witness{SourceID: endpoint.ID, Chain: chain})
	}
	finished, err := m.now()
	if err != nil {
		return fail(err)
	}
	data, err := rv.Canonical(c)
	if err != nil {
		return fail(err)
	}
	a, err := m.verifyPolicyCollection(ctx, candidate, data, tr, finished, refresh, false)
	if err != nil {
		return fail(err)
	}
	return data, a.Checkpoint, nil
}
