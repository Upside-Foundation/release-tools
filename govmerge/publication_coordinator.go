package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	gov "github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

type publicationClient interface {
	Status() (gov.ClientStatus, error)
	Update(context.Context, []byte, string) error
	Publication(context.Context, []byte, string) (rv.Publication, error)
}

func publicationSelection(raw []byte, pin string, scope publicationScope) (publicationRecord, error) {
	var record publicationRecord
	if rv.Digest(raw) != pin {
		return record, fmt.Errorf("candidate fingerprint mismatch")
	}
	var c gov.ClientCandidate
	if len(raw) == 0 || len(raw) > gov.MaxClientCandidate {
		return record, fmt.Errorf("candidate size invalid")
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return record, err
	}
	b, err := rv.Canonical(c)
	if err != nil || !bytes.Equal(b, raw) || c.Schema != gov.ClientCandidateSchema {
		return record, fmt.Errorf("candidate must be canonical")
	}
	m, err := rv.ParseManifest(c.Manifest)
	if err != nil {
		return record, err
	}
	if m.ChainID != scope.Chain || m.Channel != scope.Channel {
		return record, fmt.Errorf("candidate outside publisher scope")
	}
	commit := ""
	for _, s := range m.Sources {
		if s.Repository == scope.Repository && s.Component == scope.Component {
			commit = s.Commit
		}
	}
	if commit == "" {
		return record, fmt.Errorf("publication destination is outside the approved source identity")
	}
	record.CandidateSHA256 = pin
	record.Sequence = m.Sequence
	record.Previous = m.Previous
	record.Plan = verifiedPlan{Repository: scope.Repository, Component: scope.Component, Branch: m.Channel, Commit: commit, Tag: fmt.Sprintf("release-%s-%d", m.Channel, m.Sequence), ManifestSHA256: rv.Digest(c.Manifest)}
	return record, nil
}

func (j *publicationJournal) validate(selected rv.Status) error {
	needed := len(j.state.History)
	if j.state.Pending != nil {
		needed++
	}
	if j.state.Replacement != nil {
		needed++
	}
	if needed > maxPublicationHistory {
		return fmt.Errorf("publication history capacity cannot retain this transition")
	}
	sequence := uint64(0)
	manifest := "genesis"
	if j.state.Archive != nil {
		if _, err := j.walkArchives(nil); err != nil {
			return err
		}
		sequence, manifest = j.state.Archive.Sequence, j.state.Archive.ManifestSHA256
	}
	var nextRecord *publicationRecord
	if j.state.Pending != nil {
		nextRecord = &j.state.Pending.Record
	}
	var err error
	sequence, manifest, err = validatePublicationHistory(j.state.Scope, j.state.History, sequence, manifest, nextRecord)
	if err != nil {
		return err
	}
	if p := j.state.Pending; p != nil {
		r, err := publicationSelection(p.Candidate, p.Record.CandidateSHA256, j.state.Scope)
		previous := manifest
		if sequence == 0 {
			previous = "genesis"
		}
		if err != nil || r.Sequence != sequence+1 || r.Previous != previous || r.Plan != p.Record.Plan || r.Sequence != p.Record.Sequence || r.Previous != p.Record.Previous || p.Record.ReleaseID != 0 || p.Record.ObservedAt != "" || p.Record.AbandonedFor != "" || (p.Phase != "prepared" && p.Phase != "ready") || (p.Phase == "prepared" && (len(p.Record.Assets) != 0 || p.Record.Writes != 0)) || (p.Phase == "ready" && len(p.Record.Assets) == 0) {
			return fmt.Errorf("invalid pending publication")
		}
		if replacement := j.state.Replacement; replacement != nil {
			n, err := publicationSelection(replacement.Candidate, replacement.Record.CandidateSHA256, j.state.Scope)
			if err != nil || replacement.Phase != "prepared" || n.Sequence != r.Sequence+1 || n.Previous != r.Plan.ManifestSHA256 || n.Plan != replacement.Record.Plan || n.CandidateSHA256 != replacement.Record.CandidateSHA256 || n.Sequence != replacement.Record.Sequence || n.Previous != replacement.Record.Previous || replacement.Record.ReleaseID != 0 || replacement.Record.ObservedAt != "" || replacement.Record.AbandonedFor != "" || replacement.Record.Writes != 0 || len(replacement.Record.Assets) != 0 {
				return fmt.Errorf("invalid abandonment intent")
			}
			if selected.Sequence == n.Sequence && selected.ManifestSHA256 == n.Plan.ManifestSHA256 {
				return nil
			}
			if selected.Sequence != r.Sequence || selected.ManifestSHA256 != r.Plan.ManifestSHA256 {
				return fmt.Errorf("abandonment disagrees with selected release")
			}
		}
		if selected.Sequence == r.Sequence && selected.ManifestSHA256 == r.Plan.ManifestSHA256 {
			return nil
		}
		if p.Phase != "prepared" {
			return fmt.Errorf("ready publication disagrees with selected release")
		}
	}
	if j.state.Replacement != nil {
		return fmt.Errorf("abandonment has no pending candidate")
	}
	if selected.Sequence != sequence || selected.ManifestSHA256 != manifest {
		return fmt.Errorf("publication journal disagrees with selected release; preserve both for inspection")
	}
	return nil
}

func assetExpectations(files map[string][]byte) map[string]publicationAsset {
	out := make(map[string]publicationAsset, len(files))
	for name, b := range files {
		out[name] = publicationAsset{rv.Digest(b), int64(len(b))}
	}
	return out
}

func sameExpectations(a, b map[string]publicationAsset) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// observeRecord is read-only. Historical authorization may have expired or been
// superseded. Its saved hashes can prove what was published, never authorize a
// mutation. The branch may advance, but must still contain the release commit.
func observeRecord(ctx context.Context, repo Repo, record publicationRecord) (int64, error) {
	p := record.Plan
	all, err := repo.Releases(ctx)
	if err != nil {
		return 0, err
	}
	var id int64
	for _, r := range all {
		if r.TagName == p.Tag {
			if id != 0 || r.ID <= 0 {
				return 0, fmt.Errorf("ambiguous historical publication")
			}
			id = r.ID
		}
	}
	if id == 0 || (record.ReleaseID != 0 && record.ReleaseID != id) {
		return 0, fmt.Errorf("publication release identity missing or changed")
	}
	r, err := repo.GetRelease(ctx, id)
	if err != nil {
		return 0, err
	}
	if r.ID != id || r.Draft || !r.Immutable || r.TagName != p.Tag || r.Prerelease != (p.Branch != "main") || len(r.Assets) != len(record.Assets) {
		return 0, fmt.Errorf("publication read-back differs from recorded release")
	}
	seen := map[string]bool{}
	for _, a := range r.Assets {
		e, ok := record.Assets[a.Name]
		if !ok || seen[a.Name] || a.Digest != "sha256:"+e.SHA256 || a.State != "uploaded" {
			return 0, fmt.Errorf("recorded publication asset changed")
		}
		seen[a.Name] = true
		b, err := repo.DownloadAsset(ctx, a.ID)
		if err != nil {
			return 0, err
		}
		if int64(len(b)) != e.Length || rv.Digest(b) != e.SHA256 {
			return 0, fmt.Errorf("recorded publication bytes changed")
		}
	}
	if err := checkPublicationRefs(ctx, repo, p); err != nil {
		return 0, err
	}
	return id, ctx.Err()
}

type publicationCoordinator struct {
	journal    *publicationJournal
	client     publicationClient
	repo       Repo
	authorized func() error
}

func (c *publicationCoordinator) publication(ctx context.Context, raw []byte, pin string) (rv.Publication, error) {
	b, err := c.client.Publication(ctx, raw, pin)
	if err == nil && c.authorized != nil {
		err = c.authorized()
	}
	return b, err
}

func (c *publicationCoordinator) run(ctx context.Context, raw []byte, pin string, apply bool) (verifiedPlan, error) {
	j := c.journal
	var empty verifiedPlan
	if j.poisoned {
		return empty, fmt.Errorf("publication journal requires reopen")
	}
	r, err := publicationSelection(raw, pin, j.state.Scope)
	if err != nil {
		return empty, err
	}
	s, err := c.client.Status()
	if err != nil {
		return empty, err
	}
	if err = j.validate(s.Store); err != nil {
		return empty, err
	}
	if j.state.Replacement != nil {
		return empty, fmt.Errorf("abandonment is unfinished; retry verified-abandon with the exact pending and successor candidates")
	}
	if pending := j.state.Pending; pending != nil && pending.Record.CandidateSHA256 != pin {
		// Update can fail before selecting anything. Replace only that prepared
		// intent, while the separately locked verifier still selects its exact
		// predecessor. A crash after selection leaves the old intent protected,
		// even if the journal has not yet reached ready.
		if pending.Phase != "prepared" || pending.Record.Writes != 0 || len(pending.Record.Assets) != 0 || s.Store.Sequence != pending.Record.Sequence-1 || s.Store.ManifestSHA256 != pending.Record.Previous || r.Sequence != pending.Record.Sequence || r.Previous != pending.Record.Previous {
			return empty, fmt.Errorf("unfinished publication blocks replacement; retry the exact selected candidate")
		}
		next := j.state
		next.Pending = &publicationPending{Record: r, Candidate: append([]byte(nil), raw...), Phase: "prepared"}
		if err = j.save(next); err != nil {
			return empty, err
		}
		j.at("replacement-intent-durable")
	}
	if j.state.Pending == nil {
		if len(j.state.History) > 0 {
			last := j.state.History[len(j.state.History)-1]
			if last.CandidateSHA256 == pin {
				if last.AbandonedFor != "" {
					return empty, fmt.Errorf("candidate was abandoned for its approved successor")
				}
				// A normal completed retry still verifies current authorization.
				// It never reuses historical evidence for writes.
				if _, err = c.publication(ctx, raw, pin); err != nil {
					return empty, err
				}
				_, err = observeRecord(ctx, c.repo, last)
				return last.Plan, err
			}
			if r.Sequence != last.Sequence+1 || r.Previous != last.Plan.ManifestSHA256 {
				return empty, fmt.Errorf("candidate is not the immediate publication successor")
			}
			if last.AbandonedFor == "" {
				if _, err = observeRecord(ctx, c.repo, last); err != nil {
					return empty, fmt.Errorf("previous publication unresolved: %w", err)
				}
			}
		} else if r.Sequence != 1 || r.Previous != "genesis" {
			return empty, fmt.Errorf("initial publication must start at sequence one")
		}
		if len(j.state.History) >= maxPublicationHistory {
			return empty, fmt.Errorf("publication history capacity reached; reviewed archival required")
		}
		next := j.state
		next.Pending = &publicationPending{Record: r, Candidate: append([]byte(nil), raw...), Phase: "prepared"}
		if err = j.save(next); err != nil {
			return empty, err
		}
		j.at("intent-durable")
	}
	pending := *j.state.Pending
	if s.Store.ManifestSHA256 != r.Plan.ManifestSHA256 {
		j.at("before-selection")
		if err = c.client.Update(ctx, raw, pin); err != nil {
			return empty, err
		}
		j.at("after-selection")
	}
	// A prior ready record may correspond to a remotely successful write whose
	// response was lost. Complete it read-only, even if its old vote has expired.
	if apply && pending.Phase == "ready" {
		if id, observeErr := observeRecord(ctx, c.repo, pending.Record); observeErr == nil {
			return c.complete(pending.Record, id)
		}
	}
	relay := &verifiedRelay{repo: c.repo, repository: j.state.Scope.Repository, component: j.state.Scope.Component, authorize: func(ctx context.Context) (rv.Publication, error) { return c.publication(ctx, raw, pin) }}
	plan, files, err := relay.plan(ctx)
	if err != nil {
		return empty, err
	}
	if publicationIdentity(plan) != r.Plan {
		return empty, fmt.Errorf("authenticated publication differs from recorded intent")
	}
	expected := assetExpectations(files)
	if pending.Phase == "ready" && !sameExpectations(expected, pending.Record.Assets) {
		return empty, fmt.Errorf("authenticated bytes differ from publication journal")
	}
	if pending.Phase == "prepared" {
		pending.Phase = "ready"
		pending.Record.Assets = expected
		next := j.state
		next.Pending = &pending
		if err = j.save(next); err != nil {
			return empty, err
		}
		j.at("ready-durable")
	}
	if !apply {
		return plan, nil
	}
	relay.beforeWrite = func(p verifiedPlan) error {
		if publicationIdentity(p) != j.state.Pending.Record.Plan {
			return fmt.Errorf("write differs from publication intent")
		}
		pnd := *j.state.Pending
		pnd.Record.Writes++
		next := j.state
		next.Pending = &pnd
		if err := j.save(next); err != nil {
			return err
		}
		j.at("write-intent-durable")
		return ctx.Err()
	}
	if _, err = relay.apply(ctx); err != nil {
		return empty, err
	}
	id, err := observeRecord(ctx, c.repo, j.state.Pending.Record)
	if err != nil {
		return empty, err
	}
	return c.complete(j.state.Pending.Record, id)
}

func (c *publicationCoordinator) complete(record publicationRecord, id int64) (verifiedPlan, error) {
	record.ReleaseID = id
	record.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	next := c.journal.state
	next.History = append(append([]publicationRecord(nil), next.History...), record)
	next.Pending = nil
	c.journal.at("before-completion")
	if err := c.journal.save(next); err != nil {
		return verifiedPlan{}, err
	}
	c.journal.at("completion-durable")
	return record.Plan, nil
}
