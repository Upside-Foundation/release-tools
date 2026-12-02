package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"encoding/json"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	gov "github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

// Abandonment consumes the selected sequence; it never rolls verifier state
// back. The immediate successor must pass Client.Update before the old attempt
// becomes terminal. This command never mutates GitHub.
func (c *publicationCoordinator) abandon(ctx context.Context, raw []byte, pin, pendingPin string) (verifiedPlan, error) {
	j := c.journal
	var empty verifiedPlan
	if j.poisoned {
		return empty, fmt.Errorf("publication journal requires reopen")
	}
	nextRecord, err := publicationSelection(raw, pin, j.state.Scope)
	if err != nil {
		return empty, err
	}
	status, err := c.client.Status()
	if err != nil {
		return empty, err
	}
	if err = j.validate(status.Store); err != nil {
		return empty, err
	}
	// A lost final response is idempotent, but still uses normal live checks.
	if len(j.state.History) > 0 {
		last := j.state.History[len(j.state.History)-1]
		if last.CandidateSHA256 == pendingPin && (last.AbandonedFor == nextRecord.Plan.ManifestSHA256 || last.ReleaseID > 0) && j.state.Pending != nil && j.state.Pending.Record.CandidateSHA256 == pin {
			return c.run(ctx, raw, pin, false)
		}
	}
	old := j.state.Pending
	if old == nil || old.Record.CandidateSHA256 != pendingPin || pendingPin == pin || nextRecord.Sequence != old.Record.Sequence+1 || nextRecord.Previous != old.Record.Plan.ManifestSHA256 {
		return empty, fmt.Errorf("abandonment requires the exact pending candidate and its immediate successor")
	}
	if len(j.state.History)+2 > maxPublicationHistory {
		return empty, fmt.Errorf("publication history capacity reached; reviewed archival required")
	}
	if j.state.Replacement == nil || j.state.Replacement.Record.CandidateSHA256 != pin {
		if status.Store.Sequence != old.Record.Sequence || status.Store.ManifestSHA256 != old.Record.Plan.ManifestSHA256 {
			return empty, fmt.Errorf("abandonment requires a selected candidate")
		}
		// Resolve already completed work before changing selection. Unknown or
		// conflicting remote state is not evidence that publication did not occur.
		if _, err = c.abandonmentObservation(ctx, *old); err != nil {
			return empty, err
		}
		next := j.state
		next.Replacement = &publicationPending{Record: nextRecord, Candidate: bytes.Clone(raw), Phase: "prepared"}
		if err = j.save(next); err != nil {
			return empty, err
		}
		j.at("abandonment-intent-durable")
	} else if j.state.Replacement.Record.CandidateSHA256 != pin {
		return empty, fmt.Errorf("retry the exact abandonment successor")
	}
	if status.Store.Sequence == old.Record.Sequence {
		j.at("before-abandonment-selection")
		if err = c.client.Update(ctx, raw, pin); err != nil {
			return empty, err
		}
		j.at("after-abandonment-selection")
	}
	status, err = c.client.Status()
	if err != nil {
		return empty, err
	}
	if status.Store.Sequence != nextRecord.Sequence || status.Store.ManifestSHA256 != nextRecord.Plan.ManifestSHA256 {
		return empty, fmt.Errorf("successor was not selected")
	}
	id, err := c.abandonmentObservation(ctx, *old)
	if err != nil {
		return empty, err
	}
	record := old.Record
	record.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if id == 0 {
		record.AbandonedFor = nextRecord.Plan.ManifestSHA256
	} else {
		record.ReleaseID = id
		record.Assets, err = candidateAssetExpectations(old.Candidate)
		if err != nil {
			return empty, err
		}
	}
	next := j.state
	next.History = append(append([]publicationRecord(nil), next.History...), record)
	next.Pending = next.Replacement
	next.Replacement = nil
	if err = j.save(next); err != nil {
		return empty, err
	}
	j.at("abandonment-complete-durable")
	return c.run(ctx, raw, pin, false)
}

func candidateAssetExpectations(raw []byte) (map[string]publicationAsset, error) {
	var candidate gov.ClientCandidate
	if err := json.Unmarshal(raw, &candidate); err != nil {
		return nil, err
	}
	m, err := rv.ParseManifest(candidate.Manifest)
	if err != nil {
		return nil, err
	}
	out := map[string]publicationAsset{"release-manifest.json": {SHA256: rv.Digest(candidate.Manifest), Length: int64(len(candidate.Manifest))}}
	for _, a := range m.Artifacts {
		if _, ok := out[a.Name]; ok {
			return nil, fmt.Errorf("ambiguous candidate asset name")
		}
		out[a.Name] = publicationAsset{SHA256: a.SHA256, Length: a.Length}
	}
	return out, nil
}

// Cancel only a successor that has not been selected. The old selection and
// pending publication remain intact; their normal authorization still applies.
func (c *publicationCoordinator) cancelAbandonment(ctx context.Context, raw []byte, pin, pendingPin string) (verifiedPlan, error) {
	j := c.journal
	var empty verifiedPlan
	if j.poisoned {
		return empty, fmt.Errorf("publication journal requires reopen")
	}
	status, err := c.client.Status()
	if err != nil {
		return empty, err
	}
	if err = j.validate(status.Store); err != nil {
		return empty, err
	}
	record, err := publicationSelection(raw, pin, j.state.Scope)
	if err != nil {
		return empty, err
	}
	old := j.state.Pending
	if old == nil || old.Record.CandidateSHA256 != pendingPin || status.Store.Sequence != old.Record.Sequence || status.Store.ManifestSHA256 != old.Record.Plan.ManifestSHA256 || record.Sequence != old.Record.Sequence+1 || record.Previous != old.Record.Plan.ManifestSHA256 {
		return empty, fmt.Errorf("cannot cancel a selected or unrelated abandonment successor")
	}
	if j.state.Replacement == nil {
		return old.Record.Plan, ctx.Err()
	}
	if j.state.Replacement.Record.CandidateSHA256 != pin {
		return empty, fmt.Errorf("abandonment successor fingerprint mismatch")
	}
	b, err := publicationBytes(j.state)
	if err != nil {
		return empty, err
	}
	if err = preservePublicationEvidence(j, b, rv.Digest(b), "publication-canceled-"); err != nil {
		return empty, err
	}
	j.at("abandonment-cancel-evidence-durable")
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	next := j.state
	next.Replacement = nil
	if err = j.save(next); err != nil {
		return empty, err
	}
	j.at("abandonment-cancel-complete-durable")
	return old.Record.Plan, nil
}

func (c *publicationCoordinator) abandonmentObservation(ctx context.Context, p publicationPending) (int64, error) {
	releases, err := c.repo.Releases(ctx)
	if err != nil {
		return 0, err
	}
	var rel *Release
	for i := range releases {
		if releases[i].TagName == p.Record.Plan.Tag {
			if rel != nil {
				return 0, fmt.Errorf("ambiguous abandoned release")
			}
			rel = &releases[i]
		}
	}
	tag, err := c.repo.RefCommit(ctx, "tags/"+p.Record.Plan.Tag)
	if err != nil && !errors.Is(err, errNotFound) {
		return 0, err
	}
	if err == nil && tag != p.Record.Plan.Commit {
		return 0, fmt.Errorf("abandoned candidate tag belongs to another commit")
	}
	if rel == nil {
		return 0, ctx.Err()
	}
	fresh, err := c.repo.GetRelease(ctx, rel.ID)
	if err != nil {
		return 0, err
	}
	if fresh.ID != rel.ID || fresh.TagName != p.Record.Plan.Tag {
		return 0, fmt.Errorf("abandoned release identity changed")
	}
	if fresh.Draft {
		if !matchingPublicationDraft(fresh, p.Record.Plan) {
			return 0, fmt.Errorf("abandoned draft identity differs")
		}
		return 0, ctx.Err()
	}
	record := p.Record
	record.Assets, err = candidateAssetExpectations(p.Candidate)
	if err != nil {
		return 0, err
	}
	return observeRecord(ctx, c.repo, record)
}

// Recovery restores only the publication journal. A surviving, valid governed
// client remains mandatory. This receipt is an audit record, never authority.
type publicationRecoveryReceipt struct {
	RequestSHA256  string `json:"request_sha256"`
	BackupSHA256   string `json:"backup_sha256"`
	ReplacedSHA256 string `json:"replaced_sha256"`
}

func publicationBytes(s publicationState) ([]byte, error) {
	b, err := rv.Canonical(s)
	if err != nil {
		return nil, err
	}
	return rv.Canonical(publicationEnvelope{State: s, SHA256: rv.Digest(b)})
}

// Recover only from an independently retained backup and an explicitly pinned
// missing/damaged current journal. Never create enrollment or lower client floors.
func recoverPublication(ctx context.Context, j *publicationJournal, scope publicationScope, selected rv.Status, repo Repo, backup []byte, backupPin, expected string, candidate []byte, candidatePin string) error {
	if j.poisoned {
		return fmt.Errorf("publication journal requires reopen")
	}
	if rv.Digest(backup) != backupPin {
		return fmt.Errorf("publication backup fingerprint mismatch")
	}
	desired, err := decodePublicationJournal(backup, scope)
	if err != nil {
		return err
	}
	// A backup may precede one final selection. Reconstruct only that exact
	// selected candidate, retaining the completed prefix or unfinished transition.
	if len(candidate) > 0 {
		record, err := publicationSelection(candidate, candidatePin, scope)
		if err != nil {
			return err
		}
		if record.Sequence != selected.Sequence || record.Plan.ManifestSHA256 != selected.ManifestSHA256 {
			return fmt.Errorf("recovery candidate is not the retained selection")
		}
		if desired.Replacement != nil {
			if desired.Replacement.Record.CandidateSHA256 != candidatePin {
				return fmt.Errorf("recovery changes abandonment successor")
			}
		} else if desired.Pending != nil {
			p := desired.Pending.Record
			if p.Sequence == record.Sequence {
				if p.CandidateSHA256 != candidatePin {
					return fmt.Errorf("recovery changes pending candidate")
				}
			} else if record.Sequence == p.Sequence+1 && record.Previous == p.Plan.ManifestSHA256 {
				desired.Replacement = &publicationPending{Record: record, Candidate: bytes.Clone(candidate), Phase: "prepared"}
			} else {
				return fmt.Errorf("recovery candidate does not extend retained intent")
			}
		} else {
			sequence, previous := uint64(0), "genesis"
			if len(desired.History) > 0 {
				last := desired.History[len(desired.History)-1]
				sequence, previous = last.Sequence, last.Plan.ManifestSHA256
			}
			if record.Sequence != sequence+1 || record.Previous != previous {
				return fmt.Errorf("backup does not contain immediate predecessor history")
			}
			desired.Pending = &publicationPending{Record: record, Candidate: bytes.Clone(candidate), Phase: "prepared"}
		}
	} else if candidatePin != "" {
		return fmt.Errorf("recovery candidate bytes required")
	}
	probe := publicationJournal{root: j.root, state: desired}
	if err = probe.validate(selected); err != nil {
		return err
	}
	request, _ := rv.Canonical(struct {
		Scope                                 publicationScope
		Sequence                              uint64
		Manifest, Backup, Replaced, Candidate string
	}{scope, selected.Sequence, selected.ManifestSHA256, backupPin, expected, candidatePin})
	receipt := publicationRecoveryReceipt{rv.Digest(request), backupPin, expected}
	current, readErr := journalReadMinimum(j.root, publicationJournalName, 0)
	actual := "missing"
	if readErr == nil {
		actual = rv.Digest(current)
		if state, decodeErr := decodePublicationJournal(current, scope); decodeErr == nil {
			check := publicationJournal{root: j.root, state: state}
			if validErr := check.validate(selected); validErr == nil {
				if state.Recovery != nil && *state.Recovery == receipt {
					j.state = state
					return ctx.Err()
				}
				return fmt.Errorf("healthy publication journal cannot be replaced")
			}
		}
	} else if !os.IsNotExist(readErr) {
		return readErr
	}
	if expected != actual {
		return fmt.Errorf("lost journal fingerprint changed")
	}
	reconcile := func(record publicationRecord) error {
		if record.AbandonedFor == "" {
			if _, err = observeRecord(ctx, repo, record); err != nil {
				return fmt.Errorf("backup publication cannot be reconciled: %w", err)
			}
		}
		return ctx.Err()
	}
	if _, err = probe.walkArchives(reconcile); err != nil {
		return err
	}
	for _, record := range desired.History {
		if err = reconcile(record); err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if readErr == nil {
		if err = preservePublicationDamage(j, current, actual); err != nil {
			return err
		}
	}
	j.at("recovery-evidence-durable")
	desired.Recovery = &receipt
	if err = j.save(desired); err != nil {
		return err
	}
	j.at("recovery-complete-durable")
	return nil
}

func preservePublicationDamage(j *publicationJournal, raw []byte, pin string) error {
	return preservePublicationEvidence(j, raw, pin, "publication-damaged-")
}
func preservePublicationEvidence(j *publicationJournal, raw []byte, pin, prefix string) error {
	name := prefix + pin + ".json"
	if old, err := journalReadMinimum(j.root, name, 0); err == nil {
		if !bytes.Equal(old, raw) {
			return fmt.Errorf("damaged-state evidence differs")
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := j.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err == nil {
		err = closed
	}
	if err != nil {
		return err
	}
	d, err := j.root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
