package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// Bounded inspection of retained local audit data. No archive grants authority.
const maxPublicationArchiveSegments = 256
const maxPublicationArchiveBytes = 64 << 20
const maxPublicationTemps = 256

type publicationArchiveHead struct {
	SHA256         string `json:"sha256"`
	Sequence       uint64 `json:"sequence"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

type publicationArchive struct {
	Schema              string                  `json:"schema"`
	Scope               publicationScope        `json:"scope"`
	Previous            *publicationArchiveHead `json:"previous"`
	SourceJournalSHA256 string                  `json:"source_journal_sha256"`
	Records             []publicationRecord     `json:"records"`
}

type publicationArchiveSize struct {
	Segments int
	Bytes    int64
}

func publicationDigest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && s == strings.ToLower(s)
}

func archiveName(pin string) string { return "publication-archive-" + pin + ".json" }

func validArchiveHead(h *publicationArchiveHead) bool {
	return h != nil && h.Sequence > 0 && publicationDigest(h.SHA256) && publicationDigest(h.ManifestSHA256)
}

func validatePublicationHistory(scope publicationScope, history []publicationRecord, sequence uint64, manifest string, next *publicationRecord) (uint64, string, error) {
	for index, r := range history {
		if sequence == ^uint64(0) || r.Sequence != sequence+1 || r.Previous != manifest || r.ObservedAt == "" || r.Plan != publicationIdentity(r.Plan) || r.Plan.Repository != scope.Repository || r.Plan.Component != scope.Component || r.Plan.Branch != scope.Channel {
			return 0, "", fmt.Errorf("invalid publication history")
		}
		if r.AbandonedFor == "" {
			if r.ReleaseID <= 0 || len(r.Assets) == 0 {
				return 0, "", fmt.Errorf("incomplete publication history")
			}
		} else {
			successor := next
			if index+1 < len(history) {
				successor = &history[index+1]
			}
			if r.ReleaseID != 0 || successor == nil || r.AbandonedFor != successor.Plan.ManifestSHA256 {
				return 0, "", fmt.Errorf("abandonment has no exact successor")
			}
		}
		sequence, manifest = r.Sequence, r.Plan.ManifestSHA256
	}
	return sequence, manifest, nil
}

func (j *publicationJournal) readArchive(head *publicationArchiveHead) (publicationArchive, int64, error) {
	var a publicationArchive
	if j.root == nil || !validArchiveHead(head) {
		return a, 0, fmt.Errorf("invalid publication archive checkpoint")
	}
	b, err := journalRead(j.root, archiveName(head.SHA256))
	if err != nil {
		return a, 0, fmt.Errorf("required publication archive unavailable: %w", err)
	}
	if rv.Digest(b) != head.SHA256 {
		return a, 0, fmt.Errorf("publication archive fingerprint mismatch")
	}
	if err = json.Unmarshal(b, &a); err != nil {
		return a, 0, err
	}
	canonical, err := rv.Canonical(a)
	if err != nil || !bytes.Equal(canonical, b) || a.Schema != "upside-publication-archive/1" || a.Scope != j.state.Scope || !publicationDigest(a.SourceJournalSHA256) || len(a.Records) == 0 || len(a.Records) >= maxPublicationHistory {
		return a, 0, fmt.Errorf("invalid publication archive")
	}
	last := a.Records[len(a.Records)-1]
	if last.Sequence != head.Sequence || last.Plan.ManifestSHA256 != head.ManifestSHA256 {
		return a, 0, fmt.Errorf("archive checkpoint differs from retained records")
	}
	return a, int64(len(b)), nil
}

// Follow only committed hash references, newest segment first. Unreferenced
// archives are retained but never adopted, including after a crash.
func (j *publicationJournal) walkArchives(visit func(publicationRecord) error) (publicationArchiveSize, error) {
	var size publicationArchiveSize
	head := j.state.Archive
	if head == nil {
		return size, nil
	}
	if len(j.state.History) == 0 {
		return size, fmt.Errorf("archived journal must retain its latest terminal record")
	}
	next := j.state.History[0]
	for head != nil {
		if size.Segments >= maxPublicationArchiveSegments {
			return size, fmt.Errorf("publication archive inspection capacity reached")
		}
		a, n, err := j.readArchive(head)
		if err != nil {
			return size, err
		}
		size.Segments++
		size.Bytes += n
		if size.Bytes > maxPublicationArchiveBytes {
			return size, fmt.Errorf("publication archive byte capacity reached")
		}
		sequence, manifest := uint64(0), "genesis"
		if a.Previous != nil {
			if !validArchiveHead(a.Previous) || a.Previous.Sequence >= head.Sequence {
				return size, fmt.Errorf("invalid previous archive checkpoint")
			}
			sequence, manifest = a.Previous.Sequence, a.Previous.ManifestSHA256
		}
		lastSequence, lastManifest, err := validatePublicationHistory(j.state.Scope, a.Records, sequence, manifest, &next)
		if err != nil {
			return size, err
		}
		if lastSequence == ^uint64(0) || next.Sequence != lastSequence+1 || next.Previous != lastManifest {
			return size, fmt.Errorf("publication archive has a gap or changed successor")
		}
		if visit != nil {
			for _, record := range a.Records {
				if err = visit(record); err != nil {
					return size, err
				}
			}
		}
		next = a.Records[0]
		head = a.Previous
	}
	return size, nil
}

func (j *publicationJournal) archive(ctx context.Context, selected rv.Status, journalPin string) (*publicationArchiveHead, error) {
	if j.poisoned {
		return nil, fmt.Errorf("publication journal requires reopen")
	}
	if err := j.validate(selected); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if j.state.Archive != nil {
		a, _, err := j.readArchive(j.state.Archive)
		if err != nil {
			return nil, err
		}
		// A lost response returns the same receipt; it never archives newer work.
		if a.SourceJournalSHA256 == journalPin {
			result := *j.state.Archive
			return &result, nil
		}
	}
	before, err := publicationBytes(j.state)
	if err != nil {
		return nil, err
	}
	if !publicationDigest(journalPin) || rv.Digest(before) != journalPin {
		return nil, fmt.Errorf("publication journal fingerprint changed")
	}
	if len(j.state.History) < 2 {
		return nil, fmt.Errorf("archival requires two terminal records; the latest is retained")
	}
	cut := len(j.state.History) - 1
	a := publicationArchive{Schema: "upside-publication-archive/1", Scope: j.state.Scope, Previous: j.state.Archive, SourceJournalSHA256: journalPin, Records: append([]publicationRecord(nil), j.state.History[:cut]...)}
	b, err := rv.Canonical(a)
	if err != nil {
		return nil, err
	}
	size, err := j.walkArchives(nil)
	if err != nil {
		return nil, err
	}
	if size.Segments+1 > maxPublicationArchiveSegments || size.Bytes+int64(len(b)) > maxPublicationArchiveBytes || len(b) > maxPublicationJournal {
		return nil, fmt.Errorf("publication archive capacity reached; no history removed")
	}
	last := a.Records[cut-1]
	head := publicationArchiveHead{SHA256: rv.Digest(b), Sequence: last.Sequence, ManifestSHA256: last.Plan.ManifestSHA256}
	if err = j.persistArchive(archiveName(head.SHA256), b); err != nil {
		return nil, err
	}
	j.at("archive-file-durable")
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	next := j.state
	next.Archive = &head
	next.History = append([]publicationRecord(nil), next.History[cut:]...)
	probe := publicationJournal{root: j.root, state: next}
	if err = probe.validate(selected); err != nil {
		return nil, err
	}
	if err = j.save(next); err != nil {
		return nil, err
	}
	j.at("archive-complete-durable")
	return &head, nil
}

func publicationSyncDirectory(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (j *publicationJournal) persistArchive(name string, b []byte) (err error) {
	defer func() {
		if err != nil {
			j.poisoned = true
		}
	}()
	if old, readErr := journalRead(j.root, name); readErr == nil {
		if !bytes.Equal(old, b) {
			return fmt.Errorf("existing publication archive differs")
		}
		// Re-sync an exact orphan before giving it a committed reference.
		f, openErr := j.root.Open(name)
		if openErr != nil {
			return openErr
		}
		err = f.Sync()
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		return publicationSyncDirectory(j.root)
	} else if !os.IsNotExist(readErr) {
		return readErr
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	temp := "publication-pending-" + hex.EncodeToString(nonce[:])
	f, err := j.root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer j.root.Remove(temp)
	j.at("archive-temp-created")
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	j.at("before-archive-rename")
	if err = j.root.Rename(temp, name); err != nil {
		return err
	}
	j.at("after-archive-rename")
	if err = publicationSyncDirectory(j.root); err != nil {
		return err
	}
	j.at("after-archive-sync")
	return nil
}

func publicationTempName(name string) bool {
	const prefix = "publication-pending-"
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	suffix := strings.TrimPrefix(name, prefix)
	b, err := hex.DecodeString(suffix)
	return err == nil && len(b) == 16 && suffix == strings.ToLower(suffix)
}

// Only call after a committed journal and all referenced archives validate,
// while holding the publisher lock. This namespace is reserved for our atomic
// staging files. Unknown names and all evidence/archive files are retained.
func (j *publicationJournal) cleanupTemps() error {
	d, err := j.root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	type entry struct {
		name string
		info os.FileInfo
	}
	var temps []entry
	for total := 0; ; {
		entries, readErr := d.ReadDir(256)
		total += len(entries)
		if total > 4096 {
			return fmt.Errorf("publisher directory inspection capacity reached")
		}
		for _, e := range entries {
			if !publicationTempName(e.Name()) {
				continue
			}
			info, err := j.root.Lstat(e.Name())
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > maxPublicationJournal {
				return fmt.Errorf("unsafe publication temporary file; preserve for inspection")
			}
			temps = append(temps, entry{e.Name(), info})
			if len(temps) > maxPublicationTemps {
				return fmt.Errorf("publication temporary-file capacity reached; preserve for inspection")
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	// Preflight all names before deleting any, then reject substitutions.
	for _, e := range temps {
		j.at("before-temp-remove")
		current, err := j.root.Lstat(e.name)
		if err != nil || !os.SameFile(e.info, current) || current.Mode() != e.info.Mode() || current.Size() != e.info.Size() {
			return fmt.Errorf("publication temporary file changed; preserve for inspection")
		}
		if err := j.root.Remove(e.name); err != nil {
			return err
		}
		j.at("after-temp-remove")
	}
	if len(temps) > 0 {
		if err := publicationSyncDirectory(j.root); err != nil {
			return err
		}
		j.at("after-temp-cleanup-sync")
	}
	return nil
}
