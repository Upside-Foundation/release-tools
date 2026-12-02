package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const publicationJournalName = "publication.json"
const maxPublicationJournal = 16 << 20
const maxPublicationHistory = 128

// Scope is stable across authorized profile/endpoint changes. The publisher's
// GitHub destination cannot change by supplying different command-line flags.
type publicationScope struct {
	Bootstrap, Deployment, Chain, Channel, Repository, Component, API, Upload string
}

type publicationAsset struct {
	SHA256 string `json:"sha256"`
	Length int64  `json:"length"`
}

type publicationRecord struct {
	CandidateSHA256 string                      `json:"candidate_sha256"`
	Sequence        uint64                      `json:"sequence"`
	Previous        string                      `json:"previous"`
	Plan            verifiedPlan                `json:"plan"`
	Assets          map[string]publicationAsset `json:"assets"`
	ReleaseID       int64                       `json:"release_id"`
	ObservedAt      string                      `json:"observed_at"`
	Writes          uint64                      `json:"write_intents"`
	AbandonedFor    string                      `json:"abandoned_for,omitempty"` // successor manifest; never a completed release
}

type publicationPending struct {
	Record    publicationRecord `json:"record"`
	Candidate []byte            `json:"candidate"`
	Phase     string            `json:"phase"` // prepared -> ready -> completed history
}

type publicationState struct {
	Schema      string                      `json:"schema"`
	Scope       publicationScope            `json:"scope"`
	History     []publicationRecord         `json:"history"`
	Pending     *publicationPending         `json:"pending"`
	Replacement *publicationPending         `json:"replacement,omitempty"`
	Recovery    *publicationRecoveryReceipt `json:"recovery,omitempty"`
	Archive     *publicationArchiveHead     `json:"archive,omitempty"`
}

type publicationEnvelope struct {
	State  publicationState `json:"state"`
	SHA256 string           `json:"sha256"`
}

// The command holds governance.Client's process lock for this entire lifetime.
// The journal lock additionally excludes independent coordinator handles. Local
// disk is trusted operator state; the checksum detects corruption, not an owner
// rewriting both files. Neither this journal nor its history grants authority.
type publicationJournal struct {
	root     *os.Root
	lock     *os.File
	state    publicationState
	poisoned bool
	step     func(string) // test-only crash injection, never configured by CLI/env
}

func openPublicationJournal(path string, scope publicationScope, selected rv.Status) (*publicationJournal, error) {
	j, err := lockPublicationJournal(path)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*publicationJournal, error) { j.close(); return nil, err }
	b, err := journalRead(j.root, publicationJournalName)
	if os.IsNotExist(err) {
		if selected.Sequence != 0 || selected.ManifestSHA256 != "genesis" {
			return fail(fmt.Errorf("selected publisher has no publication journal; use publication-recover with a reviewed backup"))
		}
		j.state = publicationState{Schema: "upside-publication/1", Scope: scope, History: []publicationRecord{}}
		if err := j.save(j.state); err != nil {
			return fail(err)
		}
		if err := j.cleanupTemps(); err != nil {
			return fail(err)
		}
		return j, nil
	}
	if err != nil {
		return fail(err)
	}
	j.state, err = decodePublicationJournal(b, scope)
	if err != nil {
		return fail(err)
	}
	if err := j.validate(selected); err != nil {
		return fail(err)
	}
	if err := j.cleanupTemps(); err != nil {
		return fail(err)
	}
	return j, nil
}

func decodePublicationJournal(b []byte, scope publicationScope) (publicationState, error) {
	var e publicationEnvelope
	if err := json.Unmarshal(b, &e); err != nil {
		return e.State, err
	}
	canonical, err := rv.Canonical(e)
	stateBytes, stateErr := rv.Canonical(e.State)
	if len(b) > maxPublicationJournal || err != nil || stateErr != nil || !bytes.Equal(b, canonical) || rv.Digest(stateBytes) != e.SHA256 || e.State.Schema != "upside-publication/1" || e.State.Scope != scope || len(e.State.History) > maxPublicationHistory {
		return e.State, fmt.Errorf("publication journal is corrupt or belongs to another destination")
	}
	return e.State, nil
}

func lockPublicationJournal(path string) (*publicationJournal, error) {
	i, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !i.IsDir() || i.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("publisher state directory must be private and not a symlink")
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	j := &publicationJournal{root: r}
	fail := func(err error) (*publicationJournal, error) { j.close(); return nil, err }
	opened, err := r.Stat(".")
	if err != nil || !os.SameFile(i, opened) {
		return fail(fmt.Errorf("publisher state directory changed"))
	}
	if info, err := r.Lstat("publication.lock"); err == nil && !info.Mode().IsRegular() {
		return fail(fmt.Errorf("invalid publication lock"))
	} else if err != nil && !os.IsNotExist(err) {
		return fail(err)
	}
	j.lock, err = r.OpenFile("publication.lock", os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return fail(err)
	}
	if err := lockPublication(j.lock); err != nil {
		return fail(err)
	}
	return j, nil
}

func journalRead(root *os.Root, name string) ([]byte, error) {
	return journalReadMinimum(root, name, 1)
}

func journalReadMinimum(root *os.Root, name string, minimum int64) ([]byte, error) {
	i, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 || i.Size() < minimum || i.Size() > maxPublicationJournal {
		return nil, fmt.Errorf("invalid publication journal type, permissions or size")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(i, opened) {
		return nil, fmt.Errorf("publication journal changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxPublicationJournal+1))
	if len(b) > maxPublicationJournal {
		return nil, fmt.Errorf("publication journal too large")
	}
	return b, err
}

func (j *publicationJournal) close() {
	if j.lock != nil {
		j.lock.Close()
	}
	if j.root != nil {
		j.root.Close()
	}
}
func (j *publicationJournal) at(s string) {
	if j.step != nil {
		j.step(s)
	}
}

func (j *publicationJournal) save(next publicationState) (err error) {
	if j.poisoned {
		return fmt.Errorf("publication journal requires reopen after persistence failure")
	}
	defer func() {
		if err != nil {
			j.poisoned = true
		}
	}()
	if len(next.History) > maxPublicationHistory {
		return fmt.Errorf("publication history capacity reached; reviewed archival required")
	}
	b, err := rv.Canonical(next)
	if err != nil {
		return err
	}
	b, err = rv.Canonical(publicationEnvelope{next, rv.Digest(b)})
	if err != nil {
		return err
	}
	if len(b) > maxPublicationJournal {
		return fmt.Errorf("publication journal capacity reached")
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	name := "publication-pending-" + hex.EncodeToString(nonce[:])
	f, err := j.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer j.root.Remove(name)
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
	j.at("before-journal-rename")
	if err = j.root.Rename(name, publicationJournalName); err != nil {
		return err
	}
	j.at("after-journal-rename")
	d, err := j.root.Open(".")
	if err != nil {
		return err
	}
	err = d.Sync()
	closeErr = d.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	j.state = next
	j.at("after-journal-sync")
	return nil
}
