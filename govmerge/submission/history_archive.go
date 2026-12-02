package submission

import (
	"bytes"
	"context"
	"fmt"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"os"
)

// Archives are bounded retained proofs, not garbage collection. Each independent
// journal and outbox holds its own immutable copy before the compact state moves.
const maxHistoryArchives = 32
const maxArchivedHistoryBytes = 64 << 20

type HistoryMember struct {
	ManifestSHA256 string   `json:"manifest_sha256"`
	Progress       Progress `json:"progress"`
}
type HistoryArchiveRef struct {
	SHA256            string          `json:"sha256"`
	SourceStateSHA256 string          `json:"source_state_sha256"`
	Members           []HistoryMember `json:"members"`
}
type historyArchive struct {
	Schema            string   `json:"schema"`
	ProfileSHA256     string   `json:"profile_sha256"`
	SourceStateSHA256 string   `json:"source_state_sha256"`
	Previous          string   `json:"previous"`
	First             int      `json:"first"`
	Records           []Record `json:"records"`
}
type HistoryArchiveResult struct {
	Schema        string `json:"schema"`
	ArchiveSHA256 string `json:"archive_sha256"`
	Archived      int    `json:"archived"`
	Retained      int    `json:"retained"`
}

func historyMember(r Record) (HistoryMember, error) {
	var request Request
	if err := exact(r.Request, MaxDocument, &request); err != nil {
		return HistoryMember{}, err
	}
	return HistoryMember{ManifestSHA256: rv.Digest(request.Manifest), Progress: serviceProgress("", r.RequestSHA256, State{History: []Record{r}})}, nil
}
func (s State) HistoryLength() int {
	n := len(s.History)
	for _, ref := range s.HistoryArchives {
		n += len(ref.Members)
	}
	return n
}
func historyArchiveName(pin string) string { return "history-" + pin + ".json" }

func readArchivedHistory(root *os.Root, state State) ([]Record, error) {
	if len(state.HistoryArchives) == 0 {
		return nil, nil
	}
	if root == nil || state.Journal == nil || len(state.HistoryArchives) > maxHistoryArchives {
		return nil, fmt.Errorf("archived history requires an enrolled journal and bounded archive set")
	}
	previous := ""
	total := 0
	var records []Record
	for _, ref := range state.HistoryArchives {
		if !digest(ref.SHA256) || !digest(ref.SourceStateSHA256) || len(ref.Members) < 1 || len(ref.Members) > MaxHistory {
			return nil, fmt.Errorf("invalid history archive reference")
		}
		raw, err := readFile(root, historyArchiveName(ref.SHA256), maxState)
		if err != nil || rv.Digest(raw) != ref.SHA256 {
			return nil, fmt.Errorf("history archive missing or changed")
		}
		total += len(raw)
		if total > maxArchivedHistoryBytes {
			return nil, fmt.Errorf("archived history exceeds byte limit")
		}
		var archive historyArchive
		if err = exact(raw, maxState, &archive); err != nil {
			return nil, err
		}
		if archive.Schema != "upside-submission-history/1" || archive.ProfileSHA256 != state.ProfileSHA256 || archive.SourceStateSHA256 != ref.SourceStateSHA256 || archive.Previous != previous || archive.First != len(records) || len(archive.Records) != len(ref.Members) {
			return nil, fmt.Errorf("history archive chain differs")
		}
		for i, record := range archive.Records {
			member, err := historyMember(record)
			if err != nil {
				return nil, err
			}
			want, _ := rv.Canonical(ref.Members[i])
			got, _ := rv.Canonical(member)
			if !bytes.Equal(got, want) {
				return nil, fmt.Errorf("history archive index differs")
			}
		}
		records = append(records, archive.Records...)
		previous = ref.SHA256
	}
	return records, nil
}
func (s *Store) completeHistory() ([]Record, error) {
	records, err := readArchivedHistory(s.root, s.state)
	if err != nil {
		return nil, err
	}
	return append(records, s.state.History...), nil
}
func copyHistoryArchives(source, destination *os.Root, state State) error {
	if len(state.HistoryArchives) == 0 {
		return nil
	}
	if _, err := readArchivedHistory(source, state); err != nil {
		return err
	}
	box := Mailbox{root: destination}
	for _, ref := range state.HistoryArchives {
		raw, err := readFile(source, historyArchiveName(ref.SHA256), maxState)
		if err != nil {
			return err
		}
		if rv.Digest(raw) != ref.SHA256 {
			return fmt.Errorf("archive changed during transfer")
		}
		if err = box.write(historyArchiveName(ref.SHA256), raw, maxState); err != nil {
			return err
		}
	}
	return nil
}

// ArchiveHistory keeps the most recent terminal record hot for ordinary
// reconciliation. It cannot remove or resolve a pending request. Only journaled
// stores support archival; standalone sealed-backup schemas are unchanged.
func (s *Store) ArchiveHistory(ctx context.Context, pin string) (HistoryArchiveResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result HistoryArchiveResult
	release, err := s.enter()
	if err != nil {
		return result, err
	}
	defer release()
	if s.state.Journal == nil || s.journal == nil {
		return result, fmt.Errorf("history archival requires the independently enrolled recovery journal")
	}
	if !digest(pin) {
		return result, fmt.Errorf("exact source state fingerprint required")
	}
	if err = s.submissionEnabled(); err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	// An exact retry only reports the existing archive; it never archives newer work.
	for _, ref := range s.state.HistoryArchives {
		if ref.SourceStateSHA256 == pin {
			if err = copyHistoryArchives(s.root, s.journal.root, s.state); err != nil {
				return result, err
			}
			if err = s.syncRecovery(); err != nil {
				return result, err
			}
			return HistoryArchiveResult{"upside-submission-history-result/1", ref.SHA256, len(ref.Members), s.state.HistoryLength()}, nil
		}
	}
	rawState, err := rv.Canonical(s.state)
	if err != nil || rv.Digest(rawState) != pin {
		return result, fmt.Errorf("source state fingerprint changed")
	}
	if len(s.state.History) < 2 {
		return result, fmt.Errorf("at least two terminal records required; latest remains active")
	}
	if len(s.state.HistoryArchives) >= maxHistoryArchives {
		return result, fmt.Errorf("history archive capacity reached")
	}
	if err = s.validate(); err != nil {
		return result, err
	}
	archived, err := readArchivedHistory(s.root, s.state)
	if err != nil {
		return result, err
	}
	previous := ""
	if n := len(s.state.HistoryArchives); n > 0 {
		previous = s.state.HistoryArchives[n-1].SHA256
	}
	records := s.state.History[:len(s.state.History)-1]
	archive := historyArchive{"upside-submission-history/1", s.state.ProfileSHA256, pin, previous, len(archived), records}
	raw, err := rv.Canonical(archive)
	if err != nil || len(raw) > maxState {
		return result, fmt.Errorf("history archive exceeds bound")
	}
	total := len(raw)
	for _, ref := range s.state.HistoryArchives {
		info, e := s.root.Stat(historyArchiveName(ref.SHA256))
		if e != nil {
			return result, e
		}
		total += int(info.Size())
	}
	if total > maxArchivedHistoryBytes {
		return result, fmt.Errorf("archived history exceeds byte limit")
	}
	ref := HistoryArchiveRef{SHA256: rv.Digest(raw), SourceStateSHA256: pin}
	for _, record := range records {
		member, err := historyMember(record)
		if err != nil {
			return result, err
		}
		ref.Members = append(ref.Members, member)
	}
	// Commit both exact proof copies before either durable state references them.
	journalBox, localBox := Mailbox{root: s.journal.root}, Mailbox{root: s.root}
	if err = journalBox.write(historyArchiveName(ref.SHA256), raw, maxState); err != nil {
		return result, err
	}
	s.at("history-journal-copy-durable")
	if err = localBox.write(historyArchiveName(ref.SHA256), raw, maxState); err != nil {
		return result, err
	}
	s.at("history-local-copy-durable")
	next := cloneState(s.state)
	next.HistoryArchives = append(next.HistoryArchives, ref)
	next.History = next.History[len(next.History)-1:]
	if err = ctx.Err(); err != nil {
		return result, err
	}
	// save advances the journal first; uncertainty uses existing fenced recovery.
	if err = s.save(next); err != nil {
		return result, err
	}
	s.at("history-state-durable")
	return HistoryArchiveResult{"upside-submission-history-result/1", ref.SHA256, len(ref.Members), s.state.HistoryLength()}, nil
}
