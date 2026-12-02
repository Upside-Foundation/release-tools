package submission

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// Historical replay verifies the captured proofs and state, not current signing
// authority, independent storage durability or possession of the wallet key.
func TestReplaySubmissionJournalLocalnet(t *testing.T) {
	dir := os.Getenv("SUBMISSION_JOURNAL_REPLAY_DIR")
	if dir == "" {
		t.Skip("set SUBMISSION_JOURNAL_REPLAY_DIR to the public journal capture")
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sums := read("SHA256SUMS")
	if rv.Digest(sums) != "f84596d3ac57abbfc8337f1399b31a0ddd49fe85b9b71442cf66867a1f5b2e4a" {
		t.Fatal("journal inventory changed")
	}
	seen := map[string]bool{"SHA256SUMS": true}
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		hash, name, ok := strings.Cut(line, "  ")
		if !ok || name != filepath.Base(name) || seen[name] || rv.Digest(read(name)) != hash {
			t.Fatal("journal capture member changed", name)
		}
		seen[name] = true
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !seen[e.Name()] {
			t.Fatal("unexpected journal capture member")
		}
	}
	profile := read("profile.json")
	p, err := parseProfile(profile, rv.Digest(profile))
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"worker", "signer"} {
		t.Run(role, func(t *testing.T) {
			finalRaw := read("final-" + role + "-journal.json")
			env := fixtureDecode[envelope](t, finalRaw)
			final := env.State
			head := fixtureDecode[JournalHead](t, read("final-"+role+"-journal-head.json"))
			if head.SHA256 != rv.Digest(finalRaw) || head.Binding != *final.Journal || head.Binding.Epoch != 3 || head.Binding.Role != role || head.Pending || head.HistoryLength != 3 || final.Recovery.Origin != "journal" || final.Recovery.Phase != "active" {
				t.Fatal("unexpected final journal")
			}
			name := "final-state.json"
			if role == "signer" {
				name = "final-signer-state.json"
			}
			if !bytes.Equal(canonical(t, final), read(name)) {
				t.Fatal("local outbox differs from journal")
			}
			if final.History[0].Phase != "expired" || final.History[1].Receipt == nil || final.History[1].Receipt.ProposalID != 1 || final.History[2].Receipt == nil || final.History[2].Receipt.ProposalID != 2 {
				t.Fatal("missing recovered outcomes")
			}
			for index, stage := range []string{"pending", "confirmed"} {
				before := fixtureDecode[JournalHead](t, read(stage+"-"+role+"-journal-before.json"))
				after := fixtureDecode[JournalHead](t, read(stage+"-"+role+"-recovered.json"))
				if before.Binding.Epoch != uint64(index+1) || after.Binding.Epoch != before.Binding.Epoch+1 || after.Binding.Revision != before.Binding.Revision+1 || before.Binding.Role != role || before.HistoryLength != after.HistoryLength || before.Pending != after.Pending {
					t.Fatal("fence generation or retained work changed")
				}
				a := fixtureDecode[RecoveryActivation](t, read(stage+"-"+role+"-activation.json"))
				evidence := fixtureDecode[CurrentEvidence](t, a.Evidence)
				account, checkpoint, err := verifyAccount(context.Background(), p, a.Anchor, evidence, a.ObservedAt)
				if err != nil || checkpoint != a.Checkpoint || account.Sequence != p.Journal.InitialSequence+uint64(index) || a.AccountSequence != account.Sequence || a.HistoryLength != index+1 {
					t.Fatal("activation account proof replay", err)
				}
				if !strings.Contains(string(read(stage+"-"+role+"-stale-rejection.txt")), "stale or fenced") {
					t.Fatal("missing stale-instance refusal")
				}
			}
			parent := t.TempDir()
			if err := os.Chmod(parent, 0700); err != nil {
				t.Fatal(err)
			}
			journal, path := filepath.Join(parent, "journal"), filepath.Join(parent, "outbox")
			write := func(dir string, state State) {
				t.Helper()
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				raw, err := stateBytes(state)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(dir, "state.json"), raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(dir, "lock"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(journal, final)
			write(path, final)
			s, err := OpenJournaled(path, journal, profile, rv.Digest(profile))
			if err != nil {
				t.Fatal("historical journal replay", err)
			}
			// Archive across an already activated recovery boundary. The saved
			// activation refers to a prefix of the complete history, including an
			// expired request. Moving that prefix must not reset sequence checks.
			result, err := s.ArchiveHistory(context.Background(), historyPin(t, s))
			if err != nil || result.Archived != 2 || result.Retained != 3 {
				t.Fatal("historical archive", result, err)
			}
			archivedHead, err := InspectJournal(journal, profile, rv.Digest(profile))
			if err != nil || archivedHead.HistoryLength != 3 {
				t.Fatal(err)
			}
			s.Close()
			s, err = OpenJournaled(path, journal, profile, rv.Digest(profile))
			if err != nil {
				t.Fatal("activated archived history did not reopen", err)
			}
			complete, err := s.completeHistory()
			if err != nil || !bytes.Equal(canonical(t, complete), canonical(t, final.History)) {
				t.Fatal("historical proofs changed", err)
			}
			if sequence, err := s.recoverySequence(complete); err != nil || sequence != p.Journal.InitialSequence+2 {
				t.Fatal("archive reset recovery sequence", sequence, err)
			}
			s.Close()
			archivedDest := filepath.Join(parent, "archived-recovery")
			if err := RecoverJournal(context.Background(), archivedDest, journal, profile, rv.Digest(profile), archivedHead.SHA256); err != nil {
				t.Fatal(err)
			}
			s, err = OpenJournaled(archivedDest, journal, profile, rv.Digest(profile))
			if err != nil {
				t.Fatal(err)
			}
			complete, err = s.completeHistory()
			if err != nil || !bytes.Equal(canonical(t, complete), canonical(t, final.History)) || s.submissionEnabled() == nil {
				t.Fatal("archived recovery lost proof or enabled submission", err)
			}
			s.Close()
			stale := cloneState(final)
			stale.Journal.Epoch--
			write(path, stale)
			if s, err := OpenJournaled(path, journal, profile, rv.Digest(profile)); err == nil {
				s.Close()
				t.Fatal("stale generation accepted")
			}
			altered := cloneState(final)
			altered.Recovery.Activation.Evidence = []byte("{}\n")
			write(path, altered)
			write(journal, altered)
			if s, err := OpenJournaled(path, journal, profile, rv.Digest(profile)); err == nil {
				s.Close()
				t.Fatal("altered proof accepted even though both checksums agree")
			}
			write(journal, final)
			dest := filepath.Join(parent, "historical-recovery")
			if err := RecoverJournal(context.Background(), dest, journal, profile, rv.Digest(profile), head.SHA256); err != nil {
				t.Fatal("historical state recovery", err)
			}
			s, err = OpenJournaled(dest, journal, profile, rv.Digest(profile))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if s.state.Journal.Epoch != 4 || s.submissionEnabled() == nil || s.state.Pending != nil || len(s.state.History) != 3 {
				t.Fatal("historical recovery granted authority or lost history")
			}
		})
	}
}
