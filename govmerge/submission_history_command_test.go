package main

import (
	"bytes"
	"context"
	"encoding/json"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHistoryArchiveCommandRejectsInvalidInvocation(t *testing.T) {
	for _, args := range [][]string{nil, {"--force"}, {"--journal", "/missing"}, {"--state-sha256", strings.Repeat("a", 64)}, {"--journal", "/missing", "--state-sha256", strings.Repeat("a", 64), "extra"}} {
		if err := cmdSubmissionHistory(context.Background(), args, io.Discard); err == nil {
			t.Fatal("invalid archive invocation accepted")
		}
	}
}

// Uses actual retained consensus proofs at their original observation times.
// It tests the built command and state migration, not current release authority.
func TestHistoryArchiveCommandJournalCapture(t *testing.T) {
	dir, relay := os.Getenv("SUBMISSION_JOURNAL_REPLAY_DIR"), os.Getenv("HISTORY_ARCHIVE_REPLAY_RELAY")
	if dir == "" || relay == "" {
		t.Skip("set public journal capture and built relay")
	}
	read := func(path string) []byte {
		t.Helper()
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	encode := func(v any) []byte {
		t.Helper()
		b, e := rv.Canonical(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	write := func(path string, b []byte) {
		t.Helper()
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	sums := read(filepath.Join(dir, "SHA256SUMS"))
	if rv.Digest(sums) != "f84596d3ac57abbfc8337f1399b31a0ddd49fe85b9b71442cf66867a1f5b2e4a" {
		t.Fatal("capture inventory changed")
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		pin, name, ok := strings.Cut(line, "  ")
		if !ok || name != filepath.Base(name) || seen[name] || rv.Digest(read(filepath.Join(dir, name))) != pin {
			t.Fatal("capture member changed", name)
		}
		seen[name] = true
	}
	for _, role := range []string{"worker", "signer"} {
		t.Run(role, func(t *testing.T) {
			parent := t.TempDir()
			if e := os.Chmod(parent, 0700); e != nil {
				t.Fatal(e)
			}
			profile := read(filepath.Join(dir, "profile.json"))
			profilePath := filepath.Join(parent, "profile.json")
			write(profilePath, profile)
			raw := read(filepath.Join(dir, "final-"+role+"-journal.json"))
			var before struct {
				State  sub.State `json:"state"`
				SHA256 string    `json:"sha256"`
			}
			if e := json.Unmarshal(raw, &before); e != nil {
				t.Fatal(e)
			}
			if before.State.HistoryLength() != 3 || before.State.Recovery.Phase != "active" {
				t.Fatal("unexpected capture")
			}
			state, journal := filepath.Join(parent, "outbox"), filepath.Join(parent, "journal")
			for _, p := range []string{state, journal} {
				if e := os.Mkdir(p, 0700); e != nil {
					t.Fatal(e)
				}
				write(filepath.Join(p, "state.json"), raw)
				write(filepath.Join(p, "lock"), nil)
			}
			common := []string{"--profile", profilePath, "--profile-sha256", rv.Digest(profile), "--state", state, "--journal", journal}
			run := func(args ...string) []byte {
				t.Helper()
				cmd := exec.Command(relay, args...)
				cmd.Env = []string{"PATH=/usr/bin:/bin"}
				out, e := cmd.CombinedOutput()
				if e != nil {
					t.Fatalf("command failed: %v %s", e, out)
				}
				return out
			}
			var status struct {
				StateSHA256 string `json:"state_sha256"`
			}
			if e := json.Unmarshal(run(append([]string{"submit-recovery-status"}, common...)...), &status); e != nil || status.StateSHA256 != rv.Digest(encode(before.State)) {
				t.Fatal("wrong command source pin", e)
			}
			args := append(append([]string{"submit-history-archive"}, common...), "--state-sha256", status.StateSHA256)
			output := run(args...)
			if !bytes.Equal(output, run(args...)) {
				t.Fatal("exact retry changed result")
			}
			s, e := sub.OpenJournaled(state, journal, profile, rv.Digest(profile))
			if e != nil {
				t.Fatal(e)
			}
			after, e := s.Status()
			if e != nil {
				t.Fatal(e)
			}
			if len(after.History) != 1 || len(after.HistoryArchives) != 1 || after.HistoryLength() != 3 || !bytes.Equal(encode(after.Recovery), encode(before.State.Recovery)) {
				t.Fatal("archive lost recovery authority")
			}
			for _, record := range before.State.History {
				if e = s.WithTerminalRequest(record.RequestSHA256, func(got sub.Record) error {
					if !bytes.Equal(encode(got), encode(record)) {
						t.Fatal("command changed terminal proof")
					}
					return nil
				}); e != nil {
					t.Fatal(e)
				}
			}
			s.Close()
			head, e := sub.InspectJournal(journal, profile, rv.Digest(profile))
			if e != nil {
				t.Fatal(e)
			}
			dest := filepath.Join(parent, "restored")
			if e = sub.RecoverJournal(context.Background(), dest, journal, profile, rv.Digest(profile), head.SHA256); e != nil {
				t.Fatal(e)
			}
			s, e = sub.OpenJournaled(dest, journal, profile, rv.Digest(profile))
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			restored, e := s.Status()
			if e != nil || restored.HistoryLength() != 3 || restored.Recovery.Phase != "restored" {
				t.Fatal("command history lost after journal recovery", e)
			}
			if export := os.Getenv("HISTORY_ARCHIVE_REPLAY_OUT"); export != "" {
				// All of these are public localnet evidence, never wallet/device material.
				write(filepath.Join(export, role+"-result.json"), output)
				write(filepath.Join(export, role+"-archived-state.json"), encode(after))
				write(filepath.Join(export, role+"-restored-state.json"), encode(restored))
				for _, ref := range after.HistoryArchives {
					write(filepath.Join(export, role+"-history-"+ref.SHA256+".json"), read(filepath.Join(journal, "history-"+ref.SHA256+".json")))
				}
			}
			t.Log("built command archived original expired/confirmed proofs, preserved activated recovery, retried exactly, and recovered observation-only from journal")
		})
	}
}
