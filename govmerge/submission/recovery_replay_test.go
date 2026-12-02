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

// Replay validates recorded history at its observation time. It cannot grant
// present authority or prove that a retired external machine is fenced.
func TestReplaySubmissionRecoveryLocalnet(t *testing.T) {
	dir := os.Getenv("SUBMISSION_RECOVERY_REPLAY_DIR")
	if dir == "" {
		t.Skip("set SUBMISSION_RECOVERY_REPLAY_DIR to the public recovery capture")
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
	if rv.Digest(sums) != "34393f9f58ab4380a6996dafd3f8b4e3ddd8cbe13a925ce024d9e3e101e2bc77" {
		t.Fatal("recovery inventory changed")
	}
	seen := map[string]bool{"SHA256SUMS": true}
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		hash, name, ok := strings.Cut(line, "  ")
		if !ok || name != filepath.Base(name) || seen[name] || rv.Digest(read(name)) != hash {
			t.Fatal("recovery capture changed", name)
		}
		seen[name] = true
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !seen[e.Name()] {
			t.Fatal("unexpected recovery capture member")
		}
	}
	profile := read("profile.json")
	for _, role := range []string{"worker", "signer"} {
		name := "final-state.json"
		if role == "signer" {
			name = "final-signer-state.json"
		}
		final := fixtureDecode[State](t, read(name))
		if final.Pending != nil || len(final.History) != 3 || final.Recovery == nil || final.Recovery.Phase != "active" || final.History[0].Phase != "expired" || final.History[1].Receipt == nil || final.History[1].Receipt.ProposalID != 1 || final.History[2].Receipt == nil || final.History[2].Receipt.ProposalID != 2 {
			t.Fatal("incomplete recovered history")
		}
		parent := t.TempDir()
		if err := os.Chmod(parent, 0700); err != nil {
			t.Fatal(err)
		}
		writeOpen := func(path string, state State, valid bool) {
			t.Helper()
			if err := os.MkdirAll(path, 0700); err != nil {
				t.Fatal(err)
			}
			raw, err := stateBytes(state)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(path, "state.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			s, err := Open(path, profile, rv.Digest(profile))
			if s != nil {
				s.Close()
			}
			if valid && err != nil {
				t.Fatal("recovery proof replay", err)
			}
			if !valid && err == nil {
				t.Fatal("modified recovery proof accepted")
			}
		}
		writeOpen(filepath.Join(parent, "final"), final, true)
		for _, stage := range []string{"pending", "confirmed"} {
			label := stage + "-" + role
			backup := read(label + "-sealed-backup.json")
			seal := fixtureDecode[struct {
				BackupSHA256 string `json:"backup_sha256"`
			}](t, read(label+"-seal.json"))
			if rv.Digest(backup) != seal.BackupSHA256 {
				t.Fatal("backup differs from seal receipt")
			}
			dest := filepath.Join(parent, label)
			if err := Restore(context.Background(), dest, profile, rv.Digest(profile), backup, seal.BackupSHA256); err != nil {
				t.Fatal("historical sealed restore", err)
			}
			s, err := Open(dest, profile, rv.Digest(profile))
			if err != nil {
				t.Fatal(err)
			}
			state, err := s.Status()
			if err != nil {
				t.Fatal(err)
			}
			if s.submissionEnabled() == nil {
				t.Fatal("restoring history enabled submission")
			}
			s.Close()
			if stage == "pending" {
				if state.Pending == nil || !bytes.Equal(state.Pending.Request, final.History[0].Request) {
					t.Fatal("pending request lost on recovery")
				}
			} else if state.Pending != nil || !bytes.Equal(canonical(t, state.History), canonical(t, final.History[:2])) {
				t.Fatal("confirmed history lost")
			}
			a := fixtureDecode[RecoveryActivation](t, read(label+"-activation.json"))
			if a.HistoryLength < 1 || a.HistoryLength > 2 {
				t.Fatal("unexpected recovery history length")
			}
			state.History = cloneState(final).History[:a.HistoryLength]
			state.Pending = nil
			state.Checkpoint, state.ObservedAt = a.Checkpoint, a.ObservedAt
			state.Recovery.Phase, state.Recovery.Activation = "active", &a
			writeOpen(dest, state, true)
			state.Recovery.Activation.Evidence = []byte("{}\n")
			writeOpen(dest, state, false)
		}
	}
}
