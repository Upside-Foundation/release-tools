package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

// This seeds historical PUBLIC journal evidence in disposable state. It does
// not exercise current enrollment, chain recovery, restoration or installation.
func TestJournalCommandOnRecordedHistory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	source := "../../testdata/recovery-status"
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var p governance.ClientProfile
	if err := json.Unmarshal(read("client-profile.json"), &p); err != nil {
		t.Fatal(err)
	}
	p.StateDirectory = filepath.Join(dir, "client")
	if err := os.Mkdir(p.StateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	// Seed the public historical genesis state directly as a test fixture. Normal
	// enrollment correctly refuses its now-expired trust; exporting an existing
	// journal must remain possible after expiry without granting new authority.
	storeDir := filepath.Join(p.StateDirectory, "store")
	if err := os.Mkdir(storeDir, 0700); err != nil {
		t.Fatal(err)
	}
	var bootstrap rv.Bootstrap
	if err := json.Unmarshal(read("installer-bootstrap.json"), &bootstrap); err != nil {
		t.Fatal(err)
	}
	state, err := rv.Canonical(struct {
		Schema         string            `json:"schema"`
		Bootstrap      []byte            `json:"bootstrap"`
		InitialRoot    []byte            `json:"initial_root"`
		Metadata       []json.RawMessage `json:"metadata"`
		Sequence       uint64            `json:"sequence"`
		ManifestSHA256 string            `json:"manifest_sha256"`
		Manifest       []byte            `json:"manifest"`
		Checkpoint     rv.Checkpoint     `json:"checkpoint"`
		ObservedAt     string            `json:"observed_at"`
	}{"upside-client-state/1", read("installer-bootstrap.json"), read("1.root.json"), nil, 0, "genesis", nil, bootstrap.Checkpoint, bootstrap.Checkpoint.Time})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(storeDir, "state.json"), state, 0600); err != nil {
		t.Fatal(err)
	}
	if err := governance.InitializeMonitor(filepath.Join(p.StateDirectory, "monitor"), read("monitor-config.json"), p.MonitorSHA256); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 14; i++ {
		name := fmt.Sprintf("monitor-event-%06d.json", i)
		if i == 11 {
			name = "client-interrupted-event.json"
		}
		if i > 11 {
			name = fmt.Sprintf("client-recovery-event-%06d.json", i)
		}
		if err := os.WriteFile(filepath.Join(p.StateDirectory, "monitor/events", fmt.Sprintf("%06d.json", i)), read(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	profile, err := rv.Canonical(p)
	if err != nil {
		t.Fatal(err)
	}
	pin := rv.Digest(profile)
	if err := os.WriteFile(filepath.Join(p.StateDirectory, "enrolled"), []byte(pin+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(profilePath, profile, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	clientBinary := os.Getenv("JOURNAL_CLIENT_BINARY")
	reviewerBinary := os.Getenv("JOURNAL_REVIEW_BINARY")
	invoke := func(op string, extra ...string) ([]byte, error) {
		args := append([]string{op, "--profile", profilePath, "--profile-sha256", pin}, extra...)
		var out bytes.Buffer
		if clientBinary != "" {
			cmd := exec.CommandContext(ctx, clientBinary, args...)
			cmd.Stdout = &out
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			err := cmd.Run()
			if err != nil {
				return out.Bytes(), fmt.Errorf("%w: %s", err, stderr.String())
			}
			return out.Bytes(), nil
		}
		err := run(ctx, args, &out)
		return out.Bytes(), err
	}
	before, err := invoke("status")
	if err != nil {
		t.Fatal(err)
	}
	exported, err := invoke("export-journal", "--name", "recorded-14")
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Outcome string                          `json:"outcome"`
		Archive governance.JournalArchiveResult `json:"archive"`
	}
	if err := json.Unmarshal(exported, &result); err != nil {
		t.Fatal(err)
	}
	if result.Outcome != "journal-exported-not-pruned-or-release-authorized" || result.Archive.Monitor.Sequence != 14 || result.Archive.RemainingEvents != 114 {
		t.Fatalf("wrong export: %s", exported)
	}
	after, err := invoke("status")
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("export changed client", err)
	}
	if raw, err := invoke("export-journal", "--name", "recorded-14"); err == nil || len(raw) != 0 {
		t.Fatal("replaced archive", err)
	}
	reviewed, err := governance.ReviewJournalArchive(ctx, result.Archive.Directory, result.Archive.ArchiveSHA256, p.MonitorSHA256)
	if err != nil || reviewed != result.Archive {
		t.Fatal("archive review failed", err)
	}
	var reviewOutput []byte
	if reviewerBinary != "" {
		args := []string{"review-journal", "--archive", result.Archive.Directory, "--archive-sha256", result.Archive.ArchiveSHA256, "--monitor-sha256", p.MonitorSHA256}
		reviewOutput, err = exec.CommandContext(ctx, reviewerBinary, args...).Output()
		if err != nil || !bytes.Contains(reviewOutput, []byte("historical-journal-verified-not-release-authorized")) {
			t.Fatalf("review command: %s %v", reviewOutput, err)
		}
		args[4] = rv.Digest([]byte("substituted"))
		if raw, err := exec.CommandContext(ctx, reviewerBinary, args...).Output(); err == nil || len(raw) != 0 {
			t.Fatal("review accepted wrong pin")
		}
	}
	if target := os.Getenv("JOURNAL_CAPTURE_DIR"); target != "" {
		if clientBinary == "" || reviewerBinary == "" {
			t.Fatal("capture requires both real commands")
		}
		if err := os.Mkdir(target, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(filepath.Join(target, "archive"), os.DirFS(result.Archive.Directory)); err != nil {
			t.Fatal(err)
		}
		for name, raw := range map[string][]byte{"export-command.json": exported, "review-command.json": reviewOutput, "unchanged-client-status.json": after} {
			if err := os.WriteFile(filepath.Join(target, name), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Logf("export/review sequence=%d head=%s archive=%s monitor=%s; live state unchanged", result.Archive.Monitor.Sequence, result.Archive.Monitor.HeadSHA256, result.Archive.ArchiveSHA256, p.MonitorSHA256)
}

func TestJournalCommandRejectsOverrides(t *testing.T) {
	for _, args := range [][]string{{"export-journal"}, {"export-journal", "--profile", "missing", "--profile-sha256", "pin"}, {"export-journal", "--prune"}, {"export-journal", "--reset"}, {"export-journal", "--destination", "arbitrary"}, {"export-journal", "--candidate", "ignored"}, {"export-journal", "--name", "one", "--name", "two"}} {
		var out bytes.Buffer
		if err := run(context.Background(), args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("accepted %v", args)
		}
	}
	if _, err := os.Stat("arbitrary"); !os.IsNotExist(err) {
		t.Fatal("unexpected destination created")
	}
	var out bytes.Buffer
	err := run(context.Background(), []string{"export-journal", "--profile", "missing", "--profile-sha256", "pin"}, &out)
	if err == nil || !strings.Contains(err.Error(), "archive name") {
		t.Fatal(err)
	}
}
