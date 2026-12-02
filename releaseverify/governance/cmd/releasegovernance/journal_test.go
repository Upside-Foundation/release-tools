package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

func TestJournalReviewRejectsMissingPinsAndOverrides(t *testing.T) {
	for _, args := range [][]string{{"review-journal"}, {"review-journal", "--archive", "missing"}, {"review-journal", "--archive", "first", "--archive", "second"}, {"review-journal", "--now", "past"}, {"review-journal", "--allow-expired"}, {"review-journal", "--restore"}, {"review-journal", "--reset"}} {
		var out bytes.Buffer
		if err := run(args, &out, time.Now()); err == nil || out.Len() != 0 {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestJournalReviewRecordedArchive(t *testing.T) {
	dir, err := filepath.Abs("../../testdata/journal-archive/archive")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "archive.json"))
	if os.IsNotExist(err) {
		t.Skip("command archive capture not yet recorded")
	}
	if err != nil {
		t.Fatal(err)
	}
	var a governance.JournalArchive
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	// Explicit recorded pins prevent a changed fixture from selecting its own trust.
	const monitorPin = "45e4b25724778abf63a74dbffe04a4d22c73c19aa73d1177af2b188c0b7de659"
	const archivePin = "5eba69705d03a95511e825f44626b9f21bdc67040ceaa3e9817a86df4e185bf4"
	if rv.Digest(raw) != archivePin {
		t.Fatal("changed captured archive manifest")
	}
	if a.Monitor.ConfigSHA256 != monitorPin || a.Monitor.HeadSHA256 != "4a1451a6d1dc436a96f0f27a7d9470881273827b8fec397384b8e66f2e07e9c2" || a.Monitor.Sequence != 14 {
		t.Fatal("unexpected captured journal")
	}
	var out bytes.Buffer
	if err := run([]string{"review-journal", "--archive", dir, "--archive-sha256", archivePin, "--monitor-sha256", monitorPin}, &out, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out.Bytes(), []byte("historical-journal-verified-not-release-authorized")) {
		t.Fatal(out.String())
	}
}
