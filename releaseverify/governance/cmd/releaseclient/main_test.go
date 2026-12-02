package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClientCommandRejectsMissingInputsAndOverrides(t *testing.T) {
	for _, args := range [][]string{nil, {"unknown"}, {"enroll"}, {"status"}, {"update"}, {"install"}, {"status", "--now", "2020-01-01"}, {"install", "--passed"}, {"install", "--destination", "/tmp/arbitrary"}, {"status", "--candidate", "ignored"}, {"enroll", "--name", "ignored"}, {"status", "extra"}} {
		var out bytes.Buffer
		if err := run(context.Background(), args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("accepted %v: %v %s", args, err, out.String())
		}
	}
}

func TestClientCommandRequiresIndependentProfilePin(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := run(context.Background(), []string{"status", "--profile", path, "--profile-sha256", strings.Repeat("0", 64)}, &out)
	if err == nil || !strings.Contains(err.Error(), "profile fingerprint mismatch") || out.Len() != 0 {
		t.Fatalf("bad profile: %v %s", err, out.String())
	}
}

func TestInstallationSelectionRejectsOverrides(t *testing.T) {
	for _, flags := range [][]string{nil, {"--passed"}, {"--completed"}, {"--height", "1"}, {"--checkpoint", "override"}, {"--now", "past"}, {"--reset"}, {"--name", "extra"}, {"--baseline-directory", "extra"}} {
		var out bytes.Buffer
		if err := run(context.Background(), append([]string{"update-install"}, flags...), &out); err == nil || out.Len() != 0 {
			t.Fatal("installation selection accepted override", flags)
		}
	}
}

func TestPolicyReviewExportCommandRejectsOverrides(t *testing.T) {
	for _, args := range [][]string{{"export-policy-review"}, {"export-policy-review", "--private-key", "ignored"}, {"export-policy-review", "--now", "past"}, {"export-policy-review", "--policy-candidate", "replacement"}, {"export-policy-review", "--name", "override"}, {"export-policy-review", "--reset"}} {
		var out bytes.Buffer
		if err := run(context.Background(), args, &out); err == nil || out.Len() != 0 {
			t.Fatal("export override accepted", args)
		}
	}
}

func TestPolicyRefreshCommandRejectsOverrides(t *testing.T) {
	for _, args := range [][]string{{"refresh-policy"}, {"refresh-policy", "--private-key", "ignored"}, {"refresh-policy", "--now", "past"}, {"refresh-policy", "--policy-candidate", "replacement"}, {"refresh-policy", "--checkpoint", "override"}, {"refresh-policy", "--passed"}, {"refresh-policy", "--reset"}} {
		var out bytes.Buffer
		if err := run(context.Background(), args, &out); err == nil || out.Len() != 0 {
			t.Fatal("refresh override accepted", args)
		}
	}
}

func TestClientDocumentRejectsSpecialOrOversizedInputs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "input")
	if err := os.WriteFile(path, []byte("12345"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readDocument(path, 4); err == nil {
		t.Fatal("oversized input accepted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, dir} {
		if _, err := readDocument(path, 10); err == nil {
			t.Fatal("nonregular input accepted")
		}
	}
}

func TestClientCommandRejectsDuplicateSelection(t *testing.T) {
	for _, name := range []string{"profile", "profile-sha256", "enrollment", "candidate", "candidate-sha256", "name", "recovery", "recovery-sha256", "rotation", "rotation-sha256", "profile-change", "profile-change-sha256", "policy-candidate", "policy-candidate-sha256", "baseline-directory", "baseline-receipt-sha256", "baseline-manifest", "compatibility-catalog"} {
		var out bytes.Buffer
		err := run(context.Background(), []string{"install", "--" + name, "first", "--" + name + "=second"}, &out)
		if err == nil || !strings.Contains(err.Error(), "duplicate flag") || out.Len() != 0 {
			t.Fatalf("duplicate %s: %v", name, err)
		}
	}
}

func TestPolicyCommandRejectsMissingInputsAndOverrides(t *testing.T) {
	for _, args := range [][]string{{"adopt-policy"}, {"resume-policy"}, {"retry-policy"}, {"adopt-policy", "--profile", "missing", "--profile-sha256", "pin"}, {"adopt-policy", "--passed"}, {"adopt-policy", "--now", "past"}, {"adopt-policy", "--checkpoint", "replacement"}, {"resume-policy", "--policy-candidate", "replacement"}, {"retry-policy", "--reset"}, {"adopt-policy", "--private-key", "ignored"}} {
		var out bytes.Buffer
		if err := run(context.Background(), args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("accepted policy override %v", args)
		}
	}
}

func TestProfileCommandRejectsIncompleteInputsAndOverrides(t *testing.T) {
	for _, args := range [][]string{{"review-profile-change"}, {"change-profile"}, {"change-profile", "--profile", "missing", "--profile-sha256", "pin"}, {"change-profile", "--policy", "replacement"}, {"change-profile", "--reset"}, {"change-profile", "--now", "past"}, {"change-profile", "--private-key", "ignored"}, {"change-profile", "--destination", "arbitrary"}, {"review-profile-change", "--recovery", "ignored"}, {"export-journal", "--profile-change", "ignored"}} {
		var out bytes.Buffer
		if err := run(context.Background(), args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestRotationCommandRejectsIncompleteInputsAndOverrides(t *testing.T) {
	for _, args := range [][]string{{"review-rotation"}, {"rotate-journal"}, {"rotate-journal", "--profile", "missing", "--profile-sha256", "pin"}, {"rotate-journal", "--prune"}, {"rotate-journal", "--reset"}, {"rotate-journal", "--now", "past"}, {"rotate-journal", "--private-key", "ignored"}, {"rotate-journal", "--destination", "arbitrary"}, {"review-rotation", "--recovery", "ignored"}, {"export-journal", "--rotation", "ignored"}} {
		var out bytes.Buffer
		if err := run(context.Background(), args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestClientRecoveryCommandRejectsIncompleteInputsAndOverrides(t *testing.T) {
	for _, args := range [][]string{{"incident"}, {"review-recovery"}, {"recover"}, {"recover", "--profile", "missing", "--profile-sha256", "pin"}, {"recover", "--reset"}, {"recover", "--now", "past"}, {"recover", "--candidate", "ignored"}, {"incident", "--recovery", "ignored"}, {"recover", "--checkpoint", "replacement"}, {"recover", "--private-key", "ignored"}} {
		var out bytes.Buffer
		if err := run(context.Background(), args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("accepted recovery override %v: %v", args, err)
		}
	}
}
