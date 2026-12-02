package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func archiveFixture(t *testing.T, abandoned bool) (string, publicationScope, []byte, *coordinatorClient, *fakeRepo) {
	t.Helper()
	dir, scope, raw, client, repo := coordinatorFixture(t)
	if _, err := runCoordinator(t, dir, scope, client, repo, raw, !abandoned); err != nil {
		t.Fatal(err)
	}
	next := successor(t, raw, repo)
	if abandoned {
		if _, err := abandonTest(t, dir, scope, client, repo, raw, next); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := runCoordinator(t, dir, scope, client, repo, next, true); err != nil {
		t.Fatal(err)
	}
	return dir, scope, next, client, repo
}

func archiveTest(t *testing.T, dir string, scope publicationScope, selected rv.Status, pin string) *publicationArchiveHead {
	t.Helper()
	j, err := openPublicationJournal(dir, scope, selected)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	h, err := j.archive(context.Background(), selected, pin)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestArchiveRetainsHistoryAndDoesNotGrantAuthority(t *testing.T) {
	for _, abandoned := range []bool{false, true} {
		t.Run(fmt.Sprint(abandoned), func(t *testing.T) {
			dir, scope, raw, client, repo := archiveFixture(t, abandoned)
			before := savedPublication(t, dir)
			original, err := decodePublicationJournal(before, scope)
			if err != nil {
				t.Fatal(err)
			}
			status, writes, publishes := client.status, repo.ffCalls, len(repo.releases)
			head := archiveTest(t, dir, scope, status, rv.Digest(before))
			after := savedPublication(t, dir)
			if *archiveTest(t, dir, scope, status, rv.Digest(before)) != *head || !bytes.Equal(after, savedPublication(t, dir)) {
				t.Fatal("retry changed archive or journal")
			}
			j, err := openPublicationJournal(dir, scope, status)
			if err != nil {
				t.Fatal(err)
			}
			a, _, err := j.readArchive(head)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(a.Records, original.History[:1]) || !reflect.DeepEqual(j.state.History, original.History[1:]) || a.SourceJournalSHA256 != rv.Digest(before) {
				t.Fatal("archive lost exact history")
			}
			j.close()
			if client.status != status || repo.ffCalls != writes || len(repo.releases) != publishes {
				t.Fatal("archival changed authority or GitHub")
			}
			next := successor(t, raw, repo)
			client.denied = true
			if _, err = runCoordinator(t, dir, scope, client, repo, next, true); err == nil {
				t.Fatal("archive granted successor authority")
			}
			client.denied = false
			if _, err = runCoordinator(t, dir, scope, client, repo, next, true); err != nil {
				t.Fatal(err)
			}
			// The prior request remains a receipt, even after more completed work.
			advanced := savedPublication(t, dir)
			if *archiveTest(t, dir, scope, client.status, rv.Digest(before)) != *head || !bytes.Equal(advanced, savedPublication(t, dir)) {
				t.Fatal("old request archived new work")
			}
			head2 := archiveTest(t, dir, scope, client.status, rv.Digest(advanced))
			j, err = openPublicationJournal(dir, scope, client.status)
			if err != nil {
				t.Fatal(err)
			}
			defer j.close()
			a2, _, err := j.readArchive(head2)
			if err != nil {
				t.Fatal(err)
			}
			size, err := j.walkArchives(nil)
			if err != nil || size.Segments != 2 || *a2.Previous != *head || len(j.state.History) != 1 {
				t.Fatal("archive chain lost history", err)
			}
		})
	}
}

func TestArchivePreservesPendingReplacement(t *testing.T) {
	dir, scope, raw, client, repo := archiveFixture(t, false)
	pending := successor(t, raw, repo)
	if _, err := runCoordinator(t, dir, scope, client, repo, pending, false); err != nil {
		t.Fatal(err)
	}
	replacement := successor(t, pending, repo)
	client.denied = true
	if _, err := abandonTest(t, dir, scope, client, repo, pending, replacement); err == nil {
		t.Fatal("expected denied replacement")
	}
	before := savedPublication(t, dir)
	state, err := decodePublicationJournal(before, scope)
	if err != nil {
		t.Fatal(err)
	}
	archiveTest(t, dir, scope, client.status, rv.Digest(before))
	after, err := decodePublicationJournal(savedPublication(t, dir), scope)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(after.Pending, state.Pending) || !reflect.DeepEqual(after.Replacement, state.Replacement) || !reflect.DeepEqual(after.Recovery, state.Recovery) {
		t.Fatal("archival changed unresolved work")
	}
	client.denied = false
	if _, err := abandonTest(t, dir, scope, client, repo, pending, replacement); err != nil {
		t.Fatal(err)
	}
	if _, err := runCoordinator(t, dir, scope, client, repo, replacement, true); err != nil {
		t.Fatal(err)
	}
}

func TestArchiveRecoveryRequiresAllHistory(t *testing.T) {
	for _, mode := range []string{"restore", "missing", "corrupt", "symlink", "permissions", "historical-tag", "gap", "scope", "abandonment", "previous"} {
		t.Run(mode, func(t *testing.T) {
			dir, scope, _, client, repo := archiveFixture(t, false)
			h := archiveTest(t, dir, scope, client.status, rv.Digest(savedPublication(t, dir)))
			backup := savedPublication(t, dir)
			path := filepath.Join(dir, archiveName(h.SHA256))
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "missing":
				err = os.Remove(path)
			case "corrupt":
				err = os.WriteFile(path, []byte("corrupt"), 0600)
			case "symlink":
				if err = os.Rename(path, path+".saved"); err == nil {
					err = os.Symlink(path+".saved", path)
				}
			case "permissions":
				err = os.Chmod(path, 0644)
			case "historical-tag":
				repo.tags["release-main-1"] = sha(1)
			case "gap", "scope", "abandonment", "previous":
				var a publicationArchive
				if err = json.Unmarshal(b, &a); err != nil {
					t.Fatal(err)
				}
				switch mode {
				case "gap":
					a.Records[0].Sequence++
				case "scope":
					a.Scope.Repository = "other/repo"
				case "abandonment":
					a.Records[0].ReleaseID = 0
					a.Records[0].AbandonedFor = strings.Repeat("e", 64)
				case "previous":
					a.Previous = h
				}
				b, err = rv.Canonical(a)
				if err != nil {
					t.Fatal(err)
				}
				state, err := decodePublicationJournal(backup, scope)
				if err != nil {
					t.Fatal(err)
				}
				state.Archive.SHA256 = rv.Digest(b)
				if err = os.WriteFile(filepath.Join(dir, archiveName(rv.Digest(b))), b, 0600); err != nil {
					t.Fatal(err)
				}
				backup, err = publicationBytes(state)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = os.Remove(filepath.Join(dir, publicationJournalName)); err != nil {
				t.Fatal(err)
			}
			writes, pubs := repo.ffCalls, len(repo.releases)
			err = recoverTest(t, dir, scope, client, repo, backup, rv.Digest(backup), "missing", nil)
			if (err == nil) != (mode == "restore") {
				t.Fatalf("mode %s: %v", mode, err)
			}
			if repo.ffCalls != writes || len(repo.releases) != pubs {
				t.Fatal("recovery wrote remotely")
			}
			if mode != "restore" {
				if _, e := os.Stat(filepath.Join(dir, publicationJournalName)); !os.IsNotExist(e) {
					t.Fatal("failed recovery wrote a journal")
				}
			}
		})
	}
}

func appendSyntheticHistory(j *publicationJournal, count int) rv.Status {
	sequence, previous := uint64(0), "genesis"
	if len(j.state.History) > 0 {
		last := j.state.History[len(j.state.History)-1]
		sequence, previous = last.Sequence, last.Plan.ManifestSHA256
	}
	for range count {
		sequence++
		digest := rv.Digest([]byte(fmt.Sprint(sequence)))
		j.state.History = append(j.state.History, publicationRecord{Sequence: sequence, Previous: previous, CandidateSHA256: digest, Plan: verifiedPlan{Repository: j.state.Scope.Repository, Component: j.state.Scope.Component, Branch: j.state.Scope.Channel, Commit: sha(2), Tag: fmt.Sprintf("release-main-%d", sequence), ManifestSHA256: digest}, Assets: map[string]publicationAsset{"fixture": {SHA256: digest, Length: 1}}, ReleaseID: int64(sequence), ObservedAt: "2026-11-20T00:00:00Z"})
		previous = digest
	}
	return rv.Status{Sequence: sequence, ManifestSHA256: previous}
}

func TestArchiveFreesCapacityAndRejectsStalePin(t *testing.T) {
	dir, scope, _, client, _ := coordinatorFixture(t)
	j, err := openPublicationJournal(dir, scope, client.status)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	selected := appendSyntheticHistory(j, maxPublicationHistory)
	if err = j.save(j.state); err != nil {
		t.Fatal(err)
	}
	before := savedPublication(t, dir)
	if _, err = j.archive(context.Background(), selected, strings.Repeat("0", 64)); err == nil {
		t.Fatal("stale pin accepted")
	}
	if !bytes.Equal(before, savedPublication(t, dir)) {
		t.Fatal("stale pin changed journal")
	}
	h, err := j.archive(context.Background(), selected, rv.Digest(before))
	if err != nil {
		t.Fatal(err)
	}
	if len(j.state.History) != 1 || h.Sequence != 127 {
		t.Fatal("capacity not freed")
	}
	selected = appendSyntheticHistory(j, maxPublicationHistory-1)
	if err = j.validate(selected); err != nil {
		t.Fatal("new history did not fit", err)
	}
	if err = j.save(j.state); err != nil {
		t.Fatal(err)
	}
}

func TestArchiveSegmentLimitPreservesJournal(t *testing.T) {
	dir, scope, _, client, _ := coordinatorFixture(t)
	j, err := openPublicationJournal(dir, scope, client.status)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	selected := appendSyntheticHistory(j, maxPublicationArchiveSegments+2)
	var previous *publicationArchiveHead
	for _, record := range j.state.History[:maxPublicationArchiveSegments] {
		a := publicationArchive{Schema: "upside-publication-archive/1", Scope: scope, Previous: previous, SourceJournalSHA256: strings.Repeat("c", 64), Records: []publicationRecord{record}}
		b, err := rv.Canonical(a)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, archiveName(rv.Digest(b))), b, 0600); err != nil {
			t.Fatal(err)
		}
		previous = &publicationArchiveHead{SHA256: rv.Digest(b), Sequence: record.Sequence, ManifestSHA256: record.Plan.ManifestSHA256}
	}
	j.state.Archive = previous
	j.state.History = j.state.History[maxPublicationArchiveSegments:]
	if err = j.validate(selected); err != nil {
		t.Fatal(err)
	}
	if err = j.save(j.state); err != nil {
		t.Fatal(err)
	}
	before := savedPublication(t, dir)
	if _, err = j.archive(context.Background(), selected, rv.Digest(before)); err == nil || !strings.Contains(err.Error(), "capacity") {
		t.Fatal("segment limit ignored", err)
	}
	if !bytes.Equal(before, savedPublication(t, dir)) {
		t.Fatal("capacity failure changed journal")
	}
}

func TestArchivePersistenceFailureRequiresReopen(t *testing.T) {
	dir, scope, _, client, _ := archiveFixture(t, false)
	j, err := openPublicationJournal(dir, scope, client.status)
	if err != nil {
		t.Fatal(err)
	}
	before := savedPublication(t, dir)
	j.step = func(label string) {
		if label == "before-archive-rename" {
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if publicationTempName(e.Name()) {
					if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
	if _, err = j.archive(context.Background(), client.status, rv.Digest(before)); err == nil || !j.poisoned {
		t.Fatal("persistence failure ignored", err)
	}
	if err = j.save(j.state); err == nil {
		t.Fatal("poisoned writer reused")
	}
	j.close()
	if !bytes.Equal(before, savedPublication(t, dir)) {
		t.Fatal("failed archive changed committed journal")
	}
	archiveTest(t, dir, scope, client.status, rv.Digest(before))
}

func TestPublicationTempCleanupPreservesOtherFiles(t *testing.T) {
	dir, scope, _, client, _ := archiveFixture(t, false)
	h := archiveTest(t, dir, scope, client.status, rv.Digest(savedPublication(t, dir)))
	temp := "publication-pending-" + strings.Repeat("a", 32)
	keep := []string{"publication-pending-not-a-nonce", "publication-pending-" + strings.Repeat("A", 32), "publication-damaged-evidence.json", "publication-canceled-evidence.json", archiveName(strings.Repeat("e", 64))}
	for _, name := range append(keep, temp) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("retain"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	before := savedPublication(t, dir)
	j, err := openPublicationJournal(dir, scope, client.status)
	if err != nil {
		t.Fatal(err)
	}
	j.close()
	if _, err = os.Stat(filepath.Join(dir, temp)); !os.IsNotExist(err) {
		t.Fatal("stale staging file retained")
	}
	for _, name := range append(keep, archiveName(h.SHA256)) {
		if _, err = os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatal("unrelated evidence removed", name, err)
		}
	}
	if !bytes.Equal(before, savedPublication(t, dir)) {
		t.Fatal("cleanup changed journal")
	}
}

func TestPublicationTempCleanupFailsClosed(t *testing.T) {
	for _, mode := range []string{"corrupt-journal", "missing-journal", "missing-archive", "symlink", "permissions", "directory", "oversize", "too-many"} {
		t.Run(mode, func(t *testing.T) {
			dir, scope, _, client, _ := archiveFixture(t, false)
			h := archiveTest(t, dir, scope, client.status, rv.Digest(savedPublication(t, dir)))
			good := filepath.Join(dir, "publication-pending-"+strings.Repeat("a", 32))
			bad := filepath.Join(dir, "publication-pending-"+strings.Repeat("b", 32))
			if err := os.WriteFile(good, []byte("uncommitted"), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch mode {
			case "corrupt-journal":
				err = os.WriteFile(filepath.Join(dir, publicationJournalName), []byte("bad"), 0600)
			case "missing-journal":
				err = os.Remove(filepath.Join(dir, publicationJournalName))
			case "missing-archive":
				err = os.Remove(filepath.Join(dir, archiveName(h.SHA256)))
			case "symlink":
				err = os.Symlink(good, bad)
			case "permissions":
				err = os.WriteFile(bad, []byte("bad"), 0644)
			case "directory":
				err = os.Mkdir(bad, 0700)
			case "oversize":
				if err = os.WriteFile(bad, nil, 0600); err == nil {
					err = os.Truncate(bad, maxPublicationJournal+1)
				}
			case "too-many":
				for i := range maxPublicationTemps {
					if err = os.WriteFile(filepath.Join(dir, fmt.Sprintf("publication-pending-%032x", i)), nil, 0600); err != nil {
						break
					}
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if j, err := openPublicationJournal(dir, scope, client.status); err == nil {
				j.close()
				t.Fatal("unsafe cleanup accepted")
			}
			if _, err := os.Stat(good); err != nil {
				t.Fatal("deleted before validation/preflight", err)
			}
		})
	}
}

func TestPublicationTempCleanupRejectsSubstitution(t *testing.T) {
	dir, scope, _, client, _ := coordinatorFixture(t)
	j, err := openPublicationJournal(dir, scope, client.status)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	name := "publication-pending-" + strings.Repeat("b", 32)
	path := filepath.Join(dir, name)
	if err = os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	j.step = func(label string) {
		if label == "before-temp-remove" {
			if err := os.Rename(path, path+".saved"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("new"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err = j.cleanupTemps(); err == nil {
		t.Fatal("substituted file removed")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "new" {
		t.Fatal("substitution lost", err)
	}
}

func TestArchiveCommandsRejectOverrides(t *testing.T) {
	for _, args := range [][]string{nil, {"--journal-sha256", "bad"}, {"--journal-sha256", strings.Repeat("a", 64), "--candidate", "bad"}, {"--journal-sha256", strings.Repeat("a", 64), "--backup", "bad"}} {
		if err := cmdPublication(context.Background(), append([]string{"--repo", testRepo, "--component", "cli"}, args...), "publication-archive"); err == nil {
			t.Fatal("unsafe archive flags accepted")
		}
	}
	if err := cmdPublication(context.Background(), []string{"--repo", testRepo, "--component", "cli", "--journal-sha256", strings.Repeat("a", 64)}, "verified-apply"); err == nil {
		t.Fatal("publication accepted archival flags")
	}
}

func TestArchiveCrashHelper(t *testing.T) {
	dir := os.Getenv("ARCHIVE_DIRECTORY")
	if dir == "" {
		return
	}
	var scope publicationScope
	var selected rv.Status
	for name, out := range map[string]any{"scope.json": &scope, "selected.json": &selected} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(b, out); err != nil {
			t.Fatal(err)
		}
	}
	step := func(label string) {
		if label == os.Getenv("ARCHIVE_CRASH") {
			os.Exit(93)
		}
	}
	if os.Getenv("ARCHIVE_MODE") == "cleanup" {
		j, err := lockPublicationJournal(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer j.close()
		j.state, err = decodePublicationJournal(savedPublication(t, dir), scope)
		if err != nil {
			t.Fatal(err)
		}
		if err = j.validate(selected); err != nil {
			t.Fatal(err)
		}
		j.step = step
		if err = j.cleanupTemps(); err != nil {
			t.Fatal(err)
		}
		return
	}
	j, err := openPublicationJournal(dir, scope, selected)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	j.step = step
	if _, err = j.archive(context.Background(), selected, os.Getenv("ARCHIVE_PIN")); err != nil {
		t.Fatal(err)
	}
}

func TestArchiveProcessDeath(t *testing.T) {
	for _, mode := range []string{"archive", "cleanup"} {
		points := []string{"archive-temp-created", "before-archive-rename", "after-archive-rename", "after-archive-sync", "archive-file-durable", "before-journal-rename", "after-journal-rename", "after-journal-sync", "archive-complete-durable"}
		if mode == "cleanup" {
			points = []string{"before-temp-remove", "after-temp-remove", "after-temp-cleanup-sync"}
		}
		for _, point := range points {
			t.Run(mode+"/"+point, func(t *testing.T) {
				dir, scope, _, client, _ := archiveFixture(t, false)
				pin := rv.Digest(savedPublication(t, dir))
				testDurableJSON(filepath.Join(dir, "scope.json"), scope)
				testDurableJSON(filepath.Join(dir, "selected.json"), client.status)
				if mode == "cleanup" {
					for i := range 3 {
						if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("publication-pending-%032x", i)), []byte("stale"), 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				invoke := func(crash string) ([]byte, error) {
					cmd := exec.Command(os.Args[0], "-test.run=^TestArchiveCrashHelper$")
					cmd.Env = append(os.Environ(), "ARCHIVE_DIRECTORY="+dir, "ARCHIVE_MODE="+mode, "ARCHIVE_PIN="+pin, "ARCHIVE_CRASH="+crash)
					return cmd.CombinedOutput()
				}
				out, err := invoke(point)
				exit, ok := err.(*exec.ExitError)
				if !ok || exit.ExitCode() != 93 {
					t.Fatalf("crash not reached: %v %s", err, out)
				}
				for range 2 {
					if out, err = invoke(""); err != nil {
						t.Fatalf("restart failed: %v %s", err, out)
					}
				}
				j, err := openPublicationJournal(dir, scope, client.status)
				if err != nil {
					t.Fatal(err)
				}
				defer j.close()
				if mode == "archive" {
					if j.state.Archive == nil || len(j.state.History) != 1 {
						t.Fatal("archive not recovered")
					}
				}
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range entries {
					if publicationTempName(e.Name()) {
						t.Fatal("staging file survived restart")
					}
				}
			})
		}
	}
}
