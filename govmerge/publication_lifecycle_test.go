package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	gov "github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

func abandonTest(t *testing.T, dir string, scope publicationScope, client *coordinatorClient, repo Repo, old, next []byte) (verifiedPlan, error) {
	t.Helper()
	j, err := openPublicationJournal(dir, scope, client.status)
	if err != nil {
		return verifiedPlan{}, err
	}
	defer j.close()
	c := publicationCoordinator{journal: j, client: client, repo: repo}
	return c.abandon(context.Background(), next, rv.Digest(next), rv.Digest(old))
}
func savedPublication(t *testing.T, dir string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, publicationJournalName))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLifecycleAbandonSelectedWithoutRewinding(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(fmt.Sprint(partial), func(t *testing.T) {
			dir, scope, raw, client, base := coordinatorFixture(t)
			var repo Repo = base
			if partial {
				repo = &interruptedUploadRepo{fakeRepo: base, interrupt: true}
				if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err == nil {
					t.Fatal("expected upload fault")
				}
			} else {
				if _, err := runCoordinator(t, dir, scope, client, repo, raw, false); err != nil {
					t.Fatal(err)
				}
			}
			before := base.ffCalls
			next := successor(t, raw, base)
			if _, err := abandonTest(t, dir, scope, client, repo, raw, next); err != nil {
				t.Fatal(err)
			}
			if client.status.Sequence != 2 || client.updates != 2 || base.ffCalls != before {
				t.Fatal("abandonment changed remote refs or rolled back selection")
			}
			if partial && (len(base.releases) != 1 || !base.releases[0].Draft || base.releases[0].Assets[0].State != "starter") {
				t.Fatal("abandonment modified partial release")
			}
			if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err == nil {
				t.Fatal("abandoned candidate revived")
			}
			client.denied = true
			if _, err := runCoordinator(t, dir, scope, client, repo, next, true); err == nil {
				t.Fatal("abandonment granted successor write authority")
			}
			client.denied = false
			if _, err := runCoordinator(t, dir, scope, client, repo, next, true); err != nil {
				t.Fatal(err)
			}
			j, err := openPublicationJournal(dir, scope, client.status)
			if err != nil {
				t.Fatal(err)
			}
			defer j.close()
			if len(j.state.History) != 2 || j.state.History[0].AbandonedFor != j.state.History[1].Plan.ManifestSHA256 || j.state.History[0].ReleaseID != 0 || j.state.History[1].ReleaseID == 0 {
				t.Fatal("abandonment history misrepresents publication")
			}
		})
	}
}

func TestLifecycleAbandonRequiresApprovedExactSuccessor(t *testing.T) {
	for _, mode := range []string{"unselected", "denied", "wrong-pending", "wrong-sequence", "wrong-previous", "already-selected-replacement"} {
		t.Run(mode, func(t *testing.T) {
			dir, scope, raw, client, repo := coordinatorFixture(t)
			if mode == "unselected" {
				client.denied = true
				_, _ = runCoordinator(t, dir, scope, client, repo, raw, false)
				client.denied = false
			} else {
				if _, err := runCoordinator(t, dir, scope, client, repo, raw, false); err != nil {
					t.Fatal(err)
				}
			}
			next := successor(t, raw, repo)
			pin := rv.Digest(raw)
			switch mode {
			case "denied":
				client.denied = true
			case "wrong-pending":
				pin = strings.Repeat("0", 64)
			case "wrong-sequence":
				next = raw
			case "wrong-previous":
				var obj gov.ClientCandidate
				_ = json.Unmarshal(next, &obj)
				m, _ := rv.ParseManifest(obj.Manifest)
				m.Previous = strings.Repeat("0", 64)
				obj.Manifest, _ = rv.Canonical(m)
				next, _ = rv.Canonical(obj)
			case "already-selected-replacement":
				client.afterUpdate = func() { client.denied = true }
				_, _ = abandonTest(t, dir, scope, client, repo, raw, next)
				client.denied = false
				next = recutCandidate(t, next, sha(4))
			}
			before := client.status
			j, err := openPublicationJournal(dir, scope, client.status)
			if err != nil {
				t.Fatal(err)
			}
			defer j.close()
			c := publicationCoordinator{journal: j, client: client, repo: repo}
			if _, err = c.abandon(context.Background(), next, rv.Digest(next), pin); err == nil {
				t.Fatal("invalid abandonment accepted")
			}
			if client.status != before || repo.ffCalls != 0 || len(repo.releases) != 0 {
				t.Fatal("invalid abandonment mutated selection or GitHub")
			}
		})
	}
}

func TestLifecycleRejectedSuccessorCanBeRecut(t *testing.T) {
	dir, scope, raw, client, repo := coordinatorFixture(t)
	if _, err := runCoordinator(t, dir, scope, client, repo, raw, false); err != nil {
		t.Fatal(err)
	}
	next := successor(t, raw, repo)
	client.denied = true
	if _, err := abandonTest(t, dir, scope, client, repo, raw, next); err == nil {
		t.Fatal("expected rejection")
	}
	client.denied = false
	if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err == nil {
		t.Fatal("unfinished abandonment allowed ordinary publication")
	}
	repo.commit(4, []int{3}, nil)
	next = recutCandidate(t, next, sha(4))
	if _, err := abandonTest(t, dir, scope, client, repo, raw, next); err != nil {
		t.Fatal(err)
	}
	if _, err := abandonTest(t, dir, scope, client, repo, raw, next); err != nil {
		t.Fatal("lost response retry failed", err)
	}
	if client.updates != 2 || repo.ffCalls != 0 {
		t.Fatal("repeated selection or remote write")
	}
}

func TestLifecycleCancelUnselectedAbandonment(t *testing.T) {
	for _, selected := range []bool{false, true} {
		t.Run(fmt.Sprint(selected), func(t *testing.T) {
			dir, scope, raw, client, repo := coordinatorFixture(t)
			if _, err := runCoordinator(t, dir, scope, client, repo, raw, false); err != nil {
				t.Fatal(err)
			}
			next := successor(t, raw, repo)
			client.denied = true
			_, _ = abandonTest(t, dir, scope, client, repo, raw, next)
			client.denied = false
			if selected {
				if err := client.Update(context.Background(), next, rv.Digest(next)); err != nil {
					t.Fatal(err)
				}
			}
			j, err := openPublicationJournal(dir, scope, client.status)
			if err != nil {
				t.Fatal(err)
			}
			c := publicationCoordinator{journal: j, client: client, repo: repo}
			_, err = c.cancelAbandonment(context.Background(), next, rv.Digest(next), rv.Digest(raw))
			if selected {
				if err == nil {
					t.Fatal("canceled a selected successor")
				}
				j.close()
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = c.cancelAbandonment(context.Background(), next, rv.Digest(next), rv.Digest(raw)); err != nil {
				t.Fatal(err)
			}
			matches, err := filepath.Glob(filepath.Join(dir, "publication-canceled-*.json"))
			if err != nil || len(matches) != 1 {
				t.Fatal("cancellation lost evidence", err)
			}
			j.close()
			client.denied = true
			if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err == nil {
				t.Fatal("cancellation granted authority")
			}
			client.denied = false
			if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLifecycleAlreadyPublishedIsCompletedNotAbandoned(t *testing.T) {
	dir, scope, raw, client, base := coordinatorFixture(t)
	repo := &publicationRaceRepo{fakeRepo: base, lostResponse: true}
	if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err == nil {
		t.Fatal("expected lost response")
	}
	next := successor(t, raw, base)
	if _, err := abandonTest(t, dir, scope, client, repo, raw, next); err != nil {
		t.Fatal(err)
	}
	j, err := openPublicationJournal(dir, scope, client.status)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	if len(j.state.History) != 1 || j.state.History[0].ReleaseID == 0 || j.state.History[0].AbandonedFor != "" || repo.publishCalls != 1 {
		t.Fatal("published release mislabeled or repeated")
	}
}

func TestLifecycleAbandonRefusesUnknownOrChangedPublication(t *testing.T) {
	for _, mode := range []string{"unavailable", "mutable", "tag", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			dir, scope, raw, client, base := coordinatorFixture(t)
			repo := &publicationRaceRepo{fakeRepo: base, lostResponse: true}
			if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err == nil {
				t.Fatal("expected lost response")
			}
			switch mode {
			case "unavailable":
				repo.getError = true
			case "mutable":
				base.releases[0].Immutable = false
			case "tag":
				base.tags["release-main-1"] = sha(1)
			case "duplicate":
				base.releases = append(base.releases, base.releases[0])
			}
			if _, err := abandonTest(t, dir, scope, client, repo, raw, successor(t, raw, base)); err == nil {
				t.Fatal("unknown publication abandoned")
			}
			if client.updates != 1 || repo.publishCalls != 1 {
				t.Fatal("advanced through conflicting publication")
			}
		})
	}
}

func recoverTest(t *testing.T, dir string, scope publicationScope, client *coordinatorClient, repo Repo, backup []byte, pin, expected string, candidate []byte) error {
	t.Helper()
	j, err := lockPublicationJournal(dir)
	if err != nil {
		return err
	}
	defer j.close()
	cp := ""
	if len(candidate) > 0 {
		cp = rv.Digest(candidate)
	}
	return recoverPublication(context.Background(), j, scope, client.status, repo, backup, pin, expected, candidate, cp)
}

func TestLifecycleRestoreLostJournal(t *testing.T) {
	for _, state := range []string{"missing", "corrupt", "empty"} {
		for _, phase := range []string{"selected", "completed", "selection-after-backup", "abandonment-after-backup"} {
			t.Run(state+"/"+phase, func(t *testing.T) {
				dir, scope, raw, client, repo := coordinatorFixture(t)
				j, err := openPublicationJournal(dir, scope, client.status)
				if err != nil {
					t.Fatal(err)
				}
				j.close()
				early := savedPublication(t, dir)
				if _, err = runCoordinator(t, dir, scope, client, repo, raw, phase == "completed"); err != nil {
					t.Fatal(err)
				}
				backup := savedPublication(t, dir)
				var candidate []byte
				if phase == "selection-after-backup" {
					backup = early
					candidate = raw
				}
				if phase == "abandonment-after-backup" {
					candidate = successor(t, raw, repo)
					if err = client.Update(context.Background(), candidate, rv.Digest(candidate)); err != nil {
						t.Fatal(err)
					}
				}
				path := filepath.Join(dir, publicationJournalName)
				expected := "missing"
				if state == "missing" {
					if err = os.Remove(path); err != nil {
						t.Fatal(err)
					}
				} else {
					damaged := []byte("broken journal")
					if state == "empty" {
						damaged = nil
					}
					if err = os.WriteFile(path, damaged, 0600); err != nil {
						t.Fatal(err)
					}
					expected = rv.Digest(damaged)
				}
				before := client.status
				writes := repo.ffCalls
				if err = recoverTest(t, dir, scope, client, repo, backup, rv.Digest(backup), expected, candidate); err != nil {
					t.Fatal(err)
				}
				if err = recoverTest(t, dir, scope, client, repo, backup, rv.Digest(backup), expected, candidate); err != nil {
					t.Fatal("idempotent restore failed", err)
				}
				if client.status != before || repo.ffCalls != writes {
					t.Fatal("restore changed verifier or GitHub")
				}
				if state != "missing" {
					b, e := os.ReadFile(filepath.Join(dir, "publication-damaged-"+expected+".json"))
					if e != nil || rv.Digest(b) != expected {
						t.Fatal("damaged evidence lost", e)
					}
				}
				if phase == "abandonment-after-backup" {
					if _, err = abandonTest(t, dir, scope, client, repo, raw, candidate); err != nil {
						t.Fatal(err)
					}
				} else {
					if _, err = runCoordinator(t, dir, scope, client, repo, raw, true); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

func TestLifecycleRecoveryRefusesUnsafeInputs(t *testing.T) {
	for _, mode := range []string{"healthy", "pin", "destination", "changed-lost", "older-backup", "selected-candidate", "history-tag", "symlink", "permissions", "corrupt-backup"} {
		t.Run(mode, func(t *testing.T) {
			dir, scope, raw, client, repo := coordinatorFixture(t)
			if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err != nil {
				t.Fatal(err)
			}
			backup := savedPublication(t, dir)
			pin := rv.Digest(backup)
			path := filepath.Join(dir, publicationJournalName)
			var candidate []byte
			if mode != "healthy" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			expected := "missing"
			switch mode {
			case "healthy":
				expected = pin
			case "pin":
				pin = strings.Repeat("0", 64)
			case "destination":
				scope.Repository = "other/repo"
			case "changed-lost":
				expected = strings.Repeat("0", 64)
			case "older-backup":
				next := successor(t, raw, repo)
				if err := client.Update(context.Background(), next, rv.Digest(next)); err != nil {
					t.Fatal(err)
				}
			case "selected-candidate":
				candidate = successor(t, raw, repo)
			case "history-tag":
				repo.tags["release-main-1"] = sha(1)
			case "symlink":
				if err := os.Symlink(filepath.Join(dir, "backup.json"), path); err != nil {
					t.Fatal(err)
				}
			case "permissions":
				if err := os.WriteFile(path, []byte("bad"), 0644); err != nil {
					t.Fatal(err)
				}
				expected = rv.Digest([]byte("bad"))
			case "corrupt-backup":
				backup = []byte("bad")
				pin = rv.Digest(backup)
			}
			before := client.status
			if err := recoverTest(t, dir, scope, client, repo, backup, pin, expected, candidate); err == nil {
				t.Fatal("unsafe restore accepted", mode)
			}
			if client.status != before || repo.ffCalls != 1 {
				t.Fatal("unsafe restore changed trust or GitHub")
			}
		})
	}
}

func TestLifecycleCommandsRejectOverrides(t *testing.T) {
	for _, tc := range []struct {
		mode string
		args []string
	}{{"verified-abandon", nil}, {"publication-recover", nil}, {"verified-plan", []string{"--backup", "bad"}}, {"publication-export", []string{"--candidate", "bad"}}} {
		if err := cmdPublication(context.Background(), append([]string{"--repo", testRepo, "--component", "cli"}, tc.args...), tc.mode); err == nil {
			t.Fatal("missing input or override accepted", tc.mode)
		}
	}
}

func TestLifecycleCapacityReservedBeforeSelection(t *testing.T) {
	dir, scope, raw, client, repo := coordinatorFixture(t)
	j, err := openPublicationJournal(dir, scope, client.status)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	var previous = "genesis"
	for i := uint64(1); i < maxPublicationHistory; i++ {
		digest := rv.Digest([]byte(fmt.Sprint(i)))
		j.state.History = append(j.state.History, publicationRecord{CandidateSHA256: digest, Sequence: i, Previous: previous, Plan: verifiedPlan{Repository: scope.Repository, Component: scope.Component, Branch: scope.Channel, Commit: sha(2), Tag: fmt.Sprintf("release-main-%d", i), ManifestSHA256: digest}, Assets: map[string]publicationAsset{"fixture": {SHA256: digest, Length: 1}}, ReleaseID: int64(i), ObservedAt: "2026-11-17T00:00:00Z"})
		previous = digest
	}
	var candidate gov.ClientCandidate
	_ = json.Unmarshal(raw, &candidate)
	m, _ := rv.ParseManifest(candidate.Manifest)
	m.Sequence = maxPublicationHistory
	m.Previous = previous
	candidate.Manifest, _ = rv.Canonical(m)
	raw, _ = rv.Canonical(candidate)
	record, err := publicationSelection(raw, rv.Digest(raw), scope)
	if err != nil {
		t.Fatal(err)
	}
	client.status = rv.Status{Sequence: m.Sequence, ManifestSHA256: rv.Digest(candidate.Manifest)}
	j.state.Pending = &publicationPending{Record: record, Candidate: raw, Phase: "prepared"}
	next := successor(t, raw, repo)
	c := publicationCoordinator{journal: j, client: client, repo: repo}
	if _, err = c.abandon(context.Background(), next, rv.Digest(next), rv.Digest(raw)); err == nil || !strings.Contains(err.Error(), "capacity") {
		t.Fatal("abandonment failed to reserve both history slots", err)
	}
	if client.updates != 0 || repo.ffCalls != 0 {
		t.Fatal("capacity failure advanced state")
	}
}

func TestLifecycleCrashHelper(t *testing.T) {
	dir := os.Getenv("LIFECYCLE_DIRECTORY")
	if dir == "" {
		return
	}
	read := func(name string, out any) {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(b, out); err != nil {
			t.Fatal(err)
		}
	}
	var scope publicationScope
	read("scope.json", &scope)
	var selected rv.Status
	read("selected.json", &selected)
	var bundle rv.Publication
	read("bundle.json", &bundle)
	raw, err := os.ReadFile(filepath.Join(dir, "candidate.json"))
	if err != nil {
		t.Fatal(err)
	}
	next, err := os.ReadFile(filepath.Join(dir, "successor.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, repo, _, _ := publicationFixture(t)
	repo.commit(3, []int{2}, nil)
	client := &coordinatorClient{status: selected, bundle: bundle}
	client.afterUpdate = func() { testDurableJSON(filepath.Join(dir, "selected.json"), client.status) }
	counts := map[string]int{}
	step := func(label string) {
		counts[label]++
		if os.Getenv("LIFECYCLE_CRASH") == label+":"+strconv.Itoa(counts[label]) {
			os.Exit(93)
		}
	}
	if os.Getenv("LIFECYCLE_MODE") == "restore" {
		backup, err := os.ReadFile(filepath.Join(dir, "backup.json"))
		if err != nil {
			t.Fatal(err)
		}
		j, err := lockPublicationJournal(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer j.close()
		j.step = step
		if err = recoverPublication(context.Background(), j, scope, selected, repo, backup, rv.Digest(backup), rv.Digest([]byte("broken")), nil, ""); err != nil {
			t.Fatal(err)
		}
	} else {
		j, err := openPublicationJournal(dir, scope, selected)
		if err != nil {
			t.Fatal(err)
		}
		defer j.close()
		j.step = step
		c := publicationCoordinator{journal: j, client: client, repo: repo}
		if os.Getenv("LIFECYCLE_MODE") == "cancel" {
			if _, err = c.cancelAbandonment(context.Background(), next, rv.Digest(next), rv.Digest(raw)); err != nil {
				t.Fatal(err)
			}
			if j.state.Replacement != nil || client.status.Sequence != 1 || repo.ffCalls != 0 {
				t.Fatal("incorrect recovered cancellation")
			}
			return
		}
		if _, err = c.abandon(context.Background(), next, rv.Digest(next), rv.Digest(raw)); err != nil {
			t.Fatal(err)
		}
		if len(j.state.History) != 1 || j.state.History[0].AbandonedFor == "" || j.state.Pending == nil || j.state.Replacement != nil || client.status.Sequence != 2 || repo.ffCalls != 0 {
			t.Fatal("incorrect recovered abandonment")
		}
	}
}

func TestLifecycleProcessDeath(t *testing.T) {
	for _, mode := range []string{"abandon", "cancel", "restore"} {
		points := []string{"recovery-evidence-durable:1", "recovery-complete-durable:1"}
		saves := 1
		if mode == "abandon" {
			points = []string{"abandonment-intent-durable:1", "before-abandonment-selection:1", "after-abandonment-selection:1", "abandonment-complete-durable:1"}
			saves = 3
		}
		if mode == "cancel" {
			points = []string{"abandonment-cancel-evidence-durable:1", "abandonment-cancel-complete-durable:1"}
		}
		for i := 1; i <= saves; i++ {
			for _, stage := range []string{"before-journal-rename", "after-journal-rename", "after-journal-sync"} {
				points = append(points, fmt.Sprintf("%s:%d", stage, i))
			}
		}
		for _, point := range points {
			t.Run(mode+"/"+point, func(t *testing.T) {
				dir, scope, raw, client, repo := coordinatorFixture(t)
				if _, err := runCoordinator(t, dir, scope, client, repo, raw, false); err != nil {
					t.Fatal(err)
				}
				next := successor(t, raw, repo)
				if mode == "cancel" {
					client.denied = true
					_, _ = abandonTest(t, dir, scope, client, repo, raw, next)
					client.denied = false
				}
				testDurableJSON(filepath.Join(dir, "scope.json"), scope)
				testDurableJSON(filepath.Join(dir, "selected.json"), client.status)
				testDurableJSON(filepath.Join(dir, "bundle.json"), client.bundle)
				for name, b := range map[string][]byte{"candidate.json": raw, "successor.json": next, "backup.json": savedPublication(t, dir)} {
					if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "restore" {
					if err := os.WriteFile(filepath.Join(dir, publicationJournalName), []byte("broken"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				invoke := func(crash string) ([]byte, error) {
					cmd := exec.Command(os.Args[0], "-test.run=^TestLifecycleCrashHelper$")
					cmd.Env = append(os.Environ(), "LIFECYCLE_DIRECTORY="+dir, "LIFECYCLE_MODE="+mode, "LIFECYCLE_CRASH="+crash)
					return cmd.CombinedOutput()
				}
				out, err := invoke(point)
				exit, ok := err.(*exec.ExitError)
				if !ok || exit.ExitCode() != 93 {
					t.Fatalf("crash not reached: %v %s", err, out)
				}
				for i := 0; i < 2; i++ {
					out, err = invoke("")
					if err != nil {
						t.Fatalf("restart failed: %v %s", err, out)
					}
				}
			})
		}
	}
}
