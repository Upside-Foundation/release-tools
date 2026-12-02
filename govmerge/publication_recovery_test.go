package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	gov "github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

func recutCandidate(t *testing.T, raw []byte, commit string) []byte {
	t.Helper()
	var candidate gov.ClientCandidate
	if err := json.Unmarshal(raw, &candidate); err != nil {
		t.Fatal(err)
	}
	m, err := rv.ParseManifest(candidate.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	m.Sources[0].Commit = commit
	candidate.Manifest, err = rv.Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	candidate.ProposalID++
	out, err := rv.Canonical(candidate)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func TestRecoveryReplacesOnlyUnselectedPreparedCandidate(t *testing.T) {
	for _, prior := range []bool{false, true} {
		for _, apply := range []bool{false, true} {
			t.Run(fmt.Sprintf("history=%v/apply=%v", prior, apply), func(t *testing.T) {
				dir, scope, raw, client, repo := coordinatorFixture(t)
				if prior {
					if _, e := runCoordinator(t, dir, scope, client, repo, raw, true); e != nil {
						t.Fatal(e)
					}
					raw = successor(t, raw, repo)
				}
				before := client.status
				beforeWrites := repo.ffCalls
				client.denied = true
				if _, e := runCoordinator(t, dir, scope, client, repo, raw, apply); e == nil {
					t.Fatal("unapproved candidate accepted")
				}
				if client.status != before || repo.ffCalls != beforeWrites {
					t.Fatal("rejected candidate selected or wrote")
				}
				repo.commit(4, []int{2}, nil)
				replacement := recutCandidate(t, raw, sha(4))
				client.denied = false
				if _, e := runCoordinator(t, dir, scope, client, repo, replacement, true); e != nil {
					t.Fatal("valid replacement blocked by rejected intent", e)
				}
				j, e := openPublicationJournal(dir, scope, client.status)
				if e != nil {
					t.Fatal(e)
				}
				defer j.close()
				last := j.state.History[len(j.state.History)-1]
				if j.state.Pending != nil || last.CandidateSHA256 != rv.Digest(replacement) || last.Plan.Commit != sha(4) || repo.tags[last.Plan.Tag] != sha(4) {
					t.Fatal("replacement identity lost")
				}
			})
		}
	}
}
func TestRecoveryCannotReplaceCandidateAfterSelection(t *testing.T) {
	for _, ready := range []bool{false, true} {
		t.Run(fmt.Sprintf("ready=%v", ready), func(t *testing.T) {
			dir, scope, raw, client, repo := coordinatorFixture(t)
			if !ready {
				client.afterUpdate = func() { client.denied = true }
			}
			_, err := runCoordinator(t, dir, scope, client, repo, raw, false)
			if ready && err != nil {
				t.Fatal(err)
			}
			if !ready && err == nil {
				t.Fatal("expected failure after selection")
			}
			repo.commit(3, []int{2}, nil)
			replacement := recutCandidate(t, raw, sha(3))
			client.denied = false
			if _, err = runCoordinator(t, dir, scope, client, repo, replacement, true); err == nil {
				t.Fatal("replaced a selected candidate")
			}
			if client.updates != 1 || repo.ffCalls != 0 {
				t.Fatal("replacement mutated selected/remote state")
			}
		})
	}
}
func TestRecoveryReplacementMustUseSameSlot(t *testing.T) {
	dir, scope, raw, client, repo := coordinatorFixture(t)
	client.denied = true
	if _, e := runCoordinator(t, dir, scope, client, repo, raw, false); e == nil {
		t.Fatal("expected denial")
	}
	next := successor(t, raw, repo)
	client.denied = false
	if _, e := runCoordinator(t, dir, scope, client, repo, next, true); e == nil {
		t.Fatal("replacement skipped a sequence")
	}
	j, e := openPublicationJournal(dir, scope, client.status)
	if e != nil {
		t.Fatal(e)
	}
	defer j.close()
	if j.state.Pending.Record.CandidateSHA256 != rv.Digest(raw) || client.updates != 0 || repo.ffCalls != 0 {
		t.Fatal("invalid replacement changed pending identity")
	}
}

// This fixture persists the starter left by an accepted-but-failed upload. A
// fresh relay invocation sees it exactly as a subsequent GitHub GET would.
type interruptedUploadRepo struct {
	*fakeRepo
	interrupt                bool
	deleteCalls, uploadCalls int
	loseDelete               bool
}

func (r *interruptedUploadRepo) UploadAsset(ctx context.Context, id int64, name string, b []byte) (Asset, error) {
	r.uploadCalls++
	if r.interrupt {
		r.interrupt = false
		r.nextID++
		a := Asset{ID: r.nextID, Name: name, State: "starter"}
		rel := r.rel(id)
		rel.Assets = append(rel.Assets, a)
		return Asset{}, fmt.Errorf("502: interrupted upload")
	}
	return r.fakeRepo.UploadAsset(ctx, id, name, b)
}
func (r *interruptedUploadRepo) DeleteAsset(_ context.Context, id int64) error {
	r.deleteCalls++
	for i := range r.releases {
		for j, a := range r.releases[i].Assets {
			if a.ID == id {
				r.releases[i].Assets = append(r.releases[i].Assets[:j], r.releases[i].Assets[j+1:]...)
				delete(r.blobs, id)
				if r.loseDelete {
					r.loseDelete = false
					return fmt.Errorf("delete response lost")
				}
				return nil
			}
		}
	}
	return errNotFound
}
func TestRecoveryInterruptedUploadAndLostDeleteResponse(t *testing.T) {
	for _, lostDelete := range []bool{false, true} {
		t.Run(fmt.Sprint(lostDelete), func(t *testing.T) {
			dir, scope, raw, client, base := coordinatorFixture(t)
			repo := &interruptedUploadRepo{fakeRepo: base, interrupt: true, loseDelete: lostDelete}
			if _, e := runCoordinator(t, dir, scope, client, repo, raw, true); e == nil {
				t.Fatal("expected failed upload")
			}
			if len(repo.releases) != 1 || !repo.releases[0].Draft || len(repo.releases[0].Assets) != 1 || repo.releases[0].Assets[0].State != "starter" {
				t.Fatal("fixture did not retain incomplete upload")
			}
			if lostDelete {
				if _, e := runCoordinator(t, dir, scope, client, repo, raw, true); e == nil {
					t.Fatal("lost delete response reported completion")
				}
			}
			if _, e := runCoordinator(t, dir, scope, client, repo, raw, true); e != nil {
				t.Fatal("could not recover incomplete upload", e)
			}
			if repo.deleteCalls != 1 || repo.uploadCalls != 3 || repo.ffCalls != 1 || len(repo.releases) != 1 || repo.releases[0].Draft || !repo.releases[0].Immutable {
				t.Fatalf("wrong recovery effects: delete=%d upload=%d", repo.deleteCalls, repo.uploadCalls)
			}
			if _, e := runCoordinator(t, dir, scope, client, repo, raw, true); e != nil {
				t.Fatal(e)
			}
			if repo.deleteCalls != 1 || repo.uploadCalls != 3 {
				t.Fatal("completed retry mutated assets")
			}
		})
	}
}
func TestRecoveryCleanupRequiresFreshAuthority(t *testing.T) {
	r, base, b, calls := publicationFixture(t)
	repo := &interruptedUploadRepo{fakeRepo: base, interrupt: true}
	r.repo = repo
	if _, e := r.apply(context.Background()); e == nil {
		t.Fatal("expected interrupted upload")
	}
	*calls = 0
	r.authorize = func(context.Context) (rv.Publication, error) {
		*calls++
		if *calls >= 2 {
			return rv.Publication{}, fmt.Errorf("governance no longer authorizes cleanup")
		}
		return b, nil
	}
	if _, e := r.apply(context.Background()); e == nil {
		t.Fatal("cleanup reused planning authorization")
	}
	if repo.deleteCalls != 0 || repo.uploadCalls != 1 {
		t.Fatal("mutated assets after authority was revoked")
	}
}

func TestRecoveryRefusesUnsafeStarterCleanup(t *testing.T) {
	for _, mode := range []string{"uploaded-mismatch", "unknown-name", "duplicate-name", "duplicate-id", "nonempty", "has-digest", "public", "immutable-draft", "other-target", "other-channel", "other-tag", "missing-id", "becomes-uploaded", "tag-changes"} {
		t.Run(mode, func(t *testing.T) {
			r, base, b, calls := publicationFixture(t)
			repo := &interruptedUploadRepo{fakeRepo: base, interrupt: true}
			r.repo = repo
			if _, e := r.apply(context.Background()); e == nil {
				t.Fatal("expected interrupted upload")
			}
			rel := &repo.releases[0]
			a := &rel.Assets[0]
			switch mode {
			case "uploaded-mismatch":
				a.State = "uploaded"
				a.Digest = "sha256:" + rv.Digest([]byte("wrong"))
				repo.blobs[a.ID] = []byte("wrong")
			case "unknown-name":
				a.Name = "not-in-approved-candidate"
			case "duplicate-name":
				copy := *a
				copy.ID++
				rel.Assets = append(rel.Assets, copy)
			case "duplicate-id":
				copy := *a
				copy.Name = "upside-linux-arm64"
				rel.Assets = append(rel.Assets, copy)
			case "nonempty":
				a.Size = 1
			case "has-digest":
				a.Digest = "sha256:" + rv.Digest(nil)
			case "public":
				rel.Draft = false
				rel.Immutable = true
			case "immutable-draft":
				rel.Immutable = true
			case "other-target":
				rel.TargetCommitish = sha(1)
			case "other-channel":
				rel.Prerelease = true
			case "other-tag":
				repo.tags["release-main-1"] = sha(1)
			case "missing-id":
				a.ID = 0
			case "becomes-uploaded", "tag-changes":
				*calls = 0
				r.authorize = func(context.Context) (rv.Publication, error) {
					*calls++
					if *calls == 2 {
						if mode == "tag-changes" {
							repo.tags["release-main-1"] = sha(1)
						} else {
							a.State = "uploaded"
							a.Digest = "sha256:" + rv.Digest(b.Manifest)
							repo.blobs[a.ID] = b.Manifest
						}
					}
					return b, nil
				}
			}
			if _, e := r.apply(context.Background()); e == nil {
				t.Fatal("unsafe cleanup accepted", mode)
			}
			if repo.deleteCalls != 0 || repo.uploadCalls != 1 {
				t.Fatal("unsafe asset was deleted or replaced", mode)
			}
		})
	}
}

func TestRecoveryPreservesCompletedUpload(t *testing.T) {
	r, base, b, _ := publicationFixture(t)
	repo := &interruptedUploadRepo{fakeRepo: base, interrupt: true}
	r.repo = repo
	if _, e := r.apply(context.Background()); e == nil {
		t.Fatal("expected interruption")
	}
	a := &repo.releases[0].Assets[0]
	id := a.ID
	a.State = "uploaded"
	a.Digest = "sha256:" + rv.Digest(b.Manifest)
	a.Size = int64(len(b.Manifest))
	repo.blobs[id] = b.Manifest
	if _, e := r.apply(context.Background()); e != nil {
		t.Fatal(e)
	}
	if repo.deleteCalls != 0 || repo.uploadCalls != 2 || repo.releases[0].Assets[0].ID != id {
		t.Fatal("replaced an already completed upload")
	}
}

func TestRecoveryGitHubDeleteAssetRoute(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "DELETE" || r.URL.Path != "/repos/foundation/repo/releases/assets/17" {
			t.Error("wrong cleanup request", r.Method, r.URL.Path)
			http.Error(w, "wrong route", 400)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	g := &GitHub{API: server.URL, Repo: "foundation/repo", HTTP: server.Client()}
	if e := g.DeleteAsset(context.Background(), 17); e != nil {
		t.Fatal(e)
	}
	if e := g.DeleteAsset(context.Background(), 0); e == nil {
		t.Fatal("invalid ID accepted")
	}
	if calls != 1 {
		t.Fatal("unexpected delete calls", calls)
	}
}

func TestRecoveryCompletedReleaseAllowsDescendantHead(t *testing.T) {
	r, repo, _, _ := publicationFixture(t)
	if _, e := r.apply(context.Background()); e != nil {
		t.Fatal(e)
	}
	repo.commit(3, []int{2}, nil)
	repo.branches["main"] = sha(3)
	plan, e := r.apply(context.Background())
	if e != nil {
		t.Fatal("completed release blocked by descendant head", e)
	}
	if plan.NeedMerge || plan.NeedRelease || repo.ffCalls != 1 || repo.branches["main"] != sha(3) || repo.tags["release-main-1"] != sha(2) {
		t.Fatal("retry rewound branch or changed release identity")
	}
}

func TestRecoveryBranchCanAdvanceDuringPublication(t *testing.T) {
	for _, channel := range []string{"dev", "testnet", "main"} {
		for _, when := range []string{"before", "during", "read-back"} {
			t.Run(channel+"/"+when, func(t *testing.T) {
				r, base, b, _ := publicationFixture(t)
				m, e := rv.ParseManifest(b.Manifest)
				if e != nil {
					t.Fatal(e)
				}
				m.Channel = channel
				b.Manifest, e = rv.Canonical(m)
				if e != nil {
					t.Fatal(e)
				}
				r.authorize = func(context.Context) (rv.Publication, error) { return b, nil }
				base.branches[channel] = sha(1)
				base.commit(3, []int{2}, nil)
				repo := &publicationRaceRepo{fakeRepo: base}
				advance := func(f *fakeRepo) { f.branches[channel] = sha(3) }
				switch when {
				case "before":
					advance(base)
				case "during":
					repo.afterPublish = advance
				case "read-back":
					repo.afterDownload = advance
				}
				r.repo = repo
				if _, e := r.apply(context.Background()); e != nil {
					t.Fatal("descendant advancement blocked publication", e)
				}
				if repo.branches[channel] != sha(3) || repo.tags["release-"+channel+"-1"] != sha(2) || len(repo.releases) != 1 || !repo.releases[0].Immutable {
					t.Fatal("advanced branch or approved tag changed")
				}
				if when == "before" && repo.ffCalls != 0 {
					t.Fatal("attempted branch rewind")
				}
			})
		}
	}
}

func TestRecoveryRejectsDivergentCompletion(t *testing.T) {
	dir, scope, raw, client, base := coordinatorFixture(t)
	base.commit(3, []int{1}, nil)
	repo := &publicationRaceRepo{fakeRepo: base, lostResponse: true, afterPublish: func(f *fakeRepo) { f.branches["main"] = sha(3) }}
	if _, e := runCoordinator(t, dir, scope, client, repo, raw, true); e == nil {
		t.Fatal("expected lost response")
	}
	if _, e := runCoordinator(t, dir, scope, client, repo, raw, true); e == nil {
		t.Fatal("accepted branch without approved commit")
	}
	j, e := openPublicationJournal(dir, scope, client.status)
	if e != nil {
		t.Fatal(e)
	}
	defer j.close()
	if j.state.Pending == nil || len(j.state.History) != 0 || repo.ffCalls != 1 || repo.publishCalls != 1 {
		t.Fatal("divergence completed or mutated publication")
	}
}
func TestRecoveryLostPublicationCompletesAfterHeadAdvances(t *testing.T) {
	dir, scope, raw, client, base := coordinatorFixture(t)
	base.commit(3, []int{2}, nil)
	repo := &publicationRaceRepo{fakeRepo: base, lostResponse: true, afterPublish: func(f *fakeRepo) { f.branches["main"] = sha(3) }}
	if _, e := runCoordinator(t, dir, scope, client, repo, raw, true); e == nil {
		t.Fatal("expected lost publication response")
	}
	client.denied = true
	if _, e := runCoordinator(t, dir, scope, client, repo, raw, true); e != nil {
		t.Fatal("read-only completion failed after advancement", e)
	}
	if repo.publishCalls != 1 || repo.ffCalls != 1 || repo.branches["main"] != sha(3) {
		t.Fatal("completion rewrote remote state")
	}
	client.denied = false
	next := successor(t, raw, base)
	base.commit(4, []int{3}, nil)
	next = recutCandidate(t, next, sha(4))
	repo.lostResponse = false
	repo.afterPublish = nil
	if _, e := runCoordinator(t, dir, scope, client, repo, next, true); e != nil {
		t.Fatal("advanced predecessor blocked valid successor", e)
	}
	if base.tags["release-main-1"] != sha(2) || base.tags["release-main-2"] != sha(4) || base.branches["main"] != sha(4) {
		t.Fatal("wrong successor identities")
	}
}

// Replacement uses one atomic journal save. A killed process must leave either
// the old rejected intent or the new intent, both safely recoverable.
func TestRecoveryReplacementCrashHelper(t *testing.T) {
	dir := os.Getenv("REPLACEMENT_TEST_DIRECTORY")
	if dir == "" {
		return
	}
	_, scope, _, client, repo := coordinatorFixture(t)
	raw, e := os.ReadFile(filepath.Join(dir, "replacement.json"))
	if e != nil {
		t.Fatal(e)
	}
	repo.commit(3, []int{2}, nil)
	j, e := openPublicationJournal(dir, scope, client.status)
	if e != nil {
		t.Fatal(e)
	}
	defer j.close()
	j.step = func(label string) {
		if label == os.Getenv("REPLACEMENT_TEST_POINT") {
			os.Exit(92)
		}
	}
	c := publicationCoordinator{journal: j, client: client, repo: repo}
	if _, e = c.run(context.Background(), raw, rv.Digest(raw), false); e != nil {
		t.Fatal(e)
	}
	t.Fatal("replacement crash point not reached")
}
func TestRecoveryReplacementProcessDeath(t *testing.T) {
	for _, point := range []string{"before-journal-rename", "after-journal-rename", "after-journal-sync"} {
		t.Run(point, func(t *testing.T) {
			dir, scope, raw, client, repo := coordinatorFixture(t)
			client.denied = true
			if _, e := runCoordinator(t, dir, scope, client, repo, raw, false); e == nil {
				t.Fatal("expected denial")
			}
			client.denied = false
			repo.commit(3, []int{2}, nil)
			replacement := recutCandidate(t, raw, sha(3))
			if e := os.WriteFile(filepath.Join(dir, "replacement.json"), replacement, 0600); e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestRecoveryReplacementCrashHelper$")
			cmd.Env = append(os.Environ(), "REPLACEMENT_TEST_DIRECTORY="+dir, "REPLACEMENT_TEST_POINT="+point)
			out, e := cmd.CombinedOutput()
			exit, ok := e.(*exec.ExitError)
			if !ok || exit.ExitCode() != 92 {
				t.Fatalf("crash not reached: %v %s", e, out)
			}
			if _, e = runCoordinator(t, dir, scope, client, repo, replacement, true); e != nil {
				t.Fatal("replacement could not resume", e)
			}
		})
	}
}
