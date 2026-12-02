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

type coordinatorClient struct {
	status      rv.Status
	bundle      rv.Publication
	denied      bool
	updates     int
	afterUpdate func()
}

func (c *coordinatorClient) Status() (gov.ClientStatus, error) {
	return gov.ClientStatus{Store: c.status}, nil
}
func (c *coordinatorClient) Update(_ context.Context, raw []byte, pin string) error {
	if c.denied {
		return fmt.Errorf("authorization withdrawn")
	}
	var v gov.ClientCandidate
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	m, err := rv.ParseManifest(v.Manifest)
	if err != nil {
		return err
	}
	previous := c.status.ManifestSHA256
	if c.status.Sequence == 0 {
		previous = "genesis"
	}
	if rv.Digest(raw) != pin || m.Sequence != c.status.Sequence+1 || m.Previous != previous {
		return fmt.Errorf("invalid selection transition")
	}
	c.status = rv.Status{Sequence: m.Sequence, ManifestSHA256: rv.Digest(v.Manifest)}
	c.bundle.Manifest = v.Manifest
	c.updates++
	if c.afterUpdate != nil {
		c.afterUpdate()
	}
	return nil
}
func (c *coordinatorClient) Publication(_ context.Context, raw []byte, pin string) (rv.Publication, error) {
	if c.denied {
		return rv.Publication{}, fmt.Errorf("authorization withdrawn")
	}
	var v gov.ClientCandidate
	_ = json.Unmarshal(raw, &v)
	if rv.Digest(raw) != pin || rv.Digest(v.Manifest) != c.status.ManifestSHA256 {
		return rv.Publication{}, fmt.Errorf("wrong selected release")
	}
	b := c.bundle
	b.Manifest = v.Manifest
	return b, nil
}

func coordinatorFixture(t *testing.T) (string, publicationScope, []byte, *coordinatorClient, *fakeRepo) {
	t.Helper()
	_, repo, b, _ := publicationFixture(t)
	raw, err := rv.Canonical(gov.ClientCandidate{Schema: gov.ClientCandidateSchema, Manifest: b.Manifest, ProposalID: 1})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	scope := publicationScope{Bootstrap: strings.Repeat("b", 64), Deployment: "test", Chain: "localnet", Channel: "main", Repository: testRepo, Component: "cli", API: "fixture", Upload: "fixture"}
	return dir, scope, raw, &coordinatorClient{status: rv.Status{ManifestSHA256: "genesis"}, bundle: b}, repo
}

func runCoordinator(t *testing.T, dir string, scope publicationScope, client *coordinatorClient, repo Repo, raw []byte, apply bool) (verifiedPlan, error) {
	t.Helper()
	j, err := openPublicationJournal(dir, scope, client.status)
	if err != nil {
		return verifiedPlan{}, err
	}
	defer j.close()
	c := publicationCoordinator{journal: j, client: client, repo: repo}
	return c.run(context.Background(), raw, rv.Digest(raw), apply)
}

func successor(t *testing.T, raw []byte, repo *fakeRepo) []byte {
	t.Helper()
	var c gov.ClientCandidate
	_ = json.Unmarshal(raw, &c)
	m, err := rv.ParseManifest(c.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	m.Previous = rv.Digest(c.Manifest)
	m.Sequence++
	repo.commit(3, []int{2}, nil)
	m.Sources[0].Commit = sha(3)
	c.Manifest, _ = rv.Canonical(m)
	c.ProposalID++
	out, _ := rv.Canonical(c)
	return out
}

func TestCoordinatorSuccessorAndHistory(t *testing.T) {
	dir, scope, raw, client, repo := coordinatorFixture(t)
	if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err != nil {
		t.Fatal(err)
	}
	next := successor(t, raw, repo)
	if _, err := runCoordinator(t, dir, scope, client, repo, next, true); err != nil {
		t.Fatal(err)
	}
	if client.updates != 2 || repo.ffCalls != 2 || len(repo.releases) != 2 {
		t.Fatal("successor not published exactly once")
	}
	j, err := openPublicationJournal(dir, scope, client.status)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	if len(j.state.History) != 2 || j.state.Pending != nil || j.state.History[0].Plan.Tag != "release-main-1" || j.state.History[0].Writes != 6 {
		t.Fatalf("history lost: %+v", j.state)
	}
}

func TestCoordinatorPendingAndCompletionDoNotGrantAuthority(t *testing.T) {
	dir, scope, raw, client, repo := coordinatorFixture(t)
	if _, err := runCoordinator(t, dir, scope, client, repo, raw, false); err != nil {
		t.Fatal(err)
	}
	next := successor(t, raw, repo)
	if _, err := runCoordinator(t, dir, scope, client, repo, next, true); err == nil {
		t.Fatal("abandoned pending publication")
	}
	client.denied = true
	if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err == nil {
		t.Fatal("journal authorized mutation")
	}
	if repo.ffCalls != 0 || client.updates != 1 {
		t.Fatal("unexpected mutation")
	}
	client.denied = false
	if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err != nil {
		t.Fatal(err)
	}
	client.denied = true
	if _, err := runCoordinator(t, dir, scope, client, repo, next, true); err == nil {
		t.Fatal("history authorized successor")
	}
	if client.updates != 1 || repo.ffCalls != 1 {
		t.Fatal("unauthorized advance")
	}
}

func TestCoordinatorLostResponseRecoveredWithoutOldAuthority(t *testing.T) {
	dir, scope, raw, client, base := coordinatorFixture(t)
	repo := &publicationRaceRepo{fakeRepo: base, lostResponse: true}
	if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err == nil {
		t.Fatal("ignored unknown outcome")
	}
	next := successor(t, raw, base)
	if _, err := runCoordinator(t, dir, scope, client, repo, next, true); err == nil {
		t.Fatal("unknown outcome allowed rollover")
	}
	client.denied = true
	if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err != nil {
		t.Fatal("read-only reconciliation failed", err)
	}
	if repo.publishCalls != 1 || base.ffCalls != 1 {
		t.Fatal("recovery wrote remotely")
	}
	// Once durably complete, a normal retry still checks current authority.
	if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err == nil {
		t.Fatal("historical completion became current authorization")
	}
}

func TestCoordinatorRefusesChangedPreviousPublication(t *testing.T) {
	for _, mode := range []string{"tag", "branch", "bytes", "missing", "classification", "mutable", "id"} {
		t.Run(mode, func(t *testing.T) {
			dir, scope, raw, client, repo := coordinatorFixture(t)
			if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err != nil {
				t.Fatal(err)
			}
			next := successor(t, raw, repo)
			switch mode {
			case "tag":
				repo.tags["release-main-1"] = sha(1)
			case "branch":
				repo.branches["main"] = sha(1)
			case "bytes":
				repo.blobs[repo.releases[0].Assets[0].ID] = []byte("bad")
			case "missing":
				repo.releases = nil
			case "classification":
				repo.releases[0].Prerelease = true
			case "mutable":
				repo.releases[0].Immutable = false
			case "id":
				repo.releases[0].ID++
			}
			if _, err := runCoordinator(t, dir, scope, client, repo, next, true); err == nil {
				t.Fatal("accepted changed completion")
			}
			if client.updates != 1 || repo.ffCalls != 1 {
				t.Fatal("advanced before resolving old release")
			}
		})
	}
}

func TestPublicationJournalFailsClosed(t *testing.T) {
	for _, mode := range []string{"missing", "corrupt", "symlink", "permissions", "scope", "selected", "lock"} {
		t.Run(mode, func(t *testing.T) {
			dir, scope, raw, client, repo := coordinatorFixture(t)
			if _, err := runCoordinator(t, dir, scope, client, repo, raw, false); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, publicationJournalName)
			switch mode {
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "corrupt":
				if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(path, path+"-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path+"-original", path); err != nil {
					t.Fatal(err)
				}
			case "permissions":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "scope":
				scope.Repository = "other/repo"
			case "selected":
				client.status.ManifestSHA256 = strings.Repeat("e", 64)
			case "lock":
				j, err := openPublicationJournal(dir, scope, client.status)
				if err != nil {
					t.Fatal(err)
				}
				defer j.close()
			}
			j, err := openPublicationJournal(dir, scope, client.status)
			if err == nil {
				j.close()
				t.Fatal("accepted unsafe journal", mode)
			}
		})
	}
}

func TestCoordinatorPersistenceFailureStopsWrites(t *testing.T) {
	dir, scope, raw, client, repo := coordinatorFixture(t)
	if _, err := runCoordinator(t, dir, scope, client, repo, raw, false); err != nil {
		t.Fatal(err)
	}
	j, err := openPublicationJournal(dir, scope, client.status)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	// The next journal replacement is the first privileged write intent.
	j.step = func(s string) {
		if s == "before-journal-rename" {
			j.root.Close()
		}
	}
	c := publicationCoordinator{journal: j, client: client, repo: repo}
	if _, err = c.run(context.Background(), raw, rv.Digest(raw), true); err == nil {
		t.Fatal("ignored persistence error")
	}
	if !j.poisoned || repo.ffCalls != 0 {
		t.Fatal("continued after uncertain persistence")
	}
	if _, err = c.run(context.Background(), raw, rv.Digest(raw), true); err == nil {
		t.Fatal("reused poisoned handle")
	}
	j.close()
	if _, err := runCoordinator(t, dir, scope, client, repo, raw, true); err != nil {
		t.Fatal("reopen failed", err)
	}
}

// Each child starts fresh and exits without defers at the injected boundary.
// A disk-backed fake remote persists successful mutations independently of the
// journal, modelling a server surviving the publisher's abrupt process death.
type diskRemote struct {
	*fakeRepo
	dir    string
	step   func(string)
	writes int
}
type remoteSnapshot struct {
	Parents         map[string][]string
	Branches, Tags  map[string]string
	Releases        []Release
	Blobs           map[int64][]byte
	NextID          int64
	FFCalls, Writes int
}

func testDurableJSON(path string, value any) {
	b, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	f, err := os.OpenFile(path+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		panic(err)
	}
	if _, err = f.Write(b); err != nil {
		panic(err)
	}
	if err = f.Sync(); err != nil {
		panic(err)
	}
	if err = f.Close(); err != nil {
		panic(err)
	}
	if err = os.Rename(path+".tmp", path); err != nil {
		panic(err)
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		panic(err)
	}
	if err = d.Sync(); err != nil {
		panic(err)
	}
	d.Close()
}
func (d *diskRemote) save() {
	f := d.fakeRepo
	testDurableJSON(filepath.Join(d.dir, "remote.json"), remoteSnapshot{f.parents, f.branches, f.tags, f.releases, f.blobs, f.nextID, f.ffCalls, d.writes})
}
func (d *diskRemote) done(err error) error {
	if err == nil {
		d.writes++
		d.save()
		d.step("remote-write")
	}
	return err
}
func (d *diskRemote) FastForward(c context.Context, b, s string) error {
	return d.done(d.fakeRepo.FastForward(c, b, s))
}
func (d *diskRemote) CreateTag(c context.Context, t, s string) error {
	return d.done(d.fakeRepo.CreateTag(c, t, s))
}
func (d *diskRemote) CreateDraftRelease(c context.Context, t, s, n, b string, p bool) (Release, error) {
	r, e := d.fakeRepo.CreateDraftRelease(c, t, s, n, b, p)
	return r, d.done(e)
}
func (d *diskRemote) UploadAsset(c context.Context, id int64, n string, b []byte) (Asset, error) {
	a, e := d.fakeRepo.UploadAsset(c, id, n, b)
	return a, d.done(e)
}
func (d *diskRemote) PublishRelease(c context.Context, id int64) (Release, error) {
	r, e := d.fakeRepo.PublishRelease(c, id)
	return r, d.done(e)
}

func TestPublicationCrashHelper(t *testing.T) {
	dir := os.Getenv("PUBLICATION_TEST_DIRECTORY")
	if dir == "" {
		return
	}
	read := func(name string, out any) {
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		if e = json.Unmarshal(b, out); e != nil {
			t.Fatal(e)
		}
	}
	var scope publicationScope
	read("scope.json", &scope)
	raw, err := os.ReadFile(filepath.Join(dir, "candidate.json"))
	if err != nil {
		t.Fatal(err)
	}
	var b rv.Publication
	read("bundle.json", &b)
	var selected rv.Status
	read("selected.json", &selected)
	var remote remoteSnapshot
	read("remote.json", &remote)
	f := newFakeRepo()
	f.parents = remote.Parents
	f.branches = remote.Branches
	f.tags = remote.Tags
	f.releases = remote.Releases
	f.blobs = remote.Blobs
	f.nextID = remote.NextID
	f.ffCalls = remote.FFCalls
	counts := map[string]int{}
	step := func(label string) {
		counts[label]++
		if os.Getenv("PUBLICATION_TEST_CRASH") == label+":"+strconv.Itoa(counts[label]) {
			os.Exit(91)
		}
	}
	d := &diskRemote{f, dir, step, remote.Writes}
	client := &coordinatorClient{status: selected, bundle: b}
	client.afterUpdate = func() { testDurableJSON(filepath.Join(dir, "selected.json"), client.status) }
	j, err := openPublicationJournal(dir, scope, client.status)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	j.step = step
	c := publicationCoordinator{journal: j, client: client, repo: d}
	if _, err = c.run(context.Background(), raw, rv.Digest(raw), true); err != nil {
		t.Fatal(err)
	}
	if len(j.state.History) != 1 || j.state.Pending != nil || d.writes != 6 || d.ffCalls != 1 || len(f.releases) != 1 || !f.releases[0].Immutable {
		t.Fatalf("recovery duplicated or lost work: writes=%d state=%+v", d.writes, j.state)
	}
}

func TestCoordinatorAbruptProcessCrashRecovery(t *testing.T) {
	points := []string{"intent-durable:1", "before-selection:1", "after-selection:1", "ready-durable:1", "before-completion:1", "completion-durable:1"}
	for i := 1; i <= 9; i++ {
		for _, stage := range []string{"before-journal-rename", "after-journal-rename", "after-journal-sync"} {
			points = append(points, fmt.Sprintf("%s:%d", stage, i))
		}
	}
	for i := 1; i <= 6; i++ {
		points = append(points, fmt.Sprintf("write-intent-durable:%d", i), fmt.Sprintf("remote-write:%d", i))
	}
	for _, point := range points {
		t.Run(point, func(t *testing.T) {
			dir, scope, raw, client, f := coordinatorFixture(t)
			testDurableJSON(filepath.Join(dir, "scope.json"), scope)
			testDurableJSON(filepath.Join(dir, "bundle.json"), client.bundle)
			testDurableJSON(filepath.Join(dir, "selected.json"), client.status)
			if err := os.WriteFile(filepath.Join(dir, "candidate.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			d := diskRemote{fakeRepo: f, dir: dir}
			d.save()
			invoke := func(crash string) ([]byte, error) {
				cmd := exec.Command(os.Args[0], "-test.run=^TestPublicationCrashHelper$")
				cmd.Env = append(os.Environ(), "PUBLICATION_TEST_DIRECTORY="+dir, "PUBLICATION_TEST_CRASH="+crash)
				return cmd.CombinedOutput()
			}
			out, err := invoke(point)
			exit, ok := err.(*exec.ExitError)
			if !ok || exit.ExitCode() != 91 {
				t.Fatalf("crash point not reached: %v %s", err, out)
			}
			out, err = invoke("")
			if err != nil {
				t.Fatalf("restart failed: %v %s", err, out)
			}
			out, err = invoke("")
			if err != nil {
				t.Fatalf("completed retry failed: %v %s", err, out)
			}
		})
	}
}
