package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testRepo = "Upside-Foundation/upside-network"

// fakeRepo is an in-memory repository: a commit graph, files per commit,
// refs, and releases.
type fakeRepo struct {
	parents  map[string][]string
	files    map[string]map[string]string
	branches map[string]string
	tags     map[string]string
	releases []Release
	blobs    map[int64][]byte
	nextID   int64
	ffCalls  int
	// fileErr, if set, is returned by FileAt, to simulate a GitHub outage.
	fileErr error
	// beforeGet runs before GetRelease, to simulate someone editing a draft.
	beforeGet func(*fakeRepo)
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{
		parents: map[string][]string{}, files: map[string]map[string]string{},
		branches: map[string]string{}, tags: map[string]string{}, blobs: map[int64][]byte{},
	}
}

func sha(n int) string { return fmt.Sprintf("%040x", n) }

func (f *fakeRepo) commit(id int, parents []int, files map[string]string) string {
	c := sha(id)
	for _, p := range parents {
		f.parents[c] = append(f.parents[c], sha(p))
	}
	if f.parents[c] == nil {
		f.parents[c] = []string{}
	}
	f.files[c] = files
	return c
}

func (f *fakeRepo) ancestor(a, b string) bool { // a is an ancestor of b, or equal
	if a == b {
		return true
	}
	for _, p := range f.parents[b] {
		if f.ancestor(a, p) {
			return true
		}
	}
	return false
}

func (f *fakeRepo) RefCommit(_ context.Context, ref string) (string, error) {
	if b, ok := strings.CutPrefix(ref, "heads/"); ok {
		if c, ok := f.branches[b]; ok {
			return c, nil
		}
	}
	if t, ok := strings.CutPrefix(ref, "tags/"); ok {
		if c, ok := f.tags[t]; ok {
			return c, nil
		}
	}
	return "", errNotFound
}

func (f *fakeRepo) Compare(_ context.Context, base, head string) (string, error) {
	if _, ok := f.parents[head]; !ok {
		return "", errNotFound
	}
	switch {
	case base == head:
		return "identical", nil
	case f.ancestor(base, head):
		return "ahead", nil
	case f.ancestor(head, base):
		return "behind", nil
	}
	return "diverged", nil
}

func (f *fakeRepo) FileAt(_ context.Context, path, commit string) ([]byte, error) {
	if f.fileErr != nil {
		return nil, f.fileErr
	}
	if s, ok := f.files[commit][path]; ok {
		return []byte(s), nil
	}
	return nil, errNotFound
}

func (f *fakeRepo) FastForward(_ context.Context, branch, commit string) error {
	f.ffCalls++
	if !f.ancestor(f.branches[branch], commit) {
		return fmt.Errorf("not a fast-forward")
	}
	f.branches[branch] = commit
	return nil
}

func (f *fakeRepo) Releases(context.Context) ([]Release, error) { return f.releases, nil }

func (f *fakeRepo) Tags(context.Context) (map[string]string, error) { return f.tags, nil }

func (f *fakeRepo) CreateDraftRelease(_ context.Context, tag, commit, _, _ string, prerelease bool) (Release, error) {
	f.nextID++
	r := Release{ID: f.nextID, TagName: tag, TargetCommitish: commit, Draft: true, Prerelease: prerelease}
	f.releases = append(f.releases, r)
	return r, nil
}

func (f *fakeRepo) rel(id int64) *Release {
	for i := range f.releases {
		if f.releases[i].ID == id {
			return &f.releases[i]
		}
	}
	return nil
}

func (f *fakeRepo) UploadAsset(_ context.Context, id int64, name string, data []byte) (Asset, error) {
	f.nextID++
	a := Asset{ID: f.nextID, Name: name, Digest: "sha256:" + sha256Hex(data), State: "uploaded"}
	f.blobs[a.ID] = data
	r := f.rel(id)
	r.Assets = append(r.Assets, a)
	return a, nil
}

func (f *fakeRepo) PublishRelease(_ context.Context, id int64) (Release, error) {
	r := f.rel(id)
	r.Draft, r.Immutable = false, true
	f.tags[r.TagName] = r.TargetCommitish
	return *r, nil
}

func (f *fakeRepo) DeleteRelease(_ context.Context, id int64) error {
	for i := range f.releases {
		if f.releases[i].ID == id {
			f.releases = append(f.releases[:i], f.releases[i+1:]...)
			return nil
		}
	}
	return errNotFound
}

func (f *fakeRepo) DeleteAsset(_ context.Context, id int64) error {
	for i := range f.releases {
		for j, a := range f.releases[i].Assets {
			if a.ID == id {
				f.releases[i].Assets = append(f.releases[i].Assets[:j], f.releases[i].Assets[j+1:]...)
				delete(f.blobs, id)
				return nil
			}
		}
	}
	return errNotFound
}

func (f *fakeRepo) DownloadAsset(_ context.Context, id int64) ([]byte, error) {
	if b, ok := f.blobs[id]; ok {
		return b, nil
	}
	return nil, errNotFound
}

func (f *fakeRepo) CreateTag(_ context.Context, tag, commit string) error {
	if _, ok := f.tags[tag]; ok {
		return fmt.Errorf("tag exists")
	}
	f.tags[tag] = commit
	return nil
}

func (f *fakeRepo) GetRelease(_ context.Context, id int64) (Release, error) {
	if f.beforeGet != nil {
		f.beforeGet(f)
	}
	if r := f.rel(id); r != nil {
		return *r, nil
	}
	return Release{}, errNotFound
}

type fakeChain []Proposal

func (c *fakeChain) PassedProposals(context.Context) ([]Proposal, error) { return *c, nil }

var now = time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)

func mergeProposal(t *testing.T, id uint64, commit, sums string, msgs ...string) Proposal {
	t.Helper()
	md, err := (&Merge{V: 1, Repo: testRepo, Commit: commit, Sums: sums}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	p := Proposal{ID: id, Status: statusPassed, Title: fmt.Sprintf("merge %d", id), Metadata: md, VotingEndTime: now.Add(-time.Hour)}
	for _, m := range msgs {
		p.Messages = append(p.Messages, json.RawMessage(m))
	}
	return p
}

// setup: 1 <- 2 <- 3 on the development line, 4 branches off 1.
// main is at 1, the bootstrap commit.
func setup(t *testing.T) (*fakeRepo, *fakeChain, *Relay) {
	repo := newFakeRepo()
	repo.commit(1, nil, nil)
	repo.commit(2, []int{1}, nil)
	repo.commit(3, []int{2}, map[string]string{ReleaseVersionFile: "v2.0.0\n"})
	repo.commit(4, []int{1}, nil)
	repo.branches["main"] = sha(1)
	chain := &fakeChain{}
	r := &Relay{Chain: chain, Repo: repo, Cfg: Config{Repo: testRepo, Branch: "main", MaxAge: 30 * 24 * time.Hour, Now: func() time.Time { return now }}}
	return repo, chain, r
}

// artifacts writes a fake release build and returns its directory and the
// hash of its SHA256SUMS.
func artifacts(t *testing.T, content string) (string, Sums) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "upsided-v2.0.0-linux-amd64"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	// Files build-release.sh leaves that must not be part of the release.
	os.WriteFile(filepath.Join(dir, "upsided-v2.0.0-linux-amd64.sha256"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(dir, "src-abc.tar"), []byte("x"), 0o644)
	sums, err := BuildSums(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir, sums
}

func mustNoViolations(t *testing.T, r *Relay) {
	t.Helper()
	probs, err := r.Monitor(context.Background(), sha(1))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range probs {
		if p.Violation {
			t.Fatalf("unexpected violation: %s", p)
		}
	}
}

func TestNothingToDo(t *testing.T) {
	_, _, r := setup(t)
	act, probs, err := r.Next(context.Background())
	if err != nil || act != nil || len(probs) != 0 {
		t.Fatalf("got %v %v %v", act, probs, err)
	}
	mustNoViolations(t, r)
}

func TestMergeWithoutRelease(t *testing.T) {
	repo, chain, r := setup(t)
	*chain = append(*chain, mergeProposal(t, 7, sha(2), ""))
	act, _, err := r.Next(context.Background())
	if err != nil || act == nil || !act.NeedMerge || act.NeedRelease || act.Commit != sha(2) {
		t.Fatalf("got %+v %v", act, err)
	}
	if _, err := r.Apply(context.Background(), 7, ""); err != nil {
		t.Fatal(err)
	}
	if repo.branches["main"] != sha(2) {
		t.Fatalf("main at %s", repo.branches["main"])
	}
	if act, _, _ := r.Next(context.Background()); act != nil {
		t.Fatalf("still has action %+v", act)
	}
	mustNoViolations(t, r)
}

func TestOtherRepoAndNonMergeProposalsIgnored(t *testing.T) {
	_, chain, r := setup(t)
	other, _ := (&Merge{V: 1, Repo: "someone/else", Commit: sha(2)}).Encode()
	*chain = append(*chain,
		Proposal{ID: 1, Status: statusPassed, Metadata: other, VotingEndTime: now},
		Proposal{ID: 2, Status: statusPassed, Metadata: "", VotingEndTime: now},
		Proposal{ID: 3, Status: statusPassed, Metadata: "ipfs://whatever", VotingEndTime: now})
	act, probs, err := r.Next(context.Background())
	if err != nil || act != nil || len(probs) != 0 {
		t.Fatalf("got %v %v %v", act, probs, err)
	}
}

func TestMalformedMergeMetadataIsReported(t *testing.T) {
	_, chain, r := setup(t)
	*chain = append(*chain, Proposal{ID: 9, Status: statusPassed, VotingEndTime: now,
		Metadata: "upside-merge/1 " + testRepo + " abc"})
	act, probs, err := r.Next(context.Background())
	if err != nil || act != nil || len(probs) != 1 || probs[0].Proposal != 9 {
		t.Fatalf("got %v %v %v", act, probs, err)
	}
}

func TestDivergedCommitIsRefused(t *testing.T) {
	repo, chain, r := setup(t)
	*chain = append(*chain, mergeProposal(t, 7, sha(2), ""), mergeProposal(t, 8, sha(4), ""))
	if _, err := r.Apply(context.Background(), 7, ""); err != nil {
		t.Fatal(err)
	}
	act, probs, err := r.Next(context.Background())
	if err != nil || act != nil || len(probs) != 1 || !strings.Contains(probs[0].Message, "diverged") {
		t.Fatalf("got %v %v %v", act, probs, err)
	}
	if _, err := r.Apply(context.Background(), 8, ""); err == nil {
		t.Fatal("applied a diverged commit")
	}
	if repo.branches["main"] != sha(2) {
		t.Fatal("main moved")
	}
}

func TestExpiredApprovalIsRefused(t *testing.T) {
	repo, chain, r := setup(t)
	p := mergeProposal(t, 7, sha(2), "")
	p.VotingEndTime = now.Add(-31 * 24 * time.Hour)
	*chain = append(*chain, p)
	if act, probs, _ := r.Next(context.Background()); act != nil || len(probs) != 1 {
		t.Fatalf("got %v %v", act, probs)
	}
	if _, err := r.Apply(context.Background(), 7, ""); err == nil || repo.ffCalls != 0 {
		t.Fatal("applied an expired approval")
	}
}

func TestUnknownCommitIsReported(t *testing.T) {
	_, chain, r := setup(t)
	*chain = append(*chain, mergeProposal(t, 7, sha(99), ""))
	if act, probs, _ := r.Next(context.Background()); act != nil || len(probs) != 1 {
		t.Fatalf("got %v %v", act, probs)
	}
}

func TestProposalsApplyInOrder(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 8, sha(3), sums.Digest()), mergeProposal(t, 7, sha(2), ""))
	act, _, _ := r.Next(context.Background())
	if act.Proposal != 7 {
		t.Fatalf("next is %d, want 7", act.Proposal)
	}
	if _, err := r.Apply(context.Background(), 8, dir); err == nil {
		t.Fatal("applied out of order")
	}
	if _, err := r.Apply(context.Background(), 7, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Apply(context.Background(), 8, dir); err != nil {
		t.Fatal(err)
	}
	if repo.branches["main"] != sha(3) {
		t.Fatal("main not at 3")
	}
}

func TestReleaseIsPublishedWithVotedFiles(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()))
	act, _, _ := r.Next(context.Background())
	if !act.NeedMerge || !act.NeedRelease || act.Version != "v2.0.0" {
		t.Fatalf("got %+v", act)
	}
	if _, err := r.Apply(context.Background(), 7, dir); err != nil {
		t.Fatal(err)
	}
	if repo.branches["main"] != sha(3) || repo.tags["v2.0.0"] != sha(3) {
		t.Fatal("main or tag not at 3")
	}
	rel := repo.releases[0]
	if rel.Draft || len(rel.Assets) != 2 {
		t.Fatalf("release %+v", rel)
	}
	if act, _, _ := r.Next(context.Background()); act != nil {
		t.Fatalf("still has action %+v", act)
	}
	mustNoViolations(t, r)
}

func TestReleaseWithDifferentBuildIsRefusedBeforeMerging(t *testing.T) {
	repo, chain, r := setup(t)
	_, voted := artifacts(t, "binary")
	dir, _ := artifacts(t, "a different binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), voted.Digest()))
	if _, err := r.Apply(context.Background(), 7, dir); err == nil || !strings.Contains(err.Error(), "not reproducible") {
		t.Fatalf("got %v", err)
	}
	if repo.branches["main"] != sha(1) || repo.ffCalls != 0 || len(repo.releases) != 0 {
		t.Fatal("something changed")
	}
}

func TestReleaseCommitWithoutSumsIsRefused(t *testing.T) {
	_, chain, r := setup(t)
	*chain = append(*chain, mergeProposal(t, 7, sha(3), ""))
	if act, probs, _ := r.Next(context.Background()); act != nil || len(probs) != 1 || !strings.Contains(probs[0].Message, "no SHA256SUMS") {
		t.Fatalf("got %v %v", act, probs)
	}
}

func TestSumsWithoutReleaseVersionIsRefused(t *testing.T) {
	_, chain, r := setup(t)
	_, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(2), sums.Digest()))
	if act, probs, _ := r.Next(context.Background()); act != nil || len(probs) != 1 {
		t.Fatalf("got %v %v", act, probs)
	}
}

func upgradeMsg(info string) string {
	b, _ := json.Marshal(map[string]any{
		"@type": msgSoftwareUpgrade, "authority": "up1gov",
		"plan": map[string]any{"name": "v2.0.0", "height": "100", "info": info},
	})
	return string(b)
}

func TestUpgradeChecksumMustBeInRelease(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	bad := upgradeMsg(`{"binaries":{"linux/amd64":"https://x/upsided?checksum=sha256:` + strings.Repeat("ab", 32) + `"}}`)
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest(), bad))
	if _, err := r.Apply(context.Background(), 7, dir); err == nil || !strings.Contains(err.Error(), "not in the release") {
		t.Fatalf("got %v", err)
	}
	if repo.ffCalls != 0 {
		t.Fatal("main moved")
	}

	good := upgradeMsg(`{"binaries":{"linux/amd64":"https://x/upsided?checksum=sha256:` + sums["upsided-v2.0.0-linux-amd64"] + `"}}`)
	(*chain)[0] = mergeProposal(t, 7, sha(3), sums.Digest(), good)
	if _, err := r.Apply(context.Background(), 7, dir); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeWithoutChecksumIsRefused(t *testing.T) {
	_, chain, r := setup(t)
	_, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest(), upgradeMsg(`{"binaries":{"linux/amd64":"https://x/upsided"}}`)))
	if act, probs, _ := r.Next(context.Background()); act != nil || len(probs) != 1 || !strings.Contains(probs[0].Message, "0 checksum parameters") {
		t.Fatalf("got %v %v", act, probs)
	}
}

func TestLeftoverDraftIsReplaced(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()))
	repo.CreateDraftRelease(context.Background(), "v2.0.0", sha(3), "", "", false)
	if _, err := r.Apply(context.Background(), 7, dir); err != nil {
		t.Fatal(err)
	}
	if len(repo.releases) != 1 || repo.releases[0].Draft {
		t.Fatalf("releases %+v", repo.releases)
	}
}

func TestReleaseRetriedAfterMergeSucceeded(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()))
	repo.branches["main"] = sha(3) // merge happened, release did not
	act, _, _ := r.Next(context.Background())
	if act == nil || act.NeedMerge || !act.NeedRelease {
		t.Fatalf("got %+v", act)
	}
	if _, err := r.Apply(context.Background(), 7, dir); err != nil {
		t.Fatal(err)
	}
	if repo.ffCalls != 0 || repo.tags["v2.0.0"] != sha(3) {
		t.Fatal("wrong result")
	}
}

func TestExistingTagElsewhereIsRefused(t *testing.T) {
	_, chain, r := setup(t)
	_, sums := artifacts(t, "binary")
	r.Repo.(*fakeRepo).tags["v2.0.0"] = sha(2)
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()))
	if act, probs, _ := r.Next(context.Background()); act != nil || len(probs) != 1 || !strings.Contains(probs[0].Message, "already exists") {
		t.Fatalf("got %v %v", act, probs)
	}
}

func violations(t *testing.T, r *Relay) []string {
	t.Helper()
	probs, err := r.Monitor(context.Background(), sha(1))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range probs {
		if p.Violation {
			out = append(out, p.Message)
		}
	}
	return out
}

func TestMonitorCatchesUnapprovedPush(t *testing.T) {
	repo, _, r := setup(t)
	repo.branches["main"] = sha(2)
	if v := violations(t, r); len(v) != 1 || !strings.Contains(v[0], "no passed proposal") {
		t.Fatalf("got %v", v)
	}
}

func TestMonitorCatchesUnapprovedTag(t *testing.T) {
	repo, _, r := setup(t)
	repo.tags["v9.9.9"] = sha(2)
	if v := violations(t, r); len(v) != 1 || !strings.Contains(v[0], "tag v9.9.9") {
		t.Fatalf("got %v", v)
	}
}

func TestMonitorCatchesSwappedReleaseFile(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()))
	if _, err := r.Apply(context.Background(), 7, dir); err != nil {
		t.Fatal(err)
	}
	mustNoViolations(t, r)
	for i, a := range repo.releases[0].Assets {
		if a.Name != "SHA256SUMS" {
			repo.releases[0].Assets[i].Digest = "sha256:" + sha256Hex([]byte("evil"))
		}
	}
	if v := violations(t, r); len(v) != 1 || !strings.Contains(v[0], "has digest") {
		t.Fatalf("got %v", v)
	}
}

func TestMonitorCatchesSwappedSumsFile(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()))
	if _, err := r.Apply(context.Background(), 7, dir); err != nil {
		t.Fatal(err)
	}
	for _, a := range repo.releases[0].Assets {
		if a.Name == "SHA256SUMS" {
			repo.blobs[a.ID] = []byte(strings.Repeat("0", 64) + "  upsided-v2.0.0-linux-amd64\n")
		}
	}
	if v := violations(t, r); len(v) != 1 || !strings.Contains(v[0], "SHA256SUMS hashes to") {
		t.Fatalf("got %v", v)
	}
}

func TestMonitorWarnsWhenRelayIsBehind(t *testing.T) {
	_, chain, r := setup(t)
	*chain = append(*chain, mergeProposal(t, 7, sha(2), ""))
	probs, err := r.Monitor(context.Background(), sha(1))
	if err != nil || len(probs) != 1 || probs[0].Violation || !strings.Contains(probs[0].Message, "not applied") {
		t.Fatalf("got %v %v", probs, err)
	}
}

func TestUpgradeWithTwoChecksumsIsRefused(t *testing.T) {
	_, chain, r := setup(t)
	_, sums := artifacts(t, "binary")
	good := sums["upsided-v2.0.0-linux-amd64"]
	for _, u := range []string{
		"https://x/u?checksum=sha512:" + strings.Repeat("ab", 64) + "&checksum=sha256:" + good,
		"https://x/u?checksum=file:https://x/sums&checksum=sha256:" + good,
		"https://x/u?checksum=sha256:" + strings.ToUpper(good),
	} {
		*chain = fakeChain{mergeProposal(t, 7, sha(3), sums.Digest(), upgradeMsg(`{"binaries":{"linux/amd64":"`+u+`"}}`))}
		if act, probs, err := r.Next(context.Background()); err != nil || act != nil || len(probs) != 1 {
			t.Errorf("%s: got %v %v %v", u, act, probs, err)
		}
	}
}

func TestOutageStopsTheQueue(t *testing.T) {
	repo, chain, r := setup(t)
	_, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()), mergeProposal(t, 8, sha(4), ""))
	repo.fileErr = fmt.Errorf("502 Bad Gateway")
	if act, _, err := r.Next(context.Background()); err == nil || act != nil {
		t.Fatalf("an outage let the queue skip ahead: %v %v", act, err)
	}
}

func TestLaterProposalReplacesEarlierForTheSameCommit(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	_, wrong := artifacts(t, "not the voted build")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), wrong.Digest()))
	if _, err := r.Apply(context.Background(), 7, dir); err == nil {
		t.Fatal("applied a release whose files do not match")
	}
	// A corrected vote for the same commit unblocks the queue.
	*chain = append(*chain, mergeProposal(t, 9, sha(3), sums.Digest()))
	act, probs, err := r.Next(context.Background())
	if err != nil || act == nil || act.Proposal != 9 || len(probs) != 1 || probs[0].Proposal != 7 {
		t.Fatalf("got %+v %v %v", act, probs, err)
	}
	if _, err := r.Apply(context.Background(), 9, dir); err != nil {
		t.Fatal(err)
	}
	mustNoViolations(t, r)
	// After the release is published, a later vote with other files changes nothing.
	*chain = append(*chain, mergeProposal(t, 11, sha(3), wrong.Digest()))
	if act, _, _ := r.Next(context.Background()); act != nil {
		t.Fatalf("acted after release: %+v", act)
	}
	mustNoViolations(t, r)
	_ = repo
}

func TestVoteWithoutFilesCancelsARelease(t *testing.T) {
	repo, chain, r := setup(t)
	_, wrong := artifacts(t, "not the voted build")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), wrong.Digest()), mergeProposal(t, 9, sha(3), ""), mergeProposal(t, 10, sha(2), ""))
	act, _, err := r.Next(context.Background())
	if err != nil || act == nil || act.Proposal != 9 || !act.NeedMerge || act.NeedRelease {
		t.Fatalf("got %+v %v; the cancelled release should merge but not publish", act, err)
	}
	if _, err := r.Apply(context.Background(), 9, ""); err != nil {
		t.Fatal(err)
	}
	if repo.branches["main"] != sha(3) {
		t.Fatal("cancelled release commit was not merged")
	}
	if _, ok := repo.tags["v2.0.0"]; ok {
		t.Fatal("cancelled release was published")
	}
}

func TestDraftEditedBeforePublishIsNotPublished(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()))
	repo.beforeGet = func(f *fakeRepo) {
		rel := &f.releases[len(f.releases)-1]
		for i := range rel.Assets {
			if rel.Assets[i].Name != "SHA256SUMS" {
				rel.Assets[i].Digest = "sha256:" + sha256Hex([]byte("evil"))
			}
		}
	}
	if _, err := r.Apply(context.Background(), 7, dir); err == nil || !strings.Contains(err.Error(), "changed before publishing") {
		t.Fatalf("got %v", err)
	}
	if hasPublished(repo.releases, "v2.0.0") {
		t.Fatal("published an edited draft")
	}
	if repo.tags["v2.0.0"] != sha(3) {
		t.Fatal("tag should exist at the voted commit before the release")
	}
}

func TestMonitorCatchesTagOnMergeOnlyProposal(t *testing.T) {
	repo, chain, r := setup(t)
	*chain = append(*chain, mergeProposal(t, 7, sha(2), ""))
	if _, err := r.Apply(context.Background(), 7, ""); err != nil {
		t.Fatal(err)
	}
	repo.files[sha(2)] = map[string]string{ReleaseVersionFile: "v1.0.0"}
	repo.tags["v1.0.0"] = sha(2)
	if v := violations(t, r); len(v) == 0 || !strings.Contains(strings.Join(v, ";"), "no proposal approved as a release") {
		t.Fatalf("got %v", v)
	}
}

func TestMonitorHashesDownloadedFiles(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()))
	if _, err := r.Apply(context.Background(), 7, dir); err != nil {
		t.Fatal(err)
	}
	for _, a := range repo.releases[0].Assets {
		if a.Name != "SHA256SUMS" {
			repo.blobs[a.ID] = []byte("served different bytes")
		}
	}
	if v := violations(t, r); len(v) != 1 || !strings.Contains(v[0], "downloads with sha256") {
		t.Fatalf("got %v", v)
	}
}

func TestOddReleaseFileNameIsRejected(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ".hidden"), []byte("x"), 0o644)
	if _, err := BuildSums(dir); err == nil {
		t.Fatal("accepted a dotfile")
	}
}

func TestLeftoverReleaseVersionIsNotARelease(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	repo.commit(5, []int{3}, map[string]string{ReleaseVersionFile: "v2.0.0\n"}) // later change, file left over
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()), mergeProposal(t, 8, sha(5), ""))
	if _, err := r.Apply(context.Background(), 7, dir); err != nil {
		t.Fatal(err)
	}
	act, probs, err := r.Next(context.Background())
	if err != nil || act == nil || act.Proposal != 8 || act.NeedRelease || len(probs) != 0 {
		t.Fatalf("got %+v %v %v", act, probs, err)
	}
	if _, err := r.Apply(context.Background(), 8, ""); err != nil {
		t.Fatal(err)
	}
	mustNoViolations(t, r)

	// The same leftover commit proposed with release files is refused.
	*chain = append(*chain, mergeProposal(t, 9, sha(6), sums.Digest()))
	repo.commit(6, []int{5}, map[string]string{ReleaseVersionFile: "v2.0.0\n"})
	if act, probs, _ := r.Next(context.Background()); act != nil || len(probs) != 1 || !strings.Contains(probs[0].Message, "not a new release") {
		t.Fatalf("got %v %v", act, probs)
	}
}
