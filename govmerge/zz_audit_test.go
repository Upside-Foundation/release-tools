package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDuplicateReleaseAssetNameIsRejected(t *testing.T) {
	want := map[string]string{
		"SHA256SUMS": "sha256:" + sha256Hex([]byte("sums")),
		"binary":     "sha256:" + sha256Hex([]byte("binary")),
	}
	rel := Release{TagName: "v2.0.0", Assets: []Asset{
		{Name: "binary", Digest: want["binary"]},
		{Name: "binary", Digest: want["binary"]},
	}}
	if got := releaseMismatch(rel, "v2.0.0", want); got == "" {
		t.Fatal("releaseMismatch accepted duplicate asset names")
	}
}

type auditRepo struct {
	*fakeRepo
	mutate  func()
	editGet func()
}

func (a *auditRepo) FastForward(ctx context.Context, branch, commit string) error {
	if a.mutate != nil {
		a.mutate()
	}
	return a.fakeRepo.FastForward(ctx, branch, commit)
}

func (a *auditRepo) GetRelease(ctx context.Context, id int64) (Release, error) {
	if a.editGet != nil {
		a.editGet()
	}
	return a.fakeRepo.GetRelease(ctx, id)
}

func TestDuplicateAssetNameCannotBePublished(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()))
	r.Repo = &auditRepo{fakeRepo: repo, editGet: func() {
		rel := &repo.releases[len(repo.releases)-1]
		var binary Asset
		for _, a := range rel.Assets {
			if a.Name != "SHA256SUMS" {
				binary = a
			}
		}
		rel.Assets = []Asset{binary, binary}
	}}
	if _, err := r.Apply(context.Background(), 7, dir); err == nil {
		t.Fatal("published a release with duplicate asset names")
	}
	if hasPublished(repo.releases, "v2.0.0") {
		t.Fatal("duplicate-name release was published")
	}
}

func TestArtifactsChangedAfterBuildSumsAreNotPublished(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "voted binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()))
	r.Repo = &auditRepo{fakeRepo: repo, mutate: func() {
		if err := os.WriteFile(filepath.Join(dir, "upsided-v2.0.0-linux-amd64"), []byte("different bytes"), 0o644); err != nil {
			t.Fatal(err)
		}
	}}
	if _, err := r.Apply(context.Background(), 7, dir); err == nil || !strings.Contains(err.Error(), "changed after SHA256SUMS") {
		t.Fatalf("Apply accepted the changed artifact: %v", err)
	}
	if hasPublished(repo.releases, "v2.0.0") {
		t.Fatal("release was published")
	}
	if _, ok := repo.tags["v2.0.0"]; ok {
		t.Fatal("tag was created before the artifact was frozen")
	}
	if v := violations(t, r); len(v) != 0 {
		t.Fatalf("monitor flags: %v", v)
	}
}

func TestTagHashInNameIsEscaped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != "/repos/o/r/git/ref/tags/build/v1%23meta%25" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"object":{"type":"commit","sha":"%s"}}`, sha(3))
	}))
	defer srv.Close()
	got, err := (&GitHub{API: srv.URL, Repo: "o/r"}).RefCommit(context.Background(), "tags/build/v1#meta%")
	if err != nil || got != sha(3) {
		t.Fatalf("tag lookup: %s, %v", got, err)
	}
}

func upgradePlan(name, platform, hash string) string {
	b, _ := json.Marshal(map[string]any{
		"@type": msgSoftwareUpgrade, "authority": "up1gov",
		"plan": map[string]any{"name": name, "height": "100", "info": `{"binaries":{"` + platform + `":"https://x/upsided?checksum=sha256:` + hash + `"}}`},
	})
	return string(b)
}

func TestUpgradePlanNameMustMatchRelease(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	hash := sums["upsided-v2.0.0-linux-amd64"]
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest(), upgradePlan("v9.9.9", "linux/amd64", hash)))
	act, probs, err := r.Next(context.Background())
	if err != nil || act != nil || len(probs) != 1 || !strings.Contains(probs[0].Message, "plan name") {
		t.Fatalf("got %v %v %v", act, probs, err)
	}
	if _, err := r.Apply(context.Background(), 7, dir); err == nil {
		t.Fatal("Apply accepted mismatched plan name")
	}
	if repo.ffCalls != 0 || len(repo.releases) != 0 {
		t.Fatal("something changed")
	}
}

func TestUpgradeNamesTheBuiltNode(t *testing.T) {
	const version = "v2.0.0"
	node, other := sha256Hex([]byte("node")), sha256Hex([]byte("notes"))
	sums := Sums{"upsided-v2.0.0-linux-amd64": node, "notes": other}
	one := upgradePlan(version, releasePlatform, node)
	for _, tc := range []struct {
		msgs []string
		ok   bool
	}{{[]string{one}, true}, {[]string{upgradePlan(version, releasePlatform, other)}, false}, {[]string{one, one}, false}} {
		p := mergeProposal(t, 7, sha(3), sums.Digest(), tc.msgs...)
		if err := checkUpgradeSums(p, sums, version); (err == nil) != tc.ok {
			t.Fatalf("expected success %v, got %v", tc.ok, err)
		}
	}
}

func TestUpgradePlatformMustBeBuilt(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	hash := sums["upsided-v2.0.0-linux-amd64"]
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest(), upgradePlan("v2.0.0", "linux/arm64", hash)))
	act, probs, err := r.Next(context.Background())
	if err != nil || act != nil || len(probs) != 1 || !strings.Contains(probs[0].Message, "platform") {
		t.Fatalf("got %v %v %v", act, probs, err)
	}
	if _, err := r.Apply(context.Background(), 7, dir); err == nil {
		t.Fatal("Apply accepted an unbuilt platform")
	}
	if repo.ffCalls != 0 || len(repo.releases) != 0 {
		t.Fatal("something changed")
	}
}

func TestCancelledReleaseStillMerges(t *testing.T) {
	repo, chain, r := setup(t)
	_, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()), mergeProposal(t, 9, sha(3), ""))
	act, probs, err := r.Next(context.Background())
	if err != nil || act == nil || act.Proposal != 9 || !act.NeedMerge || act.NeedRelease || len(probs) != 1 || probs[0].Proposal != 7 {
		t.Fatalf("got %+v %v %v", act, probs, err)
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
	if probs, err := r.Monitor(context.Background(), sha(1)); err != nil || len(probs) != 1 || probs[0].Violation {
		t.Fatalf("monitor %v %v", probs, err)
	}
}

func TestCancellationAfterMergeOrTagNeedsNoAction(t *testing.T) {
	for _, tag := range []bool{false, true} {
		repo, chain, r := setup(t)
		_, sums := artifacts(t, "binary")
		*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()), mergeProposal(t, 9, sha(3), ""))
		repo.branches["main"] = sha(3)
		if tag {
			repo.tags["v2.0.0"] = sha(3)
		}
		if act, probs, err := r.Next(context.Background()); err != nil || act != nil || len(probs) != 1 || probs[0].Proposal != 7 {
			t.Fatalf("tag %v: got %+v %v %v", tag, act, probs, err)
		}
		if probs, err := r.Monitor(context.Background(), sha(1)); err != nil || len(probs) != 1 || probs[0].Violation {
			t.Fatalf("tag %v: monitor %v %v", tag, probs, err)
		}
	}
}

func TestUpgradeAfterPublishedReleaseIsStillChecked(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()))
	if _, err := r.Apply(context.Background(), 7, dir); err != nil {
		t.Fatal(err)
	}
	bad := upgradeMsg(`{"binaries":{"linux/amd64":"https://x/upsided?checksum=sha256:` + strings.Repeat("ab", 32) + `"}}`)
	*chain = append(*chain, mergeProposal(t, 9, sha(3), sums.Digest(), bad))
	act, probs, err := r.Next(context.Background())
	if err != nil || act != nil {
		t.Fatalf("got %+v %v", act, err)
	}
	found := false
	for _, p := range probs {
		found = found || (p.Violation && strings.Contains(p.Message, "not in the release"))
	}
	if !found {
		t.Fatalf("published release checksum mismatch was not a violation: %v", probs)
	}
	if repo.branches["main"] != sha(3) || len(repo.releases) != 1 {
		t.Fatal("repository changed")
	}
	probs, err = r.Monitor(context.Background(), sha(1))
	if err != nil {
		t.Fatal(err)
	}
	found = false
	for _, p := range probs {
		found = found || (p.Violation && strings.Contains(p.Message, "not in the release"))
	}
	if !found {
		t.Fatalf("monitor did not make the checksum mismatch a violation: %v", probs)
	}
}

func TestUpgradeCancellationRequiresAPublishedRelease(t *testing.T) {
	_, chain, r := setup(t)
	good := upgradeMsg(`{"binaries":{"linux/amd64":"https://x/upsided?checksum=sha256:` + strings.Repeat("ab", 32) + `"}}`)
	*chain = append(*chain, mergeProposal(t, 7, sha(3), "", good))
	if act, probs, err := r.Next(context.Background()); err != nil || act != nil || len(probs) != 1 || !strings.Contains(probs[0].Message, "no release was published") {
		t.Fatalf("got %+v %v %v", act, probs, err)
	}
}

func TestCancellationUpgradeUsesPublishedSums(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "binary")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()))
	if _, err := r.Apply(context.Background(), 7, dir); err != nil {
		t.Fatal(err)
	}
	bad := upgradeMsg(`{"binaries":{"linux/amd64":"https://x/upsided?checksum=sha256:` + strings.Repeat("ab", 32) + `"}}`)
	*chain = append(*chain, mergeProposal(t, 9, sha(3), "", bad))
	act, probs, err := r.Next(context.Background())
	if err != nil || act != nil || len(probs) != 2 || !probs[1].Violation || !strings.Contains(probs[1].Message, "not in the release") {
		t.Fatalf("got %+v %v %v", act, probs, err)
	}
	if repo.branches["main"] != sha(3) || len(repo.releases) != 1 {
		t.Fatal("repository changed")
	}
}

func TestReplacementPassingDuringReleaseIsNotPublished(t *testing.T) {
	repo, chain, r := setup(t)
	oldDir, oldSums := artifacts(t, "old vote")
	newDir, newSums := artifacts(t, "replacement vote")
	first := mergeProposal(t, 7, sha(3), oldSums.Digest())
	*chain = append(*chain, first)
	repo.branches["main"] = sha(3)
	r.Repo = &auditRepo{fakeRepo: repo, editGet: func() {
		if len(*chain) == 1 {
			*chain = append(*chain, mergeProposal(t, 9, sha(3), newSums.Digest()))
		}
	}}
	if _, err := r.Apply(context.Background(), 7, oldDir); err == nil || !strings.Contains(err.Error(), "changed before publishing") {
		t.Fatalf("published the replaced vote: %v", err)
	}
	if hasPublished(repo.releases, "v2.0.0") || repo.tags["v2.0.0"] != sha(3) {
		t.Fatal("repository changed before the replacement was checked")
	}
	if len(repo.releases) != 1 || !repo.releases[0].Draft {
		t.Fatalf("left %d releases, want one draft", len(repo.releases))
	}
	if _, err := r.Apply(context.Background(), 9, newDir); err != nil {
		t.Fatal(err)
	}
	if !hasPublished(repo.releases, "v2.0.0") || len(repo.releases) != 1 {
		t.Fatalf("got %d releases", len(repo.releases))
	}
	found := false
	for _, a := range repo.releases[0].Assets {
		if a.Name == "SHA256SUMS" {
			found = a.Digest == "sha256:"+newSums.Digest()
		}
	}
	if !found {
		t.Fatal("published the old SHA256SUMS")
	}
	mustNoViolations(t, r)
}

func TestCancellationBeforeTagCreatesNoTagOrDraft(t *testing.T) {
	repo, chain, r := setup(t)
	dir, sums := artifacts(t, "node")
	*chain = append(*chain, mergeProposal(t, 7, sha(3), sums.Digest()))
	r.Repo = &auditRepo{fakeRepo: repo, mutate: func() {
		*chain = append(*chain, mergeProposal(t, 9, sha(3), ""))
	}}
	if _, err := r.Apply(context.Background(), 7, dir); err == nil || !strings.Contains(err.Error(), "changed before tagging") {
		t.Fatalf("expected superseded tag to be refused: %v", err)
	}
	if len(repo.tags) != 0 || len(repo.releases) != 0 || repo.branches["main"] != sha(3) {
		t.Fatalf("unexpected state: tags %v, releases %v, main %v", repo.tags, repo.releases, repo.branches["main"])
	}
}

func TestRepositoryTagInventory(t *testing.T) {
	for _, total := range []int{0, 101, 5000, 50000, 50001} {
		t.Run(fmt.Sprint(total), func(t *testing.T) {
			requests := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.URL.Path != "/repos/o/r/tags" || r.URL.Query().Get("per_page") != "100" || r.URL.Query().Get("page") != fmt.Sprint(requests) {
					http.Error(w, "unexpected list request", 400)
					return
				}
				rows := make([]map[string]any, 0, 100)
				for i := (requests - 1) * 100; i < requests*100 && i < total; i++ {
					rows = append(rows, map[string]any{"name": fmt.Sprintf("v%d", i), "commit": map[string]string{"sha": fmt.Sprintf("%040x", i+1)}})
				}
				json.NewEncoder(w).Encode(rows)
			}))
			defer srv.Close()
			got, err := (&GitHub{API: srv.URL, Repo: "o/r"}).Tags(context.Background())
			if (err != nil) != (total > 50000) || err != nil && got != nil || err == nil && len(got) != total || requests != total/100+1 {
				t.Fatalf("total %d: got %d, requests %d, err %v", total, len(got), requests, err)
			}
			if total > 0 && err == nil && got[fmt.Sprintf("v%d", total-1)] != fmt.Sprintf("%040x", total) {
				t.Fatal("last tag has the wrong commit")
			}
		})
	}
}

type replacingChain struct {
	chain        *fakeChain
	calls        int
	replaceAfter int
	replacement  Proposal
	replaced     bool
}

func (c *replacingChain) PassedProposals(context.Context) ([]Proposal, error) {
	out := append([]Proposal(nil), (*c.chain)...)
	c.calls++
	if !c.replaced && c.calls == c.replaceAfter {
		*c.chain = append(*c.chain, c.replacement)
		c.replaced = true
	}
	return out, nil
}

func TestReplacementPassingDuringBuildWins(t *testing.T) {
	repo, chain, r := setup(t)
	oldDir, oldSums := artifacts(t, "old vote")
	newDir, newSums := artifacts(t, "replacement vote")
	first := mergeProposal(t, 7, sha(3), oldSums.Digest())
	*chain = append(*chain, first)
	r.Chain = &replacingChain{
		chain:        chain,
		replaceAfter: 2,
		replacement:  mergeProposal(t, 9, sha(3), newSums.Digest()),
	}
	if _, err := r.Apply(context.Background(), 7, oldDir); err == nil || !strings.Contains(err.Error(), "changed between checks") {
		t.Fatalf("published the replaced vote: %v", err)
	}
	if repo.branches["main"] != sha(1) || hasPublished(repo.releases, "v2.0.0") {
		t.Fatal("repository changed before the replacement was checked")
	}
	if _, err := r.Apply(context.Background(), 9, newDir); err != nil {
		t.Fatal(err)
	}
	if repo.branches["main"] != sha(3) {
		t.Fatal("replacement was not merged")
	}
	mustNoViolations(t, r)
}
