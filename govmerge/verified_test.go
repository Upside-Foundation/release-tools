package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func TestVerifiedPublicationChannelClassification(t *testing.T) {
	for _, channel := range []string{"dev", "testnet", "main"} {
		t.Run(channel, func(t *testing.T) {
			r, f, b, _ := publicationFixture(t)
			m, err := rv.ParseManifest(b.Manifest)
			if err != nil {
				t.Fatal(err)
			}
			m.Channel = channel
			b.Manifest, err = rv.Canonical(m)
			if err != nil {
				t.Fatal(err)
			}
			f.branches[channel] = sha(1)
			r.authorize = func(context.Context) (rv.Publication, error) { return b, nil }
			if _, err := r.apply(context.Background()); err != nil {
				t.Fatal(err)
			}
			if f.releases[0].Prerelease != (channel != "main") {
				t.Fatal("wrong classification")
			}
			f.releases[0].Prerelease = !f.releases[0].Prerelease
			if _, err := r.apply(context.Background()); err == nil {
				t.Fatal("accepted changed release classification")
			}
		})
	}
}

func TestGitHubDraftReleaseClassification(t *testing.T) {
	for _, prerelease := range []bool{false, true} {
		t.Run(fmt.Sprint(prerelease), func(t *testing.T) {
			var body map[string]any
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != "/repos/foundation/repo/releases" {
					http.Error(w, "wrong route", 400)
					return
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					http.Error(w, "body", 400)
					return
				}
				_ = json.NewEncoder(w).Encode(Release{Draft: true, Prerelease: prerelease})
			}))
			defer server.Close()
			gh := &GitHub{API: server.URL, Repo: "foundation/repo", HTTP: server.Client()}
			if _, err := gh.CreateDraftRelease(context.Background(), "tag", sha(2), "name", "notes", prerelease); err != nil {
				t.Fatal(err)
			}
			latest := "true"
			if prerelease {
				latest = "false"
			}
			if body["draft"] != true || body["prerelease"] != prerelease || body["make_latest"] != latest {
				t.Fatal("wrong release request", body)
			}
		})
	}
}

// This fixture tests write ordering and identity, not cryptography. Real
// signature/proof checks are exercised through governance.Client separately.
func publicationFixture(t *testing.T) (*verifiedRelay, *fakeRepo, rv.Publication, *int) {
	t.Helper()
	f := newFakeRepo()
	f.commit(1, nil, nil)
	f.commit(2, []int{1}, nil)
	f.branches["main"] = sha(1)
	payload := []byte("approved inert publication fixture")
	m := rv.Manifest{Schema: rv.Schema, ChainID: "localnet", Channel: "main", Action: "component-release", Sequence: 1, Previous: "genesis", PolicySHA256: strings.Repeat("a", 64), Expires: time.Now().UTC().Add(time.Hour).Truncate(time.Second).Format(time.RFC3339), Authors: []string{"alice"}, Sources: []rv.Source{{Component: "cli", Repository: testRepo, Commit: sha(2)}}, Inputs: []rv.Input{{Name: "recipe", SHA256: strings.Repeat("b", 64)}}, Artifacts: []rv.Artifact{{Name: "upside-linux-arm64", Component: "cli", Platform: "linux-arm64", Length: int64(len(payload)), SHA256: rv.Digest(payload)}}, ReadinessSHA256: strings.Repeat("c", 64)}
	raw, err := rv.Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	b := rv.Publication{Manifest: raw, Files: map[string][]byte{m.Artifacts[0].Name: payload}}
	calls := new(int)
	r := &verifiedRelay{repo: f, repository: testRepo, component: "cli", authorize: func(context.Context) (rv.Publication, error) { *calls++; return b, nil }}
	return r, f, b, calls
}

func TestVerifiedPublicationAndRestart(t *testing.T) {
	r, f, _, calls := publicationFixture(t)
	p, err := r.apply(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if *calls != 7 || f.ffCalls != 1 || f.tags[p.Tag] != sha(2) || len(f.releases) != 1 || !f.releases[0].Immutable {
		t.Fatalf("incomplete checks/publication: %d %+v", *calls, f.releases)
	}
	p, err = r.apply(context.Background())
	if err != nil || p.NeedMerge || p.NeedRelease || f.ffCalls != 1 || len(f.releases) != 1 {
		t.Fatal("retry was not idempotent", err, p)
	}
}

func TestVerifiedPublicationRefusalBeforeEveryWrite(t *testing.T) {
	// Initial planning, branch, tag, draft, two assets, final publish.
	for fail := 1; fail <= 7; fail++ {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			r, f, b, calls := publicationFixture(t)
			r.authorize = func(context.Context) (rv.Publication, error) {
				*calls++
				if *calls == fail {
					return rv.Publication{}, fmt.Errorf("authorization withdrawn")
				}
				return b, nil
			}
			if _, err := r.apply(context.Background()); err == nil {
				t.Fatal("write continued without fresh authority")
			}
			if fail <= 2 && f.ffCalls != 0 {
				t.Fatal("branch moved")
			}
			if fail <= 3 && len(f.tags) != 0 {
				t.Fatal("tag created")
			}
			if fail <= 4 && len(f.releases) != 0 {
				t.Fatal("draft created")
			}
			for _, rel := range f.releases {
				if !rel.Draft {
					t.Fatal("release published")
				}
			}
			// Reopening with the same admitted candidate resumes a partial draft.
			r.authorize = func(context.Context) (rv.Publication, error) { return b, nil }
			if _, err := r.apply(context.Background()); err != nil {
				t.Fatal("retry failed", err)
			}
		})
	}
}

func TestVerifiedPublicationRejectsChangedIdentityAndAssets(t *testing.T) {
	for _, mode := range []string{"repository", "component", "bytes", "tag", "diverged", "duplicate-asset", "mutable-release", "download-corruption", "authorization-change"} {
		t.Run(mode, func(t *testing.T) {
			r, f, b, calls := publicationFixture(t)
			switch mode {
			case "repository":
				r.repository = "attacker/repo"
			case "component":
				r.component = "network"
			case "bytes":
				b.Files["upside-linux-arm64"][0] ^= 1
			case "tag":
				f.tags["release-main-1"] = sha(1)
			case "diverged":
				f.commit(3, []int{1}, nil)
				f.branches["main"] = sha(3)
			case "authorization-change":
				r.authorize = func(context.Context) (rv.Publication, error) {
					*calls++
					if *calls > 1 {
						m, _ := rv.ParseManifest(b.Manifest)
						m.Sequence++
						b.Manifest, _ = rv.Canonical(m)
					}
					return b, nil
				}
			default:
				if _, err := r.apply(context.Background()); err != nil {
					t.Fatal(err)
				}
				switch mode {
				case "duplicate-asset":
					f.releases[0].Assets = append(f.releases[0].Assets, f.releases[0].Assets[0])
				case "mutable-release":
					f.releases[0].Immutable = false
				case "download-corruption":
					f.blobs[f.releases[0].Assets[0].ID] = []byte("tampered")
				}
			}
			before := f.ffCalls
			if _, err := r.apply(context.Background()); err == nil {
				t.Fatal("accepted", mode)
			}
			if f.ffCalls != before {
				t.Fatal("branch moved on rejected candidate")
			}
		})
	}
}

func TestLegacyApplyHasNoWriteFallback(t *testing.T) {
	if err := cmdApply(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatal("legacy apply remained enabled", err)
	}
}

func TestFixtureAPIRequiresPinnedLoopback(t *testing.T) {
	for _, address := range []string{"https://api.github.com", "http://localhost:8080", "http://192.168.1.1:8080", "http://169.254.169.254:80", "http://user@127.0.0.1:8080", "http://127.0.0.1:8080/path", "http://127.0.0.1:8080?token=x", "http://127.0.0.1:8080#fragment", "http://127.0.0.1"} {
		if fixtureAPI(address, true) == nil {
			t.Fatal("unsafe fixture destination", address)
		}
	}
	if fixtureAPI("http://127.0.0.1:8080", false) == nil {
		t.Fatal("production profile allowed fixture API")
	}
	if err := fixtureAPI("http://127.0.0.1:8080", true); err != nil {
		t.Fatal(err)
	}
}
