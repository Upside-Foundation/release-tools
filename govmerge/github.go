package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var errNotFound = errors.New("not found")

// GitHub is the small part of the GitHub REST API the relay and the monitor
// use. Token may be empty for a public repository when only reading.
type GitHub struct {
	API    string // https://api.github.com
	Upload string // https://uploads.github.com
	Repo   string // owner/name
	Token  string
	HTTP   *http.Client
}

type Asset struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Digest string `json:"digest"` // "sha256:<hex>"; GitHub fills it for new uploads
	State  string `json:"state"`
	Size   int64  `json:"size"`
}

type Release struct {
	ID              int64   `json:"id"`
	TagName         string  `json:"tag_name"`
	TargetCommitish string  `json:"target_commitish"`
	Draft           bool    `json:"draft"`
	Prerelease      bool    `json:"prerelease"`
	Immutable       bool    `json:"immutable"`
	Assets          []Asset `json:"assets"`
}

func (g *GitHub) do(ctx context.Context, method, u string, body io.Reader, contentType, accept string, out any) error {
	hc := g.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Minute}
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	if accept == "" {
		accept = "application/vnd.github+json"
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if g.Token != "" {
		req.Header.Set("Authorization", "Bearer "+g.Token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 512<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%s %s: %w", method, u, errNotFound)
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s %s: %s: %s", method, u, resp.Status, strings.TrimSpace(string(b)))
	}
	switch o := out.(type) {
	case nil:
		return nil
	case *[]byte:
		*o = b
		return nil
	default:
		return json.Unmarshal(b, out)
	}
}

func (g *GitHub) repoURL(path string) string {
	return strings.TrimRight(g.API, "/") + "/repos/" + g.Repo + path
}

func (g *GitHub) jsonBody(v any) (io.Reader, error) {
	b, err := json.Marshal(v)
	return bytes.NewReader(b), err
}

// pathEscape escapes each slash-separated ref segment, so characters Git
// allows in a tag name (such as # or %) cannot be parsed as URL syntax.
func pathEscape(ref string) string {
	parts := strings.Split(ref, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

// RefCommit returns the commit a branch or tag points to ("heads/main",
// "tags/v2.0.0"), following annotated tags. It returns errNotFound if the ref
// does not exist.
func (g *GitHub) RefCommit(ctx context.Context, ref string) (string, error) {
	var r struct {
		Object struct {
			Type string `json:"type"`
			SHA  string `json:"sha"`
		} `json:"object"`
	}
	if err := g.do(ctx, http.MethodGet, g.repoURL("/git/ref/"+pathEscape(ref)), nil, "", "", &r); err != nil {
		return "", err
	}
	for i := 0; r.Object.Type == "tag"; i++ {
		if i > 5 {
			return "", fmt.Errorf("ref %s: tag chain too long", ref)
		}
		if err := g.do(ctx, http.MethodGet, g.repoURL("/git/tags/"+pathEscape(r.Object.SHA)), nil, "", "", &r); err != nil {
			return "", err
		}
	}
	if r.Object.Type != "commit" {
		return "", fmt.Errorf("ref %s points to a %s, not a commit", ref, r.Object.Type)
	}
	return r.Object.SHA, nil
}

// Compare returns how head relates to base: "ahead" (base is an ancestor of
// head, so moving base to head is a fast-forward), "identical", "behind"
// (head is already in base), or "diverged".
func (g *GitHub) Compare(ctx context.Context, base, head string) (string, error) {
	var r struct {
		Status string `json:"status"`
	}
	u := g.repoURL("/compare/" + url.PathEscape(base) + "..." + url.PathEscape(head) + "?per_page=1")
	if err := g.do(ctx, http.MethodGet, u, nil, "", "", &r); err != nil {
		return "", err
	}
	return r.Status, nil
}

// FileAt returns a file's bytes at a commit, or errNotFound.
func (g *GitHub) FileAt(ctx context.Context, path, commit string) ([]byte, error) {
	var b []byte
	u := g.repoURL("/contents/" + path + "?ref=" + url.QueryEscape(commit))
	err := g.do(ctx, http.MethodGet, u, nil, "", "application/vnd.github.raw+json", &b)
	return b, err
}

// FastForward moves a branch to commit. force is false, so GitHub refuses
// anything that is not a fast-forward.
func (g *GitHub) FastForward(ctx context.Context, branch, commit string) error {
	body, err := g.jsonBody(map[string]any{"sha": commit, "force": false})
	if err != nil {
		return err
	}
	return g.do(ctx, http.MethodPatch, g.repoURL("/git/refs/heads/"+branch), body, "application/json", "", nil)
}

func (g *GitHub) Releases(ctx context.Context) ([]Release, error) {
	var all []Release
	for page := 1; page <= 50; page++ {
		var rs []Release
		u := g.repoURL(fmt.Sprintf("/releases?per_page=100&page=%d", page))
		if err := g.do(ctx, http.MethodGet, u, nil, "", "", &rs); err != nil {
			return nil, err
		}
		all = append(all, rs...)
		if len(rs) < 100 {
			return all, nil
		}
	}
	return nil, fmt.Errorf("more than 5000 releases")
}

func (g *GitHub) CreateDraftRelease(ctx context.Context, tag, commit, name, notes string, prerelease bool) (Release, error) {
	latest := "true"
	if prerelease {
		latest = "false"
	}
	body, err := g.jsonBody(map[string]any{
		"tag_name": tag, "target_commitish": commit, "name": name, "body": notes,
		"draft": true, "prerelease": prerelease, "make_latest": latest,
	})
	if err != nil {
		return Release{}, err
	}
	var r Release
	err = g.do(ctx, http.MethodPost, g.repoURL("/releases"), body, "application/json", "", &r)
	return r, err
}

func (g *GitHub) UploadAsset(ctx context.Context, releaseID int64, name string, data []byte) (Asset, error) {
	u := fmt.Sprintf("%s/repos/%s/releases/%d/assets?name=%s",
		strings.TrimRight(g.Upload, "/"), g.Repo, releaseID, url.QueryEscape(name))
	var a Asset
	err := g.do(ctx, http.MethodPost, u, bytes.NewReader(data), "application/octet-stream", "", &a)
	return a, err
}

// DeleteAsset is used only for a rechecked empty starter in an approved draft.
// Callers must not use it to replace uploaded or published content.
func (g *GitHub) DeleteAsset(ctx context.Context, id int64) error {
	if id <= 0 {
		return fmt.Errorf("invalid release asset ID")
	}
	return g.do(ctx, http.MethodDelete, g.repoURL(fmt.Sprintf("/releases/assets/%d", id)), nil, "", "", nil)
}

func (g *GitHub) PublishRelease(ctx context.Context, id int64) (Release, error) {
	body, err := g.jsonBody(map[string]any{"draft": false})
	if err != nil {
		return Release{}, err
	}
	var r Release
	err = g.do(ctx, http.MethodPatch, g.repoURL(fmt.Sprintf("/releases/%d", id)), body, "application/json", "", &r)
	return r, err
}

func (g *GitHub) DeleteRelease(ctx context.Context, id int64) error {
	return g.do(ctx, http.MethodDelete, g.repoURL(fmt.Sprintf("/releases/%d", id)), nil, "", "", nil)
}

func (g *GitHub) DownloadAsset(ctx context.Context, id int64) ([]byte, error) {
	var b []byte
	err := g.do(ctx, http.MethodGet, g.repoURL(fmt.Sprintf("/releases/assets/%d", id)), nil, "", "application/octet-stream", &b)
	return b, err
}

// Tags uses the paginated repository tags endpoint. Its commit.sha is the
// target commit, including for annotated tags. Never return a partial inventory.
func (g *GitHub) Tags(ctx context.Context) (map[string]string, error) {
	const pageSize, maxTags = 100, 50000
	out := make(map[string]string)
	for page := 1; ; page++ {
		var tags []struct {
			Name   string `json:"name"`
			Commit struct {
				SHA string `json:"sha"`
			} `json:"commit"`
		}
		u := g.repoURL(fmt.Sprintf("/tags?per_page=%d&page=%d", pageSize, page))
		if err := g.do(ctx, http.MethodGet, u, nil, "", "", &tags); err != nil {
			return nil, err
		}
		if tags == nil || len(tags) > pageSize || len(out)+len(tags) > maxTags {
			return nil, fmt.Errorf("invalid tag page or inventory exceeds %d tags", maxTags)
		}
		for _, tag := range tags {
			if tag.Name == "" || !commitRe.MatchString(tag.Commit.SHA) || out[tag.Name] != "" {
				return nil, fmt.Errorf("invalid or repeated tag %q on page %d", tag.Name, page)
			}
			out[tag.Name] = tag.Commit.SHA
		}
		if len(tags) < pageSize {
			return out, nil
		}
	}
}

// CreateTag creates a lightweight tag. GitHub refuses if it already exists.
func (g *GitHub) CreateTag(ctx context.Context, tag, commit string) error {
	body, err := g.jsonBody(map[string]any{"ref": "refs/tags/" + tag, "sha": commit})
	if err != nil {
		return err
	}
	return g.do(ctx, http.MethodPost, g.repoURL("/git/refs"), body, "application/json", "", nil)
}

func (g *GitHub) GetRelease(ctx context.Context, id int64) (Release, error) {
	var r Release
	err := g.do(ctx, http.MethodGet, g.repoURL(fmt.Sprintf("/releases/%d", id)), nil, "", "", &r)
	return r, err
}
