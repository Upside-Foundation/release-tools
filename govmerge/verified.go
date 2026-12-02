package main

import (
	"context"
	"errors"
	"fmt"
	"sort"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// Only the enrolled governance.Client supplies this callback in the command.
// A plan or a JSON approval flag cannot implement the authorization boundary.
type publicationCheck func(context.Context) (rv.Publication, error)

type verifiedRelay struct {
	repo        Repo
	repository  string
	component   string
	authorize   publicationCheck
	beforeWrite func(verifiedPlan) error
}

type verifiedPlan struct {
	Repository     string `json:"repository"`
	Component      string `json:"component"`
	Branch         string `json:"branch"`
	Commit         string `json:"commit"`
	Tag            string `json:"tag"`
	ManifestSHA256 string `json:"manifest_sha256"`
	NeedMerge      bool   `json:"need_merge"`
	NeedRelease    bool   `json:"need_release"`
}

func (r *verifiedRelay) candidate(ctx context.Context) (verifiedPlan, map[string][]byte, error) {
	var p verifiedPlan
	if r.authorize == nil || r.repo == nil {
		return p, nil, fmt.Errorf("authenticated publisher is not configured")
	}
	b, err := r.authorize(ctx)
	if err != nil {
		return p, nil, err
	}
	m, err := rv.ParseManifest(b.Manifest)
	if err != nil {
		return p, nil, err
	}
	if err := rv.VerifyArtifacts(m, b.Files); err != nil {
		return p, nil, err
	}
	commit := ""
	for _, s := range m.Sources {
		if s.Component == r.component && s.Repository == r.repository {
			commit = s.Commit
		}
	}
	if commit == "" {
		return p, nil, fmt.Errorf("publication destination is outside the approved source identity")
	}
	if _, ok := b.Files["release-manifest.json"]; ok {
		return p, nil, fmt.Errorf("artifact uses reserved publication name")
	}
	files := make(map[string][]byte, len(b.Files)+1)
	for name, data := range b.Files {
		files[name] = data
	}
	files["release-manifest.json"] = b.Manifest
	p = verifiedPlan{Repository: r.repository, Component: r.component, Branch: m.Channel, Commit: commit,
		Tag: fmt.Sprintf("release-%s-%d", m.Channel, m.Sequence), ManifestSHA256: rv.Digest(b.Manifest)}
	return p, files, nil
}

func publicationIdentity(p verifiedPlan) verifiedPlan {
	p.NeedMerge, p.NeedRelease = false, false
	return p
}

func (r *verifiedRelay) recheck(ctx context.Context, expected verifiedPlan) error {
	p, _, err := r.candidate(ctx)
	if err != nil {
		return err
	}
	if publicationIdentity(p) != publicationIdentity(expected) {
		return fmt.Errorf("publication authorization changed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.beforeWrite != nil {
		return r.beforeWrite(expected)
	}
	return nil
}

func (r *verifiedRelay) plan(ctx context.Context) (verifiedPlan, map[string][]byte, error) {
	p, files, err := r.candidate(ctx)
	if err != nil {
		return p, nil, err
	}
	head, err := r.repo.RefCommit(ctx, "heads/"+p.Branch)
	if err != nil {
		return p, nil, err
	}
	comparison, err := r.repo.Compare(ctx, head, p.Commit)
	if err != nil {
		return p, nil, err
	}
	if comparison != "identical" && comparison != "ahead" && comparison != "behind" {
		return p, nil, fmt.Errorf("candidate cannot fast-forward the publication branch")
	}
	p.NeedMerge = comparison == "ahead"
	tag, err := r.repo.RefCommit(ctx, "tags/"+p.Tag)
	if err != nil && !errors.Is(err, errNotFound) {
		return p, nil, err
	}
	if err == nil && tag != p.Commit {
		return p, nil, fmt.Errorf("publication tag belongs to another commit")
	}
	releases, err := r.repo.Releases(ctx)
	if err != nil {
		return p, nil, err
	}
	p.NeedRelease = true
	count := 0
	for _, rel := range releases {
		if rel.TagName != p.Tag {
			continue
		}
		count++
		if rel.Prerelease != (p.Branch != "main") {
			return p, nil, fmt.Errorf("release classification differs from the approved channel")
		}
		if !rel.Draft {
			if tag != p.Commit {
				return p, nil, fmt.Errorf("published release has no approved tag")
			}
			if err := r.checkAssets(ctx, rel, files, true); err != nil {
				return p, nil, err
			}
			if !rel.Immutable {
				return p, nil, fmt.Errorf("published release is not immutable")
			}
			p.NeedRelease = false
		} else {
			if !matchingPublicationDraft(rel, p) {
				return p, nil, fmt.Errorf("publication draft identity changed")
			}
			if err := r.checkAssets(ctx, rel, files, false); err != nil {
				return p, nil, err
			}
		}
	}
	if count > 1 {
		return p, nil, fmt.Errorf("multiple releases use the publication tag")
	}
	return p, files, nil
}

// checkAssets hashes downloaded bytes as well as checking GitHub's digest.
// Partial drafts can resume. Only an empty starter may be recovered separately;
// unexpected, duplicate, uploaded-but-changed, or published assets cannot.
func (r *verifiedRelay) checkAssets(ctx context.Context, rel Release, files map[string][]byte, complete bool) error {
	if complete && len(rel.Assets) != len(files) {
		return fmt.Errorf("publication asset set is incomplete")
	}
	seen := map[string]bool{}
	ids := map[int64]bool{}
	for _, a := range rel.Assets {
		b, ok := files[a.Name]
		if !ok || seen[a.Name] || a.ID <= 0 || ids[a.ID] {
			return fmt.Errorf("publication asset metadata changed: %s", a.Name)
		}
		seen[a.Name] = true
		ids[a.ID] = true
		if !complete && rel.Draft && !rel.Immutable && emptyStarter(a) {
			continue
		}
		if a.Digest != "sha256:"+rv.Digest(b) || a.State != "uploaded" {
			return fmt.Errorf("publication asset metadata changed: %s", a.Name)
		}
		actual, err := r.repo.DownloadAsset(ctx, a.ID)
		if err != nil {
			return err
		}
		if len(actual) != len(b) || rv.Digest(actual) != rv.Digest(b) {
			return fmt.Errorf("publication asset bytes changed: %s", a.Name)
		}
	}
	return nil
}

func emptyStarter(a Asset) bool {
	return a.ID > 0 && a.State == "starter" && a.Size == 0 && a.Digest == ""
}

func matchingPublicationDraft(rel Release, p verifiedPlan) bool {
	return rel.ID > 0 && rel.Draft && !rel.Immutable && rel.TagName == p.Tag && rel.TargetCommitish == p.Commit && rel.Prerelease == (p.Branch != "main")
}

// GitHub can retain an empty starter after a failed upload. Recover just those
// IDs in the exact draft. Every deletion gets fresh authority and a fresh draft
// read; changed or uploaded assets are never removed. A lost delete response is
// reconciled by the next invocation's inventory, never by replacing good bytes.
func (r *verifiedRelay) recoverDraftUploads(ctx context.Context, p verifiedPlan, rel Release, files map[string][]byte) (Release, error) {
	for _, a := range rel.Assets {
		if !emptyStarter(a) {
			continue
		}
		if err := r.recheck(ctx, p); err != nil {
			return rel, err
		}
		fresh, err := r.repo.GetRelease(ctx, rel.ID)
		if err != nil {
			return rel, err
		}
		if fresh.ID != rel.ID || !matchingPublicationDraft(fresh, p) {
			return rel, fmt.Errorf("draft changed before starter cleanup")
		}
		matches := 0
		for _, observed := range fresh.Assets {
			if observed.ID == a.ID {
				if observed != a {
					return rel, fmt.Errorf("starter changed before cleanup")
				}
				matches++
			}
		}
		if matches != 1 {
			return rel, fmt.Errorf("starter identity changed before cleanup")
		}
		if err := checkPublicationRefs(ctx, r.repo, p); err != nil {
			return rel, err
		}
		if err = r.repo.DeleteAsset(ctx, a.ID); err != nil && !errors.Is(err, errNotFound) {
			return rel, err
		}
		fresh, err = r.repo.GetRelease(ctx, rel.ID)
		if err != nil {
			return rel, err
		}
		if fresh.ID != rel.ID || !matchingPublicationDraft(fresh, p) {
			return rel, fmt.Errorf("draft changed after starter cleanup")
		}
		for _, observed := range fresh.Assets {
			if observed.ID == a.ID {
				return rel, fmt.Errorf("starter deletion is not confirmed")
			}
		}
	}
	fresh, err := r.repo.GetRelease(ctx, rel.ID)
	if err != nil {
		return rel, err
	}
	if fresh.ID != rel.ID || !matchingPublicationDraft(fresh, p) {
		return rel, fmt.Errorf("draft changed after upload recovery")
	}
	return fresh, r.checkAssets(ctx, fresh, files, false)
}

// Tags bind exact release identity. A moving branch need only contain that
// commit: never rewind a descendant, and never accept divergent/rolled-back refs.
func checkPublicationRefs(ctx context.Context, repo Repo, p verifiedPlan) error {
	tag, err := repo.RefCommit(ctx, "tags/"+p.Tag)
	if err != nil {
		return err
	}
	if tag != p.Commit {
		return fmt.Errorf("publication tag changed")
	}
	head, err := repo.RefCommit(ctx, "heads/"+p.Branch)
	if err != nil {
		return err
	}
	relation, err := repo.Compare(ctx, p.Commit, head)
	if err != nil {
		return err
	}
	if relation != "identical" && relation != "ahead" {
		return fmt.Errorf("publication branch no longer contains approved commit")
	}
	return ctx.Err()
}

// apply never trusts an earlier planning result. Every write has a new live
// authorization check. There is no atomic transaction shared by chain/GitHub;
// post-publication verification reports violations but cannot undo a release.
func (r *verifiedRelay) apply(ctx context.Context) (verifiedPlan, error) {
	p, files, err := r.plan(ctx)
	if err != nil {
		return p, err
	}
	if p.NeedMerge {
		if err := r.recheck(ctx, p); err != nil {
			return p, err
		}
		if err := r.repo.FastForward(ctx, p.Branch, p.Commit); err != nil {
			return p, err
		}
	}
	if !p.NeedRelease {
		return p, r.reconcilePublication(ctx, p, files)
	}
	tag, err := r.repo.RefCommit(ctx, "tags/"+p.Tag)
	if errors.Is(err, errNotFound) {
		if err := r.recheck(ctx, p); err != nil {
			return p, err
		}
		if err := r.repo.CreateTag(ctx, p.Tag, p.Commit); err != nil {
			return p, err
		}
	} else if err != nil {
		return p, err
	} else if tag != p.Commit {
		return p, fmt.Errorf("publication tag changed")
	}
	releases, err := r.repo.Releases(ctx)
	if err != nil {
		return p, err
	}
	var rel Release
	for _, existing := range releases {
		if existing.TagName != p.Tag {
			continue
		}
		if rel.ID != 0 || !existing.Draft {
			return p, fmt.Errorf("publication changed during apply; inspect and retry")
		}
		rel = existing
	}
	if rel.ID == 0 {
		if err := r.recheck(ctx, p); err != nil {
			return p, err
		}
		rel, err = r.repo.CreateDraftRelease(ctx, p.Tag, p.Commit, p.Tag,
			fmt.Sprintf("Authenticated release manifest: `%s`\nSource: `%s` at `%s`\nVerify the manifest, approvals and chain authorization before installation.\n", p.ManifestSHA256, p.Repository, p.Commit), p.Branch != "main")
		if err != nil {
			return p, err
		}
	}
	if !matchingPublicationDraft(rel, p) {
		return p, fmt.Errorf("unexpected publication draft")
	}
	if err := r.checkAssets(ctx, rel, files, false); err != nil {
		return p, err
	}
	// Avoid extra reads on the normal path; recovery is needed only for a
	// known starter. Completion still independently checks every asset below.
	for _, a := range rel.Assets {
		if emptyStarter(a) {
			rel, err = r.recoverDraftUploads(ctx, p, rel, files)
			if err != nil {
				return p, err
			}
			break
		}
	}
	existing := map[string]bool{}
	for _, a := range rel.Assets {
		if a.State == "uploaded" {
			existing[a.Name] = true
		}
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if existing[name] {
			continue
		}
		if err := r.recheck(ctx, p); err != nil {
			return p, err
		}
		a, err := r.repo.UploadAsset(ctx, rel.ID, name, files[name])
		if err != nil {
			return p, err
		}
		if a.Name != name || a.Digest != "sha256:"+rv.Digest(files[name]) || a.State != "uploaded" {
			return p, fmt.Errorf("uploaded asset differs from approved bytes")
		}
	}
	draft, err := r.repo.GetRelease(ctx, rel.ID)
	if err != nil {
		return p, err
	}
	if draft.ID != rel.ID || !matchingPublicationDraft(draft, p) {
		return p, fmt.Errorf("draft changed before publication")
	}
	if err := r.checkAssets(ctx, draft, files, true); err != nil {
		return p, err
	}
	if err := checkPublicationRefs(ctx, r.repo, p); err != nil {
		return p, err
	}
	if err := r.recheck(ctx, p); err != nil {
		return p, err
	}
	pub, err := r.repo.PublishRelease(ctx, rel.ID)
	if err != nil {
		return p, err
	}
	if pub.ID != rel.ID || pub.Draft || !pub.Immutable || pub.TagName != p.Tag || pub.Prerelease != (p.Branch != "main") {
		return p, fmt.Errorf("published release has unexpected identity or is mutable")
	}
	if err := r.checkAssets(ctx, pub, files, true); err != nil {
		return p, err
	}
	return p, r.reconcilePublication(ctx, p, files)
}

// reconcilePublication observes completion independently of a write response.
// It is read-only and grants no authority: apply still checks live governance
// before every mutation. A coordinator must not record completion or roll over
// on the strength of a successful PATCH response alone. Errors leave the
// outcome unresolved for inspection/retry; this never deletes or repairs state.
func (r *verifiedRelay) reconcilePublication(ctx context.Context, p verifiedPlan, files map[string][]byte) error {
	releases, err := r.repo.Releases(ctx)
	if err != nil {
		return err
	}
	var id int64
	for _, rel := range releases {
		if rel.TagName != p.Tag {
			continue
		}
		if id != 0 || rel.ID <= 0 {
			return fmt.Errorf("publication completion has ambiguous release identity")
		}
		id = rel.ID
	}
	if id == 0 {
		return fmt.Errorf("publication completion has no matching release")
	}
	pub, err := r.repo.GetRelease(ctx, id)
	if err != nil {
		return err
	}
	if pub.ID != id || pub.Draft || !pub.Immutable || pub.TagName != p.Tag || pub.Prerelease != (p.Branch != "main") {
		return fmt.Errorf("publication read-back differs from approved release")
	}
	if err := r.checkAssets(ctx, pub, files, true); err != nil {
		return err
	}
	// Read both refs after downloading assets; the branch can change while the
	// release is published or while its bytes are being checked.
	return checkPublicationRefs(ctx, r.repo, p)
}
