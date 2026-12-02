package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ReleaseVersionFile names the file that makes a commit a release. Its only
// content is the tag, e.g. "v2.0.0". The version is part of the commit, so
// the candidate build, the vote, and the relay's build all see the same one.
const ReleaseVersionFile = "RELEASE_VERSION"

// Repo is what the relay and the monitor need from the code host.
type Repo interface {
	RefCommit(ctx context.Context, ref string) (string, error)
	Compare(ctx context.Context, base, head string) (string, error)
	FileAt(ctx context.Context, path, commit string) ([]byte, error)
	FastForward(ctx context.Context, branch, commit string) error
	Releases(ctx context.Context) ([]Release, error)
	Tags(ctx context.Context) (map[string]string, error)
	CreateDraftRelease(ctx context.Context, tag, commit, name, notes string, prerelease bool) (Release, error)
	UploadAsset(ctx context.Context, releaseID int64, name string, data []byte) (Asset, error)
	DeleteAsset(ctx context.Context, id int64) error
	PublishRelease(ctx context.Context, id int64) (Release, error)
	DeleteRelease(ctx context.Context, id int64) error
	DownloadAsset(ctx context.Context, id int64) ([]byte, error)
	CreateTag(ctx context.Context, tag, commit string) error
	GetRelease(ctx context.Context, id int64) (Release, error)
}

type ProposalSource interface {
	PassedProposals(ctx context.Context) ([]Proposal, error)
}

type Config struct {
	Repo   string // owner/name, must equal the proposal's repo field
	Branch string // the governed branch, "main"
	// MaxAge bounds how long after its vote a proposal can still move the
	// branch, so an old approval cannot be replayed into a changed tree.
	MaxAge time.Duration
	// ChainURL is shown in release notes so readers can look the proposal up.
	ChainURL string
	Now      func() time.Time
}

// Approved is a passed proposal that asks for a merge to this repository.
type Approved struct {
	Proposal Proposal
	Merge    Merge
}

// Problem is something the relay refused to do or the monitor found wrong.
// Violation means the repository disagrees with the chain; the others mean a
// proposal cannot be applied as written or the relay is behind.
type Problem struct {
	Proposal  uint64 `json:"proposal,omitempty"`
	Violation bool   `json:"violation"`
	Message   string `json:"message"`
}

func (p Problem) String() string {
	kind := "warning"
	if p.Violation {
		kind = "VIOLATION"
	}
	if p.Proposal != 0 {
		return fmt.Sprintf("%s: proposal %d: %s", kind, p.Proposal, p.Message)
	}
	return kind + ": " + p.Message
}

// Action is the one thing the relay will do next.
type Action struct {
	Proposal    uint64 `json:"proposal"`
	Commit      string `json:"commit"`
	Version     string `json:"version,omitempty"`
	NeedMerge   bool   `json:"need_merge"`
	NeedRelease bool   `json:"need_release"`
}

type Relay struct {
	Chain ProposalSource
	Repo  Repo
	Cfg   Config
}

func (r *Relay) now() time.Time {
	if r.Cfg.Now != nil {
		return r.Cfg.Now()
	}
	return time.Now()
}

// approved returns the passed proposals that ask for a merge to this repo,
// in proposal order, and problems for any that mention a merge but are
// malformed.
func (r *Relay) approved(ctx context.Context) ([]Approved, []Problem, error) {
	latest, _, probs, err := r.approvedAll(ctx)
	return latest, probs, err
}

// stillLatest reports whether id is still the latest passed proposal for
// commit. Apply uses it after slow work so a replacement that passed meanwhile
// wins before anything irreversible happens.
func (r *Relay) stillLatest(ctx context.Context, id uint64, commit string) (bool, error) {
	current, _, err := r.approved(ctx)
	if err != nil {
		return false, err
	}
	for i := range current {
		if current[i].Proposal.ID == id && current[i].Merge.Commit == commit {
			return true, nil
		}
	}
	return false, nil
}

// approvedAll returns, for each commit, the latest passed proposal that
// names it, in proposal order, and also every passed proposal per commit.
//
// The latest vote on a commit is the one the relay acts on until the commit's
// release is published. So a proposal whose release files turn out wrong does
// not block the queue for good: a new proposal for the same commit replaces
// it, with corrected files, or with none to cancel the release. Once a
// release is published nothing more happens for that commit, and the monitor
// accepts it if its files match any passed proposal for the commit, since
// every one of them was voted on.
func (r *Relay) approvedAll(ctx context.Context) ([]Approved, map[string][]Approved, []Problem, error) {
	ps, err := r.Chain.PassedProposals(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	var out []Approved
	var probs []Problem
	for _, p := range ps {
		m, err := ParseMetadata(p.Metadata)
		if err != nil {
			probs = append(probs, Problem{Proposal: p.ID, Message: err.Error()})
			continue
		}
		if m == nil || m.Repo != r.Cfg.Repo {
			continue
		}
		out = append(out, Approved{Proposal: p, Merge: *m})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Proposal.ID < out[j].Proposal.ID })
	all := map[string][]Approved{}
	for _, a := range out {
		all[a.Merge.Commit] = append(all[a.Merge.Commit], a)
	}
	var latest []Approved
	for _, a := range out {
		ps := all[a.Merge.Commit]
		if last := ps[len(ps)-1]; last.Proposal.ID != a.Proposal.ID {
			probs = append(probs, Problem{Proposal: a.Proposal.ID, Message: fmt.Sprintf("replaced by proposal %d for the same commit", last.Proposal.ID)})
			continue
		}
		latest = append(latest, a)
	}
	return latest, all, probs, nil
}

// refusal is a permanent reason not to apply a proposal: the proposal or
// the commit it names is wrong, and asking again will not change that. Any
// other error (a network failure, a GitHub 5xx) stops the whole run, so a
// passing failure never lets a later proposal go ahead of an earlier one.
type refusal string

func (e refusal) Error() string { return string(e) }

func refusef(format string, args ...any) error { return refusal(fmt.Sprintf(format, args...)) }

// badRelease marks a passed proposal whose upgrade checksums disagree with an
// already published release. Unlike an ordinary refusal, the repository is
// inconsistent with the chain, so the monitor must exit as a violation.
type badRelease string

func (e badRelease) Error() string { return string(e) }

// releaseVersion reads RELEASE_VERSION at the commit; "" means not a release.
func (r *Relay) releaseVersion(ctx context.Context, commit string) (string, error) {
	b, err := r.Repo.FileAt(ctx, ReleaseVersionFile, commit)
	if errors.Is(err, errNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(b))
	if !versionRe.MatchString(v) {
		return "", refusef("%s at %s is %q, not a vMAJOR.MINOR.PATCH tag", ReleaseVersionFile, commit[:12], v)
	}
	return v, nil
}

// releaseOf returns the version a commit releases, or "" if it releases
// nothing. RELEASE_VERSION stays in the tree after a release, so a commit is a
// release only if its version's tag does not exist yet or already points at
// that commit. A version whose tag points elsewhere is left over from an
// earlier release.
func (r *Relay) releaseOf(ctx context.Context, commit string) (string, error) {
	v, err := r.releaseVersion(ctx, commit)
	if err != nil || v == "" {
		return "", err
	}
	tc, err := r.Repo.RefCommit(ctx, "tags/"+v)
	switch {
	case errors.Is(err, errNotFound):
		return v, nil
	case err != nil:
		return "", err
	case tc == commit:
		return v, nil
	}
	return "", nil
}

// check validates one approved proposal against the commit it names, apart
// from the build output, which only Apply has.
func (r *Relay) check(ctx context.Context, a Approved, history []Approved) (version string, err error) {
	version, err = r.releaseOf(ctx, a.Merge.Commit)
	if err != nil {
		return "", err
	}
	if version == "" && a.Merge.Sums != "" {
		return "", refusef("proposal names a SHA256SUMS hash but the commit is not a new release (no %s, or its tag already exists elsewhere)", ReleaseVersionFile)
	}
	_, names, isUpgrade, planErr := a.Proposal.UpgradeChecksums()
	if isUpgrade && version == "" {
		return "", refusef("software upgrade proposal names a commit that is not a release")
	}
	if isUpgrade {
		// The build checks a new release's checksums before it is published.
		// A later upgrade proposal for an already-published release would
		// otherwise never be checked, so check it against the published files.
		releases, err := r.Repo.Releases(ctx)
		if err != nil {
			return "", err
		}
		var published *Release
		for i := range releases {
			if releases[i].TagName == version && !releases[i].Draft {
				published = &releases[i]
				break
			}
		}
		if published == nil {
			if planErr != nil {
				return "", refusal(planErr.Error())
			}
			if len(names) != 1 || names[0] != version {
				return "", refusef("upgrade plan name does not match release version %s", version)
			}
			if a.Merge.Sums == "" {
				return "", refusef("software upgrade proposal cancels the release but no release was published")
			}
		} else {
			sums, err := r.publishedSums(ctx, *published, history)
			if err != nil {
				return "", err
			}
			if err := checkUpgradeSums(a.Proposal, sums, version); err != nil {
				return "", badRelease(err.Error())
			}
		}
	} else if planErr != nil {
		return "", refusal(planErr.Error())
	}
	if version != "" && a.Merge.Sums == "" && !anySums(history) {
		return "", refusef("commit has %s %s but no SHA256SUMS was previously voted for this release", ReleaseVersionFile, version)
	}
	return version, nil
}

// publishedSums returns the SHA256SUMS of a published release after checking
// that it is the asset the release carries.
func (r *Relay) publishedSums(ctx context.Context, rel Release, history []Approved) (Sums, error) {
	var asset *Asset
	for i := range rel.Assets {
		if rel.Assets[i].Name == "SHA256SUMS" {
			if asset != nil {
				return nil, badRelease("published release has duplicate SHA256SUMS files")
			}
			asset = &rel.Assets[i]
		}
	}
	if asset == nil {
		return nil, badRelease("published release has no SHA256SUMS file")
	}
	b, err := r.Repo.DownloadAsset(ctx, asset.ID)
	if err != nil {
		return nil, err
	}
	digest := sha256Hex(b)
	for _, vote := range history {
		if vote.Merge.Sums == digest {
			sums, err := ParseSums(b)
			if err != nil {
				return nil, badRelease(err.Error())
			}
			return sums, nil
		}
	}
	return nil, badRelease("published SHA256SUMS does not match a passed release vote for this commit")
}

// Next decides the single next action: the lowest-numbered approved proposal
// that is either not merged yet (and can be fast-forwarded) or merged but
// missing its release. It never acts; Apply does, after checking again.
func (r *Relay) Next(ctx context.Context) (*Action, []Problem, error) {
	approved, history, probs, err := r.approvedAll(ctx)
	if err != nil {
		return nil, nil, err
	}
	head, err := r.Repo.RefCommit(ctx, "heads/"+r.Cfg.Branch)
	if err != nil {
		return nil, nil, err
	}
	var next *Action
	var releases []Release
	tags := map[string]string{}
	for _, a := range approved {
		id, commit := a.Proposal.ID, a.Merge.Commit
		rel, err := r.Repo.Compare(ctx, head, commit)
		if errors.Is(err, errNotFound) {
			probs = append(probs, Problem{Proposal: id, Message: fmt.Sprintf("commit %s does not exist in %s", commit, r.Cfg.Repo)})
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		merged := rel == "identical" || rel == "behind"
		if !merged && rel != "ahead" {
			probs = append(probs, Problem{Proposal: id, Message: fmt.Sprintf("commit %s has %s from %s; it can no longer be merged by fast-forward", commit[:12], rel, r.Cfg.Branch)})
			continue
		}
		version, err := r.check(ctx, a, history[commit])
		var bad badRelease
		if errors.As(err, &bad) {
			probs = append(probs, Problem{Proposal: id, Violation: true, Message: err.Error()})
			continue
		}
		var ref refusal
		if errors.As(err, &ref) {
			probs = append(probs, Problem{Proposal: id, Message: err.Error()})
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if !merged {
			if age := r.now().Sub(a.Proposal.VotingEndTime); age > r.Cfg.MaxAge {
				probs = append(probs, Problem{Proposal: id, Message: fmt.Sprintf("vote ended %s ago, past the %s limit; submit a new proposal", age.Round(time.Hour), r.Cfg.MaxAge)})
				continue
			}
		}
		// A release proposal carries a SHA256SUMS hash; a proposal without
		// one for the same commit cancels the release but still merges.
		needRelease := false
		if version != "" && a.Merge.Sums != "" {
			if releases == nil {
				if releases, err = r.Repo.Releases(ctx); err != nil {
					return nil, nil, err
				}
				if tags, err = r.Repo.Tags(ctx); err != nil {
					return nil, nil, err
				}
			}
			if tc, ok := tags[version]; ok && tc != commit {
				probs = append(probs, Problem{Proposal: id, Message: fmt.Sprintf("tag %s already exists at %s", version, tc[:12])})
				continue
			}
			needRelease = !hasPublished(releases, version)
		}
		// Keep scanning after the first action so that every refused
		// proposal is reported now, not only once the ones before it apply.
		if (!merged || needRelease) && next == nil {
			next = &Action{Proposal: id, Commit: commit, Version: version, NeedMerge: !merged, NeedRelease: needRelease}
		}
	}
	return next, probs, nil
}

func hasPublished(rs []Release, tag string) bool {
	for _, rel := range rs {
		if rel.TagName == tag && !rel.Draft {
			return true
		}
	}
	return false
}

// Apply carries out the next action for proposal id. It recomputes Next from
// the chain and the repository rather than trusting the planning job, and for
// a release it hashes the files in artifactsDir and requires that they match
// the SHA256SUMS hash the proposal named.
func (r *Relay) Apply(ctx context.Context, id uint64, artifactsDir string) (*Action, error) {
	act, _, err := r.Next(ctx)
	if err != nil {
		return nil, err
	}
	if act == nil || act.Proposal != id {
		return nil, fmt.Errorf("proposal %d is not the next action; nothing done", id)
	}
	approved, _, err := r.approved(ctx)
	if err != nil {
		return nil, err
	}
	var a *Approved
	for i := range approved {
		if approved[i].Proposal.ID == id {
			a = &approved[i]
		}
	}
	if a == nil || a.Merge.Commit != act.Commit {
		return nil, fmt.Errorf("proposal %d changed between checks; nothing done", id)
	}

	var sums Sums
	if act.NeedRelease {
		if artifactsDir == "" {
			return nil, fmt.Errorf("proposal %d needs a release but no artifacts directory was given", id)
		}
		if sums, err = BuildSums(artifactsDir); err != nil {
			return nil, err
		}
		if got := sums.Digest(); got != a.Merge.Sums {
			return nil, fmt.Errorf("built SHA256SUMS hashes to %s, proposal %d names %s; the build is not reproducible or not the voted commit; nothing done", got, id, a.Merge.Sums)
		}
		if err := checkUpgradeSums(a.Proposal, sums, act.Version); err != nil {
			return nil, err
		}
		// Hashing and checking release files can take a while. A replacement
		// vote for the same commit may pass meanwhile and must win before the
		// branch moves or anything immutable is published.
		stillLatest, err := r.stillLatest(ctx, id, act.Commit)
		if err != nil {
			return nil, err
		}
		if !stillLatest {
			return nil, fmt.Errorf("proposal %d changed between checks; nothing done", id)
		}
	}

	if act.NeedMerge {
		if err := r.Repo.FastForward(ctx, r.Cfg.Branch, act.Commit); err != nil {
			return nil, fmt.Errorf("fast-forward %s to %s: %w", r.Cfg.Branch, act.Commit, err)
		}
	}
	if act.NeedRelease {
		if err := r.release(ctx, *a, act.Version, artifactsDir, sums); err != nil {
			return nil, err
		}
	}
	return act, nil
}

// checkUpgradeSums requires every binary a software upgrade hands to
// cosmovisor to be one of the release files the vote approved, for the
// version and platform the release build produces.
func checkUpgradeSums(p Proposal, sums Sums, version string) error {
	want, names, isUpgrade, err := p.UpgradeChecksums()
	if err != nil || !isUpgrade {
		return err
	}
	for _, name := range names {
		if name != version {
			return fmt.Errorf("proposal %d: upgrade plan name %q does not match release version %s; nothing done", p.ID, name, version)
		}
	}
	binary := "upsided-" + version + "-linux-amd64"
	for platform, h := range want {
		if sums[binary] != h {
			return fmt.Errorf("proposal %d: upgrade binary for %s (sha256 %s) is not in the release's SHA256SUMS under %s; nothing done", p.ID, platform, h, binary)
		}
	}
	return nil
}

// release publishes the approved files under the approved tag.
//
// Anyone with write access can edit a draft release, so the order matters.
// The tag is created first, by the relay alone, and tags can never move; the
// release is then attached to that tag, so its commit cannot be changed. The
// draft's files are checked just before publishing, and the published
// release is checked again after. A change made in the short gap between the
// last check and publishing is caught by that second check and by every
// monitor, but cannot be undone, because published releases are immutable.
func (r *Relay) release(ctx context.Context, a Approved, version, dir string, sums Sums) error {
	commit := a.Merge.Commit
	// Freeze the bytes now, before the tag exists, so the uploaded files are
	// exactly the ones SHA256SUMS names even if the artifact directory changes.
	files := map[string][]byte{"SHA256SUMS": sums.Bytes()}
	for name, h := range sums {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if got := sha256Hex(b); got != h {
			return fmt.Errorf("artifact %s changed after SHA256SUMS check: sha256 %s, SHA256SUMS says %s; nothing published", name, got, h)
		}
		files[name] = b
	}
	want := map[string]string{}
	names := make([]string, 0, len(files))
	for n, b := range files {
		names = append(names, n)
		want[n] = "sha256:" + sha256Hex(b)
	}
	sort.Strings(names)

	tc, err := r.Repo.RefCommit(ctx, "tags/"+version)
	switch {
	case errors.Is(err, errNotFound):
		latest, err := r.stillLatest(ctx, a.Proposal.ID, commit)
		if err != nil {
			return err
		}
		if !latest {
			return fmt.Errorf("proposal %d changed before tagging; no tag created", a.Proposal.ID)
		}
		if err := r.Repo.CreateTag(ctx, version, commit); err != nil {
			return fmt.Errorf("create tag %s: %w", version, err)
		}
	case err != nil:
		return err
	case tc != commit:
		return fmt.Errorf("tag %s is at %s, not %s; nothing published", version, tc, commit)
	}

	existing, err := r.Repo.Releases(ctx)
	if err != nil {
		return err
	}
	// A draft left by an earlier run that failed partway is discarded and
	// rebuilt; drafts are not public and nothing refers to them.
	for _, rel := range existing {
		if rel.TagName == version && rel.Draft {
			if err := r.Repo.DeleteRelease(ctx, rel.ID); err != nil {
				return err
			}
		}
	}
	rel, err := r.Repo.CreateDraftRelease(ctx, version, commit, version, r.notes(a, version, sums), false)
	if err != nil {
		return err
	}
	for _, name := range names {
		asset, err := r.Repo.UploadAsset(ctx, rel.ID, name, files[name])
		if err != nil {
			return fmt.Errorf("upload %s: %w", name, err)
		}
		if asset.Name != name || asset.Digest != want[name] {
			return fmt.Errorf("GitHub stored %s as %q with digest %q, expected %s; release left as draft", name, asset.Name, asset.Digest, want[name])
		}
	}

	draft, err := r.Repo.GetRelease(ctx, rel.ID)
	if err != nil {
		return err
	}
	if msg := releaseMismatch(draft, version, want); msg != "" || !draft.Draft {
		return fmt.Errorf("draft release %s changed before publishing (%s); left as draft", version, msg)
	}
	// Uploads can take a while. If a replacement vote passed meanwhile, do not
	// make this one immutable; the draft and tag are reused on the next run.
	stillLatest, err := r.stillLatest(ctx, a.Proposal.ID, commit)
	if err != nil {
		return err
	}
	if !stillLatest {
		return fmt.Errorf("proposal %d changed before publishing; release %s left as draft", a.Proposal.ID, version)
	}
	pub, err := r.Repo.PublishRelease(ctx, rel.ID)
	if err != nil {
		return err
	}
	if msg := releaseMismatch(pub, version, want); msg != "" || pub.Draft {
		return fmt.Errorf("published release %s does not match the vote: %s", version, msg)
	}
	if tc, err := r.Repo.RefCommit(ctx, "tags/"+version); err != nil || tc != commit {
		return fmt.Errorf("after publishing, tag %s is at %q (%v), not %s", version, tc, err, commit)
	}
	return nil
}

// releaseMismatch compares a release's tag and files with the expected ones,
// by name and by the digest GitHub computed. It returns "" if they match.
func releaseMismatch(rel Release, tag string, want map[string]string) string {
	if rel.TagName != tag {
		return fmt.Sprintf("tag is %s", rel.TagName)
	}
	if len(rel.Assets) != len(want) {
		return fmt.Sprintf("has %d files, expected %d", len(rel.Assets), len(want))
	}
	seen := map[string]bool{}
	for _, as := range rel.Assets {
		d, ok := want[as.Name]
		if !ok {
			return fmt.Sprintf("has unexpected file %s", as.Name)
		}
		if seen[as.Name] {
			return fmt.Sprintf("has file %s more than once", as.Name)
		}
		if as.Digest != d {
			return fmt.Sprintf("file %s has digest %q, expected %q", as.Name, as.Digest, d)
		}
		seen[as.Name] = true
	}
	return ""
}

func (r *Relay) notes(a Approved, version string, sums Sums) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Approved by on-chain governance proposal %d: %s\n\n", a.Proposal.ID, a.Proposal.Title)
	fmt.Fprintf(&b, "- Commit: `%s`\n", a.Merge.Commit)
	fmt.Fprintf(&b, "- Vote ended: %s\n", a.Proposal.VotingEndTime.Format(time.RFC3339))
	fmt.Fprintf(&b, "- SHA-256 of SHA256SUMS (in the proposal metadata): `%s`\n", a.Merge.Sums)
	if r.Cfg.ChainURL != "" {
		fmt.Fprintf(&b, "- Proposal: %s/cosmos/gov/v1/proposals/%d\n", strings.TrimRight(r.Cfg.ChainURL, "/"), a.Proposal.ID)
	}
	fmt.Fprintf(&b, "\n```\n%s```\n\n", sums.Bytes())
	b.WriteString("To check this release: rebuild with `scripts/build-release.sh " + version + "` at the commit above, " +
		"compare with SHA256SUMS, and compare `sha256sum SHA256SUMS` with the proposal's metadata. " +
		"See docs/governance-merge.md.\n")
	return b.String()
}
