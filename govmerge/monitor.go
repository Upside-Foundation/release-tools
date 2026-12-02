package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
)

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Monitor compares the repository with the chain. Anyone can run it with a
// read-only view of both. It reports a violation when:
//
//   - the governed branch is at a commit that no passed proposal names
//     (and that is not the bootstrap commit from before governance);
//   - a tag points at a commit that no passed release proposal names, or the
//     proposal's commit has a different RELEASE_VERSION;
//   - a published release's SHA256SUMS does not hash to the value in the
//     proposal, or its files differ from the ones SHA256SUMS lists.
//
// It reports a warning when the relay has work it has not done yet.
func (r *Relay) Monitor(ctx context.Context, bootstrap string) ([]Problem, error) {
	_, all, probs, err := r.approvedAll(ctx)
	if err != nil {
		return nil, err
	}
	probs = nil // Next, below, reports the same problems
	byCommit := map[string]Approved{}
	for c, ps := range all {
		byCommit[c] = ps[len(ps)-1]
	}

	head, err := r.Repo.RefCommit(ctx, "heads/"+r.Cfg.Branch)
	if err != nil {
		return nil, err
	}
	if _, ok := byCommit[head]; !ok && head != bootstrap {
		probs = append(probs, Problem{Violation: true, Message: fmt.Sprintf("%s is at %s, which no passed proposal names", r.Cfg.Branch, head)})
	}

	tags, err := r.Repo.Tags(ctx)
	if err != nil {
		return nil, err
	}
	approvedTag := map[string]Approved{}
	tagProposals := map[string][]Approved{}
	names := make([]string, 0, len(tags))
	for n := range tags {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, tag := range names {
		commit := tags[tag]
		a, ok := byCommit[commit]
		if !ok {
			probs = append(probs, Problem{Violation: true, Message: fmt.Sprintf("tag %s points at %s, which no passed proposal names", tag, commit)})
			continue
		}
		if !anySums(all[commit]) {
			probs = append(probs, Problem{Proposal: a.Proposal.ID, Violation: true, Message: fmt.Sprintf("tag %s points at %s, which no proposal approved as a release", tag, commit)})
			continue
		}
		v, err := r.releaseVersion(ctx, commit)
		var ref refusal
		if err != nil && !errors.As(err, &ref) {
			return nil, err
		}
		if v != tag {
			probs = append(probs, Problem{Proposal: a.Proposal.ID, Violation: true, Message: fmt.Sprintf("tag %s points at a commit whose %s is %q", tag, ReleaseVersionFile, v)})
			continue
		}
		approvedTag[tag] = a
		tagProposals[tag] = all[commit]
	}

	releases, err := r.Repo.Releases(ctx)
	if err != nil {
		return nil, err
	}
	for _, rel := range releases {
		if rel.Draft {
			continue
		}
		a, ok := approvedTag[rel.TagName]
		if !ok {
			probs = append(probs, Problem{Violation: true, Message: fmt.Sprintf("release %s has no approved tag behind it", rel.TagName)})
			continue
		}
		if msg := r.checkRelease(ctx, rel, tagProposals[rel.TagName]); msg != "" {
			probs = append(probs, Problem{Proposal: a.Proposal.ID, Violation: true, Message: fmt.Sprintf("release %s: %s", rel.TagName, msg)})
		}
		if !rel.Immutable {
			probs = append(probs, Problem{Proposal: a.Proposal.ID, Message: fmt.Sprintf("release %s is not marked immutable; turn on immutable releases for the repository", rel.TagName)})
		}
	}

	act, nprobs, err := r.Next(ctx)
	if err != nil {
		return nil, err
	}
	probs = append(probs, nprobs...)
	if act != nil {
		probs = append(probs, Problem{Proposal: act.Proposal, Message: fmt.Sprintf("relay has not applied this yet (merge %v, release %v)", act.NeedMerge, act.NeedRelease)})
	}
	return dedupe(probs), nil
}

func anySums(ps []Approved) bool {
	for _, a := range ps {
		if a.Merge.Sums != "" {
			return true
		}
	}
	return false
}

// checkRelease accepts a release whose SHA256SUMS matches any passed proposal
// for its commit.
func (r *Relay) checkRelease(ctx context.Context, rel Release, ps []Approved) string {
	var sumsAsset *Asset
	assets := map[string]Asset{}
	for i := range rel.Assets {
		if _, duplicate := assets[rel.Assets[i].Name]; duplicate {
			return fmt.Sprintf("duplicate release asset %s", rel.Assets[i].Name)
		}
		assets[rel.Assets[i].Name] = rel.Assets[i]
		if rel.Assets[i].Name == "SHA256SUMS" {
			sumsAsset = &rel.Assets[i]
		}
	}
	if sumsAsset == nil {
		return "has no SHA256SUMS file"
	}
	b, err := r.Repo.DownloadAsset(ctx, sumsAsset.ID)
	if err != nil {
		return "cannot download SHA256SUMS: " + err.Error()
	}
	got := sha256Hex(b)
	matched := false
	var named []string
	for _, a := range ps {
		named = append(named, a.Merge.Sums)
		matched = matched || got == a.Merge.Sums
	}
	if !matched {
		return fmt.Sprintf("SHA256SUMS hashes to %s; passed proposals for this commit name %v", got, named)
	}
	sums, err := ParseSums(b)
	if err != nil {
		return err.Error()
	}
	if len(assets) != len(sums)+1 {
		return fmt.Sprintf("has %d files, SHA256SUMS lists %d plus itself", len(assets), len(sums))
	}
	for name, h := range sums {
		as, ok := assets[name]
		if !ok {
			return fmt.Sprintf("SHA256SUMS lists %s but the release has no such file", name)
		}
		if as.Digest != "sha256:"+h {
			return fmt.Sprintf("%s has digest %q, SHA256SUMS says %s", name, as.Digest, h)
		}
		// Hash the bytes actually served instead of trusting GitHub's
		// digest, so a monitor off GitHub can detect GitHub misbehaving.
		b, err := r.Repo.DownloadAsset(ctx, as.ID)
		if err != nil {
			return fmt.Sprintf("cannot download %s: %v", name, err)
		}
		if got := sha256Hex(b); got != h {
			return fmt.Sprintf("%s downloads with sha256 %s, SHA256SUMS says %s", name, got, h)
		}
	}
	return ""
}

func dedupe(ps []Problem) []Problem {
	seen := map[string]bool{}
	var out []Problem
	for _, p := range ps {
		k := p.String()
		if !seen[k] {
			seen[k] = true
			out = append(out, p)
		}
	}
	return out
}
