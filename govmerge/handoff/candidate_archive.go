package handoff

import (
	"fmt"
	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"os"
	"syscall"
	"time"
)

type CandidateArchiveResult struct {
	Schema          string           `json:"schema"`
	Scope           string           `json:"scope"`
	CandidateSHA256 string           `json:"candidate_sha256"`
	SelectionSHA256 string           `json:"selection_sha256"`
	Archives        []ArchiveReceipt `json:"archives"`
}

// ArchiveCandidateReviews retires redundant reviewer inputs only after the
// immutable signed selection and every downstream input package exist intact.
// It leaves approvals, submission/publication jobs and service state untouched.
// Historical verification permits retention after expiry; it is never used to
// authorize signing, a transaction, metadata activation or publication.
func ArchiveCandidateReviews(c CandidateTransport, profile, raw, bundle []byte, files map[string][]byte) (CandidateArchiveResult, error) {
	return archiveCandidateReviews(c, profile, raw, bundle, files, nil)
}
func archiveCandidateReviews(c CandidateTransport, profile, raw, bundle []byte, files map[string][]byte, step func(string) error) (CandidateArchiveResult, error) {
	result := CandidateArchiveResult{Schema: "upside-candidate-review-archive/1", Scope: "review-input-retention-only", CandidateSHA256: c.CandidateSHA256, Archives: []ArchiveReceipt{}}
	cfg, _ := rv.Canonical(c)
	if _, err := ParseCandidateTransport(cfg, rv.Digest(cfg)); err != nil {
		return result, err
	}
	prerelease, err := sub.IsPrereleasePreparation(profile, c.ProfileSHA256)
	if err != nil {
		return result, err
	}
	if prerelease != (c.Schema == "upside-prerelease-transport/1") {
		return result, fmt.Errorf("candidate preparation path differs from transport role")
	}
	var candidate sub.Candidate
	if err = Exact(raw, sub.MaxDocument, &candidate); err != nil {
		return result, err
	}
	reference := candidate.Admission.NotBefore
	if prerelease {
		reference = candidate.NotBefore
	}
	at, err := time.Parse(time.RFC3339, reference)
	if err != nil {
		return result, err
	}
	for _, reviewer := range c.Reviewers {
		if _, err = sub.ReviewCandidateSigning(sub.CandidateSigningInput{Profile: profile, ProfileSHA256: c.ProfileSHA256, Candidate: raw, CandidateSHA256: c.CandidateSHA256, Files: files, CIBundle: bundle, CIBundleSHA256: c.CIBundleSHA256, CIConfigSHA256: c.CIConfigSHA256, Role: reviewer.Role, Identity: reviewer.Identity}, at); err != nil {
			return result, err
		}
	}
	collected, err := os.OpenRoot(c.ApprovalsDirectory)
	if err != nil {
		return result, err
	}
	defer collected.Close()
	lock, err := collected.OpenFile(".candidate-lock", os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return result, err
	}
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return result, fmt.Errorf("invalid candidate delivery lock")
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return result, fmt.Errorf("candidate delivery still active: %w", err)
	}
	selection, err := cf.ReadAt(collected, c.CandidateSHA256+".selection.json", 1<<20)
	if err != nil {
		return result, err
	}
	request, err := SelectedRequest(profile, c.ProfileSHA256, raw, c.CandidateSHA256, files, selection, at)
	if err != nil {
		return result, err
	}
	result.SelectionSHA256 = rv.Digest(selection)
	job, destinations, _, err := candidateDelivery(c, request, files, selection)
	if err != nil {
		return result, err
	}
	// Validate the entire selected set before moving any reviewer copy. Every
	// artifact, selected approval and downstream receipt must still be retained.
	for _, dir := range destinations {
		if err = CheckRetainedDelivery(dir, c.CandidateSHA256, job); err != nil {
			return result, err
		}
	}
	reviewFiles := map[string][]byte{"candidate.json": raw, "ci.json": bundle}
	for name, b := range files {
		reviewFiles["artifacts/"+name] = b
	}
	for _, reviewer := range c.Reviewers {
		if err = CheckRetainedDelivery(reviewer.Inbox, c.CandidateSHA256, reviewFiles); err != nil {
			return result, err
		}
	}
	for _, reviewer := range c.Reviewers {
		receipt, err := archiveDelivery(reviewer.Inbox, c.CandidateSHA256, reviewFiles, step)
		if err != nil {
			return result, err
		}
		result.Archives = append(result.Archives, receipt)
		if step != nil {
			if err = step("reviewer-archive-complete"); err != nil {
				return result, err
			}
		}
	}
	return result, nil
}
