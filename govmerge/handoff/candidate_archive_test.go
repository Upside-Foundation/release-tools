package handoff

import (
	"bytes"
	"errors"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func selectCandidate(t *testing.T, c CandidateTransport, p, raw, bundle []byte, files map[string][]byte, now time.Time) {
	t.Helper()
	if _, err := CandidateStep(c, p, raw, bundle, files, now); err != nil {
		t.Fatal(err)
	}
	for _, r := range c.Reviewers {
		if r.Identity != "maintainer-3" {
			sign(t, c, p, raw, bundle, files, now, r)
		}
	}
	if report, err := CandidateStep(c, p, raw, bundle, files, now); err != nil || report.RequestSHA256 == "" && report.PackageSHA256 == "" {
		t.Fatal(report, err)
	}
}
func TestCandidateReviewArchiveAllChannels(t *testing.T) {
	for _, channel := range []string{"main", "dev", "testnet"} {
		t.Run(channel, func(t *testing.T) {
			c, p, raw, bundle, files, now := fixtureChannel(t, channel)
			selectCandidate(t, c, p, raw, bundle, files, now)
			selection := read(t, filepath.Join(c.ApprovalsDirectory, c.CandidateSHA256+".selection.json"))
			// Normal transport correctly rejects expiry; archival uses historical
			// signature checks solely to retain already delivered inputs.
			if _, err := CandidateStep(c, p, raw, bundle, files, now.Add(365*24*time.Hour)); err == nil {
				t.Fatal("expired candidate became actionable")
			}
			result, err := ArchiveCandidateReviews(c, p, raw, bundle, files)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Archives) != len(c.Reviewers) || result.SelectionSHA256 != rv.Digest(selection) {
				t.Fatal(result)
			}
			again, err := ArchiveCandidateReviews(c, p, raw, bundle, files)
			if err != nil || !bytes.Equal(canon(t, result), canon(t, again)) {
				t.Fatal("exact restart", err)
			}
			if !bytes.Equal(selection, read(t, filepath.Join(c.ApprovalsDirectory, c.CandidateSHA256+".selection.json"))) {
				t.Fatal("selected approval set changed")
			}
			for _, r := range c.Reviewers {
				if _, err := os.Lstat(filepath.Join(r.Inbox, c.CandidateSHA256)); !os.IsNotExist(err) {
					t.Fatal("active reviewer delivery remains")
				}
				if err := Retired(r.Inbox, c.CandidateSHA256); !errors.Is(err, ErrArchived) {
					t.Fatal("no retirement marker", err)
				}
			}
			if _, err := CandidateStep(c, p, raw, bundle, files, now); err != nil {
				t.Fatal("review archival broke downstream delivery", err)
			}
			request, err := SelectedRequest(p, c.ProfileSHA256, raw, c.CandidateSHA256, files, selection, now)
			if err != nil {
				t.Fatal(err)
			}
			job, destinations, _, err := candidateDelivery(c, request, files, selection)
			if err != nil {
				t.Fatal(err)
			}
			// Previously archived downstream inputs also count as retained exact data.
			for _, dir := range destinations {
				if _, err := ArchiveDelivery(dir, c.CandidateSHA256, job); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := ArchiveCandidateReviews(c, p, raw, bundle, files); err != nil {
				t.Fatal("retained downstream archive rejected", err)
			}
		})
	}
}
func TestCandidateReviewArchiveRefusesIncompleteSelection(t *testing.T) {
	for _, kind := range []string{"unselected", "missing-selection", "bad-selection", "missing-downstream", "changed-downstream", "changed-review", "bad-ci", "wrong-profile"} {
		t.Run(kind, func(t *testing.T) {
			c, p, raw, bundle, files, now := fixture(t)
			if kind == "unselected" {
				if _, err := CandidateStep(c, p, raw, bundle, files, now); err != nil {
					t.Fatal(err)
				}
			} else {
				selectCandidate(t, c, p, raw, bundle, files, now)
			}
			switch kind {
			case "missing-selection":
				os.Remove(filepath.Join(c.ApprovalsDirectory, c.CandidateSHA256+".selection.json"))
			case "bad-selection":
				write(t, filepath.Join(c.ApprovalsDirectory, c.CandidateSHA256+".selection.json"), []byte("{}\n"))
			case "missing-downstream":
				os.Remove(filepath.Join(c.SubmissionJobs[1], c.CandidateSHA256, "delivery.json"))
			case "changed-downstream":
				write(t, filepath.Join(c.SubmissionJobs[1], c.CandidateSHA256, "request.json"), []byte("{}\n"))
			case "changed-review":
				write(t, filepath.Join(c.Reviewers[len(c.Reviewers)-1].Inbox, c.CandidateSHA256, "ci.json"), []byte("{}\n"))
			case "bad-ci":
				bundle = []byte("{}\n")
			case "wrong-profile":
				c.ProfileSHA256 = rv.Digest([]byte("wrong"))
			}
			if _, err := ArchiveCandidateReviews(c, p, raw, bundle, files); err == nil {
				t.Fatal("incomplete review set retired")
			}
			for _, r := range c.Reviewers {
				if _, err := os.Lstat(filepath.Join(r.Inbox, c.CandidateSHA256+".archive.json")); !os.IsNotExist(err) {
					t.Fatal("partial retirement before validation")
				}
			}
		})
	}
}

func TestCandidateReviewArchiveProcessDeath(t *testing.T) {
	if dir := os.Getenv("CANDIDATE_ARCHIVE_CRASH"); dir != "" {
		c, err := ParseCandidateTransport(read(t, filepath.Join(dir, "config.json")), os.Getenv("CANDIDATE_ARCHIVE_PIN"))
		if err != nil {
			t.Fatal(err)
		}
		raw := read(t, filepath.Join(dir, "candidate.json"))
		p := read(t, filepath.Join(dir, "profile.json"))
		bundle := read(t, filepath.Join(dir, "ci.json"))
		// The synthetic fixture has one selected artifact.
		files := map[string][]byte{}
		entries, err := os.ReadDir(filepath.Join(dir, "artifacts"))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			files[e.Name()] = read(t, filepath.Join(dir, "artifacts", e.Name()))
		}
		_, err = archiveCandidateReviews(c, p, raw, bundle, files, func(point string) error {
			if point == os.Getenv("CANDIDATE_ARCHIVE_POINT") {
				os.Exit(74)
			}
			return nil
		})
		t.Fatal("crash not reached", err)
	}
	for _, point := range []string{"archive-marker-durable", "archive-renamed", "reviewer-archive-complete"} {
		t.Run(point, func(t *testing.T) {
			c, p, raw, bundle, files, now := fixture(t)
			selectCandidate(t, c, p, raw, bundle, files, now)
			dir := temp(t)
			cfg := canon(t, c)
			for n, b := range map[string][]byte{"config.json": cfg, "profile.json": p, "candidate.json": raw, "ci.json": bundle} {
				write(t, filepath.Join(dir, n), b)
			}
			art := directory(t, dir, "artifacts")
			for n, b := range files {
				write(t, filepath.Join(art, n), b)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestCandidateReviewArchiveProcessDeath$")
			cmd.Env = []string{"PATH=/usr/bin:/bin", "CANDIDATE_ARCHIVE_CRASH=" + dir, "CANDIDATE_ARCHIVE_PIN=" + rv.Digest(cfg), "CANDIDATE_ARCHIVE_POINT=" + point}
			out, err := cmd.CombinedOutput()
			var exited *exec.ExitError
			if !errors.As(err, &exited) || exited.ExitCode() != 74 {
				t.Fatalf("missed crash: %v %s", err, out)
			}
			if _, err := ArchiveCandidateReviews(c, p, raw, bundle, files); err != nil {
				t.Fatal("archive restart", err)
			}
			if _, err := CandidateStep(c, p, raw, bundle, files, now); err != nil {
				t.Fatal("lost selected downstream package", err)
			}
		})
	}
}
