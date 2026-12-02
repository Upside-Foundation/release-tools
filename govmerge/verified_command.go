package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	gov "github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

func readPublicationDocument(path string, limit int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("publication input must be a regular file without a symlink")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, i) || !i.Mode().IsRegular() || i.Size() < 1 || i.Size() > limit {
		return nil, fmt.Errorf("publication input is not a bounded regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("publication input exceeds limit")
	}
	return b, nil
}

func cmdVerified(ctx context.Context, args []string, apply bool) error {
	mode := "verified-plan"
	if apply {
		mode = "verified-apply"
	}
	return cmdPublication(ctx, args, mode)
}

func cmdPublication(ctx context.Context, args []string, mode string) error {
	apply := mode == "verified-apply"
	fs := flag.NewFlagSet("verified-publication", flag.ContinueOnError)
	profile := fs.String("profile", "", "independently provisioned governed client profile")
	profilePin := fs.String("profile-sha256", "", "independently provisioned profile fingerprint")
	candidate := fs.String("candidate", "", "canonical candidate selection file")
	candidatePin := fs.String("candidate-sha256", "", "expected candidate fingerprint")
	repository := fs.String("repo", "", "exact repository in the approved source policy")
	component := fs.String("component", "", "approved component whose source commit to promote")
	testAPI := fs.String("test-github-api", "", "loopback fixture only; requires a pinned loopback test profile")
	pendingPin := fs.String("pending-candidate-sha256", "", "exact selected candidate to abandon for an approved successor")
	backup := fs.String("backup", "", "independently retained publication journal backup")
	backupPin := fs.String("backup-sha256", "", "independently retained backup fingerprint")
	lostPin := fs.String("lost-journal-sha256", "", "exact damaged journal fingerprint, or missing")
	journalPin := fs.String("journal-sha256", "", "exact exported journal fingerprint to archive")
	statusDir := fs.String("status-dir", "", "optional separate public publication status snapshots")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *repository == "" || *component == "" {
		return fmt.Errorf("repo and component required; no positional arguments")
	}
	if *statusDir != "" && mode != "verified-plan" && mode != "verified-apply" {
		return fmt.Errorf("publication status is supported for plan/apply only")
	}
	if *statusDir != "" {
		if err := hf.SafeDirectory(*statusDir); err != nil {
			return err
		}
	}
	abandoning := mode == "verified-abandon" || mode == "verified-abandon-cancel"
	archiving := mode == "publication-archive"
	if archiving && !publicationDigest(*journalPin) || !archiving && *journalPin != "" {
		return fmt.Errorf("journal-sha256 is required only for archival")
	}
	if mode != "publication-recover" && (*backup != "" || *backupPin != "" || *lostPin != "") || !abandoning && *pendingPin != "" {
		return fmt.Errorf("recovery flags are not valid for this operation")
	}
	if abandoning && *pendingPin == "" {
		return fmt.Errorf("exact pending candidate fingerprint required")
	}
	if mode == "publication-recover" && (*backup == "" || *backupPin == "" || *lostPin == "") {
		return fmt.Errorf("backup, backup-sha256 and lost-journal-sha256 required")
	}
	if (mode == "publication-export" || archiving) && (*candidate != "" || *candidatePin != "") {
		return fmt.Errorf("export and archival do not accept candidate inputs")
	}
	p, err := readPublicationDocument(*profile, rv.MaxDocument)
	if err != nil {
		return err
	}
	c, err := gov.OpenClient(p, *profilePin)
	if err != nil {
		return err
	}
	defer c.Close()
	var raw []byte
	if mode != "publication-export" && !archiving && (mode != "publication-recover" || *candidate != "") {
		raw, err = readPublicationDocument(*candidate, gov.MaxClientCandidate)
		if err != nil {
			return err
		}
	}
	var scope gov.ClientProfile
	if err := json.Unmarshal(p, &scope); err != nil {
		return err
	}
	if *statusDir != "" {
		statePath, e := filepath.EvalSymlinks(scope.StateDirectory)
		if e != nil {
			return e
		}
		if statePath == *statusDir || strings.HasPrefix(statePath, *statusDir+"/") || strings.HasPrefix(*statusDir, statePath+"/") {
			return fmt.Errorf("status must be separate from publisher state")
		}
		for _, path := range []string{*profile, *candidate} {
			if path != "" {
				resolved, e := filepath.EvalSymlinks(path)
				if e != nil {
					return e
				}
				if strings.HasPrefix(resolved, *statusDir+"/") {
					return fmt.Errorf("status must be separate from publisher inputs")
				}
			}
		}
	}
	s, err := c.Status()
	if err != nil {
		return err
	}
	gh := &GitHub{API: "https://api.github.com", Upload: "https://uploads.github.com", Repo: *repository}
	if *testAPI != "" {
		if err := fixtureAPI(*testAPI, scope.LoopbackTest); err != nil {
			return err
		}
		gh.API, gh.Upload = *testAPI, *testAPI
		// Never send an ambient token to a test service or follow redirects.
		gh.Token = "disposable-fixture"
		gh.HTTP = &http.Client{Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	journalScope := publicationScope{Bootstrap: scope.BootstrapSHA256, Deployment: scope.Deployment, Chain: scope.ChainID, Channel: scope.Channel, Repository: *repository, Component: *component, API: gh.API, Upload: gh.Upload}
	// Reject malformed or wrongly pinned input before reserving any local intent.
	if len(raw) > 0 {
		if _, err := publicationSelection(raw, *candidatePin, journalScope); err != nil {
			return err
		}
	}
	if mode == "publication-recover" {
		b, err := readPublicationDocument(*backup, maxPublicationJournal)
		if err != nil {
			return err
		}
		j, err := lockPublicationJournal(scope.StateDirectory)
		if err != nil {
			return err
		}
		defer j.close()
		if *testAPI == "" {
			gh.Token = env("GOVMERGE_TOKEN", os.Getenv("GITHUB_TOKEN"))
		}
		if err = recoverPublication(ctx, j, journalScope, s.Store, gh, b, *backupPin, *lostPin, raw, *candidatePin); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(j.state.Recovery)
	}
	j, err := openPublicationJournal(scope.StateDirectory, journalScope, s.Store)
	if err != nil {
		return err
	}
	defer j.close()
	if mode == "publication-export" {
		b, err := publicationBytes(j.state)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(b)
		return err
	}
	if archiving {
		head, err := j.archive(ctx, s.Store, *journalPin)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(head)
	}
	coordinator := publicationCoordinator{journal: j, client: c, repo: gh, authorized: func() error {
		// Establish authenticated authorization before reading a publishing token.
		if *testAPI == "" {
			gh.Token = env("GOVMERGE_TOKEN", os.Getenv("GITHUB_TOKEN"))
		}
		if apply && gh.Token == "" {
			return fmt.Errorf("verified publication needs a repository-scoped GitHub App token")
		}
		return nil
	}}
	var plan verifiedPlan
	if mode == "verified-abandon-cancel" {
		plan, err = coordinator.cancelAbandonment(ctx, raw, *candidatePin, *pendingPin)
	} else if mode == "verified-abandon" {
		// Reads use only this independently enrolled destination. Abandonment
		// never calls a GitHub mutation; new selection uses the normal verifier.
		if *testAPI == "" {
			gh.Token = env("GOVMERGE_TOKEN", os.Getenv("GITHUB_TOKEN"))
		}
		plan, err = coordinator.abandon(ctx, raw, *candidatePin, *pendingPin)
	} else {
		plan, err = coordinator.run(ctx, raw, *candidatePin, apply)
	}
	if *statusDir != "" {
		record, e := publicationSelection(raw, *candidatePin, journalScope)
		if e != nil {
			return e
		}
		observation := hf.Observation{Schema: "upside-release-observation/1", Role: "publisher", ProfileSHA256: *profilePin, ManifestSHA256: record.Plan.ManifestSHA256, Component: *component, At: time.Now().UTC().Format(time.RFC3339Nano), Phase: "authorized"}
		if apply {
			observation.Phase = "published"
		}
		if err != nil {
			observation.Phase = "blocked"
			observation.Problem = err.Error()
		}
		if len(observation.Problem) > 2048 {
			observation.Problem = observation.Problem[:2048]
		}
		encoded, _ := rv.Canonical(observation)
		if e = hf.WriteObservation(*statusDir, "publisher-"+*component+".json", encoded); e != nil {
			return fmt.Errorf("publication status unavailable; inspect retained journal: %w", e)
		}
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(plan)
}

func fixtureAPI(address string, allowed bool) error {
	u, err := url.Parse(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(u.Hostname())
	if !allowed || u.Scheme != "http" || ip == nil || !ip.IsLoopback() || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Port() == "" {
		return fmt.Errorf("test GitHub API requires an enrolled loopback test profile and literal loopback address")
	}
	return nil
}
