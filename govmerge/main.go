// Command govmerge publishes exact approved candidates through an independently
// enrolled authenticated release client. The legacy REST-only apply is disabled.
//
//	govmerge verified-plan [flags]            verify a candidate and plan publication
//	govmerge verified-apply [flags]           recheck authorization before each write
//	govmerge sums DIR                         write DIR/SHA256SUMS, print its hash
//	govmerge metadata -commit C [-sums-file F] print proposal metadata
//	govmerge next                             inspect the legacy relay's next action
//	govmerge monitor [-bootstrap C]           inspect legacy repository/chain state
//
// See docs/release-assurance/authenticated-relay.md for the publication contract.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	var err error
	switch os.Args[1] {
	case "submit-review-profile":
		err = cmdReviewSubmissionProfile(ctx, os.Args[2:], os.Stdout)
	case "installation-observe":
		err = cmdInstallationObserve(ctx, os.Args[2:], os.Stdout)
	case "release-metadata-init", "release-metadata-run", "release-metadata-status", "release-metadata-abandon", "release-metadata-activate", "release-metadata-archive", "release-metadata-rotate-root", "release-metadata-schedule":
		err = cmdMetadataLifecycle(ctx, os.Args[1], os.Args[2:], os.Stdout)
	case "release-metadata-prepare", "release-metadata-sign", "release-metadata-assemble", "release-metadata-stage":
		err = cmdReleaseMetadata(os.Args[1], os.Args[2:], os.Stdout, time.Now().UTC())
	case "release-transport", "submit-courier":
		err = cmdReleaseTransport(ctx, os.Args[1], os.Args[2:], os.Stdout)
	case "submit-archive-jobs":
		err = cmdSubmitArchive(os.Args[2:], os.Stdout)
	case "submit-history-archive":
		err = cmdSubmissionHistory(ctx, os.Args[2:], os.Stdout)
	case "release-status":
		err = cmdReleaseStatus(os.Args[2:], os.Stdout, time.Now().UTC())
	case "release-package":
		err = cmdReleasePackage(os.Args[2:], os.Stdout, time.Now().UTC())
	case "candidate-prepare", "candidate-review", "candidate-receipt", "candidate-assemble":
		err = cmdCandidate(os.Args[1], os.Args[2:], os.Stdout, time.Now().UTC())
	case "candidate-archive-reviews":
		err = cmdCandidateArchive(os.Args[2:], os.Stdout)
	case "submit-check-provider":
		err = cmdSubmissionProvider(os.Args[2:])
	case "submit-preflight":
		err = cmdSubmissionPreflight(os.Args[2:])
	case "submit-journal-init", "submit-journal-status", "submit-journal-recover":
		err = cmdSubmissionJournal(ctx, os.Args[1], os.Args[2:])
	case "submit-recovery-status", "submit-seal", "submit-restore", "submit-activate":
		err = cmdSubmissionRecovery(ctx, os.Args[1], os.Args[2:])
	case "submit-worker", "submit-signer":
		err = cmdSubmissionService(ctx, os.Args[1], os.Args[2:])
	case "submit-init", "submit-prepare", "submit-import", "submit-broadcast", "submit-reconcile", "submit-expire", "submit-status":
		err = cmdSubmission(ctx, os.Args[1], os.Args[2:])
	case "sums":
		err = cmdSums(os.Args[2:])
	case "metadata":
		err = cmdMetadata(os.Args[2:])
	case "next":
		err = cmdNext(ctx, os.Args[2:])
	case "apply":
		err = cmdApply(ctx, os.Args[2:])
	case "verified-plan":
		err = cmdVerified(ctx, os.Args[2:], false)
	case "verified-apply":
		err = cmdVerified(ctx, os.Args[2:], true)
	case "verified-abandon", "verified-abandon-cancel", "publication-export", "publication-recover", "publication-archive":
		err = cmdPublication(ctx, os.Args[2:], os.Args[1])
	case "monitor":
		err = cmdMonitor(ctx, os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "govmerge:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "submission custody review: govmerge submit-review-profile [flags]")
	fmt.Fprintln(os.Stderr, "metadata lifecycle: govmerge release-metadata-init|release-metadata-run|release-metadata-status|release-metadata-abandon|release-metadata-activate|release-metadata-archive|release-metadata-rotate-root|release-metadata-schedule [flags]")
	fmt.Fprintln(os.Stderr, "metadata workflow: govmerge release-metadata-prepare|release-metadata-sign|release-metadata-assemble|release-metadata-stage [flags]")
	fmt.Fprintln(os.Stderr, "governed candidate package: govmerge release-package [flags]")
	fmt.Fprintln(os.Stderr, "release operations: govmerge release-transport|submit-courier|submit-archive-jobs|submit-history-archive|release-status|installation-observe [flags]")
	fmt.Fprintln(os.Stderr, "candidate workflow: govmerge candidate-prepare|candidate-review|candidate-receipt|candidate-assemble|candidate-archive-reviews [flags]")
	fmt.Fprintln(os.Stderr, "candidate checks: govmerge submit-preflight [flags]")
	fmt.Fprintln(os.Stderr, "usage: govmerge verified-plan|verified-apply|verified-abandon|verified-abandon-cancel|publication-export|publication-recover|publication-archive|sums|metadata|next|monitor [flags]")
	os.Exit(2)
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

type common struct {
	chain, repo, branch, api, upload, chainURL string
	maxAge                                     time.Duration
}

func addCommon(fs *flag.FlagSet) *common {
	c := &common{}
	fs.StringVar(&c.chain, "chain", os.Getenv("GOVMERGE_CHAIN"), "comma-separated Cosmos REST base URLs; all must agree")
	fs.StringVar(&c.repo, "repo", env("GOVMERGE_REPO", os.Getenv("GITHUB_REPOSITORY")), "owner/name")
	fs.StringVar(&c.branch, "branch", "main", "governed branch")
	fs.StringVar(&c.api, "github-api", env("GITHUB_API_URL", "https://api.github.com"), "GitHub REST API base")
	fs.StringVar(&c.upload, "github-upload", "https://uploads.github.com", "GitHub upload API base")
	fs.StringVar(&c.chainURL, "chain-url", os.Getenv("GOVMERGE_CHAIN_URL"), "public REST URL to cite in release notes")
	fs.DurationVar(&c.maxAge, "max-age", 30*24*time.Hour, "longest time after a vote that it can still move the branch")
	return c
}

func (c *common) relay() (*Relay, error) {
	if c.repo == "" {
		return nil, fmt.Errorf("-repo is required")
	}
	var eps []string
	for _, e := range strings.Split(c.chain, ",") {
		if e = strings.TrimSpace(e); e == "" {
			continue
		}
		u, err := url.Parse(e)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, fmt.Errorf("chain endpoint %q is not an http(s) URL", e)
		}
		eps = append(eps, e)
	}
	if len(eps) == 0 {
		return nil, fmt.Errorf("-chain is required")
	}
	gh := &GitHub{API: c.api, Upload: c.upload, Repo: c.repo, Token: env("GOVMERGE_TOKEN", os.Getenv("GITHUB_TOKEN"))}
	return &Relay{
		Chain: &Chain{Endpoints: eps},
		Repo:  gh,
		Cfg:   Config{Repo: c.repo, Branch: c.branch, MaxAge: c.maxAge, ChainURL: c.chainURL},
	}, nil
}

func printProblems(ps []Problem) (violations int) {
	for _, p := range ps {
		fmt.Fprintln(os.Stderr, p)
		if p.Violation {
			violations++
		}
	}
	return violations
}

func cmdSums(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: govmerge sums DIR")
	}
	sums, err := BuildSums(args[0])
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(args[0], "SHA256SUMS"), sums.Bytes(), 0o644); err != nil {
		return err
	}
	fmt.Println(sums.Digest())
	return nil
}

func cmdMetadata(args []string) error {
	fs := flag.NewFlagSet("metadata", flag.ExitOnError)
	repo := fs.String("repo", env("GOVMERGE_REPO", os.Getenv("GITHUB_REPOSITORY")), "owner/name")
	commit := fs.String("commit", "", "full commit SHA")
	sumsFile := fs.String("sums-file", "", "SHA256SUMS of the release, if the commit is a release")
	fs.Parse(args)
	m := Merge{V: 1, Repo: *repo, Commit: *commit}
	if *sumsFile != "" {
		b, err := os.ReadFile(*sumsFile)
		if err != nil {
			return err
		}
		if _, err := ParseSums(b); err != nil {
			return err
		}
		m.Sums = sha256Hex(b)
	}
	s, err := m.Encode()
	if err != nil {
		return err
	}
	fmt.Println(s)
	return nil
}

// cmdNext prints the next action as JSON ("null" if none) and, inside GitHub
// Actions, also writes it to GITHUB_OUTPUT for the following jobs.
func cmdNext(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("next", flag.ExitOnError)
	c := addCommon(fs)
	fs.Parse(args)
	r, err := c.relay()
	if err != nil {
		return err
	}
	act, probs, err := r.Next(ctx)
	if err != nil {
		return err
	}
	printProblems(probs)
	b, _ := json.Marshal(act)
	fmt.Println(string(b))
	if out := os.Getenv("GITHUB_OUTPUT"); out != "" {
		f, err := os.OpenFile(out, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		if act == nil {
			fmt.Fprintln(f, "has_action=false")
			return nil
		}
		fmt.Fprintf(f, "has_action=true\nproposal=%d\ncommit=%s\nversion=%s\nneed_release=%v\n",
			act.Proposal, act.Commit, act.Version, act.NeedRelease)
	}
	return nil
}

func cmdApply(ctx context.Context, args []string) error {
	return fmt.Errorf("legacy REST-only apply is disabled; use verified-apply with an enrolled client and signed candidate")
}

func cmdMonitor(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("monitor", flag.ExitOnError)
	c := addCommon(fs)
	bootstrap := fs.String("bootstrap", os.Getenv("GOVMERGE_BOOTSTRAP"), "commit main was at when governance took over")
	asJSON := fs.Bool("json", false, "print problems as JSON on stdout")
	fs.Parse(args)
	r, err := c.relay()
	if err != nil {
		return err
	}
	probs, err := r.Monitor(ctx, *bootstrap)
	if err != nil {
		return err
	}
	if *asJSON {
		b, _ := json.MarshalIndent(probs, "", "  ")
		fmt.Println(string(b))
	}
	if n := printProblems(probs); n > 0 {
		return fmt.Errorf("%d violation(s): the repository does not match the chain", n)
	}
	fmt.Fprintln(os.Stderr, "ok: repository matches the chain")
	return nil
}
