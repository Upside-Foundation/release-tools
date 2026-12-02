package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func cmdSubmissionPreflight(args []string) error {
	f := flag.NewFlagSet("submit-preflight", flag.ContinueOnError)
	profile := f.String("profile", "", "enrolled public profile")
	profilePin := f.String("profile-sha256", "", "independent profile fingerprint")
	request := f.String("request", "", "selected candidate request")
	requestPin := f.String("request-sha256", "", "independent request fingerprint")
	artifacts := f.String("artifacts", "", "candidate artifact directory")
	asJSON := f.Bool("json", false, "machine-readable report")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || !filepath.IsAbs(*artifacts) || filepath.Clean(*artifacts) != *artifacts {
		return fmt.Errorf("absolute artifact directory required; no positional arguments")
	}
	p, err := readPublicationDocument(*profile, sub.MaxDocument)
	if err != nil {
		return err
	}
	raw, err := readPublicationDocument(*request, sub.MaxDocument)
	if err != nil {
		return err
	}
	files := map[string][]byte{}
	var r sub.Request
	if json.Unmarshal(raw, &r) == nil {
		if m, e := rv.ParseManifest(r.Manifest); e == nil {
			for _, a := range m.Artifacts {
				b, e := readPublicationDocument(filepath.Join(*artifacts, a.Name), rv.MaxArtifact)
				if e == nil {
					files[a.Name] = b
				}
			}
		}
	}
	report := sub.Preflight(p, *profilePin, raw, *requestPin, files, time.Now().UTC())
	if *asJSON {
		err = json.NewEncoder(os.Stdout).Encode(report)
	} else {
		if report.LocalChecksPassed {
			fmt.Fprintln(os.Stdout, "Local candidate checks passed. Current chain checks are still required.")
		} else {
			fmt.Fprintln(os.Stdout, "Candidate blocked:")
			for _, b := range report.Blockers {
				fmt.Fprintln(os.Stdout, "- "+b)
			}
		}
		fmt.Fprintln(os.Stdout, "Next: "+report.Next)
	}
	if err != nil {
		return err
	}
	if !report.LocalChecksPassed {
		return fmt.Errorf("candidate preflight blocked")
	}
	return nil
}
