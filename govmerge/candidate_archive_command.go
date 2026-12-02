package main

import (
	"encoding/json"
	"flag"
	"fmt"
	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	"io"
)

func cmdCandidateArchive(args []string, out io.Writer) error {
	f := flag.NewFlagSet("candidate-archive-reviews", flag.ContinueOnError)
	config := f.String("config", "", "enrolled candidate transport routing")
	configPin := f.String("config-sha256", "", "selected routing fingerprint")
	profile := f.String("profile", "", "enrolled preparation profile")
	candidate := f.String("candidate", "", "selected frozen candidate directory")
	bundle := f.String("ci-bundle", "", "selected CI bundle")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || !hf.Digest(*configPin) {
		return fmt.Errorf("selected transport fingerprint required; no positional arguments")
	}
	cfg, err := cf.Read(*config, 65536)
	if err != nil {
		return err
	}
	c, err := hf.ParseCandidateTransport(cfg, *configPin)
	if err != nil {
		return err
	}
	outputs := []string{}
	for _, reviewer := range c.Reviewers {
		outputs = append(outputs, reviewer.Inbox)
	}
	if err = transportInputSeparation(outputs, *config, *profile, *candidate, *bundle); err != nil {
		return err
	}
	p, err := cf.Read(*profile, sub.MaxDocument)
	if err != nil {
		return err
	}
	raw, files, err := cf.Load(*candidate, c.CandidateSHA256)
	if err != nil {
		return err
	}
	ci, err := cf.Read(*bundle, sub.MaxDocument)
	if err != nil {
		return err
	}
	result, err := hf.ArchiveCandidateReviews(c, p, raw, ci, files)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}
