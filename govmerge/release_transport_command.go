package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func cmdReleaseTransport(ctx context.Context, op string, args []string, out io.Writer) error {
	f := flag.NewFlagSet(op, flag.ContinueOnError)
	config := f.String("config", "", "independently provisioned transport routing file")
	cp := f.String("config-sha256", "", "independent routing fingerprint")
	profile := f.String("profile", "", "independently enrolled public submission profile")
	candidate := f.String("candidate", "", "selected candidate directory; release-transport only")
	bundle := f.String("ci-bundle", "", "selected bundle.json; release-transport only")
	request := f.String("request", "", "selected request; submit-courier only")
	artifacts := f.String("artifacts", "", "selected artifacts; submit-courier only")
	once := f.Bool("once", false, "perform one pass")
	interval := f.Duration("interval", time.Second*10, "poll interval, one second to one minute")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 || *interval < time.Second || *interval > time.Minute {
		return fmt.Errorf("bounded interval and no positional arguments required")
	}
	if op == "release-transport" && (*request != "" || *artifacts != "") || op == "submit-courier" && (*candidate != "" || *bundle != "") {
		return fmt.Errorf("transport role flags cannot be mixed")
	}
	p, e := cf.Read(*profile, sub.MaxDocument)
	if e != nil {
		return e
	}
	cfg, e := cf.Read(*config, 65536)
	if e != nil {
		return e
	}
	var candidateConfig hf.CandidateTransport
	var courierConfig hf.CourierConfig
	var raw, ci []byte
	var files map[string][]byte
	var statusDir string
	if op == "release-transport" {
		candidateConfig, e = hf.ParseCandidateTransport(cfg, *cp)
		if e != nil {
			return e
		}
		raw, files, e = cf.Load(*candidate, candidateConfig.CandidateSHA256)
		if e != nil {
			return e
		}
		ci, e = cf.Read(*bundle, sub.MaxDocument)
		if e != nil {
			return e
		}
		statusDir = candidateConfig.StatusDirectory
		outputs := append([]string{candidateConfig.ApprovalsDirectory, candidateConfig.StatusDirectory}, candidateConfig.SubmissionJobs...)
		outputs = append(outputs, candidateConfig.PublicationJobs...)
		for _, r := range candidateConfig.Reviewers {
			outputs = append(outputs, r.Inbox, r.Outbox)
		}
		if e = transportInputSeparation(outputs, *profile, *config, *candidate, *bundle); e != nil {
			return e
		}
	} else if op == "submit-courier" {
		courierConfig, e = hf.ParseCourier(cfg, *cp)
		if e != nil {
			return e
		}
		raw, e = cf.Read(*request, sub.MaxDocument)
		if e != nil {
			return e
		}
		var r sub.Request
		if e = json.Unmarshal(raw, &r); e != nil {
			return e
		}
		m, err := rv.ParseManifest(r.Manifest)
		if err != nil {
			return err
		}
		files, e = cf.ReadSet(*artifacts, cf.ArtifactNames(m.Artifacts))
		if e != nil {
			return e
		}
		statusDir = courierConfig.StatusDirectory
		if e = transportInputSeparation([]string{courierConfig.WorkerMailbox, courierConfig.SignerMailbox, courierConfig.SignerDevice, courierConfig.ProviderDevice, courierConfig.WorkerJobs, courierConfig.SignerJobs, courierConfig.StatusDirectory}, *profile, *config, *request, *artifacts); e != nil {
			return e
		}
	} else {
		return fmt.Errorf("unknown transport role")
	}
	// Process lifetime freezes selected bytes/config. It never scans for new jobs,
	// chooses a different nonce, loads keys or starts other service executables.
	for {
		if e = ctx.Err(); e != nil {
			return e
		}
		var report any
		if op == "release-transport" {
			report, e = hf.CandidateStep(candidateConfig, p, raw, ci, files, time.Now().UTC())
		} else {
			report, e = hf.CourierStep(courierConfig, p, raw, files, time.Now().UTC())
		}
		encoded, err := rv.Canonical(report)
		if err != nil {
			return err
		}
		if err = hf.WriteObservation(statusDir, op+".json", encoded); err != nil {
			return err
		}
		if _, err = out.Write(encoded); err != nil {
			return err
		}
		// A conflicting/corrupt destination requires intervention. Do not retry it
		// automatically; exact interrupted deliveries can be restarted safely.
		if e != nil {
			return e
		}
		if *once {
			return nil
		}
		timer := time.NewTimer(*interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
func transportInputSeparation(outputs []string, inputs ...string) error {
	for _, in := range inputs {
		resolved, e := filepath.EvalSymlinks(in)
		if e != nil {
			return e
		}
		info, e := os.Stat(resolved)
		if e != nil {
			return e
		}
		for _, out := range outputs {
			if resolved == out || strings.HasPrefix(resolved, out+"/") || (info.IsDir() && strings.HasPrefix(out, resolved+"/")) {
				return fmt.Errorf("transport outputs must be separate from selected source inputs")
			}
		}
	}
	return nil
}
func loadCollectedResponses(dir, pin string, profile []byte) ([][]byte, error) {
	if e := hf.SafeDirectory(dir); e != nil {
		return nil, e
	}
	var p sub.Profile
	if e := json.Unmarshal(profile, &p); e != nil {
		return nil, e
	}
	pol, e := rv.ParsePolicy(p.Policy)
	if e != nil {
		return nil, e
	}
	var responses [][]byte
	for _, group := range []struct {
		role string
		ids  []rv.Identity
	}{{"maintainer", pol.Maintainers}, {"builder", pol.Builders}} {
		for _, id := range group.ids {
			raw, e := cf.Read(filepath.Join(dir, hf.ResponseName(pin, group.role, id.ID)), 16384)
			if os.IsNotExist(e) {
				continue
			}
			if e != nil {
				return nil, e
			}
			responses = append(responses, raw)
		}
	}
	return responses, nil
}
