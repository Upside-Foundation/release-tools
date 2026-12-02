package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"

	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func submissionArtifactFiles(raw []byte, dir string) (map[string][]byte, error) {
	var request sub.Request
	if err := json.Unmarshal(raw, &request); err != nil {
		return nil, err
	}
	m, err := rv.ParseManifest(request.Manifest)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, fmt.Errorf("absolute canonical artifact directory required")
	}
	files := map[string][]byte{}
	for _, a := range m.Artifacts {
		b, err := readPublicationDocument(filepath.Join(dir, a.Name), rv.MaxArtifact)
		if err != nil {
			return nil, err
		}
		files[a.Name] = b
	}
	return files, nil
}

// One explicitly selected job per process. A supervisor may restart the same
// job using its retained outbox; it must never initialize missing state on retry.
func cmdSubmissionService(ctx context.Context, op string, args []string) error {
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	profile := fs.String("profile", "", "independently provisioned submission profile")
	profilePin := fs.String("profile-sha256", "", "independent profile fingerprint")
	state := fs.String("state", "", "existing private outbox; distinct for worker and signer")
	journal := fs.String("journal", "", "independent recovery journal required by enrolled profile")
	request := fs.String("request", "", "selected canonical request file; worker only")
	pin := fs.String("request-sha256", "", "explicit selected request fingerprint")
	artifacts := fs.String("artifacts", "", "independently configured complete artifact directory")
	mailbox := fs.String("mailbox", "", "bounded worker/signer file exchange directory")
	device := fs.String("device", "", "protected device signing-file directory; signer only")
	metricsDir := fs.String("metrics-dir", "", "optional separate node_exporter textfile directory; monitoring failure stops service")
	statusDir := fs.String("status-dir", "", "optional separate public release-status snapshots")
	once := fs.Bool("once", false, "advance once and report progress")
	retry := fs.Bool("retry-exact", false, "worker may retry only retained transaction bytes after reconciliation")
	interval := fs.Duration("interval", 10*time.Second, "poll interval, 1 second to 1 minute")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || !publicationDigest(*pin) || *interval < time.Second || *interval > time.Minute {
		return fmt.Errorf("selected request digest and bounded interval required; no positional arguments")
	}
	if op != "submit-worker" && op != "submit-signer" {
		return fmt.Errorf("invalid submission service role")
	}
	if op == "submit-worker" && (*request == "" || *device != "") || op == "submit-signer" && (*request != "" || *device == "" || *retry) {
		return fmt.Errorf("worker and protected signer flags cannot be combined")
	}
	for _, path := range []string{*state, *mailbox, *artifacts} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return fmt.Errorf("absolute canonical service paths required")
		}
	}
	if *device != "" && (!filepath.IsAbs(*device) || filepath.Clean(*device) != *device || *device == *mailbox || *device == *state) {
		return fmt.Errorf("separate absolute protected device directory required")
	}
	if *mailbox == *state {
		return fmt.Errorf("mailbox and private state must be separate")
	}
	p, err := readPublicationDocument(*profile, sub.MaxDocument)
	if err != nil {
		return err
	}
	s, err := sub.OpenJournaled(*state, *journal, p, *profilePin)
	if err != nil {
		return err
	}
	defer s.Close()
	if *statusDir != "" {
		if err = hf.SafeDirectory(*statusDir); err != nil {
			return err
		}
		for _, path := range []string{*state, *journal, *mailbox, *artifacts, *device, *metricsDir, *profile, *request} {
			if path == "" {
				continue
			}
			resolved, e := filepath.EvalSymlinks(path)
			if e != nil {
				return e
			}
			if resolved == *statusDir || strings.HasPrefix(resolved, *statusDir+"/") || strings.HasPrefix(*statusDir, resolved+"/") {
				return fmt.Errorf("status must be separate from service state and inputs")
			}
		}
	}
	var metrics *submissionMetrics
	if *metricsDir != "" {
		metrics, err = openSubmissionMetrics(*metricsDir, strings.TrimPrefix(op, "submit-"), *state, *journal, *mailbox, *artifacts, *device, *profile, *request)
		if err != nil {
			return err
		}
		defer metrics.Close()
		if err = metrics.Write(sub.Progress{Role: strings.TrimPrefix(op, "submit-"), Phase: "starting"}, time.Now(), false); err != nil {
			return fmt.Errorf("service monitoring unavailable: %w", err)
		}
	}
	box, err := sub.OpenMailbox(*mailbox)
	if err != nil {
		return err
	}
	defer box.Close()
	var backend sub.SigningBackend
	if op == "submit-signer" {
		d, err := sub.OpenMailbox(*device)
		if err != nil {
			return err
		}
		defer d.Close()
		backend = sub.FileDevice{Mailbox: d, ProfileSHA256: *profilePin}
	}
	var raw []byte
	if op == "submit-worker" {
		raw, err = readPublicationDocument(*request, sub.MaxDocument)
		if err != nil {
			return err
		}
		if rv.Digest(raw) != *pin {
			return fmt.Errorf("worker request fingerprint changed")
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		stepCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		var progress sub.Progress
		var files map[string][]byte
		var inputErr error
		if op == "submit-signer" {
			raw, inputErr = box.ReadRequest(*profilePin, *pin)
		}
		if inputErr == nil {
			files, inputErr = submissionArtifactFiles(raw, *artifacts)
		}
		// Receipt reconciliation remains available even if artifacts disappeared.
		if op == "submit-worker" {
			progress, err = sub.WorkerStep(stepCtx, s, box, raw, *pin, files, sub.RPC{}, *retry)
		} else {
			progress, err = sub.SignerStep(stepCtx, s, box, *pin, files, sub.RPC{}, backend)
		}
		cancel()
		if err != nil && inputErr != nil {
			err = fmt.Errorf("service inputs unavailable: %w", inputErr)
		}
		event := struct {
			sub.Progress
			At    string `json:"at"`
			Error string `json:"error,omitempty"`
		}{Progress: progress, At: time.Now().UTC().Format(time.RFC3339Nano)}
		if err != nil {
			event.Error = err.Error()
		}
		if metrics != nil {
			if outputErr := metrics.Write(progress, time.Now(), err != nil); outputErr != nil {
				return fmt.Errorf("service monitoring unavailable; retained outbox must be reconciled: %w", outputErr)
			}
		}
		if outputErr := json.NewEncoder(os.Stdout).Encode(event); outputErr != nil {
			return outputErr
		}
		if *statusDir != "" {
			var request sub.Request
			_ = json.Unmarshal(raw, &request)
			observation := hf.Observation{Schema: "upside-release-observation/1", Role: strings.TrimPrefix(op, "submit-"), ProfileSHA256: *profilePin, ManifestSHA256: rv.Digest(request.Manifest), RequestSHA256: *pin, At: event.At, Phase: progress.Phase, Problem: event.Error, ProposalID: progress.ProposalID}
			if len(observation.Problem) > 2048 {
				observation.Problem = observation.Problem[:2048]
			}
			encoded, e := rv.Canonical(observation)
			if e != nil {
				return e
			}
			if e = hf.WriteObservation(*statusDir, observation.Role+".json", encoded); e != nil {
				return fmt.Errorf("status unavailable; reconcile retained service state: %w", e)
			}
		}
		if progress.Phase == "sealed" || progress.Phase == "recovery-required" {
			return fmt.Errorf("submission service stopped for operator recovery")
		}
		if (progress.Phase == "confirmed" || progress.Phase == "expired") && err == nil {
			return nil
		}
		if progress.Phase == "failed" && err == nil {
			return fmt.Errorf("proposal execution failed with code %d; no automatic replacement", progress.ExecutionCode)
		}
		if *once {
			return err
		}
		// Persistence uncertainty must stop this process, not create a retry loop.
		if _, healthErr := s.Status(); healthErr != nil {
			return healthErr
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
