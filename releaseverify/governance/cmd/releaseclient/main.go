// releaseclient enrolls and operates a private governed release store. It never
// executes release payloads, submits transactions or changes a system profile.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	pp "github.com/Upside-Foundation/release-tools/releasestatus/policyproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

func readDocument(path string, limit int) ([]byte, error) {
	i, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !i.Mode().IsRegular() || i.Size() < 1 || i.Size() > int64(limit) {
		return nil, fmt.Errorf("expected bounded regular input document")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(i, opened) {
		return nil, fmt.Errorf("input changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(b) > limit {
		return nil, fmt.Errorf("input unavailable or oversized")
	}
	return b, nil
}

func uniqueString(f *flag.FlagSet, name, usage string) *string {
	var value string
	seen := false
	f.Func(name, usage, func(raw string) error {
		if seen {
			return fmt.Errorf("duplicate flag --%s", name)
		}
		value, seen = raw, true
		return nil
	})
	return &value
}

func run(ctx context.Context, args []string, out io.Writer) (err error) {
	if len(args) == 0 {
		return fmt.Errorf("usage: releaseclient enroll|status|update|update-install|install|incident|review-recovery|recover|export-journal|review-rotation|rotate-journal|review-profile-change|change-profile|adopt-policy|resume-policy|retry-policy|supersede-policy|refresh-policy|export-policy-review [flags]")
	}
	op := args[0]
	allowed := map[string]bool{"profile": true, "profile-sha256": true}
	switch op {
	case "enroll":
		allowed["enrollment"] = true
	case "status", "incident", "resume-policy", "retry-policy", "refresh-policy", "export-policy-review":
	case "adopt-policy", "supersede-policy":
		allowed["policy-candidate"] = true
		allowed["policy-candidate-sha256"] = true
	case "export-journal":
		allowed["name"] = true
	case "review-profile-change", "change-profile":
		allowed["profile-change"] = true
		allowed["profile-change-sha256"] = true
	case "review-rotation", "rotate-journal":
		allowed["name"] = true
		allowed["rotation"] = true
		allowed["rotation-sha256"] = true
	case "review-recovery", "recover":
		allowed["recovery"] = true
		allowed["recovery-sha256"] = true
	case "update", "update-install", "install":
		allowed["candidate"] = true
		allowed["candidate-sha256"] = true
		if op == "install" {
			allowed["name"] = true
			for _, key := range []string{"baseline-directory", "baseline-receipt-sha256", "baseline-manifest", "compatibility-catalog"} {
				allowed[key] = true
			}
		}
	default:
		return fmt.Errorf("unknown releaseclient operation")
	}
	f := flag.NewFlagSet(op, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	profilePath := uniqueString(f, "profile", "independently provisioned canonical client profile")
	profilePin := uniqueString(f, "profile-sha256", "independently authenticated profile fingerprint")
	enrollmentPath := uniqueString(f, "enrollment", "signed anchor and pinned bootstrap/root/monitor documents")
	candidatePath := uniqueString(f, "candidate", "exact manifest, signed admission and proposal ID")
	candidatePin := uniqueString(f, "candidate-sha256", "independently selected candidate fingerprint")
	name := uniqueString(f, "name", "new installation or journal archive name beneath the enrolled state directory")
	baselineDirectory := uniqueString(f, "baseline-directory", "existing verified node installation")
	baselinePin := uniqueString(f, "baseline-receipt-sha256", "independently enrolled prior installer receipt hash")
	baselineManifest := uniqueString(f, "baseline-manifest", "exact prior node manifest bound by compatibility CI")
	compatibilityCatalog := uniqueString(f, "compatibility-catalog", "exact compatibility catalog bound by the selected CLI release")
	recoveryPath := uniqueString(f, "recovery", "exact signed recovery package with sources and investigation")
	recoveryPin := uniqueString(f, "recovery-sha256", "independently selected recovery package fingerprint")
	rotationPath := uniqueString(f, "rotation", "exact two-maintainer signed journal rotation")
	rotationPin := uniqueString(f, "rotation-sha256", "independently selected rotation fingerprint")
	profileChangePath := uniqueString(f, "profile-change", "exact signed endpoint-only profile change")
	profileChangePin := uniqueString(f, "profile-change-sha256", "independently selected profile change fingerprint")
	policyPath := uniqueString(f, "policy-candidate", "complete signed policy transition history")
	policyPin := uniqueString(f, "policy-candidate-sha256", "exact selected policy candidate fingerprint")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	var bad string
	f.Visit(func(v *flag.Flag) {
		if !allowed[v.Name] {
			bad = v.Name
		}
	})
	if bad != "" || f.NArg() != 0 {
		return fmt.Errorf("unexpected flag or positional argument")
	}
	baselineInputs := 0
	for _, v := range []string{*baselineDirectory, *baselinePin, *baselineManifest, *compatibilityCatalog} {
		if v != "" {
			baselineInputs++
		}
	}
	if baselineInputs != 0 && baselineInputs != 4 {
		return fmt.Errorf("all four baseline inputs are required together")
	}
	if *profilePath == "" || *profilePin == "" || op == "enroll" && *enrollmentPath == "" || (op == "update" || op == "update-install" || op == "install") && (*candidatePath == "" || *candidatePin == "") || op == "install" && *name == "" {
		return fmt.Errorf("required operation inputs are missing")
	}
	if (op == "recover" || op == "review-recovery") && (*recoveryPath == "" || *recoveryPin == "") {
		return fmt.Errorf("required recovery inputs are missing")
	}
	if op == "export-journal" && *name == "" {
		return fmt.Errorf("archive name is required")
	}
	if (op == "review-rotation" || op == "rotate-journal") && (*rotationPath == "" || *rotationPin == "" || *name == "") {
		return fmt.Errorf("rotation, fingerprint and existing archive name are required")
	}
	if (op == "review-profile-change" || op == "change-profile") && (*profileChangePath == "" || *profileChangePin == "") {
		return fmt.Errorf("profile change and fingerprint are required")
	}
	if (op == "adopt-policy" || op == "supersede-policy") && (*policyPath == "" || *policyPin == "") {
		return fmt.Errorf("policy candidate and fingerprint are required")
	}
	profile, err := readDocument(*profilePath, rv.MaxDocument)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if op == "enroll" {
		e, err := readDocument(*enrollmentPath, governance.MaxClientEnrollment)
		if err != nil {
			return err
		}
		if err := governance.EnrollClient(ctx, profile, *profilePin, e); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]string{"status": "enrolled-not-release-authorized", "profile_sha256": *profilePin})
	}
	var candidate []byte
	if op == "update" || op == "update-install" || op == "install" {
		candidate, err = readDocument(*candidatePath, governance.MaxClientCandidate)
		if err != nil {
			return err
		}
	}
	var recovery []byte
	var baseline *rv.InstallBaseline
	if baselineInputs == 4 {
		manifest, e := readDocument(*baselineManifest, rv.MaxDocument)
		if e != nil {
			return e
		}
		catalog, e := readDocument(*compatibilityCatalog, rv.MaxDocument)
		if e != nil {
			return e
		}
		baseline = &rv.InstallBaseline{Directory: *baselineDirectory, ReceiptSHA256: *baselinePin, Manifest: manifest, Catalog: catalog}
	}
	if op == "recover" || op == "review-recovery" {
		recovery, err = readDocument(*recoveryPath, governance.MaxClientRecovery)
		if err != nil {
			return err
		}
	}
	var rotation []byte
	if op == "review-rotation" || op == "rotate-journal" {
		rotation, err = readDocument(*rotationPath, rv.MaxDocument)
		if err != nil {
			return err
		}
	}
	c, err := governance.OpenClient(profile, *profilePin)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, c.Close()) }()
	if op == "export-policy-review" {
		raw, err := c.ExportPolicyReview(ctx)
		if err != nil {
			return err
		}
		if err := c.Close(); err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	var installed *rv.InstalledRelease
	var incident *governance.Incident
	var reviewed *governance.Recovery
	var archive *governance.JournalArchiveResult
	var reviewedRotation *governance.Rotation
	var reviewedProfile *governance.ProfileChange
	var outcome string
	switch op {
	case "refresh-policy":
		err = c.RefreshPolicy(ctx)
		if err == nil {
			outcome = "policy-proof-refreshed-authority-unchanged"
		}
	case "adopt-policy", "supersede-policy":
		var raw []byte
		raw, err = readDocument(*policyPath, pp.MaxCandidate)
		if err == nil {
			if op == "supersede-policy" {
				err = c.SupersedePolicy(ctx, raw, *policyPin)
			} else {
				err = c.AdoptPolicy(ctx, raw, *policyPin)
			}
		}
		if err == nil {
			outcome = "policy-adopted-not-release-authorized"
		}
	case "resume-policy":
		err = c.ResumePolicy(ctx)
		if err == nil {
			outcome = "policy-adoption-completed-not-release-authorized"
		}
	case "retry-policy":
		err = c.RetryPolicy(ctx)
		if err == nil {
			outcome = "policy-adoption-completed-not-release-authorized"
		}
	case "review-profile-change", "change-profile":
		var raw []byte
		raw, err = readDocument(*profileChangePath, governance.MaxProfileChange)
		if err == nil {
			if op == "review-profile-change" {
				var value governance.ProfileChange
				value, err = c.ReviewProfileChange(ctx, raw, *profileChangePin)
				if err == nil {
					reviewedProfile = &value
					outcome = "profile-change-reviewed-not-applied"
				}
			} else {
				err = c.ChangeProfile(ctx, raw, *profileChangePin)
				if err == nil {
					outcome = "profile-changed-not-recovered-or-release-authorized"
				}
			}
		}
	case "review-rotation":
		var value governance.Rotation
		value, err = c.ReviewRotation(ctx, rotation, *rotationPin, *name)
		if err == nil {
			reviewedRotation = &value
			outcome = "rotation-reviewed-not-applied"
		}
	case "rotate-journal":
		err = c.RotateJournal(ctx, rotation, *rotationPin, *name)
		if err == nil {
			outcome = "journal-rotated-not-recovered-or-release-authorized"
		}
	case "export-journal":
		var value governance.JournalArchiveResult
		value, err = c.ExportJournal(ctx, *name)
		if err == nil {
			archive = &value
			outcome = "journal-exported-not-pruned-or-release-authorized"
		}
	case "incident":
		var value governance.Incident
		value, err = c.Incident()
		if err == nil {
			incident = &value
			outcome = "incident-not-recovery-authorized"
		}
	case "review-recovery":
		var value governance.Recovery
		value, err = c.ReviewRecovery(ctx, recovery, *recoveryPin)
		if err == nil {
			reviewed = &value
			outcome = "recovery-reviewed-not-applied"
		}
	case "recover":
		err = c.Recover(ctx, recovery, *recoveryPin)
		if err == nil {
			outcome = "retry-permitted-not-release-authorized"
		}
	case "update":
		err = c.Update(ctx, candidate, *candidatePin)
	case "update-install":
		err = c.UpdateForInstallation(ctx, candidate, *candidatePin)
	case "install":
		var value rv.InstalledRelease
		if baseline == nil {
			value, err = c.Install(ctx, candidate, *candidatePin, *name)
		} else {
			value, err = c.InstallWithBaseline(ctx, candidate, *candidatePin, *name, *baseline)
		}
		if err == nil {
			installed = &value
		}
	}
	if err != nil {
		return err
	}
	s, err := c.Status()
	if err != nil {
		return err
	}
	if err := c.Close(); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		Operation     string                           `json:"operation"`
		Status        governance.ClientStatus          `json:"status"`
		Installed     *rv.InstalledRelease             `json:"installed,omitempty"`
		Incident      *governance.Incident             `json:"incident,omitempty"`
		Recovery      *governance.Recovery             `json:"recovery,omitempty"`
		Outcome       string                           `json:"outcome,omitempty"`
		Archive       *governance.JournalArchiveResult `json:"archive,omitempty"`
		Rotation      *governance.Rotation             `json:"rotation,omitempty"`
		ProfileChange *governance.ProfileChange        `json:"profile_change,omitempty"`
	}{op, s, installed, incident, reviewed, outcome, archive, reviewedRotation, reviewedProfile})
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "releaseclient:", err)
		os.Exit(1)
	}
}
