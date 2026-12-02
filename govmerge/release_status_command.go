package main

import (
	"encoding/json"
	"flag"
	"fmt"
	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	obs "github.com/Upside-Foundation/release-tools/govmerge/installationstatus"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type releaseStage struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Owner  string `json:"owner"`
	Detail string `json:"detail"`
	Next   string `json:"next"`
}
type releaseStatus struct {
	Schema          string         `json:"schema"`
	Scope           string         `json:"scope"`
	CandidateSHA256 string         `json:"candidate_sha256"`
	ManifestSHA256  string         `json:"manifest_sha256"`
	RequestSHA256   string         `json:"request_sha256"`
	PackageSHA256   string         `json:"package_sha256,omitempty"`
	At              string         `json:"at"`
	Stages          []releaseStage `json:"stages"`
}

func cmdReleaseStatus(args []string, out io.Writer, now time.Time) error {
	f := flag.NewFlagSet("release-status", flag.ContinueOnError)
	profile := f.String("profile", "", "enrolled submission profile")
	pp := f.String("profile-sha256", "", "independent profile pin")
	candidate := f.String("candidate", "", "candidate directory")
	pin := f.String("candidate-sha256", "", "selected candidate fingerprint")
	approvals := f.String("approvals", "", "collected portable approvals directory")
	worker := f.String("worker-status", "", "public worker.json observation")
	signer := f.String("signer-status", "", "public signer.json observation")
	transfer := f.String("transport-status", "", "candidate transport observation")
	courier := f.String("courier-status", "", "submission courier observation")
	age := f.Duration("max-age", 5*time.Minute, "observation freshness bound, one second to one hour")
	asJSON := f.Bool("json", false, "machine-readable status")
	installation := f.String("installation-status", "", "local installation observer report")
	installConfig := f.String("installation-config", "", "independently enrolled installation observer config")
	installPin := f.String("installation-config-sha256", "", "independent observer configuration pin")
	var pubFiles, pubPins candidateList
	f.Var(&pubFiles, "publication-status", "component=/absolute/observation.json; repeat")
	f.Var(&pubPins, "publication-profile", "component=independent publisher profile SHA256; repeat")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 || *age < time.Second || *age > time.Hour {
		return fmt.Errorf("bounded max-age and no positional arguments required")
	}
	if (*installation != "" || *installConfig != "" || *installPin != "") && (*installation == "" || *installConfig == "" || !hf.Digest(*installPin)) {
		return fmt.Errorf("installation report, config and independent pin required together")
	}
	status := releaseStatus{Schema: "upside-release-status/1", Scope: "monitoring-only; observations are not release authorization", CandidateSHA256: *pin, At: now.UTC().Format(time.RFC3339Nano), Stages: []releaseStage{}}
	emit := func() error {
		if *asJSON {
			return json.NewEncoder(out).Encode(status)
		}
		fmt.Fprintf(out, "Release candidate %s\nManifest %s\n", status.CandidateSHA256, status.ManifestSHA256)
		if status.RequestSHA256 != "" {
			fmt.Fprintf(out, "Submission request %s\n", status.RequestSHA256)
		}
		if status.PackageSHA256 != "" {
			fmt.Fprintf(out, "Prerelease package %s\n", status.PackageSHA256)
		}
		fmt.Fprintf(out, "Observed at %s\nMonitoring only; service reports do not authorize signing, publication or installation.\n", status.At)
		for _, s := range status.Stages {
			fmt.Fprintf(out, "\n%s: %s\n  Responsible: %s\n  %q\n  Next: %s\n", s.Name, s.State, s.Owner, s.Detail, s.Next)
		}
		return nil
	}
	p, e := cf.Read(*profile, sub.MaxDocument)
	if e != nil {
		return e
	}
	prerelease, e := sub.IsPrereleasePreparation(p, *pp)
	if e != nil {
		return e
	}
	if prerelease && (*worker != "" || *signer != "" || *courier != "") {
		return fmt.Errorf("prerelease status does not accept submission observations")
	}
	raw, files, e := cf.Load(*candidate, *pin)
	if e != nil {
		return e
	}
	responses := [][]byte{}
	if *approvals != "" {
		selected, se := cf.Read(filepath.Join(*approvals, *pin+".selection.json"), 1<<20)
		if se == nil {
			request, err := hf.SelectedRequest(p, *pp, raw, *pin, files, selected, now)
			if err != nil {
				return err
			}
			var s hf.Selection
			if err = hf.Exact(selected, 1<<20, &s); err != nil {
				return err
			}
			responses = s.Responses
			status.RequestSHA256 = rv.Digest(request)
			if prerelease {
				status.PackageSHA256 = status.RequestSHA256
				status.RequestSHA256 = ""
			}
		} else if !os.IsNotExist(se) {
			return se
		} else {
			responses, e = loadCollectedResponses(*approvals, *pin, p)
			if e != nil {
				return e
			}
		}
	}
	review, e := sub.ReviewPreparedCandidate(p, *pp, raw, *pin, files, responses, now)
	if e != nil {
		status.Stages = append(status.Stages, releaseStage{"Candidate", "blocked", "release maintainer", e.Error(), "Repair or replace the candidate and obtain fresh approvals."})
		return emit()
	}
	status.ManifestSHA256 = review.ManifestSHA256
	status.Stages = append(status.Stages, releaseStage{"Candidate", "checked locally", "release maintainer", "Exact selected candidate and artifact bytes verified.", "Review the selected scope and CI provenance."})
	approvalStage := releaseStage{"Approvals", "waiting", "maintainers and builders", strings.Join(review.Blockers, " "), "Review and sign the exact candidate; return portable response files."}
	if review.ReadyForSubmission || review.ReadyForPublication {
		approvalStage.State = "complete locally"
		approvalStage.Detail = "Required maintainer/non-author and builder signatures verified."
		approvalStage.Next = "Deliver the frozen selected request to the submission services."
		if status.RequestSHA256 == "" && status.PackageSHA256 == "" {
			request, e := sub.AssembleCandidate(p, *pp, raw, *pin, files, responses, now)
			if e != nil {
				return e
			}
			status.RequestSHA256 = rv.Digest(request)
			if prerelease {
				status.PackageSHA256 = status.RequestSHA256
				status.RequestSHA256 = ""
			}
		}
		if prerelease {
			approvalStage.Next = "Deliver the prerelease package for current policy verification and publication."
		}
	}
	status.Stages = append(status.Stages, approvalStage)
	for _, v := range []struct {
		name, path string
		candidate  bool
	}{{"Candidate delivery", *transfer, true}, {"Submission delivery", *courier, false}} {
		stage := releaseStage{v.name, "unknown", "transport service", "No observation supplied.", "Start or inspect the selected courier; delivery cannot grant approval."}
		if prerelease && !v.candidate {
			status.Stages = append(status.Stages, releaseStage{v.name, "not applicable", "release maintainer", "This selected policy uses no proposal submission.", "Deliver to publication inputs instead."})
			continue
		}
		if v.path != "" {
			raw, err := cf.Read(v.path, 65536)
			var at, profilePin, candidatePin, requestPin, manifestPin, packagePin string
			var deliveries []hf.DeliveryProgress
			if err == nil {
				if v.candidate {
					var r hf.CandidateTransportReport
					err = hf.Exact(raw, 65536, &r)
					if r.Schema != "upside-candidate-delivery-progress/1" || r.Scope != "delivery-observation-only" {
						err = fmt.Errorf("wrong transport observation schema")
					}
					at, profilePin, candidatePin, requestPin, manifestPin, deliveries = r.At, r.ProfileSHA256, r.CandidateSHA256, r.RequestSHA256, r.ManifestSHA256, r.Deliveries
					packagePin = r.PackageSHA256
				} else {
					var r hf.CourierReport
					err = hf.Exact(raw, 65536, &r)
					if r.Schema != "upside-courier-progress/1" || r.Scope != "delivery-observation-only" {
						err = fmt.Errorf("wrong courier observation schema")
					}
					at, profilePin, requestPin, manifestPin, deliveries = r.At, r.ProfileSHA256, r.RequestSHA256, r.ManifestSHA256, r.Deliveries
				}
			}
			if err == nil {
				tm, te := time.Parse(time.RFC3339Nano, at)
				if te != nil || tm.After(now) || now.Sub(tm) > *age || profilePin != *pp || manifestPin != status.ManifestSHA256 || (v.candidate && candidatePin != *pin) || (requestPin != "" && requestPin != status.RequestSHA256) || (packagePin != "" && packagePin != status.PackageSHA256) || len(deliveries) == 0 || len(deliveries) > 72 {
					err = fmt.Errorf("stale or mismatched transport observation")
				}
			}
			if err != nil {
				stage.Detail = err.Error()
			} else {
				stage.State = "reported delivered"
				stage.Detail = ""
				seen := map[string]bool{}
				for _, d := range deliveries {
					if seen[d.Name] || d.Name == "" || len(d.Detail) > 2048 {
						return fmt.Errorf("invalid delivery observation")
					}
					seen[d.Name] = true
					switch d.State {
					case "delivered":
					case "waiting":
						if stage.State != "blocked" {
							stage.State = "waiting"
						}
					case "blocked":
						stage.State = "blocked"
					default:
						return fmt.Errorf("unknown delivery phase")
					}
					stage.Detail += d.Name + ": " + d.State + ". "
				}
			}
		}
		status.Stages = append(status.Stages, stage)
	}
	var observedWorker, observedSigner *hf.Observation
	for _, v := range []struct{ role, path string }{{"worker", *worker}, {"signer", *signer}} {
		if prerelease {
			continue
		}
		stage := releaseStage{"Submission " + v.role, "unknown", v.role + " operator", "No current observation for the selected request.", "Inspect the service; do not create a replacement transaction to resolve an unknown outcome."}
		if v.path != "" && status.RequestSHA256 != "" {
			raw, err := cf.Read(v.path, 65536)
			var o hf.Observation
			if err == nil {
				err = hf.Exact(raw, 65536, &o)
			}
			if err == nil {
				err = hf.CheckObservation(o, v.role, *pp, status.ManifestSHA256, status.RequestSHA256, "", now, *age)
			}
			if err != nil {
				stage.Detail = err.Error()
			} else {
				stage.State = o.Phase
				stage.Detail = "Service observation at " + o.At
				stage.Next = submissionNext(o.Phase)
				if o.Problem != "" {
					stage.State = "blocked"
					stage.Detail = o.Problem
				}
				if v.role == "worker" {
					observedWorker = &o
				} else {
					observedSigner = &o
				}
			}
		}
		status.Stages = append(status.Stages, stage)
	}
	if observedWorker != nil && observedSigner != nil && observedWorker.ProposalID > 0 && observedSigner.ProposalID > 0 && observedWorker.ProposalID != observedSigner.ProposalID {
		return fmt.Errorf("service observations disagree on proposal identity")
	}
	governance := releaseStage{"Governance", "unknown", "validators / governance verifier", "No passed-vote verification reported.", "Submission confirmation only creates a proposal; wait for independently verified governance."}
	if prerelease {
		governance = releaseStage{"Governance", "vote not required by selected policy", "publication verifier", "Dev or ungated testnet preparation; the pinned snapshot does not prove current registry state.", "Authenticate current registry policy before publication and installation; a newly enabled testnet gate requires a vote."}
	}
	if observedWorker != nil && observedWorker.Phase == "confirmed" && observedWorker.Problem == "" {
		governance.State = "awaiting verification"
		governance.Detail = fmt.Sprintf("Submission service reports proposal %d created; this is not a passed vote.", observedWorker.ProposalID)
	}
	status.Stages = append(status.Stages, governance)
	govIndex := len(status.Stages) - 1
	paths := map[string]string{}
	pins := map[string]string{}
	for _, pair := range []struct {
		values []string
		target map[string]string
	}{{pubFiles, paths}, {pubPins, pins}} {
		for _, v := range pair.values {
			k, value, ok := strings.Cut(v, "=")
			if !ok || pair.target[k] != "" {
				return fmt.Errorf("unique component=value required")
			}
			pair.target[k] = value
		}
	}
	expected := map[string]bool{}
	for _, s := range review.Manifest.Sources {
		expected[s.Component] = true
	}
	for k := range paths {
		if !expected[k] || !hf.Digest(pins[k]) {
			return fmt.Errorf("publication observation needs an enrolled component and profile pin")
		}
	}
	for k := range pins {
		if paths[k] == "" {
			return fmt.Errorf("publication profile has no observation")
		}
	}
	for _, source := range review.Manifest.Sources {
		stage := releaseStage{"Publication " + source.Component, "unknown", "publication operator", "No current publication observation.", "Run the authenticated publication verifier; inspect retained progress on failure."}
		if path := paths[source.Component]; path != "" {
			raw, err := cf.Read(path, 65536)
			var o hf.Observation
			if err == nil {
				err = hf.Exact(raw, 65536, &o)
			}
			if err == nil {
				err = hf.CheckObservation(o, "publisher", pins[source.Component], status.ManifestSHA256, "", source.Component, now, *age)
			}
			if err != nil {
				stage.Detail = err.Error()
			} else {
				stage.State = "reported " + o.Phase
				stage.Detail = "Publisher observation at " + o.At
				if o.Problem != "" {
					stage.State = "blocked"
					stage.Detail = o.Problem
				} else if o.Phase == "authorized" || o.Phase == "published" {
					status.Stages[govIndex].State = "reported authorized"
					status.Stages[govIndex].Detail = "An exact-manifest publisher reports successful authorization checks. This monitoring record is not the proof."
					if prerelease {
						status.Stages[govIndex].State = "reported current policy checked"
					}
				}
			}
		}
		status.Stages = append(status.Stages, stage)
	}
	iStage := releaseStage{"Installation", "unobserved", "installer operator", "No fresh installation observation supplied.", "Collect a local observation using the independently enrolled installer receipt."}
	aStage := releaseStage{"Activation", "unobserved", "validator operator", "Installation does not imply execution or chain activation.", "Observe the selected local process and node progress."}
	if *installation != "" {
		var observation obs.Report
		config, err := cf.Read(*installConfig, rv.MaxDocument)
		var enrolled obs.Config
		if err == nil {
			enrolled, err = obs.ParseConfig(config, *installPin)
		}
		var profileScope struct {
			Bootstrap []byte `json:"bootstrap"`
		}
		_ = json.Unmarshal(p, &profileScope)
		bootstrap, be := rp.ParseBootstrap(profileScope.Bootstrap)
		if err == nil && (be != nil || enrolled.Scope.Deployment != bootstrap.Deployment || enrolled.Scope.ChainID != review.Manifest.ChainID || enrolled.Scope.Channel != review.Manifest.Channel || enrolled.ManifestSHA256 != status.ManifestSHA256) {
			err = fmt.Errorf("observer enrollment belongs to another deployment or release")
		}
		if err == nil {
			b, re := cf.Read(*installation, rv.MaxDocument)
			err = re
			if err == nil {
				err = hf.Exact(b, rv.MaxDocument, &observation)
			}
		}
		if err == nil {
			err = obs.CheckReport(observation, *installPin, status.ManifestSHA256, enrolled.Scope, now, *age)
		}
		if err == nil && observation.ReceiptSHA256 != enrolled.ReceiptSHA256 {
			err = fmt.Errorf("observer receipt differs from enrollment")
		}
		if err == nil && observation.Installation == "verified bytes" {
			err = observedCandidateArtifacts(review.Manifest, status.ManifestSHA256, observation)
		}
		if err != nil {
			iStage.State = "unknown"
			iStage.Detail = err.Error()
			aStage.Detail = err.Error()
		} else {
			iStage.State = "reported " + observation.Installation
			iStage.Detail = "Observer rechecked the pinned receipt and installed bytes at " + observation.At
			aStage.State = "reported " + observation.Activation
			aStage.Detail = "Local executable and optional RPC observations; not consensus proof, release authority, or proof of a particular upgrade handler."
			if observation.Problem != "" {
				aStage.Detail = observation.Problem
				if observation.Installation == "blocked" {
					iStage.Detail = observation.Problem
				}
			}
		}
	}
	status.Stages = append(status.Stages, iStage, aStage)
	return emit()
}

// CheckReport has already validated receipt shape, scope and freshness. Match
// promoted artifacts normally, and allow one reused daemon only when the exact
// composition provenance and binary are inputs to this CLI-only candidate.
func observedCandidateArtifacts(m rv.Manifest, pin string, r obs.Report) error {
	want := len(m.Sources)
	inputs := map[string]string{}
	for _, i := range m.Inputs {
		inputs[i.Name] = i.SHA256
	}
	if c := r.Composition; c != nil {
		if m.Action != "component-release" || len(m.Sources) != 1 || m.Sources[0].Component != "cli" || c.CLIManifestSHA256 != pin || c.CatalogSHA256 != inputs["ecosystem-catalog"] || c.BaselineManifestSHA256 != inputs["network-baseline-manifest"] || c.BaselineReceiptSHA256 != inputs["network-baseline-receipt"] || !hf.Digest(inputs["network-baseline-binary"]) {
			return fmt.Errorf("observed baseline is not bound by this CLI candidate")
		}
		want++
	}
	if len(r.Artifacts) != want {
		return fmt.Errorf("installation does not cover selected ecosystem")
	}
	for _, a := range r.Artifacts {
		found := false
		if c := r.Composition; c != nil && a.Component.Name == "daemon" && a.Component.ManifestSHA256 == c.BaselineManifestSHA256 && a.Component.ArtifactSHA256 == inputs["network-baseline-binary"] {
			found = true
		}
		for _, expected := range m.Artifacts {
			component := expected.Component
			if component == "network" {
				component = "daemon"
			}
			if a.Component.Name == component && a.Component.ManifestSHA256 == pin && a.Component.ArtifactSHA256 == expected.SHA256 && a.Path == "files/"+expected.Name && a.Length == expected.Length {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("observed installation differs from candidate")
		}
	}
	return nil
}
func submissionNext(phase string) string {
	switch phase {
	case "awaiting-signature", "prepared":
		return "Check courier delivery and the protected signer."
	case "awaiting-device":
		return "Check the provider response and courier; keep the exact signing request."
	case "broadcast", "handoff", "awaiting-receipt":
		return "Reconcile the retained transaction; do not create a new nonce."
	case "confirmed":
		return "Track the proposal; publication still requires verified governance."
	case "failed", "expired":
		return "Review the terminal result before preparing a replacement."
	case "sealed", "recovery-required":
		return "Follow the outbox recovery procedure."
	}
	return "Inspect the selected service and its last observation."
}
