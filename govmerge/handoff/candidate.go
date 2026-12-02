package handoff

import (
	"encoding/json"
	"errors"
	"fmt"
	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type Reviewer struct {
	Role     string `json:"role"`
	Identity string `json:"identity"`
	Inbox    string `json:"inbox"`
	Outbox   string `json:"outbox"`
}
type CandidateTransport struct {
	Schema             string     `json:"schema"`
	ProfileSHA256      string     `json:"profile_sha256"`
	CandidateSHA256    string     `json:"candidate_sha256"`
	CIBundleSHA256     string     `json:"ci_bundle_sha256"`
	CIConfigSHA256     string     `json:"ci_config_sha256"`
	Reviewers          []Reviewer `json:"reviewers"`
	ApprovalsDirectory string     `json:"approvals_directory"`
	SubmissionJobs     []string   `json:"submission_jobs"`
	StatusDirectory    string     `json:"status_directory"`
	PublicationJobs    []string   `json:"publication_jobs,omitempty"`
}
type CandidateTransportReport struct {
	Schema          string             `json:"schema"`
	Scope           string             `json:"scope"`
	ProfileSHA256   string             `json:"profile_sha256"`
	CandidateSHA256 string             `json:"candidate_sha256"`
	ManifestSHA256  string             `json:"manifest_sha256"`
	RequestSHA256   string             `json:"request_sha256"`
	At              string             `json:"at"`
	Deliveries      []DeliveryProgress `json:"deliveries"`
	Blockers        []string           `json:"blockers"`
	PackageSHA256   string             `json:"package_sha256,omitempty"`
}

func ParseCandidateTransport(raw []byte, pin string) (CandidateTransport, error) {
	var c CandidateTransport
	if !Digest(pin) || rv.Digest(raw) != pin {
		return c, fmt.Errorf("transport configuration pin differs")
	}
	if e := Exact(raw, 65536, &c); e != nil {
		return c, e
	}
	validDest := c.Schema == "upside-candidate-transport/1" && len(c.PublicationJobs) == 0 && len(c.SubmissionJobs) >= 1 && len(c.SubmissionJobs) <= 8 || c.Schema == "upside-prerelease-transport/1" && c.SubmissionJobs == nil && len(c.PublicationJobs) >= 1 && len(c.PublicationJobs) <= 8
	if !validDest || !Digest(c.ProfileSHA256) || !Digest(c.CandidateSHA256) || !Digest(c.CIBundleSHA256) || !Digest(c.CIConfigSHA256) || len(c.Reviewers) < 1 || len(c.Reviewers) > 64 {
		return c, fmt.Errorf("invalid candidate transport scope")
	}
	paths := append([]string{c.ApprovalsDirectory, c.StatusDirectory}, c.SubmissionJobs...)
	paths = append(paths, c.PublicationJobs...)
	seen := map[string]bool{}
	for _, r := range c.Reviewers {
		key := r.Role + "/" + r.Identity
		if (r.Role != "maintainer" && r.Role != "builder") || r.Identity == "" || filepath.Base(r.Identity) != r.Identity || seen[key] {
			return c, fmt.Errorf("invalid or duplicate reviewer")
		}
		seen[key] = true
		paths = append(paths, r.Inbox, r.Outbox)
	}
	return c, Separate(paths...)
}
func ResponseName(candidate, role, identity string) string {
	return candidate + "." + role + "." + identity + ".json"
}
func CandidateStep(c CandidateTransport, profile, raw, bundle []byte, files map[string][]byte, now time.Time) (CandidateTransportReport, error) {
	report := CandidateTransportReport{Schema: "upside-candidate-delivery-progress/1", Scope: "delivery-observation-only", ProfileSHA256: c.ProfileSHA256, CandidateSHA256: c.CandidateSHA256, At: now.UTC().Format(time.RFC3339Nano), Deliveries: []DeliveryProgress{}, Blockers: []string{}}
	cfg, _ := rv.Canonical(c)
	if _, e := ParseCandidateTransport(cfg, rv.Digest(cfg)); e != nil {
		return report, e
	}
	// Validate every destination identity before writing any reviewer package.
	prerelease, e := sub.IsPrereleasePreparation(profile, c.ProfileSHA256)
	if e != nil {
		return report, e
	}
	if prerelease != (c.Schema == "upside-prerelease-transport/1") {
		return report, fmt.Errorf("candidate preparation path differs from transport destination role")
	}
	for _, reviewer := range c.Reviewers {
		review, e := sub.ReviewCandidateSigning(sub.CandidateSigningInput{Profile: profile, ProfileSHA256: c.ProfileSHA256, Candidate: raw, CandidateSHA256: c.CandidateSHA256, Files: files, CIBundle: bundle, CIBundleSHA256: c.CIBundleSHA256, CIConfigSHA256: c.CIConfigSHA256, Role: reviewer.Role, Identity: reviewer.Identity}, now)
		if e != nil {
			return report, e
		}
		report.ManifestSHA256 = review.Candidate.ManifestSHA256
	}
	data := map[string][]byte{"candidate.json": raw, "ci.json": bundle}
	for n, b := range files {
		data["artifacts/"+n] = b
	}
	collected, e := os.OpenRoot(c.ApprovalsDirectory)
	if e != nil {
		return report, e
	}
	defer collected.Close()
	lock, e := collected.OpenFile(".candidate-lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return report, e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return report, fmt.Errorf("candidate delivery already active")
	}
	selected, e := cf.ReadAt(collected, c.CandidateSHA256+".selection.json", 1<<20)
	if e != nil && !os.IsNotExist(e) {
		return report, e
	}
	if os.IsNotExist(e) {
		for _, dir := range append(append([]string{}, c.SubmissionJobs...), c.PublicationJobs...) {
			retained, re := cf.Read(filepath.Join(dir, c.CandidateSHA256, "selection.json"), 1<<20)
			if os.IsNotExist(re) {
				continue
			}
			if re != nil {
				return report, re
			}
			if _, re = SelectedRequest(profile, c.ProfileSHA256, raw, c.CandidateSHA256, files, retained, now); re != nil {
				return report, re
			}
			if re = Put(collected, c.CandidateSHA256+".selection.json", retained, 1<<20, nil); re != nil {
				return report, re
			}
			selected, e = retained, nil
			break
		}
	}
	if e == nil {
		request, err := SelectedRequest(profile, c.ProfileSHA256, raw, c.CandidateSHA256, files, selected, now)
		if err != nil {
			return report, err
		}
		return deliverRequest(c, report, request, files, selected)
	}
	var failures []error
	var responses [][]byte
	for _, r := range c.Reviewers {
		progress := DeliveryProgress{r.Role + "/" + r.Identity, "waiting", "Awaiting explicit approval in the signer outbox."}
		e := Deliver(r.Inbox, c.CandidateSHA256, data)
		if e == nil {
			name := ResponseName(c.CandidateSHA256, r.Role, r.Identity)
			response, re := cf.Read(filepath.Join(r.Outbox, name), 16384)
			if re != nil && os.IsNotExist(re) {
				response, re = cf.ReadAt(collected, name, 16384)
			}
			if re == nil {
				var parsed sub.CandidateResponse
				re = json.Unmarshal(response, &parsed)
				if re == nil && (parsed.Role != r.Role || parsed.Identity != r.Identity) {
					re = fmt.Errorf("response identity differs from enrolled route")
				}
				if re == nil {
					_, re = sub.ReviewPreparedCandidate(profile, c.ProfileSHA256, raw, c.CandidateSHA256, files, [][]byte{response}, now)
				}
				if re == nil {
					re = Put(collected, name, response, 16384, nil)
				}
				if re == nil {
					responses = append(responses, response)
					progress.State = "delivered"
					progress.Detail = "Verified portable approval retained."
				}
			}
			if re != nil && !os.IsNotExist(re) {
				e = re
			}
		}
		if e != nil {
			progress.State = "blocked"
			progress.Detail = e.Error()
			failures = append(failures, e)
		}
		report.Deliveries = append(report.Deliveries, progress)
	}
	review, e := sub.ReviewPreparedCandidate(profile, c.ProfileSHA256, raw, c.CandidateSHA256, files, responses, now)
	if e != nil {
		return report, e
	}
	report.Blockers = review.Blockers
	if len(failures) > 0 {
		return report, errors.Join(failures...)
	}
	if !review.ReadyForSubmission && !review.ReadyForPublication {
		return report, nil
	}
	request, e := sub.AssembleCandidate(profile, c.ProfileSHA256, raw, c.CandidateSHA256, files, responses, now)
	if e != nil {
		return report, e
	}
	selectedSet := Selection{Schema: "upside-transport-selection/1", ProfileSHA256: c.ProfileSHA256, CandidateSHA256: c.CandidateSHA256, RequestSHA256: rv.Digest(request), Responses: responses}
	if prerelease {
		selectedSet.Schema = "upside-prerelease-selection/1"
		selectedSet.RequestSHA256 = ""
		selectedSet.PackageSHA256 = rv.Digest(request)
	}
	selection, _ := rv.Canonical(selectedSet)
	if e = Put(collected, c.CandidateSHA256+".selection.json", selection, 1<<20, nil); e != nil {
		return report, e
	}
	return deliverRequest(c, report, request, files, selection)
}

type Selection struct {
	Schema          string   `json:"schema"`
	ProfileSHA256   string   `json:"profile_sha256"`
	CandidateSHA256 string   `json:"candidate_sha256"`
	RequestSHA256   string   `json:"request_sha256"`
	Responses       [][]byte `json:"responses"`
	PackageSHA256   string   `json:"package_sha256,omitempty"`
}

func SelectedRequest(profile []byte, pp string, raw []byte, pin string, files map[string][]byte, selection []byte, now time.Time) ([]byte, error) {
	var s Selection
	if e := Exact(selection, 1<<20, &s); e != nil {
		return nil, e
	}
	prerelease, e := sub.IsPrereleasePreparation(profile, pp)
	if e != nil {
		return nil, e
	}
	valid := !prerelease && s.Schema == "upside-transport-selection/1" && s.PackageSHA256 == "" || prerelease && s.Schema == "upside-prerelease-selection/1" && s.RequestSHA256 == ""
	if !valid || s.ProfileSHA256 != pp || s.CandidateSHA256 != pin {
		return nil, fmt.Errorf("selected approval set scope differs")
	}
	request, e := sub.AssembleCandidate(profile, pp, raw, pin, files, s.Responses, now)
	if e != nil {
		return nil, e
	}
	selectedPin := s.RequestSHA256
	if prerelease {
		selectedPin = s.PackageSHA256
	}
	if rv.Digest(request) != selectedPin {
		return nil, fmt.Errorf("selected request changed")
	}
	return request, nil
}
func deliverRequest(c CandidateTransport, report CandidateTransportReport, request []byte, files map[string][]byte, selection []byte) (CandidateTransportReport, error) {
	var failures []error
	report.RequestSHA256 = rv.Digest(request)
	job, destinations, role, err := candidateDelivery(c, request, files, selection)
	if err != nil {
		return report, err
	}
	if c.Schema == "upside-prerelease-transport/1" {
		report.RequestSHA256 = ""
		report.PackageSHA256 = rv.Digest(request)
	}
	for i, dir := range destinations {
		progress := DeliveryProgress{fmt.Sprintf("%s-inputs-%d", role, i+1), "delivered", "Exact approved inputs retained; current policy verification and service activation are separate."}
		if e := Deliver(dir, c.CandidateSHA256, job); e != nil {
			progress.State = "blocked"
			progress.Detail = e.Error()
			failures = append(failures, e)
		}
		report.Deliveries = append(report.Deliveries, progress)
	}
	return report, errors.Join(failures...)
}

func candidateDelivery(c CandidateTransport, request []byte, files map[string][]byte, selection []byte) (map[string][]byte, []string, string, error) {
	job := map[string][]byte{"request.json": request, "selection.json": selection}
	destinations := c.SubmissionJobs
	role := "submission"
	if c.Schema == "upside-prerelease-transport/1" {
		var e error
		job, e = sub.PrereleaseDocuments(request)
		if e != nil {
			return nil, nil, "", e
		}
		job["selection.json"] = selection
		destinations = c.PublicationJobs
		role = "publication"
	}
	for n, b := range files {
		job["artifacts/"+n] = b
	}
	return job, destinations, role, nil
}
