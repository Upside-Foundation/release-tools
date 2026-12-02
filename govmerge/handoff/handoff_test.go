package handoff

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func canon(t *testing.T, v any) []byte {
	t.Helper()
	b, e := rv.Canonical(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func read(t *testing.T, p string) []byte {
	t.Helper()
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func write(t *testing.T, p string, b []byte) {
	t.Helper()
	if e := os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
}
func directory(t *testing.T, root, name string) string {
	t.Helper()
	p := filepath.Join(root, name)
	if e := os.Mkdir(p, 0700); e != nil {
		t.Fatal(e)
	}
	return p
}
func temp(t *testing.T) string {
	t.Helper()
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestDeliveryCrashRecovery(t *testing.T) {
	if os.Getenv("HANDOFF_CRASH") != "" {
		files := map[string][]byte{"candidate.json": []byte("candidate"), "artifacts/binary": []byte("inert")}
		_ = deliver(os.Getenv("HANDOFF_DIR"), strings.Repeat("a", 64), files, func(stage string) error {
			if stage == os.Getenv("HANDOFF_CRASH") {
				os.Exit(27)
			}
			return nil
		})
		os.Exit(1)
	}
	for _, point := range []string{"file-synced", "file-linked", "members-durable"} {
		t.Run(point, func(t *testing.T) {
			dir := temp(t)
			files := map[string][]byte{"candidate.json": []byte("candidate"), "artifacts/binary": []byte("inert")}
			id := strings.Repeat("a", 64)
			cmd := exec.Command(os.Args[0], "-test.run=^TestDeliveryCrashRecovery$")
			cmd.Env = append(os.Environ(), "HANDOFF_CRASH="+point, "HANDOFF_DIR="+dir)
			err := cmd.Run()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 27 {
				t.Fatal(err)
			}
			if CheckDelivery(dir, id, files) == nil {
				t.Fatal("partial copy appeared committed")
			}
			if err = Deliver(dir, id, files); err != nil {
				t.Fatal(err)
			}
			if err = CheckDelivery(dir, id, files); err != nil {
				t.Fatal(err)
			}
			if err = Deliver(dir, id, files); err != nil {
				t.Fatal("exact retry", err)
			}
		})
	}
}
func TestDeliveryRejectsChangesAndRedirects(t *testing.T) {
	for _, kind := range []string{"changed", "symlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			dir := temp(t)
			id := strings.Repeat("b", 64)
			files := map[string][]byte{"request.json": []byte("request"), "artifacts/a": []byte("inert")}
			if e := Deliver(dir, id, files); e != nil {
				t.Fatal(e)
			}
			p := filepath.Join(dir, id, "artifacts", "a")
			if e := os.Remove(p); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "changed":
				write(t, p, []byte("changed"))
			case "symlink":
				os.Symlink("/etc/passwd", p)
			case "directory":
				os.Mkdir(p, 0700)
			}
			if e := Deliver(dir, id, files); e == nil {
				t.Fatal("invalid destination accepted")
			}
			if e := CheckDelivery(dir, id, files); e == nil {
				t.Fatal("marker accepted changed bytes")
			}
		})
	}
	for _, name := range []string{"../key", "/absolute", ".secret", "artifacts/../../key", "a/b/c", "delivery.json"} {
		if e := Deliver(t.TempDir(), strings.Repeat("c", 64), map[string][]byte{name: []byte("bad")}); e == nil {
			t.Fatal("path accepted", name)
		}
	}
	dir := temp(t)
	id := strings.Repeat("d", 64)
	files := map[string][]byte{"request.json": []byte("exact")}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = Deliver(dir, id, files) }()
	}
	wg.Wait()
	if e := Deliver(dir, id, files); e != nil {
		t.Fatal(e)
	}
	if e := CheckDelivery(dir, id, files); e != nil {
		t.Fatal(e)
	}
}
func fixture(t *testing.T) (CandidateTransport, []byte, []byte, []byte, map[string][]byte, time.Time) {
	return fixtureChannel(t, "main")
}
func fixtureChannel(t *testing.T, channel string) (CandidateTransport, []byte, []byte, []byte, map[string][]byte, time.Time) {
	t.Helper()
	root, e := filepath.Abs("../testdata/candidate/component-release")
	if e != nil {
		t.Fatal(e)
	}
	p := read(t, filepath.Join(root, "profile.json"))
	var profile sub.Profile
	json.Unmarshal(p, &profile)
	if channel != "main" {
		var boot rp.Bootstrap
		var policy rv.Policy
		json.Unmarshal(profile.Bootstrap, &boot)
		json.Unmarshal(profile.Policy, &policy)
		policy.TestnetGovernance = false
		boot.Channel = channel
		boot.Policy = canon(t, policy)
		p = canon(t, sub.PrereleaseProfile{Schema: sub.PrereleaseProfileSchema, Bootstrap: canon(t, boot), Policy: boot.Policy, Checks: profile.Checks})
	}
	var r sub.Request
	json.Unmarshal(read(t, filepath.Join(root, "request.json")), &r)
	var m rv.Manifest
	json.Unmarshal(r.Manifest, &m)
	var a rv.Admission
	json.Unmarshal(r.Admission, &a)
	nb, _ := time.Parse(time.RFC3339, a.Body.NotBefore)
	now := nb.Add(30 * time.Second)
	mat := sub.CIMaterial{Schema: "upside-ci-material/1", ProfileSHA256: rv.Digest(p), Action: m.Action, Sources: m.Sources, Inputs: m.Inputs, Artifacts: m.Artifacts}
	cfg := sub.CIConfig{Schema: "upside-ci-config/1", ProfileSHA256: rv.Digest(p), Recipes: []sub.CIRecipe{}}
	for _, c := range profile.Checks {
		cfg.Recipes = append(cfg.Recipes, sub.CIRecipe{Check: c, Program: "/fixture/check", ProgramSHA256: strings.Repeat("a", 64), Arguments: []string{}, TimeoutSeconds: 30})
	}
	cp := rv.Digest(canon(t, cfg))
	mp := rv.Digest(canon(t, mat))
	b := sub.CIBundle{Schema: "upside-ci-bundle/1", Material: mat, Config: cfg, Results: []sub.CIResult{}}
	for _, c := range profile.Checks {
		b.Results = append(b.Results, sub.CIResult{Check: c, MaterialSHA256: mp, ConfigSHA256: cp, StartedAt: nb.Add(-time.Minute).Format(time.RFC3339), CompletedAt: nb.Add(-time.Minute).Format(time.RFC3339), ExitCode: 0, OutputSHA256: rv.Digest([]byte("fixture"))})
	}
	bundle := canon(t, b)
	files := map[string][]byte{}
	for _, art := range m.Artifacts {
		files[art.Name] = read(t, filepath.Join(root, art.Name))
	}
	plan, e := sub.CIPlan(p, rv.Digest(p), bundle, rv.Digest(bundle), cp, files, now)
	if e != nil {
		t.Fatal(e)
	}
	plan.Sequence = m.Sequence
	plan.Previous = m.Previous
	plan.Expires = m.Expires
	plan.Authors = m.Authors
	plan.NotBefore = a.Body.NotBefore
	plan.Summary = a.Body.Proposal.Summary
	plan.Transaction = sub.CandidateTransaction{AccountSequence: r.AccountSequence, Gas: r.Gas, Fee: r.Fee, Deposit: r.Deposit, TimeoutHeight: r.TimeoutHeight}
	if channel != "main" {
		plan.Summary = ""
		plan.Transaction = sub.CandidateTransaction{}
	}
	candidate, e := sub.PrepareCandidate(p, rv.Digest(p), plan, files, now)
	if e != nil {
		t.Fatal(e)
	}
	tmp := t.TempDir()
	c := CandidateTransport{Schema: "upside-candidate-transport/1", ProfileSHA256: rv.Digest(p), CandidateSHA256: rv.Digest(candidate), CIBundleSHA256: rv.Digest(bundle), CIConfigSHA256: cp, Reviewers: []Reviewer{}, ApprovalsDirectory: directory(t, tmp, "approvals"), SubmissionJobs: []string{directory(t, tmp, "worker"), directory(t, tmp, "signer")}, StatusDirectory: directory(t, tmp, "status")}
	if channel != "main" {
		c.Schema = "upside-prerelease-transport/1"
		c.PublicationJobs = c.SubmissionJobs
		c.SubmissionJobs = nil
	}
	for _, role := range []string{"maintainer", "builder"} {
		max := 2
		if role == "maintainer" {
			max = 3
		}
		for i := 1; i <= max; i++ {
			id := fmt.Sprintf("%s-%d", role, i)
			c.Reviewers = append(c.Reviewers, Reviewer{role, id, directory(t, tmp, id+"-in"), directory(t, tmp, id+"-out")})
		}
	}
	return c, p, candidate, bundle, files, now
}
func sign(t *testing.T, c CandidateTransport, p, raw, bundle []byte, files map[string][]byte, now time.Time, r Reviewer) {
	t.Helper()
	in := sub.CandidateSigningInput{Profile: p, ProfileSHA256: c.ProfileSHA256, Candidate: raw, CandidateSHA256: c.CandidateSHA256, Files: files, CIBundle: bundle, CIBundleSHA256: c.CIBundleSHA256, CIConfigSHA256: c.CIConfigSHA256, Role: r.Role, Identity: r.Identity}
	review, e := sub.ReviewCandidateSigning(in, now)
	if e != nil {
		t.Fatal(e)
	}
	i := r.Identity[len(r.Identity)-1] - '0'
	seed := bytes.Repeat([]byte{i}, 32)
	if r.Role == "builder" {
		seed[0] += 10
	}
	key := ed25519.NewKeyFromSeed(seed)
	response, e := sub.CandidateSign(t.Context(), in, rv.Digest(canon(t, review)), func() time.Time { return now }, func(_ context.Context, m []byte) ([]byte, error) { return ed25519.Sign(key, m), nil })
	if e != nil {
		t.Fatal(e)
	}
	write(t, filepath.Join(r.Outbox, ResponseName(c.CandidateSHA256, r.Role, r.Identity)), response)
}
func TestCandidateDeliveryCollectsAndFreezesApprovalSet(t *testing.T) {
	c, p, raw, bundle, files, now := fixture(t)
	report, e := CandidateStep(c, p, raw, bundle, files, now)
	if e != nil || report.RequestSHA256 != "" {
		t.Fatal(report, e)
	}
	for _, r := range c.Reviewers {
		if r.Identity != "maintainer-3" {
			sign(t, c, p, raw, bundle, files, now, r)
		}
	}
	report, e = CandidateStep(c, p, raw, bundle, files, now)
	if e != nil || report.RequestSHA256 == "" {
		t.Fatal(report, e)
	}
	before := read(t, filepath.Join(c.SubmissionJobs[0], c.CandidateSHA256, "request.json"))
	sign(t, c, p, raw, bundle, files, now, c.Reviewers[2])
	for _, lose := range []bool{false, true} {
		if lose {
			os.Remove(filepath.Join(c.ApprovalsDirectory, c.CandidateSHA256+".selection.json"))
		}
		again, e := CandidateStep(c, p, raw, bundle, files, now)
		if e != nil || again.RequestSHA256 != report.RequestSHA256 {
			t.Fatal("changed selection after late approval/recovery", e)
		}
		if !bytes.Equal(before, read(t, filepath.Join(c.SubmissionJobs[0], c.CandidateSHA256, "request.json"))) {
			t.Fatal("request changed")
		}
	}
}
func TestCandidateTransportRejectsUntrustedRoutesAndResponses(t *testing.T) {
	for _, kind := range []string{"overlap", "unknown signer", "wrong response", "corrupt receipt", "bad pin"} {
		t.Run(kind, func(t *testing.T) {
			c, p, raw, bundle, files, now := fixture(t)
			switch kind {
			case "overlap":
				c.Reviewers[0].Outbox = c.Reviewers[0].Inbox
			case "unknown signer":
				c.Reviewers[0].Identity = "unknown"
			case "wrong response":
				sign(t, c, p, raw, bundle, files, now, c.Reviewers[1])
				write(t, filepath.Join(c.Reviewers[0].Outbox, ResponseName(c.CandidateSHA256, c.Reviewers[0].Role, c.Reviewers[0].Identity)), read(t, filepath.Join(c.Reviewers[1].Outbox, ResponseName(c.CandidateSHA256, c.Reviewers[1].Role, c.Reviewers[1].Identity))))
			case "corrupt receipt":
				write(t, filepath.Join(c.ApprovalsDirectory, c.CandidateSHA256+".selection.json"), []byte("{}\n"))
			case "bad pin":
				c.ProfileSHA256 = strings.Repeat("0", 64)
			}
			if _, e := CandidateStep(c, p, raw, bundle, files, now); e == nil {
				t.Fatal("unsafe route accepted")
			}
		})
	}
}
func TestObservationFreshnessAndScope(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	h := strings.Repeat("a", 64)
	o := Observation{Schema: "upside-release-observation/1", Role: "worker", ProfileSHA256: h, ManifestSHA256: h, RequestSHA256: h, At: now.Format(time.RFC3339), Phase: "confirmed", ProposalID: 1}
	if e := CheckObservation(o, "worker", h, h, h, "", now, time.Minute); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"stale", "future", "job", "phase"} {
		bad := o
		switch kind {
		case "stale":
			bad.At = now.Add(-2 * time.Minute).Format(time.RFC3339)
		case "future":
			bad.At = now.Add(time.Second).Format(time.RFC3339)
		case "job":
			bad.RequestSHA256 = strings.Repeat("b", 64)
		case "phase":
			bad.Phase = "installed"
		}
		if e := CheckObservation(bad, "worker", h, h, h, "", now, time.Minute); e == nil {
			t.Fatal("bad observation", kind)
		}
	}
}
func TestCourierUsesOnlySelectedPublicFiles(t *testing.T) {
	_, p, _, _, files, now := fixture(t)
	request := read(t, "../testdata/candidate/component-release/request.json")
	pin := rv.Digest(request)
	tmp := t.TempDir()
	c := CourierConfig{Schema: "upside-submission-courier/1", ProfileSHA256: rv.Digest(p), RequestSHA256: pin, WorkerMailbox: directory(t, tmp, "worker-mailbox"), SignerMailbox: directory(t, tmp, "signer-mailbox"), SignerDevice: directory(t, tmp, "signer-device"), ProviderDevice: directory(t, tmp, "provider-device"), WorkerJobs: directory(t, tmp, "worker-jobs"), SignerJobs: directory(t, tmp, "signer-jobs"), StatusDirectory: directory(t, tmp, "status")}
	box, e := sub.OpenMailbox(c.WorkerMailbox)
	if e != nil {
		t.Fatal(e)
	}
	if e = box.PublishRequest(c.ProfileSHA256, request, pin); e != nil {
		t.Fatal(e)
	}
	box.Close()
	write(t, filepath.Join(c.WorkerMailbox, "private.pem"), []byte("must not be transported"))
	report, e := CourierStep(c, p, request, files, now)
	if e != nil || len(report.Deliveries) != 6 {
		t.Fatal(report, e)
	}
	received, e := sub.OpenMailbox(c.SignerMailbox)
	if e != nil {
		t.Fatal(e)
	}
	defer received.Close()
	got, e := received.ReadRequest(c.ProfileSHA256, pin)
	if e != nil || !bytes.Equal(got, request) {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(c.SignerMailbox, "private.pem")); !os.IsNotExist(e) {
		t.Fatal("unselected file copied")
	}
	write(t, filepath.Join(c.ProviderDevice, pin+".txraw"), []byte("not a signed transaction"))
	if _, e = CourierStep(c, p, request, files, now); e == nil {
		t.Fatal("invalid response accepted")
	}
	if _, e = os.Stat(filepath.Join(c.SignerDevice, pin+".txraw")); !os.IsNotExist(e) {
		t.Fatal("invalid signature poisoned inbox")
	}
	c.SignerMailbox = c.WorkerMailbox
	if _, e = ParseCourier(canon(t, c), rv.Digest(canon(t, c))); e == nil {
		t.Fatal("overlapping roles")
	}
}
