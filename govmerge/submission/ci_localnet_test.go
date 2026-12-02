package submission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// This is transport/authorization integration using explicitly public test keys
// and inert outputs, not a claim that checksum checks prove compatibility.
func rehearseCICommands(t *testing.T, ctx context.Context, relay, out, action, profileFile string, profile, request []byte, artifactDir string) ([]byte, string) {
	t.Helper()
	ci := os.Getenv("SUBMISSION_CI_BINARY")
	signer := os.Getenv("SUBMISSION_CANDIDATE_SIGNER_BINARY")
	if ci == "" || signer == "" {
		t.Fatal("CI and candidate signer executables required")
	}
	r := fixtureDecode[Request](t, request)
	m := fixtureDecode[rv.Manifest](t, r.Manifest)
	a := fixtureDecode[rv.Admission](t, r.Admission)
	p := fixtureDecode[Profile](t, profile)
	root := filepath.Join(out, action+"-ci")
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	save := func(path string, b []byte) {
		t.Helper()
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	require := func(binary string, args ...string) []byte {
		t.Helper()
		b, e := exec.CommandContext(ctx, binary, args...).CombinedOutput()
		if e != nil {
			t.Fatalf("%s: %v %s", filepath.Base(binary), e, b)
		}
		return b
	}
	inputs := filepath.Join(root, "inputs")
	os.Mkdir(inputs, 0700)
	script := "#!/bin/sh\nset -eu\n"
	for _, in := range m.Inputs {
		data := []byte("test inputs")
		if rv.Digest(data) != in.SHA256 {
			t.Fatal("unexpected fixture input")
		}
		save(filepath.Join(inputs, in.Name), data)
		script += fmt.Sprintf("printf '%%s  %%s\\n' '%s' 'inputs/%s' | sha256sum --check -\n", in.SHA256, in.Name)
	}
	for _, art := range m.Artifacts {
		script += fmt.Sprintf("printf '%%s  %%s\\n' '%s' 'artifacts/%s' | sha256sum --check -\n", art.SHA256, art.Name)
	}
	check := filepath.Join(root, "fixture-check.sh")
	save(check, []byte(script))
	material := CIMaterial{Schema: "upside-ci-material/1", ProfileSHA256: rv.Digest(profile), Action: m.Action, Sources: m.Sources, Inputs: m.Inputs, Artifacts: m.Artifacts}
	mat := canonical(t, material)
	matPath := filepath.Join(root, "material.json")
	save(matPath, mat)
	cfg := CIConfig{Schema: "upside-ci-config/1", ProfileSHA256: rv.Digest(profile), Recipes: []CIRecipe{}}
	for _, c := range p.Checks {
		cfg.Recipes = append(cfg.Recipes, CIRecipe{c, check, rv.Digest([]byte(script)), []string{}, 30})
	}
	config := canonical(t, cfg)
	cfgPath := filepath.Join(root, "config.json")
	save(cfgPath, config)
	bundleDir := filepath.Join(root, "bundle")
	save(filepath.Join(root, "ci-run.txt"), require(ci, "--profile", profileFile, "--profile-sha256", rv.Digest(profile), "--material", matPath, "--material-sha256", rv.Digest(mat), "--config", cfgPath, "--config-sha256", rv.Digest(config), "--inputs", inputs, "--artifacts", artifactDir, "--out", bundleDir))
	bundlePath := filepath.Join(bundleDir, "bundle.json")
	bundle, e := os.ReadFile(bundlePath)
	if e != nil {
		t.Fatal(e)
	}
	// Existing consent uses whole seconds: wait for the next boundary if needed.
	report := fixtureDecode[CIBundle](t, bundle)
	last, e := time.Parse(time.RFC3339Nano, report.Results[len(report.Results)-1].CompletedAt)
	if e != nil {
		t.Fatal(e)
	}
	readyAt := last.Truncate(time.Second)
	if last.Nanosecond() != 0 {
		readyAt = readyAt.Add(time.Second)
	}
	if delay := time.Until(readyAt); delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	// Consent starts after all CI checks complete.
	nb := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	summary := filepath.Join(root, "summary.txt")
	save(summary, []byte(a.Body.Proposal.Summary))
	dir := filepath.Join(root, "candidate")
	args := []string{"candidate-prepare", "--profile", profileFile, "--profile-sha256", rv.Digest(profile), "--ci-bundle", bundleDir, "--ci-sha256", rv.Digest(bundle), "--ci-config-sha256", rv.Digest(config), "--out", dir, "--summary-file", summary, "--action", m.Action, "--sequence", strconv.FormatUint(m.Sequence, 10), "--previous", m.Previous, "--expires", m.Expires, "--not-before", nb, "--account-sequence", strconv.FormatUint(r.AccountSequence, 10), "--gas", strconv.FormatUint(r.Gas, 10), "--fee", r.Fee, "--deposit", r.Deposit, "--timeout-height", strconv.FormatUint(r.TimeoutHeight, 10)}
	for _, id := range m.Authors {
		args = append(args, "--author", id)
	}
	if a.Body.Proposal.Expedited {
		args = append(args, "--expedited")
	}
	if m.Action == "software-upgrade" {
		u := a.Body.Proposal.Upgrade
		args = append(args, "--upgrade-name", u.Name, "--upgrade-height", strconv.FormatInt(u.Height, 10), "--upgrade-authority", u.Authority)
	}
	save(filepath.Join(root, "prepare.txt"), require(relay, args...))
	raw, e := os.ReadFile(filepath.Join(dir, "candidate.json"))
	if e != nil {
		t.Fatal(e)
	}
	base := []string{"--profile", profileFile, "--profile-sha256", rv.Digest(profile), "--candidate", dir, "--candidate-sha256", rv.Digest(raw)}
	unsignedPath := filepath.Join(root, "unsigned-must-not-exist.json")
	bad := append([]string{"candidate-assemble"}, base...)
	bad = append(bad, "--out", unsignedPath)
	rejected, e := exec.CommandContext(ctx, relay, bad...).CombinedOutput()
	if e == nil {
		t.Fatal("unsigned CI assembled")
	}
	save(filepath.Join(root, "unsigned-rejection.txt"), rejected)
	if _, e = os.Stat(unsignedPath); !os.IsNotExist(e) {
		t.Fatal("unsigned request output")
	}

	transportMode := os.Getenv("SUBMISSION_TRANSPORT_MODE") == "1"
	type reviewerRoute struct {
		Role     string `json:"role"`
		Identity string `json:"identity"`
		Inbox    string `json:"inbox"`
		Outbox   string `json:"outbox"`
	}
	var routes []reviewerRoute
	var transportArgs []string
	approvalsDir := filepath.Join(root, "collected-approvals")
	jobDir := filepath.Join(root, "submission-jobs")
	statusDir := filepath.Join(root, "transport-status")
	if transportMode {
		for _, d := range []string{approvalsDir, jobDir, statusDir} {
			if e = os.Mkdir(d, 0700); e != nil {
				t.Fatal(e)
			}
		}
		for _, role := range []string{"maintainer", "builder"} {
			for i := 1; i <= 2; i++ {
				id := fmt.Sprintf("%s-%d", role, i)
				in := filepath.Join(root, id+"-inbox")
				outbox := filepath.Join(root, id+"-outbox")
				if e = os.Mkdir(in, 0700); e != nil {
					t.Fatal(e)
				}
				if e = os.Mkdir(outbox, 0700); e != nil {
					t.Fatal(e)
				}
				routes = append(routes, reviewerRoute{role, id, in, outbox})
			}
		}
		config := struct {
			Schema             string          `json:"schema"`
			ProfileSHA256      string          `json:"profile_sha256"`
			CandidateSHA256    string          `json:"candidate_sha256"`
			CIBundleSHA256     string          `json:"ci_bundle_sha256"`
			CIConfigSHA256     string          `json:"ci_config_sha256"`
			Reviewers          []reviewerRoute `json:"reviewers"`
			ApprovalsDirectory string          `json:"approvals_directory"`
			SubmissionJobs     []string        `json:"submission_jobs"`
			StatusDirectory    string          `json:"status_directory"`
		}{"upside-candidate-transport/1", rv.Digest(profile), rv.Digest(raw), rv.Digest(bundle), rv.Digest(config), routes, approvalsDir, []string{jobDir}, statusDir}
		configRaw := canonical(t, config)
		path := filepath.Join(root, "transport.json")
		save(path, configRaw)
		transportArgs = []string{"release-transport", "--config", path, "--config-sha256", rv.Digest(configRaw), "--profile", profileFile, "--candidate", dir, "--ci-bundle", bundlePath, "--once"}
		save(filepath.Join(root, "transport-awaiting.json"), require(relay, transportArgs...))
	}
	approved := append([]string{"candidate-assemble"}, base...)
	for _, role := range []string{"maintainer", "builder"} {
		for i := 1; i <= 2; i++ {
			id := fmt.Sprintf("%s-%d", role, i)
			common := append([]string{}, base...)
			selectedBundle := bundlePath
			var route reviewerRoute
			if transportMode {
				for _, v := range routes {
					if v.Identity == id && v.Role == role {
						route = v
					}
				}
				common = []string{"--profile", profileFile, "--profile-sha256", rv.Digest(profile), "--candidate", filepath.Join(route.Inbox, rv.Digest(raw)), "--candidate-sha256", rv.Digest(raw)}
				selectedBundle = filepath.Join(route.Inbox, rv.Digest(raw), "ci.json")
			}
			common = append(common, "--ci-bundle", selectedBundle, "--ci-sha256", rv.Digest(bundle), "--ci-config-sha256", rv.Digest(config), "--role", role, "--identity", id)
			reviewPath := filepath.Join(root, id+"-review.json")
			reviewArgs := append([]string{"review"}, common...)
			reviewArgs = append(reviewArgs, "--out", reviewPath)
			save(filepath.Join(root, id+"-review.txt"), require(signer, reviewArgs...))
			reviewed, e := os.ReadFile(reviewPath)
			if e != nil {
				t.Fatal(e)
			}
			seed := bytes.Repeat([]byte{byte(i)}, 32)
			if role == "builder" {
				seed[0] += 10
			}
			key := ed25519.NewKeyFromSeed(seed)
			der, e := x509.MarshalPKCS8PrivateKey(key)
			if e != nil {
				t.Fatal(e)
			}
			// Fixture key lives in private temporary test storage, never public capture.
			keyPath := filepath.Join(t.TempDir(), id+".pem")
			save(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
			response := filepath.Join(root, id+"-response.json")
			if transportMode {
				response = filepath.Join(route.Outbox, rv.Digest(raw)+"."+role+"."+id+".json")
			}
			signArgs := append([]string{"sign"}, common...)
			signArgs = append(signArgs, "--approved-review-sha256", rv.Digest(reviewed), "--key-file", keyPath, "--out", response)
			save(filepath.Join(root, id+"-sign.txt"), require(signer, signArgs...))
			approved = append(approved, "--approval", response)
		}
	}
	assembledPath := filepath.Join(root, "request.json")
	approved = append(approved, "--out", assembledPath)
	save(filepath.Join(root, "assemble.txt"), require(relay, approved...))
	assembled, e := os.ReadFile(assembledPath)
	if e != nil {
		t.Fatal(e)
	}
	ar := fixtureDecode[Request](t, assembled)
	am := fixtureDecode[rv.Manifest](t, ar.Manifest)
	if bytes.Equal(ar.Manifest, r.Manifest) || len(am.Inputs) != len(m.Inputs)+3 {
		t.Fatal("CI evidence not bound into manifest")
	}
	frozen := filepath.Join(dir, "artifacts")
	if transportMode {
		save(filepath.Join(root, "transport-complete.json"), require(relay, transportArgs...))
		delivered := filepath.Join(jobDir, rv.Digest(raw))
		auto, e := os.ReadFile(filepath.Join(delivered, "request.json"))
		if e != nil || !bytes.Equal(auto, assembled) {
			t.Fatal("automatic assembly changed selected request", e)
		}
		frozen = filepath.Join(delivered, "artifacts")
		statusArgs := []string{"release-status", "--profile", profileFile, "--profile-sha256", rv.Digest(profile), "--candidate", dir, "--candidate-sha256", rv.Digest(raw), "--approvals", approvalsDir, "--transport-status", filepath.Join(statusDir, "release-transport.json"), "--json"}
		save(filepath.Join(root, "release-status-pre-submission.json"), require(relay, statusArgs...))
	}
	save(filepath.Join(root, "preflight.txt"), require(relay, "submit-preflight", "--profile", profileFile, "--profile-sha256", rv.Digest(profile), "--request", assembledPath, "--request-sha256", rv.Digest(assembled), "--artifacts", frozen))
	return assembled, frozen
}
