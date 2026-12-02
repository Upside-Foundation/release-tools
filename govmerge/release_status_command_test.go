package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	obs "github.com/Upside-Foundation/release-tools/govmerge/installationstatus"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rs "github.com/Upside-Foundation/release-tools/releasestatus"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUnifiedStatusBindsInstallationToCandidateAndEnrollment(t *testing.T) {
	root, r, m, a, now := candidateTestFixture(t, "component-release")
	tmp := t.TempDir()
	summary := filepath.Join(tmp, "summary")
	candidateTestWrite(t, summary, []byte(a.Body.Proposal.Summary))
	dir := filepath.Join(tmp, "candidate")
	if e := cmdCandidate("candidate-prepare", candidateTestArgs(t, root, dir, summary, r, m, a), &bytes.Buffer{}, now); e != nil {
		t.Fatal(e)
	}
	raw := candidateTestRead(t, filepath.Join(dir, "candidate.json"))
	profile := candidateTestRead(t, filepath.Join(root, "profile.json"))
	c := candidateTestDecode[sub.Candidate](t, raw)
	manifest := candidateTestDecode[rv.Manifest](t, c.Manifest)
	p := candidateTestDecode[sub.Profile](t, profile)
	boot, e := rp.ParseBootstrap(p.Bootstrap)
	if e != nil {
		t.Fatal(e)
	}
	manifestBytes, _ := rv.Canonical(manifest)
	config := obs.Config{Schema: "upside-installation-observer/1", Scope: rs.Scope{Deployment: boot.Deployment, ChainID: manifest.ChainID, Channel: manifest.Channel}, ManifestSHA256: rv.Digest(manifestBytes), InstallationDirectory: filepath.Join(tmp, "installed"), ReceiptSHA256: strings.Repeat("b", 64)}
	configRaw, _ := rv.Canonical(config)
	configPath := filepath.Join(tmp, "observer.json")
	candidateTestWrite(t, configPath, configRaw)
	path := filepath.Join(tmp, "observation.json")
	art := manifest.Artifacts[0]
	report := obs.Report{Schema: "upside-installation-observation/1", Scope: config.Scope, ConfigSHA256: rv.Digest(configRaw), ManifestSHA256: config.ManifestSHA256, ReceiptSHA256: config.ReceiptSHA256, At: now.Format(time.RFC3339Nano), Installation: "verified bytes", Activation: "unobserved", Artifacts: []rs.InstalledArtifact{{Component: rs.Component{Name: art.Component, ManifestSHA256: config.ManifestSHA256, ArtifactSHA256: art.SHA256}, Path: "files/" + art.Name, Length: art.Length}}, Processes: []obs.Process{}}
	args := []string{"--profile", filepath.Join(root, "profile.json"), "--profile-sha256", rv.Digest(profile), "--candidate", dir, "--candidate-sha256", rv.Digest(raw), "--json", "--installation-status", path, "--installation-config", configPath, "--installation-config-sha256", rv.Digest(configRaw)}
	for _, kind := range []string{"valid", "stale", "wrong receipt", "wrong config", "wrong deployment", "wrong artifact", "partial"} {
		t.Run(kind, func(t *testing.T) {
			bad := report
			bad.Artifacts = append([]rs.InstalledArtifact{}, report.Artifacts...)
			switch kind {
			case "stale":
				bad.At = now.Add(-time.Hour).Format(time.RFC3339Nano)
			case "wrong receipt":
				bad.ReceiptSHA256 = strings.Repeat("c", 64)
			case "wrong config":
				bad.ConfigSHA256 = strings.Repeat("c", 64)
			case "wrong deployment":
				bad.Scope.Deployment = "elsewhere"
			case "wrong artifact":
				bad.Artifacts[0].Component.ArtifactSHA256 = strings.Repeat("c", 64)
			case "partial":
				bad.Artifacts = nil
			}
			b, _ := rv.Canonical(bad)
			candidateTestWrite(t, path, b)
			var out bytes.Buffer
			if e := cmdReleaseStatus(args, &out, now); e != nil {
				t.Fatal(e)
			}
			status := candidateTestDecode[releaseStatus](t, out.Bytes())
			stages := map[string]string{}
			for _, s := range status.Stages {
				stages[s.Name] = s.State
			}
			if kind == "valid" {
				if stages["Installation"] != "reported verified bytes" || stages["Activation"] != "reported unobserved" {
					t.Fatal(status)
				}
			} else if stages["Installation"] != "unknown" || stages["Activation"] != "unobserved" {
				t.Fatal("untrusted report advanced status", status)
			}
			if stages["Governance"] != "unknown" || stages["Approvals"] != "waiting" {
				t.Fatal("installation became authorization", status)
			}
		})
	}
}

func TestUnifiedReleaseStatusSeparatesSubmissionVoteAndInstall(t *testing.T) {
	root, r, m, a, now := candidateTestFixture(t, "component-release")
	tmp := t.TempDir()
	summary := filepath.Join(tmp, "summary")
	candidateTestWrite(t, summary, []byte(a.Body.Proposal.Summary))
	dir := filepath.Join(tmp, "candidate")
	if e := cmdCandidate("candidate-prepare", candidateTestArgs(t, root, dir, summary, r, m, a), &bytes.Buffer{}, now); e != nil {
		t.Fatal(e)
	}
	raw := candidateTestRead(t, filepath.Join(dir, "candidate.json"))
	pin := rv.Digest(raw)
	p := candidateTestRead(t, filepath.Join(root, "profile.json"))
	files := map[string][]byte{}
	for _, art := range m.Artifacts {
		files[art.Name] = candidateTestRead(t, filepath.Join(dir, "artifacts", art.Name))
	}
	approvals := filepath.Join(tmp, "approvals")
	os.Mkdir(approvals, 0700)
	args := []string{"--profile", filepath.Join(root, "profile.json"), "--profile-sha256", rv.Digest(p), "--candidate", dir, "--candidate-sha256", pin, "--approvals", approvals, "--json"}
	readStatus := func(extra ...string) releaseStatus {
		t.Helper()
		var out bytes.Buffer
		if e := cmdReleaseStatus(append(append([]string{}, args...), extra...), &out, now); e != nil {
			t.Fatal(e)
		}
		var s releaseStatus
		if e := json.Unmarshal(out.Bytes(), &s); e != nil {
			t.Fatal(e)
		}
		return s
	}
	stage := func(s releaseStatus, name string) releaseStage {
		for _, v := range s.Stages {
			if v.Name == name {
				return v
			}
		}
		t.Fatal("missing stage", name)
		return releaseStage{}
	}
	s := readStatus()
	if stage(s, "Approvals").State != "waiting" || stage(s, "Installation").State != "unobserved" {
		t.Fatal(s)
	}
	review, e := sub.ReviewPreparedCandidate(p, rv.Digest(p), raw, pin, files, nil, now)
	if e != nil {
		t.Fatal(e)
	}
	for _, req := range review.Signing {
		for i := 1; i <= 2; i++ {
			id := fmt.Sprintf("%s-%d", req.Role, i)
			seed := bytes.Repeat([]byte{byte(i)}, 32)
			if req.Role == "builder" {
				seed[0] += 10
			}
			key := ed25519.NewKeyFromSeed(seed)
			var sigs []string
			for _, msg := range req.Messages {
				b, _ := hex.DecodeString(msg.MessageHex)
				sigs = append(sigs, hex.EncodeToString(ed25519.Sign(key, b)))
			}
			response, e := sub.CandidateReceipt(p, rv.Digest(p), raw, pin, files, req.Role, id, sigs, now)
			if e != nil {
				t.Fatal(e)
			}
			candidateTestWrite(t, filepath.Join(approvals, hf.ResponseName(pin, req.Role, id)), response)
		}
	}
	s = readStatus()
	if s.RequestSHA256 == "" || stage(s, "Approvals").State != "complete locally" {
		t.Fatal(s)
	}
	observation := hf.Observation{Schema: "upside-release-observation/1", Role: "worker", ProfileSHA256: rv.Digest(p), ManifestSHA256: review.ManifestSHA256, RequestSHA256: s.RequestSHA256, At: now.Format(time.RFC3339Nano), Phase: "confirmed", ProposalID: 7}
	path := filepath.Join(tmp, "worker.json")
	b, _ := rv.Canonical(observation)
	candidateTestWrite(t, path, b)
	s = readStatus("--worker-status", path)
	if stage(s, "Governance").State != "awaiting verification" || stage(s, "Publication cli").State != "unknown" || stage(s, "Installation").State != "unobserved" {
		t.Fatal("submission promoted later stages", s)
	}
	for _, kind := range []string{"stale", "future", "wrong job", "error", "missing"} {
		o := observation
		switch kind {
		case "stale":
			o.At = now.Add(-time.Hour).Format(time.RFC3339)
		case "future":
			o.At = now.Add(time.Second).Format(time.RFC3339)
		case "wrong job":
			o.RequestSHA256 = strings.Repeat("a", 64)
		case "error":
			o.Problem = "receipt unavailable"
		}
		b, _ := rv.Canonical(o)
		candidateTestWrite(t, path, b)
		if kind == "missing" {
			os.Remove(path)
		}
		status := readStatus("--worker-status", path)
		if stage(status, "Governance").State != "unknown" {
			t.Fatal("unavailable report implied vote", kind, status)
		}
	}
	publisher := hf.Observation{Schema: "upside-release-observation/1", Role: "publisher", ProfileSHA256: strings.Repeat("c", 64), ManifestSHA256: review.ManifestSHA256, Component: "cli", At: now.Format(time.RFC3339Nano), Phase: "published"}
	pubpath := filepath.Join(tmp, "publisher.json")
	b, _ = rv.Canonical(publisher)
	candidateTestWrite(t, pubpath, b)
	s = readStatus("--publication-status", "cli="+pubpath, "--publication-profile", "cli="+publisher.ProfileSHA256)
	if stage(s, "Governance").State != "reported authorized" || stage(s, "Installation").State != "unobserved" {
		t.Fatal("publication implied install", s)
	}
	if e := cmdReleaseStatus(append(append([]string{}, args...), "--publication-status", "network="+pubpath, "--publication-profile", "network="+publisher.ProfileSHA256), &bytes.Buffer{}, now); e == nil {
		t.Fatal("wrong component accepted")
	}
}
func TestTransportInputsCannotBecomeOutput(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	dest := filepath.Join(root, "destination")
	os.Mkdir(source, 0700)
	os.Mkdir(dest, 0700)
	file := filepath.Join(source, "profile.json")
	candidateTestWrite(t, file, []byte("profile"))
	if e := transportInputSeparation([]string{dest}, file, source); e != nil {
		t.Fatal(e)
	}
	if e := transportInputSeparation([]string{source}, file); e == nil {
		t.Fatal("profile output overlap")
	}
	nested := filepath.Join(source, "nested")
	os.Mkdir(nested, 0700)
	if e := transportInputSeparation([]string{nested}, source); e == nil {
		t.Fatal("nested source output")
	}
	alias := filepath.Join(root, "alias")
	os.Symlink(source, alias)
	if e := transportInputSeparation([]string{source}, filepath.Join(alias, "profile.json")); e == nil {
		t.Fatal("aliased input output")
	}
}
