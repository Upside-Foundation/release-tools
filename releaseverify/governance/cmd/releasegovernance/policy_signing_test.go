package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	g "github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

func TestPortablePolicySigningCommands(t *testing.T) {
	args, change, now := policyInputs(t)
	var prior bytes.Buffer
	if err := run(args, &prior, now); err != nil {
		t.Fatal(err)
	}
	var review struct {
		Pin    string    `json:"review_sha256"`
		Review rp.Review `json:"review"`
	}
	if err := json.Unmarshal(prior.Bytes(), &review); err != nil {
		t.Fatal(err)
	}
	prepare := append(append([]string{}, args...), "--review-sha256", review.Pin, "--identity", change.Signatures[0].Identity)
	prepare[0] = "prepare-policy-signing"
	var request bytes.Buffer
	if err := run(prepare, &request, now); err != nil {
		t.Fatal(err)
	}
	requestPath := filepath.Join(t.TempDir(), "request.json")
	if err := os.WriteFile(requestPath, request.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	check := []string{"review-policy-signing", "--request", requestPath, "--request-sha256", rp.Digest(request.Bytes()), "--review-sha256", review.Pin, "--identity", change.Signatures[0].Identity, "--chain", review.Review.ChainID, "--deployment", review.Review.Deployment, "--bootstrap-sha256", review.Review.BootstrapSHA256, "--current-record-sha256", review.Review.CurrentRecordSHA256}
	var out bytes.Buffer
	if err := run(check, &out, now); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "policy-signing-request-verified-not-signed") {
		t.Fatal("wrong signing status")
	}
	sigRaw, _ := rp.Canonical(change.Signatures[0])
	sigPath := filepath.Join(t.TempDir(), "signature.json")
	if err := os.WriteFile(sigPath, sigRaw, 0600); err != nil {
		t.Fatal(err)
	}
	receipt := append(append([]string{}, check...), "--signature", sigPath)
	receipt[0] = "prepare-policy-signing-receipt"
	out.Reset()
	if err := run(receipt, &out, now); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Response g.PolicySigningResponse `json:"response"`
		Message  string                  `json:"binding_message_hex"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Response.Signature != change.Signatures[0] || result.Response.Binding != "" || result.Message == "" {
		t.Fatal("incorrect receipt preparation")
	}
	responseRaw, _ := rp.Canonical(result.Response)
	responsePath := filepath.Join(t.TempDir(), "response.json")
	if err := os.WriteFile(responsePath, responseRaw, 0600); err != nil {
		t.Fatal(err)
	}
	verify := append(append([]string{}, check...), "--response", responsePath)
	verify[0] = "check-policy-signing"
	out.Reset()
	if err := run(verify, &out, now); err == nil || out.Len() != 0 {
		t.Fatal("unsigned receipt accepted")
	}
	for _, cmd := range [][]string{prepare, check, receipt, verify} {
		for _, extra := range [][]string{{"--identity", change.Signatures[0].Identity}, {"--private-key", "not-read"}, {"--signer-command", "not-run"}, {"--now", "2026-11-02"}, {"--passed", "true"}} {
			out.Reset()
			if err := run(append(append([]string{}, cmd...), extra...), &out, now); err == nil || out.Len() != 0 {
				t.Fatal("override accepted", cmd[0], extra)
			}
		}
	}
	for i := 1; i < len(check); i += 2 {
		out.Reset()
		missing := append(append([]string{}, check[:i]...), check[i+2:]...)
		if err := run(missing, &out, now); err == nil || out.Len() != 0 {
			t.Fatal("missing selection accepted", check[i])
		}
	}
	out.Reset()
	if err := run(check, &out, now.Add(48*time.Hour)); err == nil || out.Len() != 0 {
		t.Fatal("expired manual request accepted")
	}
	for _, extra := range [][]string{{"--review-state-sha256", strings.Repeat("0", 64)}, {"--response", responsePath}, {"--signature", sigPath}} {
		out.Reset()
		if err := run(append(append([]string{}, check...), extra...), &out, now); err == nil || out.Len() != 0 {
			t.Fatal("unsupported mode accepted", extra)
		}
	}
}

func TestPortablePolicySigningCommandAcceptsCompleteResponse(t *testing.T) {
	// Test-only key, retained entirely inside the isolated test process.
	args, change, now := policyInputs(t)
	rootRaw, err := os.ReadFile(args[2])
	if err != nil {
		t.Fatal(err)
	}
	b, err := rp.ParseBootstrap(rootRaw)
	if err != nil {
		t.Fatal(err)
	}
	p, err := rp.ParsePolicy(b.Policy)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	p.Maintainers[0].PublicKey = hex.EncodeToString(pub)
	b.Policy, _ = rp.Canonical(p)
	rootRaw, _ = rp.Canonical(b)
	current, err := rp.Initial(rootRaw)
	if err != nil {
		t.Fatal(err)
	}
	change.Body.BootstrapSHA256 = rp.Digest(rootRaw)
	change.Body.PreviousRecordSHA256 = rp.Digest(current)
	change.Body.CurrentPolicySHA256 = rp.Digest(b.Policy)
	body, _ := rp.Canonical(change.Body)
	review, err := rp.ReviewReplacement(rootRaw, current, body, now)
	if err != nil {
		t.Fatal(err)
	}
	reviewRaw, _ := rp.Canonical(review)
	trust := g.PolicySigningTrust{ChainID: b.ChainID, Deployment: b.Deployment, Identity: p.Maintainers[0].ID, ReviewSHA256: rp.Digest(reviewRaw), BootstrapSHA256: rp.Digest(rootRaw), CurrentRecordSHA256: rp.Digest(current)}
	request, _ := rp.Canonical(g.PolicySigningRequest{Schema: g.PolicySigningRequestSchema, Identity: trust.Identity, Material: g.PolicySigningMaterial{Bootstrap: rootRaw}, Body: json.RawMessage(body), Review: review})
	message, _ := hex.DecodeString(review.SigningMessageHex)
	sig := rp.Signature{Identity: trust.Identity, Value: hex.EncodeToString(ed25519.Sign(key, message))}
	dir := t.TempDir()
	requestPath := filepath.Join(dir, "request.json")
	sigPath := filepath.Join(dir, "signature.json")
	responsePath := filepath.Join(dir, "response.json")
	sigRaw, _ := rp.Canonical(sig)
	for path, raw := range map[string][]byte{requestPath: request, sigPath: sigRaw} {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	flags := []string{"--request", requestPath, "--request-sha256", rp.Digest(request), "--review-sha256", trust.ReviewSHA256, "--identity", trust.Identity, "--chain", trust.ChainID, "--deployment", trust.Deployment, "--bootstrap-sha256", trust.BootstrapSHA256, "--current-record-sha256", trust.CurrentRecordSHA256}
	var out bytes.Buffer
	if err := run(append(append([]string{"prepare-policy-signing-receipt"}, flags...), "--signature", sigPath), &out, now); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Response g.PolicySigningResponse `json:"response"`
		Message  string                  `json:"binding_message_hex"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	binding, _ := hex.DecodeString(result.Message)
	result.Response.Binding = hex.EncodeToString(ed25519.Sign(key, binding))
	response, _ := rp.Canonical(result.Response)
	if err := os.WriteFile(responsePath, response, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(append(append([]string{"check-policy-signing"}, flags...), "--response", responsePath), &out, now); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), sigRaw) {
		t.Fatal("returned signature changed")
	}
}
