package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	g "github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

// Real three-validator capture, evaluated at its recorded observation time by
// the test only. The executable has no historical-clock override.
func rotatedProofInputs(t *testing.T) ([]string, time.Time, g.ClientEnrollment, rv.PolicyReviewState) {
	t.Helper()
	dir := "../../testdata/policy-hardening"
	readJSON := func(name string, v any) []byte {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, v); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var snapshot rv.PolicyReviewState
	raw := readJSON("proof-review-state.json", &snapshot)
	var proof g.Proof
	proofRaw := readJSON("proof-review-proof.json", &proof)
	if rv.Digest(raw) != "31e81139f172f04c8bf0b3dd34eff08fc7f8f27260beb57b42c33f71c00a0279" || rv.Digest(proofRaw) != "be728e40f359430cf0e620bcd129204dc02cc35f6ce1675bca66a0888d5fa4e8" {
		t.Fatal("recorded live proof review changed")
	}
	var enrollment g.ClientEnrollment
	readJSON("policy-client-enrollment.json", &enrollment)
	var command struct {
		ObservedAt string `json:"observed_at"`
	}
	readJSON("proof-review-command.json", &command)
	now, err := time.Parse(time.RFC3339Nano, command.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	manifestRaw, err := os.ReadFile(filepath.Join(dir, "rotated-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest rv.Manifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	args := []string{"verify-proof", "--review-state", filepath.Join(dir, "proof-review-state.json"), "--review-state-sha256", rv.Digest(raw), "--chain", manifest.ChainID, "--channel", manifest.Channel, "--manifest", filepath.Join(dir, "rotated-manifest.json"), "--admission", filepath.Join(dir, "rotated-admission.json"), "--proof", filepath.Join(dir, "proof-review-proof.json"), "--digest", rv.Digest(manifestRaw), "--action", manifest.Action, "--sequence", "1", "--previous", "genesis"}
	return args, now, enrollment, snapshot
}

func TestProofReviewNamesAuthenticatedAuthority(t *testing.T) {
	args, now, _, snapshot := rotatedProofInputs(t)
	var out bytes.Buffer
	if err := run(args, &out, now); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Status       string          `json:"status"`
		Policy       rv.Policy       `json:"evaluated_policy"`
		PolicySHA256 string          `json:"evaluated_policy_sha256"`
		Authority    reviewAuthority `json:"authority"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	policy, _ := rv.Canonical(result.Policy)
	_, record, err := snapshot.RegistryInputs()
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "governance-verified-not-release-authorized" || result.PolicySHA256 != rv.Digest(policy) || result.Authority.Source != "authenticated-adopted-policy" || result.Authority.RegistrySequence != 1 || result.Authority.RegistryRecordSHA256 != rv.Digest(record) || result.Authority.ReviewStateSHA256 != args[4] || result.Authority.BootstrapSHA256 != rv.Digest(snapshot.Bootstrap) {
		t.Fatal("review omitted or misstated evaluated authority", out.String())
	}
}

func TestProofReviewRejectsUntrustedOrRetiredAuthority(t *testing.T) {
	for _, mode := range []string{"wrong-pin", "missing-pin", "orphan-pin", "mixed-bootstrap", "duplicate-pin", "duplicate-chain", "wrong-chain", "wrong-channel", "tampered-history", "expired", "retired-bootstrap"} {
		t.Run(mode, func(t *testing.T) {
			args, now, enrollment, snapshot := rotatedProofInputs(t)
			switch mode {
			case "wrong-pin":
				args[4] = strings.Repeat("0", 64)
			case "missing-pin":
				args = append(args[:3], args[5:]...)
			case "orphan-pin":
				args = append(args[:1], args[3:]...)
			case "mixed-bootstrap":
				args = append(args, "--bootstrap", "unused")
			case "duplicate-pin":
				args = append(args, "--review-state-sha256", args[4])
			case "duplicate-chain":
				args = append(args, "--chain", args[6])
			case "wrong-chain":
				args[6] = "wrong-chain"
			case "wrong-channel":
				args[8] = "dev"
			case "expired":
				now = now.Add(24 * time.Hour)
			case "tampered-history":
				snapshot.Adoption.Candidate = []byte("{}\n")
				raw, _ := rv.Canonical(snapshot)
				path := filepath.Join(t.TempDir(), "tampered.json")
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				args[2], args[4] = path, rv.Digest(raw)
			case "retired-bootstrap":
				dir := t.TempDir()
				var b rv.Bootstrap
				if err := json.Unmarshal(enrollment.Bootstrap, &b); err != nil {
					t.Fatal(err)
				}
				b.Schema, b.Deployment = rv.BootstrapSchema, "localnet"
				enrollment.Bootstrap, _ = rv.Canonical(b)
				anchor, _ := rv.Canonical(enrollment.Anchor)
				for name, raw := range map[string][]byte{"bootstrap": enrollment.Bootstrap, "root": enrollment.Root, "anchor": anchor} {
					if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
						t.Fatal(err)
					}
				}
				args = append([]string{"verify-proof", "--bootstrap", filepath.Join(dir, "bootstrap"), "--bootstrap-sha256", rv.Digest(enrollment.Bootstrap), "--root", filepath.Join(dir, "root"), "--anchor", filepath.Join(dir, "anchor")}, args[5:]...)
			}
			var out bytes.Buffer
			err := run(args, &out, now)
			if err == nil || out.Len() != 0 {
				t.Fatal("invalid authority accepted", err, out.String())
			}
			if mode == "retired-bootstrap" && !strings.Contains(err.Error(), "admission differs from trusted policy") {
				t.Fatal("retired authority failed for an unrelated reason", err)
			}
		})
	}
}
