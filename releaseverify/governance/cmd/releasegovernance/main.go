// releasegovernance checks local evidence only. It cannot submit, enroll, reset
// state, publish, download, install or run a release. It has no historical-clock
// or expired-trust override; tests exercise historical data through the library.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

func read(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("expected bounded regular document")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, fmt.Errorf("document unavailable or oversized")
	}
	return b, nil
}

func run(args []string, out io.Writer, now time.Time) error {
	if len(args) > 0 && (args[0] == "review-policy-signing" || args[0] == "prepare-policy-signing-receipt" || args[0] == "check-policy-signing") {
		return policySigningCommand(args[0], args[1:], out, now)
	}
	if len(args) > 0 && (args[0] == "review-policy" || args[0] == "assemble-policy" || args[0] == "prepare-policy-signing") {
		return policyCommand(args[0], args[1:], out, now)
	}
	if len(args) > 0 && args[0] == "review-journal" {
		return reviewJournal(args[1:], out)
	}
	if len(args) == 0 || args[0] != "review-bootstrap" && args[0] != "verify-proof" {
		return fmt.Errorf("usage: releasegovernance review-bootstrap|verify-proof|review-journal|review-policy|assemble-policy|prepare-policy-signing|review-policy-signing|prepare-policy-signing-receipt|check-policy-signing [flags]")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(io.Discard)
	values := map[string]string{}
	for _, name := range []string{"bootstrap", "bootstrap-sha256", "root", "anchor", "review-state", "review-state-sha256", "chain", "channel", "manifest", "admission", "proof", "digest", "action", "sequence", "previous"} {
		f.Func(name, "independently selected review input", func(value string) error {
			if _, present := values[name]; present {
				return fmt.Errorf("duplicate flag --%s", name)
			}
			values[name] = value
			return nil
		})
	}
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 || values["chain"] == "" || values["channel"] == "" {
		return fmt.Errorf("chain and channel are required; no positional arguments accepted")
	}
	if args[0] == "review-bootstrap" {
		allowed := map[string]bool{"bootstrap": true, "bootstrap-sha256": true, "root": true, "anchor": true, "chain": true, "channel": true}
		var bad string
		f.Visit(func(v *flag.Flag) {
			if !allowed[v.Name] {
				bad = v.Name
			}
		})
		if bad != "" {
			return fmt.Errorf("flag --%s not accepted by review-bootstrap", bad)
		}
	} else {
		for _, name := range []string{"manifest", "admission", "proof", "digest", "action", "sequence", "previous"} {
			if values[name] == "" {
				return fmt.Errorf("verify-proof requires --%s", name)
			}
		}
	}
	b, trust, authority, err := proofReviewAuthority(values, now)
	if err != nil {
		return err
	}
	if b.Policy.ChainID != values["chain"] || b.Channel != values["channel"] {
		return fmt.Errorf("review authority differs from expected chain/channel")
	}
	checkpoint := b.Checkpoint
	result := "bootstrap-verified-not-enrolled"
	if args[0] == "verify-proof" {
		sequence, err := strconv.ParseUint(values["sequence"], 10, 64)
		if err != nil || sequence == 0 {
			return fmt.Errorf("invalid release sequence")
		}
		manifest, err := read(values["manifest"], rv.MaxDocument)
		if err != nil {
			return err
		}
		admission, err := read(values["admission"], rv.MaxDocument)
		if err != nil {
			return err
		}
		proof, err := read(values["proof"], governance.MaxProof)
		if err != nil {
			return err
		}
		a, err := governance.New(manifest, admission, proof, b.Policy)
		if err != nil {
			return err
		}
		policy, _ := rv.Canonical(b.Policy)
		req := rv.GovernanceRequest{ManifestSHA256: values["digest"], PolicySHA256: rv.Digest(policy), ChainID: values["chain"], Channel: values["channel"], Action: values["action"], Sequence: sequence, Previous: values["previous"]}
		checkpoint, err = a.VerifyCheckpoint(context.Background(), req, trust, now)
		if err != nil {
			return err
		}
		result = "governance-verified-not-release-authorized"
	}
	policy, _ := rv.Canonical(b.Policy)
	return json.NewEncoder(out).Encode(map[string]any{"status": result, "bootstrap_sha256": authority.BootstrapSHA256, "checkpoint": checkpoint, "evaluated_policy_sha256": rv.Digest(policy), "evaluated_policy": b.Policy, "authority": authority})
}

type reviewAuthority struct {
	Source               string `json:"source"`
	BootstrapSHA256      string `json:"bootstrap_sha256"`
	ReviewStateSHA256    string `json:"review_state_sha256,omitempty"`
	RegistryRecordSHA256 string `json:"registry_record_sha256,omitempty"`
	RegistrySequence     uint64 `json:"registry_sequence,omitempty"`
}

// An adopted-policy snapshot is pinned independently by the operator's retained
// client. It cannot be combined with a candidate-supplied replacement bootstrap.
// Its retained checkpoint prevents a proof from rolling back before that state.
func proofReviewAuthority(values map[string]string, now time.Time) (b rv.Bootstrap, trust rv.ChainTrust, authority reviewAuthority, err error) {
	manual := []string{"bootstrap", "bootstrap-sha256", "root", "anchor"}
	if _, present := values["review-state"]; present {
		for _, name := range manual {
			if _, ok := values[name]; ok {
				return b, trust, authority, fmt.Errorf("review state cannot be combined with bootstrap inputs")
			}
		}
		raw, e := read(values["review-state"], rv.MaxPolicyReviewState)
		if e != nil {
			return b, trust, authority, e
		}
		s, e := rv.VerifyPolicyReviewState(context.Background(), raw, values["review-state-sha256"], now)
		if e != nil {
			return b, trust, authority, e
		}
		registryRoot, current, e := s.RegistryInputs()
		if e != nil {
			return b, trust, authority, e
		}
		r, e := rp.ParseRecord(current)
		if e != nil {
			return b, trust, authority, e
		}
		// Both documents were canonically parsed and authenticated above.
		if e := json.Unmarshal(s.Bootstrap, &b); e != nil {
			return b, trust, authority, e
		}
		b.Policy, e = rp.ParsePolicy(r.Policy)
		if e != nil {
			return b, trust, authority, e
		}
		trust = governance.Trust(b)
		trust.Checkpoint = s.Checkpoint
		registryScope, e := rp.ParseBootstrap(registryRoot)
		if e != nil {
			return b, trust, authority, e
		}
		trust.Deployment, trust.RegistryRootSHA256, trust.RegistryRecordSHA256 = registryScope.Deployment, rv.Digest(registryRoot), rv.Digest(current)
		authority = reviewAuthority{Source: "authenticated-adopted-policy", BootstrapSHA256: rv.Digest(s.Bootstrap), ReviewStateSHA256: values["review-state-sha256"], RegistryRecordSHA256: rv.Digest(current), RegistrySequence: r.Sequence}
		return b, trust, authority, nil
	}
	if _, present := values["review-state-sha256"]; present {
		return b, trust, authority, fmt.Errorf("review state required with its fingerprint")
	}
	for _, name := range manual {
		if values[name] == "" {
			return b, trust, authority, fmt.Errorf("--%s is required", name)
		}
	}
	bootstrap, err := read(values["bootstrap"], rv.MaxDocument)
	if err != nil {
		return b, trust, authority, err
	}
	root, err := read(values["root"], rv.MaxDocument)
	if err != nil {
		return b, trust, authority, err
	}
	raw, err := read(values["anchor"], cp.MaxEvidence)
	if err != nil {
		return b, trust, authority, err
	}
	var anchor cp.Block
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&anchor); err != nil {
		return b, trust, authority, err
	}
	canon, err := rv.Canonical(anchor)
	if err != nil || !bytes.Equal(canon, raw) {
		return b, trust, authority, fmt.Errorf("anchor must be canonical")
	}
	b, err = governance.VerifyEnrollment(context.Background(), bootstrap, root, values["bootstrap-sha256"], anchor, now)
	if err != nil {
		return b, trust, authority, err
	}
	return b, governance.Trust(b), reviewAuthority{Source: "pinned-bootstrap-policy", BootstrapSHA256: values["bootstrap-sha256"]}, nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout, time.Now().UTC()); err != nil {
		fmt.Fprintln(os.Stderr, "releasegovernance:", err)
		os.Exit(1)
	}
}
