package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	g "github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

func policyCommand(op string, args []string, out io.Writer, now time.Time) error {
	f := flag.NewFlagSet(op, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	values := map[string]string{}
	required := []string{"body", "body-sha256", "chain", "deployment"}
	manual := []string{"bootstrap", "bootstrap-sha256", "history", "current-record-sha256"}
	names := append(append(append([]string{}, required...), manual...), "review-state", "review-state-sha256")
	if op == "assemble-policy" {
		names = append(names, "review-sha256", "signatures")
		required = append(required, "review-sha256", "signatures")
	}
	if op == "prepare-policy-signing" {
		names = append(names, "review-sha256", "identity")
		required = append(required, "review-sha256", "identity")
	}
	for _, name := range names {
		f.Func(name, "independently selected policy input", func(value string) error {
			if _, ok := values[name]; ok {
				return fmt.Errorf("duplicate flag --%s", name)
			}
			values[name] = value
			return nil
		})
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	if _, ok := values["review-state"]; ok {
		for _, name := range manual {
			if _, present := values[name]; present {
				return fmt.Errorf("review state cannot be combined with manual registry inputs")
			}
		}
		required = append(required, "review-state", "review-state-sha256")
	} else {
		if _, ok := values["review-state-sha256"]; ok {
			return fmt.Errorf("review state is required with its fingerprint")
		}
		required = append(required, manual...)
	}
	for _, name := range required {
		if values[name] == "" {
			return fmt.Errorf("--%s is required", name)
		}
	}
	root, current, err := policyRegistryInputs(values, now)
	if err != nil {
		return err
	}
	b, err := rp.ParseBootstrap(root)
	if err != nil {
		return err
	}
	if b.ChainID != values["chain"] || b.Deployment != values["deployment"] {
		return fmt.Errorf("registry scope mismatch")
	}
	body, err := read(values["body"], rp.MaxChange)
	if err != nil {
		return err
	}
	if rp.Digest(body) != values["body-sha256"] {
		return fmt.Errorf("policy body fingerprint mismatch")
	}
	if op == "prepare-policy-signing" {
		material := g.PolicySigningMaterial{}
		if values["review-state"] != "" {
			material.ReviewState, err = read(values["review-state"], rv.MaxPolicyReviewState)
		} else {
			material.Bootstrap = root
			var raw []byte
			raw, err = read(values["history"], 12<<20)
			if err == nil {
				err = canonicalPolicyInput(raw, &material.History)
			}
		}
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		raw, err := g.PreparePolicySigningRequest(ctx, material, body, policySigningTrust(values), now)
		if err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	if op == "review-policy" {
		review, err := rp.ReviewReplacement(root, current, body, now)
		if err != nil {
			return err
		}
		raw, _ := rp.Canonical(review)
		return json.NewEncoder(out).Encode(struct {
			Status            string    `json:"status"`
			ReviewSHA256      string    `json:"review_sha256"`
			Review            rp.Review `json:"review"`
			ReviewStateSHA256 string    `json:"review_state_sha256,omitempty"`
		}{"policy-signing-review-not-governance-authorization", rp.Digest(raw), review, values["review-state-sha256"]})
	}
	raw, err := read(values["signatures"], rp.MaxChange)
	if err != nil {
		return err
	}
	var signatures []rp.Signature
	if err := canonicalPolicyInput(raw, &signatures); err != nil {
		return err
	}
	change, err := rp.AssembleReplacement(root, current, body, values["review-sha256"], signatures, now)
	if err != nil {
		return err
	}
	_, err = out.Write(change)
	return err
}

func policyRegistryInputs(values map[string]string, now time.Time) ([]byte, []byte, error) {
	if values["review-state"] != "" {
		raw, err := read(values["review-state"], rv.MaxPolicyReviewState)
		if err != nil {
			return nil, nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		s, err := rv.VerifyPolicyReviewState(ctx, raw, values["review-state-sha256"], now)
		if err != nil {
			return nil, nil, err
		}
		return s.RegistryInputs()
	}
	root, err := read(values["bootstrap"], rp.MaxRecord)
	if err != nil {
		return nil, nil, err
	}
	if rp.Digest(root) != values["bootstrap-sha256"] {
		return nil, nil, fmt.Errorf("registry bootstrap fingerprint mismatch")
	}
	historyRaw, err := read(values["history"], 12<<20)
	if err != nil {
		return nil, nil, err
	}
	var history [][]byte
	if err := canonicalPolicyInput(historyRaw, &history); err != nil {
		return nil, nil, err
	}
	current, err := rp.Replay(root, history)
	if err != nil {
		return nil, nil, err
	}
	if rp.Digest(current) != values["current-record-sha256"] {
		return nil, nil, fmt.Errorf("current policy record fingerprint mismatch")
	}
	return root, current, nil
}

func canonicalPolicyInput(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	b, err := rp.Canonical(v)
	if err != nil || d.Decode(new(any)) != io.EOF || !bytes.Equal(b, raw) {
		return fmt.Errorf("noncanonical policy input")
	}
	return nil
}
