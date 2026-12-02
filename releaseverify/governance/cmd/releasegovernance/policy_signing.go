package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	g "github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

func policySigningTrust(v map[string]string) g.PolicySigningTrust {
	return g.PolicySigningTrust{ChainID: v["chain"], Deployment: v["deployment"], Identity: v["identity"], ReviewSHA256: v["review-sha256"], ReviewStateSHA256: v["review-state-sha256"], BootstrapSHA256: v["bootstrap-sha256"], CurrentRecordSHA256: v["current-record-sha256"]}
}

func policySigningCommand(op string, args []string, out io.Writer, now time.Time) error {
	f := flag.NewFlagSet(op, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	v := map[string]string{}
	required := []string{"request", "request-sha256", "review-sha256", "chain", "deployment", "identity"}
	names := append(append([]string{}, required...), "review-state-sha256", "bootstrap-sha256", "current-record-sha256")
	if op == "prepare-policy-signing-receipt" {
		names = append(names, "signature")
		required = append(required, "signature")
	}
	if op == "check-policy-signing" {
		names = append(names, "response")
		required = append(required, "response")
	}
	for _, name := range names {
		f.Func(name, "independently selected public signing input", func(value string) error {
			if _, ok := v[name]; ok {
				return fmt.Errorf("duplicate flag --%s", name)
			}
			v[name] = value
			return nil
		})
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	for _, name := range required {
		if v[name] == "" {
			return fmt.Errorf("--%s is required", name)
		}
	}
	if _, ok := v["review-state-sha256"]; ok {
		if v["review-state-sha256"] == "" {
			return fmt.Errorf("review-state-sha256 is empty")
		}
		for _, name := range []string{"bootstrap-sha256", "current-record-sha256"} {
			if _, ok := v[name]; ok {
				return fmt.Errorf("mixed signing trust sources")
			}
		}
	} else if v["bootstrap-sha256"] == "" || v["current-record-sha256"] == "" {
		return fmt.Errorf("independent signing trust fingerprints are required")
	}
	raw, err := read(v["request"], g.MaxPolicySigningRequest)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	trust := policySigningTrust(v)
	checked, err := g.VerifyPolicySigningRequest(ctx, raw, v["request-sha256"], trust, now)
	if err != nil {
		return err
	}
	if op == "review-policy-signing" {
		return json.NewEncoder(out).Encode(struct {
			Status        string      `json:"status"`
			RequestSHA256 string      `json:"request_sha256"`
			ReviewSHA256  string      `json:"review_sha256"`
			Signer        rp.Identity `json:"signer"`
			Review        rp.Review   `json:"review"`
		}{"policy-signing-request-verified-not-signed", v["request-sha256"], v["review-sha256"], checked.Signer, checked.Request.Review})
	}
	if op == "prepare-policy-signing-receipt" {
		sigRaw, err := read(v["signature"], g.MaxPolicySigningResponse)
		if err != nil {
			return err
		}
		var sig rp.Signature
		if err := canonicalPolicyInput(sigRaw, &sig); err != nil {
			return err
		}
		message, err := g.PolicySigningBindingMessage(ctx, raw, v["request-sha256"], trust, sig, now)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(struct {
			Status            string                  `json:"status"`
			Response          g.PolicySigningResponse `json:"response"`
			BindingMessageHex string                  `json:"binding_message_hex"`
		}{"policy-signature-verified-receipt-not-signed", g.PolicySigningResponse{Schema: g.PolicySigningResponseSchema, RequestSHA256: v["request-sha256"], Signature: sig}, hex.EncodeToString(message)})
	}
	response, err := read(v["response"], g.MaxPolicySigningResponse)
	if err != nil {
		return err
	}
	sig, err := g.VerifyPolicySigningResponse(ctx, raw, v["request-sha256"], trust, response, now)
	if err != nil {
		return err
	}
	canonical, err := rp.Canonical(sig)
	if err != nil {
		return err
	}
	_, err = out.Write(canonical)
	return err
}
