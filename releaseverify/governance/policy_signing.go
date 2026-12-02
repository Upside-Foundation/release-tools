package governance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"time"

	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const PolicySigningRequestSchema = "upside-policy-signing-request/1"
const PolicySigningResponseSchema = "upside-policy-signing-response/1"
const MaxPolicySigningRequest = 40 << 20
const MaxPolicySigningResponse = 4096

// PolicySigningMaterial contains public inputs only. Exactly one source of
// registry authority is allowed: authenticated snapshot or pinned manual history.
type PolicySigningMaterial struct {
	ReviewState []byte   `json:"review_state,omitempty"`
	Bootstrap   []byte   `json:"bootstrap,omitempty"`
	History     [][]byte `json:"history,omitempty"`
}

// PolicySigningTrust must come from the reviewer's independent configuration
// and reviewed inputs, never from the request under examination.
type PolicySigningTrust struct {
	ChainID, Deployment, Identity, ReviewSHA256             string
	ReviewStateSHA256, BootstrapSHA256, CurrentRecordSHA256 string
}

type PolicySigningRequest struct {
	Schema   string                `json:"schema"`
	Identity string                `json:"identity"`
	Material PolicySigningMaterial `json:"material"`
	Body     json.RawMessage       `json:"body"`
	Review   rp.Review             `json:"review"`
}

// Binding signs a separate receipt domain. Signature remains the unchanged
// chain policy signature; Binding authenticates which public package was used.
type PolicySigningResponse struct {
	Schema        string       `json:"schema"`
	RequestSHA256 string       `json:"request_sha256"`
	Signature     rp.Signature `json:"signature"`
	Binding       string       `json:"binding"`
}

type PolicySigningCheck struct {
	Request PolicySigningRequest
	Signer  rp.Identity
}

func signingDocument(raw []byte, limit int, dst any) error {
	if len(raw) == 0 || len(raw) > limit {
		return fmt.Errorf("signing document outside size bound")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	b, err := rv.Canonical(dst)
	if err != nil || d.Decode(new(any)) != io.EOF || !bytes.Equal(b, raw) {
		return fmt.Errorf("noncanonical signing document")
	}
	return nil
}

func (m PolicySigningMaterial) registry(ctx context.Context, trust PolicySigningTrust, now time.Time) ([]byte, []byte, error) {
	if len(m.ReviewState) > 0 {
		if len(m.Bootstrap) > 0 || m.History != nil || trust.BootstrapSHA256 != "" || trust.CurrentRecordSHA256 != "" {
			return nil, nil, fmt.Errorf("mixed signing trust sources")
		}
		s, err := rv.VerifyPolicyReviewState(ctx, m.ReviewState, trust.ReviewStateSHA256, now)
		if err != nil {
			return nil, nil, err
		}
		return s.RegistryInputs()
	}
	if trust.ReviewStateSHA256 != "" || !digestOK(trust.BootstrapSHA256) || !digestOK(trust.CurrentRecordSHA256) || rv.Digest(m.Bootstrap) != trust.BootstrapSHA256 {
		return nil, nil, fmt.Errorf("manual signing trust fingerprint mismatch")
	}
	current, err := rp.Replay(m.Bootstrap, m.History)
	if err != nil {
		return nil, nil, err
	}
	if rv.Digest(current) != trust.CurrentRecordSHA256 {
		return nil, nil, fmt.Errorf("current signing record fingerprint mismatch")
	}
	return m.Bootstrap, current, ctx.Err()
}

// PreparePolicySigningRequest copies public data into a canonical portable
// package. The review digest is an explicit approval input, not inferred here.
func PreparePolicySigningRequest(ctx context.Context, material PolicySigningMaterial, body []byte, trust PolicySigningTrust, now time.Time) ([]byte, error) {
	root, current, err := material.registry(ctx, trust, now)
	if err != nil {
		return nil, err
	}
	review, err := rp.ReviewReplacement(root, current, body, now)
	if err != nil {
		return nil, err
	}
	raw, err := rv.Canonical(PolicySigningRequest{PolicySigningRequestSchema, trust.Identity, material, json.RawMessage(body), review})
	if err != nil {
		return nil, err
	}
	if _, err := VerifyPolicySigningRequest(ctx, raw, rv.Digest(raw), trust, now); err != nil {
		return nil, err
	}
	return raw, nil
}

// VerifyPolicySigningRequest recomputes the full review and checks current
// authority/freshness before exposing a message to a separately controlled signer.
func VerifyPolicySigningRequest(ctx context.Context, raw []byte, pin string, trust PolicySigningTrust, now time.Time) (PolicySigningCheck, error) {
	var result PolicySigningCheck
	if !digestOK(pin) || rv.Digest(raw) != pin {
		return result, fmt.Errorf("signing request fingerprint mismatch")
	}
	var request PolicySigningRequest
	if err := signingDocument(raw, MaxPolicySigningRequest, &request); err != nil {
		return result, err
	}
	if request.Schema != PolicySigningRequestSchema || trust.ChainID == "" || trust.Deployment == "" || trust.Identity == "" || request.Identity != trust.Identity {
		return result, fmt.Errorf("signing request scope or identity mismatch")
	}
	root, current, err := request.Material.registry(ctx, trust, now)
	if err != nil {
		return result, err
	}
	// RawMessage embeds readable JSON; restore the canonical document newline.
	body := append(bytes.Clone(request.Body), '\n')
	review, err := rp.ReviewReplacement(root, current, body, now)
	if err != nil {
		return result, err
	}
	want, _ := rv.Canonical(review)
	got, _ := rv.Canonical(request.Review)
	if !digestOK(trust.ReviewSHA256) || rv.Digest(want) != trust.ReviewSHA256 || !bytes.Equal(want, got) || review.ChainID != trust.ChainID || review.Deployment != trust.Deployment {
		return result, fmt.Errorf("signing review fingerprint or scope mismatch")
	}
	for _, signer := range review.Current.Maintainers {
		if signer.ID == trust.Identity {
			return PolicySigningCheck{request, signer}, ctx.Err()
		}
	}
	return result, fmt.Errorf("signer is not a current maintainer")
}

func verifyPolicySigningSignature(checked PolicySigningCheck, signature rp.Signature) error {
	msg, err := hex.DecodeString(checked.Request.Review.SigningMessageHex)
	key, keyErr := hex.DecodeString(checked.Signer.PublicKey)
	sig, sigErr := hex.DecodeString(signature.Value)
	if err != nil || keyErr != nil || sigErr != nil || signature.Identity != checked.Signer.ID || len(sig) != ed25519.SignatureSize || hex.EncodeToString(sig) != signature.Value || !ed25519.Verify(key, msg, sig) {
		return fmt.Errorf("invalid current-maintainer policy signature")
	}
	return nil
}

// PolicySigningBindingMessage verifies the first signature and derives the
// second message. The signer must sign these bytes, not their hexadecimal text.
func PolicySigningBindingMessage(ctx context.Context, request []byte, pin string, trust PolicySigningTrust, signature rp.Signature, now time.Time) ([]byte, error) {
	checked, err := VerifyPolicySigningRequest(ctx, request, pin, trust, now)
	if err != nil {
		return nil, err
	}
	if err := verifyPolicySigningSignature(checked, signature); err != nil {
		return nil, err
	}
	return signingBindingMessage(pin, signature), nil
}

func signingBindingMessage(pin string, signature rp.Signature) []byte {
	// Separate domain from all on-chain policy and release signatures.
	b, _ := rv.Canonical(struct {
		Schema        string       `json:"schema"`
		RequestSHA256 string       `json:"request_sha256"`
		Signature     rp.Signature `json:"signature"`
	}{PolicySigningResponseSchema, pin, signature})
	return append([]byte("upside/policy-signing-receipt/v1\n"), b...)
}

// VerifyPolicySigningResponse checks freshness again and returns only the
// existing chain-compatible signature. No key access, execution or networking.
func VerifyPolicySigningResponse(ctx context.Context, request []byte, pin string, trust PolicySigningTrust, response []byte, now time.Time) (rp.Signature, error) {
	var empty rp.Signature
	checked, err := VerifyPolicySigningRequest(ctx, request, pin, trust, now)
	if err != nil {
		return empty, err
	}
	var result PolicySigningResponse
	if err := signingDocument(response, MaxPolicySigningResponse, &result); err != nil {
		return empty, err
	}
	if result.Schema != PolicySigningResponseSchema || result.RequestSHA256 != pin {
		return empty, fmt.Errorf("signature response request mismatch")
	}
	if err := verifyPolicySigningSignature(checked, result.Signature); err != nil {
		return empty, err
	}
	key, _ := hex.DecodeString(checked.Signer.PublicKey)
	sig, err := hex.DecodeString(result.Binding)
	if err != nil || len(sig) != ed25519.SignatureSize || hex.EncodeToString(sig) != result.Binding || !ed25519.Verify(key, signingBindingMessage(pin, result.Signature), sig) {
		return empty, fmt.Errorf("invalid signing receipt binding")
	}
	return result.Signature, ctx.Err()
}
