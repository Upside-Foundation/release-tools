package governance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func signingFixture(t *testing.T) (*policyFixture, []byte, PolicySigningTrust, time.Time, ed25519.PrivateKey) {
	t.Helper()
	f, snapshot := adoptedPolicyReview(t)
	now := time.Now().UTC()
	s, err := rv.VerifyPolicyReviewState(context.Background(), snapshot, rv.Digest(snapshot), now)
	if err != nil {
		t.Fatal(err)
	}
	root, current, err := s.RegistryInputs()
	if err != nil {
		t.Fatal(err)
	}
	r, _ := rp.ParseRecord(current)
	b, _ := rp.ParseBootstrap(root)
	next, _ := rp.ParsePolicy(r.Policy)
	id := next.Maintainers[0].ID
	pub, future, _ := ed25519.GenerateKey(rand.Reader)
	next.Maintainers[0].PublicKey = hex.EncodeToString(pub)
	next.Components[0].Repository = "Upside-Foundation/next-reviewed-component"
	body := canonical(t, rp.Body{Schema: rp.ChangeSchema, BootstrapSHA256: rp.Digest(root), Sequence: 2, PreviousRecordSHA256: rp.Digest(current), CurrentPolicySHA256: rp.Digest(r.Policy), NextPolicy: canonical(t, next), Requester: id, NotBefore: now.Add(-time.Second).Format(time.RFC3339Nano), Expires: now.Add(time.Hour).Format(time.RFC3339Nano)})
	review, err := rp.ReviewReplacement(root, current, body, now)
	if err != nil {
		t.Fatal(err)
	}
	trust := PolicySigningTrust{ChainID: b.ChainID, Deployment: b.Deployment, Identity: id, ReviewSHA256: rv.Digest(canonical(t, review)), ReviewStateSHA256: rv.Digest(snapshot)}
	request, err := PreparePolicySigningRequest(context.Background(), PolicySigningMaterial{ReviewState: snapshot}, body, trust, now)
	if err != nil {
		t.Fatal(err)
	}
	return f, request, trust, now, future
}

func signPolicyResponse(t *testing.T, request []byte, trust PolicySigningTrust, key ed25519.PrivateKey, now time.Time) PolicySigningResponse {
	t.Helper()
	ctx := context.Background()
	checked, err := VerifyPolicySigningRequest(ctx, request, rv.Digest(request), trust, now)
	if err != nil {
		t.Fatal(err)
	}
	message, _ := hex.DecodeString(checked.Request.Review.SigningMessageHex)
	sig := rp.Signature{Identity: trust.Identity, Value: hex.EncodeToString(ed25519.Sign(key, message))}
	binding, err := PolicySigningBindingMessage(ctx, request, rv.Digest(request), trust, sig, now)
	if err != nil {
		t.Fatal(err)
	}
	return PolicySigningResponse{PolicySigningResponseSchema, rv.Digest(request), sig, hex.EncodeToString(ed25519.Sign(key, binding))}
}

func TestPortablePolicySigningRoundTrip(t *testing.T) {
	f, raw, trust, now, _ := signingFixture(t)
	before, _ := f.client.Status()
	primary, witness := f.primaryCalls.Load(), f.witnessCalls.Load()
	response := signPolicyResponse(t, raw, trust, f.newKeys[trust.Identity], now)
	got, err := VerifyPolicySigningResponse(context.Background(), raw, rv.Digest(raw), trust, canonical(t, response), now)
	if err != nil || got != response.Signature {
		t.Fatal("signature handoff changed", err)
	}
	request := decode[PolicySigningRequest](t, raw)
	if request.Review.Current.Maintainers[0].PublicKey == request.Review.Next.Maintainers[0].PublicKey || request.Review.Current.Components[0].Repository == request.Review.Next.Components[0].Repository {
		t.Fatal("hidden policy changes")
	}
	// A verified response is one signature, not a quorum or a passed vote.
	root, current, err := request.Material.registry(context.Background(), trust, now)
	if err != nil {
		t.Fatal(err)
	}
	body := append(bytes.Clone(request.Body), '\n')
	if _, err := rp.AssembleReplacement(root, current, body, trust.ReviewSHA256, []rp.Signature{got}, now); err == nil {
		t.Fatal("one signature activated quorum")
	}
	id2 := request.Review.Current.Maintainers[1].ID
	trust2 := trust
	trust2.Identity = id2
	raw2, err := PreparePolicySigningRequest(context.Background(), request.Material, body, trust2, now)
	if err != nil {
		t.Fatal(err)
	}
	response2 := signPolicyResponse(t, raw2, trust2, f.newKeys[id2], now)
	sig2, err := VerifyPolicySigningResponse(context.Background(), raw2, rv.Digest(raw2), trust2, canonical(t, response2), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rp.AssembleReplacement(root, current, body, trust.ReviewSHA256, []rp.Signature{got, sig2}, now); err != nil {
		t.Fatal(err)
	}
	after, _ := f.client.Status()
	if before != after || primary != f.primaryCalls.Load() || witness != f.witnessCalls.Load() {
		t.Fatal("signing performed client I/O or changed authority")
	}
}

func TestPortablePolicySigningRejectsSubstitution(t *testing.T) {
	f, raw, trust, now, future := signingFixture(t)
	ctx := context.Background()
	for _, name := range []string{"request-pin", "review-pin", "snapshot-pin", "chain", "deployment", "identity", "mixed-trust", "missing-trust", "expired", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			tr, pin, at, c := trust, rv.Digest(raw), now, ctx
			switch name {
			case "request-pin":
				pin = strings.Repeat("0", 64)
			case "review-pin":
				tr.ReviewSHA256 = strings.Repeat("0", 64)
			case "snapshot-pin":
				tr.ReviewStateSHA256 = strings.Repeat("0", 64)
			case "chain":
				tr.ChainID = "other"
			case "deployment":
				tr.Deployment = "mainnet"
			case "identity":
				tr.Identity = "unknown"
			case "mixed-trust":
				tr.BootstrapSHA256 = strings.Repeat("0", 64)
			case "missing-trust":
				tr.ReviewStateSHA256 = ""
			case "expired":
				at = now.Add(24 * time.Hour)
			case "cancelled":
				var cancel context.CancelFunc
				c, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, err := VerifyPolicySigningRequest(c, raw, pin, tr, at); err == nil {
				t.Fatal("invalid request accepted")
			}
		})
	}
	for name, mutate := range map[string]func(*PolicySigningRequest){
		"review":         func(r *PolicySigningRequest) { r.Review.Next = r.Review.Current },
		"body":           func(r *PolicySigningRequest) { r.Body = []byte(`{}`) },
		"schema":         func(r *PolicySigningRequest) { r.Schema = "other" },
		"identity":       func(r *PolicySigningRequest) { r.Identity = "unknown" },
		"mixed-material": func(r *PolicySigningRequest) { r.Material.Bootstrap = []byte(`{}`) },
		"proof":          func(r *PolicySigningRequest) { r.Material.ReviewState = []byte(`{}`) },
	} {
		t.Run(name, func(t *testing.T) {
			r := decode[PolicySigningRequest](t, raw)
			mutate(&r)
			bad := canonical(t, r)
			if _, err := VerifyPolicySigningRequest(ctx, bad, rv.Digest(bad), trust, now); err == nil {
				t.Fatal("changed request accepted")
			}
		})
	}
	response := signPolicyResponse(t, raw, trust, f.newKeys[trust.Identity], now)
	request := decode[PolicySigningRequest](t, raw)
	msg, _ := hex.DecodeString(request.Review.SigningMessageHex)
	for _, name := range []string{"schema", "request", "identity", "future-key", "retired-key", "wrong-domain", "missing-binding", "wrong-binding", "uppercase", "expired"} {
		t.Run(name, func(t *testing.T) {
			r, at := response, now
			switch name {
			case "schema":
				r.Schema = "other"
			case "request":
				r.RequestSHA256 = strings.Repeat("0", 64)
			case "identity":
				r.Signature.Identity = "unknown"
			case "future-key":
				r.Signature.Value = hex.EncodeToString(ed25519.Sign(future, msg))
			case "retired-key":
				r.Signature.Value = hex.EncodeToString(ed25519.Sign(f.oldKeys[trust.Identity], msg))
			case "wrong-domain":
				r.Signature.Value = hex.EncodeToString(ed25519.Sign(f.newKeys[trust.Identity], request.Body))
			case "missing-binding":
				r.Binding = ""
			case "wrong-binding":
				r.Binding = r.Signature.Value
			case "uppercase":
				r.Binding = strings.ToUpper(r.Binding)
			case "expired":
				at = now.Add(24 * time.Hour)
			}
			if _, err := VerifyPolicySigningResponse(ctx, raw, rv.Digest(raw), trust, canonical(t, r), at); err == nil {
				t.Fatal("invalid signature accepted")
			}
		})
	}
	// Refreshing provenance does not change policy signing bytes. Relabelling
	// an old response still fails because the second signature binds the request.
	s := decode[rv.PolicyReviewState](t, request.Material.ReviewState)
	s.ExportedAt = now.Add(time.Second).Format(time.RFC3339Nano)
	request.Material.ReviewState = canonical(t, s)
	newTrust := trust
	newTrust.ReviewStateSHA256 = rv.Digest(request.Material.ReviewState)
	newRaw := canonical(t, request)
	if _, err := VerifyPolicySigningRequest(ctx, newRaw, rv.Digest(newRaw), newTrust, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	response.RequestSHA256 = rv.Digest(newRaw)
	if _, err := VerifyPolicySigningResponse(ctx, newRaw, rv.Digest(newRaw), newTrust, canonical(t, response), now.Add(2*time.Second)); err == nil {
		t.Fatal("receipt relabelled to fresh snapshot")
	}
}

func TestPortablePolicySigningCanonicalAndSizeLimits(t *testing.T) {
	f, raw, trust, now, _ := signingFixture(t)
	response := canonical(t, signPolicyResponse(t, raw, trust, f.newKeys[trust.Identity], now))
	for _, bad := range [][]byte{append(bytes.Clone(raw), ' '), append(bytes.Clone(raw), raw...), bytes.Replace(raw, []byte(`"schema":`), []byte(`"unknown":true,"schema":`), 1), bytes.Replace(raw, []byte(`"identity":`), []byte(`"identity":"duplicate","identity":`), 1), bytes.Repeat([]byte{' '}, MaxPolicySigningRequest+1)} {
		if _, err := VerifyPolicySigningRequest(context.Background(), bad, rv.Digest(bad), trust, now); err == nil {
			t.Fatal("invalid request encoding accepted")
		}
	}
	for _, bad := range [][]byte{append(bytes.Clone(response), ' '), append(bytes.Clone(response), response...), bytes.Replace(response, []byte(`"schema":`), []byte(`"unknown":true,"schema":`), 1), bytes.Repeat([]byte{' '}, MaxPolicySigningResponse+1)} {
		if _, err := VerifyPolicySigningResponse(context.Background(), raw, rv.Digest(raw), trust, bad, now); err == nil {
			t.Fatal("invalid response encoding accepted")
		}
	}
}
