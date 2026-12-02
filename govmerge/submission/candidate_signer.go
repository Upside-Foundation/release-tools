package submission

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

type CandidateSignerReview struct {
	Schema         string          `json:"schema"`
	Role           string          `json:"role"`
	Identity       string          `json:"identity"`
	PublicKey      string          `json:"public_key"`
	CIBundleSHA256 string          `json:"ci_bundle_sha256"`
	CIConfigSHA256 string          `json:"ci_config_sha256"`
	Candidate      CandidateReview `json:"candidate"`
}

// CandidateSigningInput consists exclusively of public documents/bytes. Pins
// must be selected independently, never trusted because a CI job supplied them.
type CandidateSigningInput struct {
	Profile         []byte
	ProfileSHA256   string
	Candidate       []byte
	CandidateSHA256 string
	Files           map[string][]byte
	CIBundle        []byte
	CIBundleSHA256  string
	CIConfigSHA256  string
	Role            string
	Identity        string
}

func ReviewCandidateSigning(in CandidateSigningInput, now time.Time) (CandidateSignerReview, error) {
	var out CandidateSignerReview
	c, p, m, e := validateCandidate(in.Profile, in.ProfileSHA256, in.Candidate, in.CandidateSHA256, in.Files, now)
	if e != nil {
		return out, e
	}
	plan, e := CIPlan(in.Profile, in.ProfileSHA256, in.CIBundle, in.CIBundleSHA256, in.CIConfigSHA256, in.Files, now)
	if e != nil {
		return out, e
	}
	if !candidateMatchesCI(c, m, plan) {
		return out, fmt.Errorf("candidate is not bound to this CI package")
	}
	if in.Role != "maintainer" && in.Role != "builder" {
		return out, fmt.Errorf("invalid signer role")
	}
	pol, _ := rv.ParsePolicy(p.Policy)
	ids := pol.Maintainers
	if in.Role == "builder" {
		ids = pol.Builders
	}
	key := ""
	for _, id := range ids {
		if id.ID == in.Identity {
			key = id.PublicKey
		}
	}
	if key == "" {
		return out, fmt.Errorf("identity is not enrolled for signer role")
	}
	review, e := ReviewPreparedCandidate(in.Profile, in.ProfileSHA256, in.Candidate, in.CandidateSHA256, in.Files, nil, now)
	if e != nil {
		return out, e
	}
	return CandidateSignerReview{"upside-candidate-signer-review/1", in.Role, in.Identity, key, in.CIBundleSHA256, in.CIConfigSHA256, review}, nil
}

// CandidateSign performs one externally authorized approval operation. The
// caller owns custody/transport and supplies a fresh clock; this package never
// loads a private key or offers raw-message signing to an untrusted client.
func CandidateSign(ctx context.Context, in CandidateSigningInput, approvedReview string, now func() time.Time, sign func(context.Context, []byte) ([]byte, error)) ([]byte, error) {
	if now == nil || sign == nil {
		return nil, fmt.Errorf("clock and signer required")
	}
	review, e := ReviewCandidateSigning(in, now())
	if e != nil {
		return nil, e
	}
	raw, _ := rv.Canonical(review)
	if !digest(approvedReview) || rv.Digest(raw) != approvedReview {
		return nil, fmt.Errorf("review changed or was not explicitly approved")
	}
	pub, _ := hex.DecodeString(review.PublicKey)
	var req CandidateSigningRequest
	for _, s := range review.Candidate.Signing {
		if s.Role == in.Role {
			req = s
		}
	}
	signatures := []string{}
	for _, m := range req.Messages {
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		if _, e = ReviewCandidateSigning(in, now()); e != nil {
			return nil, e
		}
		msg, _ := hex.DecodeString(m.MessageHex)
		sig, err := sign(ctx, msg)
		if err != nil {
			return nil, err
		}
		if !ed25519.Verify(pub, msg, sig) {
			return nil, fmt.Errorf("signer returned invalid signature for enrolled key")
		}
		signatures = append(signatures, hex.EncodeToString(sig))
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	return CandidateReceipt(in.Profile, in.ProfileSHA256, in.Candidate, in.CandidateSHA256, in.Files, in.Role, in.Identity, signatures, now())
}
