package releasepolicy

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
)

const ReviewSchema = "upside-release-policy-review/1"

// Review exposes every field of both policies as readable JSON. The exact body
// and signing message are bound by the review digest. This is signing preparation,
// not proof that the supplied current record is latest or governance has passed.
type Review struct {
	Schema              string `json:"schema"`
	Deployment          string `json:"deployment"`
	ChainID             string `json:"chain_id"`
	Channel             string `json:"channel"`
	BootstrapSHA256     string `json:"bootstrap_sha256"`
	CurrentRecordSHA256 string `json:"current_record_sha256"`
	BodySHA256          string `json:"body_sha256"`
	Sequence            uint64 `json:"sequence"`
	Requester           string `json:"requester"`
	NotBefore           string `json:"not_before"`
	Expires             string `json:"expires"`
	RequiredSignatures  int    `json:"required_current_maintainer_signatures"`
	Current             Policy `json:"current_policy"`
	Next                Policy `json:"next_policy"`
	SigningMessageHex   string `json:"signing_message_hex"`
}

func ReviewReplacement(bootstrap, current, body []byte, now time.Time) (Review, error) {
	var v Body
	if err := decode(body, MaxChange, &v); err != nil {
		return Review{}, err
	}
	if err := validateReplacement(bootstrap, current, v, now); err != nil {
		return Review{}, err
	}
	b, _ := ParseBootstrap(bootstrap)
	r, _ := ParseRecord(current)
	old, _ := ParsePolicy(r.Policy)
	next, _ := ParsePolicy(v.NextPolicy)
	msg, _ := SigningMessage(v)
	return Review{Schema: ReviewSchema, Deployment: b.Deployment, ChainID: b.ChainID, Channel: b.Channel,
		BootstrapSHA256: Digest(bootstrap), CurrentRecordSHA256: Digest(current), BodySHA256: Digest(body),
		Sequence: v.Sequence, Requester: v.Requester, NotBefore: v.NotBefore, Expires: v.Expires,
		RequiredSignatures: 2, Current: old, Next: next, SigningMessageHex: hex.EncodeToString(msg)}, nil
}

// AssembleReplacement accepts only public detached signatures. Private-key
// custody and signing occur outside this library and the release/build service.
func AssembleReplacement(bootstrap, current, body []byte, reviewPin string, signatures []Signature, now time.Time) ([]byte, error) {
	review, err := ReviewReplacement(bootstrap, current, body, now)
	if err != nil {
		return nil, err
	}
	raw, _ := Canonical(review)
	if !hashRE.MatchString(reviewPin) || Digest(raw) != reviewPin {
		return nil, fmt.Errorf("policy review fingerprint mismatch")
	}
	var v Body
	if err := decode(body, MaxChange, &v); err != nil {
		return nil, err
	}
	signed := slices.Clone(signatures)
	slices.SortFunc(signed, func(a, b Signature) int { return strings.Compare(a.Identity, b.Identity) })
	change, err := Canonical(Change{Body: v, Signatures: signed})
	if err != nil {
		return nil, err
	}
	if _, err := Next(bootstrap, current, change, now); err != nil {
		return nil, err
	}
	return change, nil
}
