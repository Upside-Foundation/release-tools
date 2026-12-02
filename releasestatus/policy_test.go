package releasestatus

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
)

func testPolicy(t *testing.T) (Authority, Envelope, map[string]ed25519.PrivateKey) {
	t.Helper()
	a := Authority{Schema: AuthoritySchema, Scope: Scope{"localnet", "upside_61879-1", "main"}, Threshold: 2}
	keys := map[string]ed25519.PrivateKey{}
	for _, id := range []string{"alice", "bob", "carol"} {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		a.Maintainers = append(a.Maintainers, Identity{id, hex.EncodeToString(pub)})
		keys[id] = key
	}
	raw, _ := Canonical(a)
	e := Envelope{Body: Body{Schema: BodySchema, AuthoritySHA256: Digest(raw), PreviousSHA256: "genesis", Authors: []string{"alice"}, Policy: Policy{Scope: a.Scope, Revision: 1, Rules: []Rule{{Component: Component{"cli", strings.Repeat("a", 64), strings.Repeat("b", 64)}, Operation: Sign}}}}}
	signPolicy(t, &e, keys)
	return a, e, keys
}
func signPolicy(t *testing.T, e *Envelope, keys map[string]ed25519.PrivateKey) {
	t.Helper()
	msg, err := SigningMessage(e.Body)
	if err != nil {
		t.Fatal(err)
	}
	e.Signatures = nil
	for _, id := range []string{"alice", "bob"} {
		e.Signatures = append(e.Signatures, Signature{id, hex.EncodeToString(ed25519.Sign(keys[id], msg))})
	}
}
func TestCollectivePolicyAndNextRevision(t *testing.T) {
	a, e, keys := testPolicy(t)
	raw, _ := Canonical(e)
	if err := Next(raw, nil, a); err != nil {
		t.Fatal(err)
	}
	e.Body.Policy.Revision++
	e.Body.PreviousSHA256 = Digest(raw)
	e.Body.Policy.Rules[0].WithdrawAt = "2026-10-28T12:00:00Z"
	e.Body.Policy.Rules[0].Reason = "vulnerable signer"
	signPolicy(t, &e, keys)
	next, _ := Canonical(e)
	if err := Next(next, raw, a); err != nil {
		t.Fatal(err)
	}
	if err := Next(raw, next, a); err == nil {
		t.Fatal("replayed old policy")
	}
	if err := Next(next, nil, a); err == nil {
		t.Fatal("skipped initial revision")
	}
}
func TestPolicyRejectsAuthorityAndSignatureSubstitutions(t *testing.T) {
	for _, tc := range []string{"one-signature", "duplicate-identity", "unknown-signer", "changed-policy", "all-authors", "wrong-authority", "wrong-chain", "duplicate-keys", "wrong-threshold", "wrong-channel", "wrong-previous"} {
		t.Run(tc, func(t *testing.T) {
			a, e, keys := testPolicy(t)
			switch tc {
			case "one-signature":
				e.Signatures = e.Signatures[:1]
			case "duplicate-identity":
				e.Signatures[1] = e.Signatures[0]
			case "unknown-signer":
				e.Signatures[1].Identity = "outsider"
			case "changed-policy":
				e.Body.Policy.Revision++
			case "all-authors":
				e.Body.Authors = []string{"alice", "bob"}
				signPolicy(t, &e, keys)
			case "wrong-authority":
				e.Body.AuthoritySHA256 = strings.Repeat("f", 64)
				signPolicy(t, &e, keys)
			case "wrong-chain":
				e.Body.Policy.Scope.ChainID = "another"
				signPolicy(t, &e, keys)
			case "duplicate-keys":
				a.Maintainers[1].PublicKey = a.Maintainers[0].PublicKey
			case "wrong-threshold":
				a.Threshold = 1
			case "wrong-channel":
				a.Scope.Channel = "dev"
			case "wrong-previous":
				e.Body.PreviousSHA256 = strings.Repeat("f", 64)
				signPolicy(t, &e, keys)
			}
			raw, _ := Canonical(e)
			if Next(raw, nil, a) == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
}
func TestCanonicalAndBounds(t *testing.T) {
	a, e, _ := testPolicy(t)
	raw, _ := Canonical(e)
	for _, bad := range [][]byte{append(raw, '\n'), append(raw, raw...), []byte(strings.Replace(string(raw), `"schema":`, `"schema":"ignored","schema":`, 1)), []byte(strings.Replace(string(raw), `"revision":1`, `"revision":1.0`, 1)), make([]byte, MaxDocument+1)} {
		if _, err := Verify(bad, a); err == nil {
			t.Fatal("ambiguous or oversized encoding accepted")
		}
	}
}
