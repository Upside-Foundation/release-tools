package releasepolicy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"
)

func TestReviewAndDetachedAssembly(t *testing.T) {
	b, current, c, keys, now := fixture(t)
	next, _ := ParsePolicy(c.Body.NextPolicy)
	pub, futureKey, _ := ed25519.GenerateKey(rand.Reader)
	next.Maintainers[0].PublicKey = hex.EncodeToString(pub)
	c.Body.NextPolicy = canon(t, next)
	sign(t, &c, keys, "alice", "bob")
	body := canon(t, c.Body)
	r, err := ReviewReplacement(b, current, body, now)
	if err != nil {
		t.Fatal(err)
	}
	if r.Current.Maintainers[0].PublicKey == r.Next.Maintainers[0].PublicKey || r.Current.Components[0].Repository == r.Next.Components[0].Repository || r.RequiredSignatures != 2 || r.BodySHA256 != Digest(body) {
		t.Fatal("review hides replacement", r)
	}
	msg, _ := SigningMessage(c.Body)
	if r.SigningMessageHex != hex.EncodeToString(msg) {
		t.Fatal("wrong signing bytes")
	}
	pin := Digest(canon(t, r))
	sigs := []Signature{c.Signatures[1], c.Signatures[0]}
	assembled, err := AssembleReplacement(b, current, body, pin, sigs, now)
	if err != nil || !bytes.Equal(assembled, canon(t, c)) || sigs[0].Identity != "bob" {
		t.Fatal("assembly changed signed content or caller input", err)
	}
	for _, mode := range []string{"review-pin", "body-change", "one", "duplicate", "future-key", "wrong-domain", "expired", "noncanonical"} {
		t.Run(mode, func(t *testing.T) {
			body2, pin2, at := bytes.Clone(body), pin, now
			s := append([]Signature(nil), c.Signatures...)
			switch mode {
			case "review-pin":
				pin2 = Digest([]byte("other"))
			case "body-change":
				v := c.Body
				v.Requester = "bob"
				body2 = canon(t, v)
			case "one":
				s = s[:1]
			case "duplicate":
				s[1] = s[0]
			case "future-key":
				s[0].Value = hex.EncodeToString(ed25519.Sign(futureKey, msg))
			case "wrong-domain":
				s[0].Value = hex.EncodeToString(ed25519.Sign(keys["alice"], body))
			case "expired":
				at = now.Add(2 * time.Hour)
			case "noncanonical":
				body2 = append(body2, ' ')
			}
			if _, err := AssembleReplacement(b, current, body2, pin2, s, at); err == nil {
				t.Fatal("invalid assembly accepted")
			}
		})
	}
}
