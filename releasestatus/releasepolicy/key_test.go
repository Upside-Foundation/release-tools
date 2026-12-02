package releasepolicy

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/oasisprotocol/curve25519-voi/curve"
)

func TestRejectWeakAuthorityKeys(t *testing.T) {
	cases := map[string]string{
		"identity-sign-bit":              "01" + strings.Repeat("00", 30) + "80",
		"noncanonical-identity":          "ee" + strings.Repeat("ff", 30) + "7f",
		"noncanonical-identity-sign-bit": "ee" + strings.Repeat("ff", 31),
		"invalid-point":                  "02" + strings.Repeat("00", 31),
	}
	for i, point := range curve.EIGHT_TORSION {
		encoded := new(curve.CompressedEdwardsY).SetEdwardsPoint(point)
		cases[fmt.Sprintf("torsion-%d", i)] = hex.EncodeToString(encoded[:])
		if i != 0 {
			mixed := new(curve.EdwardsPoint).Add(curve.ED25519_BASEPOINT_POINT, point)
			encoded.SetEdwardsPoint(mixed)
			cases[fmt.Sprintf("mixed-order-%d", i)] = hex.EncodeToString(encoded[:])
		}
	}
	for name, key := range cases {
		for _, group := range []string{"maintainer", "builder"} {
			t.Run(name+"/"+group, func(t *testing.T) {
				root, current, change, keys, now := fixture(t)
				bootstrap, err := ParseBootstrap(root)
				if err != nil {
					t.Fatal(err)
				}
				p, err := ParsePolicy(bootstrap.Policy)
				if err != nil {
					t.Fatal(err)
				}
				if group == "maintainer" {
					p.Maintainers[0].PublicKey = key
				} else {
					p.Builders[0].PublicKey = key
				}
				raw := canon(t, p)
				if _, err := ParsePolicy(raw); err == nil {
					t.Fatal("invalid key accepted by policy parser")
				}
				bootstrap.Policy = raw
				if _, err := ParseBootstrap(canon(t, bootstrap)); err == nil {
					t.Fatal("invalid key accepted at bootstrap")
				}
				change.Body.NextPolicy = raw
				sign(t, &change, keys, "alice", "bob")
				if _, err := Next(root, current, canon(t, change), now); err == nil {
					t.Fatal("approved invalid key accepted in replacement")
				}
			})
		}
	}
}

func TestIdentityKeyForgeryExplainsValidationBoundary(t *testing.T) {
	key, _ := hex.DecodeString("01" + strings.Repeat("00", 31))
	sig, _ := hex.DecodeString("58" + strings.Repeat("66", 31) + "01" + strings.Repeat("00", 31))
	for _, message := range []string{"first public message", "another public message"} {
		if !ed25519.Verify(key, []byte(message), sig) {
			t.Fatal("update this regression if standard-library weak-key semantics change")
		}
	}
	// TestRejectWeakAuthorityKeys verifies that this otherwise forgeable key
	// cannot enter policy through initial provisioning or approved replacement.
}
