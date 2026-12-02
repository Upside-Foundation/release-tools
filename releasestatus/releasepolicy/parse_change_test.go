package releasepolicy

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestParseChangeRejectsMalformedEnvelopes(t *testing.T) {
	for _, mode := range []string{"empty", "oversized", "whitespace", "unknown-field", "duplicate-field", "trailing-document", "schema", "sequence", "digest", "requester", "policy", "interval", "no-signatures", "too-many-signatures", "signer-name", "duplicate-signer", "unordered", "signature-length", "signature-hex", "signature-case"} {
		t.Run(mode, func(t *testing.T) {
			_, _, c, _, _ := fixture(t)
			switch mode {
			case "schema":
				c.Body.Schema = "unknown"
			case "sequence":
				c.Body.Sequence = 0
			case "digest":
				c.Body.CurrentPolicySHA256 = "not-a-digest"
			case "requester":
				c.Body.Requester = "bad name"
			case "policy":
				c.Body.NextPolicy = []byte("{}")
			case "interval":
				c.Body.Expires = c.Body.NotBefore
			case "no-signatures":
				c.Signatures = nil
			case "too-many-signatures":
				c.Signatures = append(c.Signatures, c.Signatures...)
			case "signer-name":
				c.Signatures[0].Identity = "bad name"
			case "duplicate-signer":
				c.Signatures[1] = c.Signatures[0]
			case "unordered":
				c.Signatures[0], c.Signatures[1] = c.Signatures[1], c.Signatures[0]
			case "signature-length":
				c.Signatures[0].Value = "00"
			case "signature-hex":
				c.Signatures[0].Value = strings.Repeat("zz", 64)
			case "signature-case":
				c.Signatures[0].Value = strings.Repeat("AB", 64)
			}
			raw := canon(t, c)
			switch mode {
			case "empty":
				raw = nil
			case "oversized":
				raw = bytes.Repeat([]byte(" "), MaxChange+1)
			case "whitespace":
				raw = append(raw, ' ')
			case "unknown-field":
				raw = bytes.Replace(raw, []byte(`"body":`), []byte(`"approved":true,"body":`), 1)
			case "duplicate-field":
				raw = bytes.Replace(raw, []byte(`"sequence":1`), []byte(`"sequence":1,"sequence":1`), 1)
			case "trailing-document":
				raw = append(raw, []byte("{}")...)
			}
			if _, err := ParseChange(raw); err == nil {
				t.Fatal("malformed envelope accepted")
			}
		})
	}
}

func TestParseChangeDoesNotClaimAuthorization(t *testing.T) {
	for _, mode := range []string{"valid", "one-signer", "false-signature", "unknown-signer", "expired", "wrong-predecessor", "nonsigning-requester"} {
		t.Run(mode, func(t *testing.T) {
			b, current, c, keys, now := fixture(t)
			switch mode {
			case "one-signer":
				c.Signatures = c.Signatures[:1]
			case "false-signature":
				c.Signatures[0].Value = strings.Repeat("00", 64)
			case "unknown-signer":
				c.Signatures[0].Identity = "aaron"
			case "expired":
				now = now.Add(2 * time.Hour)
			case "wrong-predecessor":
				c.Body.PreviousRecordSHA256 = strings.Repeat("0", 64)
				sign(t, &c, keys, "alice", "bob")
			case "nonsigning-requester":
				sign(t, &c, keys, "bob", "carol")
			}
			raw := canon(t, c)
			if _, err := ParseChange(raw); err != nil {
				t.Fatal("structurally valid envelope rejected", err)
			}
			_, err := Next(b, current, raw, now)
			if (err == nil) != (mode == "valid") {
				t.Fatal("execution authorization mismatch", err)
			}
		})
	}
}
