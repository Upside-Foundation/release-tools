package releasepolicy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func canon(t *testing.T, v any) []byte {
	t.Helper()
	b, e := Canonical(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func fixture(t *testing.T) ([]byte, []byte, Change, map[string]ed25519.PrivateKey, time.Time) {
	t.Helper()
	p := Policy{Schema: PolicySchema, ChainID: "upside_61879-1", Components: []ComponentRule{{"cli", "Upside-Foundation/cli", false}, {"network", "Upside-Foundation/upside", true}}}
	keys := map[string]ed25519.PrivateKey{}
	for _, name := range []string{"alice", "bob", "carol", "builder-a", "builder-b"} {
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		id := Identity{name, name, hex.EncodeToString(pub)}
		keys[name] = key
		if strings.HasPrefix(name, "builder") {
			p.Builders = append(p.Builders, id)
		} else {
			p.Maintainers = append(p.Maintainers, id)
		}
	}
	bootstrap := canon(t, Bootstrap{BootstrapSchema, "localnet", p.ChainID, "main", canon(t, p)})
	current, e := Initial(bootstrap)
	if e != nil {
		t.Fatal(e)
	}
	next := p
	next.Components = append([]ComponentRule(nil), p.Components...)
	next.Components[0].Repository = "Upside-Foundation/upside-cli"
	now := time.Date(2026, 10, 30, 20, 0, 0, 0, time.UTC)
	change := Change{Body: Body{ChangeSchema, Digest(bootstrap), 1, Digest(current), Digest(canon(t, p)), canon(t, next), "alice", now.Add(-time.Minute).Format(time.RFC3339Nano), now.Add(time.Hour).Format(time.RFC3339Nano)}}
	sign(t, &change, keys, "alice", "bob")
	return bootstrap, current, change, keys, now
}
func sign(t *testing.T, c *Change, keys map[string]ed25519.PrivateKey, ids ...string) {
	t.Helper()
	msg := []byte(ChangeDomain + Digest(canon(t, c.Body)))
	c.Signatures = nil
	for _, id := range ids {
		c.Signatures = append(c.Signatures, Signature{id, hex.EncodeToString(ed25519.Sign(keys[id], msg))})
	}
}
func TestOrderedAuthorityRotation(t *testing.T) {
	b, current, c, keys, now := fixture(t)
	var nextPolicy Policy
	if err := json.Unmarshal(c.Body.NextPolicy, &nextPolicy); err != nil {
		t.Fatal(err)
	}
	pub, newKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nextPolicy.Maintainers[0].PublicKey = hex.EncodeToString(pub)
	c.Body.NextPolicy = canon(t, nextPolicy)
	sign(t, &c, keys, "alice", "bob")
	first, err := Next(b, current, canon(t, c), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Next(b, first, canon(t, c), now); err == nil {
		t.Fatal("replay accepted")
	}
	competing := c
	nextPolicy.Components[0].Repository = "Upside-Foundation/competing"
	competing.Body.NextPolicy = canon(t, nextPolicy)
	sign(t, &competing, keys, "alice", "bob")
	if _, err := Next(b, first, canon(t, competing), now); err == nil {
		t.Fatal("competing old-predecessor proposal accepted")
	}
	r, _ := ParseRecord(first)
	second := c
	second.Body.Sequence = 2
	second.Body.PreviousRecordSHA256 = Digest(first)
	second.Body.CurrentPolicySHA256 = Digest(r.Policy)
	second.Body.NextPolicy = canon(t, nextPolicy)
	sign(t, &second, keys, "alice", "bob")
	if _, err := Next(b, first, canon(t, second), now); err == nil {
		t.Fatal("revoked key signed successor")
	}
	keys["alice"] = newKey
	sign(t, &second, keys, "alice", "bob")
	final, err := Next(b, first, canon(t, second), now)
	if err != nil {
		t.Fatal(err)
	}
	history := [][]byte{canon(t, HistoryEntry{canon(t, c), now.Format(time.RFC3339Nano)}), canon(t, HistoryEntry{canon(t, second), now.Format(time.RFC3339Nano)})}
	replayed, err := Replay(b, history)
	if err != nil || !bytes.Equal(replayed, final) {
		t.Fatal("replay", err)
	}
	for _, damaged := range [][][]byte{history[1:], {history[1], history[0]}, {history[0], history[0]}, {history[0], []byte("{}\n")}} {
		if _, err := Replay(b, damaged); err == nil {
			t.Fatal("damaged history accepted")
		}
	}
}
func TestTransitionRejectsInvalidApproval(t *testing.T) {
	for _, mode := range []string{"one", "duplicate", "unordered", "unknown", "signature", "domain", "root", "previous", "sequence", "policy-pin", "unchanged", "chain", "testnet", "threshold", "requester", "new-signers", "expired", "future", "window", "time-zero", "noncanonical", "extra", "policy-noncanonical", "too-large", "initial-substitution"} {
		t.Run(mode, func(t *testing.T) {
			b, current, c, keys, now := fixture(t)
			var next Policy
			_ = json.Unmarshal(c.Body.NextPolicy, &next)
			switch mode {
			case "root":
				c.Body.BootstrapSHA256 = strings.Repeat("0", 64)
			case "previous":
				c.Body.PreviousRecordSHA256 = strings.Repeat("0", 64)
			case "sequence":
				c.Body.Sequence = 2
			case "policy-pin":
				c.Body.CurrentPolicySHA256 = strings.Repeat("0", 64)
			case "unchanged":
				r, _ := ParseRecord(current)
				c.Body.NextPolicy = r.Policy
			case "chain":
				next.ChainID = "wrong"
				c.Body.NextPolicy = canon(t, next)
			case "testnet":
				next.TestnetGovernance = true
				c.Body.NextPolicy = canon(t, next)
			case "threshold":
				c.Body.NextPolicy = bytes.Replace(c.Body.NextPolicy, []byte(`"schema":`), []byte(`"threshold":1,"schema":`), 1)
			case "requester":
				c.Body.Requester = "unknown"
			case "new-signers":
				for i, id := range next.Maintainers {
					pub, key, _ := ed25519.GenerateKey(rand.Reader)
					next.Maintainers[i].PublicKey = hex.EncodeToString(pub)
					keys[id.ID] = key
				}
				c.Body.NextPolicy = canon(t, next)
			case "expired":
				now = now.Add(2 * time.Hour)
			case "future":
				now = now.Add(-2 * time.Minute)
			case "window":
				c.Body.Expires = now.Add(31 * 24 * time.Hour).Format(time.RFC3339Nano)
			case "time-zero":
				now = time.Time{}
			case "policy-noncanonical":
				c.Body.NextPolicy = append([]byte(" "), c.Body.NextPolicy...)
			case "initial-substitution":
				r, _ := ParseRecord(current)
				r.Policy = c.Body.NextPolicy
				current = canon(t, r)
				c.Body.PreviousRecordSHA256 = Digest(current)
				c.Body.CurrentPolicySHA256 = Digest(r.Policy)
			}
			sign(t, &c, keys, "alice", "bob")
			switch mode {
			case "one":
				c.Signatures = c.Signatures[:1]
			case "duplicate":
				c.Signatures[1] = c.Signatures[0]
			case "unordered":
				c.Signatures[0], c.Signatures[1] = c.Signatures[1], c.Signatures[0]
			case "unknown":
				c.Signatures[0].Identity = "aardvark"
			case "signature":
				c.Signatures[0].Value = strings.Repeat("0", 128)
			case "domain":
				c.Signatures[0].Value = hex.EncodeToString(ed25519.Sign(keys["alice"], []byte("other\x00"+Digest(canon(t, c.Body)))))
			}
			raw := canon(t, c)
			if mode == "noncanonical" {
				raw = append(raw, ' ')
			}
			if mode == "extra" {
				raw = bytes.Replace(raw, []byte(`"body":`), []byte(`"passed":true,"body":`), 1)
			}
			if mode == "too-large" {
				raw = bytes.Repeat([]byte(" "), MaxChange+1)
			}
			if _, err := Next(b, current, raw, now); err == nil {
				t.Fatal("invalid transition accepted")
			}
		})
	}
}
func TestRegistryBoundsAndDisabledGenesis(t *testing.T) {
	if got, err := Replay(nil, nil); err != nil || got != nil {
		t.Fatal("default enabled", err)
	}
	if _, err := Replay(nil, [][]byte{[]byte("{}")}); err == nil {
		t.Fatal("history without bootstrap")
	}
	b, current, c, keys, now := fixture(t)
	for i := uint64(1); i <= MaxHistory; i++ {
		r, _ := ParseRecord(current)
		var next Policy
		_ = json.Unmarshal(r.Policy, &next)
		if next.Components[0].Repository == "Upside-Foundation/cli" {
			next.Components[0].Repository = "Upside-Foundation/cli-next"
		} else {
			next.Components[0].Repository = "Upside-Foundation/cli"
		}
		c.Body.Sequence = i
		c.Body.PreviousRecordSHA256 = Digest(current)
		c.Body.CurrentPolicySHA256 = Digest(r.Policy)
		c.Body.NextPolicy = canon(t, next)
		sign(t, &c, keys, "alice", "bob")
		var err error
		current, err = Next(b, current, canon(t, c), now)
		if err != nil {
			t.Fatal(i, err)
		}
	}
	c.Body.Sequence++
	if _, err := SigningMessage(c.Body); err == nil {
		t.Fatal("unbounded history")
	}
}

func TestRequesterMustAuthenticateAttribution(t *testing.T) {
	b, current, c, keys, now := fixture(t)
	sign(t, &c, keys, "bob", "carol")
	if _, err := Next(b, current, canon(t, c), now); err == nil || !strings.Contains(err.Error(), "named requester must sign") {
		t.Fatal("two signers attributed request to a nonsigner", err)
	}
	history := [][]byte{canon(t, HistoryEntry{canon(t, c), now.Format(time.RFC3339Nano)})}
	if _, err := Replay(b, history); err == nil {
		t.Fatal("history replay accepted false attribution")
	}
	body := canon(t, c.Body)
	review, err := ReviewReplacement(b, current, body, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AssembleReplacement(b, current, body, Digest(canon(t, review)), c.Signatures, now); err == nil {
		t.Fatal("assembly accepted false attribution")
	}
	// The requester may be the second or third valid signer.
	for _, requester := range []string{"bob", "carol"} {
		c.Body.Requester = requester
		sign(t, &c, keys, "alice", "bob", "carol")
		if _, err := Next(b, current, canon(t, c), now); err != nil {
			t.Fatal(err)
		}
	}
}
