package governance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func clientIncidentFixture(t *testing.T) (*Client, []byte, string, ClientRecovery, map[string]ed25519.PrivateKey) {
	return clientIncidentProfileFixture(t, nil)
}

func clientIncidentProfileFixture(t *testing.T, configure func(*ClientProfile)) (*Client, []byte, string, ClientRecovery, map[string]ed25519.PrivateKey) {
	t.Helper()
	p, e := clientFixture(t)
	b := decode[rv.Bootstrap](t, e.Bootstrap)
	keys := map[string]ed25519.PrivateKey{}
	for j, id := range b.Policy.Maintainers {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		b.Policy.Maintainers[j].PublicKey = hex.EncodeToString(pub)
		keys[id.ID] = key
	}
	e.Bootstrap = canonical(t, b)
	p.BootstrapSHA256 = rv.Digest(e.Bootstrap)
	config := decode[MonitorConfig](t, e.Monitor)
	config.Policy = b.Policy
	config.StoreBootstrapSHA256 = p.BootstrapSHA256
	e.Monitor = canonical(t, config)
	p.MonitorSHA256 = rv.Digest(e.Monitor)
	if configure != nil {
		configure(&p)
	}
	profile := canonical(t, p)
	pin := rv.Digest(profile)
	if err := EnrollClient(context.Background(), profile, pin, canonical(t, e)); err != nil {
		t.Fatal(err)
	}
	c, err := OpenClient(profile, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	now := time.Now().UTC()
	manifest := decode[rv.Manifest](t, readTest(t, "manifest.json"))
	manifest.PolicySHA256 = rv.Digest(canonical(t, b.Policy))
	manifest.Expires = now.Add(time.Hour).Truncate(time.Second).Format(time.RFC3339)
	rawManifest := canonical(t, manifest)
	admission := decode[rv.Admission](t, readTest(t, "admission.json"))
	admission.Body.ManifestSHA256 = rv.Digest(rawManifest)
	admission.Body.PolicySHA256 = manifest.PolicySHA256
	admission.Body.Proposal.Metadata = rv.Schema + " " + admission.Body.ManifestSHA256
	admission.Body.NotBefore = now.Add(-time.Second).Truncate(time.Second).Format(time.RFC3339)
	admission.Body.Expires = manifest.Expires
	msg, err := rv.AdmissionSigningMessage(admission.Body)
	if err != nil {
		t.Fatal(err)
	}
	admission.Signatures = nil
	for _, id := range b.Policy.Maintainers[:2] {
		admission.Signatures = append(admission.Signatures, rv.Signature{Identity: id.ID, Value: hex.EncodeToString(ed25519.Sign(keys[id.ID], msg))})
	}
	req := rv.GovernanceRequest{ManifestSHA256: rv.Digest(rawManifest), PolicySHA256: manifest.PolicySHA256, ChainID: manifest.ChainID, Channel: manifest.Channel, Action: manifest.Action, Sequence: manifest.Sequence, Previous: manifest.Previous}
	attempt := Attempt{Request: req, Trust: Trust(b), Manifest: rawManifest, Admission: canonical(t, admission), ProposalID: 1, SourcesSHA256: rv.Digest(c.monitor.state.sources)}
	if err := c.monitor.append(MonitorEvent{Attempt: &attempt}, now); err != nil {
		t.Fatal(err)
	}
	sources := bytes.Clone(c.monitor.state.sources)
	report := []byte("Disposable interruption reviewed; retry with unchanged trust.\n")
	r := signedResolution(t, c.monitor, Trust(b), now, keys, sources, report)
	return c, profile, pin, ClientRecovery{ClientRecoverySchema, canonical(t, r), sources, report}, keys
}

func TestClientRecoveryReviewAndApplyPreserveStore(t *testing.T) {
	c, profile, pin, p, _ := clientIncidentFixture(t)
	before, err := c.Status()
	if err != nil {
		t.Fatal(err)
	}
	i, err := c.Incident()
	if err != nil || i.HeadSHA256 != before.Monitor.HeadSHA256 || i.RetainedTrust.Checkpoint != before.Store.Checkpoint {
		t.Fatal("wrong incident", err)
	}
	// Returned slices are owned by the caller, never aliases of enrolled state.
	i.Sources[0] = 'X'
	i.Maintainers[0].ID = "replaced"
	fresh, err := c.Incident()
	if err != nil || fresh.Sources[0] == 'X' || fresh.Maintainers[0].ID == "replaced" {
		t.Fatal("incident aliases monitor", err)
	}
	raw := canonical(t, p)
	hash := rv.Digest(raw)
	if _, err := c.ReviewRecovery(context.Background(), raw, hash); err != nil {
		t.Fatal(err)
	}
	reviewed, err := c.Status()
	if err != nil || reviewed != before {
		t.Fatal("review changed state", err)
	}
	if err := c.Recover(context.Background(), raw, hash); err != nil {
		t.Fatal(err)
	}
	after, err := c.Status()
	if err != nil || after.Store != before.Store || after.Monitor.Quarantined || after.Monitor.Sequence != 2 {
		t.Fatal("bad recovery transition", err)
	}
	if err := c.Recover(context.Background(), raw, hash); err == nil || !strings.Contains(err.Error(), "no quarantined incident") {
		t.Fatal("replay accepted", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenClient(profile, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err := reopened.Status()
	if err != nil || got != after || reopened.monitor.state.resumeTrust == nil || *reopened.monitor.state.resumeTrust != fresh.RetainedTrust {
		t.Fatal("recovery lost retained trust", err)
	}
	entries, err := os.ReadDir(filepath.Join(reopened.profile.StateDirectory, "installations"))
	if err != nil || len(entries) != 0 {
		t.Fatal("recovery installed a release", err)
	}
}

func TestClientRecoveryRejectsChangesWithoutMutation(t *testing.T) {
	for _, mode := range []string{"pin", "one", "duplicate", "head", "checkpoint", "bounds", "investigation", "sources", "http", "schema", "unknown", "noncanonical", "expired", "canceled", "store-mismatch"} {
		t.Run(mode, func(t *testing.T) {
			c, _, _, p, keys := clientIncidentFixture(t)
			r := decode[Recovery](t, p.Record)
			switch mode {
			case "one":
				r.Signatures = r.Signatures[:1]
			case "duplicate":
				r.Signatures[1] = r.Signatures[0]
			case "head":
				r.Body.HeadSHA256 = rv.Digest([]byte("other"))
			case "checkpoint":
				r.Body.RetainedTrust.Checkpoint.Height++
			case "bounds":
				r.Body.RetainedTrust.TrustPeriod++
			case "investigation":
				p.Investigation = []byte("changed")
			case "sources":
				s := decode[SourceSet](t, p.Sources)
				s.Primary.URL = "https://changed.example.invalid"
				p.Sources = canonical(t, s)
			case "http":
				s := decode[SourceSet](t, p.Sources)
				s.Primary.URL = "http://127.0.0.1:1"
				p.Sources = canonical(t, s)
				r.Body.SourcesSHA256 = rv.Digest(p.Sources)
			case "schema":
				p.Schema = "unknown"
			case "expired":
				r.Body.NotBefore = time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339Nano)
				r.Body.Expires = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
			case "store-mismatch":
				tr := c.monitor.state.pending.Trust
				tr.Checkpoint.Height++
				c.monitor.state.pending.Trust = tr
			}
			switch mode {
			case "head", "checkpoint", "bounds", "http", "expired":
				msg, err := RecoverySigningMessage(r.Body)
				if err != nil {
					t.Fatal(err)
				}
				for j := range r.Signatures {
					r.Signatures[j].Value = hex.EncodeToString(ed25519.Sign(keys[r.Signatures[j].Identity], msg))
				}
			}
			p.Record = canonical(t, r)
			raw := canonical(t, p)
			if mode == "unknown" {
				raw = append([]byte(`{"unknown":true,`), raw[1:]...)
			}
			if mode == "noncanonical" {
				raw = append(raw, ' ')
			}
			pin := rv.Digest(raw)
			if mode == "pin" {
				pin = strings.Repeat("0", 64)
			}
			before, err := c.Status()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			for _, apply := range []bool{false, true} {
				var err error
				if apply {
					err = c.Recover(ctx, raw, pin)
				} else {
					_, err = c.ReviewRecovery(ctx, raw, pin)
				}
				want := map[string]string{"pin": "recovery package fingerprint mismatch", "one": "two enrolled maintainers must approve recovery", "duplicate": "unknown, duplicate or unordered recovery signer", "head": "incident, retained trust, evidence or time", "checkpoint": "incident, retained trust, evidence or time", "bounds": "incident, retained trust, evidence or time", "investigation": "incident, retained trust, evidence or time", "sources": "incident, retained trust, evidence or time", "http": "pinned transport policy", "schema": "invalid recovery package", "unknown": "unknown field", "noncanonical": "document is not canonical", "expired": "incident, retained trust, evidence or time", "canceled": "context canceled", "store-mismatch": "store checkpoint"}[mode]
				if err == nil || want == "" || !strings.Contains(err.Error(), want) {
					t.Fatalf("want %q, got %v", want, err)
				}
			}
			after, err := c.Status()
			if err != nil || after != before || !after.Monitor.Quarantined {
				t.Fatal("failed recovery changed state", err)
			}
		})
	}
}

func TestClientRecoveryReviewDoesNotAuthorizeLaterApply(t *testing.T) {
	c, _, _, p, _ := clientIncidentFixture(t)
	raw := canonical(t, p)
	pin := rv.Digest(raw)
	if _, err := c.ReviewRecovery(context.Background(), raw, pin); err != nil {
		t.Fatal(err)
	}
	before, err := c.Status()
	if err != nil {
		t.Fatal(err)
	}
	record := decode[Recovery](t, p.Record)
	expires, err := time.Parse(time.RFC3339Nano, record.Body.Expires)
	if err != nil {
		t.Fatal(err)
	}
	c.monitor.clock = func() time.Time { return expires }
	if err := c.Recover(context.Background(), raw, pin); err == nil || !strings.Contains(err.Error(), "incident, retained trust, evidence or time") {
		t.Fatal("review became reusable authorization", err)
	}
	after, err := c.Status()
	if err != nil || after != before {
		t.Fatal("expired consent changed state", err)
	}
}
