package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func TestAdmissionCommandChecksIndependentPinAndExactSelection(t *testing.T) {
	canonical := func(v any) []byte {
		b, err := rv.Canonical(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	p := rv.Policy{Schema: rv.Schema, ChainID: "localnet-1", Components: []rv.ComponentRule{{Component: "cli", Repository: "example/cli"}}}
	keys := map[string]ed25519.PrivateKey{}
	for _, group := range []struct {
		prefix string
		count  int
		target *[]rv.Identity
	}{{"maintainer", 3, &p.Maintainers}, {"builder", 2, &p.Builders}} {
		for i := 0; i < group.count; i++ {
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			id := fmt.Sprintf("%s-%d", group.prefix, i)
			keys[id] = key
			*group.target = append(*group.target, rv.Identity{ID: id, Administrator: id, PublicKey: hex.EncodeToString(pub)})
		}
	}
	now := time.Now().UTC()
	hash := rv.Digest([]byte("not an executable"))
	m := rv.Manifest{Schema: rv.Schema, ChainID: p.ChainID, Channel: "main", Action: "component-release", Sequence: 1, Previous: "genesis", PolicySHA256: rv.Digest(canonical(p)), Expires: now.Add(time.Hour).Format(time.RFC3339), Authors: []string{"maintainer-0"}, Sources: []rv.Source{{Component: "cli", Repository: "example/cli", Commit: strings.Repeat("a", 40)}}, Inputs: []rv.Input{{Name: "source", SHA256: hash}}, Artifacts: []rv.Artifact{{Name: "cli", Component: "cli", Platform: "linux-arm64", Length: 17, SHA256: hash}}, ReadinessSHA256: hash}
	digest := rv.Digest(canonical(m))
	a := rv.Admission{Body: rv.AdmissionBody{Schema: rv.AdmissionSchema, ManifestSHA256: digest, PolicySHA256: m.PolicySHA256, ChainID: m.ChainID, Channel: m.Channel, Action: m.Action, Sequence: m.Sequence, Previous: m.Previous, Submitter: "up1vmkh5nuvwf2dd30cw558pt2vh75ycqlxlkgang", NotBefore: now.Add(-time.Minute).Format(time.RFC3339), Expires: m.Expires, Proposal: rv.ProposalIntent{Title: "Upside component release v1", Summary: "Disposable command test", Metadata: rv.Schema + " " + digest}}}
	msg, err := rv.AdmissionSigningMessage(a.Body)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"maintainer-0", "maintainer-1"} {
		a.Signatures = append(a.Signatures, rv.Signature{Identity: id, Value: hex.EncodeToString(ed25519.Sign(keys[id], msg))})
	}
	dir := t.TempDir()
	for name, value := range map[string]any{"policy": p, "manifest": m, "admission": a} {
		if err := os.WriteFile(filepath.Join(dir, name+".json"), canonical(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"verify-admission", "--policy", filepath.Join(dir, "policy.json"), "--policy-sha256", m.PolicySHA256, "--manifest", filepath.Join(dir, "manifest.json"), "--digest", digest, "--admission", filepath.Join(dir, "admission.json"), "--chain", m.ChainID, "--channel", m.Channel, "--action", m.Action, "--sequence", "1", "--previous", "genesis"}
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Status string           `json:"status"`
		Body   rv.AdmissionBody `json:"body"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Status != "admission-verified-not-release-authorized" || result.Body != a.Body {
		t.Fatalf("incorrect inspection result: %v %s", err, out.Bytes())
	}
	for flag, value := range map[string]string{"--policy-sha256": strings.Repeat("b", 64), "--digest": strings.Repeat("b", 64), "--chain": "other", "--channel": "dev", "--action": "software-upgrade", "--sequence": "2", "--previous": strings.Repeat("c", 64)} {
		t.Run(flag, func(t *testing.T) {
			copyArgs := append([]string(nil), args...)
			for i, v := range copyArgs {
				if v == flag {
					copyArgs[i+1] = value
				}
			}
			out.Reset()
			if err := run(copyArgs, &out); err == nil || out.Len() != 0 {
				t.Fatal("substituted selection accepted")
			}
		})
	}
	for _, extra := range [][]string{{"--metadata-url", "https://example.invalid"}, {"--destination", "/tmp/unused"}} {
		out.Reset()
		if err := run(append(append([]string(nil), args...), extra...), &out); err == nil || out.Len() != 0 {
			t.Fatal("unrelated capability accepted")
		}
	}
	out.Reset()
	if err := run([]string{"verify-admission"}, &out); err == nil || out.Len() != 0 {
		t.Fatal("missing trust accepted")
	}
	a.Signatures = a.Signatures[:1]
	if err := os.WriteFile(filepath.Join(dir, "admission.json"), canonical(a), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(args, &out); err == nil || out.Len() != 0 {
		t.Fatal("one maintainer accepted")
	}
}
