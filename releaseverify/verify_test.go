package releaseverify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

type fixture struct {
	p     Policy
	m     Manifest
	e     Evidence
	keys  map[string]ed25519.PrivateKey
	files map[string][]byte
	req   Request
}

func canonical(t testing.TB, v any) []byte {
	t.Helper()
	b, err := Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	f := &fixture{keys: map[string]ed25519.PrivateKey{}, files: map[string][]byte{"upside-linux-amd64": []byte("candidate bytes; never executed")}}
	f.p = Policy{Schema: Schema, ChainID: "release-pilot-1", Maintainers: []Identity{}, Builders: []Identity{}}
	f.p.Components = []ComponentRule{{Component: "cli", Repository: "example/cli", Network: false}}
	for _, prefix := range []string{"maintainer", "builder"} {
		count := 3
		if prefix == "builder" {
			count = 2
		}
		for i := 1; i <= count; i++ {
			id := fmt.Sprintf("%s-%d", prefix, i)
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			f.keys[id] = priv
			identity := Identity{ID: id, Administrator: id, PublicKey: hex.EncodeToString(pub)}
			if prefix == "maintainer" {
				f.p.Maintainers = append(f.p.Maintainers, identity)
			} else {
				f.p.Builders = append(f.p.Builders, identity)
			}
		}
	}
	f.req = Request{f.p.ChainID, "dev", 1, "genesis", time.Now().UTC()}
	b := f.files["upside-linux-amd64"]
	f.m = Manifest{Schema: Schema, ChainID: f.p.ChainID, Channel: "dev", Action: "component-release", Sequence: 1, Previous: "genesis",
		PolicySHA256: Digest(canonical(t, f.p)), Expires: f.req.Now.Add(time.Hour).Format(time.RFC3339), Authors: []string{"maintainer-1"},
		Sources: []Source{{"cli", "example/cli", strings.Repeat("a", 40)}}, Inputs: []Input{{"source-and-dependency-closure", Digest([]byte("fixture inputs"))}},
		Artifacts: []Artifact{{"upside-linux-amd64", "cli", "linux-amd64", int64(len(b)), Digest(b)}}, ReadinessSHA256: Digest([]byte("test-only readiness"))}
	f.resign(t)
	return f
}

func (f *fixture) sign(t testing.TB, domain, id string) Signature {
	t.Helper()
	msg, err := SigningMessage(domain, Digest(canonical(t, f.m)))
	if err != nil {
		t.Fatal(err)
	}
	return Signature{Identity: id, Value: hex.EncodeToString(ed25519.Sign(f.keys[id], msg))}
}

func (f *fixture) resign(t testing.TB) {
	f.e = Evidence{Schema: Schema, Maintainers: []Signature{}, Builders: []Signature{}}
	for _, id := range []string{"maintainer-1", "maintainer-2"} {
		f.e.Maintainers = append(f.e.Maintainers, f.sign(t, MaintainerDomain, id))
	}
	for _, id := range []string{"builder-1", "builder-2"} {
		f.e.Builders = append(f.e.Builders, f.sign(t, BuilderDomain, id))
	}
}

func (f *fixture) verify(t testing.TB, gov GovernanceVerifier) error {
	t.Helper()
	m, err := VerifyAuthorization(context.Background(), canonical(t, f.m), f.p, f.e, f.req, gov)
	if err != nil {
		return err
	}
	return VerifyArtifacts(m, f.files)
}

func TestAuthorizationRejectsCompromise(t *testing.T) {
	cases := map[string]func(*fixture){
		"one maintainer":    func(f *fixture) { f.e.Maintainers = f.e.Maintainers[:1] },
		"duplicate signer":  func(f *fixture) { f.e.Maintainers[1] = f.e.Maintainers[0] },
		"former maintainer": func(f *fixture) { f.e.Maintainers[0].Identity = "former" },
		"changed commit":    func(f *fixture) { f.m.Sources[0].Commit = strings.Repeat("b", 40) },
		"repository substitution despite signatures": func(f *fixture) { f.m.Sources[0].Repository = "example/network"; f.resign(t) },
		"unknown component despite signatures": func(f *fixture) {
			f.m.Sources[0].Component = "Network"
			f.m.Artifacts[0].Component = "Network"
			f.resign(t)
		},
		"changed input":                          func(f *fixture) { f.m.Inputs[0].SHA256 = Digest([]byte("new compiler")) },
		"publisher changed binary":               func(f *fixture) { f.files["upside-linux-amd64"] = []byte("malicious binary") },
		"partial publication":                    func(f *fixture) { delete(f.files, "upside-linux-amd64") },
		"extra package":                          func(f *fixture) { f.files["unexpected-hook"] = []byte("hook") },
		"one builder":                            func(f *fixture) { f.e.Builders = f.e.Builders[:1] },
		"builder role confusion":                 func(f *fixture) { f.e.Builders[0] = f.e.Maintainers[0] },
		"one administrator two builders":         func(f *fixture) { f.p.Builders[1].Administrator = f.p.Builders[0].Administrator },
		"one administrator two maintainers":      func(f *fixture) { f.p.Maintainers[1].Administrator = f.p.Maintainers[0].Administrator },
		"duplicate key under different identity": func(f *fixture) { f.p.Maintainers[1].PublicKey = f.p.Maintainers[0].PublicKey },
		"publisher changes policy":               func(f *fixture) { f.m.PolicySHA256 = Digest([]byte("replacement policy")); f.resign(t) },
		"wrong requested chain":                  func(f *fixture) { f.req.ChainID = "other-chain" },
		"wrong channel":                          func(f *fixture) { f.req.Channel = "testnet" },
		"replayed sequence":                      func(f *fixture) { f.req.NextSequence = 2 },
		"wrong predecessor":                      func(f *fixture) { f.req.Previous = Digest([]byte("previous")) },
		"expired":                                func(f *fixture) { f.req.Now = f.req.Now.Add(2 * time.Hour) },
		"no trusted clock":                       func(f *fixture) { f.req.Now = time.Time{} },
		"both approvers authored":                func(f *fixture) { f.m.Authors = []string{"maintainer-1", "maintainer-2"}; f.resign(t) },
		"parameter proposal":                     func(f *fixture) { f.m.Action = "parameter-change"; f.resign(t) },
		"component release promotes network": func(f *fixture) {
			f.m.Sources[0].Component = "network"
			f.m.Artifacts[0].Component = "network"
			f.resign(t)
		},
		"combined signer builder publisher": func(f *fixture) {
			bad := []byte("malicious candidate")
			f.files["upside-linux-amd64"] = bad
			f.m.Artifacts[0].SHA256 = Digest(bad)
			f.m.Artifacts[0].Length = int64(len(bad))
			f.e.Builders[0] = f.sign(t, BuilderDomain, "builder-1")
			f.e.Maintainers[0] = f.sign(t, MaintainerDomain, "maintainer-1")
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			if err := f.verify(t, nil); err != nil {
				t.Fatal(err)
			}
			mutate(f)
			if err := f.verify(t, nil); err == nil {
				t.Fatal("unauthorized release accepted")
			}
		})
	}
}

// Deliberately test-only. Production has no fake governance mode or JSON "passed"
// switch. This adapter tests the exact request that a future proof adapter gets.
type governanceFixture struct {
	expected GovernanceRequest
	reject   bool
	calls    int
}

func (g *governanceFixture) VerifyGovernance(_ context.Context, r GovernanceRequest) error {
	g.calls++
	if g.reject || r != g.expected {
		return fmt.Errorf("fixture: no exact eligible finalized authorization")
	}
	return nil
}
func (f *fixture) governance(t testing.TB) *governanceFixture {
	return &governanceFixture{expected: GovernanceRequest{Digest(canonical(t, f.m)), f.m.PolicySHA256, f.m.ChainID, f.m.Channel, f.m.Action, f.m.Sequence, f.m.Previous}}
}

func TestGovernanceModes(t *testing.T) {
	for _, channel := range []string{"dev", "testnet", "main"} {
		for _, enabled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/gate=%v", channel, enabled), func(t *testing.T) {
				f := newFixture(t)
				f.p.TestnetGovernance = enabled
				f.m.PolicySHA256 = Digest(canonical(t, f.p))
				f.m.Channel = channel
				f.req.Channel = channel
				f.resign(t)
				required := channel != "dev"
				err := f.verify(t, nil)
				if (err != nil) != required {
					t.Fatalf("required %v, got %v", required, err)
				}
				g := f.governance(t)
				if err := f.verify(t, g); err != nil {
					t.Fatal(err)
				}
				if g.calls != 1 {
					t.Fatalf("supplied authority adapter calls %d", g.calls)
				}
				g.reject = true
				err = f.verify(t, g)
				if err == nil {
					t.Fatal("failed authority check accepted")
				}
			})
		}
	}
}

func TestCopiedGovernanceAndPolicyChange(t *testing.T) {
	f := newFixture(t)
	f.m.Channel = "main"
	f.req.Channel = "main"
	f.resign(t)
	g := f.governance(t)
	for _, field := range []string{"chain", "channel", "action", "manifest", "policy", "sequence", "previous"} {
		t.Run(field, func(t *testing.T) {
			copy := *g
			switch field {
			case "chain":
				copy.expected.ChainID = "unknown"
			case "channel":
				copy.expected.Channel = "dev"
			case "action":
				copy.expected.Action = "parameter-change"
			case "manifest":
				copy.expected.ManifestSHA256 = Digest([]byte("other"))
			case "policy":
				copy.expected.PolicySHA256 = Digest([]byte("other"))
			case "sequence":
				copy.expected.Sequence++
			case "previous":
				copy.expected.Previous = Digest([]byte("other"))
			}
			if err := f.verify(t, &copy); err == nil {
				t.Fatal("copied approval accepted")
			}
		})
	}
	f = newFixture(t)
	f.p.TestnetGovernance = true
	f.m.PolicySHA256 = Digest(canonical(t, f.p))
	if err := f.verify(t, nil); err == nil {
		t.Fatal("old approvals survived policy change")
	}
}

func TestCanonicalManifest(t *testing.T) {
	f := newFixture(t)
	good := canonical(t, f.m)
	metadata, err := ProposalMetadata(good)
	if err != nil {
		t.Fatal(err)
	}
	if len(metadata) > 255 {
		t.Fatal("Cosmos metadata limit")
	}
	cases := [][]byte{bytes.TrimSpace(good), append(good, ' '), append(append([]byte{}, good...), []byte("{}")...),
		bytes.Replace(good, []byte(`"schema":`), []byte(`"schema":"other","schema":`), 1),
		bytes.Replace(good, []byte(`"schema":`), []byte(`"Schema":`), 1),
		bytes.Replace(good, []byte(`"sequence":1`), []byte(`"sequence":1.0`), 1),
		bytes.Replace(good, []byte(`"schema":`), []byte(`"unknown":false,"schema":`), 1),
		bytes.Replace(good, []byte(`"upside-linux-amd64"`), []byte(`"../upside"`), 1),
	}
	for i, b := range cases {
		if _, err := ParseManifest(b); err == nil {
			t.Fatalf("ambiguous/unsafe JSON %d accepted", i)
		}
	}
}

func FuzzManifest(f *testing.F) {
	x := newFixture(f)
	f.Add(canonical(f, x.m))
	f.Add([]byte(`{"schema":"upside-release/1","schema":"bad"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParseManifest(b)
		if err == nil && !bytes.Equal(canonical(t, m), b) {
			t.Fatal("noncanonical accepted")
		}
	})
}
