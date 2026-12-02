package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	rm "github.com/Upside-Foundation/release-tools/govmerge/releasemetadata"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	g "github.com/Upside-Foundation/release-tools/releaseverify/governance"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func metadataFixture(t *testing.T, channel string) (rm.Inputs, map[string][]ed25519.PrivateKey, time.Time) {
	t.Helper()
	source, r, m, _, now := candidateTestFixture(t, "component-release")
	profile := prereleaseCommandProfile(t, source, channel)
	p := candidateTestDecode[sub.PrereleaseProfile](t, profile)
	m.Channel = channel
	m.PolicySHA256 = rv.Digest(p.Policy)
	manifest := prereleaseCanonical(t, m)
	e := rv.Evidence{Schema: rv.Schema}
	for _, role := range []string{"maintainer", "builder"} {
		for n := 1; n <= 2; n++ {
			seed := bytes.Repeat([]byte{byte(n)}, 32)
			domain := rv.MaintainerDomain
			if role == "builder" {
				seed[0] += 10
				domain = rv.BuilderDomain
			}
			msg, _ := rv.SigningMessage(domain, rv.Digest(manifest))
			id := role + "-" + string(rune('0'+n))
			sig := rv.Signature{Identity: id, Value: hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), msg))}
			if role == "builder" {
				e.Builders = append(e.Builders, sig)
			} else {
				e.Maintainers = append(e.Maintainers, sig)
			}
		}
	}
	pkg := prereleaseCanonical(t, sub.PrereleasePackage{Schema: "upside-prerelease-package/1", CandidateSHA256: strings.Repeat("a", 64), ProfileSHA256: rv.Digest(profile), Manifest: manifest, Evidence: prereleaseCanonical(t, e), Readiness: r.Readiness, ClientCandidate: prereleaseCanonical(t, g.ClientCandidate{Schema: g.ClientCandidateSchema, Manifest: manifest})})
	root := metadata.Root(now.Add(2 * time.Hour))
	root.Signed.ConsistentSnapshot = true
	keys := map[string][]ed25519.PrivateKey{}
	for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
		n := 1
		if role == "root" || role == "targets" {
			n = 2
		}
		root.Signed.Roles[role].Threshold = n
		for x := 0; x < n; x++ {
			_, key, _ := ed25519.GenerateKey(rand.Reader)
			pub, _ := metadata.KeyFromPublicKey(key.Public())
			if err := root.Signed.AddKey(pub, role); err != nil {
				t.Fatal(err)
			}
			keys[role] = append(keys[role], key)
		}
	}
	for _, key := range keys["root"] {
		s, _ := signature.LoadSigner(key, crypto.Hash(0))
		if _, err := root.Sign(s); err != nil {
			t.Fatal(err)
		}
	}
	rootBytes, _ := root.ToBytes(false)
	files := map[string][]byte{}
	for _, a := range m.Artifacts {
		files[a.Name] = candidateTestRead(t, filepath.Join(source, a.Name))
	}
	return rm.Inputs{Profile: profile, ProfilePin: rv.Digest(profile), Package: pkg, PackagePin: rv.Digest(pkg), Root: rootBytes, RootPin: rv.Digest(rootBytes), Files: files}, keys, now
}

func TestReleaseMetadataThresholdsAndBinding(t *testing.T) {
	for _, channel := range []string{"dev", "testnet"} {
		t.Run(channel, func(t *testing.T) {
			i, keys, now := metadataFixture(t, channel)
			expiry := now.Add(20 * time.Minute).Format(time.RFC3339)
			docs := map[string][]byte{}
			var prev []byte
			for _, role := range []string{"targets", "snapshot", "timestamp"} {
				req, err := rm.Prepare(i, role, 1, expiry, prev, now)
				if err != nil {
					t.Fatal(role, err)
				}
				pin := rv.Digest(req)
				responses := [][]byte{}
				for _, key := range keys[role] {
					b, e := rm.Sign(i, req, pin, key, now)
					if e != nil {
						t.Fatal(e)
					}
					responses = append(responses, b)
				}
				if role == "targets" {
					if _, e := rm.Assemble(i, req, pin, responses[:1], now); e == nil {
						t.Fatal("one signature accepted")
					}
					if _, e := rm.Assemble(i, req, pin, [][]byte{responses[0], responses[0]}, now); e == nil {
						t.Fatal("duplicate accepted")
					}
					invalid, _ := metadata.Targets().FromBytes(responses[0])
					invalid.Signatures[0].Signature[0] ^= 1
					bad, _ := invalid.ToBytes(false)
					if _, e := rm.Assemble(i, req, pin, [][]byte{bad, responses[1]}, now); e == nil {
						t.Fatal("invalid signature accepted")
					}
				}
				if _, e := rm.Sign(i, req, strings.Repeat("0", 64), keys[role][0], now); e == nil {
					t.Fatal("wrong review accepted")
				}
				if _, e := rm.Sign(i, req, pin, keys["root"][0], now); e == nil {
					t.Fatal("wrong role key accepted")
				}
				changed := i
				changed.Files = map[string][]byte{}
				for name, b := range i.Files {
					changed.Files[name] = append(append([]byte{}, b...), 0)
				}
				if _, e := rm.Sign(changed, req, pin, keys[role][0], now); e == nil {
					t.Fatal("changed artifact signed")
				}
				if _, e := rm.Sign(i, req, pin, keys[role][0], now.Add(24*time.Hour)); e == nil {
					t.Fatal("expired request signed")
				}
				signed, e := rm.Assemble(i, req, pin, responses, now)
				if e != nil {
					t.Fatal(e)
				}
				docs[role] = signed
				prev = signed
			}
			files, err := rm.Repository(i, docs["targets"], docs["snapshot"], docs["timestamp"], now)
			if err != nil || len(files) != len(i.Files)+6 {
				t.Fatal("repository", err, len(files))
			}
			bad := bytes.Clone(docs["targets"])
			bad[len(bad)/2] ^= 1
			if _, e := rm.Repository(i, bad, docs["snapshot"], docs["timestamp"], now); e == nil {
				t.Fatal("changed metadata accepted")
			}
			// A valid signature for another version must not satisfy this hash chain.
			req, e := rm.Prepare(i, "targets", 2, expiry, nil, now)
			if e != nil {
				t.Fatal(e)
			}
			responses := [][]byte{}
			for _, key := range keys["targets"] {
				b, _ := rm.Sign(i, req, rv.Digest(req), key, now)
				responses = append(responses, b)
			}
			other, e := rm.Assemble(i, req, rv.Digest(req), responses, now)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = rm.Repository(i, other, docs["snapshot"], docs["timestamp"], now); e == nil {
				t.Fatal("mixed generations accepted")
			}
		})
	}
}

func TestMetadataSigningRejectsBeforeOpeningKey(t *testing.T) {
	i, _, now := metadataFixture(t, "dev")
	dir := t.TempDir()
	pkgDir := filepath.Join(dir, "package")
	if err := os.MkdirAll(filepath.Join(pkgDir, "artifacts"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, b := range i.Files {
		candidateTestWrite(t, filepath.Join(pkgDir, "artifacts", name), b)
	}
	for name, b := range map[string][]byte{"profile.json": i.Profile, "root.json": i.Root, "package/package.json": i.Package} {
		candidateTestWrite(t, filepath.Join(dir, name), b)
	}
	raw, err := rm.Prepare(i, "targets", 1, now.Add(20*time.Minute).Format(time.RFC3339), nil, now)
	if err != nil {
		t.Fatal(err)
	}
	candidateTestWrite(t, filepath.Join(dir, "request.json"), raw)
	args := []string{"--profile", filepath.Join(dir, "profile.json"), "--profile-sha256", i.ProfilePin, "--package", pkgDir, "--package-sha256", i.PackagePin, "--root", filepath.Join(dir, "root.json"), "--root-sha256", i.RootPin, "--request", filepath.Join(dir, "request.json"), "--approved-request-sha256", strings.Repeat("0", 64), "--key-file", filepath.Join(dir, "missing-key.pem"), "--out", filepath.Join(dir, "response.json")}
	err = cmdReleaseMetadata("release-metadata-sign", args, &bytes.Buffer{}, now)
	if err == nil || !strings.Contains(err.Error(), "request fingerprint") {
		t.Fatal("key opened before review rejection", err)
	}
	if _, err = os.Stat(filepath.Join(dir, "response.json")); !os.IsNotExist(err) {
		t.Fatal("invalid signing created output")
	}
	if err = cmdReleaseMetadata("release-metadata-sign", append(args, "--role=targets"), &bytes.Buffer{}, now); err == nil || !strings.Contains(err.Error(), "not valid") {
		t.Fatal("cross-operation flag ignored", err)
	}
}
