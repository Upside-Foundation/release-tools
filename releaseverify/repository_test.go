package releaseverify

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type tufFixture struct {
	mu        sync.RWMutex
	server    *httptest.Server
	root      *metadata.Metadata[metadata.RootType]
	rootBytes []byte
	targets   *metadata.Metadata[metadata.TargetsType]
	snapshot  *metadata.Metadata[metadata.SnapshotType]
	timestamp *metadata.Metadata[metadata.TimestampType]
	signers   map[string][]signature.Signer
	served    map[string][]byte
}

func newTUF(t testing.TB, f *fixture) *tufFixture {
	t.Helper()
	exp := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	r := &tufFixture{root: metadata.Root(exp), targets: metadata.Targets(exp), snapshot: metadata.Snapshot(exp), timestamp: metadata.Timestamp(exp), signers: map[string][]signature.Signer{}, served: map[string][]byte{}}
	r.root.Signed.ConsistentSnapshot = true
	for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
		n := 1
		if role == "root" || role == "targets" {
			n = 2
		}
		r.root.Signed.Roles[role].Threshold = n
		for i := 0; i < n; i++ {
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			key, err := metadata.KeyFromPublicKey(priv.Public())
			if err != nil {
				t.Fatal(err)
			}
			if err := r.root.Signed.AddKey(key, role); err != nil {
				t.Fatal(err)
			}
			s, err := signature.LoadSigner(priv, crypto.Hash(0))
			if err != nil {
				t.Fatal(err)
			}
			r.signers[role] = append(r.signers[role], s)
		}
	}
	r.signRoot(t)
	manifest := canonical(t, f.m)
	digest := Digest(manifest)
	r.add(t, digest+".manifest.json", manifest)
	r.add(t, digest+".evidence.json", canonical(t, f.e))
	for name, data := range f.files {
		r.add(t, name, data)
	}
	r.publish(t)
	r.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.RLock()
		defer r.mu.RUnlock()
		data, ok := r.served[req.URL.Path]
		if !ok {
			http.NotFound(w, req)
			return
		}
		w.Write(data)
	}))
	t.Cleanup(r.server.Close)
	return r
}

func (r *tufFixture) signRoot(t testing.TB) {
	t.Helper()
	r.root.ClearSignatures()
	for _, s := range r.signers["root"] {
		if _, err := r.root.Sign(s); err != nil {
			t.Fatal(err)
		}
	}
	b, err := r.root.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	r.rootBytes = b
	r.served[fmt.Sprintf("/metadata/%d.root.json", r.root.Signed.Version)] = b
}
func (r *tufFixture) add(t testing.TB, name string, b []byte) {
	t.Helper()
	target, err := metadata.TargetFile().FromBytes(name, b, "sha256")
	if err != nil {
		t.Fatal(err)
	}
	r.targets.Signed.Targets[name] = target
	r.served["/targets/"+Digest(b)+"."+name] = b
}
func (r *tufFixture) publish(t testing.TB) {
	t.Helper()
	r.targets.ClearSignatures()
	for _, s := range r.signers["targets"] {
		if _, err := r.targets.Sign(s); err != nil {
			t.Fatal(err)
		}
	}
	b, err := r.targets.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	r.served[fmt.Sprintf("/metadata/%d.targets.json", r.targets.Signed.Version)] = b
	r.snapshot.Signed.Meta["targets.json"] = metadata.MetaFile(r.targets.Signed.Version)
	r.snapshot.ClearSignatures()
	for _, s := range r.signers["snapshot"] {
		if _, err := r.snapshot.Sign(s); err != nil {
			t.Fatal(err)
		}
	}
	b, err = r.snapshot.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	r.served[fmt.Sprintf("/metadata/%d.snapshot.json", r.snapshot.Signed.Version)] = b
	r.timestamp.Signed.Meta["snapshot.json"] = metadata.MetaFile(r.snapshot.Signed.Version)
	r.timestamp.ClearSignatures()
	for _, s := range r.signers["timestamp"] {
		if _, err := r.timestamp.Sign(s); err != nil {
			t.Fatal(err)
		}
	}
	b, err = r.timestamp.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	r.served["/metadata/timestamp.json"] = b
}
func (r *tufFixture) open(t testing.TB, cache string) (*Repository, error) {
	t.Helper()
	return OpenRepository(r.server.URL+"/metadata", r.server.URL+"/targets", cache, r.rootBytes, Digest(r.rootBytes), true)
}

func TestTUFAuthorizationAndPublication(t *testing.T) {
	for _, scenario := range []string{"approved", "changed artifact", "missing artifact", "publisher can sign TUF only", "wrong root pin", "incomplete metadata", "expired timestamp", "one TUF target signer", "mainnet requires independent governance"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFixture(t)
			if scenario == "mainnet requires independent governance" {
				f.m.Channel = "main"
				f.req.Channel = "main"
				f.resign(t)
			}
			r := newTUF(t, f)
			r.mu.Lock()
			switch scenario {
			case "changed artifact":
				r.served["/targets/"+f.m.Artifacts[0].SHA256+"."+f.m.Artifacts[0].Name] = []byte("publisher substituted bytes")
			case "missing artifact":
				delete(r.served, "/targets/"+f.m.Artifacts[0].SHA256+"."+f.m.Artifacts[0].Name)
			case "publisher can sign TUF only":
				f.e.Maintainers = f.e.Maintainers[:1]
				r.add(t, Digest(canonical(t, f.m))+".evidence.json", canonical(t, f.e))
				r.publish(t)
			case "wrong root pin":
				r.rootBytes = append(r.rootBytes, ' ')
			case "incomplete metadata":
				delete(r.served, "/metadata/1.snapshot.json")
			case "expired timestamp":
				r.timestamp.Signed.Expires = time.Now().Add(-time.Hour)
				r.publish(t)
			case "one TUF target signer":
				r.signers["targets"] = r.signers["targets"][:1]
				r.publish(t)
			}
			r.mu.Unlock()
			rootPin := Digest(r.rootBytes)
			if scenario == "wrong root pin" {
				rootPin = Digest([]byte("trusted original"))
			}
			client, err := OpenRepository(r.server.URL+"/metadata", r.server.URL+"/targets", filepath.Join(t.TempDir(), "cache"), r.rootBytes, rootPin, true)
			var files map[string][]byte
			if err == nil {
				_, files, err = client.FetchRelease(context.Background(), Digest(canonical(t, f.m)), f.p, f.req, nil)
			}
			if scenario == "approved" {
				if err != nil {
					t.Fatal(err)
				}
				if len(files) != 1 {
					t.Fatal("incomplete success")
				}
			} else {
				if err == nil || files != nil {
					t.Fatalf("unsafe candidate returned: %v", err)
				}
			}
		})
	}
}

func TestPublisherSigningAuthorityCannotAuthorizeBytes(t *testing.T) {
	for _, scenario := range []string{"TUF signed altered artifact", "one maintainer builder and publisher"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFixture(t)
			r := newTUF(t, f)
			bad := append([]byte(nil), f.files[f.m.Artifacts[0].Name]...)
			bad[0] ^= 1
			r.mu.Lock()
			r.add(t, f.m.Artifacts[0].Name, bad)
			want := "differs from approved bytes"
			if scenario == "one maintainer builder and publisher" {
				f.m.Artifacts[0].SHA256 = Digest(bad)
				f.e.Maintainers[0] = f.sign(t, MaintainerDomain, "maintainer-1")
				f.e.Builders[0] = f.sign(t, BuilderDomain, "builder-1")
				r.add(t, Digest(canonical(t, f.m))+".manifest.json", canonical(t, f.m))
				r.add(t, Digest(canonical(t, f.m))+".evidence.json", canonical(t, f.e))
				want = "invalid signature from builder-2"
			}
			r.publish(t)
			r.mu.Unlock()
			cache := filepath.Join(t.TempDir(), "cache")
			client, err := r.open(t, cache)
			if err != nil {
				t.Fatal(err)
			}
			_, files, err := client.FetchRelease(context.Background(), Digest(canonical(t, f.m)), f.p, f.req, nil)
			if err == nil || !strings.Contains(err.Error(), want) || files != nil {
				t.Fatalf("expected %q, got %v", want, err)
			}
			entries, err := os.ReadDir(cache)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), "quarantine-") {
					t.Fatal("unapproved quarantine retained")
				}
			}
			downloads, err := os.ReadDir(filepath.Join(cache, "downloads"))
			if err != nil || len(downloads) != 0 {
				t.Fatal("TUF-only payload persisted", err)
			}
		})
	}
}

func TestTUFMetadataRollbackAcrossRestart(t *testing.T) {
	f := newFixture(t)
	r := newTUF(t, f)
	cache := filepath.Join(t.TempDir(), "cache")
	old := append([]byte{}, r.served["/metadata/timestamp.json"]...)
	r.timestamp.Signed.Version = 2
	r.snapshot.Signed.Version = 2
	r.targets.Signed.Version = 2
	r.publish(t)
	if _, err := r.open(t, cache); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.served["/metadata/timestamp.json"] = old
	r.mu.Unlock()
	if _, err := r.open(t, cache); err == nil {
		t.Fatal("older timestamp accepted after restart")
	}
}

func TestTUFRotationAndRejectedReplacement(t *testing.T) {
	f := newFixture(t)
	r := newTUF(t, f)
	cache := filepath.Join(t.TempDir(), "cache")
	initial := append([]byte{}, r.rootBytes...)
	pin := Digest(initial)
	if _, err := r.open(t, cache); err != nil {
		t.Fatal(err)
	}
	rotateRoot(t, r)
	open := func() (*Repository, error) {
		return OpenRepository(r.server.URL+"/metadata", r.server.URL+"/targets", cache, initial, pin, true)
	}
	if _, err := open(); err != nil {
		t.Fatal(err)
	}
	cached, err := os.ReadFile(filepath.Join(cache, "metadata", "root.json"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := metadata.Root().FromBytes(cached)
	if err != nil || parsed.Signed.Version != 2 {
		t.Fatal("authorized root not persisted", err)
	}
	r.mu.Lock()
	r.root.Signed.Version = 3
	r.root.ClearSignatures()
	bad, err := r.root.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	r.served["/metadata/3.root.json"] = bad
	r.mu.Unlock()
	if _, err := open(); err == nil {
		t.Fatal("unsigned root replacement accepted")
	}
}

func rotateRoot(t *testing.T, r *tufFixture) {
	t.Helper()
	r.mu.Lock()
	r.root.Signed.Version++
	r.root.Signed.Expires = time.Now().Add(2 * time.Hour)
	// Rotate an actual root key: version 2 must meet both the old and new
	// thresholds. Retain the old signers for this transition only.
	oldPublic, err := r.signers["root"][0].PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := metadata.KeyFromPublicKey(oldPublic)
	if err != nil {
		t.Fatal(err)
	}
	oldID, err := oldKey.ID()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.root.Signed.RevokeKey(oldID, "root"); err != nil {
		t.Fatal(err)
	}
	_, newPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := metadata.KeyFromPublicKey(newPrivate.Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.root.Signed.AddKey(newKey, "root"); err != nil {
		t.Fatal(err)
	}
	newSigner, err := signature.LoadSigner(newPrivate, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	r.signers["root"] = append(r.signers["root"], newSigner)
	r.signRoot(t)
	r.mu.Unlock()
}
