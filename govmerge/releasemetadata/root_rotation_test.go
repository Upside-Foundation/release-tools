package releasemetadata

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func rootSuccessor(t *testing.T, previous []byte, old map[string][]ed25519.PrivateKey, now time.Time, oldCount, newCount int) ([]byte, map[string][]ed25519.PrivateKey) {
	t.Helper()
	prior, err := metadata.Root().FromBytes(previous)
	if err != nil {
		t.Fatal(err)
	}
	next := metadata.Root(now.Add(3 * time.Hour))
	next.Signed.Version = prior.Signed.Version + 1
	next.Signed.ConsistentSnapshot = true
	keys := map[string][]ed25519.PrivateKey{}
	for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
		count := 1
		if role == "root" || role == "targets" {
			count = 2
		}
		next.Signed.Roles[role].Threshold = count
		for n := 0; n < count; n++ {
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			mk, err := metadata.KeyFromPublicKey(pub)
			if err != nil {
				t.Fatal(err)
			}
			if err = next.Signed.AddKey(mk, role); err != nil {
				t.Fatal(err)
			}
			keys[role] = append(keys[role], key)
		}
	}
	for _, key := range append(append([]ed25519.PrivateKey{}, keys["root"][:newCount]...), old["root"][:oldCount]...) {
		s, err := signature.LoadSigner(key, crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = next.Sign(s); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := next.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	return raw, keys
}
func activateFixture(t *testing.T, m *Manager, i Inputs, keys map[string][]ed25519.PrivateKey, now time.Time) {
	t.Helper()
	p, err := m.Reserve(i, now)
	if err != nil {
		t.Fatal(err)
	}
	p = completeSignatures(t, m, i, keys, p, now)
	if _, err = m.Activate(i, p.PlanSHA256, now); err != nil {
		t.Fatal(err)
	}
}
func rootStatePin(t *testing.T, m *Manager) string {
	t.Helper()
	s, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	return rv.Digest(canon(t, s))
}

func TestRootRotationPreservesVersionsAndClientTrust(t *testing.T) {
	i, keys, cfg, now := lifecycleFixture(t)
	path, m := newManager(t, cfg, now)
	activateFixture(t, m, i, keys, now)
	before, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.FileServer(http.Dir(filepath.Join(path, "repository"))))
	defer server.Close()
	cache := filepath.Join(t.TempDir(), "cache")
	openClient := func() error {
		_, err := rv.OpenRepository(server.URL+"/metadata", server.URL+"/targets", cache, i.Root, i.RootPin, true)
		return err
	}
	if err = openClient(); err != nil {
		t.Fatal(err)
	}
	next, rotatedKeys := rootSuccessor(t, i.Root, keys, now, 2, 2)
	pin := rootStatePin(t, m)
	at := now.Add(time.Second)
	result, err := m.RotateRoot(i.Root, next, pin, rv.Digest(next), at)
	if err != nil {
		t.Fatal(err)
	}
	if result.RootVersion != 2 || m.state.Floors != before.Floors || !bytes.Equal(canon(t, m.state.Active), canon(t, before.Active)) {
		t.Fatal("root rotation reset release or metadata versions")
	}
	if !bytes.Equal(cfg, readTest(t, filepath.Join(path, "config.json"))) {
		t.Fatal("root rotation rewrote enrollment")
	}
	if _, err = os.Stat(filepath.Join(path, "repository/metadata/2.root.json")); !os.IsNotExist(err) {
		t.Fatal("root exposed before replacement metadata exists")
	}
	again, err := m.RotateRoot(i.Root, next, pin, rv.Digest(next), at)
	if err != nil || again != result {
		t.Fatal("rotation retry", again, err)
	}
	m.Close()
	m, err = OpenManager(path, cfg, rv.Digest(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err = m.Reserve(i, at); err == nil {
		t.Fatal("retired root accepted")
	}
	rotated := i
	rotated.Root = next
	rotated.RootPin = rv.Digest(next)
	p, err := m.Reserve(rotated, at)
	if err != nil {
		t.Fatal(err)
	}
	if p.Role != "targets" || m.state.Floors != [3]int64{2, 2, 2} || m.state.Pending.Plan.RootSHA256 != rotated.RootPin {
		t.Fatal("rotation did not reserve fresh complete role set")
	}
	if _, err = Sign(rotated, p.Request, p.RequestSHA256, keys["targets"][0], at); err == nil {
		t.Fatal("retired target key signed replacement")
	}
	p = completeSignatures(t, m, rotated, rotatedKeys, p, at)
	if _, err = m.Activate(rotated, p.PlanSHA256, at); err != nil {
		t.Fatal(err)
	}
	if err = openClient(); err != nil {
		t.Fatal("originally enrolled cached client rejected successor", err)
	}
	trusted, err := metadata.Root().FromBytes(readTest(t, filepath.Join(cache, "metadata/root.json")))
	if err != nil || trusted.Signed.Version != 2 {
		t.Fatal("client did not retain root rotation", err)
	}
	if _, err = m.ArchiveHistory(); err != nil {
		t.Fatal(err)
	}
	m.Close()
	m, err = OpenManager(path, cfg, rv.Digest(cfg))
	if err != nil {
		t.Fatal("archival lost root history", err)
	}
	defer m.Close()
	if current, err := m.CurrentRootPin(); err != nil || current != rotated.RootPin {
		t.Fatal(current, err)
	}
	// Distribution rollback cannot regain trust after root/key rotation.
	writeTest(t, filepath.Join(path, "repository/metadata/timestamp.json"), before.Active.Documents[2])
	if err = openClient(); err == nil {
		t.Fatal("cached client accepted retired signing authority")
	}
	if _, err = m.Activate(rotated, p.PlanSHA256, at); err == nil {
		t.Fatal("manager overwrote changed active timestamp")
	}
}

func TestRootRotationRequiresBothQuorumsAndExactState(t *testing.T) {
	for _, kind := range []string{"old-quorum", "new-quorum", "skipped", "expired", "root-threshold", "targets-threshold", "duplicate-key", "source-pin", "next-pin", "wrong-current", "pending", "activating"} {
		t.Run(kind, func(t *testing.T) {
			i, keys, cfg, now := lifecycleFixture(t)
			_, m := newManager(t, cfg, now)
			oldCount, newCount := 2, 2
			if kind == "old-quorum" {
				oldCount = 1
			}
			if kind == "new-quorum" {
				newCount = 1
			}
			next, _ := rootSuccessor(t, i.Root, keys, now, oldCount, newCount)
			if kind == "skipped" || kind == "expired" || kind == "root-threshold" || kind == "targets-threshold" || kind == "duplicate-key" {
				changed, err := metadata.Root().FromBytes(next)
				if err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "skipped":
					changed.Signed.Version++
				case "expired":
					changed.Signed.Expires = now
				case "root-threshold":
					changed.Signed.Roles["root"].Threshold = 1
				case "targets-threshold":
					changed.Signed.Roles["targets"].Threshold = 1
				case "duplicate-key":
					changed.Signed.Roles["root"].KeyIDs[1] = changed.Signed.Roles["root"].KeyIDs[0]
				}
				next, err = changed.ToBytes(false)
				if err != nil {
					t.Fatal(err)
				}
			}
			if kind == "pending" || kind == "activating" {
				p, err := m.Reserve(i, now)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "activating" {
					p = completeSignatures(t, m, i, keys, p, now)
					m.step = func(point string) error {
						if point == "immutable-file-synced" {
							return errors.New("injected crash")
						}
						return nil
					}
					_, _ = m.Activate(i, p.PlanSHA256, now)
					path := m.root.Name()
					m.Close()
					m, err = OpenManager(path, cfg, rv.Digest(cfg))
					if err != nil {
						t.Fatal(err)
					}
					defer m.Close()
				}
			}
			before := rootStatePin(t, m)
			pin := before
			newPin := rv.Digest(next)
			previous := i.Root
			if kind == "source-pin" {
				pin = rv.Digest([]byte("wrong"))
			}
			if kind == "next-pin" {
				newPin = rv.Digest([]byte("wrong"))
			}
			if kind == "wrong-current" {
				previous = next
			}
			if _, err := m.RotateRoot(previous, next, pin, newPin, now.Add(time.Second)); err == nil {
				t.Fatal("unsafe rotation accepted")
			}
			if rootStatePin(t, m) != before {
				t.Fatal("rejected rotation changed state")
			}
		})
	}
}

func TestRootRotationCanRecoverExpiredTransportRoot(t *testing.T) {
	i, keys, cfg, now := lifecycleFixture(t)
	_, m := newManager(t, cfg, now)
	at := now.Add(3 * time.Hour)
	next, _ := rootSuccessor(t, i.Root, keys, at, 2, 2)
	if _, err := m.RotateRoot(i.Root, next, rootStatePin(t, m), rv.Digest(next), at); err != nil {
		t.Fatal("expired old root could not authorize current successor", err)
	}
	// Rotation never revives the expired release candidate.
	i.Root = next
	i.RootPin = rv.Digest(next)
	if _, err := m.Reserve(i, at); err == nil {
		t.Fatal("root rotation revived expired release approvals")
	}
}

func TestRootRotationPreservesConsecutiveSuccessors(t *testing.T) {
	i, keys, cfg, now := lifecycleFixture(t)
	path, m := newManager(t, cfg, now)
	activateFixture(t, m, i, keys, now)
	original := i
	for version := int64(2); version <= 3; version++ {
		at := now.Add(time.Duration(version) * time.Second)
		next, newKeys := rootSuccessor(t, i.Root, keys, at, 2, 2)
		if _, err := m.RotateRoot(i.Root, next, rootStatePin(t, m), rv.Digest(next), at); err != nil {
			t.Fatal(err)
		}
		i.Root = next
		i.RootPin = rv.Digest(next)
		keys = newKeys
		activateFixture(t, m, i, keys, at)
	}
	server := httptest.NewServer(http.FileServer(http.Dir(filepath.Join(path, "repository"))))
	defer server.Close()
	cache := filepath.Join(t.TempDir(), "cache")
	if _, err := rv.OpenRepository(server.URL+"/metadata", server.URL+"/targets", cache, original.Root, original.RootPin, true); err != nil {
		t.Fatal("fresh original-root client could not traverse both successors", err)
	}
	trusted, err := metadata.Root().FromBytes(readTest(t, filepath.Join(cache, "metadata/root.json")))
	if err != nil || trusted.Signed.Version != 3 {
		t.Fatal("wrong trusted root", err)
	}
	if m.state.Floors != [3]int64{3, 3, 3} {
		t.Fatal("version floors reset")
	}
	// A plain state/checkpoint rewrite cannot remove a used root transition.
	broken := decodeTest[State](t, canon(t, m.state))
	broken.RootRotations = broken.RootRotations[:1]
	if err = m.validateRootRotations(broken); err == nil {
		t.Fatal("active generation accepted missing root history")
	}
}

func TestRootQuorumRejectsAliasedPublicKeys(t *testing.T) {
	i, keys, _, now := lifecycleFixture(t)
	root, err := metadata.Root().FromBytes(i.Root)
	if err != nil {
		t.Fatal(err)
	}
	key := keys["root"][0]
	primary, err := metadata.KeyFromPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	primaryID, err := primary.ID()
	if err != nil {
		t.Fatal(err)
	}
	alias, err := metadata.KeyFromPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	alias.UnrecognizedFields = map[string]any{"alias": "same signing key"}
	aliasID, err := alias.ID()
	if err != nil || aliasID == primaryID {
		t.Fatal("test alias did not change identifier", err)
	}
	root.Signed.Keys[aliasID] = alias
	root.Signed.Roles["root"].KeyIDs = []string{primaryID, aliasID}
	root.Signatures = nil
	signer, err := signature.LoadSigner(key, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := root.Sign(signer)
	if err != nil {
		t.Fatal(err)
	}
	second := *signed
	second.KeyID = aliasID
	root.Signatures = append(root.Signatures, second)
	raw, err := root.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = checkedRoot(raw, rv.Digest(raw), now, true); err == nil {
		t.Fatal("one public key counted as two root signers")
	}
}

func TestRootRotationActivationRecovery(t *testing.T) {
	for _, point := range []string{"immutable-file-synced", "timestamp-activated"} {
		t.Run(point, func(t *testing.T) {
			i, keys, cfg, now := lifecycleFixture(t)
			path, m := newManager(t, cfg, now)
			activateFixture(t, m, i, keys, now)
			next, newKeys := rootSuccessor(t, i.Root, keys, now, 2, 2)
			at := now.Add(time.Second)
			if _, err := m.RotateRoot(i.Root, next, rootStatePin(t, m), rv.Digest(next), at); err != nil {
				t.Fatal(err)
			}
			i.Root = next
			i.RootPin = rv.Digest(next)
			p, err := m.Reserve(i, at)
			if err != nil {
				t.Fatal(err)
			}
			p = completeSignatures(t, m, i, newKeys, p, at)
			m.step = func(label string) error {
				if label == point {
					return errors.New("injected activation crash")
				}
				return nil
			}
			if _, err = m.Activate(i, p.PlanSHA256, at); err == nil {
				t.Fatal("activation fault not reached")
			}
			m.Close()
			m, err = OpenManager(path, cfg, rv.Digest(cfg))
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			if m.state.Pending == nil || !m.state.Pending.Activating || m.state.Pending.Plan.RootSHA256 != i.RootPin {
				t.Fatal("rotation lost uncertain generation")
			}
			if _, err = m.Activate(i, p.PlanSHA256, at.Add(time.Second)); err != nil {
				t.Fatal("rotated activation recovery", err)
			}
			if m.state.Floors != [3]int64{2, 2, 2} || m.state.Pending != nil {
				t.Fatal("recovery allocated replacement versions")
			}
			if !bytes.Equal(next, readTest(t, filepath.Join(path, "repository/metadata/2.root.json"))) {
				t.Fatal("recovery changed approved successor")
			}
		})
	}
}

func TestRootRotationProcessDeath(t *testing.T) {
	if path := os.Getenv("ROOT_ROTATION_CRASH"); path != "" {
		cfg := readTest(t, path+".config")
		old := readTest(t, path+".old")
		next := readTest(t, path+".next")
		at, err := time.Parse(time.RFC3339Nano, os.Getenv("ROOT_ROTATION_AT"))
		if err != nil {
			t.Fatal(err)
		}
		m, err := OpenManager(path, cfg, rv.Digest(cfg))
		if err != nil {
			t.Fatal(err)
		}
		m.step = func(point string) error {
			if point == os.Getenv("ROOT_ROTATION_POINT") {
				os.Exit(74)
			}
			return nil
		}
		_, err = m.RotateRoot(old, next, os.Getenv("ROOT_ROTATION_PIN"), rv.Digest(next), at)
		t.Fatal("crash not reached", err)
	}
	for _, point := range []string{"record-synced", "head-synced"} {
		t.Run(point, func(t *testing.T) {
			i, keys, cfg, now := lifecycleFixture(t)
			path, m := newManager(t, cfg, now)
			activateFixture(t, m, i, keys, now)
			pin := rootStatePin(t, m)
			next, _ := rootSuccessor(t, i.Root, keys, now, 2, 2)
			at := now.Add(time.Second)
			for name, b := range map[string][]byte{".config": cfg, ".old": i.Root, ".next": next} {
				writeTest(t, path+name, b)
			}
			m.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestRootRotationProcessDeath$")
			cmd.Env = []string{"PATH=/usr/bin:/bin", "ROOT_ROTATION_CRASH=" + path, "ROOT_ROTATION_POINT=" + point, "ROOT_ROTATION_PIN=" + pin, "ROOT_ROTATION_AT=" + at.Format(time.RFC3339Nano)}
			out, err := cmd.CombinedOutput()
			var exited *exec.ExitError
			if !errors.As(err, &exited) || exited.ExitCode() != 74 {
				t.Fatalf("missed crash: %v %s", err, out)
			}
			m, err = OpenManager(path, cfg, rv.Digest(cfg))
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			result, err := m.RotateRoot(i.Root, next, pin, rv.Digest(next), at)
			if err != nil || result.RootVersion != 2 || m.state.Floors != [3]int64{1, 1, 1} || len(m.state.RootRotations) != 1 {
				t.Fatal("rotation recovery reset state or duplicated intent", err)
			}
		})
	}
}
