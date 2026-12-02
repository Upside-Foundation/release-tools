package releaseverify

import (
	"context"
	"fmt"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func bootstrapFixture(t *testing.T, f *fixture, r *tufFixture) ([]byte, string) {
	t.Helper()
	b := Bootstrap{Schema: BootstrapSchema, Policy: f.p, Channel: f.m.Channel, RootSHA256: Digest(r.rootBytes),
		Checkpoint:         Checkpoint{10, Digest([]byte("trusted header")), time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)},
		TrustPeriodSeconds: 600, MaxProofAgeSeconds: 30, MaxClockDriftSeconds: 5}
	if b.Channel == "dev" {
		b.StandaloneDev = true
	} else {
		b.RegistryRequired, b.Deployment = true, "localnet"
	}
	data := canonical(t, b)
	return data, Digest(data)
}
func newStoreFixture(t *testing.T, f *fixture, r *tufFixture) (*Store, string, string) {
	t.Helper()
	b, pin := bootstrapFixture(t, f, r)
	path := filepath.Join(t.TempDir(), "client")
	if err := InitializeStore(path, b, r.rootBytes, pin); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(path, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path, pin
}
func location(r *tufFixture) RepositoryLocation {
	return RepositoryLocation{r.server.URL + "/metadata", r.server.URL + "/targets", true}
}
func updateFixture(t *testing.T, s *Store, f *fixture, r *tufFixture, v CheckpointVerifier) error {
	t.Helper()
	return s.Update(context.Background(), Digest(canonical(t, f.m)), location(r), v)
}
func publishNext(t *testing.T, f *fixture, r *tufFixture) {
	t.Helper()
	f.m.Previous = Digest(canonical(t, f.m))
	f.m.Sequence++
	b := []byte(fmt.Sprintf("release %d", f.m.Sequence))
	f.files[f.m.Artifacts[0].Name] = b
	f.m.Artifacts[0].SHA256 = Digest(b)
	f.m.Artifacts[0].Length = int64(len(b))
	f.resign(t)
	publishCandidate(t, f, r)
}
func publishCandidate(t *testing.T, f *fixture, r *tufFixture) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.timestamp.Signed.Version++
	r.snapshot.Signed.Version++
	r.targets.Signed.Version++
	r.add(t, Digest(canonical(t, f.m))+".manifest.json", canonical(t, f.m))
	r.add(t, Digest(canonical(t, f.m))+".evidence.json", canonical(t, f.e))
	for name, b := range f.files {
		r.add(t, name, b)
	}
	r.publish(t)
}

func TestStoreEnrollmentAndCorruption(t *testing.T) {
	for _, scenario := range []string{"wrong pin", "wrong root", "changed policy", "already exists", "missing state", "truncated state", "missing metadata", "changed artifact", "symlink artifact", "symlink state", "permissive directory"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFixture(t)
			r := newTUF(t, f)
			s, path, pin := newStoreFixture(t, f, r)
			if err := updateFixture(t, s, f, r, nil); err != nil {
				t.Fatal(err)
			}
			v := s.state
			s.Close()
			switch scenario {
			case "wrong pin":
				pin = Digest([]byte("publisher bootstrap"))
			case "wrong root":
				v.InitialRoot = []byte("substitute")
			case "changed policy":
				b := s.bootstrap
				b.Policy.TestnetGovernance = true
				v.Bootstrap = canonical(t, b)
			case "already exists":
				if err := InitializeStore(path, v.Bootstrap, v.InitialRoot, pin); err == nil {
					t.Fatal("store reset")
				}
				return
			case "missing state":
				if err := os.Remove(filepath.Join(path, "state.json")); err != nil {
					t.Fatal(err)
				}
			case "truncated state":
				if err := os.WriteFile(filepath.Join(path, "state.json"), []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing metadata":
				v.Metadata = v.Metadata[1:]
			case "changed artifact", "symlink artifact":
				p := filepath.Join(path, "releases", v.ManifestSHA256, f.m.Artifacts[0].Name)
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if scenario == "changed artifact" {
					if err := os.WriteFile(p, []byte("wrong"), 0400); err != nil {
						t.Fatal(err)
					}
				} else {
					other := filepath.Join(t.TempDir(), "payload")
					os.WriteFile(other, f.files[f.m.Artifacts[0].Name], 0600)
					if err := os.Symlink(other, p); err != nil {
						t.Fatal(err)
					}
				}
			case "symlink state":
				p := filepath.Join(path, "state.json")
				other := filepath.Join(t.TempDir(), "state.json")
				if err := os.Rename(p, other); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(other, p); err != nil {
					t.Fatal(err)
				}
			case "permissive directory":
				if err := os.Chmod(path, 0755); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "wrong root" || scenario == "changed policy" || scenario == "missing metadata" {
				if err := os.WriteFile(filepath.Join(path, "state.json"), canonical(t, v), 0600); err != nil {
					t.Fatal(err)
				}
			}
			opened, err := OpenStore(path, pin)
			if err == nil {
				opened.Close()
				t.Fatal("damaged/replaced state accepted")
			}
		})
	}
}

func TestStoreRestartAndReplay(t *testing.T) {
	f := newFixture(t)
	r := newTUF(t, f)
	s, path, pin := newStoreFixture(t, f, r)
	if err := updateFixture(t, s, f, r, nil); err != nil {
		t.Fatal(err)
	}
	first := Digest(canonical(t, f.m))
	s.Close()
	s, err := OpenStore(path, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Update(context.Background(), first, location(r), nil); err == nil {
		t.Fatal("replay accepted after restart")
	}
	publishNext(t, f, r)
	if err := updateFixture(t, s, f, r, nil); err != nil {
		t.Fatal(err)
	}
	status, err := s.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.Sequence != 2 || status.ManifestSHA256 != Digest(canonical(t, f.m)) {
		t.Fatal("wrong persisted transition")
	}
	if _, err := os.Stat(filepath.Join(path, "releases", first, f.m.Artifacts[0].Name)); err != nil {
		t.Fatal("prior release deleted", err)
	}
	s.clock = func() time.Time { return time.Now().Add(-time.Hour) }
	if err := updateFixture(t, s, f, r, nil); err == nil {
		t.Fatal("clock rollback accepted")
	}
}

func TestStoreRejectsUpdatePreservingActive(t *testing.T) {
	for _, scenario := range []string{"missing artifact", "changed artifact", "one maintainer", "wrong policy", "skipped sequence", "wrong predecessor", "expired manifest", "expired timestamp", "expiry during save", "canceled"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFixture(t)
			r := newTUF(t, f)
			s, _, _ := newStoreFixture(t, f, r)
			if err := updateFixture(t, s, f, r, nil); err != nil {
				t.Fatal(err)
			}
			first, _ := s.Status()
			publishNext(t, f, r)
			switch scenario {
			case "one maintainer":
				f.e.Maintainers = f.e.Maintainers[:1]
			case "wrong policy":
				f.m.PolicySHA256 = Digest([]byte("replacement"))
				f.resign(t)
			case "skipped sequence":
				f.m.Sequence++
				f.resign(t)
			case "wrong predecessor":
				f.m.Previous = Digest([]byte("fork"))
				f.resign(t)
			case "expired manifest":
				f.m.Expires = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
				f.resign(t)
			case "expiry during save":
				s.afterStep = func(name string) {
					if name == "artifacts-saved" {
						s.clock = func() time.Time { return time.Now().Add(2 * time.Hour) }
					}
				}
			}
			publishCandidate(t, f, r)
			r.mu.Lock()
			if scenario == "missing artifact" {
				delete(r.served, "/targets/"+f.m.Artifacts[0].SHA256+"."+f.m.Artifacts[0].Name)
			}
			if scenario == "changed artifact" {
				r.served["/targets/"+f.m.Artifacts[0].SHA256+"."+f.m.Artifacts[0].Name] = []byte("different bytes")
			}
			if scenario == "expired timestamp" {
				r.timestamp.Signed.Expires = time.Now().Add(-time.Minute)
				r.publish(t)
			}
			r.mu.Unlock()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if scenario == "canceled" {
				cancel()
			}
			if err := s.Update(ctx, Digest(canonical(t, f.m)), location(r), nil); err == nil {
				t.Fatal("unsafe update accepted")
			}
			after, err := s.Status()
			if err != nil {
				t.Fatal(err)
			}
			if first.Sequence != after.Sequence || first.ManifestSHA256 != after.ManifestSHA256 || first.Directory != after.Directory {
				t.Fatal("failed update changed active selection")
			}
		})
	}
}

type checkpointFixture struct {
	expected GovernanceRequest
	trust    ChainTrust
	next     Checkpoint
	calls    int
	change   func(int, *Checkpoint)
}

func (v *checkpointFixture) VerifyCheckpoint(_ context.Context, g GovernanceRequest, trust ChainTrust, _ time.Time) (Checkpoint, error) {
	v.calls++
	if g != v.expected || trust != v.trust {
		return Checkpoint{}, fmt.Errorf("wrong request or trust anchor")
	}
	next := v.next
	if v.change != nil {
		v.change(v.calls, &next)
	}
	return next, nil
}
func storeGovernance(t *testing.T, s *Store, f *fixture) *checkpointFixture {
	return &checkpointFixture{expected: f.governance(t).expected, trust: s.bootstrap.trust(s.state.Checkpoint),
		next: Checkpoint{s.state.Checkpoint.Height + 1, Digest([]byte("finalized header")), time.Now().UTC().Format(time.RFC3339Nano)}}
}

func TestStoreGovernanceCheckpoint(t *testing.T) {
	for _, scenario := range []string{"accepted", "nil adapter", "old height", "same height conflict", "old time", "stale proof", "future proof", "expired anchor", "expired after save", "rollback after save", "different proposal"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFixture(t)
			f.m.Channel = "main"
			f.resign(t)
			r := newTUF(t, f)
			s, path, pin := newStoreFixture(t, f, r)
			v := storeGovernance(t, s, f)
			switch scenario {
			case "old height":
				v.next.Height = s.state.Checkpoint.Height - 1
			case "same height conflict":
				v.next.Height = s.state.Checkpoint.Height
			case "old time":
				v.next.Time = s.state.Checkpoint.Time
			case "stale proof":
				v.next.Time = time.Now().UTC().Add(-40 * time.Second).Format(time.RFC3339Nano)
			case "future proof":
				v.next.Time = time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano)
			case "expired anchor":
				s.clock = func() time.Time { return time.Now().Add(time.Hour) }
			case "expired after save":
				s.afterStep = func(name string) {
					if name == "artifacts-saved" {
						s.clock = func() time.Time { return time.Now().Add(time.Minute) }
					}
				}
			case "rollback after save":
				v.change = func(call int, c *Checkpoint) {
					if call == 2 {
						*c = s.state.Checkpoint
					}
				}
			case "different proposal":
				v.expected.ManifestSHA256 = Digest([]byte("copied proposal"))
			}
			var adapter CheckpointVerifier = v
			if scenario == "nil adapter" {
				adapter = nil
			}
			err := updateFixture(t, s, f, r, adapter)
			if scenario != "accepted" {
				if err == nil {
					t.Fatal("invalid proof accepted")
				}
				status, _ := s.Status()
				if status.Sequence != 0 {
					t.Fatal("failed proof advanced state")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if v.calls != 2 {
				t.Fatal("governance not rechecked at activation")
			}
			s.Close()
			s, err = OpenStore(path, pin)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if s.state.Checkpoint != v.next {
				t.Fatal("checkpoint not retained after restart")
			}
			publishNext(t, f, r)
			next := storeGovernance(t, s, f)
			if err := updateFixture(t, s, f, r, next); err != nil {
				t.Fatal("next release did not use persisted anchor", err)
			}
		})
	}
}

// Executed by a subprocess so process termination, not Go defers, determines
// recovery. Only public hashes/URLs/paths cross the process boundary.
func TestStoreProcess(t *testing.T) {
	path := os.Getenv("RELEASE_STORE_TEST_PATH")
	if path == "" {
		t.Skip("subprocess helper")
	}
	s, err := OpenStore(path, os.Getenv("RELEASE_STORE_TEST_PIN"))
	if os.Getenv("RELEASE_STORE_TEST_STEP") == "locked" {
		if err != nil {
			return
		}
		s.Close()
		t.Fatal("concurrent writer acquired lock")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.afterStep = func(step string) {
		if step == os.Getenv("RELEASE_STORE_TEST_STEP") {
			os.Exit(23)
		}
	}
	u := os.Getenv("RELEASE_STORE_TEST_URL")
	if err := s.Update(context.Background(), os.Getenv("RELEASE_STORE_TEST_DIGEST"), RepositoryLocation{u + "/metadata", u + "/targets", true}, nil); err != nil {
		t.Fatal(err)
	}
	t.Fatal("crash point not reached")
}
func runStoreProcess(t *testing.T, path, pin, digest, url, step string) error {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestStoreProcess$")
	cmd.Env = append(os.Environ(), "RELEASE_STORE_TEST_PATH="+path, "RELEASE_STORE_TEST_PIN="+pin, "RELEASE_STORE_TEST_DIGEST="+digest, "RELEASE_STORE_TEST_URL="+url, "RELEASE_STORE_TEST_STEP="+step)
	out, err := cmd.CombinedOutput()
	if len(out) > 0 {
		t.Log(strings.TrimSpace(string(out)))
	}
	return err
}
func TestStoreProcessLock(t *testing.T) {
	f := newFixture(t)
	r := newTUF(t, f)
	_, path, pin := newStoreFixture(t, f, r)
	if err := runStoreProcess(t, path, pin, "", r.server.URL, "locked"); err != nil {
		t.Fatal(err)
	}
}
func TestStoreProcessCrash(t *testing.T) {
	for _, step := range []string{"artifacts-saved", "before-activation", "after-activation"} {
		t.Run(step, func(t *testing.T) {
			f := newFixture(t)
			r := newTUF(t, f)
			s, path, pin := newStoreFixture(t, f, r)
			if err := updateFixture(t, s, f, r, nil); err != nil {
				t.Fatal(err)
			}
			first := s.state.ManifestSHA256
			s.Close()
			publishNext(t, f, r)
			digest := Digest(canonical(t, f.m))
			err := runStoreProcess(t, path, pin, digest, r.server.URL, step)
			if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 23 {
				t.Fatalf("expected crash, got %v", err)
			}
			s, err = OpenStore(path, pin)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			status, err := s.Status()
			if err != nil {
				t.Fatal(err)
			}
			if step == "after-activation" {
				if status.Sequence != 2 || status.ManifestSHA256 != digest {
					t.Fatal("committed release lost")
				}
			} else {
				if status.Sequence != 1 || status.ManifestSHA256 != first {
					t.Fatal("incomplete release activated")
				}
				if err := updateFixture(t, s, f, r, nil); err != nil {
					t.Fatal("retry after crash failed", err)
				}
			}
		})
	}
}

func TestStoreTUFRemembersRejectedCandidate(t *testing.T) {
	f := newFixture(t)
	r := newTUF(t, f)
	s, path, pin := newStoreFixture(t, f, r)
	if err := updateFixture(t, s, f, r, nil); err != nil {
		t.Fatal(err)
	}
	oldTimestamp := append([]byte(nil), r.served["/metadata/timestamp.json"]...)
	publishNext(t, f, r)
	f.e.Maintainers = f.e.Maintainers[:1]
	publishCandidate(t, f, r)
	if err := updateFixture(t, s, f, r, nil); err == nil {
		t.Fatal("invalid candidate accepted")
	}
	s.Close()
	r.mu.Lock()
	r.served["/metadata/timestamp.json"] = oldTimestamp
	r.mu.Unlock()
	s, err := OpenStore(path, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := updateFixture(t, s, f, r, nil); err == nil || !strings.Contains(err.Error(), "TUF refresh") {
		t.Fatalf("TUF rollback not rejected: %v", err)
	}
}

func TestStoreTUFKeyRotationAcrossRestart(t *testing.T) {
	f := newFixture(t)
	r := newTUF(t, f)
	s, path, pin := newStoreFixture(t, f, r)
	if err := updateFixture(t, s, f, r, nil); err != nil {
		t.Fatal(err)
	}
	rotateRoot(t, r)
	publishNext(t, f, r)
	if err := updateFixture(t, s, f, r, nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err := OpenStore(path, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, m := range s.state.Metadata {
		if m.Name == "root.json" {
			root, err := metadata.Root().FromBytes(m.Bytes)
			if err != nil || root.Signed.Version != 2 {
				t.Fatal("rotated root not persisted", err)
			}
		}
	}
	// The original bootstrap pin remains required after legitimate key rotation.
	if s.bootstrap.RootSHA256 == Digest(r.rootBytes) {
		t.Fatal("bootstrap replaced by remote root")
	}
	r.mu.Lock()
	r.root.Signed.Version++
	r.root.ClearSignatures()
	bad, err := r.root.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	r.served["/metadata/3.root.json"] = bad
	r.mu.Unlock()
	publishNext(t, f, r)
	if err := updateFixture(t, s, f, r, nil); err == nil {
		t.Fatal("unsigned root replacement accepted")
	}
	status, err := s.Status()
	if err != nil || status.Sequence != 2 {
		t.Fatal("root attack changed active release", err)
	}
}

func TestStorePersistenceErrorRequiresReopen(t *testing.T) {
	f := newFixture(t)
	r := newTUF(t, f)
	s, path, pin := newStoreFixture(t, f, r)
	if err := updateFixture(t, s, f, r, nil); err != nil {
		t.Fatal(err)
	}
	publishNext(t, f, r)
	// Induce an I/O error after the rename. The caller must not assume that an
	// error means the old release is still selected, or retry on the same handle.
	s.afterStep = func(step string) {
		if step == "after-activation" {
			s.root.Close()
		}
	}
	if err := updateFixture(t, s, f, r, nil); err == nil {
		t.Fatal("persistence failure hidden")
	}
	if _, err := s.Status(); err == nil {
		t.Fatal("uncertain handle remained usable")
	}
	s.Close()
	s, err := OpenStore(path, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	status, err := s.Status()
	if err != nil || status.Sequence != 2 {
		t.Fatal("reopen did not resolve committed state", err)
	}
}
