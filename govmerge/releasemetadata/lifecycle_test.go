package releasemetadata

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	g "github.com/Upside-Foundation/release-tools/releaseverify/governance"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

func canon(t *testing.T, v any) []byte {
	t.Helper()
	b, e := rv.Canonical(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func readTest(t *testing.T, path string) []byte {
	t.Helper()
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func writeTest(t *testing.T, path string, b []byte) {
	t.Helper()
	if e := os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
}
func decodeTest[T any](t *testing.T, b []byte) T {
	t.Helper()
	var v T
	if e := json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	return v
}
func lifecycleFixture(t *testing.T) (Inputs, map[string][]ed25519.PrivateKey, []byte, time.Time) {
	t.Helper()
	base := "../testdata/candidate/component-release"
	r := decodeTest[sub.Request](t, readTest(t, base+"/request.json"))
	p := decodeTest[sub.Profile](t, readTest(t, base+"/profile.json"))
	pol := decodeTest[rv.Policy](t, p.Policy)
	pol.TestnetGovernance = false
	b := decodeTest[rp.Bootstrap](t, p.Bootstrap)
	b.Channel = "dev"
	b.Policy = canon(t, pol)
	now := time.Now().UTC().Truncate(time.Second)
	ready := decodeTest[sub.Readiness](t, r.Readiness)
	for n := range ready.Checks {
		ready.Checks[n].CompletedAt = now.Add(-time.Second).Format(time.RFC3339Nano)
	}
	profile := canon(t, sub.PrereleaseProfile{Schema: sub.PrereleaseProfileSchema, Bootstrap: canon(t, b), Policy: b.Policy, Checks: p.Checks})
	m := decodeTest[rv.Manifest](t, r.Manifest)
	m.Channel = "dev"
	m.Sequence = 1
	m.Previous = "genesis"
	m.PolicySHA256 = rv.Digest(b.Policy)
	m.Expires = now.Add(time.Hour).Format(time.RFC3339)
	m.ReadinessSHA256 = rv.Digest(canon(t, ready))
	manifest := canon(t, m)
	evidence := rv.Evidence{Schema: rv.Schema}
	for _, role := range []string{"maintainer", "builder"} {
		for n := 1; n <= 2; n++ {
			seed := bytes.Repeat([]byte{byte(n)}, 32)
			domain := rv.MaintainerDomain
			if role == "builder" {
				seed[0] += 10
				domain = rv.BuilderDomain
			}
			msg, _ := rv.SigningMessage(domain, rv.Digest(manifest))
			sig := rv.Signature{Identity: fmt.Sprintf("%s-%d", role, n), Value: hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), msg))}
			if role == "builder" {
				evidence.Builders = append(evidence.Builders, sig)
			} else {
				evidence.Maintainers = append(evidence.Maintainers, sig)
			}
		}
	}
	pkg := canon(t, sub.PrereleasePackage{Schema: "upside-prerelease-package/1", CandidateSHA256: strings.Repeat("a", 64), ProfileSHA256: rv.Digest(profile), Manifest: manifest, Evidence: canon(t, evidence), Readiness: canon(t, ready), ClientCandidate: canon(t, g.ClientCandidate{Schema: g.ClientCandidateSchema, Manifest: manifest})})
	root := metadata.Root(now.Add(2 * time.Hour))
	root.Signed.ConsistentSnapshot = true
	keys := map[string][]ed25519.PrivateKey{}
	for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
		n := 1
		if role == "root" || role == "targets" {
			n = 2
		}
		root.Signed.Roles[role].Threshold = n
		for k := 0; k < n; k++ {
			pub, key, _ := ed25519.GenerateKey(rand.Reader)
			mk, _ := metadata.KeyFromPublicKey(pub)
			if e := root.Signed.AddKey(mk, role); e != nil {
				t.Fatal(e)
			}
			keys[role] = append(keys[role], key)
		}
	}
	for _, key := range keys["root"] {
		s, _ := signature.LoadSigner(key, crypto.Hash(0))
		if _, e := root.Sign(s); e != nil {
			t.Fatal(e)
		}
	}
	rootBytes, _ := root.ToBytes(false)
	files := map[string][]byte{}
	for _, a := range m.Artifacts {
		files[a.Name] = readTest(t, filepath.Join(base, a.Name))
	}
	inputs := Inputs{Profile: profile, ProfilePin: rv.Digest(profile), Package: pkg, PackagePin: rv.Digest(pkg), Root: rootBytes, RootPin: rv.Digest(rootBytes), Files: files}
	cfg := canon(t, Config{Schema: "upside-metadata-lifecycle/1", Deployment: b.Deployment, ChainID: m.ChainID, Channel: "dev", ProfileSHA256: inputs.ProfilePin, RootSHA256: inputs.RootPin, TargetsSeconds: 600, SnapshotSeconds: 240, TimestampSeconds: 60, RefreshBeforeSeconds: 10})
	return inputs, keys, cfg, now
}
func newManager(t *testing.T, cfg []byte, now time.Time) (string, *Manager) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state")
	if e := Initialize(path, cfg, rv.Digest(cfg), now); e != nil {
		t.Fatal(e)
	}
	m, e := OpenManager(path, cfg, rv.Digest(cfg))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(m.Close)
	return path, m
}
func completeSignatures(t *testing.T, m *Manager, i Inputs, keys map[string][]ed25519.PrivateKey, p Progress, now time.Time) Progress {
	t.Helper()
	for p.State == "awaiting-signatures" {
		responses := [][]byte{}
		for _, key := range keys[p.Role] {
			b, e := Sign(i, p.Request, p.RequestSHA256, key, now)
			if e != nil {
				t.Fatal(e)
			}
			responses = append(responses, b)
		}
		var e error
		p, e = m.Accept(i, p.PlanSHA256, responses, now)
		if e != nil {
			t.Fatal(e)
		}
	}
	if p.State != "ready-to-activate" {
		t.Fatal(p.State)
	}
	return p
}
func TestLifecycleAllocatesOnlyDueRoles(t *testing.T) {
	i, keys, cfg, now := lifecycleFixture(t)
	path, m := newManager(t, cfg, now)
	for _, c := range []struct {
		offset   time.Duration
		first    int
		versions [3]int64
	}{{0, 0, [3]int64{1, 1, 1}}, {51 * time.Second, 2, [3]int64{1, 1, 2}}, {235 * time.Second, 1, [3]int64{1, 2, 3}}, {595 * time.Second, 0, [3]int64{2, 3, 4}}} {
		at := now.Add(c.offset)
		p, e := m.Reserve(i, at)
		if e != nil {
			t.Fatal(e)
		}
		if m.state.Pending.Plan.FirstRole != c.first || m.state.Floors != c.versions {
			t.Fatal("wrong allocation", m.state)
		}
		repeated, e := m.Reserve(i, at)
		if e != nil || !bytes.Equal(p.Request, repeated.Request) || p.PlanSHA256 != repeated.PlanSHA256 {
			t.Fatal("retry changed reservation", e)
		}
		p = completeSignatures(t, m, i, keys, p, at)
		if _, e = m.Activate(i, p.PlanSHA256, at); e != nil {
			t.Fatal(e)
		}
		current, e := m.Reserve(i, at.Add(time.Second))
		if e != nil || current.State != "current" {
			t.Fatal("renewed unnecessarily", e, current)
		}
	}
	if _, e := os.Stat(filepath.Join(path, "repository/metadata/1.targets.json")); e != nil {
		t.Fatal("old metadata not retained", e)
	}
	m.Close()
	m, e := OpenManager(path, cfg, rv.Digest(cfg))
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if m.state.Floors != [3]int64{2, 3, 4} {
		t.Fatal("floors lost")
	}
}
func TestLifecycleAbandonBurnsVersionsAndRefusesExpiry(t *testing.T) {
	i, _, cfg, now := lifecycleFixture(t)
	_, m := newManager(t, cfg, now)
	p, e := m.Reserve(i, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Abandon(strings.Repeat("0", 64), now); e == nil {
		t.Fatal("wrong abandonment accepted")
	}
	if e = m.Abandon(p.PlanSHA256, now); e != nil {
		t.Fatal(e)
	}
	p, e = m.Reserve(i, now.Add(time.Second))
	if e != nil || m.state.Floors != [3]int64{2, 2, 2} {
		t.Fatal("versions reused", e)
	}
	if _, e = m.Reserve(i, now.Add(2*time.Hour)); e == nil {
		t.Fatal("expired package refreshed")
	}
	if _, e = m.Activate(i, p.PlanSHA256, now); e == nil {
		t.Fatal("unsigned metadata activated")
	}
	if e = m.Abandon(p.PlanSHA256, now.Add(-time.Second)); e == nil {
		t.Fatal("clock rollback accepted")
	}
}
func TestLifecycleStateLossAndLockRefused(t *testing.T) {
	for _, name := range []string{"head.json", "config.json", "lock", "records/0000000000000001.json"} {
		t.Run(name, func(t *testing.T) {
			i, _, cfg, now := lifecycleFixture(t)
			path, m := newManager(t, cfg, now)
			if other, e := OpenManager(path, cfg, rv.Digest(cfg)); e == nil {
				other.Close()
				t.Fatal("concurrent manager opened")
			}
			if e := os.Remove(filepath.Join(path, name)); e != nil {
				t.Fatal(e)
			}
			if _, e := m.Reserve(i, now); e == nil {
				t.Fatal("active loss ignored")
			}
			m.Close()
			if reopened, e := OpenManager(path, cfg, rv.Digest(cfg)); e == nil {
				reopened.Close()
				t.Fatal("reopened after state loss")
			}
			if e := Initialize(path, cfg, rv.Digest(cfg), now); e == nil {
				t.Fatal("existing repository reset")
			}
		})
	}
}

func TestLifecycleCrashHelper(t *testing.T) {
	path := os.Getenv("METADATA_TEST_STATE")
	if path == "" {
		t.Skip("process helper")
	}
	base := filepath.Dir(path)
	i := decodeTest[Inputs](t, readTest(t, filepath.Join(base, "inputs.json")))
	cfg := readTest(t, filepath.Join(base, "config.json"))
	now, e := time.Parse(time.RFC3339Nano, os.Getenv("METADATA_TEST_NOW"))
	if e != nil {
		t.Fatal(e)
	}
	m, e := OpenManager(path, cfg, rv.Digest(cfg))
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	phase := os.Getenv("METADATA_TEST_PHASE")
	records := 0
	m.step = func(s string) error {
		if s == "record-synced" {
			records++
		}
		if s == phase || (phase == "completion-record" && s == "record-synced" && records == 2) {
			os.Exit(87)
		}
		return nil
	}
	if os.Getenv("METADATA_TEST_OP") == "reserve" {
		_, e = m.Reserve(i, now)
	} else {
		_, e = m.Activate(i, planPin(m.state.Pending.Plan), now)
	}
	t.Fatal("crash did not fire", e)
}
func crash(t *testing.T, path string, i Inputs, cfg []byte, op, phase string, now time.Time) {
	t.Helper()
	base := filepath.Dir(path)
	writeTest(t, filepath.Join(base, "inputs.json"), canon(t, i))
	writeTest(t, filepath.Join(base, "config.json"), cfg)
	cmd := exec.Command(os.Args[0], "-test.run=^TestLifecycleCrashHelper$")
	cmd.Env = append(os.Environ(), "METADATA_TEST_STATE="+path, "METADATA_TEST_NOW="+now.Format(time.RFC3339Nano), "METADATA_TEST_OP="+op, "METADATA_TEST_PHASE="+phase)
	b, e := cmd.CombinedOutput()
	if e == nil || cmd.ProcessState.ExitCode() != 87 {
		t.Fatalf("wrong crash %v %s", e, b)
	}
}
func TestLifecycleProcessDeathRecovery(t *testing.T) {
	for _, phase := range []string{"record-synced", "head-synced", "immutable-file-synced", "timestamp-activated", "completion-record"} {
		t.Run(phase, func(t *testing.T) {
			i, keys, cfg, now := lifecycleFixture(t)
			path, m := newManager(t, cfg, now)
			op := "activate"
			var selected string
			if phase == "record-synced" || phase == "head-synced" {
				op = "reserve"
			} else {
				p, e := m.Reserve(i, now)
				if e != nil {
					t.Fatal(e)
				}
				p = completeSignatures(t, m, i, keys, p, now)
				selected = p.PlanSHA256
			}
			m.Close()
			crash(t, path, i, cfg, op, phase, now)
			m, e := OpenManager(path, cfg, rv.Digest(cfg))
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close()
			if op == "reserve" {
				p, e := m.Reserve(i, now.Add(time.Second))
				if e != nil || m.state.Floors != [3]int64{1, 1, 1} {
					t.Fatal("reservation repeated", e)
				}
				selected = p.PlanSHA256
				p = completeSignatures(t, m, i, keys, p, now.Add(time.Second))
			}
			// A timestamp already exposed before death is reconciled as a historical
			// effect even after expiry; it cannot authorize a new refresh.
			at := now.Add(2 * time.Second)
			if phase == "timestamp-activated" {
				if e = m.Abandon(selected, at); e == nil {
					t.Fatal("activated intent abandoned")
				}
				at = now.Add(2 * time.Hour)
			}
			if m.state.Pending != nil {
				if _, e = m.Activate(i, selected, at); e != nil {
					t.Fatal(e)
				}
			}
			if m.state.Active == nil || planPin(m.state.Active.Plan) != selected || m.state.Floors != [3]int64{1, 1, 1} {
				t.Fatal("wrong recovered generation")
			}
			if phase == "timestamp-activated" {
				if _, e = m.Reserve(i, at.Add(time.Second)); e == nil {
					t.Fatal("expired recovery created authority")
				}
			}
		})
	}
}

func TestLifecycleRealTUFRefreshAndRollback(t *testing.T) {
	i, keys, cfg, now := lifecycleFixture(t)
	path, m := newManager(t, cfg, now)
	p, e := m.Reserve(i, now)
	if e != nil {
		t.Fatal(e)
	}
	p = completeSignatures(t, m, i, keys, p, now)
	if _, e = m.Activate(i, p.PlanSHA256, now); e != nil {
		t.Fatal(e)
	}
	server := httptest.NewServer(http.FileServer(http.Dir(filepath.Join(path, "repository"))))
	defer server.Close()
	cache := t.TempDir()
	c, e := config.New(server.URL+"/metadata", i.Root)
	if e != nil {
		t.Fatal(e)
	}
	c.LocalMetadataDir = filepath.Join(cache, "metadata")
	c.LocalTargetsDir = filepath.Join(cache, "targets")
	c.RemoteTargetsURL = server.URL + "/targets"
	u, e := updater.New(c)
	if e != nil {
		t.Fatal(e)
	}
	if e = u.Refresh(); e != nil {
		t.Fatal(e)
	}
	first := bytes.Clone(m.state.Active.Documents[2])
	p, e = m.Reserve(i, now.Add(51*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	p = completeSignatures(t, m, i, keys, p, now.Add(51*time.Second))
	if _, e = m.Activate(i, p.PlanSHA256, now.Add(51*time.Second)); e != nil {
		t.Fatal(e)
	}
	u, e = updater.New(c)
	if e != nil {
		t.Fatal(e)
	}
	if e = u.Refresh(); e != nil {
		t.Fatal(e)
	}
	// Simulate a replaying distribution server; real TUF cache refuses rollback.
	writeTest(t, filepath.Join(path, "repository/metadata/timestamp.json"), first)
	u, e = updater.New(c)
	if e != nil {
		t.Fatal(e)
	}
	if e = u.Refresh(); e == nil || !strings.Contains(e.Error(), "version") {
		t.Fatal("TUF did not reject timestamp rollback", e)
	}
	if _, e = m.Activate(i, p.PlanSHA256, now.Add(52*time.Second)); e == nil {
		t.Fatal("manager overwrote unexpected active pointer")
	}
}

func TestLifecycleRejectsDamagedUnheadedRecord(t *testing.T) {
	i, _, cfg, now := lifecycleFixture(t)
	path, m := newManager(t, cfg, now)
	old := readTest(t, filepath.Join(path, "head.json"))
	if _, e := m.Reserve(i, now); e != nil {
		t.Fatal(e)
	}
	m.Close()
	// Reservation was written but its pointer was not, followed by disk damage.
	writeTest(t, filepath.Join(path, "head.json"), old)
	file := filepath.Join(path, "records/0000000000000002.json")
	record := decodeTest[recordEnvelope](t, readTest(t, file))
	record.State.Floors[0]++
	writeTest(t, file, canon(t, record))
	if reopened, e := OpenManager(path, cfg, rv.Digest(cfg)); e == nil {
		reopened.Close()
		t.Fatal("damaged reservation accepted")
	}
}

func TestLifecycleActivatedFileLossAndExpiredReservation(t *testing.T) {
	for _, phase := range []string{"completed", "timestamp-only", "expired-before-activation"} {
		t.Run(phase, func(t *testing.T) {
			i, keys, cfg, now := lifecycleFixture(t)
			path, m := newManager(t, cfg, now)
			p, e := m.Reserve(i, now)
			if e != nil {
				t.Fatal(e)
			}
			p = completeSignatures(t, m, i, keys, p, now)
			if phase == "expired-before-activation" {
				if _, e = m.Activate(i, p.PlanSHA256, now.Add(61*time.Second)); e == nil {
					t.Fatal("expired metadata activated")
				}
				if e = m.Abandon(p.PlanSHA256, now.Add(62*time.Second)); e != nil {
					t.Fatal(e)
				}
				if _, e = m.Reserve(i, now.Add(63*time.Second)); e != nil || m.state.Floors != [3]int64{2, 2, 2} {
					t.Fatal("abandoned expired versions reused", e)
				}
				return
			}
			if phase == "completed" {
				if _, e = m.Activate(i, p.PlanSHA256, now); e != nil {
					t.Fatal(e)
				}
			} else {
				m.Close()
				crash(t, path, i, cfg, "activate", "timestamp-activated", now)
				m, e = OpenManager(path, cfg, rv.Digest(cfg))
				if e != nil {
					t.Fatal(e)
				}
				defer m.Close()
			}
			if e = os.Remove(filepath.Join(path, "repository/metadata/1.targets.json")); e != nil {
				t.Fatal(e)
			}
			if _, e = m.Activate(i, p.PlanSHA256, now.Add(time.Second)); e == nil {
				t.Fatal("activated missing member reported complete")
			}
		})
	}
}

func TestLifecycleCyclePartialQuorumAndIsolation(t *testing.T) {
	i, keys, cfg, now := lifecycleFixture(t)
	path, m := newManager(t, cfg, now)
	base := t.TempDir()
	in, out := filepath.Join(base, "in"), filepath.Join(base, "out")
	for _, p := range []string{in, out} {
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := m.Cycle(i, path, out, now); e == nil {
		t.Fatal("overlapping mailbox accepted")
	}
	p, e := m.Cycle(i, in, out, now)
	if e != nil {
		t.Fatal(e)
	}
	initial := p
	add := func(key ed25519.PrivateKey) {
		t.Helper()
		signed, e := Sign(i, p.Request, p.RequestSHA256, key, now)
		if e != nil {
			t.Fatal(e)
		}
		d, e := parse(p.Role, signed)
		if e != nil {
			t.Fatal(e)
		}
		id := (*signatures(d))[0].KeyID
		writeTest(t, filepath.Join(in, p.RequestSHA256+"."+id+".json"), signed)
	}
	add(keys[p.Role][0])
	p, e = m.Cycle(i, in, out, now)
	if e != nil || p.Role != "targets" || p.RequestSHA256 != initial.RequestSHA256 || m.state.Pending.Documents[0] != nil {
		t.Fatal("partial quorum advanced", e)
	}
	add(keys[p.Role][1])
	p, e = m.Cycle(i, in, out, now)
	if e != nil || p.Role != "snapshot" {
		t.Fatal("quorum did not advance", e)
	}
	// A candidate file from outside the mailbox may not be imported through a link.
	signed, e := Sign(i, p.Request, p.RequestSHA256, keys[p.Role][0], now)
	if e != nil {
		t.Fatal(e)
	}
	d, _ := parse(p.Role, signed)
	id := (*signatures(d))[0].KeyID
	outside := filepath.Join(base, "outside.json")
	writeTest(t, outside, signed)
	if e = os.Symlink(outside, filepath.Join(in, p.RequestSHA256+"."+id+".json")); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Cycle(i, in, out, now); e == nil {
		t.Fatal("symlink signature accepted")
	}
}
