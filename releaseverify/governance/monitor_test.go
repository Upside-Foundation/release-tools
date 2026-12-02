package governance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	cmted "github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	ct "github.com/cometbft/cometbft/proto/tendermint/types"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

func monitorFixture(t *testing.T, c *Collector, b rv.Bootstrap, now time.Time) (*Monitor, *GuardedCollector, string, string) {
	t.Helper()
	config := MonitorConfig{Schema: MonitorSchema, InstanceID: rv.Digest([]byte(t.Name())), StoreBootstrapSHA256: rv.Digest(canonical(t, b)), Policy: c.policy, Channel: b.Channel, Sources: decode[SourceSet](t, c.sourceBytes)}
	raw := canonical(t, config)
	pin := rv.Digest(raw)
	dir := filepath.Join(t.TempDir(), "monitor")
	if err := InitializeMonitor(dir, raw, pin); err != nil {
		t.Fatal(err)
	}
	m, err := OpenMonitor(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	m.clock = func() time.Time { return now }
	t.Cleanup(func() { _ = m.Close() })
	g, err := m.Verifier(config.StoreBootstrapSHA256, c.manifest, c.admission, c.proposalID, true)
	if err != nil {
		t.Fatal(err)
	}
	g.collector.clock = m.clock
	t.Cleanup(g.Close)
	return m, g, dir, pin
}

func TestMonitorCollectsAndReplaysAcrossRestart(t *testing.T) {
	c, b, req, now, calls := testCollector(t, "", "")
	m, g, dir, pin := monitorFixture(t, c, b, now)
	if _, err := OpenMonitor(dir, pin); err == nil {
		t.Fatal("second process lock acquired")
	}
	if _, err := g.VerifyCheckpoint(context.Background(), req, Trust(b), now); err != nil {
		t.Fatal(err)
	}
	s, err := m.Status()
	if err != nil || s.Sequence != 2 || s.Quarantined {
		t.Fatalf("status: %+v %v", s, err)
	}
	before := calls.Load()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenMonitor(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	after, err := reopened.Status()
	if err != nil || after != s || calls.Load() != before {
		t.Fatal("restart did not replay locally")
	}
	if _, err := g.VerifyCheckpoint(context.Background(), req, Trust(b), now); err == nil {
		t.Fatal("closed handle reused")
	}
	if err := InitializeMonitor(dir, canonical(t, m.config), pin); err == nil {
		t.Fatal("existing monitor reset")
	}
}

func TestMonitorOutageAllowsRetryAndSerializesCalls(t *testing.T) {
	c, b, req, now, _ := testCollector(t, "", "")
	m, g, _, _ := monitorFixture(t, c, b, now)
	g.collect = func(context.Context, rv.GovernanceRequest, rv.ChainTrust, time.Time) ([]byte, rv.Checkpoint, error) {
		return nil, rv.Checkpoint{}, errors.New("offline")
	}
	if _, err := g.VerifyCheckpoint(context.Background(), req, Trust(b), now); err == nil {
		t.Fatal("outage accepted")
	}
	s, _ := m.Status()
	if s.Quarantined || s.Sequence != 2 {
		t.Fatal("ordinary outage latched quarantine")
	}
	g.collect = g.collector.Collect
	var group sync.WaitGroup
	for i := 0; i < 3; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := g.VerifyCheckpoint(context.Background(), req, Trust(b), now); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	s, _ = m.Status()
	if s.Quarantined || s.Sequence != 8 {
		t.Fatal("concurrent calls lost an event")
	}
}

func TestMonitorChecksFreshnessAfterJournalSync(t *testing.T) {
	c, b, req, now, _ := testCollector(t, "", "")
	m, g, dir, pin := monitorFixture(t, c, b, now)
	m.step = func(stage string) {
		if stage == "after-event-directory-sync" && m.state.sequence == 2 {
			m.clock = func() time.Time { return now.Add(time.Minute) }
		}
	}
	if _, err := g.VerifyCheckpoint(context.Background(), req, Trust(b), now); err == nil {
		t.Fatal("disk delay allowed expired proof to authorize update")
	}
	// The archived observation was valid at its time, but is not a release.
	_ = m.Close()
	reopened, err := OpenMonitor(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	s, _ := reopened.Status()
	if s.Sequence != 2 || s.Quarantined {
		t.Fatal("valid historical observation was confused with an incident")
	}
}

func TestMonitorRejectsWrongScopeClockAndCapacityBeforeIO(t *testing.T) {
	for _, bad := range []string{"store", "channel", "clock", "capacity"} {
		t.Run(bad, func(t *testing.T) {
			c, b, req, now, calls := testCollector(t, "", "")
			m, g, _, _ := monitorFixture(t, c, b, now)
			if bad == "store" {
				if _, err := m.Verifier(strings.Repeat("0", 64), c.manifest, c.admission, 1, true); err == nil {
					t.Fatal("wrong store accepted")
				}
				return
			}
			if bad == "channel" {
				req.Channel = "testnet"
			}
			if bad == "clock" {
				now = time.Time{}
			}
			if bad == "capacity" {
				m.state.sequence = MaxMonitorEvents - 2
			}
			if _, err := g.VerifyCheckpoint(context.Background(), req, Trust(b), now); err == nil {
				t.Fatal("invalid scope/clock/capacity accepted")
			}
			if calls.Load() != 0 {
				t.Fatal("invalid request reached a node")
			}
		})
	}
}

// Keep the registry fixture's Merkle proofs and admission, but sign
// new headers with disposable validators. The witness signs a competing AppHash.
// This is synthetic equivocation, not a claim that real captured validators forked.
func conflictCollection(t *testing.T, c *Collector, b rv.Bootstrap) ([]byte, rv.ChainTrust) {
	t.Helper()
	proof, _, _, _ := registryFixture(t, false)
	primary := decode[cp.Evidence](t, proof.Proposal)
	plan := decode[cp.Evidence](t, proof.PendingPlan)
	registry := decode[cp.Evidence](t, proof.PolicyRegistry)
	key := cmted.GenPrivKey()
	set := types.NewValidatorSet([]*types.Validator{types.NewValidator(key.PubKey(), 10)})
	sign := func(block cp.Block, fork bool) cp.Block {
		var result rpc.ResultCommit
		if err := cmtjson.Unmarshal(block.Commit, &result); err != nil {
			t.Fatal(err)
		}
		h := result.Header
		h.ValidatorsHash = set.Hash()
		h.NextValidatorsHash = set.Hash()
		h.ProposerAddress = set.Validators[0].Address
		if fork {
			h.AppHash = bytes.Repeat([]byte{0x42}, 32)
		}
		id := types.BlockID{Hash: h.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{1}, 32)}}
		vote := &types.Vote{ValidatorAddress: key.PubKey().Address(), ValidatorIndex: 0, Height: h.Height, Round: 0, Timestamp: h.Time, Type: ct.PrecommitType, BlockID: id}
		var err error
		vote.Signature, err = key.Sign(types.VoteSignBytes(h.ChainID, vote.ToProto()))
		if err != nil {
			t.Fatal(err)
		}
		result.Commit = &types.Commit{Height: h.Height, Round: 0, BlockID: id, Signatures: []types.CommitSig{vote.CommitSig()}}
		block.Commit, err = cmtjson.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		block.Validators, err = cmtjson.Marshal(rpc.ResultValidators{BlockHeight: h.Height, Validators: set.Validators, Count: 1, Total: 1})
		if err != nil {
			t.Fatal(err)
		}
		return block
	}
	primary.Anchor = sign(primary.Anchor, false)
	primary.Headers[0] = sign(primary.Headers[0], false)
	plan.Anchor = primary.Anchor
	plan.Headers = primary.Headers
	registry.Anchor = primary.Anchor
	registry.Headers = primary.Headers
	proof.Proposal, _ = json.Marshal(primary)
	proof.PendingPlan, _ = json.Marshal(plan)
	proof.PolicyRegistry, _ = json.Marshal(registry)
	var anchor rpc.ResultCommit
	if err := cmtjson.Unmarshal(primary.Anchor.Commit, &anchor); err != nil {
		t.Fatal(err)
	}
	tr := Trust(b)
	tr.Checkpoint.Hash = hex.EncodeToString(anchor.Header.Hash())
	x := Collection{Schema: CollectionSchema, SourcesSHA256: c.sourcePin, Proof: canonical(t, proof), Witnesses: []Witness{{SourceID: c.sources.Witnesses[0].ID, Chain: cp.HeaderChain{Anchor: primary.Anchor, Headers: []cp.Block{sign(primary.Headers[0], true)}}}}}
	return canonical(t, x), tr
}

func TestMonitorAuthenticatedConflictSurvivesRestart(t *testing.T) {
	c, b, req, now, calls := testCollector(t, "", "")
	data, tr := conflictCollection(t, c, b)
	m, g, dir, pin := monitorFixture(t, c, b, now)
	a, err := NewWitnessed(c.manifest, c.admission, data, c.policy, c.sourceBytes, c.sourcePin)
	if err != nil {
		t.Fatal(err)
	}
	g.collect = func(ctx context.Context, r rv.GovernanceRequest, tr rv.ChainTrust, now time.Time) ([]byte, rv.Checkpoint, error) {
		checkpoint, err := a.VerifyCheckpoint(ctx, r, tr, now)
		return nil, checkpoint, err
	}
	if _, err := g.VerifyCheckpoint(context.Background(), req, tr, now); !errors.Is(err, ErrWitnessConflict) {
		t.Fatalf("fork was not authenticated: %v", err)
	}
	s, _ := m.Status()
	if !s.Quarantined || s.Reason != "authenticated-conflict" || s.Sequence != 2 {
		t.Fatalf("missing quarantine: %+v", s)
	}
	g.collect = g.collector.Collect
	if _, err := g.VerifyCheckpoint(context.Background(), req, tr, now); !errors.Is(err, ErrQuarantined) {
		t.Fatal("same handle bypassed quarantine", err)
	}
	_ = m.Close()
	reopened, err := OpenMonitor(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	after, _ := reopened.Status()
	if after != s {
		t.Fatal("restart cleared conflict")
	}
	if _, err := reopened.Verifier(m.config.StoreBootstrapSHA256, c.manifest, c.admission, 1, true); !errors.Is(err, ErrQuarantined) {
		t.Fatal("new verifier bypassed quarantine", err)
	}
	if calls.Load() != 0 {
		t.Fatal("network used after quarantine")
	}
}

func controlledRecoveryFixture(t *testing.T) (*Monitor, *GuardedCollector, rv.GovernanceRequest, rv.ChainTrust, time.Time, string, string, map[string]ed25519.PrivateKey) {
	t.Helper()
	c, b, req, now, _ := testCollector(t, "", "")
	keys := map[string]ed25519.PrivateKey{}
	for i, id := range c.policy.Maintainers {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c.policy.Maintainers[i].PublicKey = hex.EncodeToString(pub)
		keys[id.ID] = key
	}
	b.Policy = c.policy
	manifest := decode[rv.Manifest](t, c.manifest)
	manifest.PolicySHA256 = rv.Digest(canonical(t, c.policy))
	c.manifest = canonical(t, manifest)
	req.PolicySHA256 = manifest.PolicySHA256
	req.ManifestSHA256 = rv.Digest(c.manifest)
	record := decode[rv.Admission](t, c.admission)
	record.Body.PolicySHA256 = req.PolicySHA256
	record.Body.ManifestSHA256 = req.ManifestSHA256
	record.Body.Proposal.Metadata = rv.Schema + " " + req.ManifestSHA256
	record.Signatures = nil
	msg, err := rv.AdmissionSigningMessage(record.Body)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range c.policy.Maintainers[:2] {
		record.Signatures = append(record.Signatures, rv.Signature{Identity: id.ID, Value: hex.EncodeToString(ed25519.Sign(keys[id.ID], msg))})
	}
	c.admission = canonical(t, record)
	m, g, dir, pin := monitorFixture(t, c, b, now)
	// Simulate death after synced intent, before a result is known. Separate
	// subprocess tests below exercise actual process termination at this boundary.
	g.collect = func(context.Context, rv.GovernanceRequest, rv.ChainTrust, time.Time) ([]byte, rv.Checkpoint, error) {
		panic("interrupted collection")
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("expected interrupted attempt")
			}
		}()
		_, _ = g.VerifyCheckpoint(context.Background(), req, Trust(b), now)
	}()
	return m, g, req, Trust(b), now, dir, pin, keys
}

func signedResolution(t *testing.T, m *Monitor, tr rv.ChainTrust, now time.Time, keys map[string]ed25519.PrivateKey, sources, report []byte) Recovery {
	t.Helper()
	r := Recovery{Body: RecoveryBody{Schema: RecoverySchema, ConfigSHA256: m.pin, HeadSHA256: m.state.head, SourcesSHA256: rv.Digest(sources), InvestigationSHA256: rv.Digest(report), RetainedTrust: tr, Requester: m.config.Policy.Maintainers[0].ID, NotBefore: now.Add(-time.Second).Format(time.RFC3339Nano), Expires: now.Add(time.Minute).Format(time.RFC3339Nano)}}
	msg, err := RecoverySigningMessage(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range m.config.Policy.Maintainers[:2] {
		r.Signatures = append(r.Signatures, rv.Signature{Identity: id.ID, Value: hex.EncodeToString(ed25519.Sign(keys[id.ID], msg))})
	}
	return r
}

func TestRecoveryRequiresExactTwoMaintainerConsent(t *testing.T) {
	for _, bad := range []string{"one", "duplicate", "builder", "signature", "domain", "head", "instance", "checkpoint", "bounds", "report", "sources", "expired", "future", "extra", "noncanonical"} {
		t.Run(bad, func(t *testing.T) {
			m, _, _, tr, now, _, _, keys := controlledRecoveryFixture(t)
			sources := bytes.Clone(m.state.sources)
			report := []byte("Reviewed test interruption; retain the same trust.\n")
			r := signedResolution(t, m, tr, now, keys, sources, report)
			switch bad {
			case "one":
				r.Signatures = r.Signatures[:1]
			case "duplicate":
				r.Signatures[1] = r.Signatures[0]
			case "builder":
				r.Signatures[0].Identity = m.config.Policy.Builders[0].ID
			case "signature":
				r.Signatures[0].Value = strings.Repeat("0", 128)
			case "domain":
				r.Signatures[0].Value = hex.EncodeToString(ed25519.Sign(keys[r.Signatures[0].Identity], []byte(rv.AdmissionDomain+rv.Digest(canonical(t, r.Body)))))
			case "head":
				r.Body.HeadSHA256 = rv.Digest([]byte("other"))
			case "instance":
				r.Body.ConfigSHA256 = rv.Digest([]byte("other"))
			case "checkpoint":
				r.Body.RetainedTrust.Checkpoint.Height++
			case "bounds":
				r.Body.RetainedTrust.TrustPeriod++
			case "report":
				report = []byte("changed")
			case "sources":
				sources = append(sources, ' ')
			case "expired":
				m.clock = func() time.Time { return now.Add(time.Minute) }
			case "future":
				r.Body.NotBefore = now.Add(time.Second).Format(time.RFC3339Nano)
			}
			// Valid signatures on a forbidden reset must still fail. A stale
			// signature alone would not test the retained-trust/head boundaries.
			switch bad {
			case "head", "instance", "checkpoint", "bounds", "future":
				msg, err := RecoverySigningMessage(r.Body)
				if err != nil {
					t.Fatal(err)
				}
				for i := range r.Signatures {
					r.Signatures[i].Value = hex.EncodeToString(ed25519.Sign(keys[r.Signatures[i].Identity], msg))
				}
			}
			raw := canonical(t, r)
			if bad == "extra" {
				raw = append([]byte(`{"unknown":true,`), raw[1:]...)
			}
			if bad == "noncanonical" {
				raw = append(raw, ' ')
			}
			before, _ := m.Status()
			if err := m.Recover(raw, sources, report); err == nil {
				t.Fatal("invalid recovery accepted")
			}
			after, _ := m.Status()
			if after != before || !after.Quarantined {
				t.Fatal("failed recovery changed incident")
			}
		})
	}
}

func TestSignedRecoveryRotatesSourcesWithoutReplacingTrust(t *testing.T) {
	m, g, req, tr, now, dir, pin, keys := controlledRecoveryFixture(t)
	s := decode[SourceSet](t, m.state.sources)
	s.Primary.URL = "https://primary.example.org"
	s.Witnesses[0].URL = "https://witness.example.org"
	sources := canonical(t, s)
	report := []byte("Test investigation: approve only source rotation and retry.\n")
	r := signedResolution(t, m, tr, now, keys, sources, report)
	if err := m.Recover(canonical(t, r), sources, report); err != nil {
		t.Fatal(err)
	}
	status, _ := m.Status()
	if status.Quarantined || status.Sequence != 2 || status.SourcesSHA256 != rv.Digest(sources) {
		t.Fatal("recovery not retained")
	}
	if err := m.Recover(canonical(t, r), sources, report); err == nil {
		t.Fatal("recovery replayed")
	}
	if _, err := g.VerifyCheckpoint(context.Background(), req, tr, now); err == nil {
		t.Fatal("old source configuration reused")
	}
	_ = m.Close()
	reopened, err := OpenMonitor(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reopened.clock = func() time.Time { return now }
	next, err := reopened.Verifier(m.config.StoreBootstrapSHA256, g.collector.manifest, g.collector.admission, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	var calls atomic.Int32
	next.collect = func(context.Context, rv.GovernanceRequest, rv.ChainTrust, time.Time) ([]byte, rv.Checkpoint, error) {
		calls.Add(1)
		return nil, rv.Checkpoint{}, errors.New("fresh proof still required")
	}
	changed := tr
	changed.Checkpoint.Height++
	if _, err := next.VerifyCheckpoint(context.Background(), req, changed, now); err == nil || calls.Load() != 0 {
		t.Fatal("recovery replaced retained checkpoint")
	}
	if _, err := next.VerifyCheckpoint(context.Background(), req, tr, now); err == nil || calls.Load() != 1 {
		t.Fatal("recovery bypassed proof verification")
	}
	next.collect = func(context.Context, rv.GovernanceRequest, rv.ChainTrust, time.Time) ([]byte, rv.Checkpoint, error) {
		panic("second interruption")
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("missing second interruption")
			}
		}()
		_, _ = next.VerifyCheckpoint(context.Background(), req, tr, now)
	}()
	if err := reopened.Recover(canonical(t, r), sources, report); err == nil {
		t.Fatal("old signatures cleared a later incident")
	}
	current, _ := reopened.Status()
	if !current.Quarantined {
		t.Fatal("later incident was cleared")
	}
}

func TestMonitorRejectsDamagedFilesAndPoisonedWrites(t *testing.T) {
	for _, bad := range []string{"config", "missing-lock", "symlink-lock", "symlink-events", "permissions", "partial", "gap", "hash", "write-failure"} {
		t.Run(bad, func(t *testing.T) {
			c, b, req, now, _ := testCollector(t, "", "")
			m, g, dir, pin := monitorFixture(t, c, b, now)
			if bad == "write-failure" {
				m.step = func(stage string) {
					if stage == "before-event-write" && m.state.sequence == 1 {
						if err := os.WriteFile(filepath.Join(dir, "events/000002.json"), []byte("partial"), 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				if _, err := g.VerifyCheckpoint(context.Background(), req, Trust(b), now); err == nil {
					t.Fatal("persistence failure accepted")
				}
				if _, err := m.Status(); err == nil {
					t.Fatal("uncertain handle remains usable")
				}
			} else if _, err := g.VerifyCheckpoint(context.Background(), req, Trust(b), now); err != nil {
				t.Fatal(err)
			}
			_ = m.Close()
			var err error
			switch bad {
			case "config":
				err = os.WriteFile(filepath.Join(dir, "config.json"), []byte("{}\n"), 0600)
			case "missing-lock":
				err = os.Remove(filepath.Join(dir, "lock"))
			case "symlink-lock":
				if err = os.Remove(filepath.Join(dir, "lock")); err == nil {
					err = os.Symlink("config.json", filepath.Join(dir, "lock"))
				}
			case "symlink-events":
				if err = os.Rename(filepath.Join(dir, "events"), filepath.Join(dir, "saved-events")); err == nil {
					err = os.Symlink("saved-events", filepath.Join(dir, "events"))
				}
			case "permissions":
				err = os.Chmod(filepath.Join(dir, "events/000001.json"), 0644)
			case "partial":
				err = os.WriteFile(filepath.Join(dir, "events/000002.json"), []byte("{"), 0600)
			case "gap":
				err = os.Remove(filepath.Join(dir, "events/000001.json"))
			case "hash":
				raw, e := os.ReadFile(filepath.Join(dir, "events/000002.json"))
				if e != nil {
					t.Fatal(e)
				}
				event := decode[MonitorEvent](t, raw)
				event.Previous = strings.Repeat("0", 64)
				err = os.WriteFile(filepath.Join(dir, "events/000002.json"), canonical(t, event), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if opened, err := OpenMonitor(dir, pin); err == nil {
				opened.Close()
				t.Fatal("damaged journal reopened")
			}
		})
	}
}

func TestMonitorCrashHelper(t *testing.T) {
	dir := os.Getenv("UPSIDE_MONITOR_CRASH_DIR")
	if dir == "" {
		return
	}
	_, b, req, now := fixture(t)
	m, err := OpenMonitor(dir, os.Getenv("UPSIDE_MONITOR_PIN"))
	if err != nil {
		t.Fatal(err)
	}
	m.clock = func() time.Time { return now }
	g, err := m.Verifier(m.config.StoreBootstrapSHA256, readTest(t, "manifest.json"), readTest(t, "admission.json"), 1, true)
	if err != nil {
		t.Fatal(err)
	}
	g.collector.clock = m.clock
	stage := os.Getenv("UPSIDE_MONITOR_CRASH_STAGE")
	m.step = func(step string) {
		if step == stage {
			os.Exit(88)
		}
	}
	_, _ = g.VerifyCheckpoint(context.Background(), req, Trust(b), now)
	t.Fatal("crash hook not reached")
}

func TestMonitorProcessDeathLeavesDurableQuarantine(t *testing.T) {
	for _, stage := range []string{"before-event-write", "after-event-file-sync", "after-event-directory-sync"} {
		t.Run(stage, func(t *testing.T) {
			c, b, _, now, calls := testCollector(t, "", "")
			m, _, dir, pin := monitorFixture(t, c, b, now)
			_ = m.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestMonitorCrashHelper$")
			cmd.Env = append(os.Environ(), "UPSIDE_MONITOR_CRASH_DIR="+dir, "UPSIDE_MONITOR_PIN="+pin, "UPSIDE_MONITOR_CRASH_STAGE="+stage)
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 88 {
				t.Fatalf("child: %v %s", err, output)
			}
			reopened, err := OpenMonitor(dir, pin)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			s, _ := reopened.Status()
			if s.Quarantined != (stage != "before-event-write") {
				t.Fatalf("wrong crash result: %+v", s)
			}
			if calls.Load() != 0 {
				t.Fatal("network accessed before durable intent")
			}
		})
	}
}

func TestRecoveryCannotReduceWitnessesOrChangeScope(t *testing.T) {
	m, _, _, tr, now, _, _, keys := controlledRecoveryFixture(t)
	report := []byte("investigation")
	for _, bad := range []string{"chain", "no-witness", "added-witness", "requester"} {
		t.Run(bad, func(t *testing.T) {
			s := decode[SourceSet](t, m.state.sources)
			if bad == "chain" {
				s.ChainID = "other"
			}
			if bad == "no-witness" {
				s.Witnesses = nil
			}
			if bad == "added-witness" {
				s.Witnesses = append(s.Witnesses, Endpoint{"extra", "independent", "https://extra.example.org"})
			}
			raw := canonical(t, s)
			r := signedResolution(t, m, tr, now, keys, raw, report)
			if bad == "requester" {
				r.Body.Requester = "unknown"
				msg, err := RecoverySigningMessage(r.Body)
				if err != nil {
					t.Fatal(err)
				}
				for i := range r.Signatures {
					r.Signatures[i].Value = hex.EncodeToString(ed25519.Sign(keys[r.Signatures[i].Identity], msg))
				}
			}
			if err := m.Recover(canonical(t, r), raw, report); err == nil {
				t.Fatalf("accepted %s", bad)
			}
		})
	}
}
