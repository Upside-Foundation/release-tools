package governance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func signRotation(t *testing.T, r Rotation, keys map[string]ed25519.PrivateKey) Rotation {
	t.Helper()
	msg, err := RotationSigningMessage(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	for i, sig := range r.Signatures {
		r.Signatures[i].Value = hex.EncodeToString(ed25519.Sign(keys[sig.Identity], msg))
	}
	return r
}

func rotationFixture(t *testing.T, m *Monitor, now time.Time, keys map[string]ed25519.PrivateKey) (Rotation, JournalArchiveResult) {
	t.Helper()
	a, err := m.ExportJournal(context.Background(), archiveDestination(t, "archive"))
	if err != nil {
		t.Fatal(err)
	}
	r := Rotation{Body: RotationBody{Schema: RotationSchema, ConfigSHA256: m.pin, HeadSHA256: m.state.head, Sequence: m.state.sequence, ArchiveSHA256: a.ArchiveSHA256, NextSegment: m.nextSegment(), Requester: m.config.Policy.Maintainers[0].ID, NotBefore: now.Add(-time.Second).Format(time.RFC3339Nano), Expires: now.Add(time.Minute).Format(time.RFC3339Nano)}}
	for _, id := range m.config.Policy.Maintainers[:2] {
		r.Signatures = append(r.Signatures, rv.Signature{Identity: id.ID})
	}
	return signRotation(t, r, keys), a
}

func TestRotationPreservesQuarantineAndRequiresNewRecoveryHead(t *testing.T) {
	m, g, req, tr, now, dir, pin, keys := controlledRecoveryFixture(t)
	ctx := context.Background()
	incident, _ := m.Incident()
	report := []byte("Investigated disposable interruption.")
	oldRecovery := signedResolution(t, m, tr, now, keys, m.state.sources, report)
	r, archive := rotationFixture(t, m, now, keys)
	before, _ := m.Status()
	if _, err := m.ReviewRotation(ctx, canonical(t, r), archive.Directory); err != nil {
		t.Fatal(err)
	}
	if after, _ := m.Status(); after != before {
		t.Fatal("review changed state")
	}
	if err := m.RotateJournal(ctx, canonical(t, r), archive.Directory); err != nil {
		t.Fatal(err)
	}
	after, _ := m.Incident()
	if after.Sequence != incident.Sequence+1 || after.HeadSHA256 == incident.HeadSHA256 || after.RetainedTrust != incident.RetainedTrust || !bytes.Equal(after.Sources, incident.Sources) || after.Reason != incident.Reason || m.remainingEvents() != 127 {
		t.Fatal("rotation changed incident or capacity")
	}
	if _, err := g.VerifyCheckpoint(ctx, req, tr, now); !errors.Is(err, ErrQuarantined) {
		t.Fatal("rotation bypassed quarantine", err)
	}
	if err := m.Recover(canonical(t, oldRecovery), m.state.sources, report); err == nil {
		t.Fatal("old recovery applied after rotation")
	}
	if err := m.RotateJournal(ctx, canonical(t, r), archive.Directory); err == nil {
		t.Fatal("rotation replayed")
	}
	_ = m.Close()
	reopened, err := OpenMonitor(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reopened.clock = func() time.Time { return now }
	i, _ := reopened.Incident()
	if i.HeadSHA256 != after.HeadSHA256 || i.RetainedTrust != tr {
		t.Fatal("reopen lost incident")
	}
	fresh := signedResolution(t, reopened, tr, now, keys, reopened.state.sources, report)
	if err := reopened.Recover(canonical(t, fresh), reopened.state.sources, report); err != nil {
		t.Fatal(err)
	}
	// Rotation after recovery must retain the exact trust required on retry.
	r2, a2 := rotationFixture(t, reopened, now, keys)
	if err := reopened.RotateJournal(ctx, canonical(t, r2), a2.Directory); err != nil {
		t.Fatal(err)
	}
	if reopened.state.resumeTrust == nil || *reopened.state.resumeTrust != tr || reopened.state.pending != nil {
		t.Fatal("lost recovery trust")
	}
	verifier, err := reopened.Verifier(reopened.config.StoreBootstrapSHA256, g.collector.manifest, g.collector.admission, g.collector.proposalID, true)
	if err != nil {
		t.Fatal(err)
	}
	defer verifier.Close()
	wrong := tr
	wrong.Checkpoint.Height++
	if _, err := verifier.VerifyCheckpoint(ctx, req, wrong, now); err == nil {
		t.Fatal("rotation permitted replacement trust")
	}
}

func TestRotationContinuesPast128AndRetainsVerifiablePredecessors(t *testing.T) {
	m, g, req, tr, now, dir, pin, keys := controlledRecoveryFixture(t)
	a := m.state.pending
	if err := m.append(MonitorEvent{Outcome: &Outcome{Result: "rejected", Reason: "test outage"}}, now); err != nil {
		t.Fatal(err)
	}
	for m.state.sequence < MaxMonitorEvents {
		if err := m.append(MonitorEvent{Attempt: a}, now); err != nil {
			t.Fatal(err)
		}
		if err := m.append(MonitorEvent{Outcome: &Outcome{Result: "rejected", Reason: "test outage"}}, now); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	if _, err := g.VerifyCheckpoint(ctx, req, tr, now); err == nil {
		t.Fatal("full journal collected")
	}
	r, archive := rotationFixture(t, m, now, keys)
	if archive.RemainingEvents != 0 {
		t.Fatal("expected full segment")
	}
	if err := m.RotateJournal(ctx, canonical(t, r), archive.Directory); err != nil {
		t.Fatal(err)
	}
	calls := 0
	g.collect = func(context.Context, rv.GovernanceRequest, rv.ChainTrust, time.Time) ([]byte, rv.Checkpoint, error) {
		calls++
		return nil, rv.Checkpoint{}, errors.New("disposable outage")
	}
	if _, err := g.VerifyCheckpoint(ctx, req, tr, now); err == nil || calls != 1 || m.state.sequence != 131 {
		t.Fatal("did not continue in new segment", err)
	}
	newArchive, err := m.ExportJournal(ctx, archiveDestination(t, "after-rotation"))
	if err != nil {
		t.Fatal(err)
	}
	if newArchive.RemainingEvents != 125 || newArchive.NextSegment != 3 {
		t.Fatal("wrong capacity", newArchive)
	}
	if _, err := ReviewJournalArchive(ctx, newArchive.Directory, newArchive.ArchiveSHA256, pin); err != nil {
		t.Fatal(err)
	}
	if _, err := ReviewJournalArchive(ctx, archive.Directory, archive.ArchiveSHA256, pin); err != nil {
		t.Fatal("old archive unreadable", err)
	}
	_ = m.Close()
	reopened, err := OpenMonitor(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := reopened.Status()
	_ = reopened.Close()
	if s != newArchive.Monitor {
		t.Fatal("reopen changed state")
	}
	if err := os.Remove(filepath.Join(dir, "events/000001.json")); err != nil {
		t.Fatal(err)
	}
	if opened, err := OpenMonitor(dir, pin); err == nil {
		opened.Close()
		t.Fatal("missing predecessor accepted")
	}
}

func TestRotationRejectsWrongAuthorizationAndEvidence(t *testing.T) {
	for _, mode := range []string{"one", "duplicate", "unordered", "unknown", "signature", "domain", "config", "head", "sequence", "archive", "segment", "requester", "expired", "future", "window", "canonical", "extra", "missing-archive", "damaged-archive", "missing-retained", "damaged-retained", "canceled", "expired-during-review", "replaced-event"} {
		t.Run(mode, func(t *testing.T) {
			m, _, _, _, now, dir, _, keys := controlledRecoveryFixture(t)
			r, a := rotationFixture(t, m, now, keys)
			ctx := context.Background()
			resign := false
			switch mode {
			case "one":
				r.Signatures = r.Signatures[:1]
			case "duplicate":
				r.Signatures[1] = r.Signatures[0]
			case "unordered":
				r.Signatures[0], r.Signatures[1] = r.Signatures[1], r.Signatures[0]
			case "unknown":
				r.Signatures[0].Identity = "unknown"
			case "signature":
				r.Signatures[0].Value = strings.Repeat("0", 128)
			case "domain":
				r.Signatures[0].Value = hex.EncodeToString(ed25519.Sign(keys[r.Signatures[0].Identity], []byte(RecoveryDomain+rv.Digest(canonical(t, r.Body)))))
			case "config":
				r.Body.ConfigSHA256 = rv.Digest([]byte("other"))
				resign = true
			case "head":
				r.Body.HeadSHA256 = rv.Digest([]byte("other"))
				resign = true
			case "sequence":
				r.Body.Sequence++
				resign = true
			case "archive":
				r.Body.ArchiveSHA256 = rv.Digest([]byte("other"))
				resign = true
			case "segment":
				r.Body.NextSegment++
				resign = true
			case "requester":
				r.Body.Requester = "unknown"
				resign = true
			case "expired":
				m.clock = func() time.Time { return now.Add(time.Minute) }
			case "future":
				r.Body.NotBefore = now.Add(time.Second).Format(time.RFC3339Nano)
				resign = true
			case "window":
				r.Body.Expires = now.Add(25 * time.Hour).Format(time.RFC3339Nano)
			case "missing-archive":
				a.Directory = filepath.Join(t.TempDir(), "missing")
			case "damaged-archive":
				if err := os.WriteFile(filepath.Join(a.Directory, "000001.json"), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing-retained":
				if err := os.Remove(filepath.Join(dir, "events/000001.json")); err != nil {
					t.Fatal(err)
				}
			case "damaged-retained":
				if err := os.WriteFile(filepath.Join(dir, "events/000001.json"), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "expired-during-review":
				calls := 0
				m.clock = func() time.Time {
					calls++
					if calls > 1 {
						return now.Add(time.Minute)
					}
					return now
				}
			case "replaced-event":
				raw, err := os.ReadFile(filepath.Join(dir, "events/000001.json"))
				if err != nil {
					t.Fatal(err)
				}
				e := decode[MonitorEvent](t, raw)
				e.Attempt.ProposalID++
				if err := os.WriteFile(filepath.Join(dir, "events/000001.json"), canonical(t, e), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if resign {
				r = signRotation(t, r, keys)
			}
			raw := canonical(t, r)
			if mode == "canonical" {
				raw = append([]byte(" "), raw...)
			}
			if mode == "extra" {
				raw = bytes.Replace(raw, []byte(`"body":`), []byte(`"reset":true,"body":`), 1)
			}
			before, _ := m.Status()
			if err := m.RotateJournal(ctx, raw, a.Directory); err == nil {
				t.Fatal("bad rotation accepted")
			}
			after, err := m.Status()
			if err != nil || after != before {
				t.Fatal("rejected rotation changed state", err)
			}
		})
	}
}

func TestRotationCrashHelper(t *testing.T) {
	dir := os.Getenv("UPSIDE_ROTATION_CRASH_DIR")
	if dir == "" {
		return
	}
	m, err := OpenMonitor(dir, os.Getenv("UPSIDE_ROTATION_PIN"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "test-rotation.json"))
	if err != nil {
		t.Fatal(err)
	}
	r := decode[Rotation](t, raw)
	now, _ := exactTime(r.Body.NotBefore)
	now = now.Add(time.Second)
	m.clock = func() time.Time { return now }
	m.step = func(stage string) {
		if stage == os.Getenv("UPSIDE_ROTATION_STAGE") {
			os.Exit(88)
		}
	}
	if err := m.RotateJournal(context.Background(), raw, os.Getenv("UPSIDE_ROTATION_ARCHIVE")); err != nil {
		t.Fatal(err)
	}
	t.Fatal("crash not reached")
}

func TestRotationProcessDeathPreservesIncident(t *testing.T) {
	for _, stage := range []string{"before-event-write", "after-event-file-sync", "after-event-directory-sync"} {
		t.Run(stage, func(t *testing.T) {
			m, _, _, tr, now, dir, pin, keys := controlledRecoveryFixture(t)
			r, a := rotationFixture(t, m, now, keys)
			if err := os.WriteFile(filepath.Join(dir, "test-rotation.json"), canonical(t, r), 0600); err != nil {
				t.Fatal(err)
			}
			_ = m.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestRotationCrashHelper$")
			cmd.Env = append(os.Environ(), "UPSIDE_ROTATION_CRASH_DIR="+dir, "UPSIDE_ROTATION_PIN="+pin, "UPSIDE_ROTATION_ARCHIVE="+a.Directory, "UPSIDE_ROTATION_STAGE="+stage)
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 88 {
				t.Fatalf("child: %v %s", err, output)
			}
			opened, err := OpenMonitor(dir, pin)
			if err != nil {
				t.Fatal(err)
			}
			defer opened.Close()
			i, err := opened.Incident()
			if err != nil || i.RetainedTrust != tr {
				t.Fatal("lost incident", err)
			}
			want := uint64(2)
			if stage == "before-event-write" {
				want = 1
			}
			if i.Sequence != want {
				t.Fatal("wrong durable boundary", i.Sequence)
			}
			opened.clock = func() time.Time { return now }
			if err := opened.RotateJournal(context.Background(), canonical(t, r), a.Directory); (err == nil) != (want == 1) {
				t.Fatal("incorrect retry behavior", err)
			}
		})
	}
}

func TestRotationFiniteSegmentsAndPartialWrite(t *testing.T) {
	t.Run("finite", func(t *testing.T) {
		m, _, _, _, now, dir, pin, keys := controlledRecoveryFixture(t)
		attempt := m.state.pending
		for segment := 1; segment < MaxMonitorSegments; segment++ {
			r, a := rotationFixture(t, m, now, keys)
			if err := m.RotateJournal(context.Background(), canonical(t, r), a.Directory); err != nil {
				t.Fatal(err)
			}
			if err := m.append(MonitorEvent{Outcome: &Outcome{Result: "rejected", Reason: "test outage"}}, now); err != nil {
				t.Fatal(err)
			}
			if err := m.append(MonitorEvent{Attempt: attempt}, now); err != nil {
				t.Fatal(err)
			}
		}
		if m.nextSegment() != 0 {
			t.Fatal("unbounded rotation")
		}
		a, err := m.ExportJournal(context.Background(), archiveDestination(t, "final"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ReviewJournalArchive(context.Background(), a.Directory, a.ArchiveSHA256, pin); err != nil {
			t.Fatal(err)
		}
		_ = m.Close()
		opened, err := OpenMonitor(dir, pin)
		if err != nil {
			t.Fatal(err)
		}
		defer opened.Close()
		if opened.state.rotations != 7 || opened.state.pending == nil {
			t.Fatal("rotation replay lost state")
		}
		b := RotationBody{Schema: RotationSchema, ConfigSHA256: pin, HeadSHA256: opened.state.head, Sequence: opened.state.sequence, ArchiveSHA256: a.ArchiveSHA256, NextSegment: 9, Requester: opened.config.Policy.Maintainers[0].ID, NotBefore: now.Add(-time.Second).Format(time.RFC3339Nano), Expires: now.Add(time.Minute).Format(time.RFC3339Nano)}
		if _, err := RotationSigningMessage(b); err == nil {
			t.Fatal("ninth segment permitted")
		}
	})
	t.Run("partial", func(t *testing.T) {
		m, _, _, _, now, dir, pin, keys := controlledRecoveryFixture(t)
		r, a := rotationFixture(t, m, now, keys)
		m.step = func(stage string) {
			if stage == "before-event-write" {
				if err := os.WriteFile(filepath.Join(dir, "events/000002.json"), []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := m.RotateJournal(context.Background(), canonical(t, r), a.Directory); err == nil {
			t.Fatal("partial write succeeded")
		}
		if _, err := m.Status(); err == nil {
			t.Fatal("uncertain handle usable")
		}
		_ = m.Close()
		if opened, err := OpenMonitor(dir, pin); err == nil {
			opened.Close()
			t.Fatal("partial write reopened")
		}
	})
}

func TestRotationTotalCapacityAndConsecutiveBoundary(t *testing.T) {
	m, _, _, _, now, dir, pin, keys := controlledRecoveryFixture(t)
	attempt := m.state.pending
	for segment := 1; segment <= MaxMonitorSegments; segment++ {
		for m.remainingEvents() > 0 {
			event := MonitorEvent{Attempt: attempt}
			if m.state.pending != nil {
				event = MonitorEvent{Outcome: &Outcome{Result: "rejected", Reason: "capacity test outage"}}
			}
			if err := m.append(event, now); err != nil {
				t.Fatal(err)
			}
		}
		if segment == MaxMonitorSegments {
			break
		}
		r, a := rotationFixture(t, m, now, keys)
		if err := m.RotateJournal(context.Background(), canonical(t, r), a.Directory); err != nil {
			t.Fatal(err)
		}
		if segment < MaxMonitorSegments-1 {
			next, copy := rotationFixture(t, m, now, keys)
			if err := m.RotateJournal(context.Background(), canonical(t, next), copy.Directory); err == nil {
				t.Fatal("consecutive rotations accepted")
			}
		}
	}
	if m.state.sequence != MaxJournalEvents || m.remainingEvents() != 0 || m.nextSegment() != 0 {
		t.Fatal("wrong total capacity")
	}
	a, err := m.ExportJournal(context.Background(), archiveDestination(t, "full-history"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReviewJournalArchive(context.Background(), a.Directory, a.ArchiveSHA256, pin); err != nil {
		t.Fatal(err)
	}
	_ = m.Close()
	opened, err := OpenMonitor(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if opened.state.sequence != MaxJournalEvents || opened.remainingEvents() != 0 {
		t.Fatal("full history reopened incorrectly")
	}
}

func TestRotationRejectsConflictWithoutMatchingEvidence(t *testing.T) {
	m, g, req, _, now, _, _, _ := controlledRecoveryFixture(t)
	if err := m.append(MonitorEvent{Outcome: &Outcome{Result: "rejected", Reason: "preparing mismatched conflict"}}, now); err != nil {
		t.Fatal(err)
	}
	_, b, _, _ := fixture(t)
	// These historical proofs describe the original admitted manifest. Reusing
	// them after this fixture changes maintainer keys/manifest must fail before
	// an archive or rotation can present the result as authenticated evidence.
	data, tr := conflictCollection(t, g.collector, b)
	a := &Attempt{Request: req, Trust: tr, Manifest: g.collector.manifest, Admission: g.collector.admission, ProposalID: g.collector.proposalID, SourcesSHA256: g.collector.sourcePin}
	if err := m.append(MonitorEvent{Attempt: a}, now); err != nil {
		t.Fatal(err)
	}
	if err := m.append(MonitorEvent{Outcome: &Outcome{Result: "conflict", Collection: data, Reason: "authenticated witness conflict"}}, now); err == nil {
		t.Fatal("mismatched conflict accepted")
	}
	if _, err := m.ExportJournal(context.Background(), archiveDestination(t, "invalid")); err == nil {
		t.Fatal("uncertain monitor exported")
	}
}

func TestClientRotationPreservesStoreAndSelection(t *testing.T) {
	c, profile, pin, _, keys := clientIncidentFixture(t)
	before, _ := c.Status()
	now := time.Now().UTC()
	r, _ := rotationFixture(t, c.monitor, now, keys)
	a, err := c.ExportJournal(context.Background(), "before")
	if err != nil {
		t.Fatal(err)
	}
	if a.ArchiveSHA256 != r.Body.ArchiveSHA256 {
		t.Fatal("different export")
	}
	raw := canonical(t, r)
	hash := rv.Digest(raw)
	for _, bad := range []string{"../escape", "missing", strings.Repeat("a", 121)} {
		if err := c.RotateJournal(context.Background(), raw, hash, bad); err == nil {
			t.Fatal("bad archive name accepted")
		}
	}
	if err := c.RotateJournal(context.Background(), raw, rv.Digest([]byte("other")), "before"); err == nil {
		t.Fatal("wrong rotation selected")
	}
	if _, err := c.ReviewRotation(context.Background(), raw, hash, "before"); err != nil {
		t.Fatal(err)
	}
	if after, _ := c.Status(); after != before {
		t.Fatal("review changed client")
	}
	if err := c.RotateJournal(context.Background(), raw, hash, "before"); err != nil {
		t.Fatal(err)
	}
	after, _ := c.Status()
	if after.Store != before.Store || !after.Monitor.Quarantined || after.Monitor.Sequence != 2 {
		t.Fatal("rotation changed store or cleared quarantine")
	}
	_ = c.Close()
	reopened, err := OpenClient(profile, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if got, _ := reopened.Status(); got != after {
		t.Fatal("reopen changed client")
	}
	t.Logf("store unchanged; quarantine retained; sequence=%d", after.Monitor.Sequence)
}

func TestRotatedArchiveRejectsSchemaDowngrade(t *testing.T) {
	m, _, _, _, now, _, pin, keys := controlledRecoveryFixture(t)
	r, a := rotationFixture(t, m, now, keys)
	if err := m.RotateJournal(context.Background(), canonical(t, r), a.Directory); err != nil {
		t.Fatal(err)
	}
	newArchive, err := m.ExportJournal(context.Background(), archiveDestination(t, "rotated"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(newArchive.Directory, "archive.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	manifest := decode[JournalArchive](t, raw)
	manifest.Schema = JournalArchiveSchema
	raw = canonical(t, manifest)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReviewJournalArchive(context.Background(), newArchive.Directory, rv.Digest(raw), pin); err == nil {
		t.Fatal("schema downgrade accepted")
	}
}

// Optional executable experiment. The public bootstrap and pending attempt are
// disposable signed fixtures; this is not a live-chain authorization test.
func TestRotationCommands(t *testing.T) {
	clientBinary := os.Getenv("ROTATION_CLIENT_BINARY")
	reviewBinary := os.Getenv("ROTATION_REVIEW_BINARY")
	if clientBinary == "" || reviewBinary == "" {
		t.Skip("set both built Linux command paths for executable experiment")
	}
	c, profile, pin, _, keys := clientIncidentFixture(t)
	before, err := c.Status()
	if err != nil {
		t.Fatal(err)
	}
	r, _ := rotationFixture(t, c.monitor, time.Now().UTC(), keys)
	a, err := c.ExportJournal(context.Background(), "before")
	if err != nil {
		t.Fatal(err)
	}
	if a.ArchiveSHA256 != r.Body.ArchiveSHA256 {
		t.Fatal("archive mismatch")
	}
	raw := canonical(t, r)
	dir := t.TempDir()
	profilePath := filepath.Join(dir, "profile.json")
	rotationPath := filepath.Join(dir, "rotation.json")
	if err := os.WriteFile(profilePath, profile, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rotationPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	invoke := func(op string, extra ...string) ([]byte, error) {
		args := append([]string{op, "--profile", profilePath, "--profile-sha256", pin}, extra...)
		return exec.CommandContext(ctx, clientBinary, args...).Output()
	}
	args := []string{"--rotation", rotationPath, "--rotation-sha256", rv.Digest(raw), "--name", "before"}
	review, err := invoke("review-rotation", args...)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(review, []byte("rotation-reviewed-not-applied")) {
		t.Fatal("wrong review outcome")
	}
	rotated, err := invoke("rotate-journal", args...)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rotated, []byte("journal-rotated-not-recovered-or-release-authorized")) {
		t.Fatal("wrong rotation outcome")
	}
	var response struct {
		Status ClientStatus `json:"status"`
	}
	if err := json.Unmarshal(rotated, &response); err != nil {
		t.Fatal(err)
	}
	if response.Status.Store != before.Store || !response.Status.Monitor.Quarantined || response.Status.Monitor.Sequence != 2 {
		t.Fatal("command changed authorization state")
	}
	if output, err := invoke("rotate-journal", args...); err == nil || len(output) != 0 {
		t.Fatal("command replay accepted")
	}
	exported, err := invoke("export-journal", "--name", "after")
	if err != nil {
		t.Fatal(err)
	}
	var exportResponse struct {
		Archive JournalArchiveResult `json:"archive"`
	}
	if err := json.Unmarshal(exported, &exportResponse); err != nil {
		t.Fatal(err)
	}
	result := exportResponse.Archive
	if result.RemainingEvents != 127 || result.NextSegment != 3 || !result.Monitor.Quarantined {
		t.Fatal("wrong exported rotated state")
	}
	archiveReview, err := exec.CommandContext(ctx, reviewBinary, "review-journal", "--archive", result.Directory, "--archive-sha256", result.ArchiveSHA256, "--monitor-sha256", result.Monitor.ConfigSHA256).Output()
	if err != nil || !bytes.Contains(archiveReview, []byte("historical-journal-verified-not-release-authorized")) {
		t.Fatal("rotated archive review failed", err)
	}
	if target := os.Getenv("ROTATION_CAPTURE_DIR"); target != "" {
		if err := os.Mkdir(target, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(filepath.Join(target, "archive"), os.DirFS(result.Directory)); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string][]byte{"review-rotation.json": review, "rotate-journal.json": rotated, "export-journal.json": exported, "review-journal.json": archiveReview} {
			if err := os.WriteFile(filepath.Join(target, name), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Logf("real commands: sequence=%d, quarantine retained, store unchanged, archive=%s monitor=%s head=%s", result.Monitor.Sequence, result.ArchiveSHA256, result.Monitor.ConfigSHA256, result.Monitor.HeadSHA256)
}

func TestRotationRecordedArchive(t *testing.T) {
	archivePin := "3a34108c4cd39db9a9c1e3da737d3a231cd5dda6b6b5575df49bbd1b1f8bed02"
	monitorPin := "fe600c4f1694f718ea36ee495b8a3b3264a0dbd284e1390094618c8433027d71"
	path, err := filepath.Abs("testdata/journal-rotation/archive")
	if err != nil {
		t.Fatal(err)
	}
	r, err := ReviewJournalArchive(context.Background(), path, archivePin, monitorPin)
	if err != nil {
		t.Fatal(err)
	}
	if r.Monitor.Sequence != 2 || !r.Monitor.Quarantined || r.Monitor.Reason != "incomplete-attempt" || r.Monitor.HeadSHA256 != "b8176c3e6967fd4ebf8580542319a28907e365521d0481f38b30404170b70817" || r.RemainingEvents != 127 || r.NextSegment != 3 {
		t.Fatal("recorded rotation changed", r)
	}
}
