package governance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// Direct signing deliberately permits invalid test bodies; the production
// signing-message helper validates every body before returning bytes to sign.
func signProfileFixture(t *testing.T, c *Client, r ProfileChange, keys map[string]ed25519.PrivateKey) ProfileChange {
	t.Helper()
	msg := []byte(ProfileChangeDomain + rv.Digest(canonical(t, r.Body)))
	r.Signatures = nil
	for _, id := range c.monitor.config.Policy.Maintainers[:2] {
		r.Signatures = append(r.Signatures, rv.Signature{Identity: id.ID, Value: hex.EncodeToString(ed25519.Sign(keys[id.ID], msg))})
	}
	return r
}

func profileChangeFixture(t *testing.T, c *Client, keys map[string]ed25519.PrivateKey) ProfileChange {
	t.Helper()
	s, err := c.Status()
	if err != nil {
		t.Fatal(err)
	}
	next := c.profile
	next.MetadataURL = "https://mirror.example.invalid/metadata"
	next.TargetsURL = "https://mirror.example.invalid/targets"
	if next == c.profile {
		next.MetadataURL = "https://second.example.invalid/metadata"
	}
	now := time.Now().UTC()
	r := ProfileChange{Body: ProfileChangeBody{Schema: ProfileChangeSchema, ConfigSHA256: s.Monitor.ConfigSHA256, HeadSHA256: s.Monitor.HeadSHA256, Sequence: s.Monitor.Sequence, StoreSHA256: rv.Digest(canonical(t, s.Store)), PreviousProfile: canonical(t, c.profile), NextProfile: canonical(t, next), Requester: c.monitor.config.Policy.Maintainers[0].ID, NotBefore: now.Add(-time.Second).Format(time.RFC3339Nano), Expires: now.Add(time.Minute).Format(time.RFC3339Nano)}}
	r = signProfileFixture(t, c, r, keys)
	if _, err := ProfileChangeSigningMessage(r.Body); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestProfileChangePreservesIncidentStoreAndEnrollment(t *testing.T) {
	c, oldProfile, oldPin, oldRecovery, keys := clientIncidentFixture(t)
	before, _ := c.Status()
	incident, _ := c.Incident()
	markerPath := filepath.Join(c.profile.StateDirectory, "enrolled")
	marker, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	r := profileChangeFixture(t, c, keys)
	raw := canonical(t, r)
	pin := rv.Digest(raw)
	ctx := context.Background()
	if _, err := c.ReviewProfileChange(ctx, raw, pin); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.Status(); got != before {
		t.Fatal("review changed state")
	}
	if err := c.ChangeProfile(ctx, raw, pin); err != nil {
		t.Fatal(err)
	}
	after, _ := c.Status()
	nextPin := rv.Digest(r.Body.NextProfile)
	if after.ProfileSHA256 != nextPin || after.Store != before.Store || after.Monitor.Sequence != before.Monitor.Sequence+1 || !after.Monitor.Quarantined || after.Monitor.SourcesSHA256 != before.Monitor.SourcesSHA256 {
		t.Fatal("profile change changed authorization state")
	}
	i, _ := c.Incident()
	if i.RetainedTrust != incident.RetainedTrust || !bytes.Equal(i.Sources, incident.Sources) {
		t.Fatal("changed trust or sources")
	}
	if got, err := os.ReadFile(markerPath); err != nil || !bytes.Equal(got, marker) {
		t.Fatal("rewrote enrollment", err)
	}
	if err := c.Recover(ctx, canonical(t, oldRecovery), rv.Digest(canonical(t, oldRecovery))); err == nil {
		t.Fatal("old recovery consumed after head change")
	}
	if err := c.ChangeProfile(ctx, raw, pin); err == nil {
		t.Fatal("replayed profile change")
	}
	archive, err := c.ExportJournal(ctx, "profile-change")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReviewJournalArchive(ctx, archive.Directory, archive.ArchiveSHA256, c.profile.MonitorSHA256); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if old, err := OpenClient(oldProfile, oldPin); err == nil {
		old.Close()
		t.Fatal("old profile reopened")
	}
	reopened, err := OpenClient(r.Body.NextProfile, nextPin)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if got, _ := reopened.Status(); got != after {
		t.Fatal("reopen changed state")
	}
	if _, err := reopened.monitor.Verifier(reopened.profile.BootstrapSHA256, nil, nil, 1, false); !errors.Is(err, ErrQuarantined) {
		t.Fatal("profile change cleared quarantine", err)
	}
	current, _ := reopened.Incident()
	report := []byte("Investigated fixture interruption after endpoint change.")
	resolution := signedResolution(t, reopened.monitor, current.RetainedTrust, time.Now().UTC(), keys, current.Sources, report)
	p := ClientRecovery{ClientRecoverySchema, canonical(t, resolution), current.Sources, report}
	if err := reopened.Recover(ctx, canonical(t, p), rv.Digest(canonical(t, p))); err != nil {
		t.Fatal(err)
	}
	retained := *reopened.monitor.state.resumeTrust
	second := profileChangeFixture(t, reopened, keys)
	if err := reopened.ChangeProfile(ctx, canonical(t, second), rv.Digest(canonical(t, second))); err != nil {
		t.Fatal(err)
	}
	if reopened.monitor.state.resumeTrust == nil || *reopened.monitor.state.resumeTrust != retained {
		t.Fatal("changed retained recovery trust")
	}
	rotation, a := rotationFixture(t, reopened.monitor, time.Now().UTC(), keys)
	if err := reopened.monitor.RotateJournal(ctx, canonical(t, rotation), a.Directory); err != nil {
		t.Fatal("rotation after migration", err)
	}
	final, err := reopened.ExportJournal(ctx, "after-rotation")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReviewJournalArchive(ctx, final.Directory, final.ArchiveSHA256, final.Monitor.ConfigSHA256); err != nil {
		t.Fatal(err)
	}
	_ = reopened.Close()
	if stale, err := OpenClient(r.Body.NextProfile, nextPin); err == nil {
		stale.Close()
		t.Fatal("superseded successor reopened")
	}
	latest, err := OpenClient(second.Body.NextProfile, rv.Digest(second.Body.NextProfile))
	if err != nil {
		t.Fatal(err)
	}
	defer latest.Close()
	if latest.monitor.state.resumeTrust == nil || *latest.monitor.state.resumeTrust != retained {
		t.Fatal("reopen lost retained recovery trust")
	}
}

func TestProfileChangeRejectsUnauthorizedScopeAndSignatures(t *testing.T) {
	for _, mode := range []string{"one", "duplicate", "unordered", "unknown", "signature", "domain", "config", "head", "sequence", "store", "requester", "old-profile", "unchanged", "state-directory", "deployment", "chain", "channel", "platform", "bootstrap", "monitor", "transport-flag", "http", "credentials", "fragment", "profile-canonical", "record-canonical", "extra", "expired", "future", "window", "canceled", "pin", "closed"} {
		t.Run(mode, func(t *testing.T) {
			c, _, _, _, keys := clientIncidentFixture(t)
			r := profileChangeFixture(t, c, keys)
			next := decode[ClientProfile](t, r.Body.NextProfile)
			ctx := context.Background()
			switch mode {
			case "config":
				r.Body.ConfigSHA256 = rv.Digest([]byte("other"))
			case "head":
				r.Body.HeadSHA256 = rv.Digest([]byte("other"))
			case "sequence":
				r.Body.Sequence++
			case "store":
				r.Body.StoreSHA256 = rv.Digest([]byte("other"))
			case "requester":
				r.Body.Requester = "unknown"
			case "old-profile":
				old := c.profile
				old.MetadataURL = "https://wrong.example.invalid"
				r.Body.PreviousProfile = canonical(t, old)
			case "unchanged":
				next = c.profile
			case "state-directory":
				next.StateDirectory += "-other"
			case "deployment":
				next.Deployment = "mainnet"
			case "chain":
				next.ChainID = "another-chain"
			case "channel":
				next.Channel = "testnet"
			case "platform":
				next.Platform = "linux-amd64"
			case "bootstrap":
				next.BootstrapSHA256 = rv.Digest([]byte("other"))
			case "monitor":
				next.MonitorSHA256 = rv.Digest([]byte("other"))
			case "transport-flag":
				next.LoopbackTest = true
			case "http":
				next.MetadataURL = "http://127.0.0.1:8080"
			case "credentials":
				next.TargetsURL = "https://user:password@example.invalid/targets"
			case "fragment":
				next.TargetsURL = "https://example.invalid/targets#other"
			case "expired":
				r.Body.NotBefore = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
				r.Body.Expires = time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano)
			case "future":
				r.Body.NotBefore = time.Now().Add(time.Second).UTC().Format(time.RFC3339Nano)
			case "window":
				r.Body.Expires = time.Now().Add(25 * time.Hour).UTC().Format(time.RFC3339Nano)
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			r.Body.NextProfile = canonical(t, next)
			if mode == "profile-canonical" {
				r.Body.NextProfile = append([]byte(" "), r.Body.NextProfile...)
			}
			r = signProfileFixture(t, c, r, keys)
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
			}
			raw := canonical(t, r)
			if mode == "record-canonical" {
				raw = append([]byte(" "), raw...)
			}
			if mode == "extra" {
				raw = bytes.Replace(raw, []byte(`"body":`), []byte(`"passed":true,"body":`), 1)
			}
			pin := rv.Digest(raw)
			if mode == "pin" {
				pin = rv.Digest([]byte("wrong"))
			}
			before, _ := c.Status()
			if mode == "closed" {
				_ = c.Close()
			}
			if _, err := c.ReviewProfileChange(ctx, raw, pin); err == nil {
				t.Fatal("invalid review accepted")
			}
			if err := c.ChangeProfile(ctx, raw, pin); err == nil {
				t.Fatal("invalid change accepted")
			}
			if mode != "closed" {
				if after, err := c.Status(); err != nil || after != before {
					t.Fatal("rejection changed client", err)
				}
			}
		})
	}
}

func TestProfileChangeReservesRecoveryAndRechecksTime(t *testing.T) {
	t.Run("capacity", func(t *testing.T) {
		c, _, _, _, keys := clientIncidentFixture(t)
		m := c.monitor
		attempt := m.state.pending
		now := time.Now().UTC()
		for m.state.sequence < 125 {
			var e MonitorEvent
			if m.state.pending != nil {
				e.Outcome = &Outcome{Result: "rejected", Reason: "fixture outage"}
			} else {
				e.Attempt = attempt
			}
			if err := m.append(e, now); err != nil {
				t.Fatal(err)
			}
		}
		for i := 0; i < 2; i++ {
			r := profileChangeFixture(t, c, keys)
			if err := c.ChangeProfile(context.Background(), canonical(t, r), rv.Digest(canonical(t, r))); err != nil {
				t.Fatal(err)
			}
		}
		r := profileChangeFixture(t, c, keys)
		if err := c.ChangeProfile(context.Background(), canonical(t, r), rv.Digest(canonical(t, r))); err == nil {
			t.Fatal("spent reserved recovery slot")
		}
		i, _ := c.Incident()
		report := []byte("Recovery at capacity after profile changes.")
		resolution := signedResolution(t, m, i.RetainedTrust, time.Now().UTC(), keys, i.Sources, report)
		p := ClientRecovery{ClientRecoverySchema, canonical(t, resolution), i.Sources, report}
		if err := c.Recover(context.Background(), canonical(t, p), rv.Digest(canonical(t, p))); err != nil {
			t.Fatal(err)
		}
		if m.state.sequence != 128 || m.state.pending != nil {
			t.Fatal("reserved recovery failed")
		}
	})
	t.Run("time", func(t *testing.T) {
		c, _, _, _, keys := clientIncidentFixture(t)
		r := profileChangeFixture(t, c, keys)
		raw := canonical(t, r)
		end, _ := exactTime(r.Body.Expires)
		calls := 0
		c.monitor.clock = func() time.Time {
			calls++
			if calls > 1 {
				return end
			}
			return time.Now().UTC()
		}
		if err := c.ChangeProfile(context.Background(), raw, rv.Digest(raw)); err == nil {
			t.Fatal("approval expired before append")
		}
		// Append rejected before durable write and poisons the handle conservatively.
		if _, err := os.Stat(filepath.Join(c.profile.StateDirectory, "monitor/events/000002.json")); !os.IsNotExist(err) {
			t.Fatal("expired approval wrote event", err)
		}
	})
}

func TestProfileCrashHelper(t *testing.T) {
	dir := os.Getenv("UPSIDE_PROFILE_CRASH_DIR")
	if dir == "" {
		return
	}
	profile, err := os.ReadFile(filepath.Join(dir, "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "change.json"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := OpenClient(profile, rv.Digest(profile))
	if err != nil {
		t.Fatal(err)
	}
	c.monitor.step = func(stage string) {
		if stage == os.Getenv("UPSIDE_PROFILE_STAGE") {
			os.Exit(88)
		}
	}
	if err := c.ChangeProfile(context.Background(), raw, rv.Digest(raw)); err != nil {
		t.Fatal(err)
	}
	t.Fatal("crash not reached")
}

func TestProfileChangeProcessDeathAndPartialWrite(t *testing.T) {
	for _, stage := range []string{"before-event-write", "after-event-file-sync", "after-event-directory-sync", "partial"} {
		t.Run(stage, func(t *testing.T) {
			c, profile, pin, _, keys := clientIncidentFixture(t)
			r := profileChangeFixture(t, c, keys)
			raw := canonical(t, r)
			dir := t.TempDir()
			stateDir := c.profile.StateDirectory
			if stage == "partial" {
				c.monitor.step = func(s string) {
					if s == "before-event-write" {
						if err := os.WriteFile(filepath.Join(stateDir, "monitor/events/000002.json"), []byte("{"), 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				if err := c.ChangeProfile(context.Background(), raw, rv.Digest(raw)); err == nil {
					t.Fatal("partial write accepted")
				}
				if _, err := c.Status(); err == nil {
					t.Fatal("uncertain handle usable")
				}
				_ = c.Close()
			} else {
				if err := os.WriteFile(filepath.Join(dir, "profile.json"), profile, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "change.json"), raw, 0600); err != nil {
					t.Fatal(err)
				}
				_ = c.Close()
				cmd := exec.Command(os.Args[0], "-test.run=^TestProfileCrashHelper$")
				cmd.Env = append(os.Environ(), "UPSIDE_PROFILE_CRASH_DIR="+dir, "UPSIDE_PROFILE_STAGE="+stage)
				output, err := cmd.CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 88 {
					t.Fatalf("child: %v %s", err, output)
				}
			}
			for _, candidate := range []struct {
				raw []byte
				pin string
				old bool
			}{{profile, pin, true}, {r.Body.NextProfile, rv.Digest(r.Body.NextProfile), false}} {
				opened, err := OpenClient(candidate.raw, candidate.pin)
				want := stage != "partial" && candidate.old == (stage == "before-event-write")
				if (err == nil) != want {
					if opened != nil {
						opened.Close()
					}
					t.Fatalf("incorrect restart for old=%v: %v", candidate.old, err)
				}
				if opened != nil {
					s, err := opened.Status()
					if err != nil || !s.Monitor.Quarantined || s.Store.Sequence != 0 {
						t.Fatal("crash lost state", err)
					}
					opened.Close()
				}
			}
		})
	}
}

func TestProfileHistoryRejectsDeletionSubstitutionAndWrongOrigin(t *testing.T) {
	for _, mode := range []string{"missing", "substitution", "wrong-origin", "truncated", "schema"} {
		t.Run(mode, func(t *testing.T) {
			c, _, _, _, keys := clientIncidentFixture(t)
			r := profileChangeFixture(t, c, keys)
			raw := canonical(t, r)
			if err := c.ChangeProfile(context.Background(), raw, rv.Digest(raw)); err != nil {
				t.Fatal(err)
			}
			a, err := c.ExportJournal(context.Background(), "complete")
			if err != nil {
				t.Fatal(err)
			}
			stateDir := c.profile.StateDirectory
			_ = c.Close()
			switch mode {
			case "missing":
				if err := os.Remove(filepath.Join(stateDir, "monitor/events/000001.json")); err != nil {
					t.Fatal(err)
				}
			case "substitution":
				if err := os.WriteFile(filepath.Join(stateDir, "monitor/events/000002.json"), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong-origin":
				if err := os.WriteFile(filepath.Join(stateDir, "enrolled"), []byte(rv.Digest(r.Body.NextProfile)+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "truncated":
				if err := os.Remove(filepath.Join(stateDir, "monitor/events/000002.json")); err != nil {
					t.Fatal(err)
				}
			case "schema":
				p := filepath.Join(a.Directory, "archive.json")
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				manifest := decode[JournalArchive](t, b)
				manifest.Schema = RotatedJournalArchiveSchema
				b = canonical(t, manifest)
				if err := os.WriteFile(p, b, 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := ReviewJournalArchive(context.Background(), a.Directory, rv.Digest(b), a.Monitor.ConfigSHA256); err == nil {
					t.Fatal("schema downgrade accepted")
				}
				return
			}
			if opened, err := OpenClient(r.Body.NextProfile, rv.Digest(r.Body.NextProfile)); err == nil {
				opened.Close()
				t.Fatal("damaged history accepted")
			}
			// Full local rollback plus accepting the old profile pin remains a custody
			// risk. The independently retained NEW pin rejects that truncated history.
		})
	}
}

func TestProfileCommands(t *testing.T) {
	clientBinary := os.Getenv("PROFILE_CLIENT_BINARY")
	reviewBinary := os.Getenv("PROFILE_REVIEW_BINARY")
	if clientBinary == "" || reviewBinary == "" {
		t.Skip("set built Linux command paths for executable test")
	}
	c, profile, pin, _, keys := clientIncidentFixture(t)
	before, _ := c.Status()
	r := profileChangeFixture(t, c, keys)
	raw := canonical(t, r)
	dir := t.TempDir()
	profilePath := filepath.Join(dir, "old-profile.json")
	nextPath := filepath.Join(dir, "next-profile.json")
	changePath := filepath.Join(dir, "change.json")
	for path, data := range map[string][]byte{profilePath: profile, nextPath: r.Body.NextProfile, changePath: raw} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	_ = c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	invoke := func(op, path, hash string, extra ...string) ([]byte, error) {
		return exec.CommandContext(ctx, clientBinary, append([]string{op, "--profile", path, "--profile-sha256", hash}, extra...)...).Output()
	}
	args := []string{"--profile-change", changePath, "--profile-change-sha256", rv.Digest(raw)}
	review, err := invoke("review-profile-change", profilePath, pin, args...)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := invoke("change-profile", profilePath, pin, args...)
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		Status  ClientStatus `json:"status"`
		Outcome string       `json:"outcome"`
	}
	if err := json.Unmarshal(applied, &response); err != nil {
		t.Fatal(err)
	}
	if response.Outcome != "profile-changed-not-recovered-or-release-authorized" || response.Status.Store != before.Store || !response.Status.Monitor.Quarantined {
		t.Fatal("bad command state")
	}
	if output, err := invoke("status", profilePath, pin); err == nil || len(output) > 0 {
		t.Fatal("old profile reopened")
	}
	nextPin := rv.Digest(r.Body.NextProfile)
	status, err := invoke("status", nextPath, nextPin)
	if err != nil {
		t.Fatal(err)
	}
	if output, err := invoke("change-profile", nextPath, nextPin, args...); err == nil || len(output) > 0 {
		t.Fatal("change replayed")
	}
	exported, err := invoke("export-journal", nextPath, nextPin, "--name", "profile-history")
	if err != nil {
		t.Fatal(err)
	}
	var export struct {
		Archive JournalArchiveResult `json:"archive"`
	}
	if err := json.Unmarshal(exported, &export); err != nil {
		t.Fatal(err)
	}
	a := export.Archive
	archived, err := exec.CommandContext(ctx, reviewBinary, "review-journal", "--archive", a.Directory, "--archive-sha256", a.ArchiveSHA256, "--monitor-sha256", a.Monitor.ConfigSHA256).Output()
	if err != nil {
		t.Fatal(err)
	}
	if target := os.Getenv("PROFILE_CAPTURE_DIR"); target != "" {
		if err := os.Mkdir(target, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(filepath.Join(target, "archive"), os.DirFS(a.Directory)); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string][]byte{"review-profile-change.json": review, "change-profile.json": applied, "status.json": status, "export-journal.json": exported, "review-journal.json": archived} {
			if err := os.WriteFile(filepath.Join(target, name), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Logf("real commands: new profile=%s sequence=%d quarantine retained; store unchanged; archive=%s monitor=%s head=%s", nextPin, a.Monitor.Sequence, a.ArchiveSHA256, a.Monitor.ConfigSHA256, a.Monitor.HeadSHA256)
}

func TestProfileChangeUsesNewEndpointWithoutAuthorizingPublisher(t *testing.T) {
	var oldRequests, newRequests atomic.Int32
	oldServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { oldRequests.Add(1); http.NotFound(w, r) }))
	defer oldServer.Close()
	newServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		newRequests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"publisher_claims_approved":true}`))
	}))
	defer newServer.Close()
	c, _, _, recovery, keys := clientIncidentProfileFixture(t, func(p *ClientProfile) {
		p.LoopbackTest = true
		p.MetadataURL = oldServer.URL + "/metadata"
		p.TargetsURL = oldServer.URL + "/targets"
	})
	a := c.monitor.state.pending
	candidate := canonical(t, ClientCandidate{ClientCandidateSchema, a.Manifest, a.Admission, a.ProposalID})
	ctx := context.Background()
	if err := c.Recover(ctx, canonical(t, recovery), rv.Digest(canonical(t, recovery))); err != nil {
		t.Fatal(err)
	}
	r := profileChangeFixture(t, c, keys)
	next := c.profile
	next.MetadataURL = newServer.URL + "/metadata"
	next.TargetsURL = newServer.URL + "/targets"
	r.Body.NextProfile = canonical(t, next)
	r = signProfileFixture(t, c, r, keys)
	if err := c.ChangeProfile(ctx, canonical(t, r), rv.Digest(canonical(t, r))); err != nil {
		t.Fatal(err)
	}
	before, _ := c.Status()
	if err := c.Update(ctx, candidate, rv.Digest(candidate)); err == nil {
		t.Fatal("untrusted publisher authorized update")
	}
	if oldRequests.Load() != 0 || newRequests.Load() == 0 {
		t.Fatalf("wrong endpoint old=%d new=%d", oldRequests.Load(), newRequests.Load())
	}
	if after, err := c.Status(); err != nil || after != before {
		t.Fatal("invalid publisher changed client", err)
	}
}

func TestProfileRecordedArchive(t *testing.T) {
	archivePin := "ef191525640c831283a179665589877608f56115ab919ec6d0243f39a1e57ba0"
	monitorPin := "21acec8c939c0cf1a4d72dcd5df911c617a6e5e0303d58d5e72295da083ec8af"
	path, err := filepath.Abs("testdata/profile-change/archive")
	if err != nil {
		t.Fatal(err)
	}
	r, err := ReviewJournalArchive(context.Background(), path, archivePin, monitorPin)
	if err != nil {
		t.Fatal(err)
	}
	if r.Monitor.Sequence != 2 || !r.Monitor.Quarantined || r.Monitor.Reason != "incomplete-attempt" || r.Monitor.HeadSHA256 != "3a40b1a13c5394d65a7fbf55045f3bcbdfd6750444d079831159f9cd9ddbe982" || r.RemainingEvents != 126 || r.NextSegment != 2 {
		t.Fatal("recorded profile history changed", r)
	}
}
