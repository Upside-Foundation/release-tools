package releaseverify

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	status "github.com/Upside-Foundation/release-tools/releasestatus"
)

// These fixtures use real TUF/application signatures and the normal Store.Update
// path. Payloads are inert bytes. The dev case grants no governance authority;
// governed freshness tests below explicitly use a test-only checkpoint adapter.
func installationFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.p.Components = append(f.p.Components, ComponentRule{Component: "network", Repository: "example/network", Network: true})
	f.m.Action = "software-upgrade"
	f.m.Sources = append(f.m.Sources, Source{"network", "example/network", strings.Repeat("b", 40)})
	b := []byte("approved test daemon; never executed")
	f.files["upsided-linux-amd64"] = b
	f.m.Artifacts = append(f.m.Artifacts, Artifact{"upsided-linux-amd64", "network", "linux-amd64", int64(len(b)), Digest(b)})
	f.m.PolicySHA256 = Digest(canonical(t, f.p))
	f.resign(t)
	return f
}

func installRequest(t *testing.T) InstallRequest {
	t.Helper()
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	return InstallRequest{Destination: filepath.Join(parent, "installed"), Deployment: "localnet", Platform: "linux-amd64"}
}

func TestInstallCrashProcess(t *testing.T) {
	path := os.Getenv("RELEASE_INSTALL_TEST_STORE")
	if path == "" {
		t.Skip("subprocess helper")
	}
	s, err := OpenStore(path, os.Getenv("RELEASE_INSTALL_TEST_PIN"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.afterStep = func(step string) {
		if step == "installation-files-saved" {
			os.Exit(29)
		}
	}
	_, err = s.Install(context.Background(), InstallRequest{Destination: os.Getenv("RELEASE_INSTALL_TEST_DEST"), Deployment: "localnet", Platform: "linux-amd64"})
	t.Fatal("process crash point not reached", err)
}

func TestInstallProcessCrashLeavesNoReceipt(t *testing.T) {
	f := installationFixture(t)
	r := newTUF(t, f)
	s, path, pin := newStoreFixture(t, f, r)
	if err := updateFixture(t, s, f, r, nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	req := installRequest(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestInstallCrashProcess$")
	cmd.Env = append(os.Environ(), "RELEASE_INSTALL_TEST_STORE="+path, "RELEASE_INSTALL_TEST_PIN="+pin, "RELEASE_INSTALL_TEST_DEST="+req.Destination)
	out, err := cmd.CombinedOutput()
	if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 29 {
		t.Fatalf("expected actual process termination: %v %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(req.Destination, "installation.json")); !os.IsNotExist(err) {
		t.Fatal("crash published a receipt", err)
	}
	s, err = OpenStore(path, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Install(context.Background(), req); err == nil {
		t.Fatal("partial destination reused after process crash")
	}
	req.Destination = filepath.Join(filepath.Dir(req.Destination), "retry")
	if _, err := s.Install(context.Background(), req); err != nil {
		t.Fatal("fresh installation after crash failed", err)
	}
}

func TestInstallVerifiedReceipt(t *testing.T) {
	f := installationFixture(t)
	r := newTUF(t, f)
	s, path, pin := newStoreFixture(t, f, r)
	if err := updateFixture(t, s, f, r, nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err := OpenStore(path, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	req := installRequest(t)
	installed, err := s.Install(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(installed.ReceiptPath)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := status.ParseInstallation(b, installed.ReceiptSHA256)
	if err != nil || receipt.Scope != (status.Scope{Deployment: "localnet", ChainID: f.p.ChainID, Channel: "dev"}) || len(receipt.Artifacts) != 2 {
		t.Fatal("wrong receipt", err, receipt)
	}
	for _, a := range receipt.Artifacts {
		if a.Component.ManifestSHA256 != Digest(canonical(t, f.m)) {
			t.Fatal("receipt did not bind the verified manifest")
		}
		b, err := os.ReadFile(filepath.Join(installed.Directory, a.Path))
		if err != nil || int64(len(b)) != a.Length || Digest(b) != a.Component.ArtifactSHA256 {
			t.Fatal("installed bytes do not match receipt", err)
		}
		info, err := os.Stat(filepath.Join(installed.Directory, a.Path))
		if err != nil || info.Mode().Perm() != 0500 {
			t.Fatal("executable is not private and read-only", err)
		}
	}
	if receipt.Artifacts[0].Component.Name != "cli" || receipt.Artifacts[1].Component.Name != "daemon" {
		t.Fatal("network to daemon identity mapping changed")
	}
	before, _ := s.Status()
	if _, err := s.Install(context.Background(), req); err == nil {
		t.Fatal("existing installation overwritten")
	}
	after, _ := s.Status()
	if before != after {
		t.Fatal("installation changed the accepted release state")
	}
}

func TestInstallIncludesDependenciesAndSelectsPlatform(t *testing.T) {
	f := installationFixture(t)
	f.p.Components = append(f.p.Components, ComponentRule{Component: "library", Repository: "example/library", Network: false})
	f.m.Sources = append(f.m.Sources, Source{"library", "example/library", strings.Repeat("c", 40)})
	sort.Slice(f.p.Components, func(i, j int) bool { return f.p.Components[i].Component < f.p.Components[j].Component })
	sort.Slice(f.m.Sources, func(i, j int) bool { return f.m.Sources[i].Component < f.m.Sources[j].Component })
	for _, item := range []struct{ name, component, platform string }{{"library.zip", "library", "source"}, {"upside-linux-arm64", "cli", "linux-arm64"}} {
		b := []byte("approved inert fixture " + item.name)
		f.files[item.name] = b
		f.m.Artifacts = append(f.m.Artifacts, Artifact{item.name, item.component, item.platform, int64(len(b)), Digest(b)})
	}
	sort.Slice(f.m.Artifacts, func(i, j int) bool { return f.m.Artifacts[i].Name < f.m.Artifacts[j].Name })
	f.m.PolicySHA256 = Digest(canonical(t, f.p))
	f.resign(t)
	r := newTUF(t, f)
	s, _, _ := newStoreFixture(t, f, r)
	if err := updateFixture(t, s, f, r, nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.Install(context.Background(), installRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(got.ReceiptPath)
	if err != nil {
		t.Fatal(err)
	}
	i, err := status.ParseInstallation(b, got.ReceiptSHA256)
	if err != nil || len(i.Artifacts) != 3 || i.Artifacts[2].Component.Name != "library" {
		t.Fatal("dependency omitted", err)
	}
	info, err := os.Stat(filepath.Join(got.Directory, i.Artifacts[2].Path))
	if err != nil || info.Mode().Perm() != 0400 {
		t.Fatal("dependency should be non-executable and read-only", err)
	}
	if _, err := os.Stat(filepath.Join(got.Directory, "files/upside-linux-arm64")); !os.IsNotExist(err) {
		t.Fatal("wrong platform installed", err)
	}
}

func TestInstallConcurrentDestination(t *testing.T) {
	f := installationFixture(t)
	r := newTUF(t, f)
	s, _, _ := newStoreFixture(t, f, r)
	if err := updateFixture(t, s, f, r, nil); err != nil {
		t.Fatal(err)
	}
	req := installRequest(t)
	results := make(chan error, 2)
	for n := 0; n < 2; n++ {
		go func() { _, err := s.Install(context.Background(), req); results <- err }()
	}
	successes := 0
	for n := 0; n < 2; n++ {
		if <-results == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly one installation, got %d", successes)
	}
}

func TestInstallRejectsInvalidSourceAndDestination(t *testing.T) {
	for _, scenario := range []string{"uninitialized", "closed", "uncertain state", "changed source", "symlink source", "missing source", "extra source", "wrong platform", "source platform", "invalid deployment", "relative destination", "unclean destination", "existing destination", "symlink destination", "symlink parent", "public parent", "expired release", "expired metadata", "clock rollback", "canceled"} {
		t.Run(scenario, func(t *testing.T) {
			f := installationFixture(t)
			r := newTUF(t, f)
			s, path, _ := newStoreFixture(t, f, r)
			if scenario != "uninitialized" {
				if err := updateFixture(t, s, f, r, nil); err != nil {
					t.Fatal(err)
				}
			}
			req := installRequest(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			active := filepath.Join(path, "releases", s.state.ManifestSHA256)
			source := filepath.Join(active, f.m.Artifacts[0].Name)
			switch scenario {
			case "closed":
				s.Close()
			case "uncertain state":
				s.poisoned = true
			case "changed source", "symlink source", "missing source":
				if err := os.Remove(source); err != nil {
					t.Fatal(err)
				}
				if scenario == "changed source" {
					if err := os.WriteFile(source, []byte("altered"), 0400); err != nil {
						t.Fatal(err)
					}
				}
				if scenario == "symlink source" {
					if err := os.Symlink(filepath.Join(active, f.m.Artifacts[1].Name), source); err != nil {
						t.Fatal(err)
					}
				}
			case "extra source":
				if err := os.WriteFile(filepath.Join(active, "extra"), []byte("extra"), 0400); err != nil {
					t.Fatal(err)
				}
			case "wrong platform":
				req.Platform = "linux-arm64"
			case "source platform":
				req.Platform = "source"
			case "invalid deployment":
				req.Deployment = "../../other"
			case "relative destination":
				req.Destination = "relative"
			case "unclean destination":
				req.Destination += "/../other"
			case "existing destination":
				if err := os.Mkdir(req.Destination, 0700); err != nil {
					t.Fatal(err)
				}
			case "symlink destination":
				if err := os.Symlink(t.TempDir(), req.Destination); err != nil {
					t.Fatal(err)
				}
			case "symlink parent":
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(filepath.Dir(req.Destination), link); err != nil {
					t.Fatal(err)
				}
				req.Destination = filepath.Join(link, "installed")
			case "public parent":
				if err := os.Chmod(filepath.Dir(req.Destination), 0755); err != nil {
					t.Fatal(err)
				}
			case "expired release":
				s.clock = func() time.Time { return time.Now().Add(2 * time.Hour) }
			case "expired metadata":
				// Stored TUF data is trusted local state; exercise its expiry guard.
				for idx, meta := range s.state.Metadata {
					if meta.Name == "timestamp.json" {
						s.state.Metadata[idx].Bytes = []byte(`{"signed":{"_type":"timestamp","version":1,"expires":"2000-01-01T00:00:00Z"}}`)
					}
				}
			case "clock rollback":
				s.clock = func() time.Time { return time.Now().Add(-time.Hour) }
			case "canceled":
				cancel()
			}
			if got, err := s.Install(ctx, req); err == nil || got != (InstalledRelease{}) {
				t.Fatalf("unsafe installation accepted: %+v %v", got, err)
			}
			if _, err := os.Stat(filepath.Join(req.Destination, "installation.json")); !os.IsNotExist(err) {
				t.Fatal("failed install published a receipt", err)
			}
		})
	}
}

func TestInstallDoesNotCompleteAfterInterruptedCopy(t *testing.T) {
	for _, scenario := range []string{"changed destination", "expired during copy", "canceled during copy"} {
		t.Run(scenario, func(t *testing.T) {
			f := installationFixture(t)
			r := newTUF(t, f)
			s, _, _ := newStoreFixture(t, f, r)
			if err := updateFixture(t, s, f, r, nil); err != nil {
				t.Fatal(err)
			}
			req := installRequest(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s.afterStep = func(step string) {
				if step != "installation-files-saved" {
					return
				}
				switch scenario {
				case "changed destination":
					p := filepath.Join(req.Destination, "files", f.m.Artifacts[0].Name)
					if err := os.Remove(p); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(p, []byte("substituted"), 0400); err != nil {
						t.Fatal(err)
					}
				case "expired during copy":
					s.clock = func() time.Time { return time.Now().Add(2 * time.Hour) }
				case "canceled during copy":
					cancel()
				}
			}
			if _, err := s.Install(ctx, req); err == nil {
				t.Fatal("interrupted installation completed")
			}
			if _, err := os.Stat(filepath.Join(req.Destination, "installation.json")); !os.IsNotExist(err) {
				t.Fatal("published receipt after interruption", err)
			}
			if _, err := s.Status(); err != nil {
				t.Fatal("installation failure damaged verified store", err)
			}
		})
	}
}

func TestInstallationPlanRejectsIncompleteOrAmbiguousBundle(t *testing.T) {
	for _, scenario := range []string{"missing daemon", "duplicate cli", "daemon alias collision", "source executable", "dependency missing platform"} {
		t.Run(scenario, func(t *testing.T) {
			f := installationFixture(t)
			switch scenario {
			case "missing daemon":
				f.m.Artifacts = f.m.Artifacts[:1]
			case "duplicate cli":
				a := f.m.Artifacts[0]
				a.Name = "upside-extra"
				f.m.Artifacts = append(f.m.Artifacts, a)
			case "daemon alias collision":
				a := f.m.Artifacts[1]
				a.Name = "daemon-extra"
				a.Component = "daemon"
				f.m.Artifacts = append(f.m.Artifacts, a)
			case "source executable":
				f.m.Artifacts[0].Platform = "source"
			case "dependency missing platform":
				f.m.Sources = append(f.m.Sources, Source{"other", "example/other", strings.Repeat("c", 40)})
			}
			if _, _, err := installationPlan(f.m, Digest(canonical(t, f.m)), installRequest(t)); err == nil {
				t.Fatal("ambiguous bundle accepted")
			}
		})
	}
}

func TestInstallationPlanSeparatesComponentReceipt(t *testing.T) {
	f := installationFixture(t)
	f.m.Action = "component-release"
	f.m.Sources = f.m.Sources[:1]
	f.m.Artifacts = f.m.Artifacts[:1]
	i, selected, err := installationPlan(f.m, Digest(canonical(t, f.m)), installRequest(t))
	if err != nil || i.Schema != status.ArtifactInstallationSchema || len(selected) != 1 {
		t.Fatal("component plan", err)
	}
	if err = i.ValidateArtifacts(); err != nil {
		t.Fatal(err)
	}
	raw, _ := status.Canonical(i)
	if _, err = status.ParseInstallation(raw, status.Digest(raw)); err == nil {
		t.Fatal("component receipt accepted for combined runtime")
	}
}

func TestInstallGovernedProofFreshness(t *testing.T) {
	for _, stale := range []bool{false, true} {
		t.Run(map[bool]string{false: "fresh", true: "stale"}[stale], func(t *testing.T) {
			f := installationFixture(t)
			f.m.Channel = "main"
			f.resign(t)
			r := newTUF(t, f)
			s, _, _ := newStoreFixture(t, f, r)
			now := time.Now().UTC()
			g := storeGovernance(t, s, f)
			g.next.Time = now.Format(time.RFC3339Nano)
			if err := updateFixture(t, s, f, r, g); err != nil {
				t.Fatal(err)
			}
			if stale {
				s.clock = func() time.Time { return now.Add(31 * time.Second) }
			}
			g.trust = s.bootstrap.trust(s.state.Checkpoint)
			req := installRequest(t)
			req.Governance = g
			_, err := s.Install(context.Background(), req)
			if stale && err == nil || !stale && err != nil {
				t.Fatal("governed install freshness", err)
			}
		})
	}
}

// Test-only adapter used to exercise installer state/ordering. Actual signed
// proposal, admission, witness and cancellation checks run in the localnet.
type installationVerifierFunc func(context.Context, GovernanceRequest, ChainTrust, time.Time) (Checkpoint, error)

func (v installationVerifierFunc) VerifyCheckpoint(ctx context.Context, req GovernanceRequest, tr ChainTrust, now time.Time) (Checkpoint, error) {
	return v(ctx, req, tr, now)
}

func governedInstallation(t *testing.T, channel string, gate bool, configure ...func(*fixture)) (*Store, string, string, *fixture) {
	t.Helper()
	f := installationFixture(t)
	f.m.Channel, f.p.TestnetGovernance = channel, gate
	for _, change := range configure {
		change(f)
	}
	f.m.PolicySHA256 = Digest(canonical(t, f.p))
	f.resign(t)
	r := newTUF(t, f)
	s, path, pin := newStoreFixture(t, f, r)
	if err := updateFixture(t, s, f, r, storeGovernance(t, s, f)); err != nil {
		t.Fatal(err)
	}
	return s, path, pin, f
}

func TestInstallRequiresRegistryForBothPublicChannels(t *testing.T) {
	for _, tc := range []struct {
		channel        string
		gate, governed bool
	}{{"main", false, true}, {"testnet", true, true}, {"testnet", false, true}, {"dev", false, false}} {
		t.Run(tc.channel+map[bool]string{true: "-on", false: "-off"}[tc.gate], func(t *testing.T) {
			s, _, _, _ := governedInstallation(t, tc.channel, tc.gate)
			req := installRequest(t)
			_, err := s.Install(context.Background(), req)
			if tc.governed {
				if err == nil || !strings.Contains(err.Error(), "authenticated checkpoint verifier required") {
					t.Fatalf("missing verifier: %v", err)
				}
				if _, err := os.Stat(req.Destination); !os.IsNotExist(err) {
					t.Fatal("created destination before authorization", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestInstallRefreshesOldObservationAndPersistsCheckpoint(t *testing.T) {
	s, path, pin, f := governedInstallation(t, "main", false)
	before, _ := s.Status()
	at, _ := parseUTC(before.Checkpoint.Time)
	clock := at.Add(31 * time.Second) // old evidence is stale; retained trust is valid.
	s.clock = func() time.Time { return clock }
	calls := 0
	last := before.Checkpoint
	req := installRequest(t)
	req.Governance = installationVerifierFunc(func(_ context.Context, got GovernanceRequest, tr ChainTrust, now time.Time) (Checkpoint, error) {
		calls++
		if got != f.governance(t).expected || tr != s.bootstrap.trust(last) {
			t.Fatal("installer changed scope or lost retained checkpoint")
		}
		last = Checkpoint{last.Height + 1, Digest([]byte(now.String())), now.Format(time.RFC3339Nano)}
		clock = clock.Add(time.Second)
		return last, nil
	})
	if _, err := s.Install(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("want two fresh checks, got %d", calls)
	}
	after, _ := s.Status()
	if after.Checkpoint != last || after.Sequence != before.Sequence || after.ManifestSHA256 != before.ManifestSHA256 || after.Directory != before.Directory {
		t.Fatal("wrong persisted installation state")
	}
	s.Close()
	s, err := OpenStore(path, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	reopened, err := s.Status()
	if err != nil || reopened != after {
		t.Fatal("installation trust not retained on reopen", err)
	}
}

func TestInstallRechecksBeforeReceiptAndRetainsFirstCheckpoint(t *testing.T) {
	for _, scenario := range []string{"canceled plan", "quarantined monitor", "unavailable witness", "checkpoint rollback", "checkpoint conflict"} {
		t.Run(scenario, func(t *testing.T) {
			s, path, pin, f := governedInstallation(t, "main", false)
			before, _ := s.Status()
			at, _ := parseUTC(before.Checkpoint.Time)
			clock := at.Add(time.Second)
			s.clock = func() time.Time { return clock }
			first := Checkpoint{before.Checkpoint.Height + 1, Digest([]byte("install observation")), clock.Format(time.RFC3339Nano)}
			calls := 0
			req := installRequest(t)
			req.Governance = installationVerifierFunc(func(_ context.Context, got GovernanceRequest, tr ChainTrust, _ time.Time) (Checkpoint, error) {
				calls++
				if got != f.governance(t).expected {
					t.Fatal("wrong stored release request")
				}
				if calls == 1 {
					return first, nil
				}
				if tr != s.bootstrap.trust(first) {
					t.Fatal("second check lost first checkpoint")
				}
				if _, err := os.Stat(filepath.Join(req.Destination, "receipt-pending.json")); err != nil {
					t.Fatal("final check ran before staging", err)
				}
				switch scenario {
				case "checkpoint rollback":
					return before.Checkpoint, nil
				case "checkpoint conflict":
					bad := first
					bad.Hash = Digest([]byte("fork"))
					return bad, nil
				default:
					return Checkpoint{}, fmt.Errorf("%s", scenario)
				}
			})
			want := scenario
			if scenario == "checkpoint rollback" || scenario == "checkpoint conflict" {
				want = "checkpoint rollback or conflict"
			}
			if _, err := s.Install(context.Background(), req); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("final authorization: want %q, got %v", want, err)
			}
			if calls != 2 {
				t.Fatalf("final verifier was not called: %d", calls)
			}
			if _, err := os.Stat(filepath.Join(req.Destination, "installation.json")); !os.IsNotExist(err) {
				t.Fatal("published failed installation receipt", err)
			}
			after, _ := s.Status()
			if after.Checkpoint != first || after.Sequence != before.Sequence || after.ManifestSHA256 != before.ManifestSHA256 {
				t.Fatal("failure lost accepted trust or changed release")
			}
			s.Close()
			s, err := OpenStore(path, pin)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			got, err := s.Status()
			if err != nil || got != after {
				t.Fatal("failed installation not recoverable", err)
			}
		})
	}
}

func TestInstallRejectsInvalidOrExpiredRefresh(t *testing.T) {
	for _, scenario := range []string{"canceled", "quarantined", "expired anchor", "stale proof", "future proof", "proof expires during collection", "anchor expires during collection", "clock rollback during collection", "manifest expires during collection", "canceled during collection", "persistence failure", "proof expires during persistence"} {
		t.Run(scenario, func(t *testing.T) {
			s, _, _, _ := governedInstallation(t, "main", false, func(f *fixture) {
				if scenario == "manifest expires during collection" {
					f.m.Expires = time.Now().UTC().Add(15 * time.Second).Format(time.RFC3339)
				}
			})
			before, _ := s.Status()
			at, _ := parseUTC(before.Checkpoint.Time)
			clock := at.Add(10 * time.Second)
			s.clock = func() time.Time { return clock }
			if scenario == "expired anchor" {
				clock = at.Add(time.Duration(s.bootstrap.TrustPeriodSeconds) * time.Second)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			req := installRequest(t)
			req.Governance = installationVerifierFunc(func(_ context.Context, _ GovernanceRequest, tr ChainTrust, now time.Time) (Checkpoint, error) {
				calls++
				c := Checkpoint{tr.Checkpoint.Height + 1, Digest([]byte("fresh observation")), now.Format(time.RFC3339Nano)}
				switch scenario {
				case "canceled", "quarantined":
					return Checkpoint{}, fmt.Errorf("%s", scenario)
				case "stale proof":
					return tr.Checkpoint, nil
				case "future proof":
					c.Time = now.Add(time.Minute).Format(time.RFC3339Nano)
				case "proof expires during collection":
					clock = now.Add(31 * time.Second)
				case "anchor expires during collection":
					clock = at.Add(time.Duration(s.bootstrap.TrustPeriodSeconds) * time.Second)
				case "clock rollback during collection":
					clock = now.Add(-time.Second)
				case "manifest expires during collection":
					clock = now.Add(10 * time.Second)
				case "canceled during collection":
					cancel()
				case "persistence failure":
					if err := s.root.Rename("state.json", "saved-state.json"); err != nil {
						t.Fatal(err)
					}
					if err := s.root.Mkdir("state.json", 0700); err != nil {
						t.Fatal(err)
					}
				}
				return c, nil
			})
			if scenario == "stale proof" {
				clock = at.Add(31 * time.Second)
			}
			if scenario == "proof expires during persistence" {
				s.afterStep = func(step string) {
					if step == "installation-authorization-saved" {
						clock = clock.Add(31 * time.Second)
					}
				}
			}
			want := map[string]string{
				"canceled":                           "installation governance: canceled",
				"quarantined":                        "installation governance: quarantined",
				"expired anchor":                     "trusted checkpoint expired",
				"stale proof":                        "governance checkpoint stale or in the future",
				"future proof":                       "governance checkpoint stale or in the future",
				"proof expires during collection":    "release authorization too old",
				"anchor expires during collection":   "trusted checkpoint expired",
				"clock rollback during collection":   "clock moved backwards during installation authorization",
				"manifest expires during collection": "release expired before installation",
				"canceled during collection":         "context canceled",
				"persistence failure":                "rename",
				"proof expires during persistence":   "release authorization too old",
			}[scenario]
			if _, err := s.Install(ctx, req); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("want %q, got %v", want, err)
			}
			if _, err := os.Stat(req.Destination); !os.IsNotExist(err) {
				t.Fatal("first check failed after writing destination", err)
			}
			if scenario == "expired anchor" && calls != 0 {
				t.Fatal("expired trust reached verifier")
			}
			if scenario == "persistence failure" && !s.poisoned {
				t.Fatal("uncertain state remained usable")
			}
		})
	}
}
