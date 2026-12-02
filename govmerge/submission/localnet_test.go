package submission

// This opt-in integration uses three real disposable validators and the actual
// govmerge commands. Fixture maintainers/builders are one test administrator;
// the artifact bytes are never installed and are not production-ready binaries.
import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
)

func TestCaptureDurableSubmissionLocalnet(t *testing.T) {
	expiryMode := os.Getenv("SUBMISSION_EXPIRY_MODE") == "1"
	recoveryMode := os.Getenv("SUBMISSION_RECOVERY_MODE") == "1"
	journalMode := os.Getenv("SUBMISSION_JOURNAL_MODE") == "1"
	providerMode := os.Getenv("SUBMISSION_PROVIDER_MODE") == "1"
	candidateMode := os.Getenv("SUBMISSION_CANDIDATE_MODE") == "1"
	if providerMode && os.Getenv("SUBMISSION_SERVICE_MODE") != "1" {
		t.Fatal("provider conversion requires the service rehearsal")
	}
	if journalMode && (!expiryMode || recoveryMode) {
		t.Fatal("journal rehearsal requires expiration mode without sealed recovery mode")
	}
	if recoveryMode && !expiryMode {
		t.Fatal("recovery rehearsal requires expiration mode")
	}
	out, node, relay := os.Getenv("SUBMISSION_CAPTURE_DIR"), os.Getenv("SUBMISSION_NODE_BINARY"), os.Getenv("SUBMISSION_RELAY_BINARY")
	if out == "" || node == "" || relay == "" {
		t.Skip("set SUBMISSION_CAPTURE_DIR, SUBMISSION_NODE_BINARY and SUBMISSION_RELAY_BINARY for isolated localnet")
	}
	captureScript := os.Getenv("SUBMISSION_CAPTURE_SCRIPT")
	if !filepath.IsAbs(captureScript) {
		t.Fatal("set SUBMISSION_CAPTURE_SCRIPT to the absolute path of the network localnet capture.py")
	}
	for _, path := range []string{out, node, relay} {
		if !filepath.IsAbs(path) {
			t.Fatal("absolute localnet paths required")
		}
	}
	if err := os.Mkdir(out, 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	control := filepath.Join(out, "control")
	if err := os.Mkdir(control, 0700); err != nil {
		t.Fatal(err)
	}
	f := newOutboxFixture(t)
	p := f.profile
	policy := fixtureDecode[rv.Policy](t, p.Policy)
	policy.Components = append(policy.Components, rv.ComponentRule{Component: "network", Repository: "example/network", Network: true})
	p.Policy = canonical(t, policy)
	p.Bootstrap = canonical(t, rp.Bootstrap{Schema: rp.BootstrapSchema, Deployment: "localnet", ChainID: policy.ChainID, Channel: "main", Policy: p.Policy})
	save := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path+".pending", b, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".pending", path); err != nil {
			t.Fatal(err)
		}
	}
	scenario := filepath.Join(out, "scenario.json")
	save(scenario, canonical(t, map[string]any{"bootstrap": p.Bootstrap, "cases": []any{}}))
	python := exec.CommandContext(ctx, "python3", captureScript, "--binary", node, "--output", out, "--manifest", rv.Digest(f.request.Manifest), "--release-policy-scenario", scenario, "--submission-control", control)
	if expiryMode {
		python.Args = append(python.Args, "--submission-expiry")
	}
	captureLog, err := os.Create(filepath.Join(out, "capture.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer captureLog.Close()
	python.Stdout = captureLog
	python.Stderr = captureLog
	python.Cancel = func() error { return python.Process.Signal(os.Interrupt) }
	python.WaitDelay = 20 * time.Second
	if err = python.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- python.Wait(); close(done) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(25 * time.Second):
		}
	}()
	waitFile := func(name string) []byte {
		t.Helper()
		for {
			b, e := os.ReadFile(filepath.Join(control, name))
			if e == nil {
				return b
			}
			select {
			case err := <-done:
				t.Fatalf("localnet stopped: %v; see %s", err, filepath.Join(out, "capture.log"))
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	type readyInfo struct {
		Wallet    string `json:"wallet"`
		PublicKey struct {
			Type string `json:"@type"`
			Key  []byte `json:"key"`
		} `json:"public_key"`
		AccountNumber string   `json:"account_number"`
		Sequence      string   `json:"sequence"`
		RPC           []string `json:"rpc"`
		GovAuthority  string   `json:"gov_authority"`
		Height        uint64   `json:"height"`
	}
	initialName := "component-release"
	if expiryMode {
		initialName = "expired-component-release"
	}
	initial := fixtureDecode[readyInfo](t, waitFile("ready-"+initialName+".json"))
	p.Wallet = initial.Wallet
	p.PublicKey = initial.PublicKey.Key
	p.AccountNumber, err = strconv.ParseUint(initial.AccountNumber, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if initial.PublicKey.Type != ethKeyType {
		t.Fatalf("unsupported real SDK public key type %s", initial.PublicKey.Type)
	}
	anchorRaw, err := os.ReadFile(filepath.Join(out, "anchor.json"))
	if err != nil {
		t.Fatal(err)
	}
	var anchor struct {
		Commit json.RawMessage `json:"commit"`
	}
	if err = json.Unmarshal(anchorRaw, &anchor); err != nil {
		t.Fatal(err)
	}
	var block rpc.ResultCommit
	if err = cmtjson.Unmarshal(anchor.Commit, &block); err != nil {
		t.Fatal(err)
	}
	p.Checkpoint = cp.Checkpoint{Height: 2, Hash: hex.EncodeToString(block.Commit.BlockID.Hash), Time: block.Header.Time.UTC()}
	upstream, err := url.Parse(initial.RPC[0])
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	proxy.Transport = transport
	defer transport.CloseIdleConnections()
	proxy.ErrorLog = log.New(io.Discard, "", 0)
	type broadcastKey struct{}
	var broadcasts atomic.Int32
	proxy.ModifyResponse = func(r *http.Response) error {
		if r.Request.Context().Value(broadcastKey{}) == true {
			r.Body.Close()
			return fmt.Errorf("test: upstream response deliberately lost after acceptance")
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(w, "test: response lost", http.StatusBadGateway)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			b, e := io.ReadAll(io.LimitReader(r.Body, MaxDocument+1))
			r.Body.Close()
			if e != nil || len(b) > MaxDocument {
				http.Error(w, "request size", 400)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(b))
			var req struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal(b, &req)
			if req.Method == "broadcast_tx_sync" {
				count := broadcasts.Add(1)
				if expiryMode && count == 1 {
					http.Error(w, "test: dropped before reaching chain", 502)
					return
				}
				r = r.WithContext(context.WithValue(r.Context(), broadcastKey{}, true))
			}
		}
		proxy.ServeHTTP(w, r)
	}))
	defer server.Close()
	p.RPC = append([]string{server.URL}, initial.RPC[1:]...)
	p.MaxFee = "2000000000000000"
	p.MaxGas = 2000000
	p.MaxTimeoutBlocks = 1000
	p.MaxDeposit = "2000000"
	p.Bounds.MaxAge = 5 * time.Minute
	if os.Getenv("SUBMISSION_CI_MODE") == "1" {
		p.Checks = []Check{{Name: "fixture-artifact-input-integrity", Version: "1"}}
	}
	if journalMode {
		sequence, err := strconv.ParseUint(initial.Sequence, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		p.Journal = &JournalEnrollment{ID: rv.Digest([]byte("disposable localnet recovery journal enrollment")), InitialSequence: sequence}
	}
	profileRaw := canonical(t, p)
	profileFile := filepath.Join(out, "profile.json")
	save(profileFile, profileRaw)
	stateDir := filepath.Join(out, "outbox")
	workerJournal, signerJournal := filepath.Join(out, "worker-journal"), filepath.Join(out, "signer-journal")
	journalPaths := map[string]string{stateDir: workerJournal, filepath.Join(out, "signer-outbox"): signerJournal}
	command := func(op string, extra ...string) ([]byte, error) {
		t.Helper()
		args := []string{op, "--profile", profileFile, "--profile-sha256", rv.Digest(profileRaw), "--state", stateDir}
		args = append(args, extra...)
		if journalMode {
			selected := stateDir
			for i := 0; i+1 < len(extra); i++ {
				if extra[i] == "--state" {
					selected = extra[i+1]
				}
			}
			args = append(args, "--journal", journalPaths[selected])
		}
		c := exec.CommandContext(ctx, relay, args...)
		return c.CombinedOutput()
	}
	require := func(op string, args ...string) []byte {
		t.Helper()
		for attempt := 0; ; attempt++ {
			b, e := command(op, args...)
			if e == nil {
				return b
			}
			if attempt >= 20 || !bytes.Contains(b, []byte(cp.ErrProof.Error())) {
				t.Fatalf("%s: %v %s", op, e, b)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	journalCommand := func(op, journal string, extra ...string) ([]byte, error) {
		t.Helper()
		args := []string{op, "--profile", profileFile, "--profile-sha256", rv.Digest(profileRaw), "--journal", journal}
		args = append(args, extra...)
		return exec.CommandContext(ctx, relay, args...).CombinedOutput()
	}
	journalRequire := func(op, journal string, extra ...string) []byte {
		t.Helper()
		b, err := journalCommand(op, journal, extra...)
		if err != nil {
			t.Fatalf("%s: %v %s", op, err, b)
		}
		return b
	}
	if journalMode {
		save(filepath.Join(out, "initialize.json"), journalRequire("submit-journal-init", workerJournal, "--state", stateDir, "--role", "worker"))
	} else {
		save(filepath.Join(out, "initialize.json"), require("submit-init"))
	}
	serviceMode := os.Getenv("SUBMISSION_SERVICE_MODE") == "1"
	if expiryMode && !serviceMode {
		t.Fatal("expiration rehearsal requires both services")
	}
	signerState := filepath.Join(out, "signer-outbox")
	exchange, device := filepath.Join(out, "exchange"), filepath.Join(out, "device")
	workerMetrics, signerMetrics := filepath.Join(out, "worker-metrics"), filepath.Join(out, "signer-metrics")
	if serviceMode {
		for _, dir := range []string{exchange, device, workerMetrics, signerMetrics} {
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
		}
		if journalMode {
			save(filepath.Join(out, "signer-initialize.json"), journalRequire("submit-journal-init", signerJournal, "--state", signerState, "--role", "signer"))
		} else {
			save(filepath.Join(out, "signer-initialize.json"), require("submit-init", "--state", signerState))
		}
	}
	if os.Getenv("SUBMISSION_PROFILE_REVIEW_MODE") == "1" {
		if !journalMode || !serviceMode {
			t.Fatal("profile review requires journaled services")
		}
		info := fixtureDecode[readyInfo](t, waitFile("replacement-account.json"))
		next := fixtureDecode[Profile](t, profileRaw)
		next.Wallet, next.PublicKey = info.Wallet, info.PublicKey.Key
		next.AccountNumber, err = strconv.ParseUint(info.AccountNumber, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		next.Journal.InitialSequence, err = strconv.ParseUint(info.Sequence, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		raw := canonical(t, next)
		dest := filepath.Join(out, "proposed-wallet-profile.json")
		save(dest, raw)
		for role, state := range map[string]string{"worker": stateDir, "signer": signerState} {
			result := require("submit-review-profile", "--state", state, "--next-profile", dest, "--next-profile-sha256", rv.Digest(raw))
			report := fixtureDecode[ProfileChangeReview](t, result)
			if report.Role != role || report.NextProfile != rv.Digest(raw) || report.NextWallet != info.Wallet || report.CurrentWallet != initial.Wallet || report.NextWallet == report.CurrentWallet || report.NextSequence != next.Journal.InitialSequence || broadcasts.Load() != 0 {
				t.Fatal("wallet review differs from selected accounts or caused broadcast", report)
			}
			save(filepath.Join(out, "wallet-review-"+role+".json"), result)
		}
	}
	loseAndRecover := func(stage, role, oldPath string) string {
		t.Helper()
		label := stage + "-" + role
		authority := journalPaths[oldPath]
		before := fixtureDecode[State](t, require("submit-status", "--state", oldPath))
		// Preserve the unavailable disk image as test evidence; recovery does not read it.
		lost := oldPath + "-lost"
		if err := os.Rename(oldPath, lost); err != nil {
			t.Fatal(err)
		}
		journalPaths[lost] = authority
		if _, err := command("submit-status", "--state", oldPath); err == nil {
			t.Fatal("missing outbox silently initialized")
		}
		headRaw := journalRequire("submit-journal-status", authority)
		head := fixtureDecode[JournalHead](t, headRaw)
		save(filepath.Join(out, label+"-journal-before.json"), headRaw)
		newPath := filepath.Join(out, label+"-recovered")
		journalPaths[newPath] = authority
		if _, err := journalCommand("submit-journal-recover", authority, "--state", newPath, "--journal-sha256", strings.Repeat("0", 64)); err == nil {
			t.Fatal("wrong journal pin accepted")
		}
		save(filepath.Join(out, label+"-recovered.json"), journalRequire("submit-journal-recover", authority, "--state", newPath, "--journal-sha256", head.SHA256))
		journalRequire("submit-journal-recover", authority, "--state", newPath, "--journal-sha256", head.SHA256)
		stale, err := command("submit-status", "--state", lost)
		if err == nil || !bytes.Contains(stale, []byte("stale or fenced")) {
			t.Fatal("stale instance accepted", err, string(stale))
		}
		save(filepath.Join(out, label+"-stale-rejection.txt"), stale)
		after := fixtureDecode[State](t, require("submit-status", "--state", newPath))
		if after.Journal.Epoch != before.Journal.Epoch+1 || after.Recovery.Phase != "restored" || !bytes.Equal(canonical(t, before.Pending), canonical(t, after.Pending)) || !bytes.Equal(canonical(t, before.History), canonical(t, after.History)) {
			t.Fatal("journal recovery lost retained work")
		}
		if after.Pending != nil {
			if _, err := command("submit-activate", "--state", newPath, "--state-sha256", rv.Digest(canonical(t, after))); err == nil {
				t.Fatal("journal recovery activated pending request")
			}
		}
		return newPath
	}
	migrate := func(stage, role, oldPath string) string {
		t.Helper()
		label := stage + "-" + role
		before := fixtureDecode[State](t, require("submit-status", "--state", oldPath))
		status := fixtureDecode[struct {
			StateSHA256 string `json:"state_sha256"`
		}](t, require("submit-recovery-status", "--state", oldPath))
		backupPath := filepath.Join(out, label+"-sealed-backup.json")
		sealed := require("submit-seal", "--state", oldPath, "--state-sha256", status.StateSHA256, "--output", backupPath)
		save(filepath.Join(out, label+"-seal.json"), sealed)
		if !bytes.Equal(sealed, require("submit-seal", "--state", oldPath, "--state-sha256", status.StateSHA256, "--output", backupPath)) {
			t.Fatal("seal response changed")
		}
		backup, err := os.ReadFile(backupPath)
		if err != nil {
			t.Fatal(err)
		}
		receipt := fixtureDecode[struct {
			BackupSHA256 string `json:"backup_sha256"`
		}](t, sealed)
		if receipt.BackupSHA256 != rv.Digest(backup) {
			t.Fatal("exported backup differs from seal receipt")
		}
		newPath := filepath.Join(out, label+"-restored")
		if _, err := command("submit-restore", "--state", newPath, "--backup", backupPath, "--backup-sha256", strings.Repeat("0", 64)); err == nil {
			t.Fatal("accepted wrong backup pin")
		}
		save(filepath.Join(out, label+"-restore.json"), require("submit-restore", "--state", newPath, "--backup", backupPath, "--backup-sha256", receipt.BackupSHA256))
		require("submit-restore", "--state", newPath, "--backup", backupPath, "--backup-sha256", receipt.BackupSHA256)
		after := fixtureDecode[State](t, require("submit-status", "--state", newPath))
		if after.Recovery == nil || after.Recovery.Phase != "restored" || !bytes.Equal(canonical(t, before.Pending), canonical(t, after.Pending)) || !bytes.Equal(canonical(t, before.History), canonical(t, after.History)) {
			t.Fatal("restoration lost state")
		}
		if _, err := command("submit-activate", "--state", oldPath, "--state-sha256", status.StateSHA256); err == nil {
			t.Fatal("reactivated sealed source")
		}
		if after.Pending != nil {
			if _, err := command("submit-activate", "--state", newPath, "--state-sha256", rv.Digest(canonical(t, after))); err == nil {
				t.Fatal("activated pending restored state")
			}
		}
		return newPath
	}
	activate := func(stage, role, dir string) {
		t.Helper()
		status := fixtureDecode[struct {
			StateSHA256 string `json:"state_sha256"`
		}](t, require("submit-recovery-status", "--state", dir))
		activated := require("submit-activate", "--state", dir, "--state-sha256", status.StateSHA256)
		save(filepath.Join(out, stage+"-"+role+"-activation.json"), activated)
		if !bytes.Equal(activated, require("submit-activate", "--state", dir, "--state-sha256", status.StateSHA256)) {
			t.Fatal("activation receipt changed")
		}
		state := fixtureDecode[State](t, require("submit-status", "--state", dir))
		if state.Recovery == nil || state.Recovery.Phase != "active" || state.Pending != nil {
			t.Fatal("activation did not finish")
		}
	}
	runServices := func(action, requestFile, artifactDir string, requestRaw []byte) []byte {
		t.Helper()
		jobCtx, stop := context.WithCancel(ctx)
		defer stop()
		pin := rv.Digest(requestRaw)
		transportMode := os.Getenv("SUBMISSION_TRANSPORT_MODE") == "1"
		workerBox, signerBox, signerDevice, providerDevice := exchange, exchange, device, device
		serviceStatus, courierStatus, transportSignerArtifacts := "", "", ""
		if transportMode {
			transportRoot := filepath.Join(out, action+"-transport")
			if e := os.Mkdir(transportRoot, 0700); e != nil {
				t.Fatal(e)
			}
			makeDir := func(name string) string {
				path := filepath.Join(transportRoot, name)
				if e := os.Mkdir(path, 0700); e != nil {
					t.Fatal(e)
				}
				return path
			}
			workerBox = makeDir("worker-mailbox")
			signerBox = makeDir("signer-mailbox")
			signerDevice = makeDir("signer-device")
			providerDevice = makeDir("provider-device")
			workerJobs, signerJobs := makeDir("worker-jobs"), makeDir("signer-jobs")
			courierStatus = makeDir("courier-status")
			serviceStatus = makeDir("service-status")
			config := struct {
				Schema          string `json:"schema"`
				ProfileSHA256   string `json:"profile_sha256"`
				RequestSHA256   string `json:"request_sha256"`
				WorkerMailbox   string `json:"worker_mailbox"`
				SignerMailbox   string `json:"signer_mailbox"`
				SignerDevice    string `json:"signer_device"`
				ProviderDevice  string `json:"provider_device"`
				WorkerJobs      string `json:"worker_jobs"`
				SignerJobs      string `json:"signer_jobs"`
				StatusDirectory string `json:"status_directory"`
			}{"upside-submission-courier/1", rv.Digest(profileRaw), pin, workerBox, signerBox, signerDevice, providerDevice, workerJobs, signerJobs, courierStatus}
			configRaw := canonical(t, config)
			configPath := filepath.Join(transportRoot, "courier.json")
			save(configPath, configRaw)
			args := []string{"submit-courier", "--config", configPath, "--config-sha256", rv.Digest(configRaw), "--profile", profileFile, "--request", requestFile, "--artifacts", artifactDir, "--interval", "1s"}
			first, e := exec.CommandContext(jobCtx, relay, append(append([]string{}, args...), "--once")...).CombinedOutput()
			if e != nil {
				t.Fatal("initial courier", e, string(first))
			}
			save(filepath.Join(transportRoot, "initial-courier.json"), first)
			log, e := os.OpenFile(filepath.Join(transportRoot, "courier.jsonl"), os.O_CREATE|os.O_WRONLY, 0600)
			if e != nil {
				t.Fatal(e)
			}
			courier := exec.CommandContext(jobCtx, relay, args...)
			courier.Stdout, courier.Stderr = log, log
			if e = courier.Start(); e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() { done <- courier.Wait(); log.Close(); close(done) }()
			t.Cleanup(func() { stop(); <-done })
			artifactDir = filepath.Join(workerJobs, pin, "artifacts")
			transportSignerArtifacts = filepath.Join(signerJobs, pin, "artifacts")
			requestFile = filepath.Join(workerJobs, pin, "request.json")
		}
		common := []string{"--profile", profileFile, "--profile-sha256", rv.Digest(profileRaw), "--mailbox", exchange, "--request-sha256", pin, "--interval", "1s"}
		start := func(role string, extra ...string) (*exec.Cmd, <-chan error) {
			t.Helper()
			args := append([]string{role}, common...)
			if journalMode {
				journal := workerJournal
				if role == "submit-signer" {
					journal = signerJournal
				}
				args = append(args, "--journal", journal)
			}
			metricsDir := workerMetrics
			if role == "submit-signer" {
				metricsDir = signerMetrics
			}
			args = append(args, "--metrics-dir", metricsDir)
			if transportMode {
				box := workerBox
				if role == "submit-signer" {
					box = signerBox
				}
				args = append(args, "--mailbox", box, "--status-dir", serviceStatus)
			}
			args = append(args, extra...)
			command := exec.CommandContext(jobCtx, relay, args...)
			logFile, err := os.OpenFile(filepath.Join(out, action+"-"+role+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
			if err != nil {
				t.Fatal(err)
			}
			command.Stdout, command.Stderr = logFile, logFile
			if err = command.Start(); err != nil {
				logFile.Close()
				t.Fatal(err)
			}
			exit := make(chan error, 1)
			go func() { exit <- command.Wait(); logFile.Close(); close(exit) }()
			t.Cleanup(func() { stop(); <-exit })
			return command, exit
		}
		worker, workerDone := start("submit-worker", "--state", stateDir, "--request", requestFile, "--artifacts", artifactDir)
		signerArtifacts := filepath.Join(out, action+"-signer-artifacts")
		if !transportMode {
			if err := os.Mkdir(signerArtifacts, 0700); err != nil {
				t.Fatal(err)
			}
			manifest := fixtureDecode[rv.Manifest](t, fixtureDecode[Request](t, requestRaw).Manifest)
			for _, a := range manifest.Artifacts {
				b, err := os.ReadFile(filepath.Join(artifactDir, a.Name))
				if err != nil {
					t.Fatal(err)
				}
				save(filepath.Join(signerArtifacts, a.Name), b)
			}
		} else {
			signerArtifacts = transportSignerArtifacts
		}
		_, signerDone := start("submit-signer", "--state", signerState, "--device", signerDevice, "--artifacts", signerArtifacts)
		var packet DeviceRequest
		for {
			b, err := os.ReadFile(filepath.Join(providerDevice, pin+".signing.json"))
			if err == nil {
				packet = fixtureDecode[DeviceRequest](t, b)
				save(filepath.Join(out, action+"-device-request.json"), b)
				break
			}
			select {
			case <-jobCtx.Done():
				t.Fatal(jobCtx.Err())
			case e := <-signerDone:
				t.Fatal("signer stopped before device request", e)
			case <-time.After(100 * time.Millisecond):
			}
		}
		r := fixtureDecode[Request](t, requestRaw)
		a := fixtureDecode[rv.Admission](t, r.Admission)
		if packet.ProfileSHA256 != rv.Digest(profileRaw) || !bytes.Equal(canonical(t, packet.Signing), canonical(t, signingRequest(p, r, a.Body, pin))) {
			t.Fatal("device request differs from independently selected transaction")
		}
		// Restart the actual worker while it is waiting for the device. The
		// protected signer continues independently with its own retained state.
		if err := worker.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		if err := <-workerDone; err == nil {
			t.Fatal("worker was not terminated")
		}
		_, workerDone = start("submit-worker", "--state", stateDir, "--request", requestFile, "--artifacts", artifactDir)
		save(filepath.Join(control, "sign-"+action+".json"), requestRaw)
		raw := waitFile("signed-" + action + ".bin")
		if providerMode {
			// Model a provider's high-S DER response using a disposable node
			// signature. This checks conversion against the real chain, not KMS.
			packetRaw := canonical(t, packet)
			response := publicProviderResponse(t, raw, true)
			report, converted, e := providerTransaction(profileRaw, rv.Digest(profileRaw), packetRaw, rv.Digest(packetRaw), "disposable-fixture-key", response)
			if e != nil {
				t.Fatal(e)
			}
			if !bytes.Equal(converted, raw) {
				t.Fatal("provider conversion changed exact transaction")
			}
			providerPath := filepath.Join(out, action+"-provider-state")
			if e = InitializeProvider(providerPath, profileRaw, rv.Digest(profileRaw), "disposable-fixture-key"); e != nil {
				t.Fatal(e)
			}
			deviceAdapter, e := OpenProvider(providerPath, profileRaw, rv.Digest(profileRaw), "disposable-fixture-key")
			if e != nil {
				t.Fatal(e)
			}
			api := &fixtureDER{response: fixtureDecode[ProviderSignature](t, response)}
			converted, e = deviceAdapter.SignPacket(jobCtx, packetRaw, rv.Digest(packetRaw), api)
			deviceAdapter.Close()
			if e != nil || !bytes.Equal(converted, raw) {
				t.Fatal("durable provider response", e)
			}
			deviceAdapter, e = OpenProvider(providerPath, profileRaw, rv.Digest(profileRaw), "disposable-fixture-key")
			if e != nil {
				t.Fatal(e)
			}
			replayed, e := deviceAdapter.SignPacket(jobCtx, packetRaw, rv.Digest(packetRaw), api)
			deviceAdapter.Close()
			if e != nil || !bytes.Equal(replayed, raw) || api.calls != 1 {
				t.Fatal("provider restart re-signed or changed bytes", e)
			}
			save(filepath.Join(out, action+"-provider-response.json"), response)
			save(filepath.Join(out, action+"-provider-check.json"), canonical(t, report))
			raw = converted
		}
		save(filepath.Join(providerDevice, pin+".txraw"), raw)
		for _, exit := range []<-chan error{workerDone, signerDone} {
			select {
			case err := <-exit:
				if err != nil {
					t.Fatal("submission service failed", err)
				}
			case <-jobCtx.Done():
				t.Fatal(jobCtx.Err())
			}
		}
		for role, dir := range map[string]string{"worker": workerMetrics, "signer": signerMetrics} {
			b, err := os.ReadFile(filepath.Join(dir, "submission-"+role+".prom"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(b, []byte("phase=\"confirmed\"")) || !bytes.Contains(b, []byte("upside_submission_active{role=\""+role+"\"} 0")) || bytes.Contains(b, []byte(pin)) {
				t.Fatal("incorrect terminal service metrics", string(b))
			}
			save(filepath.Join(out, action+"-"+role+".prom"), b)
		}

		if transportMode {
			candidateRoot := filepath.Join(out, action+"-ci")
			candidateRaw, e := os.ReadFile(filepath.Join(candidateRoot, "candidate", "candidate.json"))
			if e != nil {
				t.Fatal(e)
			}
			args := []string{"release-status", "--profile", profileFile, "--profile-sha256", rv.Digest(profileRaw), "--candidate", filepath.Join(candidateRoot, "candidate"), "--candidate-sha256", rv.Digest(candidateRaw), "--approvals", filepath.Join(candidateRoot, "collected-approvals"), "--worker-status", filepath.Join(serviceStatus, "worker.json"), "--signer-status", filepath.Join(serviceStatus, "signer.json"), "--transport-status", filepath.Join(candidateRoot, "transport-status", "release-transport.json"), "--courier-status", filepath.Join(courierStatus, "submit-courier.json")}
			status, e := exec.CommandContext(ctx, relay, append(append([]string{}, args...), "--json")...).CombinedOutput()
			if e != nil {
				t.Fatal("unified status", e, string(status))
			}
			var report struct {
				Stages []struct{ Name, State string }
			}
			if e = json.Unmarshal(status, &report); e != nil {
				t.Fatal(e)
			}
			checked := map[string]bool{}
			for _, s := range report.Stages {
				if (s.Name == "Submission worker" || s.Name == "Submission signer") && s.State == "confirmed" {
					checked[s.Name] = true
				}
				if s.Name == "Governance" && s.State == "awaiting verification" {
					checked[s.Name] = true
				}
				if s.Name == "Installation" && s.State == "unobserved" {
					checked[s.Name] = true
				}
			}
			if len(checked) != 4 {
				t.Fatal("status conflated submission, voting or installation", string(status))
			}
			save(filepath.Join(out, action+"-release-status.json"), status)
			human, e := exec.CommandContext(ctx, relay, args...).CombinedOutput()
			if e != nil {
				t.Fatal(e)
			}
			save(filepath.Join(out, action+"-release-status.txt"), human)
		}
		save(filepath.Join(out, action+"-signed.bin"), raw)
		return raw
	}
	previous := "genesis"
	actions := []string{"component-release", "software-upgrade"}
	if expiryMode {
		actions = append([]string{"expired-component-release"}, actions...)
	}
	for index, action := range actions {
		releaseAction := action
		proposalIndex := index
		if expiryMode {
			proposalIndex--
			if index == 0 {
				releaseAction = "component-release"
			}
		}
		ready := initial
		if index > 0 {
			ready = fixtureDecode[readyInfo](t, waitFile("ready-"+action+".json"))
		}
		r := f.request
		r.AccountSequence, err = strconv.ParseUint(ready.Sequence, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		r.Gas = p.MaxGas
		r.Fee = p.MaxFee
		r.Deposit = p.MaxDeposit
		r.TimeoutHeight = ready.Height + 500
		if action == "expired-component-release" {
			r.TimeoutHeight = ready.Height + 25
		}
		now := time.Now().UTC().Truncate(time.Second)
		m := fixtureDecode[rv.Manifest](t, r.Manifest)
		m.PolicySHA256 = rv.Digest(p.Policy)
		m.Sequence = uint64(index + 1)
		m.Previous = previous
		m.Action = releaseAction
		m.Expires = now.Add(time.Hour).Format(time.RFC3339Nano)
		files := map[string][]byte{}
		for n, b := range f.files {
			files[n] = b
		}
		if action == "software-upgrade" {
			m.Sources = append(m.Sources, rv.Source{Component: "network", Repository: "example/network", Commit: strings.Repeat("b", 40)})
			b := []byte("disposable manifest fixture; not an installable node")
			files["upsided-linux-arm64"] = b
			m.Artifacts = append(m.Artifacts, rv.Artifact{Name: "upsided-linux-arm64", Component: "network", Platform: "linux-arm64", Length: int64(len(b)), SHA256: rv.Digest(b)})
		}
		r.Readiness = canonical(t, Readiness{Schema: "upside-submission-readiness/1", Sources: m.Sources, Artifacts: m.Artifacts, Checks: []ReadinessCheck{{Check: p.Checks[0], CompletedAt: now.Add(-time.Second).Format(time.RFC3339Nano), Passed: true}}})
		m.ReadinessSHA256 = rv.Digest(r.Readiness)
		r.Manifest = canonical(t, m)
		sign := func(domain, id, hash string) rv.Signature {
			parts := strings.Split(id, "-")
			n, _ := strconv.Atoi(parts[1])
			seed := bytes.Repeat([]byte{byte(n)}, 32)
			if parts[0] == "builder" {
				seed[0] += 10
			}
			msg, e := rv.SigningMessage(domain, hash)
			if e != nil {
				t.Fatal(e)
			}
			return rv.Signature{Identity: id, Value: hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), msg))}
		}
		evidence := rv.Evidence{Schema: rv.Schema}
		for _, id := range []string{"maintainer-1", "maintainer-2"} {
			evidence.Maintainers = append(evidence.Maintainers, sign(rv.MaintainerDomain, id, rv.Digest(r.Manifest)))
		}
		for _, id := range []string{"builder-1", "builder-2"} {
			evidence.Builders = append(evidence.Builders, sign(rv.BuilderDomain, id, rv.Digest(r.Manifest)))
		}
		r.Evidence = canonical(t, evidence)
		a := fixtureDecode[rv.Admission](t, r.Admission)
		a.Body.ManifestSHA256 = rv.Digest(r.Manifest)
		a.Body.PolicySHA256 = m.PolicySHA256
		a.Body.Sequence = m.Sequence
		a.Body.Previous = m.Previous
		a.Body.Action = releaseAction
		a.Body.Submitter = p.Wallet
		a.Body.NotBefore = now.Format(time.RFC3339Nano)
		a.Body.Expires = m.Expires
		a.Body.Proposal.Expedited = true
		a.Body.Proposal.Metadata = rv.Schema + " " + a.Body.ManifestSHA256
		if action == "software-upgrade" {
			a.Body.Proposal.Title = "Upside software upgrade v1"
			a.Body.Proposal.Upgrade = rv.UpgradeIntent{Authority: ready.GovAuthority, Name: "durable-submission-test", Height: 100000}
		}
		a.Signatures = nil
		for _, id := range []string{"maintainer-1", "maintainer-2"} {
			a.Signatures = append(a.Signatures, sign(rv.AdmissionDomain, id, rv.Digest(canonical(t, a.Body))))
		}
		r.Admission = canonical(t, a)
		requestRaw := canonical(t, r)
		requestFile := filepath.Join(out, action+"-request.json")
		save(requestFile, requestRaw)
		artifactDir := filepath.Join(out, action+"-artifacts")
		if err = os.Mkdir(artifactDir, 0700); err != nil {
			t.Fatal(err)
		}
		for n, b := range files {
			save(filepath.Join(artifactDir, n), b)
		}
		if os.Getenv("SUBMISSION_CI_MODE") == "1" && action != "expired-component-release" {
			requestRaw, artifactDir = rehearseCICommands(t, ctx, relay, out, action, profileFile, profileRaw, requestRaw, artifactDir)
			r = fixtureDecode[Request](t, requestRaw)
			save(requestFile, requestRaw)
		} else if candidateMode && action != "expired-component-release" {
			artifactDir = rehearseCandidateCommands(t, ctx, relay, out, action, profileFile, profileRaw, requestRaw, artifactDir)
		}
		if action == "expired-component-release" {
			pin := rv.Digest(requestRaw)
			save(filepath.Join(out, action+"-prepare.json"), require("submit-prepare", "--request", requestFile, "--request-sha256", pin, "--artifacts", artifactDir))
			box, err := OpenMailbox(exchange)
			if err != nil {
				t.Fatal(err)
			}
			if err = box.PublishRequest(rv.Digest(profileRaw), requestRaw, pin); err != nil {
				t.Fatal(err)
			}
			box.Close()
			signerArgs := []string{"--once", "--state", signerState, "--request-sha256", pin, "--artifacts", artifactDir, "--mailbox", exchange, "--device", device}
			save(filepath.Join(out, action+"-signer-prepare.json"), require("submit-signer", signerArgs...))
			save(filepath.Join(control, "sign-"+action+".json"), requestRaw)
			signed := waitFile("signed-" + action + ".bin")
			signedFile := filepath.Join(out, action+"-signed.bin")
			save(signedFile, signed)
			save(filepath.Join(device, pin+".txraw"), signed)
			save(filepath.Join(out, action+"-signer-handoff.json"), require("submit-signer", signerArgs...))
			require("submit-import", "--signed", signedFile, "--artifacts", artifactDir)
			data, err := command("submit-broadcast", "--artifacts", artifactDir)
			save(filepath.Join(out, action+"-dropped.txt"), data)
			if err == nil || broadcasts.Load() != 1 {
				t.Fatal("expected one dropped submission", err)
			}
			data, err = command("submit-expire", "--request-sha256", pin)
			save(filepath.Join(out, action+"-early.txt"), data)
			if err == nil || !bytes.Contains(data, []byte("has not passed transaction timeout")) {
				t.Fatal("premature expiration", err, string(data))
			}
			if recoveryMode {
				stateDir = migrate("pending", "worker", stateDir)
				signerState = migrate("pending", "signer", signerState)
			}
			if journalMode {
				stateDir = loseAndRecover("pending", "worker", stateDir)
				signerState = loseAndRecover("pending", "signer", signerState)
			}
			source, err := cp.NewSource(initial.RPC[0])
			if err != nil {
				t.Fatal(err)
			}
			for {
				h, e := source.LatestHeight(ctx, policy.ChainID)
				if e == nil && h > r.TimeoutHeight+2 {
					break
				}
				if ctx.Err() != nil {
					t.Fatal(ctx.Err())
				}
				time.Sleep(250 * time.Millisecond)
			}
			source.Close()
			var workerRecord Record
			for role, dir := range map[string]string{"worker": stateDir, "signer": signerState} {
				observed := fixtureDecode[State](t, require("submit-status", "--state", dir))
				proof, err := (RPC{}).Account(ctx, p, observed.Checkpoint)
				if err != nil {
					t.Fatal(err)
				}
				save(filepath.Join(out, action+"-"+role+"-account-proof.json"), canonical(t, proof))
				data := require("submit-expire", "--state", dir, "--request-sha256", pin)
				record := fixtureDecode[Record](t, data)
				if record.Phase != "expired" || record.Receipt != nil || record.Expiration == nil || record.Expiration.AccountSequence != r.AccountSequence {
					t.Fatal("wrong expiration record")
				}
				save(filepath.Join(out, action+"-"+role+"-expiration.json"), data)
				if !bytes.Equal(data, require("submit-expire", "--state", dir, "--request-sha256", pin)) {
					t.Fatal("expiration retry changed record")
				}
				if role == "worker" {
					workerRecord = record
				}
				if recoveryMode || journalMode {
					activate("pending", role, dir)
				}
			}
			if _, err := command("submit-prepare", "--request", requestFile, "--request-sha256", pin, "--artifacts", artifactDir); err == nil {
				t.Fatal("expired candidate resubmitted")
			}
			if _, err := command("submit-broadcast", "--artifacts", artifactDir, "--retry-exact"); err == nil {
				t.Fatal("expired bytes rebroadcast")
			}
			upstreamProfile := p
			upstreamProfile.RPC = initial.RPC
			_, err = (RPC{}).Broadcast(ctx, upstreamProfile, signed)
			if err == nil || !strings.Contains(err.Error(), "CheckTx rejected") {
				t.Fatal("chain accepted timed out bytes", err)
			}
			save(filepath.Join(out, action+"-chain-rejection.txt"), []byte(err.Error()+"\n"))
			save(filepath.Join(control, "receipt-"+action+".json"), canonical(t, workerRecord))
			previous = rv.Digest(r.Manifest)
			continue
		}
		var raw []byte
		if serviceMode {
			raw = runServices(action, requestFile, artifactDir, requestRaw)
			if broadcasts.Load() != int32(index+1) {
				t.Fatal("service duplicated broadcast")
			}
		} else {
			save(filepath.Join(out, action+"-signing.json"), require("submit-prepare", "--request", requestFile, "--request-sha256", rv.Digest(requestRaw), "--artifacts", artifactDir))
			save(filepath.Join(control, "sign-"+action+".json"), requestRaw)
			raw = waitFile("signed-" + action + ".bin")
			signedFile := filepath.Join(out, action+"-signed.bin")
			save(signedFile, raw)
			changed := bytes.Clone(raw)
			changed[0] ^= 1
			badSigned := filepath.Join(control, "invalid-"+action+".bin")
			save(badSigned, changed)
			if b, e := command("submit-import", "--signed", badSigned, "--artifacts", artifactDir); e == nil {
				t.Fatalf("invalid signature did not return a failing command status: %s", b)
			}
			save(filepath.Join(out, action+"-import.json"), require("submit-import", "--signed", signedFile, "--artifacts", artifactDir))
			b, e := command("submit-broadcast", "--artifacts", artifactDir)
			save(filepath.Join(out, action+"-broadcast.txt"), b)
			if e == nil || broadcasts.Load() != int32(index+1) {
				t.Fatalf("expected one lost broadcast, got %v, count %d: %s", e, broadcasts.Load(), b)
			}
		}
		var receipt Receipt
		var receiptRaw []byte
		var e error
		for {
			receiptRaw, e = command("submit-reconcile")
			if e == nil {
				if err = json.Unmarshal(receiptRaw, &receipt); err != nil {
					t.Fatal(err)
				}
				break
			}
			if ctx.Err() != nil {
				t.Fatalf("reconcile: %s", receiptRaw)
			}
			time.Sleep(300 * time.Millisecond)
		}
		if receipt.Code != 0 || receipt.ProposalID != uint64(proposalIndex+1) || receipt.TxSHA256 != rv.Digest(raw) {
			t.Fatalf("wrong receipt: %#v", receipt)
		}
		save(filepath.Join(out, action+"-receipt.json"), receiptRaw)
		again := fixtureDecode[Receipt](t, require("submit-reconcile"))
		if !bytes.Equal(canonical(t, again), canonical(t, receipt)) {
			t.Fatal("receipt changed after restart")
		}
		if _, e = command("submit-prepare", "--request", requestFile, "--request-sha256", rv.Digest(requestRaw), "--artifacts", artifactDir); e == nil {
			t.Fatal("same candidate obtained another deposit")
		}
		if recoveryMode && action == "component-release" {
			stateDir = migrate("confirmed", "worker", stateDir)
			signerState = migrate("confirmed", "signer", signerState)
			activate("confirmed", "worker", stateDir)
			activate("confirmed", "signer", signerState)
		}
		if journalMode && action == "component-release" {
			stateDir = loseAndRecover("confirmed", "worker", stateDir)
			signerState = loseAndRecover("confirmed", "signer", signerState)
			activate("confirmed", "worker", stateDir)
			activate("confirmed", "signer", signerState)
		}
		save(filepath.Join(control, "receipt-"+action+".json"), receiptRaw)
		previous = rv.Digest(r.Manifest)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("localnet finalization: %v; see capture.log", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	state := fixtureDecode[State](t, require("submit-status"))
	if state.Pending != nil || len(state.History) != len(actions) || broadcasts.Load() != int32(len(actions)) {
		t.Fatal("unsettled or duplicated proposals")
	}
	save(filepath.Join(out, "final-state.json"), canonical(t, state))
	if serviceMode {
		signer := fixtureDecode[State](t, require("submit-status", "--state", signerState))
		if signer.Pending != nil || len(signer.History) != len(actions) {
			t.Fatal("signer did not authenticate both receipts")
		}
		save(filepath.Join(out, "final-signer-state.json"), canonical(t, signer))
	}
	if journalMode {
		for role, dir := range map[string]string{"worker": workerJournal, "signer": signerJournal} {
			raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			save(filepath.Join(out, "final-"+role+"-journal.json"), raw)
			save(filepath.Join(out, "final-"+role+"-journal-head.json"), journalRequire("submit-journal-status", dir))
		}
	}
	save(filepath.Join(out, "result.json"), canonical(t, map[string]any{"three_validators": true, "proposal_count": 2, "broadcast_count": broadcasts.Load(), "lost_responses": 2, "expired_unconfirmed_submission": expiryMode, "sealed_backup_restoration": recoveryMode, "active_outbox_loss_recovery": journalMode, "stale_instances_fenced": journalMode, "pending_and_confirmed_migrations": recoveryMode || journalMode, "signed_timeout_rejected_by_chain": expiryMode, "fresh_process_per_command": !serviceMode, "automatic_worker_and_signer": serviceMode, "worker_restarted_before_signing": serviceMode, "both_proposals_passed": true, "provider_der_conversion": providerMode, "live_provider_used": false, "fixture_artifacts_only": true, "independent_custody": false, "installer_authorization": false}))
}
