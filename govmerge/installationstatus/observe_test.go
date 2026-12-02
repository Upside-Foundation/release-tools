package installationstatus

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	rs "github.com/Upside-Foundation/release-tools/releasestatus"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func fixture(t *testing.T, data []byte) (Config, []byte, string) {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(dir, "files"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "files", "daemon"), data, 0500); e != nil {
		t.Fatal(e)
	}
	c := Config{Schema: "upside-installation-observer/1", Scope: rs.Scope{Deployment: "localnet", ChainID: "upside_61879-1", Channel: "dev"}, ManifestSHA256: strings.Repeat("a", 64), InstallationDirectory: dir}
	receipt := rs.Installation{Schema: rs.ArtifactInstallationSchema, Scope: c.Scope, Artifacts: []rs.InstalledArtifact{{Component: rs.Component{Name: "daemon", ManifestSHA256: c.ManifestSHA256, ArtifactSHA256: rv.Digest(data)}, Path: "files/daemon", Length: int64(len(data))}}}
	raw, e := rs.Canonical(receipt)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, "installation.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	c.ReceiptSHA256 = rv.Digest(raw)
	raw, e = rv.Canonical(c)
	if e != nil {
		t.Fatal(e)
	}
	return c, raw, rv.Digest(raw)
}
func TestInstalledBytesRequirePinnedCompleteReceipt(t *testing.T) {
	for _, kind := range []string{"valid", "changed bytes", "missing bytes", "changed receipt", "symlink", "wrong manifest", "wrong scope", "wrong pin"} {
		t.Run(kind, func(t *testing.T) {
			c, raw, pin := fixture(t, []byte("installed program"))
			file := filepath.Join(c.InstallationDirectory, "files", "daemon")
			if e := os.Chmod(file, 0700); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "changed bytes":
				os.WriteFile(file, []byte("different program"), 0500)
			case "missing bytes":
				os.Remove(file)
			case "changed receipt":
				os.WriteFile(filepath.Join(c.InstallationDirectory, "installation.json"), []byte("{}"), 0600)
			case "symlink":
				os.Rename(filepath.Dir(file), filepath.Join(c.InstallationDirectory, "redirect"))
				os.Symlink("redirect", filepath.Dir(file))
			case "wrong manifest":
				c.ManifestSHA256 = strings.Repeat("b", 64)
			case "wrong scope":
				c.Scope.Channel = "testnet"
			case "wrong pin":
				pin = strings.Repeat("c", 64)
			}
			if kind == "wrong manifest" || kind == "wrong scope" {
				raw, _ = rv.Canonical(c)
				pin = rv.Digest(raw)
			}
			r, e := Observe(context.Background(), raw, pin, nil)
			if kind == "valid" {
				if e != nil || r.Installation != "verified bytes" || r.Activation != "unobserved" || r.Problem != "" {
					t.Fatal(r, e)
				}
				if e = CheckReport(r, pin, c.ManifestSHA256, c.Scope, time.Now(), time.Minute); e != nil {
					t.Fatal(e)
				}
			} else if e == nil && (r.Installation != "blocked" || r.Problem == "") {
				t.Fatal("unsafe installation accepted", r)
			}
		})
	}
}
func TestNodeStatusRejectsWrongChainStaleAndCatchingUp(t *testing.T) {
	for _, kind := range []string{"valid", "wrong chain", "stale", "future", "catching up", "redirect", "zero", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				chain := "chain"
				at := time.Now()
				catching := false
				height := 1
				switch kind {
				case "wrong chain":
					chain = "elsewhere"
				case "stale":
					at = at.Add(-time.Minute)
				case "future":
					at = at.Add(time.Minute)
				case "catching up":
					catching = true
				case "redirect":
					http.Redirect(w, r, "http://127.0.0.1:1", 302)
					return
				case "zero":
					height = 0
				case "oversize":
					fmt.Fprint(w, strings.Repeat("x", (1<<20)+1))
					return
				}
				fmt.Fprintf(w, `{"result":{"node_info":{"network":%q},"sync_info":{"latest_block_height":%q,"latest_block_time":%q,"catching_up":%t}}}`, chain, fmt.Sprint(height), at.UTC().Format(time.RFC3339Nano), catching)
			}))
			defer srv.Close()
			_, e := nodeStatus(context.Background(), srv.URL, "chain")
			if (e == nil) != (kind == "valid") {
				t.Fatal(kind, e)
			}
		})
	}
}
func TestProcessHelper(t *testing.T) {
	if os.Getenv("INSTALLATION_OBSERVER_HELPER") == "1" {
		time.Sleep(20 * time.Second)
		os.Exit(0)
	}
}
func TestRunningProcessAndProgress(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux process evidence")
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(exe)
	if e != nil {
		t.Fatal(e)
	}
	c, _, _ := fixture(t, data)
	cmd := exec.Command(exe, "-test.run=^TestProcessHelper$")
	cmd.Env = []string{"INSTALLATION_OBSERVER_HELPER=1"}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	var n atomic.Int64
	n.Store(100)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"result":{"node_info":{"network":%q},"sync_info":{"latest_block_height":%q,"latest_block_time":%q,"catching_up":false}}}`, c.Scope.ChainID, fmt.Sprint(n.Add(1)), time.Now().UTC().Format(time.RFC3339Nano))
	}))
	defer srv.Close()
	c.NodeRPC = srv.URL
	raw, _ := rv.Canonical(c)
	pin := rv.Digest(raw)
	r, e := Observe(context.Background(), raw, pin, map[string]int{"daemon": cmd.Process.Pid})
	if e != nil || r.Activation != "node progress reported" || r.Problem != "" {
		t.Fatal(r, e)
	}
	if e = CheckReport(r, pin, c.ManifestSHA256, c.Scope, time.Now(), time.Minute); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"stale", "future", "wrong manifest", "wrong pin", "no daemon", "no progress", "contradiction", "wrong executable"} {
		t.Run(kind, func(t *testing.T) {
			bad := r
			switch kind {
			case "stale":
				bad.At = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
			case "future":
				bad.At = time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
			case "wrong manifest":
				bad.ManifestSHA256 = strings.Repeat("b", 64)
			case "wrong pin":
				bad.ConfigSHA256 = strings.Repeat("b", 64)
			case "no daemon":
				bad.Processes = nil
			case "no progress":
				bad.LastHeight = bad.FirstHeight
			case "contradiction":
				bad.Installation = "blocked"
			case "wrong executable":
				bad.Processes = append([]Process{}, r.Processes...)
				bad.Processes[0].ArtifactSHA256 = strings.Repeat("b", 64)
			}
			if CheckReport(bad, pin, c.ManifestSHA256, c.Scope, time.Now(), time.Minute) == nil {
				t.Fatal("unsafe report accepted", bad)
			}
		})
	}
	// A process that has exited, or whose bytes differ, cannot count as activation.
	cmd.Process.Kill()
	cmd.Wait()
	r, e = Observe(context.Background(), raw, pin, map[string]int{"daemon": cmd.Process.Pid})
	if e != nil || r.Activation != "blocked" {
		t.Fatal(r, e)
	}
	c, raw, pin = fixture(t, []byte("other executable"))
	r, e = Observe(context.Background(), raw, pin, map[string]int{"daemon": os.Getpid()})
	if e != nil || r.Activation != "blocked" {
		t.Fatal(r, e)
	}
}
func TestObserverRequiresLocalEndpoint(t *testing.T) {
	c, _, _ := fixture(t, []byte("bytes"))
	for _, endpoint := range []string{"https://127.0.0.1:1", "http://localhost:1", "http://192.168.1.1:1", "http://127.0.0.1:1/status", "http://user@127.0.0.1:1", "http://127.0.0.1:1?query"} {
		c.NodeRPC = endpoint
		raw, _ := rv.Canonical(c)
		if _, e := ParseConfig(raw, rv.Digest(raw)); e == nil {
			t.Fatal(endpoint)
		}
	}
}
