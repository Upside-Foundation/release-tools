// Package installationstatus collects local monitoring evidence. It does not
// authorize an install, start a process, activate an upgrade or replace governance.
package installationstatus

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"time"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	rs "github.com/Upside-Foundation/release-tools/releasestatus"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

type Config struct {
	Schema                string   `json:"schema"`
	Scope                 rs.Scope `json:"scope"`
	ManifestSHA256        string   `json:"manifest_sha256"`
	InstallationDirectory string   `json:"installation_directory"`
	ReceiptSHA256         string   `json:"receipt_sha256"`
	NodeRPC               string   `json:"node_rpc"`
}
type Process struct {
	Component      string `json:"component"`
	PID            int    `json:"pid"`
	Start          string `json:"start"`
	ArtifactSHA256 string `json:"artifact_sha256"`
}
type Report struct {
	Schema         string                      `json:"schema"`
	Scope          rs.Scope                    `json:"scope"`
	ConfigSHA256   string                      `json:"config_sha256"`
	ManifestSHA256 string                      `json:"manifest_sha256"`
	ReceiptSHA256  string                      `json:"receipt_sha256"`
	At             string                      `json:"at"`
	Installation   string                      `json:"installation"`
	Activation     string                      `json:"activation"`
	Artifacts      []rs.InstalledArtifact      `json:"artifacts"`
	Composition    *rs.InstallationComposition `json:"composition,omitempty"`
	Processes      []Process                   `json:"processes"`
	FirstHeight    int64                       `json:"first_height"`
	LastHeight     int64                       `json:"last_height"`
	Problem        string                      `json:"problem"`
}

func ParseConfig(raw []byte, pin string) (Config, error) {
	var c Config
	if !hf.Digest(pin) || rv.Digest(raw) != pin {
		return c, fmt.Errorf("observer configuration fingerprint mismatch")
	}
	if e := hf.Exact(raw, rv.MaxDocument, &c); e != nil {
		return c, e
	}
	if c.Schema != "upside-installation-observer/1" || !rs.ValidScope(c.Scope) || !hf.Digest(c.ManifestSHA256) || !hf.Digest(c.ReceiptSHA256) || !filepath.IsAbs(c.InstallationDirectory) || filepath.Clean(c.InstallationDirectory) != c.InstallationDirectory {
		return c, fmt.Errorf("invalid observer configuration")
	}
	if c.NodeRPC != "" {
		u, e := url.Parse(c.NodeRPC)
		if e != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || !net.ParseIP(u.Hostname()).IsLoopback() || u.Port() == "" {
			return c, fmt.Errorf("node observation requires a literal loopback HTTP endpoint")
		}
	}
	return c, nil
}

func readInstallation(c Config) (rs.Installation, error) {
	var receipt rs.Installation
	if e := hf.SafeDirectory(c.InstallationDirectory); e != nil {
		return receipt, e
	}
	root, e := os.OpenRoot(c.InstallationDirectory)
	if e != nil {
		return receipt, e
	}
	defer root.Close()
	b, e := cf.ReadAt(root, "installation.json", rv.MaxDocument)
	if e != nil {
		return receipt, e
	}
	// Receipts use releasestatus' canonical encoding (without a newline),
	// unlike the relay's configuration/report encoding.
	if rv.Digest(b) != c.ReceiptSHA256 || rs.Decode(b, &receipt) != nil {
		return receipt, fmt.Errorf("installation receipt differs from independent enrollment")
	}
	e = receipt.Validate()
	if receipt.Schema == rs.ArtifactInstallationSchema {
		e = receipt.ValidateArtifacts()
	}
	if e != nil || receipt.Scope != c.Scope {
		return receipt, fmt.Errorf("installation receipt scope or shape mismatch")
	}
	if receipt.Composition != nil && receipt.Composition.CLIManifestSHA256 != c.ManifestSHA256 {
		return receipt, fmt.Errorf("composition does not select the configured CLI release")
	}
	for _, a := range receipt.Artifacts {
		if receipt.Composition == nil && a.Component.ManifestSHA256 != c.ManifestSHA256 {
			return receipt, fmt.Errorf("installed component belongs to another manifest")
		}
		// Inspect each parent too: intermediate symlinks must not redirect a receipt.
		for dir := filepath.Dir(a.Path); dir != "."; dir = filepath.Dir(dir) {
			info, e := root.Lstat(dir)
			if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return receipt, fmt.Errorf("installation directory redirected")
			}
		}
		data, e := cf.ReadAt(root, a.Path, int(a.Length))
		if e != nil || int64(len(data)) != a.Length || rv.Digest(data) != a.Component.ArtifactSHA256 {
			return receipt, fmt.Errorf("installed bytes changed: %s", a.Component.Name)
		}
	}
	return receipt, nil
}

// Observe verifies receipt and file bytes, then optionally inspects explicitly
// selected local PIDs and samples the operator's local RPC. RPC health is a
// report, not consensus authentication or proof that the endpoint belongs to PID.
func Observe(ctx context.Context, raw []byte, pin string, pids map[string]int) (Report, error) {
	c, e := ParseConfig(raw, pin)
	if e != nil {
		return Report{}, e
	}
	r := Report{Schema: "upside-installation-observation/1", Scope: c.Scope, ConfigSHA256: pin, ManifestSHA256: c.ManifestSHA256, ReceiptSHA256: c.ReceiptSHA256, Installation: "blocked", Activation: "unobserved", Artifacts: []rs.InstalledArtifact{}, Processes: []Process{}}
	finish := func(problem error) (Report, error) {
		r.At = time.Now().UTC().Format(time.RFC3339Nano)
		if problem != nil {
			r.Problem = problem.Error()
		}
		return r, nil
	}
	receipt, e := readInstallation(c)
	if e != nil {
		return finish(e)
	}
	r.Artifacts = receipt.Artifacts
	r.Composition = receipt.Composition
	r.Installation = "verified bytes"
	byName := map[string]rs.InstalledArtifact{}
	for _, a := range receipt.Artifacts {
		byName[a.Component.Name] = a
	}
	names := []string{}
	for name, pid := range pids {
		if _, ok := byName[name]; !ok || pid < 1 {
			return Report{}, fmt.Errorf("process does not select an installed component")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p, e := observeProcess(pids[name], byName[name])
		if e != nil {
			r.Activation = "blocked"
			return finish(e)
		}
		r.Processes = append(r.Processes, p)
	}
	if len(names) > 0 {
		r.Activation = "running executable observed"
	}
	if c.NodeRPC != "" {
		if _, ok := pids["daemon"]; !ok {
			r.Activation = "blocked"
			return finish(fmt.Errorf("node health requires an observed daemon process"))
		}
		first, e := nodeStatus(ctx, c.NodeRPC, c.Scope.ChainID)
		if e != nil {
			r.Activation = "blocked"
			return finish(e)
		}
		r.FirstHeight = first
		deadline, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		for {
			select {
			case <-deadline.Done():
				r.Activation = "blocked"
				return finish(fmt.Errorf("node did not demonstrate block progress: %w", deadline.Err()))
			case <-time.After(250 * time.Millisecond):
			}
			last, e := nodeStatus(deadline, c.NodeRPC, c.Scope.ChainID)
			if e != nil {
				r.Activation = "blocked"
				return finish(e)
			}
			if last < first {
				r.Activation = "blocked"
				return finish(fmt.Errorf("node height moved backwards"))
			}
			if last > first {
				r.LastHeight = last
				break
			}
		}
		// A matching process must survive the complete observation interval.
		for _, old := range r.Processes {
			p, e := observeProcess(old.PID, byName[old.Component])
			if e != nil || p != old {
				r.Activation = "blocked"
				return finish(fmt.Errorf("selected process exited or changed during observation"))
			}
		}
		r.Activation = "node progress reported"
	}
	// No fresh successful observation may conceal a modified installation.
	if _, e = readInstallation(c); e != nil {
		r.Installation = "blocked"
		r.Activation = "blocked"
		return finish(e)
	}
	if e = ctx.Err(); e != nil {
		return Report{}, e
	}
	return finish(nil)
}

func nodeStatus(ctx context.Context, endpoint, chain string) (int64, error) {
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("RPC redirect refused") }}
	defer client.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/status", nil)
	if e != nil {
		return 0, e
	}
	resp, e := client.Do(req)
	if e != nil {
		return 0, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("node status HTTP %d", resp.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if e != nil || len(b) > 1<<20 {
		return 0, fmt.Errorf("invalid node response size")
	}
	var v struct {
		Result struct {
			NodeInfo struct {
				Network string `json:"network"`
			} `json:"node_info"`
			SyncInfo struct {
				Height     int64     `json:"latest_block_height,string"`
				Time       time.Time `json:"latest_block_time"`
				CatchingUp bool      `json:"catching_up"`
			} `json:"sync_info"`
		} `json:"result"`
	}
	if e = json.Unmarshal(b, &v); e != nil {
		return 0, e
	}
	s := v.Result.SyncInfo
	now := time.Now().UTC()
	if v.Result.NodeInfo.Network != chain || s.Height < 1 || s.CatchingUp || s.Time.After(now.Add(5*time.Second)) || now.Sub(s.Time) > 30*time.Second {
		return 0, fmt.Errorf("node reports wrong chain, stale block or catch-up state")
	}
	return s.Height, nil
}

func CheckReport(r Report, pin, manifest string, scope rs.Scope, now time.Time, age time.Duration) error {
	if age < time.Second || age > time.Hour || !rs.ValidScope(scope) || !hf.Digest(manifest) {
		return fmt.Errorf("invalid observation freshness or scope")
	}
	if r.Schema != "upside-installation-observation/1" || r.ConfigSHA256 != pin || !hf.Digest(pin) || r.ManifestSHA256 != manifest || r.Scope != scope || !hf.Digest(r.ReceiptSHA256) || len(r.Problem) > 2048 || len(r.Processes) > 128 {
		return fmt.Errorf("installation observation scope mismatch")
	}
	at, e := time.Parse(time.RFC3339Nano, r.At)
	if e != nil || at.UTC().Format(time.RFC3339Nano) != r.At || at.After(now) || now.Sub(at) > age {
		return fmt.Errorf("installation observation stale or invalid")
	}
	if r.Installation != "blocked" && r.Installation != "verified bytes" {
		return fmt.Errorf("unknown installation phase")
	}
	switch r.Activation {
	case "unobserved", "blocked", "running executable observed", "node progress reported":
	default:
		return fmt.Errorf("unknown activation phase")
	}
	if r.Installation == "verified bytes" {
		i := rs.Installation{Schema: rs.ArtifactInstallationSchema, Scope: r.Scope, Artifacts: r.Artifacts}
		validate := i.ValidateArtifacts
		if r.Composition != nil {
			i.Schema, i.Composition = rs.ComposedInstallationSchema, r.Composition
			validate = i.Validate
			if r.Composition.CLIManifestSHA256 != manifest {
				return fmt.Errorf("observed composition selects another CLI release")
			}
		}
		if validate() != nil {
			return fmt.Errorf("invalid installed artifact observation")
		}
		for _, a := range r.Artifacts {
			if r.Composition == nil && a.Component.ManifestSHA256 != manifest {
				return fmt.Errorf("installed artifact manifest mismatch")
			}
		}
	}
	previous := ""
	daemon := false
	for _, p := range r.Processes {
		found := false
		for _, a := range r.Artifacts {
			if a.Component.Name == p.Component && a.Component.ArtifactSHA256 == p.ArtifactSHA256 && (a.Component.ManifestSHA256 == manifest || r.Composition != nil && a.Component.Name == "daemon" && a.Component.ManifestSHA256 == r.Composition.BaselineManifestSHA256) {
				found = true
			}
		}
		if !found || p.Component <= previous || p.PID < 1 || p.Start == "" {
			return fmt.Errorf("invalid process observation")
		}
		previous = p.Component
		if p.Component == "daemon" {
			daemon = true
		}
	}
	if (r.Activation == "running executable observed" || r.Activation == "node progress reported") && (r.Installation != "verified bytes" || len(r.Processes) == 0 || r.Problem != "") {
		return fmt.Errorf("successful activation contradicts observation")
	}
	if r.Activation == "node progress reported" && !daemon {
		return fmt.Errorf("activation lacks daemon observation")
	}
	if r.Activation == "node progress reported" && (r.Installation != "verified bytes" || r.FirstHeight < 1 || r.LastHeight <= r.FirstHeight || len(r.Processes) == 0) {
		return fmt.Errorf("activation lacks process/block observations")
	}
	return nil
}
