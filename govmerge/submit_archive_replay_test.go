package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// Replays the real localnet's authenticated submission receipts at their saved
// observation times. It never renews authorization or contacts a live chain.
func TestArchiveCommandGovernedCapture(t *testing.T) {
	capture := os.Getenv("ARCHIVE_REPLAY_CAPTURE")
	if capture == "" {
		t.Skip("set retained governed capture, binary inputs and relay")
	}
	if runtime.GOOS != "linux" {
		t.Fatal("isolated Linux VM required")
	}
	read := func(path string) []byte {
		t.Helper()
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	encode := func(v any) []byte {
		t.Helper()
		b, e := rv.Canonical(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	write := func(path string, b []byte) {
		t.Helper()
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	mkdir := func(name string) string {
		p := filepath.Join(parent, name)
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
		return p
	}
	profile := read(filepath.Join(capture, "submission-profile.json"))
	profilePath := filepath.Join(parent, "profile.json")
	write(profilePath, profile)
	request := read(filepath.Join(capture, "request.json"))
	pin := rv.Digest(request)
	files := map[string][]byte{"request.json": request, "artifacts/upside-linux-arm64": read(os.Getenv("ARCHIVE_REPLAY_CLI")), "artifacts/upsided-linux-arm64": read(os.Getenv("ARCHIVE_REPLAY_NODE"))}
	args := []string{"submit-archive-jobs", "--profile", profilePath, "--profile-sha256", rv.Digest(profile), "--request-sha256", pin}
	states := map[string][]byte{}
	jobs := []string{}
	for _, role := range []string{"worker", "signer"} {
		var command struct {
			Success bool   `json:"success"`
			Stdout  string `json:"stdout"`
		}
		if err := json.Unmarshal(read(filepath.Join(capture, role+"-final-state.json")), &command); err != nil || !command.Success {
			t.Fatal("missing captured state", err)
		}
		var state sub.State
		if err := json.Unmarshal([]byte(command.Stdout), &state); err != nil {
			t.Fatal(err)
		}
		if state.Journal != nil || state.Pending != nil || len(state.History) != 1 || !bytes.Equal(state.History[0].Request, request) {
			t.Fatal("unexpected capture")
		}
		dir := mkdir(role + "-state")
		b := encode(struct {
			State  sub.State `json:"state"`
			SHA256 string    `json:"sha256"`
		}{state, rv.Digest(encode(state))})
		path := filepath.Join(dir, "state.json")
		write(path, b)
		states[path] = b
		job := mkdir(role + "-jobs")
		jobs = append(jobs, job)
		if err := hf.Deliver(job, pin, files); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--"+role+"-state", dir, "--"+role+"-jobs", job)
	}
	var previous []byte
	for n := 0; n < 2; n++ {
		cmd := exec.Command(os.Getenv("ARCHIVE_REPLAY_RELAY"), args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("archive command: %v\n%s", err, out)
		}
		if n > 0 && !bytes.Equal(out, previous) {
			t.Fatal("command restart changed receipt")
		}
		previous = out
	}
	for p, want := range states {
		if !bytes.Equal(read(p), want) {
			t.Fatal("command modified outbox history")
		}
	}
	for _, dir := range jobs {
		if err := hf.CheckDelivery(filepath.Join(dir, "archives"), pin, files); err != nil {
			t.Fatal(err)
		}
		if err := hf.Deliver(dir, pin, files); err == nil {
			t.Fatal("recreated retired job")
		}
	}
	t.Log("actual command replayed authenticated worker/signer receipts, archived both complete binary sets, preserved both outboxes byte-for-byte, and rejected redelivery")
}
