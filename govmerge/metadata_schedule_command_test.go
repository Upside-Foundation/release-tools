package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	rm "github.com/Upside-Foundation/release-tools/govmerge/releasemetadata"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func TestMetadataScheduleCommand(t *testing.T) {
	i, _, _ := metadataFixture(t, "dev")
	now := time.Now().UTC().Truncate(time.Second)
	cfg := prereleaseCanonical(t, rm.Config{Schema: "upside-metadata-lifecycle/1", Deployment: "localnet", ChainID: "release-pilot-1", Channel: "dev", ProfileSHA256: i.ProfilePin, RootSHA256: i.RootPin, TargetsSeconds: 600, SnapshotSeconds: 240, TimestampSeconds: 60, RefreshBeforeSeconds: 10})
	parent := t.TempDir()
	state := filepath.Join(parent, "state")
	if err := rm.Initialize(state, cfg, rv.Digest(cfg), now); err != nil {
		t.Fatal(err)
	}
	m, err := rm.OpenManager(state, cfg, rv.Digest(cfg))
	if err != nil {
		t.Fatal(err)
	}
	before, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	schedule := prereleaseCanonical(t, rm.Schedule{Schema: "upside-metadata-schedule/1", TargetsSeconds: 900, SnapshotSeconds: 300, TimestampSeconds: 90, RefreshBeforeSeconds: 15})
	configPath, schedulePath := filepath.Join(parent, "config.json"), filepath.Join(parent, "schedule.json")
	candidateTestWrite(t, configPath, cfg)
	candidateTestWrite(t, schedulePath, schedule)
	args := []string{"--state", state, "--config", configPath, "--config-sha256", rv.Digest(cfg), "--schedule", schedulePath, "--schedule-sha256", rv.Digest(schedule), "--state-sha256", rv.Digest(prereleaseCanonical(t, before))}
	run := func(args []string) ([]byte, error) {
		if binary := os.Getenv("SCHEDULE_RELAY"); binary != "" {
			cmd := exec.Command(binary, append([]string{"release-metadata-schedule"}, args...)...)
			cmd.Env = []string{"PATH=/usr/bin:/bin"}
			return cmd.CombinedOutput()
		}
		var out bytes.Buffer
		err := cmdMetadataLifecycle(context.Background(), "release-metadata-schedule", args, &out)
		return out.Bytes(), err
	}
	for _, flag := range []string{"--watch=true", "--profile=ignored", "--package=ignored", "--root=ignored", "--next-root=ignored", "--inbox=ignored", "--plan-sha256=ignored"} {
		if out, err := run(append(append([]string{}, args...), flag)); err == nil {
			t.Fatal("schedule change accepted unrelated flag", string(out))
		}
	}
	out, err := run(args)
	if err != nil {
		t.Fatalf("schedule command: %v %s", err, out)
	}
	var result rm.ScheduleChangeResult
	if err = json.Unmarshal(out, &result); err != nil || result.Revision != 1 || result.ScheduleSHA256 != rv.Digest(schedule) {
		t.Fatal("wrong schedule result", err)
	}
	if retry, err := run(args); err != nil || !bytes.Equal(out, retry) {
		t.Fatal("exact retry", err)
	}
	m, err = rm.OpenManager(state, cfg, rv.Digest(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	after, err := m.Status()
	if err != nil || len(after.ScheduleChanges) != 1 || after.Floors != before.Floors || after.Pending != nil || after.Active != nil || after.ConfigSHA256 != before.ConfigSHA256 {
		t.Fatal("schedule command changed release identity", err)
	}
	if export := os.Getenv("SCHEDULE_CAPTURE"); export != "" {
		for name, b := range map[string][]byte{"command-before.json": prereleaseCanonical(t, before), "command-after.json": prereleaseCanonical(t, after), "command-result.json": out, "command-schedule.json": schedule, "command-config.json": cfg} {
			candidateTestWrite(t, filepath.Join(export, name), b)
		}
	}
	t.Log("built command preserves initial enrollment and counters; scheduling alone signs, publishes and installs nothing")
}
