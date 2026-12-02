package main

import (
	"bytes"
	"context"
	rm "github.com/Upside-Foundation/release-tools/govmerge/releasemetadata"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"path/filepath"
	"testing"
	"time"
)

func TestMetadataArchiveCommandPreservesState(t *testing.T) {
	i, _, now := metadataFixture(t, "dev")
	cfg, _ := rv.Canonical(rm.Config{Schema: "upside-metadata-lifecycle/1", Deployment: "localnet", ChainID: "release-pilot-1", Channel: "dev", ProfileSHA256: i.ProfilePin, RootSHA256: i.RootPin, TargetsSeconds: 600, SnapshotSeconds: 240, TimestampSeconds: 60, RefreshBeforeSeconds: 10})
	path := filepath.Join(t.TempDir(), "state")
	if e := rm.Initialize(path, cfg, rv.Digest(cfg), now); e != nil {
		t.Fatal(e)
	}
	configPath := filepath.Join(filepath.Dir(path), "config.json")
	candidateTestWrite(t, configPath, cfg)
	m, e := rm.OpenManager(path, cfg, rv.Digest(cfg))
	if e != nil {
		t.Fatal(e)
	}
	// A bare initialized journal exercises the command without claiming release approval.
	before, e := m.Status()
	if e != nil {
		t.Fatal(e)
	}
	m.Close()
	args := []string{"--state", path, "--config", configPath, "--config-sha256", rv.Digest(cfg)}
	var out bytes.Buffer
	if e = cmdMetadataLifecycle(context.Background(), "release-metadata-archive", args, &out); e != nil {
		t.Fatal(e)
	}
	if !bytes.Contains(out.Bytes(), []byte("upside-metadata-history-result/1")) {
		t.Fatal(out.String())
	}
	m, e = rm.OpenManager(path, cfg, rv.Digest(cfg))
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	after, e := m.Status()
	if e != nil || after.Event != before.Event || after.Floors != before.Floors {
		t.Fatal("command reset metadata counters", e)
	}
	for _, flag := range []string{"--watch", "--plan-sha256", "--root", "--package", "--poll"} {
		value := "ignored"
		if flag == "--watch" {
			value = "true"
		}
		if flag == "--poll" {
			value = time.Second.String()
		}
		out.Reset()
		args2 := append(append([]string{}, args...), flag+"="+value)
		if e = cmdMetadataLifecycle(context.Background(), "release-metadata-archive", args2, &out); e == nil || out.Len() != 0 {
			t.Fatal("archive accepted unrelated action flag", flag, e)
		}
	}
}
