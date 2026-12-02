package main

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	rm "github.com/Upside-Foundation/release-tools/govmerge/releasemetadata"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestMetadataRootRotationCommand(t *testing.T) {
	i, keys, _ := metadataFixture(t, "dev")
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
	next, err := metadata.Root().FromBytes(i.Root)
	if err != nil {
		t.Fatal(err)
	}
	next.Signed.Version++
	next.Signed.Expires = now.Add(3 * time.Hour)
	next.Signatures = nil
	for _, key := range keys["root"] {
		signer, err := signature.LoadSigner(key, crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = next.Sign(signer); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := next.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	configPath, rootPath, nextPath := filepath.Join(parent, "config.json"), filepath.Join(parent, "root.json"), filepath.Join(parent, "next.json")
	for p, b := range map[string][]byte{configPath: cfg, rootPath: i.Root, nextPath: raw} {
		candidateTestWrite(t, p, b)
	}
	args := []string{"--state", state, "--config", configPath, "--config-sha256", rv.Digest(cfg), "--root", rootPath, "--next-root", nextPath, "--next-root-sha256", rv.Digest(raw), "--state-sha256", rv.Digest(prereleaseCanonical(t, before))}
	run := func(args []string) ([]byte, error) {
		if binary := os.Getenv("ROOT_ROTATION_RELAY"); binary != "" {
			cmd := exec.Command(binary, append([]string{"release-metadata-rotate-root"}, args...)...)
			cmd.Env = []string{"PATH=/usr/bin:/bin"}
			return cmd.CombinedOutput()
		}
		var out bytes.Buffer
		e := cmdMetadataLifecycle(context.Background(), "release-metadata-rotate-root", args, &out)
		return out.Bytes(), e
	}
	for _, flag := range []string{"--watch=true", "--profile=ignored", "--package=ignored", "--inbox=ignored", "--plan-sha256=ignored"} {
		if out, err := run(append(append([]string{}, args...), flag)); err == nil {
			t.Fatal("root rotation accepted unrelated flag", string(out))
		}
	}
	out, err := run(args)
	if err != nil {
		t.Fatalf("root rotation command: %v %s", err, out)
	}
	var result rm.RootRotationResult
	if err = json.Unmarshal(out, &result); err != nil || result.RootVersion != 2 || result.RootSHA256 != rv.Digest(raw) {
		t.Fatal("wrong result", err)
	}
	retry, err := run(args)
	if err != nil || !bytes.Equal(retry, out) {
		t.Fatal("exact command retry", err)
	}
	m, err = rm.OpenManager(state, cfg, rv.Digest(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	after, err := m.Status()
	if err != nil || len(after.RootRotations) != 1 || after.Floors != before.Floors || after.Pending != nil || after.Active != nil {
		t.Fatal("rotation command changed release state", err)
	}
	if export := os.Getenv("ROOT_ROTATION_CAPTURE"); export != "" {
		for name, b := range map[string][]byte{"command-before.json": prereleaseCanonical(t, before), "command-after.json": prereleaseCanonical(t, after), "command-result.json": out, "command-root.json": i.Root, "command-next-root.json": raw, "command-config.json": cfg} {
			candidateTestWrite(t, filepath.Join(export, name), b)
		}
	}
	t.Log("exact built-command renewal preserves enrollment and version floors; no release candidate or wallet action")
}
