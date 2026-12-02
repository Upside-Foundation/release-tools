package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommandFailsClosed(t *testing.T) {
	for _, args := range [][]string{nil, {"unknown"}, {"inspect", "extra"}, {"verify"}, {"inspect", "--unknown"}, {"install"}, {"install", "--manifest", "untrusted.json"}, {"install", "--store", "/missing", "--bootstrap-sha256", strings.Repeat("a", 64), "--destination", "/missing/install", "--deployment", "localnet", "--platform", "linux-arm64"}} {
		var out bytes.Buffer
		if err := run(args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("unexpected success for %v", args)
		}
	}
	p := filepath.Join(t.TempDir(), "ambiguous.json")
	if err := os.WriteFile(p, []byte(`{"schema":"upside-release/1","schema":"bad"}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"inspect", "--manifest", p}, &out); err == nil || out.Len() != 0 {
		t.Fatal("ambiguous manifest accepted")
	}
	if err := os.WriteFile(p, []byte(strings.Repeat("x", (1<<20)+1)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"inspect", "--manifest", p}, &out); err == nil {
		t.Fatal("oversized document accepted")
	}
}

func TestStandaloneVerifyRejectsTestnetBeforeFetching(t *testing.T) {
	for _, channel := range []string{"testnet", "main", ""} {
		var out bytes.Buffer
		err := run([]string{"verify", "--channel", channel}, &out)
		if err == nil || !strings.Contains(err.Error(), "dev-only") || out.Len() != 0 {
			t.Fatal("standalone non-dev verification accepted", err)
		}
	}
}
