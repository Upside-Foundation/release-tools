package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInvalidInvocationHasNoEffects(t *testing.T) {
	for _, args := range [][]string{nil, {"unknown"}, {"sign", "extra"}, {"sign", "--region", "us-west-2", "--key-arn", "alias/anything"}, {"sign", "--command", "do-not-execute"}} {
		if err := run(args); err == nil {
			t.Fatal("accepted invalid provider invocation")
		}
	}
}

func TestArchiveRefusesCredentialsAndDestinationsBeforeOpeningState(t *testing.T) {
	profile := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(profile, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--session-file", "--response", "--device"} {
		err := run([]string{"archive", "--profile", profile, "--region", "us-west-2", "--key-arn", "arn:aws:kms:us-west-2:111122223333:key/01234567-89ab-cdef-0123-456789abcdef", flag, "/must-not-read"})
		if err == nil || !strings.Contains(err.Error(), "archival accepts a retained packet") {
			t.Fatal(flag, err)
		}
	}
}
