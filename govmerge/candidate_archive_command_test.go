package main

import (
	"io"
	"strings"
	"testing"
)

func TestCandidateArchiveCommandRejectsInvalidInvocation(t *testing.T) {
	for _, args := range [][]string{nil, {"--force"}, {"--config-sha256", "bad"}, {"--config-sha256", strings.Repeat("a", 64), "extra"}, {"--key-file", "must-not-open"}, {"--now", "2000-01-01T00:00:00Z"}} {
		if err := cmdCandidateArchive(args, io.Discard); err == nil {
			t.Fatal("invalid review archive invocation accepted")
		}
	}
}
