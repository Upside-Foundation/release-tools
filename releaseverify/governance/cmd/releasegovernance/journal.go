package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/Upside-Foundation/release-tools/releaseverify/governance"
)

func reviewJournal(args []string, out io.Writer) error {
	f := flag.NewFlagSet("review-journal", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	values := map[string]string{}
	for _, name := range []string{"archive", "archive-sha256", "monitor-sha256"} {
		f.Func(name, "independently selected journal input", func(value string) error {
			if _, exists := values[name]; exists {
				return fmt.Errorf("duplicate flag --%s", name)
			}
			values[name] = value
			return nil
		})
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || values["archive"] == "" || values["archive-sha256"] == "" || values["monitor-sha256"] == "" {
		return fmt.Errorf("archive, archive-sha256 and monitor-sha256 are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	r, err := governance.ReviewJournalArchive(ctx, values["archive"], values["archive-sha256"], values["monitor-sha256"])
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		Status  string                          `json:"status"`
		Archive governance.JournalArchiveResult `json:"archive"`
	}{"historical-journal-verified-not-release-authorized", r})
}
