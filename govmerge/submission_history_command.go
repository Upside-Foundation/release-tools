package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	"io"
)

func cmdSubmissionHistory(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("submit-history-archive", flag.ContinueOnError)
	profile := fs.String("profile", "", "independently enrolled submission profile")
	profilePin := fs.String("profile-sha256", "", "enrolled profile digest")
	state := fs.String("state", "", "existing private outbox")
	journal := fs.String("journal", "", "existing independent recovery journal")
	pin := fs.String("state-sha256", "", "exact state digest from submit-recovery-status")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *journal == "" || *pin == "" {
		return fmt.Errorf("journal and exact state fingerprint required; no positional arguments")
	}
	raw, err := cf.Read(*profile, sub.MaxDocument)
	if err != nil {
		return err
	}
	store, err := sub.OpenJournaled(*state, *journal, raw, *profilePin)
	if err != nil {
		return err
	}
	defer store.Close()
	result, err := store.ArchiveHistory(ctx, *pin)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}
