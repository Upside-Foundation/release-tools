package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	"io"
)

func cmdReviewSubmissionProfile(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("submit-review-profile", flag.ContinueOnError)
	profile := fs.String("profile", "", "current canonical profile")
	pin := fs.String("profile-sha256", "", "enrolled profile fingerprint")
	next := fs.String("next-profile", "", "proposed canonical profile")
	nextPin := fs.String("next-profile-sha256", "", "selected successor fingerprint")
	state := fs.String("state", "", "current outbox")
	journal := fs.String("journal", "", "current recovery journal")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *journal == "" {
		return fmt.Errorf("journal required; no positional arguments")
	}
	current, err := readPublicationDocument(*profile, sub.MaxDocument)
	if err != nil {
		return err
	}
	proposed, err := readPublicationDocument(*next, sub.MaxDocument)
	if err != nil {
		return err
	}
	s, err := sub.OpenJournaled(*state, *journal, current, *pin)
	if err != nil {
		return err
	}
	defer s.Close()
	result, err := s.ReviewProfileChange(ctx, proposed, *nextPin, sub.RPC{})
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}
