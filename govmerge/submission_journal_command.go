package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
)

func cmdSubmissionJournal(ctx context.Context, op string, args []string) error {
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	profile := fs.String("profile", "", "independently enrolled submission profile")
	profilePin := fs.String("profile-sha256", "", "independent profile fingerprint")
	journal := fs.String("journal", "", "independently retained recovery journal directory")
	state, role, head := new(string), new(string), new(string)
	switch op {
	case "submit-journal-init":
		state = fs.String("state", "", "new private outbox directory")
		role = fs.String("role", "", "worker or signer; journals are separate")
	case "submit-journal-recover":
		state = fs.String("state", "", "new destination; existing state is never overwritten")
		head = fs.String("journal-sha256", "", "exact current journal fingerprint selected for recovery")
	case "submit-journal-status":
	default:
		return fmt.Errorf("unknown journal operation")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("no positional arguments")
	}
	p, err := readPublicationDocument(*profile, sub.MaxDocument)
	if err != nil {
		return err
	}
	if op == "submit-journal-init" {
		err = sub.InitializeJournaled(*state, *journal, *role, p, *profilePin)
	}
	if op == "submit-journal-recover" {
		err = sub.RecoverJournal(ctx, *state, *journal, p, *profilePin, *head)
	}
	if err != nil {
		return err
	}
	status, err := sub.InspectJournal(*journal, p, *profilePin)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(status)
}
