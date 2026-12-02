package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func cmdSubmissionRecovery(ctx context.Context, op string, args []string) error {
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	profile := fs.String("profile", "", "independently enrolled profile")
	profilePin := fs.String("profile-sha256", "", "independent profile fingerprint")
	state := fs.String("state", "", "absolute private outbox directory")
	journal := fs.String("journal", "", "independently stored enrolled recovery journal")
	statePin, output, backup, backupPin := new(string), new(string), new(string), new(string)
	switch op {
	case "submit-seal":
		statePin = fs.String("state-sha256", "", "exact state fingerprint from submit-recovery-status")
		output = fs.String("output", "", "absolute private backup file; never overwritten")
	case "submit-restore":
		backup = fs.String("backup", "", "sealed backup file")
		backupPin = fs.String("backup-sha256", "", "latest backup fingerprint retained independently")
	case "submit-activate":
		statePin = fs.String("state-sha256", "", "exact restored state fingerprint")
	case "submit-recovery-status":
	default:
		return fmt.Errorf("unknown recovery operation")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || !filepath.IsAbs(*state) {
		return fmt.Errorf("absolute state path required; no positional arguments")
	}
	p, err := readPublicationDocument(*profile, sub.MaxDocument)
	if err != nil {
		return err
	}
	if op == "submit-restore" {
		raw, err := readPublicationDocument(*backup, sub.MaxBackup)
		if err != nil {
			return err
		}
		if err = sub.Restore(ctx, *state, p, *profilePin, raw, *backupPin); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"status": "submission-backup-restored", "backup_sha256": *backupPin})
	}
	if op == "submit-seal" && (!filepath.IsAbs(*output) || filepath.Clean(*output) != *output) {
		return fmt.Errorf("absolute canonical backup output required before sealing")
	}
	if op == "submit-seal" && (*output == *state || strings.HasPrefix(*output, filepath.Clean(*state)+string(os.PathSeparator))) {
		return fmt.Errorf("backup output must be separate from the source outbox")
	}
	s, err := sub.OpenJournaled(*state, *journal, p, *profilePin)
	if err != nil {
		return err
	}
	defer s.Close()
	var result any
	switch op {
	case "submit-seal":
		var raw []byte
		raw, err = s.Seal(ctx, *statePin)
		if err == nil {
			err = sub.WriteBackup(*output, raw)
		}
		result = map[string]string{"status": "source-sealed", "backup_sha256": rv.Digest(raw), "source_state_sha256": *statePin}
	case "submit-activate":
		result, err = s.ActivateRecovery(ctx, *statePin, sub.RPC{})
	case "submit-recovery-status":
		var status sub.State
		status, err = s.Status()
		if err == nil {
			b, e := rv.Canonical(status)
			err = e
			phase := "active"
			if status.Recovery != nil {
				phase = status.Recovery.Phase
			}
			result = struct {
				StateSHA256   string `json:"state_sha256"`
				Phase         string `json:"phase"`
				HistoryLength int    `json:"history_length"`
				Pending       bool   `json:"pending"`
			}{rv.Digest(b), phase, status.HistoryLength(), status.Pending != nil}
		}
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
