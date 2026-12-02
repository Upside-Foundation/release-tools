package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	rm "github.com/Upside-Foundation/release-tools/govmerge/releasemetadata"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func cmdMetadataLifecycle(ctx context.Context, mode string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	config := fs.String("config", "", "independently provisioned metadata lifecycle configuration")
	configPin := fs.String("config-sha256", "", "enrolled lifecycle config fingerprint")
	state := fs.String("state", "", "private metadata state directory; init requires new directory")
	profile := fs.String("profile", "", "pinned candidate preparation profile")
	dir := fs.String("package", "", "selected prepared package directory")
	pin := fs.String("package-sha256", "", "selected prepared package fingerprint")
	root := fs.String("root", "", "independently provisioned TUF root")
	nextRoot := fs.String("next-root", "", "successor TUF root signed by old and new root quorums")
	nextRootPin := fs.String("next-root-sha256", "", "selected successor root fingerprint")
	statePin := fs.String("state-sha256", "", "exact canonical metadata status fingerprint")
	schedule := fs.String("schedule", "", "canonical metadata timing configuration; no release authority changes")
	schedulePin := fs.String("schedule-sha256", "", "selected schedule fingerprint")
	inbox := fs.String("inbox", "", "separate directory of portable metadata signature responses")
	outbox := fs.String("outbox", "", "separate directory of immutable metadata signing requests")
	plan := fs.String("plan-sha256", "", "exact pending plan to activate/reconcile or abandon")
	watch := fs.Bool("watch", false, "repeat bounded scheduler iterations until the command context ends")
	poll := fs.Duration("poll", 15*time.Second, "watch interval, 1s to 1h")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *state == "" {
		return fmt.Errorf("state required; no positional arguments")
	}
	allowed := map[string]bool{"config": true, "config-sha256": true, "state": true}
	switch mode {
	case "release-metadata-init", "release-metadata-status", "release-metadata-archive":
	case "release-metadata-abandon":
		allowed["plan-sha256"] = true
	case "release-metadata-schedule":
		for _, k := range []string{"schedule", "schedule-sha256", "state-sha256"} {
			allowed[k] = true
		}
	case "release-metadata-rotate-root":
		for _, k := range []string{"root", "next-root", "next-root-sha256", "state-sha256"} {
			allowed[k] = true
		}
	case "release-metadata-run", "release-metadata-activate":
		for _, k := range []string{"profile", "package", "package-sha256", "root"} {
			allowed[k] = true
		}
		if mode == "release-metadata-run" {
			for _, k := range []string{"inbox", "outbox", "watch", "poll"} {
				allowed[k] = true
			}
		} else {
			allowed["plan-sha256"] = true
		}
	default:
		return fmt.Errorf("unknown metadata lifecycle command")
	}
	var invalid string
	fs.Visit(func(f *flag.Flag) {
		if !allowed[f.Name] {
			invalid = f.Name
		}
	})
	if invalid != "" {
		return fmt.Errorf("option %s not valid for %s", invalid, mode)
	}
	raw, err := cf.Read(*config, rv.MaxDocument)
	if err != nil {
		return err
	}
	c, err := rm.ParseConfig(raw, *configPin)
	if err != nil {
		return err
	}
	if mode == "release-metadata-init" {
		if err = rm.Initialize(*state, raw, *configPin, time.Now().UTC()); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]string{"state": "initialized", "scope": "candidate metadata transport; not release authority"})
	}
	if *poll < time.Second || *poll > time.Hour {
		return fmt.Errorf("metadata poll interval outside bounds")
	}
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		// Reopen each pass. A restarted process must see the same durable reservation.
		m, e := rm.OpenManager(*state, raw, *configPin)
		if e != nil {
			return e
		}
		var result any
		switch mode {
		case "release-metadata-archive":
			result, e = m.ArchiveHistory()
		case "release-metadata-status":
			result, e = m.Status()
		case "release-metadata-abandon":
			e = m.Abandon(*plan, time.Now().UTC())
			result = map[string]string{"state": "abandoned; reserved versions retained"}
		case "release-metadata-schedule":
			var selected []byte
			selected, e = cf.Read(*schedule, 4096)
			if e == nil {
				result, e = m.ChangeSchedule(selected, *schedulePin, *statePin, time.Now().UTC())
			}
		case "release-metadata-rotate-root":
			var previous, next []byte
			previous, e = cf.Read(*root, rv.MaxDocument)
			if e == nil {
				next, e = cf.Read(*nextRoot, rv.MaxDocument)
			}
			if e == nil {
				result, e = m.RotateRoot(previous, next, *statePin, *nextRootPin, time.Now().UTC())
			}
		default:
			var i rm.Inputs
			var selectedRoot string
			selectedRoot, e = m.CurrentRootPin()
			if e == nil {
				i, e = loadMetadataInputs(*dir, *pin, *profile, c.ProfileSHA256, *root, selectedRoot)
			}
			if e == nil {
				if mode == "release-metadata-activate" {
					result, e = m.Activate(i, *plan, time.Now().UTC())
				} else {
					result, e = m.Cycle(i, *inbox, *outbox, time.Now().UTC())
				}
			}
		}
		m.Close()
		if e != nil {
			return e
		}
		if e = json.NewEncoder(out).Encode(result); e != nil {
			return e
		}
		if !*watch {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(*poll):
		}
	}
}
