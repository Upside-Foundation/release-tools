package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func cmdSubmission(ctx context.Context, op string, args []string) error {
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	profile := fs.String("profile", "", "independently provisioned submission profile")
	profilePin := fs.String("profile-sha256", "", "independent profile fingerprint")
	state := fs.String("state", "", "dedicated private submission outbox directory")
	journal := fs.String("journal", "", "independently stored enrolled recovery journal")
	request := fs.String("request", "", "canonical approved submission request")
	requestPin := fs.String("request-sha256", "", "selected request fingerprint")
	artifacts := fs.String("artifacts", "", "complete candidate artifact directory")
	signed := fs.String("signed", "", "exact raw signed protobuf transaction")
	retry := fs.Bool("retry-exact", false, "after reconciliation, permit resending only the retained transaction bytes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || !filepath.IsAbs(*state) {
		return fmt.Errorf("absolute outbox state path required; no positional arguments")
	}
	p, err := readPublicationDocument(*profile, sub.MaxDocument)
	if err != nil {
		return err
	}
	if op == "submit-init" {
		if *journal != "" {
			return fmt.Errorf("use submit-journal-init for enrolled journals")
		}
		if err = sub.Initialize(*state, p, *profilePin); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"status": "submission-outbox-initialized"})
	}
	s, err := sub.OpenJournaled(*state, *journal, p, *profilePin)
	if err != nil {
		return err
	}
	defer s.Close()
	var result any
	if op == "submit-status" {
		result, err = s.Status()
	} else if op == "submit-reconcile" {
		result, err = s.Reconcile(ctx, sub.RPC{})
	} else if op == "submit-expire" {
		result, err = s.ResolveExpired(ctx, *requestPin, sub.RPC{})
	} else {
		var raw []byte
		if op == "submit-prepare" {
			raw, err = readPublicationDocument(*request, sub.MaxDocument)
		} else {
			var status sub.State
			status, err = s.Status()
			if err == nil {
				if status.Pending == nil {
					return fmt.Errorf("no pending proposal")
				}
				raw = status.Pending.Request
			}
		}
		if err != nil {
			return err
		}
		var req sub.Request
		if err = json.Unmarshal(raw, &req); err != nil {
			return err
		}
		var m rv.Manifest
		m, err = rv.ParseManifest(req.Manifest)
		if err != nil {
			return err
		}
		if *artifacts == "" {
			return fmt.Errorf("complete artifact directory required")
		}
		files := map[string][]byte{}
		for _, a := range m.Artifacts {
			b, e := readPublicationDocument(filepath.Join(*artifacts, a.Name), rv.MaxArtifact)
			if e != nil {
				return e
			}
			files[a.Name] = b
		}
		switch op {
		case "submit-prepare":
			result, err = s.Prepare(ctx, raw, *requestPin, files, sub.RPC{})
		case "submit-import":
			var b []byte
			b, err = readPublicationDocument(*signed, sub.MaxTransaction)
			if err == nil {
				err = s.ImportSigned(ctx, b, files, sub.RPC{})
			}
			if err == nil {
				result, err = s.Status()
			}
		case "submit-broadcast":
			err = s.Broadcast(ctx, files, sub.RPC{}, *retry)
			if err == nil {
				result, err = s.Status()
			}
		default:
			return fmt.Errorf("unknown submission operation")
		}
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
