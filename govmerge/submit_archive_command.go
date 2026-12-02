package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// Opens both outboxes exclusively. No signing, reconciliation, broadcasting,
// journal pruning or provider operation occurs.
func cmdSubmitArchive(args []string, out io.Writer) error {
	f := flag.NewFlagSet("submit-archive-jobs", flag.ContinueOnError)
	profile := f.String("profile", "", "enrolled public submission profile")
	profilePin := f.String("profile-sha256", "", "independent profile fingerprint")
	pin := f.String("request-sha256", "", "selected terminal request")
	workerState := f.String("worker-state", "", "stopped worker outbox")
	signerState := f.String("signer-state", "", "stopped signer outbox")
	workerJournal := f.String("worker-journal", "", "enrolled worker journal, if any")
	signerJournal := f.String("signer-journal", "", "enrolled signer journal, if any")
	workerJobs := f.String("worker-jobs", "", "private worker input deliveries")
	signerJobs := f.String("signer-jobs", "", "private signer input deliveries")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || !hf.Digest(*pin) || !hf.Digest(*profilePin) {
		return fmt.Errorf("selected profile and request fingerprints required; no positional arguments")
	}
	paths := []string{*workerState, *signerState, *workerJobs, *signerJobs}
	for _, p := range []string{*workerJournal, *signerJournal} {
		if p != "" {
			paths = append(paths, p)
		}
	}
	if err := hf.Separate(paths...); err != nil {
		return err
	}
	if err := transportInputSeparation([]string{*workerJobs, *signerJobs}, *profile); err != nil {
		return err
	}
	p, err := cf.Read(*profile, sub.MaxDocument)
	if err != nil {
		return err
	}
	worker, err := sub.OpenJournaled(*workerState, *workerJournal, p, *profilePin)
	if err != nil {
		return err
	}
	defer worker.Close()
	signer, err := sub.OpenJournaled(*signerState, *signerJournal, p, *profilePin)
	if err != nil {
		return err
	}
	defer signer.Close()
	var receipts []hf.ArchiveReceipt
	err = worker.WithTerminalRequest(*pin, func(w sub.Record) error {
		return signer.WithTerminalRequest(*pin, func(s sub.Record) error {
			if err := matchingTerminalJobs(w, s); err != nil {
				return err
			}
			var req sub.Request
			if err := json.Unmarshal(w.Request, &req); err != nil {
				return err
			}
			m, err := rv.ParseManifest(req.Manifest)
			if err != nil {
				return err
			}
			for _, dir := range []string{*workerJobs, *signerJobs} {
				files := map[string][]byte{"request.json": w.Request}
				artifacts := map[string][]byte{}
				for _, a := range m.Artifacts {
					name := filepath.Join("artifacts", a.Name)
					b, err := hf.ReadDeliveryMember(dir, *pin, name, rv.MaxArtifact)
					if err != nil {
						return err
					}
					files[name] = b
					artifacts[a.Name] = b
				}
				if err := rv.VerifyArtifacts(m, artifacts); err != nil {
					return err
				}
				receipt, err := hf.ArchiveDelivery(dir, *pin, files)
				if err != nil {
					return err
				}
				receipts = append(receipts, receipt)
			}
			return nil
		})
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		Scope    string              `json:"scope"`
		Archives []hf.ArchiveReceipt `json:"archives"`
	}{"transport-only; outbox and mailbox history retained", receipts})
}

func matchingTerminalJobs(w, s sub.Record) error {
	if !hf.Digest(w.RequestSHA256) || w.RequestSHA256 != s.RequestSHA256 || !bytes.Equal(w.Request, s.Request) || w.Phase != s.Phase {
		return fmt.Errorf("worker and signer terminal requests differ")
	}
	switch w.Phase {
	case "confirmed", "failed":
		if w.Receipt == nil || s.Receipt == nil || !hf.Digest(w.TxSHA256) || w.TxSHA256 != s.TxSHA256 || w.Receipt.ProposalID != s.Receipt.ProposalID || w.Receipt.Height != s.Receipt.Height || w.Receipt.Code != s.Receipt.Code {
			return fmt.Errorf("worker and signer execution outcomes differ")
		}
	case "expired":
		if w.Expiration == nil || s.Expiration == nil {
			return fmt.Errorf("authenticated expiration required in both outboxes")
		}
	default:
		return fmt.Errorf("terminal request required in both outboxes")
	}
	return nil
}
