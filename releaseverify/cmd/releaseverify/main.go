// releaseverify inspects canonical manifests and verifies development candidates.
// Governed channels deliberately fail until an authenticated chain adapter ships.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func readDocument(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, rv.MaxDocument+1))
	if len(b) > rv.MaxDocument {
		return nil, fmt.Errorf("document too large")
	}
	return b, err
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: releaseverify inspect|verify|verify-admission|install [flags]")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(io.Discard)
	manifest := f.String("manifest", "", "canonical manifest file (inspect)")
	digest := f.String("digest", "", "exact selected manifest SHA-256")
	policy := f.String("policy", "", "separately trusted local policy")
	policyHash := f.String("policy-sha256", "", "independently enrolled policy SHA-256 (verify-admission)")
	admission := f.String("admission", "", "signed proposal admission record")
	action := f.String("action", "", "expected release action")
	root := f.String("root", "", "separately trusted initial TUF root")
	rootHash := f.String("root-sha256", "", "authenticated initial root SHA-256")
	metadataURL := f.String("metadata-url", "", "HTTPS metadata directory")
	targetsURL := f.String("targets-url", "", "HTTPS target directory")
	cache := f.String("cache", "", "private persistent cache, single process")
	chain := f.String("chain", "", "expected chain identity")
	channel := f.String("channel", "", "expected release channel")
	sequence := f.Uint64("sequence", 0, "next sequence from trusted client state")
	previous := f.String("previous", "", "previous manifest digest or genesis")
	storePath := f.String("store", "", "existing verified persistent store (install)")
	bootstrapHash := f.String("bootstrap-sha256", "", "independently trusted store bootstrap SHA-256")
	destination := f.String("destination", "", "new installation directory beneath a private parent")
	deployment := f.String("deployment", "", "operator-provisioned deployment identity")
	platform := f.String("platform", "", "exact artifact platform (for example linux-arm64)")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	switch args[0] {
	case "verify-admission":
		allowed := map[string]bool{"admission": true, "manifest": true, "digest": true, "policy": true, "policy-sha256": true, "chain": true, "channel": true, "action": true, "sequence": true, "previous": true}
		var unsupported string
		f.Visit(func(v *flag.Flag) {
			if !allowed[v.Name] {
				unsupported = v.Name
			}
		})
		if unsupported != "" {
			return fmt.Errorf("flag --%s is not accepted for verify-admission", unsupported)
		}
		if *admission == "" || *manifest == "" || *digest == "" || *policy == "" || *policyHash == "" || *chain == "" || *channel == "" || *action == "" || *sequence == 0 || *previous == "" {
			return fmt.Errorf("verify-admission requires admission, manifest, digest, policy, policy-sha256, chain, channel, action, sequence and previous")
		}
		pb, err := readDocument(*policy)
		if err != nil {
			return err
		}
		if rv.Digest(pb) != *policyHash {
			return fmt.Errorf("policy fingerprint mismatch")
		}
		p, err := rv.ParsePolicy(pb)
		if err != nil {
			return err
		}
		mb, err := readDocument(*manifest)
		if err != nil {
			return err
		}
		ab, err := readDocument(*admission)
		if err != nil {
			return err
		}
		req := rv.GovernanceRequest{ManifestSHA256: *digest, PolicySHA256: *policyHash, ChainID: *chain, Channel: *channel, Action: *action, Sequence: *sequence, Previous: *previous}
		body, err := rv.VerifyAdmission(ab, mb, p, req, time.Now().UTC())
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"status": "admission-verified-not-release-authorized", "admission_sha256": rv.Digest(ab), "body": body})
	case "install":
		// Installation can only consume the active selection in a locked,
		// previously verified store. There is no approve/hash-only bypass.
		allowed := map[string]bool{"store": true, "bootstrap-sha256": true, "destination": true, "deployment": true, "platform": true}
		var unsupported string
		f.Visit(func(v *flag.Flag) {
			if !allowed[v.Name] {
				unsupported = v.Name
			}
		})
		if unsupported != "" {
			return fmt.Errorf("flag --%s is not accepted for install", unsupported)
		}
		if *storePath == "" || *bootstrapHash == "" || *destination == "" || *deployment == "" || *platform == "" {
			return fmt.Errorf("install requires store, bootstrap-sha256, destination, deployment and platform")
		}
		s, err := rv.OpenStore(*storePath, *bootstrapHash)
		if err != nil {
			return err
		}
		defer s.Close()
		installed, err := s.Install(context.Background(), rv.InstallRequest{Destination: *destination, Deployment: *deployment, Platform: *platform})
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(installed)
	case "inspect":
		b, err := readDocument(*manifest)
		if err != nil {
			return err
		}
		metadata, err := rv.ProposalMetadata(b)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]string{"manifest_sha256": rv.Digest(b), "proposal_metadata": metadata, "status": "structure-only-not-authorized"})
	case "verify":
		if *channel != "dev" {
			return fmt.Errorf("standalone verification is dev-only; use the managed release client for testnet/main")
		}
		pb, err := readDocument(*policy)
		if err != nil {
			return err
		}
		p, err := rv.ParsePolicy(pb)
		if err != nil {
			return err
		}
		rb, err := readDocument(*root)
		if err != nil {
			return err
		}
		r, err := rv.OpenRepository(*metadataURL, *targetsURL, *cache, rb, *rootHash, false)
		if err != nil {
			return err
		}
		req := rv.Request{ChainID: *chain, Channel: *channel, NextSequence: *sequence, Previous: *previous, Now: time.Now().UTC()}
		_, files, err := r.FetchRelease(context.Background(), *digest, p, req, nil)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"manifest_sha256": *digest, "artifacts": len(files), "status": "verified-not-installed"})
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "releaseverify:", err)
		os.Exit(1)
	}
}
