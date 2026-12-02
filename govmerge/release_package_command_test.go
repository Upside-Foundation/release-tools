package main

import (
	"bytes"
	rm "github.com/Upside-Foundation/release-tools/govmerge/releasemetadata"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	g "github.com/Upside-Foundation/release-tools/releaseverify/governance"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGovernedPackageCommandAndMetadataLifecycle(t *testing.T) {
	for _, action := range []string{"component-release", "software-upgrade"} {
		t.Run(action, func(t *testing.T) {
			source, request, manifest, _, now := candidateTestFixture(t, action)
			dir := t.TempDir()
			artifacts := filepath.Join(dir, "artifacts")
			if err := os.Mkdir(artifacts, 0700); err != nil {
				t.Fatal(err)
			}
			for _, a := range manifest.Artifacts {
				candidateTestWrite(t, filepath.Join(artifacts, a.Name), candidateTestRead(t, filepath.Join(source, a.Name)))
			}
			profile := candidateTestRead(t, filepath.Join(source, "profile.json"))
			output := filepath.Join(dir, "package")
			args := []string{"--profile", filepath.Join(source, "profile.json"), "--profile-sha256", rv.Digest(profile), "--request", filepath.Join(source, "request.json"), "--request-sha256", rv.Digest(prereleaseCanonical(t, request)), "--proposal-id", "7", "--artifacts", artifacts, "--out", output}
			var result bytes.Buffer
			if err := cmdReleasePackage(args, &result, now); err != nil {
				t.Fatal(err)
			}
			raw := candidateTestRead(t, filepath.Join(output, "package.json"))
			if err := cmdReleasePackage(args, &result, now); err == nil {
				t.Fatal("overwrote completed package")
			}
			if !bytes.Equal(raw, candidateTestRead(t, filepath.Join(output, "package.json"))) {
				t.Fatal("changed existing package")
			}
			candidate := candidateTestDecode[g.ClientCandidate](t, candidateTestRead(t, filepath.Join(output, "client-candidate.json")))
			if candidate.ProposalID != 7 || !bytes.Equal(candidate.Manifest, request.Manifest) || !bytes.Equal(candidate.Admission, request.Admission) {
				t.Fatal("selection changed")
			}
			rootInputs, keys, _ := metadataFixture(t, "dev")
			rootPath := filepath.Join(dir, "root.json")
			candidateTestWrite(t, rootPath, rootInputs.Root)
			i, err := loadMetadataInputs(output, rv.Digest(raw), filepath.Join(source, "profile.json"), rv.Digest(profile), rootPath, rootInputs.RootPin)
			if err != nil {
				t.Fatal(err)
			}
			cfg := prereleaseCanonical(t, rm.Config{Schema: "upside-metadata-lifecycle/1", Deployment: "localnet", ChainID: manifest.ChainID, Channel: "main", ProfileSHA256: i.ProfilePin, RootSHA256: i.RootPin, TargetsSeconds: 600, SnapshotSeconds: 240, TimestampSeconds: 60, RefreshBeforeSeconds: 10})
			state := filepath.Join(dir, "state")
			if err = rm.Initialize(state, cfg, rv.Digest(cfg), now); err != nil {
				t.Fatal(err)
			}
			manager, err := rm.OpenManager(state, cfg, rv.Digest(cfg))
			if err != nil {
				t.Fatal(err)
			}
			defer manager.Close()
			for cycle, at := range []time.Time{now, now.Add(51 * time.Second)} {
				progress, err := manager.Reserve(i, at)
				if err != nil {
					t.Fatal(err)
				}
				for progress.State == "awaiting-signatures" {
					var signatures [][]byte
					for _, key := range keys[progress.Role] {
						signed, err := rm.Sign(i, progress.Request, progress.RequestSHA256, key, at)
						if err != nil {
							t.Fatal(err)
						}
						signatures = append(signatures, signed)
					}
					progress, err = manager.Accept(i, progress.PlanSHA256, signatures, at)
					if err != nil {
						t.Fatal(err)
					}
				}
				if progress.State != "ready-to-activate" {
					t.Fatal(progress.State)
				}
				if _, err = manager.Activate(i, progress.PlanSHA256, at); err != nil {
					t.Fatal(err)
				}
				status, err := manager.Status()
				if err != nil {
					t.Fatal(err)
				}
				if status.Floors != [3]int64{1, 1, int64(cycle + 1)} {
					t.Fatal("wrong version allocation", status.Floors)
				}
			}
			// Fully signed metadata remains insufficient for official mainnet authority.
			p := candidateTestDecode[sub.Profile](t, profile)
			policy, err := rv.ParsePolicy(p.Policy)
			if err != nil {
				t.Fatal(err)
			}
			evidence := candidateTestDecode[rv.Evidence](t, request.Evidence)
			if _, err = rv.VerifyAuthorization(t.Context(), request.Manifest, policy, evidence, rv.Request{ChainID: manifest.ChainID, Channel: "main", NextSequence: manifest.Sequence, Previous: manifest.Previous, Now: now}, nil); err == nil {
				t.Fatal("private metadata bypassed vote")
			}
		})
	}
}

func TestGovernedPackageCommandFailsBeforeCreatingOutput(t *testing.T) {
	source, request, manifest, _, now := candidateTestFixture(t, "component-release")
	for _, mode := range []string{"profile-pin", "request-pin", "proposal", "artifact", "expired", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			artifacts := filepath.Join(dir, "artifacts")
			if err := os.Mkdir(artifacts, 0700); err != nil {
				t.Fatal(err)
			}
			for _, a := range manifest.Artifacts {
				candidateTestWrite(t, filepath.Join(artifacts, a.Name), candidateTestRead(t, filepath.Join(source, a.Name)))
			}
			profile := candidateTestRead(t, filepath.Join(source, "profile.json"))
			pp, rpin, id := rv.Digest(profile), rv.Digest(prereleaseCanonical(t, request)), "7"
			at := now
			switch mode {
			case "profile-pin":
				pp = rv.Digest([]byte("wrong"))
			case "request-pin":
				rpin = rv.Digest([]byte("wrong"))
			case "proposal":
				id = "0"
			case "artifact":
				candidateTestWrite(t, filepath.Join(artifacts, manifest.Artifacts[0].Name), []byte("wrong"))
			case "expired":
				at = at.Add(48 * time.Hour)
			case "symlink":
				path := filepath.Join(artifacts, manifest.Artifacts[0].Name)
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(source, manifest.Artifacts[0].Name), path); err != nil {
					t.Fatal(err)
				}
			}
			output := filepath.Join(dir, "package")
			var result bytes.Buffer
			err := cmdReleasePackage([]string{"--profile", filepath.Join(source, "profile.json"), "--profile-sha256", pp, "--request", filepath.Join(source, "request.json"), "--request-sha256", rpin, "--proposal-id", id, "--artifacts", artifacts, "--out", output}, &result, at)
			if err == nil || result.Len() != 0 {
				t.Fatal("invalid input accepted", err)
			}
			if _, err = os.Lstat(output); !os.IsNotExist(err) {
				t.Fatal("output created before validation", err)
			}
		})
	}
}
