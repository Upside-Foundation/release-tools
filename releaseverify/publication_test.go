package releaseverify

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPublicationRequiresSelectedBytesAndFreshAuthorization(t *testing.T) {
	for _, mode := range []string{"valid", "unselected", "missing-verifier", "canceled", "modified-artifact", "retired-policy"} {
		t.Run(mode, func(t *testing.T) {
			s, _, _, f := governedInstallation(t, "main", false)
			defer s.Close()
			before, _ := s.Status()
			digest := before.ManifestSHA256
			verifier := storeGovernance(t, s, f)
			var check CheckpointVerifier = verifier
			switch mode {
			case "unselected":
				digest = strings.Repeat("f", 64)
			case "missing-verifier":
				check = nil
			case "canceled":
				check = installationVerifierFunc(func(context.Context, GovernanceRequest, ChainTrust, time.Time) (Checkpoint, error) {
					return Checkpoint{}, fmt.Errorf("canceled plan")
				})
			case "modified-artifact":
				path := filepath.Join(before.Directory, f.m.Artifacts[0].Name)
				if err := os.Chmod(path, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
					t.Fatal(err)
				}
			case "retired-policy":
				// Existing policy-transition suites test authenticated adoption.
				// A changed active authority must also prevent exporting old bytes.
				s.bootstrap.Policy.Components[0].Repository = "example/changed"
			}
			got, err := s.Publication(context.Background(), digest, check)
			if mode != "valid" {
				if err == nil || len(got.Files) != 0 {
					t.Fatalf("publication accepted %s: %v", mode, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if Digest(got.Manifest) != digest || VerifyArtifacts(f.m, got.Files) != nil {
				t.Fatal("wrong publication bytes")
			}
			got.Manifest[0] ^= 1
			got.Files[f.m.Artifacts[0].Name][0] ^= 1
			again, err := s.Publication(context.Background(), digest, storeGovernance(t, s, f))
			if err != nil || Digest(again.Manifest) != digest || VerifyArtifacts(f.m, again.Files) != nil {
				t.Fatal("caller mutated retained state", err)
			}
		})
	}
}

func TestPublicationRefusesOfflineDevStore(t *testing.T) {
	f := installationFixture(t)
	r := newTUF(t, f)
	s, _, _ := newStoreFixture(t, f, r)
	defer s.Close()
	if err := updateFixture(t, s, f, r, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Publication(context.Background(), Digest(canonical(t, f.m)), storeGovernance(t, s, f)); err == nil {
		t.Fatal("offline dev exported publication authority")
	}
}
