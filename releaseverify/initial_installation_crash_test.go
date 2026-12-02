package releaseverify

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

type initialProcessInput struct {
	Path, Pin, URL, Stage string
	Manifest              []byte
	Next                  Checkpoint
}

func TestInitialInstallationProcess(t *testing.T) {
	path := os.Getenv("INITIAL_INSTALLATION_TEST_INPUT")
	if path == "" {
		t.Skip("subprocess helper")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var input initialProcessInput
	if err = json.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(input.Path, input.Pin)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := ParseManifest(input.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	v := completedCheckpointFixture{checkpointFixture: &checkpointFixture{expected: GovernanceRequest{Digest(input.Manifest), m.PolicySHA256, m.ChainID, m.Channel, m.Action, m.Sequence, m.Previous}, trust: s.currentTrust(), next: input.Next}}
	s.afterStep = func(stage string) {
		if stage == input.Stage {
			os.Exit(23)
		}
	}
	if err := s.InitialInstallation(context.Background(), input.Manifest, RepositoryLocation{input.URL + "/metadata", input.URL + "/targets", true}, v); err != nil {
		t.Fatal(err)
	}
	t.Fatal("initial-installation crash point not reached")
}

func TestInitialInstallationProcessRecovery(t *testing.T) {
	for _, stage := range []string{"artifacts-saved", "before-activation", "after-activation"} {
		t.Run(stage, func(t *testing.T) {
			f, r, s, path, pin := initialFixture(t, "main", "software-upgrade", true)
			manifest := canonical(t, f.m)
			v := storeGovernance(t, s, f)
			input := initialProcessInput{path, pin, r.server.URL, stage, manifest, v.next}
			filename := filepath.Join(t.TempDir(), "input.json")
			if err := os.WriteFile(filename, canonical(t, input), 0600); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestInitialInstallationProcess$")
			cmd.Env = append(os.Environ(), "INITIAL_INSTALLATION_TEST_INPUT="+filename)
			out, err := cmd.CombinedOutput()
			if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 23 {
				t.Fatalf("wanted process death: %v %s", err, out)
			}
			s, err = OpenStore(path, pin)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			st, err := s.Status()
			if err != nil {
				t.Fatal(err)
			}
			verifier := completedCheckpointFixture{checkpointFixture: storeGovernance(t, s, f)}
			if stage == "after-activation" {
				if st.Sequence != 7 || st.ManifestSHA256 != Digest(manifest) {
					t.Fatal("committed initial baseline lost")
				}
				if err := s.InitialInstallation(context.Background(), manifest, location(r), verifier); err == nil {
					t.Fatal("retry reset committed baseline")
				}
			} else {
				if st.Sequence != 0 || st.ManifestSHA256 != "genesis" {
					t.Fatal("uncommitted baseline selected")
				}
				if err := s.InitialInstallation(context.Background(), manifest, location(r), verifier); err != nil {
					t.Fatal("initial retry", err)
				}
				if verifier.calls != 2 {
					t.Fatal("retry did not refresh authorization")
				}
			}
		})
	}
}
