package submission

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func TestReplayProviderQualification(t *testing.T) {
	dir := os.Getenv("SUBMISSION_PROVIDER_REPLAY_DIR")
	if dir == "" {
		t.Skip("set public provider qualification capture")
	}
	read := func(name string) []byte {
		t.Helper()
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	sums := read("SHA256SUMS")
	if rv.Digest(sums) != "6339df80e8aaa4d27235e81ad5375f6229234dc3b86ce253c5443e58c209fc25" {
		t.Fatal("changed capture inventory")
	}
	seen := map[string]bool{"SHA256SUMS": true}
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		hash, name, ok := strings.Cut(line, "  ")
		if !ok || name != filepath.Base(name) || seen[name] || rv.Digest(read(name)) != hash {
			t.Fatal("changed capture member", name)
		}
		seen[name] = true
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !seen[entry.Name()] {
			t.Fatal("unexpected capture member")
		}
	}
	profile := read("profile.json")
	for _, action := range []string{"component-release", "software-upgrade"} {
		packet, response := read(action+"-device-request.json"), read(action+"-provider-response.json")
		report, raw, err := providerTransaction(profile, rv.Digest(profile), packet, rv.Digest(packet), "disposable-fixture-key", response)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, read(action+"-signed.bin")) || !bytes.Equal(canonical(t, report), read(action+"-provider-check.json")) || report.Scope != "signature-compatibility-only" || !report.NormalizedHighS {
			t.Fatal("provider conversion replay changed")
		}
		command := fixtureDecode[ProviderSignatureCheck](t, read(action+"-provider-command.json"))
		if command != report {
			t.Fatal("command disagrees with conversion")
		}
		bad := fixtureDecode[ProviderSignature](t, response)
		bad.SignatureDER[len(bad.SignatureDER)-1] ^= 1
		if _, err := CheckProviderSignature(profile, rv.Digest(profile), packet, rv.Digest(packet), bad.KeyID, canonical(t, bad)); err == nil {
			t.Fatal("changed signature accepted")
		}
	}
	for _, role := range []string{"worker", "signer"} {
		parent := t.TempDir()
		if err := os.Chmod(parent, 0700); err != nil {
			t.Fatal(err)
		}
		journal, path := filepath.Join(parent, "journal"), filepath.Join(parent, "outbox")
		env := fixtureDecode[envelope](t, read("final-"+role+"-journal.json"))
		local := "final-state.json"
		if role == "signer" {
			local = "final-signer-state.json"
		}
		if !bytes.Equal(canonical(t, env.State), read(local)) {
			t.Fatal("journal and local state differ")
		}
		for _, dir := range []string{path, journal} {
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "state.json"), read("final-"+role+"-journal.json"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "lock"), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		s, err := OpenJournaled(path, journal, profile, rv.Digest(profile))
		if err != nil {
			t.Fatal("historical receipts and activation", err)
		}
		if s.state.Pending != nil || len(s.state.History) != 3 || s.state.History[1].Receipt.ProposalID != 1 || s.state.History[2].Receipt.ProposalID != 2 {
			t.Fatal("unexpected proposal history")
		}
		s.Close()
	}
}
