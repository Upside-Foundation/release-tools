package submission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func TestProviderArchiveReplayAndRecoveredResponse(t *testing.T) {
	f, packet, api := providerFixture(t)
	d, path := newTestProvider(t, f)
	pin := rv.Digest(packet)
	if _, e := d.SignPacket(context.Background(), packet, pin, api); e != nil {
		t.Fatal(e)
	}
	result, e := d.ArchivePacket(packet, pin)
	if e != nil {
		t.Fatal(e)
	}
	for _, suffix := range []string{".intent.json", ".response.json"} {
		if _, e := os.Stat(filepath.Join(path, result.RequestSHA256+suffix)); !os.IsNotExist(e) {
			t.Fatal("active record not archived", e)
		}
	}
	d.Close()
	d = openTestProvider(t, path, f)
	for range 3 {
		raw, e := d.SignPacket(context.Background(), packet, pin, nil)
		if e != nil || !bytes.Equal(raw, f.signed) {
			t.Fatal("archived response not replayed", e)
		}
	}
	if api.calls != 1 {
		t.Fatal("archive caused a second provider call")
	}
	again, e := d.ArchivePacket(packet, pin)
	if e != nil || again != result {
		t.Fatal("archive retry changed identity", e)
	}
	raw, e := d.ImportResponse(packet, pin, canonical(t, api.response))
	if e != nil || !bytes.Equal(raw, f.signed) {
		t.Fatal("exact response recovery did not reuse archive", e)
	}
	changed := api.response
	changed.SignatureDER = append(bytes.Clone(changed.SignatureDER), 0)
	if _, e = d.ImportResponse(packet, pin, canonical(t, changed)); e == nil {
		t.Fatal("different archived response accepted")
	}
}
func TestProviderArchiveRetainsUnknownOutcomes(t *testing.T) {
	f, packet, api := providerFixture(t)
	d, path := newTestProvider(t, f)
	api.err = fmt.Errorf("reply lost")
	pin := rv.Digest(packet)
	if _, e := d.SignPacket(context.Background(), packet, pin, api); !errors.Is(e, ErrProviderOutcomeUnknown) {
		t.Fatal(e)
	}
	if _, e := d.ArchivePacket(packet, pin); !errors.Is(e, ErrProviderOutcomeUnknown) {
		t.Fatal("unknown outcome erased", e)
	}
	d.Close()
	d = openTestProvider(t, path, f)
	if _, e := d.SignPacket(context.Background(), packet, pin, api); !errors.Is(e, ErrProviderOutcomeUnknown) || api.calls != 1 {
		t.Fatal("unknown request re-signed", e)
	}
	if _, e := d.ImportResponse(packet, pin, canonical(t, api.response)); e != nil {
		t.Fatal(e)
	}
	if _, e := d.ArchivePacket(packet, pin); e != nil {
		t.Fatal("recovered response could not archive", e)
	}
}
func TestProviderArchiveCrashProcess(t *testing.T) {
	path := os.Getenv("PROVIDER_ARCHIVE_TEST_STATE")
	if path == "" {
		t.Skip("subprocess helper")
	}
	f, packet, _ := providerFixture(t)
	d := openTestProvider(t, path, f)
	d.step = func(phase string) {
		if phase == os.Getenv("PROVIDER_ARCHIVE_TEST_PHASE") {
			os.Exit(91)
		}
	}
	_, e := d.ArchivePacket(packet, rv.Digest(packet))
	t.Fatal("archive crash not reached", e)
}
func TestProviderArchiveProcessDeath(t *testing.T) {
	for _, phase := range []string{"provider-archive-files-durable", "provider-archive-index-durable", "provider-archive-active-removed", "provider-archive-complete"} {
		t.Run(phase, func(t *testing.T) {
			f, packet, api := providerFixture(t)
			d, path := newTestProvider(t, f)
			pin := rv.Digest(packet)
			if _, e := d.SignPacket(context.Background(), packet, pin, api); e != nil {
				t.Fatal(e)
			}
			d.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestProviderArchiveCrashProcess$")
			cmd.Env = append(os.Environ(), "PROVIDER_ARCHIVE_TEST_STATE="+path, "PROVIDER_ARCHIVE_TEST_PHASE="+phase)
			out, e := cmd.CombinedOutput()
			if exit, ok := e.(*exec.ExitError); !ok || exit.ExitCode() != 91 {
				t.Fatalf("unexpected crash %v %s", e, out)
			}
			d = openTestProvider(t, path, f)
			raw, e := d.SignPacket(context.Background(), packet, pin, api)
			if e != nil || !bytes.Equal(raw, f.signed) || api.calls != 1 {
				t.Fatal("crash replay failed or re-signed", e)
			}
			if _, e = d.ArchivePacket(packet, pin); e != nil {
				t.Fatal("archive retry failed", e)
			}
		})
	}
}
func TestProviderArchiveDamageCannotSignAgain(t *testing.T) {
	for _, kind := range []string{"intent missing", "response missing", "index changed", "response changed", "directory missing", "directory symlink", "index missing with orphan", "lock missing", "lock replaced", "enrollment missing"} {
		t.Run(kind, func(t *testing.T) {
			f, packet, api := providerFixture(t)
			d, path := newTestProvider(t, f)
			pin := rv.Digest(packet)
			if _, e := d.SignPacket(context.Background(), packet, pin, api); e != nil {
				t.Fatal(e)
			}
			index, e := d.ArchivePacket(packet, pin)
			if e != nil {
				t.Fatal(e)
			}
			dir := filepath.Join(path, "archives", index.RequestSHA256)
			switch kind {
			case "intent missing":
				os.Remove(filepath.Join(dir, "intent.json"))
			case "response missing":
				os.Remove(filepath.Join(dir, "response.json"))
			case "index changed":
				os.WriteFile(filepath.Join(path, index.RequestSHA256+".archive.json"), []byte("{}"), 0600)
			case "response changed":
				os.WriteFile(filepath.Join(dir, "response.json"), []byte("{}"), 0600)
			case "directory missing":
				os.Rename(dir, dir+".retained")
			case "directory symlink":
				os.Rename(dir, dir+".retained")
				os.Symlink(dir+".retained", dir)
			case "index missing with orphan":
				os.Remove(filepath.Join(path, index.RequestSHA256+".archive.json"))
			case "lock missing":
				os.Remove(filepath.Join(path, "lock"))
			case "lock replaced":
				os.Rename(filepath.Join(path, "lock"), filepath.Join(path, "retained-lock"))
				os.WriteFile(filepath.Join(path, "lock"), nil, 0600)
			case "enrollment missing":
				os.Remove(filepath.Join(path, "enrollment.json"))
			}
			if raw, e := d.SignPacket(context.Background(), packet, pin, api); e == nil || len(raw) != 0 || api.calls != 1 {
				t.Fatal("active archive damage permitted signing", e)
			}
			d.Close()
			reopened, e := OpenProvider(path, f.rawProfile, rv.Digest(f.rawProfile), "disposable-fixture-key")
			if e == nil {
				defer reopened.Close()
				raw, e := reopened.SignPacket(context.Background(), packet, pin, api)
				if kind == "lock replaced" {
					if e != nil || !bytes.Equal(raw, f.signed) || api.calls != 1 {
						t.Fatal("new lock handle did not retain archived replay barrier", e)
					}
				} else if e == nil || len(raw) != 0 || api.calls != 1 {
					t.Fatal("archive damage permitted signing after reopen", e)
				}
			}
		})
	}
}
func TestProviderArchiveFreesActiveCapacity(t *testing.T) {
	f, packet, api := providerFixture(t)
	d, _ := newTestProvider(t, f)
	pin := rv.Digest(packet)
	if _, e := d.SignPacket(context.Background(), packet, pin, api); e != nil {
		t.Fatal(e)
	}
	// The other slots are deliberately unresolved retained intents. They are not
	// signed transactions and must remain untouched by archiving this one result.
	for n := 0; n < MaxHistory-1; n++ {
		name := fmt.Sprintf("%064x.intent.json", n)
		if e := d.persist(name, []byte("unresolved capacity fixture"), maxSigningPacket); e != nil {
			t.Fatal(e)
		}
	}
	index, e := d.ArchivePacket(packet, pin)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = readFile(d.box.root, index.RequestSHA256+".intent.json", maxSigningPacket); !os.IsNotExist(e) {
		t.Fatal("completed request still consumed active slot")
	}
	// A different valid request may now reserve a slot; the provider will have an
	// unknown outcome, so the test grants no fabricated successful transaction.
	other := f.request
	other.AccountSequence++
	admission := fixtureDecode[rv.Admission](t, other.Admission)
	signing := signingRequest(f.profile, other, admission.Body, rv.Digest(canonical(t, other)))
	next := canonical(t, DeviceRequest{Schema: "upside-submission-device/1", ProfileSHA256: rv.Digest(f.rawProfile), Signing: signing})
	failure := &fixtureDER{err: fmt.Errorf("no provider result")}
	if _, e = d.SignPacket(context.Background(), next, rv.Digest(next), failure); !errors.Is(e, ErrProviderOutcomeUnknown) || failure.calls != 1 {
		t.Fatal("active capacity not released", e)
	}
	if _, e = d.ArchivePacket(next, rv.Digest(next)); !errors.Is(e, ErrProviderOutcomeUnknown) {
		t.Fatal("unresolved replacement archived", e)
	}
}
