package submission

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// Explicit disposable tmpfs only. Never run against a production directory.
func TestProviderDeviceFullFilesystem(t *testing.T) {
	root := os.Getenv("SUBMISSION_FAILURE_ROOT")
	if root == "" {
		t.Skip("set a new private root on a dedicated <=16 MiB tmpfs")
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		t.Fatal("canonical disposable path required")
	}
	var fs syscall.Statfs_t
	if e := syscall.Statfs(filepath.Dir(root), &fs); e != nil {
		t.Fatal(e)
	}
	size := uint64(fs.Bsize) * fs.Blocks
	if fs.Type != 0x01021994 || size > 16<<20 || size < 1<<20 {
		t.Fatal("dedicated bounded tmpfs required")
	}
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	for _, phase := range []string{"intent", "response"} {
		t.Run(phase, func(t *testing.T) {
			f, packet, api := providerFixture(t)
			parent := filepath.Join(root, phase)
			if e := os.Mkdir(parent, 0700); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(parent, "state")
			if e := InitializeProvider(path, f.rawProfile, rv.Digest(f.rawProfile), "disposable-fixture-key"); e != nil {
				t.Fatal(e)
			}
			d := openTestProvider(t, path, f)
			var filler *os.File
			fill := func() {
				var e error
				filler, e = os.OpenFile(filepath.Join(parent, "filler"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if e != nil {
					t.Fatal(e)
				}
				block := make([]byte, 64<<10)
				for written := 0; written < 32<<20; written += len(block) {
					if _, e = filler.Write(block); e != nil {
						if !errors.Is(e, syscall.ENOSPC) {
							t.Fatal(e)
						}
						return
					}
				}
				t.Fatal("filesystem did not fill within test bound")
			}
			if phase == "intent" {
				fill()
			} else {
				api.after = fill
			}
			raw, e := d.SignPacket(context.Background(), packet, rv.Digest(packet), api)
			if e == nil || len(raw) != 0 || !errors.Is(e, syscall.ENOSPC) {
				t.Fatal("full filesystem did not stop release", e)
			}
			if phase == "intent" && api.calls != 0 || phase == "response" && api.calls != 1 {
				t.Fatal("provider call order", api.calls)
			}
			// Free only this test's filler; persistence failures require reopening.
			if e = filler.Truncate(0); e != nil {
				t.Fatal(e)
			}
			filler.Close()
			if _, e = d.SignPacket(context.Background(), packet, rv.Digest(packet), api); e == nil {
				t.Fatal("uncertain writer reused")
			}
			d.Close()
			d = openTestProvider(t, path, f)
			api.after = nil
			if phase == "response" {
				if _, e = d.SignPacket(context.Background(), packet, rv.Digest(packet), api); !errors.Is(e, ErrProviderOutcomeUnknown) {
					t.Fatal(e)
				}
				raw, e = d.ImportResponse(packet, rv.Digest(packet), canonical(t, api.response))
				if e != nil || !bytes.Equal(raw, f.signed) {
					t.Fatal(e)
				}
			} else {
				raw, e = d.SignPacket(context.Background(), packet, rv.Digest(packet), api)
				if e != nil || !bytes.Equal(raw, f.signed) {
					t.Fatal(e)
				}
			}
			if api.calls != 1 {
				t.Fatal("extra provider call after storage recovery")
			}
		})
	}
}
