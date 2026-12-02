package submission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"golang.org/x/crypto/sha3"
)

type fixtureDER struct {
	response ProviderSignature
	calls    int
	err      error
	digest   []byte
	after    func()
}
type unavailableProvider struct{ *fixtureDER }

func (unavailableProvider) Ready(context.Context) error { return fmt.Errorf("session unavailable") }
func (f *fixtureDER) SignDigest(ctx context.Context, b []byte) (ProviderSignature, error) {
	f.calls++
	f.digest = bytes.Clone(b)
	if f.after != nil {
		f.after()
	}
	return f.response, f.err
}
func providerFixture(t *testing.T) (*outboxFixture, []byte, *fixtureDER) {
	t.Helper()
	f := newOutboxFixture(t)
	a := fixtureDecode[rv.Admission](t, f.request.Admission)
	s := signingRequest(f.profile, f.request, a.Body, rv.Digest(f.rawRequest))
	packet := canonical(t, DeviceRequest{Schema: "upside-submission-device/1", ProfileSHA256: rv.Digest(f.rawProfile), Signing: s})
	return f, packet, &fixtureDER{response: fixtureDecode[ProviderSignature](t, publicProviderResponse(t, f.signed, true))}
}
func openTestProvider(t *testing.T, path string, f *outboxFixture) *ProviderDevice {
	t.Helper()
	d, e := OpenProvider(path, f.rawProfile, rv.Digest(f.rawProfile), "disposable-fixture-key")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { d.Close() })
	return d
}
func newTestProvider(t *testing.T, f *outboxFixture) (*ProviderDevice, string) {
	t.Helper()
	parent := t.TempDir()
	os.Chmod(parent, 0700)
	path := filepath.Join(parent, "provider")
	if e := InitializeProvider(path, f.rawProfile, rv.Digest(f.rawProfile), "disposable-fixture-key"); e != nil {
		t.Fatal(e)
	}
	return openTestProvider(t, path, f), path
}
func TestProviderDeviceDurableReplay(t *testing.T) {
	f, packet, api := providerFixture(t)
	d, path := newTestProvider(t, f)
	pin := rv.Digest(packet)
	raw, e := d.SignPacket(context.Background(), packet, pin, api)
	if e != nil || !bytes.Equal(raw, f.signed) {
		t.Fatal(e)
	}
	p := fixtureDecode[DeviceRequest](t, packet)
	h := sha3.NewLegacyKeccak256()
	h.Write(p.Signing.SignDoc)
	if !bytes.Equal(h.Sum(nil), api.digest) {
		t.Fatal("provider signed a different digest")
	}
	d.Close()
	d = openTestProvider(t, path, f)
	for range 3 {
		got, e := d.SignPacket(context.Background(), packet, pin, api)
		if e != nil || !bytes.Equal(raw, got) {
			t.Fatal(e)
		}
	}
	if api.calls != 1 {
		t.Fatal("re-signed durable response", api.calls)
	}
	if _, e := OpenProvider(path, f.rawProfile, rv.Digest(f.rawProfile), "disposable-fixture-key"); e == nil {
		t.Fatal("concurrent device acquired state")
	}
}
func TestProviderDeviceUnknownOutcomeAndRecovery(t *testing.T) {
	for _, mode := range []string{"lost-reply", "bad-signature", "cancel-after-sign"} {
		t.Run(mode, func(t *testing.T) {
			f, packet, api := providerFixture(t)
			d, path := newTestProvider(t, f)
			good := canonical(t, api.response)
			pin := rv.Digest(packet)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "lost-reply":
				api.err = fmt.Errorf("lost reply")
			case "bad-signature":
				api.response.SignatureDER = []byte("bad")
			case "cancel-after-sign":
				api.after = cancel
			}
			if raw, e := d.SignPacket(ctx, packet, pin, api); e == nil || len(raw) != 0 {
				t.Fatal("unsafe response released", e)
			}
			d.Close()
			d = openTestProvider(t, path, f)
			raw, e := d.SignPacket(context.Background(), packet, pin, api)
			if mode == "cancel-after-sign" {
				if e != nil || !bytes.Equal(raw, f.signed) {
					t.Fatal(e)
				}
			} else {
				if !errors.Is(e, ErrProviderOutcomeUnknown) {
					t.Fatal(e)
				}
				raw, e = d.ImportResponse(packet, pin, good)
				if e != nil || !bytes.Equal(raw, f.signed) {
					t.Fatal(e)
				}
			}
			if api.calls != 1 {
				t.Fatal("retried unknown provider operation")
			}
		})
	}
}
func TestProviderDeviceRejectsChanges(t *testing.T) {
	for _, mode := range []string{"packet-pin", "profile", "chain", "identity-collision", "response-substitution", "orphan-response", "no-provider", "cancel-before", "state-missing", "enrollment-key"} {
		t.Run(mode, func(t *testing.T) {
			f, packet, api := providerFixture(t)
			d, path := newTestProvider(t, f)
			pin := rv.Digest(packet)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var backend DERProvider = api
			switch mode {
			case "packet-pin":
				pin = rv.Digest([]byte("other"))
			case "profile", "chain":
				p := fixtureDecode[DeviceRequest](t, packet)
				if mode == "profile" {
					p.ProfileSHA256 = rv.Digest([]byte("other"))
				} else {
					p.Signing.ChainID = "other"
				}
				packet = canonical(t, p)
				pin = rv.Digest(packet)
			case "identity-collision", "response-substitution":
				if _, e := d.SignPacket(ctx, packet, pin, api); e != nil {
					t.Fatal(e)
				}
				if mode == "response-substitution" {
					other := publicProviderResponse(t, f.signed, false)
					if _, e := d.ImportResponse(packet, pin, other); e == nil {
						t.Fatal("replaced response")
					}
					return
				}
				p := fixtureDecode[DeviceRequest](t, packet)
				p.Signing.SignDoc = append(p.Signing.SignDoc, 0)
				packet = canonical(t, p)
				pin = rv.Digest(packet)
			case "orphan-response":
				id := rv.Digest(f.rawRequest)
				if e := d.box.write(id+".response.json", canonical(t, api.response), 8192); e != nil {
					t.Fatal(e)
				}
			case "no-provider":
				backend = nil
			case "cancel-before":
				cancel()
			case "state-missing":
				d.Close()
				os.Rename(path, path+"-lost")
				if _, e := OpenProvider(path, f.rawProfile, rv.Digest(f.rawProfile), "disposable-fixture-key"); e == nil {
					t.Fatal("state auto initialized")
				}
				return
			case "enrollment-key":
				d.Close()
				if _, e := OpenProvider(path, f.rawProfile, rv.Digest(f.rawProfile), "other-key"); e == nil {
					t.Fatal("changed enrolled key")
				}
				return
			}
			calls := api.calls
			if raw, e := d.SignPacket(ctx, packet, pin, backend); e == nil || len(raw) != 0 {
				t.Fatal("accepted changed inputs")
			}
			if api.calls != calls {
				t.Fatal("invalid input called provider")
			}
		})
	}
}
func TestProviderDeviceConcurrentCalls(t *testing.T) {
	f, packet, api := providerFixture(t)
	d, _ := newTestProvider(t, f)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			raw, e := d.SignPacket(context.Background(), packet, rv.Digest(packet), api)
			if e != nil || !bytes.Equal(raw, f.signed) {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	if api.calls != 1 {
		t.Fatal("concurrent signing", api.calls)
	}
}
func TestProviderDeviceUnavailableSessionDoesNotReserve(t *testing.T) {
	f, packet, api := providerFixture(t)
	d, _ := newTestProvider(t, f)
	if _, e := d.SignPacket(context.Background(), packet, rv.Digest(packet), unavailableProvider{api}); e == nil {
		t.Fatal("missing session accepted")
	}
	if _, e := d.box.root.Stat(rv.Digest(f.rawRequest) + ".intent.json"); !os.IsNotExist(e) {
		t.Fatal("local credential error reserved intent")
	}
	raw, e := d.SignPacket(context.Background(), packet, rv.Digest(packet), api)
	if e != nil || !bytes.Equal(raw, f.signed) || api.calls != 1 {
		t.Fatal(e, api.calls)
	}
}
func TestProviderDeviceCrashRecovery(t *testing.T) {
	for _, point := range []string{"provider-intent-durable", "before-provider-call", "after-provider-call", "provider-response-durable", "before-provider-return"} {
		t.Run(point, func(t *testing.T) {
			f, packet, api := providerFixture(t)
			d, path := newTestProvider(t, f)
			d.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestProviderDeviceCrashChild$")
			cmd.Env = append(os.Environ(), "UPSIDE_PROVIDER_CHILD="+path, "UPSIDE_PROVIDER_CRASH="+point)
			if b, e := cmd.CombinedOutput(); e == nil {
				t.Fatal("child did not crash", string(b))
			} else if x, ok := e.(*exec.ExitError); !ok || x.ExitCode() != 73 {
				t.Fatal(e, string(b))
			}
			d = openTestProvider(t, path, f)
			raw, e := d.SignPacket(context.Background(), packet, rv.Digest(packet), api)
			if point == "provider-response-durable" || point == "before-provider-return" {
				if e != nil || !bytes.Equal(raw, f.signed) {
					t.Fatal(e)
				}
			} else {
				if !errors.Is(e, ErrProviderOutcomeUnknown) {
					t.Fatal(e)
				}
				if _, e = d.ImportResponse(packet, rv.Digest(packet), canonical(t, api.response)); e != nil {
					t.Fatal(e)
				}
			}
			if api.calls != 0 {
				t.Fatal("recovery issued new signature")
			}
		})
	}
}
func TestProviderDeviceCrashChild(t *testing.T) {
	path := os.Getenv("UPSIDE_PROVIDER_CHILD")
	if path == "" {
		t.Skip("subprocess only")
	}
	f, packet, api := providerFixture(t)
	d := openTestProvider(t, path, f)
	d.step = func(s string) {
		if s == os.Getenv("UPSIDE_PROVIDER_CRASH") {
			os.Exit(73)
		}
	}
	if _, e := d.SignPacket(context.Background(), packet, rv.Digest(packet), api); e != nil {
		t.Fatal(e)
	}
}
