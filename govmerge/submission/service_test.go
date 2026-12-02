package submission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

type testSigner struct {
	signed []byte
	calls  int
	after  func()
}

func (b *testSigner) Sign(ctx context.Context, s SigningRequest) ([]byte, error) {
	b.calls++
	if b.after != nil {
		b.after()
	}
	return bytes.Clone(b.signed), ctx.Err()
}
func testMailbox(t *testing.T, path string) *Mailbox {
	t.Helper()
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	m, err := OpenMailbox(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m
}
func serviceFixture(t *testing.T) (*outboxFixture, string, string, *fixtureSource, *Mailbox, *Mailbox) {
	t.Helper()
	f := newOutboxFixture(t)
	worker, src := f.initialize()
	signer := filepath.Join(filepath.Dir(worker), "signer")
	if err := Initialize(signer, f.rawProfile, rv.Digest(f.rawProfile)); err != nil {
		t.Fatal(err)
	}
	box := testMailbox(t, filepath.Join(filepath.Dir(worker), "exchange"))
	device := testMailbox(t, filepath.Join(filepath.Dir(worker), "device"))
	return f, worker, signer, src, box, device
}
func TestServicesPortableSigningAndLostResponse(t *testing.T) {
	f, wp, sp, src, box, device := serviceFixture(t)
	worker, signer := f.open(wp), f.open(sp)
	ctx, pin := context.Background(), rv.Digest(f.rawRequest)
	p, err := WorkerStep(ctx, worker, box, f.rawRequest, pin, f.files, src, false)
	if err != nil || p.Phase != "awaiting-signature" {
		t.Fatal(p, err)
	}
	backend := FileDevice{Mailbox: device, ProfileSHA256: rv.Digest(f.rawProfile)}
	p, err = SignerStep(ctx, signer, box, pin, f.files, src, backend)
	if err != nil || p.Phase != "awaiting-device" || src.broadcasts != 0 {
		t.Fatal(p, err)
	}
	b, err := readFile(device.root, pin+".signing.json", maxSigningPacket)
	if err != nil {
		t.Fatal(err)
	}
	packet := fixtureDecode[DeviceRequest](t, b)
	state, _ := worker.Status()
	if !bytes.Equal(canonical(t, packet.Signing), canonical(t, state.Pending.Signing)) || packet.ProfileSHA256 != rv.Digest(f.rawProfile) {
		t.Fatal("signer did not independently reconstruct exact bytes")
	}
	if err = device.PublishSigned(pin, f.signed); err != nil {
		t.Fatal(err)
	}
	p, err = SignerStep(ctx, signer, box, pin, f.files, src, backend)
	if err != nil || p.Phase != "handoff" || src.broadcasts != 0 {
		t.Fatal(p, err)
	}
	if err = signer.Broadcast(ctx, f.files, src, true); err == nil {
		t.Fatal("signer outbox used to broadcast")
	}
	signer.Close()
	signer = f.open(sp)
	// An unrelated nonce cannot be admitted while the first handoff is unresolved.
	other := f.request
	other.AccountSequence++
	raw := canonical(t, other)
	otherPin := rv.Digest(raw)
	if err = box.PublishRequest(rv.Digest(f.rawProfile), raw, otherPin); err != nil {
		t.Fatal(err)
	}
	if _, err = SignerStep(ctx, signer, box, otherPin, f.files, src, backend); err == nil {
		t.Fatal("replaced unresolved signing request")
	}
	src.lost = true
	p, err = WorkerStep(ctx, worker, box, f.rawRequest, pin, f.files, src, false)
	if err == nil || p.Phase != "broadcast" || src.broadcasts != 1 {
		t.Fatal(p, err)
	}
	worker.Close()
	worker = f.open(wp)
	// Confirm without artifacts, signature reissue, or a second broadcast.
	p, err = WorkerStep(ctx, worker, box, f.rawRequest, pin, nil, src, true)
	if err != nil || p.Phase != "confirmed" || p.ProposalID != 7 || src.broadcasts != 1 {
		t.Fatal(p, err)
	}
	p, err = SignerStep(ctx, signer, box, pin, nil, src, backend)
	if err != nil || p.Phase != "confirmed" || src.broadcasts != 1 {
		t.Fatal(p, err)
	}
	if _, err = SignerStep(ctx, signer, box, otherPin, f.files, src, backend); err == nil {
		t.Fatal("same manifest created a second signing request after receipt")
	}
}

func TestProtectedSignerRechecksUntrustedWorker(t *testing.T) {
	for _, mode := range []string{"quorum", "readiness", "artifact", "spend", "profile", "proof", "witness", "expired-after-save", "stale-after-save", "expired-after-device", "wrong-signature", "canceled-after-save", "handoff-expiry"} {
		t.Run(mode, func(t *testing.T) {
			f, _, sp, src, box, _ := serviceFixture(t)
			s := f.open(sp)
			backend := &testSigner{signed: f.signed}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			raw := f.rawRequest
			profilePin := rv.Digest(f.rawProfile)
			switch mode {
			case "quorum":
				r := f.request
				e := fixtureDecode[rv.Evidence](t, r.Evidence)
				e.Maintainers = e.Maintainers[:1]
				r.Evidence = canonical(t, e)
				raw = canonical(t, r)
			case "readiness":
				r := f.request
				ready := fixtureDecode[Readiness](t, r.Readiness)
				ready.Checks[0].Passed = false
				r.Readiness = canonical(t, ready)
				raw = canonical(t, r)
			case "artifact":
				f.files["upside-linux-arm64"] = []byte("substituted")
			case "spend":
				r := f.request
				r.Fee = "999999999"
				raw = canonical(t, r)
			case "profile":
				profilePin = strings.Repeat("a", 64)
			case "proof":
				src.mutateCurrent = func(e *CurrentEvidence) { e.Primary.Query = []byte("{}") }
			case "witness":
				src.mutateCurrent = func(e *CurrentEvidence) { e.Witnesses = nil }
			case "expired-after-save":
				s.step = func(label string) {
					if label == "prepared-durable" {
						f.now = f.now.Add(2 * time.Hour)
					}
				}
			case "stale-after-save":
				s.step = func(label string) {
					if label == "prepared-durable" {
						f.now = f.now.Add(2 * time.Minute)
					}
				}
			case "expired-after-device":
				backend.after = func() { f.now = f.now.Add(2 * time.Hour) }
			case "wrong-signature":
				backend.signed = bytes.Clone(f.signed)
				backend.signed[len(backend.signed)-2] ^= 1
			case "canceled-after-save":
				s.step = func(label string) {
					if label == "prepared-durable" {
						cancel()
					}
				}
			case "handoff-expiry":
				s.step = func(label string) {
					if label == "handoff-durable" {
						f.now = f.now.Add(2 * time.Hour)
					}
				}
			}
			pin := rv.Digest(raw)
			if err := box.PublishRequest(profilePin, raw, pin); err != nil {
				t.Fatal(err)
			}
			if _, err := SignerStep(ctx, s, box, pin, f.files, src, backend); err == nil {
				t.Fatal("unsafe signing request accepted")
			}
			if _, err := box.ReadSigned(pin); !errors.Is(err, ErrAwaitingSignature) {
				t.Fatal("unsafe signature released", err)
			}
			if src.broadcasts != 0 {
				t.Fatal("signer broadcast")
			}
			want := 0
			if mode == "expired-after-device" || mode == "wrong-signature" || mode == "handoff-expiry" {
				want = 1
			}
			if backend.calls != want {
				t.Fatalf("device calls %d, want %d", backend.calls, want)
			}
		})
	}
}

func TestWorkerRejectsSubstitutedResponseAndUnselectedJob(t *testing.T) {
	f, wp, _, src, box, _ := serviceFixture(t)
	s := f.open(wp)
	pin := rv.Digest(f.rawRequest)
	if _, err := WorkerStep(context.Background(), s, box, f.rawRequest, pin, f.files, src, false); err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(f.signed)
	bad[0] ^= 1
	if err := box.PublishSigned(pin, bad); err != nil {
		t.Fatal(err)
	}
	if _, err := WorkerStep(context.Background(), s, box, f.rawRequest, pin, f.files, src, false); err == nil {
		t.Fatal("worker trusted mailbox signature")
	}
	r := f.request
	r.AccountSequence++
	raw := canonical(t, r)
	if _, err := WorkerStep(context.Background(), s, box, raw, rv.Digest(raw), f.files, src, false); err == nil {
		t.Fatal("worker changed reserved nonce")
	}
	if src.broadcasts != 0 {
		t.Fatal("invalid response reached chain")
	}
}

func TestWorkerCrashBeforeSendUsesExplicitExactRetry(t *testing.T) {
	f, wp, sp, src, box, _ := serviceFixture(t)
	w, g := f.open(wp), f.open(sp)
	pin := rv.Digest(f.rawRequest)
	ctx := context.Background()
	if _, err := WorkerStep(ctx, w, box, f.rawRequest, pin, f.files, src, false); err != nil {
		t.Fatal(err)
	}
	if _, err := SignerStep(ctx, g, box, pin, f.files, src, &testSigner{signed: f.signed}); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(filepath.Dir(wp), "absent", "accepted")
	goodPath := src.accepted
	src.accepted = badPath
	if _, err := WorkerStep(ctx, w, box, f.rawRequest, pin, f.files, src, false); err == nil {
		t.Fatal("expected lost send")
	}
	w.Close()
	w = f.open(wp)
	src.accepted = goodPath
	if _, err := WorkerStep(ctx, w, box, f.rawRequest, pin, f.files, src, false); err == nil || src.broadcasts != 1 {
		t.Fatal("implicit resend", err)
	}
	if _, err := WorkerStep(ctx, w, box, f.rawRequest, pin, f.files, src, true); err != nil || src.broadcasts != 2 {
		t.Fatal(err)
	}
	b, err := os.ReadFile(goodPath)
	if err != nil || !bytes.Equal(b, f.signed) {
		t.Fatal("retry changed bytes", err)
	}
	p, err := WorkerStep(ctx, w, box, f.rawRequest, pin, nil, src, true)
	if err != nil || p.Phase != "confirmed" || src.broadcasts != 2 {
		t.Fatal(p, err)
	}
}

func TestMailboxRejectsUnsafeFilesAndIdentityChanges(t *testing.T) {
	for _, mode := range []string{"symlink", "permissions", "directory", "oversize", "different"} {
		t.Run(mode, func(t *testing.T) {
			box := testMailbox(t, filepath.Join(t.TempDir(), "mailbox"))
			pin := strings.Repeat("a", 64)
			path := filepath.Join(box.root.Name(), pin+".txraw")
			var err error
			switch mode {
			case "symlink":
				err = os.Symlink("absent", path)
			case "permissions":
				err = os.WriteFile(path, []byte("bad"), 0644)
			case "directory":
				err = os.Mkdir(path, 0700)
			case "oversize":
				err = os.WriteFile(path, make([]byte, MaxTransaction+1), 0600)
			case "different":
				err = os.WriteFile(path, []byte("old"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = box.PublishSigned(pin, []byte("new")); err == nil {
				t.Fatal("unsafe mailbox file replaced")
			}
		})
	}
}

func TestSignerServiceCrashChild(t *testing.T) {
	base := os.Getenv("SIGNER_CRASH_DIRECTORY")
	if base == "" {
		return
	}
	f := newOutboxFixture(t)
	s := f.open(filepath.Join(base, "signer"))
	box := testMailbox(t, filepath.Join(base, "exchange"))
	device := testMailbox(t, filepath.Join(base, "device"))
	src := &fixtureSource{f: f, accepted: filepath.Join(base, "accepted-transaction")}
	counts := map[string]int{}
	s.step = func(label string) {
		counts[label]++
		if label+":"+strconv.Itoa(counts[label]) == os.Getenv("SIGNER_CRASH_POINT") {
			os.Exit(73)
		}
	}
	if _, err := SignerStep(context.Background(), s, box, rv.Digest(f.rawRequest), f.files, src, FileDevice{Mailbox: device, ProfileSHA256: rv.Digest(f.rawProfile)}); err != nil {
		t.Fatal(err)
	}
}

func TestSignerServiceProcessDeath(t *testing.T) {
	points := []string{"prepared-durable:1", "before-device-sign:1", "after-device-sign:1", "signed-durable:1", "handoff-durable:1", "signature-response-durable:1"}
	for i := 1; i <= 3; i++ {
		for _, label := range []string{"before-rename", "after-rename", "after-sync"} {
			points = append(points, fmt.Sprintf("%s:%d", label, i))
		}
	}
	for _, point := range points {
		t.Run(point, func(t *testing.T) {
			f, wp, sp, src, box, device := serviceFixture(t)
			w := f.open(wp)
			pin := rv.Digest(f.rawRequest)
			if _, err := WorkerStep(context.Background(), w, box, f.rawRequest, pin, f.files, src, false); err != nil {
				t.Fatal(err)
			}
			if err := device.PublishSigned(pin, f.signed); err != nil {
				t.Fatal(err)
			}
			invoke := func(crash string) ([]byte, error) {
				cmd := exec.Command(os.Args[0], "-test.run=^TestSignerServiceCrashChild$")
				cmd.Env = append(os.Environ(), "SIGNER_CRASH_DIRECTORY="+filepath.Dir(sp), "SIGNER_CRASH_POINT="+crash)
				return cmd.CombinedOutput()
			}
			out, err := invoke(point)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 73 {
				t.Fatalf("crash not reached: %v %s", err, out)
			}
			for range 2 {
				if out, err = invoke(""); err != nil {
					t.Fatalf("restart failed: %v %s", err, out)
				}
			}
			signed, err := box.ReadSigned(pin)
			if err != nil || !bytes.Equal(signed, f.signed) {
				t.Fatal("signature changed on retry", err)
			}
			if _, err = WorkerStep(context.Background(), w, box, f.rawRequest, pin, f.files, src, false); err != nil {
				t.Fatal(err)
			}
			if p, err := WorkerStep(context.Background(), w, box, f.rawRequest, pin, nil, src, true); err != nil || p.Phase != "confirmed" || src.broadcasts != 1 {
				t.Fatal(p, err)
			}
		})
	}
}
