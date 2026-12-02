package submission

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func prepareSigned(t *testing.T, f *outboxFixture, s *Store, src Source) {
	t.Helper()
	ctx := context.Background()
	if _, err := s.Prepare(ctx, f.rawRequest, rv.Digest(f.rawRequest), f.files, src); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportSigned(ctx, f.signed, f.files, src); err != nil {
		t.Fatal(err)
	}
}
func TestLostBroadcastResponseReconcilesAfterRestart(t *testing.T) {
	f := newOutboxFixture(t)
	path, src := f.initialize()
	src.lost = true
	s := f.open(path)
	prepareSigned(t, f, s, src)
	if _, err := s.Prepare(context.Background(), f.rawRequest, rv.Digest(f.rawRequest), f.files, src); err == nil {
		t.Fatal("exported new signing request after import")
	}
	if err := s.Broadcast(context.Background(), f.files, src, false); err == nil {
		t.Fatal("expected lost response")
	}
	s.Close()
	s = f.open(path)
	if err := s.Broadcast(context.Background(), f.files, src, true); err != nil {
		t.Fatal(err)
	}
	state, err := s.Status()
	if err != nil || state.Pending != nil || len(state.History) != 1 || state.History[0].Receipt.ProposalID != 7 || src.broadcasts != 1 {
		t.Fatalf("duplicate or missing submission: %v %#v", err, state)
	}
	s.Close()
	s = f.open(path)
	receipt, err := s.Reconcile(context.Background(), nil)
	if err != nil || receipt.ProposalID != 7 {
		t.Fatal(err)
	}
	if _, err = s.Prepare(context.Background(), f.rawRequest, rv.Digest(f.rawRequest), f.files, src); err == nil {
		t.Fatal("terminal candidate redeposited")
	}
}
func TestSubmissionFailClosedBeforeDeposit(t *testing.T) {
	for _, mode := range []string{"missing-artifact", "artifact-substitution", "quorum-loss", "readiness-substitution", "wrong-spend", "expired", "missing-source", "typed-nil-source", "policy-proof", "witness", "expired-after-network", "expired-after-intent"} {
		t.Run(mode, func(t *testing.T) {
			f := newOutboxFixture(t)
			path, src := f.initialize()
			s := f.open(path)
			ctx := context.Background()
			raw := f.rawRequest
			files := f.files
			var source Source = src
			switch mode {
			case "missing-artifact":
				files = nil
			case "artifact-substitution":
				files["upside-linux-arm64"] = []byte("wrong")
			case "quorum-loss":
				r := f.request
				e := fixtureDecode[rv.Evidence](t, r.Evidence)
				e.Maintainers = e.Maintainers[:1]
				r.Evidence = canonical(t, e)
				raw = canonical(t, r)
			case "readiness-substitution":
				r := f.request
				ready := fixtureDecode[Readiness](t, r.Readiness)
				ready.Checks[0].Passed = false
				r.Readiness = canonical(t, ready)
				raw = canonical(t, r)
			case "wrong-spend":
				r := f.request
				r.Fee = "999999"
				raw = canonical(t, r)
			case "expired":
				f.now = f.now.Add(2 * time.Hour)
			case "missing-source":
				source = nil
			case "typed-nil-source":
				var nilSource *fixtureSource
				source = nilSource
			case "policy-proof":
				src.mutateCurrent = func(e *CurrentEvidence) { e.Primary.Query = []byte("{}") }
			case "witness":
				src.mutateCurrent = func(e *CurrentEvidence) { e.Witnesses = nil }
			case "expired-after-network":
				src.afterCurrent = func() { f.now = f.now.Add(2 * time.Hour) }
			case "expired-after-intent":
				prepareSigned(t, f, s, src)
				s.step = func(label string) {
					if label == "broadcast-intent-durable" {
						f.now = f.now.Add(2 * time.Hour)
					}
				}
			}
			var err error
			if mode == "expired-after-intent" {
				err = s.Broadcast(ctx, files, source, false)
			} else {
				_, err = s.Prepare(ctx, raw, rv.Digest(raw), files, source)
			}
			if err == nil || src.broadcasts != 0 {
				t.Fatalf("unsafe submission: err=%v broadcasts=%d", err, src.broadcasts)
			}
		})
	}
}
func TestOutboxLockUnknownOutcomeAndImmutableTransaction(t *testing.T) {
	f := newOutboxFixture(t)
	path, src := f.initialize()
	s := f.open(path)
	if other, err := Open(path, f.rawProfile, rv.Digest(f.rawProfile)); err == nil {
		other.Close()
		t.Fatal("second writer acquired same outbox")
	}
	prepareSigned(t, f, s, src)
	wrong := bytes.Clone(f.signed)
	wrong[len(wrong)-1] ^= 1
	if s.ImportSigned(context.Background(), wrong, f.files, src) == nil {
		t.Fatal("replaced signed bytes")
	}
	// No response and no lookup must not create another transaction. The caller
	// may explicitly resend the retained bytes; it cannot change fees or nonce.
	s.step = func(label string) {
		if label == "broadcast-intent-durable" {
			s.step = nil
		}
	}
	src.accepted = filepath.Join(path, "missing-directory", "transaction")
	if s.Broadcast(context.Background(), f.files, src, false) == nil {
		t.Fatal("expected remote error")
	}
	calls := src.broadcasts
	if s.Broadcast(context.Background(), f.files, src, false) == nil || src.broadcasts != calls {
		t.Fatal("implicitly retried unresolved transaction")
	}
	src.accepted = filepath.Join(filepath.Dir(path), "accepted-transaction")
	if err := s.Broadcast(context.Background(), f.files, src, true); err != nil {
		t.Fatal(err)
	}
	accepted, err := os.ReadFile(src.accepted)
	if err != nil || !bytes.Equal(accepted, f.signed) {
		t.Fatal("retry changed transaction")
	}
}

func TestSubmissionProcessDeathRecovery(t *testing.T) {
	for _, stage := range []string{"prepare", "import", "broadcast", "receipt"} {
		points := []string{"before-rename", "after-rename", "after-sync"}
		switch stage {
		case "prepare":
			points = append(points, "prepared-durable")
		case "import":
			points = append(points, "signed-durable")
		case "broadcast":
			points = append(points, "broadcast-intent-durable", "after-broadcast")
		case "receipt":
			points = append(points, "before-receipt", "receipt-durable")
		}
		for _, point := range points {
			t.Run(stage+"/"+point, func(t *testing.T) {
				f := newOutboxFixture(t)
				path, src := f.initialize()
				cmd := exec.Command(os.Args[0], "-test.run=^TestSubmissionCrashChild$")
				cmd.Env = []string{"PATH=/usr/bin:/bin", "SUBMISSION_CRASH_PATH=" + path, "SUBMISSION_CRASH_STAGE=" + stage, "SUBMISSION_CRASH_POINT=" + point}
				out, err := cmd.CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 72 {
					t.Fatalf("child did not hit crash point: %v %s", err, out)
				}
				s := f.open(path)
				state, err := s.Status()
				if err != nil {
					t.Fatal(err)
				}
				if state.Pending == nil && len(state.History) == 0 {
					if _, err = s.Prepare(context.Background(), f.rawRequest, rv.Digest(f.rawRequest), f.files, src); err != nil {
						t.Fatal(err)
					}
				}
				state, _ = s.Status()
				if state.Pending != nil && state.Pending.Phase == "prepared" {
					if err = s.ImportSigned(context.Background(), f.signed, f.files, src); err != nil {
						t.Fatal(err)
					}
				}
				state, _ = s.Status()
				if state.Pending != nil {
					if err = s.Broadcast(context.Background(), f.files, src, true); err != nil {
						t.Fatal(err)
					}
					if _, err = s.Reconcile(context.Background(), src); err != nil {
						t.Fatal(err)
					}
				}
				state, _ = s.Status()
				if state.Pending != nil || len(state.History) != 1 || state.History[0].Receipt.ProposalID != 7 {
					t.Fatalf("bad recovered state: %#v", state)
				}
				if stage == "receipt" || point == "after-broadcast" {
					if src.broadcasts != 0 {
						t.Fatal("rebroadcast despite authenticated prior acceptance")
					}
				}
				s.Close()
				s = f.open(path)
				if _, err = s.Status(); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}
func TestSubmissionCrashChild(t *testing.T) {
	path := os.Getenv("SUBMISSION_CRASH_PATH")
	if path == "" {
		t.Skip("subprocess crash helper")
	}
	f := newOutboxFixture(t)
	s := f.open(path)
	src := &fixtureSource{f: f, accepted: filepath.Join(filepath.Dir(path), "accepted-transaction")}
	ctx := context.Background()
	stage := os.Getenv("SUBMISSION_CRASH_STAGE")
	crash := func(label string) {
		if label == os.Getenv("SUBMISSION_CRASH_POINT") {
			os.Exit(72)
		}
	}
	if stage == "prepare" {
		s.step = crash
	}
	if _, e := s.Prepare(ctx, f.rawRequest, rv.Digest(f.rawRequest), f.files, src); e != nil {
		t.Fatal(e)
	}
	if stage == "import" {
		s.step = crash
	}
	if e := s.ImportSigned(ctx, f.signed, f.files, src); e != nil {
		t.Fatal(e)
	}
	if stage == "broadcast" {
		s.step = crash
	}
	if e := s.Broadcast(ctx, f.files, src, false); e != nil {
		t.Fatal(e)
	}
	if stage == "receipt" {
		s.step = crash
	}
	if _, e := s.Reconcile(ctx, src); e != nil {
		t.Fatal(e)
	}
	t.Fatal("crash hook never reached")
}
func TestRetainedReceiptReverifiesExecution(t *testing.T) {
	for _, field := range []string{"proposal", "code", "transaction", "manifest", "proof", "observed-time"} {
		t.Run(field, func(t *testing.T) {
			f := newOutboxFixture(t)
			path, src := f.initialize()
			s := f.open(path)
			prepareSigned(t, f, s, src)
			if e := s.Broadcast(context.Background(), f.files, src, false); e != nil {
				t.Fatal(e)
			}
			if _, e := s.Reconcile(context.Background(), src); e != nil {
				t.Fatal(e)
			}
			s.Close()
			file := filepath.Join(path, "state.json")
			raw, e := os.ReadFile(file)
			if e != nil {
				t.Fatal(e)
			}
			env := fixtureDecode[envelope](t, raw)
			r := env.State.History[0].Receipt
			switch field {
			case "proposal":
				r.ProposalID++
			case "code":
				r.Code++
			case "transaction":
				r.TxSHA256 = strings.Repeat("a", 64)
			case "manifest":
				r.ManifestSHA256 = strings.Repeat("a", 64)
			case "proof":
				r.Evidence = []byte("{}\n")
			case "observed-time":
				r.ObservedAt = f.now.Add(2 * time.Hour)
			}
			env.SHA256 = rv.Digest(canonical(t, env.State))
			if e = os.WriteFile(file, canonical(t, env), 0600); e != nil {
				t.Fatal(e)
			}
			if opened, e := Open(path, f.rawProfile, rv.Digest(f.rawProfile)); e == nil {
				opened.Close()
				t.Fatal("checksum-valid forged receipt accepted")
			}
		})
	}
}

// Keep the typed nil source test compile-checked against the public interface.
var _ Source = (*fixtureSource)(nil)

func TestCommittedFailureIsTerminalAndNeverAnApproval(t *testing.T) {
	f := newOutboxFixture(t, 5)
	path, src := f.initialize()
	s := f.open(path)
	prepareSigned(t, f, s, src)
	if e := s.Broadcast(context.Background(), f.files, src, false); e != nil {
		t.Fatal(e)
	}
	receipt, e := s.Reconcile(context.Background(), src)
	if e != nil || receipt.Code != 5 || receipt.ProposalID != 0 {
		t.Fatalf("failed execution misreported: %#v %v", receipt, e)
	}
	s.Close()
	s = f.open(path)
	state, e := s.Status()
	if e != nil || state.History[0].Phase != "failed" {
		t.Fatal("failed execution not retained")
	}
	if e = s.Broadcast(context.Background(), f.files, src, true); e == nil || src.broadcasts != 1 {
		t.Fatal("failed execution retried")
	}
	if _, e = s.Prepare(context.Background(), f.rawRequest, rv.Digest(f.rawRequest), f.files, src); e == nil {
		t.Fatal("failed candidate silently re-signed")
	}
}
