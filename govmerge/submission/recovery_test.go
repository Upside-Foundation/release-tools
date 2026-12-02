package submission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	auth "cosmossdk.io/api/cosmos/auth/v1beta1"
	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
)

type recoverySource struct{ *expirationFixtureSource }

func (s *recoverySource) Current(_ context.Context, _ Profile, anchor cp.Checkpoint) (CurrentEvidence, error) {
	h := cp.HeaderChain{Anchor: s.f.blocks[anchor.Height], Headers: []cp.Block{s.f.blocks[14]}}
	var q rpc.ResultABCIQuery
	if err := cmtjson.Unmarshal(s.f.query, &q); err != nil {
		return CurrentEvidence{}, err
	}
	q.Response.Height = 13
	raw, _ := cmtjson.Marshal(q)
	return CurrentEvidence{Primary: cp.Evidence{Anchor: h.Anchor, Headers: h.Headers, Query: raw}, Witnesses: []cp.HeaderChain{h}}, nil
}

func recoveryPin(t testing.TB, s *Store) string {
	t.Helper()
	state, err := s.Status()
	if err != nil {
		t.Fatal(err)
	}
	return rv.Digest(canonical(t, state))
}

func sealRestore(t *testing.T, f *outboxFixture, source *Store, dest string) ([]byte, *Store) {
	t.Helper()
	backup, err := source.Seal(context.Background(), recoveryPin(t, source))
	if err != nil {
		t.Fatal(err)
	}
	if err = Restore(context.Background(), dest, f.rawProfile, rv.Digest(f.rawProfile), backup, rv.Digest(backup)); err != nil {
		t.Fatal(err)
	}
	return backup, f.open(dest)
}

func TestRecoveryPendingMustResolveBeforeActivation(t *testing.T) {
	for _, phase := range []string{"prepared", "signed", "handoff", "broadcast"} {
		t.Run(phase, func(t *testing.T) {
			ctx := context.Background()
			f := expirationFixture(t, nil)
			path, base := f.initialize()
			source := f.open(path)
			expirationStage(t, f, source, base, phase)
			before := cloneState(source.state)
			dest := filepath.Join(filepath.Dir(path), "restored")
			backup, s := sealRestore(t, f, source, dest)
			if !bytes.Equal(canonical(t, before.Pending), canonical(t, s.state.Pending)) {
				t.Fatal("pending identity changed")
			}
			src := &recoverySource{&expirationFixtureSource{fixtureSource: base, height: 14}}
			if _, err := s.ActivateRecovery(ctx, recoveryPin(t, s), src); err == nil {
				t.Fatal("activated pending backup")
			}
			for _, target := range []*Store{source, s} {
				pin := rv.Digest(f.rawRequest)
				if _, err := target.Prepare(ctx, f.rawRequest, pin, f.files, base); err == nil {
					t.Fatal("exported signing request during recovery")
				}
				if err := target.ImportSigned(ctx, f.signed, f.files, base); err == nil {
					t.Fatal("imported signed bytes during recovery")
				}
				if _, err := target.Handoff(ctx, pin, f.files, base); err == nil {
					t.Fatal("released signature during recovery")
				}
				if err := target.Broadcast(ctx, f.files, base, true); err == nil {
					t.Fatal("broadcast during recovery")
				}
				backend := &testSigner{signed: f.signed}
				p, err := WorkerStep(ctx, target, nil, f.rawRequest, pin, nil, nil, true)
				if err == nil || (p.Phase != "sealed" && p.Phase != "recovery-required") {
					t.Fatal("worker did not stop", err)
				}
				if _, err = SignerStep(ctx, target, nil, pin, nil, nil, backend); err == nil || backend.calls != 0 {
					t.Fatal("device called during recovery")
				}
			}
			if _, err := source.ResolveExpired(ctx, rv.Digest(f.rawRequest), src); err == nil {
				t.Fatal("sealed source changed")
			}
			if _, err := source.Reconcile(ctx, base); err == nil {
				t.Fatal("sealed source reconciled")
			}
			if _, err := s.ResolveExpired(ctx, rv.Digest(f.rawRequest), src); err != nil {
				t.Fatal(err)
			}
			selected := recoveryPin(t, s)
			a, err := s.ActivateRecovery(ctx, selected, src)
			if err != nil || a.AccountSequence != f.request.AccountSequence {
				t.Fatal("activation", err)
			}
			if base.broadcasts != beforeCount(phase) {
				t.Fatal("recovery sent a transaction")
			}
			s.Close()
			s = f.open(dest)
			if s.submissionEnabled() != nil {
				t.Fatal("activated recovery still blocked")
			}
			again, err := s.ActivateRecovery(ctx, selected, nil)
			if err != nil || !bytes.Equal(canonical(t, a), canonical(t, again)) {
				t.Fatal("lost activation response", err)
			}
			if _, err = s.Prepare(ctx, f.rawRequest, rv.Digest(f.rawRequest), f.files, base); err == nil {
				t.Fatal("history forgotten on restore")
			}
			after := recoveryPin(t, s)
			s.Close()
			if err := Restore(ctx, dest, f.rawProfile, rv.Digest(f.rawProfile), backup, rv.Digest(backup)); err != nil {
				t.Fatal("restore retry", err)
			}
			s = f.open(dest)
			if recoveryPin(t, s) != after {
				t.Fatal("retry overwrote progressed recovery")
			}
		})
	}
}

func beforeCount(phase string) int {
	if phase == "broadcast" {
		return 1
	}
	return 0
}

func TestRecoveryConfirmedReceiptAndActivation(t *testing.T) {
	f := expirationFixture(t, func(a *auth.BaseAccount) { a.Sequence++ })
	path, base := f.initialize()
	source := f.open(path)
	expirationStage(t, f, source, base, "broadcast")
	_, s := sealRestore(t, f, source, filepath.Join(filepath.Dir(path), "restored"))
	if _, err := s.Reconcile(context.Background(), base); err != nil {
		t.Fatal(err)
	}
	src := &recoverySource{&expirationFixtureSource{fixtureSource: base, height: 14}}
	a, err := s.ActivateRecovery(context.Background(), recoveryPin(t, s), src)
	if err != nil || a.AccountSequence != f.request.AccountSequence+1 || s.state.History[0].Receipt.ProposalID != 7 || base.broadcasts != 1 {
		t.Fatal("receipt recovery", err)
	}
	// A second controlled migration carries the existing history forward.
	second := filepath.Join(filepath.Dir(path), "second-restored")
	_, next := sealRestore(t, f, s, second)
	if _, err := next.ActivateRecovery(context.Background(), recoveryPin(t, next), src); err != nil {
		t.Fatal("second recovery", err)
	}
	next.Close()
	f.open(second)
}

func TestRecoveryAccountSequenceMustMatchReceiptHistory(t *testing.T) {
	for _, delta := range []uint64{0, 2} {
		t.Run(fmt.Sprint(delta), func(t *testing.T) {
			f := expirationFixture(t, func(a *auth.BaseAccount) { a.Sequence += delta })
			path, base := f.initialize()
			source := f.open(path)
			expirationStage(t, f, source, base, "broadcast")
			_, s := sealRestore(t, f, source, filepath.Join(filepath.Dir(path), "restored"))
			if _, err := s.Reconcile(context.Background(), base); err != nil {
				t.Fatal(err)
			}
			src := &recoverySource{&expirationFixtureSource{fixtureSource: base, height: 14}}
			if _, err := s.ActivateRecovery(context.Background(), recoveryPin(t, s), src); err == nil || !strings.Contains(err.Error(), "account sequence differs") {
				t.Fatal("valid proof with wrong sequence accepted", err)
			}
			if s.submissionEnabled() == nil || base.broadcasts != 1 {
				t.Fatal("activation failure enabled sending")
			}
		})
	}
}

func TestRecoveryCancellationAndLocks(t *testing.T) {
	f := expirationFixture(t, nil)
	path, base := f.initialize()
	s := f.open(path)
	if _, err := s.Seal(context.Background(), recoveryPin(t, s)); err == nil {
		t.Fatal("sealed unused outbox")
	}
	expirationStage(t, f, s, base, "signed")
	before := recoveryPin(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Seal(ctx, before); err == nil || recoveryPin(t, s) != before {
		t.Fatal("canceled seal changed state")
	}
	backup, err := s.Seal(context.Background(), before)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(filepath.Dir(path), "restored")
	if err := Restore(ctx, dest, f.rawProfile, rv.Digest(f.rawProfile), backup, rv.Digest(backup)); err == nil {
		t.Fatal("canceled restore succeeded")
	}
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		t.Fatal("canceled restore created destination")
	}
	if err := Restore(context.Background(), dest, f.rawProfile, rv.Digest(f.rawProfile), backup, rv.Digest(backup)); err != nil {
		t.Fatal(err)
	}
	locked := f.open(dest)
	pin := recoveryPin(t, locked)
	if err := Restore(context.Background(), dest, f.rawProfile, rv.Digest(f.rawProfile), backup, rv.Digest(backup)); err == nil {
		t.Fatal("restore ignored destination lock")
	}
	if recoveryPin(t, locked) != pin {
		t.Fatal("locked destination changed")
	}
}

func TestRecoveryRejectsUnprovenActivation(t *testing.T) {
	for _, mode := range []string{"wrong-state", "nil-source", "wrong-sequence", "missing-witness", "forged-account", "stale-after-io", "canceled", "failed-receipt"} {
		t.Run(mode, func(t *testing.T) {
			f := expirationFixture(t, nil)
			path, base := f.initialize()
			source := f.open(path)
			expirationStage(t, f, source, base, "signed")
			src := &recoverySource{&expirationFixtureSource{fixtureSource: base, height: 14}}
			if _, err := source.ResolveExpired(context.Background(), rv.Digest(f.rawRequest), src); err != nil {
				t.Fatal(err)
			}
			_, s := sealRestore(t, f, source, filepath.Join(filepath.Dir(path), "restored"))
			selected := recoveryPin(t, s)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var live ExpirationSource = src
			switch mode {
			case "wrong-state":
				selected = strings.Repeat("0", 64)
			case "nil-source":
				live = nil
			case "wrong-sequence":
				other := expirationFixture(t, func(a *auth.BaseAccount) { a.Sequence++ })
				src.f = other // Different validator-signed state cannot extend this trust anchor.
			case "missing-witness":
				src.change = func(e *CurrentEvidence) { e.Witnesses = nil }
			case "forged-account":
				src.change = func(e *CurrentEvidence) { e.Primary.Query = []byte("{}") }
			case "stale-after-io":
				src.after = func() { s.clock = func() time.Time { return f.now.Add(2 * time.Minute) } }
			case "canceled":
				src.after = cancel
			case "failed-receipt":
				s.state.History[0].Phase = "failed"
				selected = recoveryPin(t, s)
			}
			before, _ := os.ReadFile(filepath.Join(filepath.Dir(path), "restored", "state.json"))
			if _, err := s.ActivateRecovery(ctx, selected, live); err == nil {
				t.Fatal("unproved activation accepted")
			}
			after, _ := os.ReadFile(filepath.Join(filepath.Dir(path), "restored", "state.json"))
			if !bytes.Equal(before, after) || base.broadcasts != 0 {
				t.Fatal("failed activation wrote or sent")
			}
		})
	}
}

func TestRecoveryBackupValidationAndExport(t *testing.T) {
	f := expirationFixture(t, nil)
	path, base := f.initialize()
	s := f.open(path)
	expirationStage(t, f, s, base, "prepared")
	pin := recoveryPin(t, s)
	unsealed, _ := stateBytes(s.state)
	backup, err := s.Seal(context.Background(), pin)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.Seal(context.Background(), pin)
	if err != nil || !bytes.Equal(backup, again) {
		t.Fatal("seal retry", err)
	}
	if _, err := s.Seal(context.Background(), strings.Repeat("a", 64)); err == nil {
		t.Fatal("wrong seal pin")
	}
	parent := filepath.Dir(path)
	export := filepath.Join(parent, "backup.json")
	if err := WriteBackup(export, backup); err != nil {
		t.Fatal(err)
	}
	if err := WriteBackup(export, backup); err != nil {
		t.Fatal(err)
	}
	if err := WriteBackup(export, unsealed); err == nil {
		t.Fatal("overwrote backup")
	}
	info, err := os.Stat(export)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("backup permissions")
	}
	link := filepath.Join(parent, "link.json")
	if err := os.Symlink(export, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteBackup(link, backup); err == nil {
		t.Fatal("followed backup symlink")
	}
	for _, mode := range []string{"wrong-pin", "wrong-profile", "unsealed", "tampered-signing", "unknown-field", "truncated", "existing-state"} {
		t.Run(mode, func(t *testing.T) {
			raw, pin, profilePin := bytes.Clone(backup), rv.Digest(backup), rv.Digest(f.rawProfile)
			dest := filepath.Join(parent, "destination-"+mode)
			switch mode {
			case "wrong-pin":
				pin = rv.Digest(unsealed)
			case "wrong-profile":
				profilePin = strings.Repeat("0", 64)
			case "unsealed":
				raw, pin = unsealed, rv.Digest(unsealed)
			case "tampered-signing":
				env := fixtureDecode[envelope](t, raw)
				env.State.Pending.Signing.RequestSHA256 = strings.Repeat("0", 64)
				raw, _ = stateBytes(env.State)
				pin = rv.Digest(raw)
			case "unknown-field":
				raw = append([]byte("{\"unknown\":true,"), raw[1:]...)
				pin = rv.Digest(raw)
			case "truncated":
				raw = raw[:len(raw)-20]
				pin = rv.Digest(raw)
			case "existing-state":
				dest = path
			}
			if err := Restore(context.Background(), dest, f.rawProfile, profilePin, raw, pin); err == nil {
				t.Fatal("unsafe restore accepted")
			}
		})
	}
}

func TestRecoveryActivationProofReplayRejectsTampering(t *testing.T) {
	f := expirationFixture(t, nil)
	path, base := f.initialize()
	source := f.open(path)
	expirationStage(t, f, source, base, "prepared")
	src := &recoverySource{&expirationFixtureSource{fixtureSource: base, height: 14}}
	if _, err := source.ResolveExpired(context.Background(), rv.Digest(f.rawRequest), src); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(filepath.Dir(path), "restored")
	_, s := sealRestore(t, f, source, dest)
	if _, err := s.ActivateRecovery(context.Background(), recoveryPin(t, s), src); err != nil {
		t.Fatal(err)
	}
	good := cloneState(s.state)
	s.Close()
	for _, mode := range []string{"evidence", "sequence", "history", "pin", "phase"} {
		bad := cloneState(good)
		switch mode {
		case "evidence":
			bad.Recovery.Activation.Evidence = []byte("{}\n")
		case "sequence":
			bad.Recovery.Activation.AccountSequence++
		case "history":
			bad.Recovery.Activation.HistoryLength++
		case "pin":
			bad.Recovery.BackupSHA256 = ""
		case "phase":
			bad.Recovery.Phase = "restored"
		}
		raw, _ := stateBytes(bad)
		if err := os.WriteFile(filepath.Join(dest, "state.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		if opened, err := Open(dest, f.rawProfile, rv.Digest(f.rawProfile)); err == nil {
			opened.Close()
			t.Fatal("tampered recovery opened", mode)
		}
	}
}

func TestRecoveryProcessDeath(t *testing.T) {
	for _, operation := range []string{"seal", "restore", "activate"} {
		points := []string{"before-" + operation, "before-rename", "after-rename", "after-sync", operation + "-durable"}
		if operation == "activate" {
			points[0], points[4] = "before-activation", "activation-durable"
		}
		for _, point := range points {
			t.Run(operation+"/"+point, func(t *testing.T) {
				f := expirationFixture(t, nil)
				path, base := f.initialize()
				s := f.open(path)
				expirationStage(t, f, s, base, "prepared")
				src := &recoverySource{&expirationFixtureSource{fixtureSource: base, height: 14}}
				if _, err := s.ResolveExpired(context.Background(), rv.Digest(f.rawRequest), src); err != nil {
					t.Fatal(err)
				}
				pin := recoveryPin(t, s)
				parent := filepath.Dir(path)
				backupPath := filepath.Join(parent, "backup.json")
				if operation != "seal" {
					backup, err := s.Seal(context.Background(), pin)
					if err != nil {
						t.Fatal(err)
					}
					if err = WriteBackup(backupPath, backup); err != nil {
						t.Fatal(err)
					}
					if operation == "activate" {
						path = filepath.Join(parent, "restored")
						if err := Restore(context.Background(), path, f.rawProfile, rv.Digest(f.rawProfile), backup, rv.Digest(backup)); err != nil {
							t.Fatal(err)
						}
						s.Close()
						s = f.open(path)
						pin = recoveryPin(t, s)
					}
				}
				s.Close()
				cmd := exec.Command(os.Args[0], "-test.run=^TestRecoveryCrashChild$")
				cmd.Env = []string{"PATH=/usr/bin:/bin", "RECOVERY_CRASH_PATH=" + path, "RECOVERY_CRASH_PARENT=" + parent, "RECOVERY_CRASH_OPERATION=" + operation, "RECOVERY_CRASH_POINT=" + point, "RECOVERY_CRASH_PIN=" + pin}
				out, err := cmd.CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 73 {
					t.Fatalf("crash point missed: %v %s", err, out)
				}
				switch operation {
				case "seal":
					s = f.open(path)
					if _, err := s.Seal(context.Background(), pin); err != nil {
						t.Fatal(err)
					}
					if s.submissionEnabled() == nil {
						t.Fatal("sealed source enabled")
					}
				case "restore":
					backup, err := os.ReadFile(backupPath)
					if err != nil {
						t.Fatal(err)
					}
					dest := filepath.Join(parent, "restored")
					err = Restore(context.Background(), dest, f.rawProfile, rv.Digest(f.rawProfile), backup, rv.Digest(backup))
					if point == "before-restore" || point == "before-rename" {
						if err == nil {
							t.Fatal("incomplete destination silently replaced")
						}
						if opened, err := Open(dest, f.rawProfile, rv.Digest(f.rawProfile)); err == nil {
							opened.Close()
							t.Fatal("incomplete destination opened")
						}
						dest = filepath.Join(parent, "explicit-new-destination")
						err = Restore(context.Background(), dest, f.rawProfile, rv.Digest(f.rawProfile), backup, rv.Digest(backup))
					}
					if err != nil {
						t.Fatal(err)
					}
					s = f.open(dest)
					if s.submissionEnabled() == nil {
						t.Fatal("restore enabled submission")
					}
				case "activate":
					s = f.open(path)
					if _, err := s.ActivateRecovery(context.Background(), pin, src); err != nil {
						t.Fatal(err)
					}
					if s.submissionEnabled() != nil {
						t.Fatal("activation did not recover")
					}
				}
				if base.broadcasts != 0 {
					t.Fatal("crash recovery sent a transaction")
				}
			})
		}
	}
}

func TestRecoveryCrashChild(t *testing.T) {
	path := os.Getenv("RECOVERY_CRASH_PATH")
	if path == "" {
		t.Skip("process death helper")
	}
	f := expirationFixture(t, nil)
	step := func(label string) {
		if label == os.Getenv("RECOVERY_CRASH_POINT") {
			os.Exit(73)
		}
	}
	parent := os.Getenv("RECOVERY_CRASH_PARENT")
	if os.Getenv("RECOVERY_CRASH_OPERATION") == "restore" {
		backup, err := os.ReadFile(filepath.Join(parent, "backup.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := restore(context.Background(), filepath.Join(parent, "restored"), f.rawProfile, rv.Digest(f.rawProfile), backup, rv.Digest(backup), step); err != nil {
			t.Fatal(err)
		}
		return
	}
	s := f.open(path)
	s.step = step
	switch os.Getenv("RECOVERY_CRASH_OPERATION") {
	case "seal":
		if _, err := s.Seal(context.Background(), os.Getenv("RECOVERY_CRASH_PIN")); err != nil {
			t.Fatal(err)
		}
	case "activate":
		src := &recoverySource{&expirationFixtureSource{fixtureSource: &fixtureSource{f: f, accepted: filepath.Join(parent, "accepted")}, height: 14}}
		if _, err := s.ActivateRecovery(context.Background(), os.Getenv("RECOVERY_CRASH_PIN"), src); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal(fmt.Errorf("unknown crash operation"))
	}
}
