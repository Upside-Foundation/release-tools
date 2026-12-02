package submission

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func TestTerminalRetirementRetainsAuthenticatedHistory(t *testing.T) {
	for _, phase := range []string{"confirmed", "expired"} {
		t.Run(phase, func(t *testing.T) {
			f := expirationFixture(t, nil)
			path, base := f.initialize()
			s := f.open(path)
			pin := rv.Digest(f.rawRequest)
			if phase == "confirmed" {
				expirationStage(t, f, s, base, "broadcast")
				if _, err := s.Reconcile(context.Background(), base); err != nil {
					t.Fatal(err)
				}
			} else {
				src := &expirationFixtureSource{fixtureSource: base, height: 14}
				expirationStage(t, f, s, src, "prepared")
				if _, err := s.ResolveExpired(context.Background(), pin, src); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(filepath.Join(path, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			called := 0
			sentinel := errors.New("interrupted transport retirement")
			err = s.WithTerminalRequest(pin, func(r Record) error {
				called++
				if r.Phase != phase || r.RequestSHA256 != pin {
					t.Fatal("wrong terminal record")
				}
				if other, e := Open(path, f.rawProfile, rv.Digest(f.rawProfile)); e == nil {
					other.Close()
					t.Fatal("retirement lost outbox lock")
				}
				r.Request[0] ^= 1
				return sentinel
			})
			if !errors.Is(err, sentinel) || called != 1 {
				t.Fatal(err, called)
			}
			after, _ := os.ReadFile(filepath.Join(path, "state.json"))
			if !bytes.Equal(before, after) {
				t.Fatal("terminal history changed")
			}
			if err = s.WithTerminalRequest(pin, func(r Record) error {
				if !bytes.Equal(r.Request, f.rawRequest) {
					t.Fatal("record alias")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if _, err = s.Prepare(context.Background(), f.rawRequest, pin, f.files, base); err == nil {
				t.Fatal("retired request became replayable")
			}
		})
	}
}
func TestTerminalRetirementRefusesMissingPendingAndLostState(t *testing.T) {
	f := newOutboxFixture(t)
	path, src := f.initialize()
	s := f.open(path)
	pin := rv.Digest(f.rawRequest)
	called := false
	fn := func(Record) error { called = true; return nil }
	if err := s.WithTerminalRequest(pin, fn); err == nil || called {
		t.Fatal("unknown request retired")
	}
	if _, err := s.Prepare(context.Background(), f.rawRequest, pin, f.files, src); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{pin, strings.Repeat("a", 64), "bad"} {
		if err := s.WithTerminalRequest(p, fn); err == nil || called {
			t.Fatal("unresolved request retired")
		}
	}
	os.Remove(filepath.Join(path, "state.json"))
	if err := s.WithTerminalRequest(pin, fn); err == nil || called {
		t.Fatal("lost state accepted")
	}
}
