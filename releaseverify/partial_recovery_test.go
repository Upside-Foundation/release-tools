package releaseverify

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestPartiallyStagedReleaseIsRepaired(t *testing.T) {
	f := newFixture(t)
	r := newTUF(t, f)
	s, path, pin := newStoreFixture(t, f, r)
	if err := updateFixture(t, s, f, r, nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	publishNext(t, f, r)
	digest := Digest(canonical(t, f.m))
	destination := filepath.Join(path, "releases", digest)
	if err := os.MkdirAll(destination, 0700); err != nil {
		t.Fatal(err)
	}
	name := f.m.Artifacts[0].Name
	if err := os.WriteFile(filepath.Join(destination, name), []byte("partial"), 0400); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(path, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Update(context.Background(), digest, location(r), nil); err != nil {
		t.Fatal(err)
	}
	status, err := s.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.Sequence != 2 || status.ManifestSHA256 != digest {
		t.Fatalf("partial release not repaired: %+v", status)
	}
	preserved, err := filepath.Glob(filepath.Join(path, "releases", "incomplete-"+digest+"-*", name))
	if err != nil || len(preserved) != 1 {
		t.Fatalf("missing preserved staging file: %v, %v", preserved, err)
	}
	if b, err := os.ReadFile(preserved[0]); err != nil || string(b) != "partial" {
		t.Fatalf("original staging bytes changed: %q, %v", b, err)
	}
}
