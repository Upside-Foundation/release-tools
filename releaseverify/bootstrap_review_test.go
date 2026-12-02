package releaseverify

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBootstrapReviewDoesNotPermitExpiredRootOrWriteState(t *testing.T) {
	f := newFixture(t)
	r := newTUF(t, f)
	raw, pin := bootstrapFixture(t, f, r)
	if _, err := VerifyBootstrap(raw, r.rootBytes, pin, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBootstrap(raw, r.rootBytes, pin, time.Time{}); err == nil {
		t.Fatal("missing clock accepted")
	}
	if _, err := VerifyBootstrap(raw, r.rootBytes, pin, r.root.Signed.Expires); err == nil {
		t.Fatal("expired root accepted")
	}
	// Re-sign an already expired root with the fixture's actual root key, so
	// signature validation alone cannot explain the rejection. Root rotation on
	// an existing store is separate; this test concerns initial enrollment only.
	r.root.Signed.Expires = time.Now().UTC().Add(-time.Minute)
	r.signRoot(t)
	root := r.rootBytes
	var b Bootstrap
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	b.RootSHA256 = Digest(root)
	raw = canonical(t, b)
	pin = Digest(raw)
	path := filepath.Join(t.TempDir(), "uncreated")
	if err := InitializeStore(path, raw, root, pin); err == nil {
		t.Fatal("expired initial root enrolled")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("failed enrollment wrote state", err)
	}
}
