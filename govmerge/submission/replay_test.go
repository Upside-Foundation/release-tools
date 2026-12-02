package submission

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// Replay is historical fixture validation. It never treats a fixture-derived
// pin or its original observation time as authorization to sign/publish/install.
func TestReplaySubmissionLocalnetReceipts(t *testing.T) {
	dir := os.Getenv("SUBMISSION_REPLAY_DIR")
	if dir == "" {
		t.Skip("set SUBMISSION_REPLAY_DIR to a saved public localnet capture")
	}
	read := func(name string) []byte {
		t.Helper()
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	raw := read("profile.json")
	p, e := parseProfile(raw, rv.Digest(raw))
	if e != nil {
		t.Fatal(e)
	}
	state := fixtureDecode[State](t, read("final-state.json"))
	if len(state.History) != 2 || state.Pending != nil {
		t.Fatal("incomplete localnet capture")
	}
	s := Store{profile: p, state: state}
	if e = s.validate(); e != nil {
		t.Fatal(e)
	}
	for i, r := range state.History {
		receipt := r.Receipt
		proof := fixtureDecode[Inclusion](t, receipt.Evidence)
		id, height, code, e := verifyInclusion(context.Background(), p, r.Anchor, r.Signed, proof, receipt.ObservedAt)
		if e != nil || id != uint64(i+1) || height != receipt.Height || code != 0 {
			t.Fatalf("receipt %d: %v", i, e)
		}
		proof.Result.Data[len(proof.Result.Data)-1] ^= 1
		if _, _, _, e = verifyInclusion(context.Background(), p, r.Anchor, r.Signed, proof, receipt.ObservedAt); e == nil {
			t.Fatal("altered captured execution accepted")
		}
	}
}
