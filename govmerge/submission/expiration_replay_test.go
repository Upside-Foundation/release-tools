package submission

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
)

// Historical verification preserves the recorded proof time. It never grants
// current signing, submission or installation authority.
func TestReplayExpiredSubmissionLocalnet(t *testing.T) {
	dir := os.Getenv("SUBMISSION_EXPIRY_REPLAY_DIR")
	if dir == "" {
		t.Skip("set SUBMISSION_EXPIRY_REPLAY_DIR to the public expiry capture")
	}
	read := func(name string) []byte {
		t.Helper()
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	sums := read("SHA256SUMS")
	if rv.Digest(sums) != "684fb6c0fa09224796f5e39f547f09ebe8cbfe2b175a30778ca48d8da09182dd" {
		t.Fatal("capture inventory changed")
	}
	seen := map[string]bool{"SHA256SUMS": true}
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		hash, name, ok := strings.Cut(line, "  ")
		if !ok || filepath.Base(name) != name || seen[name] || rv.Digest(read(name)) != hash {
			t.Fatal("capture member changed", name)
		}
		seen[name] = true
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !seen[entry.Name()] {
			t.Fatal("unexpected capture member", entry.Name())
		}
	}
	profile := read("profile.json")
	for _, name := range []string{"final-state.json", "final-signer-state.json"} {
		state := fixtureDecode[State](t, read(name))
		if state.Pending != nil || len(state.History) != 3 {
			t.Fatal("unresolved or duplicated history")
		}
		if state.History[0].Phase != "expired" || state.History[0].Receipt != nil || state.History[0].Expiration == nil {
			t.Fatal("missing non-execution record")
		}
		for i := 1; i < 3; i++ {
			r := state.History[i]
			if r.Phase != "confirmed" || r.Receipt == nil || r.Receipt.ProposalID != uint64(i) || r.Attempts != 1 {
				t.Fatal("replacement outcome", i)
			}
		}
		old := fixtureDecode[Request](t, state.History[0].Request)
		next := fixtureDecode[Request](t, state.History[1].Request)
		if old.AccountSequence != next.AccountSequence || rv.Digest(old.Manifest) == rv.Digest(next.Manifest) {
			t.Fatal("replacement did not use unused nonce and a new candidate")
		}
		out := t.TempDir()
		if e := os.Chmod(out, 0700); e != nil {
			t.Fatal(e)
		}
		write := func(s State) {
			t.Helper()
			if e := os.WriteFile(filepath.Join(out, "state.json"), canonical(t, envelope{s, rv.Digest(canonical(t, s))}), 0600); e != nil {
				t.Fatal(e)
			}
		}
		write(state)
		s, e := Open(out, profile, rv.Digest(profile))
		if e != nil {
			t.Fatal("historical expiry/receipt proof replay", e)
		}
		s.Close()
		for _, mode := range []string{"query", "sequence"} {
			altered := cloneState(state)
			expiration := altered.History[0].Expiration
			if mode == "sequence" {
				expiration.AccountSequence++
			} else {
				evidence := fixtureDecode[CurrentEvidence](t, expiration.Evidence)
				var q rpc.ResultABCIQuery
				if e := cmtjson.Unmarshal(evidence.Primary.Query, &q); e != nil {
					t.Fatal(e)
				}
				q.Response.Value[0] ^= 1
				evidence.Primary.Query, _ = cmtjson.Marshal(q)
				expiration.Evidence = canonical(t, evidence)
			}
			write(altered)
			if s, e := Open(out, profile, rv.Digest(profile)); e == nil {
				s.Close()
				t.Fatal("modified expiration evidence accepted", mode)
			}
		}
	}
}
