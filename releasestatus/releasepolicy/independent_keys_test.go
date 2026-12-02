package releasepolicy

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestIndependentWeakAuthorityVectors(t *testing.T) {
	// Fixed external vectors and exhaustive field-boundary encodings, not
	// constructed by the curve library used by policy validation.
	raw, err := os.ReadFile("testdata/weak-keys.json")
	if err != nil {
		t.Fatal(err)
	}
	if Digest(raw) != "31c85eb25a1d4bd8b8294a2225d2a6e0a70e6fd55f539731544338ca5536e112" {
		t.Fatal("independent vector corpus changed; review its classifications and provenance")
	}
	var vectors []struct {
		Name, Key string
		Canonical bool
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 63 {
		t.Fatal("incomplete independent vector set")
	}
	for _, vector := range vectors {
		for _, group := range []string{"maintainer", "builder"} {
			t.Run(vector.Name+"/"+group, func(t *testing.T) {
				root, current, change, keys, now := fixture(t)
				b, _ := ParseBootstrap(root)
				p, _ := ParsePolicy(b.Policy)
				if group == "maintainer" {
					p.Maintainers[0].PublicKey = vector.Key
				} else {
					p.Builders[0].PublicKey = vector.Key
				}
				badPolicy := canon(t, p)
				_, err := ParsePolicy(badPolicy)
				if err == nil {
					t.Fatal("weak key accepted")
				}
				// Assert the canonicality branch specifically. A generic rejection
				// would let a removed canonical check hide behind subgroup checks.
				want := "invalid or weak authority key"
				if !vector.Canonical {
					want = "noncanonical authority key"
				}
				if err.Error() != want {
					t.Fatalf("wrong key rejection: got %v, want %s", err, want)
				}
				b.Policy = badPolicy
				badRoot := canon(t, b)
				if _, err := Initial(badRoot); err == nil {
					t.Fatal("weak bootstrap accepted")
				}
				if _, err := Replay(badRoot, nil); err == nil {
					t.Fatal("weak root replayed")
				}
				r, _ := ParseRecord(current)
				r.Policy = badPolicy
				if _, err := ParseRecord(canon(t, r)); err == nil {
					t.Fatal("weak stored record accepted")
				}
				change.Body.NextPolicy = badPolicy
				sign(t, &change, keys, "alice", "bob")
				envelope := canon(t, change)
				if _, err := ParseChange(envelope); err == nil {
					t.Fatal("weak replacement admitted")
				}
				if _, err := Next(root, current, envelope, now); err == nil {
					t.Fatal("weak replacement executed")
				}
				history := [][]byte{canon(t, HistoryEntry{envelope, now.Format(time.RFC3339Nano)})}
				if _, err := Replay(root, history); err == nil {
					t.Fatal("weak replacement replayed")
				}
				// Match the record that would result if key validation were absent,
				// so a wrong checkpoint cannot mask a missing key check.
				badInitial := Record{RecordSchema, Digest(badRoot), 0, "genesis", "genesis", badPolicy, ""}
				if _, err := ReplayExpected(badRoot, nil, 0, Digest(canon(t, badInitial))); err == nil || !strings.Contains(err.Error(), "authority key") {
					t.Fatalf("weak root import must fail on its key: %v", err)
				}
				badNext := Record{RecordSchema, Digest(root), 1, Digest(current), Digest(envelope), badPolicy, now.Format(time.RFC3339Nano)}
				if _, err := ReplayExpected(root, history, 1, Digest(canon(t, badNext))); err == nil || !strings.Contains(err.Error(), "authority key") {
					t.Fatalf("weak replacement import must fail on its key: %v", err)
				}
			})
		}
	}
}

func TestIndependentPrimeOrderPositiveControls(t *testing.T) {
	// B and -B have known discrete logarithms: test-only controls, never real
	// signing identities. They distinguish rejecting mixed order from rejecting
	// every fixed point in the independent corpus.
	for _, key := range []string{"58" + strings.Repeat("66", 31), "58" + strings.Repeat("66", 30) + "e6"} {
		for _, group := range []string{"maintainer", "builder"} {
			root, _, _, _, _ := fixture(t)
			b, _ := ParseBootstrap(root)
			p, _ := ParsePolicy(b.Policy)
			if group == "maintainer" {
				p.Maintainers[0].PublicKey = key
			} else {
				p.Builders[0].PublicKey = key
			}
			b.Policy = canon(t, p)
			if _, err := Initial(canon(t, b)); err != nil {
				t.Fatalf("prime-order %s control rejected: %v", group, err)
			}
		}
	}
}
