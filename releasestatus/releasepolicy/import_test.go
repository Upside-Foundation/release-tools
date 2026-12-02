package releasepolicy

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestImportRequiresAgreedEndState(t *testing.T) {
	root, initial, c, keys, now := fixture(t)
	first, err := Next(root, initial, canon(t, c), now)
	if err != nil {
		t.Fatal(err)
	}
	history := [][]byte{canon(t, HistoryEntry{canon(t, c), now.Format(time.RFC3339Nano)})}
	r, _ := ParseRecord(first)
	p, _ := ParsePolicy(r.Policy)
	p.Components[0].Repository += "-second"
	c.Body.Sequence = 2
	c.Body.PreviousRecordSHA256 = Digest(first)
	c.Body.CurrentPolicySHA256 = Digest(r.Policy)
	c.Body.NextPolicy = canon(t, p)
	sign(t, &c, keys, "alice", "bob")
	secondEntry := canon(t, HistoryEntry{canon(t, c), now.Format(time.RFC3339Nano)})
	extended := append(append([][]byte(nil), history...), secondEntry)
	second, err := Replay(root, extended)
	if err != nil {
		t.Fatal(err)
	}
	// Replay intentionally permits valid prefixes and signed successors. Import
	// needs an independent end-state expectation to distinguish them.
	for _, test := range []struct {
		name     string
		history  [][]byte
		sequence uint64
		hash     string
	}{
		{"missing-tip", nil, 1, Digest(first)},
		{"missing-last", history, 2, Digest(second)},
		{"signed-unexecuted-append", extended, 1, Digest(first)},
		{"same-length-wrong-record", history, 1, Digest(second)},
		{"missing-pin", history, 1, ""},
		{"uppercase-pin", history, 1, strings.ToUpper(Digest(first))},
		{"out-of-range", history, MaxHistory + 1, Digest(first)},
		{"bootstrap-without-pin", nil, 0, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ReplayExpected(root, test.history, test.sequence, test.hash); err == nil {
				t.Fatal("unagreed end state imported")
			}
		})
	}
	for i, tc := range []struct {
		h      [][]byte
		record []byte
	}{{nil, initial}, {history, first}, {extended, second}} {
		got, err := ReplayExpected(root, tc.h, uint64(i), Digest(tc.record))
		if err != nil || !bytes.Equal(got, tc.record) {
			t.Fatal("agreed import", err)
		}
	}
	t.Run("joint-history-and-checkpoint-replacement-is-not-authentication", func(t *testing.T) {
		// The approved tip is first. A caller supplying both an unexecuted
		// successor and its matching expectation can still pass local consistency
		// checks; the migration integration must authenticate the expected pair.
		got, err := ReplayExpected(root, extended, 2, Digest(second))
		if err != nil || !bytes.Equal(got, second) {
			t.Fatal("external-provenance boundary changed", err)
		}
	})
	if got, err := ReplayExpected(nil, nil, 0, ""); err != nil || got != nil {
		t.Fatal("disabled registry", err)
	}
	for _, tc := range []struct {
		h    [][]byte
		seq  uint64
		hash string
	}{{history, 0, ""}, {nil, 1, ""}, {nil, 0, Digest(first)}} {
		if _, err := ReplayExpected(nil, tc.h, tc.seq, tc.hash); err == nil {
			t.Fatal("orphan history/checkpoint accepted")
		}
	}
}
