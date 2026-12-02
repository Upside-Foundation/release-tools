package cometproof

import (
	"context"
	"testing"

	status "github.com/Upside-Foundation/release-tools/releasestatus"
)

func TestMembershipRequiresApplicationSelectedStoreAndKey(t *testing.T) {
	b, e, now := captured(t)
	for _, tc := range []struct {
		name, store string
		key         []byte
		allowed     bool
	}{
		{"exact", status.StoreName, []byte{status.CurrentKey}, true},
		{"different store", "gov", []byte{status.CurrentKey}, false},
		{"different key", status.StoreName, []byte{status.CurrentKey + 1}, false},
		{"empty store", "", []byte{status.CurrentKey}, false},
		{"empty key", status.StoreName, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value, checkpoint, err := VerifyMembership(context.Background(), encode(t, e), b.Authority.Scope.ChainID, b.Checkpoint, b.Bounds(), now, tc.store, tc.key)
			if (err == nil) != tc.allowed {
				t.Fatal(err)
			}
			if tc.allowed {
				if _, err := status.Verify(value, b.Authority); err != nil {
					t.Fatal(err)
				}
				if checkpoint.Height <= b.Checkpoint.Height {
					t.Fatal("checkpoint did not advance")
				}
			}
		})
	}
}
