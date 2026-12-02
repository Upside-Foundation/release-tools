package submission

import (
	"bytes"
	"context"
	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"github.com/cosmos/btcutil/bech32"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/sha3"
	"testing"
)

type reviewFixtureSource struct{ *expirationFixtureSource }

func (s reviewFixtureSource) AccountAt(ctx context.Context, p Profile, anchor cp.Checkpoint, height uint64) (CurrentEvidence, error) {
	s.height = height
	return s.Account(ctx, p, anchor)
}
func TestReviewSubmissionProfile(t *testing.T) {
	for _, role := range []string{"worker", "signer"} {
		t.Run(role, func(t *testing.T) {
			f := journalFixture(t)
			path, journal, src := f.initializeJournal(role)
			s := f.openJournal(path, journal)
			source := reviewFixtureSource{&expirationFixtureSource{fixtureSource: src}}
			next := fixtureDecode[Profile](t, f.rawProfile)
			next.MaxFee = "2000"
			before := historyPin(t, s)
			review := func() (ProfileChangeReview, error) {
				raw := canonical(t, next)
				return s.ReviewProfileChange(context.Background(), raw, rv.Digest(raw), source)
			}
			report, err := review()
			if err != nil || report.Role != role || report.CurrentSequence != f.request.AccountSequence || report.Checkpoint != f.pins[11] || report.ChangedFields[0] != "max_fee" {
				t.Fatal(report, err)
			}
			next.Journal.InitialSequence++
			if _, err = review(); err == nil {
				t.Fatal("same wallet sequence reset")
			}
			next.Journal.InitialSequence--
			next.Checks = nil
			if _, err = review(); err == nil {
				t.Fatal("lost required checks")
			}
			next.Checks = f.profile.Checks
			next.RPC = append(next.RPC, "http://127.0.0.1:21003")
			if _, err = review(); err == nil {
				t.Fatal("witness configuration changed")
			}
			next.RPC = f.profile.RPC
			key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{24}, 32)).PubKey()
			next.PublicKey = key.SerializeCompressed()
			h := sha3.NewLegacyKeccak256()
			h.Write(key.SerializeUncompressed()[1:])
			bits, err := bech32.ConvertBits(h.Sum(nil)[12:], 8, 5, true)
			if err != nil {
				t.Fatal(err)
			}
			next.Wallet, err = bech32.Encode("up", bits)
			if err != nil {
				t.Fatal(err)
			}
			next.AccountNumber++
			if changes, err := profileChanges(f.profile, next); err != nil || changes[0] != "wallet" {
				t.Fatal(changes, err)
			}
			if _, err = review(); err == nil {
				t.Fatal("old account proof accepted for replacement wallet")
			}
			if historyPin(t, s) != before {
				t.Fatal("review mutated journal")
			}
			next = f.profile
			next.MaxFee = "2000"
			expirationStage(t, f, s, src, "prepared")
			if _, err = review(); err == nil {
				t.Fatal("pending signing request accepted")
			}
		})
	}
}
