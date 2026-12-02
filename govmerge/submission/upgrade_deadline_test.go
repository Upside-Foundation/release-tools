package submission

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
)

type upgradeDeadlineSource struct {
	*fixtureSource
	height uint64
}

func (s *upgradeDeadlineSource) Current(_ context.Context, _ Profile, anchor cp.Checkpoint) (CurrentEvidence, error) {
	chain := cp.HeaderChain{Anchor: s.f.blocks[anchor.Height], Headers: []cp.Block{s.f.blocks[s.height]}}
	var query rpc.ResultABCIQuery
	if err := cmtjson.Unmarshal(s.f.query, &query); err != nil {
		return CurrentEvidence{}, err
	}
	query.Response.Height = int64(s.height) - 1
	raw, err := cmtjson.Marshal(query)
	return CurrentEvidence{Primary: cp.Evidence{Anchor: chain.Anchor, Headers: chain.Headers, Query: raw}, Witnesses: []cp.HeaderChain{chain}}, err
}

func TestUpgradeDeadlineStopsEverySubmissionBoundary(t *testing.T) {
	for _, stage := range []string{"prepare", "import", "handoff", "broadcast"} {
		for _, height := range []uint64{12, 13} {
			t.Run(fmt.Sprintf("%s/height-%d", stage, height), func(t *testing.T) {
				f := newOutboxActionFixture(t, 12)
				path, base := f.initialize()
				src := &upgradeDeadlineSource{base, 11}
				s := f.open(path)
				defer s.Close()
				ctx := context.Background()
				if stage != "prepare" {
					if _, err := s.Prepare(ctx, f.rawRequest, rv.Digest(f.rawRequest), f.files, src); err != nil {
						t.Fatal(err)
					}
				}
				if stage == "handoff" || stage == "broadcast" {
					if err := s.ImportSigned(ctx, f.signed, f.files, src); err != nil {
						t.Fatal(err)
					}
				}
				before, err := os.ReadFile(filepath.Join(path, "state.json"))
				if err != nil {
					t.Fatal(err)
				}
				src.height = height
				switch stage {
				case "prepare":
					_, err = s.Prepare(ctx, f.rawRequest, rv.Digest(f.rawRequest), f.files, src)
				case "import":
					err = s.ImportSigned(ctx, f.signed, f.files, src)
				case "handoff":
					var signed []byte
					signed, err = s.Handoff(ctx, rv.Digest(f.rawRequest), f.files, src)
					if len(signed) > 0 {
						t.Fatal("released expired signing bytes")
					}
				case "broadcast":
					err = s.Broadcast(ctx, f.files, src, false)
				}
				if err == nil || !strings.Contains(err.Error(), "upgrade height already reached") {
					t.Fatal("wrong deadline rejection", err)
				}
				after, err := os.ReadFile(filepath.Join(path, "state.json"))
				if err != nil || !bytes.Equal(before, after) || src.broadcasts != 0 {
					t.Fatal("deadline changed outbox or broadcast", err)
				}
				s.Close()
				s = f.open(path)
			})
		}
	}
}

type unresolvedUpgradeReceipt struct{ *upgradeDeadlineSource }

func (*unresolvedUpgradeReceipt) Lookup(context.Context, Profile, cp.Checkpoint, string) (*Inclusion, error) {
	return nil, nil
}

func TestUpgradeDeadlineBlocksPreviouslyHandedOffOrBroadcastRetries(t *testing.T) {
	for _, stage := range []string{"handoff", "broadcast"} {
		t.Run(stage, func(t *testing.T) {
			f := newOutboxActionFixture(t, 12)
			path, base := f.initialize()
			src := &upgradeDeadlineSource{base, 11}
			live := &unresolvedUpgradeReceipt{src}
			s := f.open(path)
			defer s.Close()
			ctx := context.Background()
			prepareSigned(t, f, s, live)
			if stage == "handoff" {
				if _, err := s.Handoff(ctx, rv.Digest(f.rawRequest), f.files, live); err != nil {
					t.Fatal(err)
				}
			} else if err := s.Broadcast(ctx, f.files, live, false); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(filepath.Join(path, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			src.height = 12
			if stage == "handoff" {
				var raw []byte
				raw, err = s.Handoff(ctx, rv.Digest(f.rawRequest), f.files, live)
				if len(raw) > 0 {
					t.Fatal("repeated signature handoff after deadline")
				}
			} else {
				err = s.Broadcast(ctx, f.files, live, true)
			}
			if err == nil || !strings.Contains(err.Error(), "upgrade height already reached") {
				t.Fatal("retry escaped deadline", err)
			}
			after, err := os.ReadFile(filepath.Join(path, "state.json"))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("retry changed unresolved outbox", err)
			}
			want := 0
			if stage == "broadcast" {
				want = 1
			}
			if src.broadcasts != want {
				t.Fatal("extra broadcast", src.broadcasts)
			}
		})
	}
}

func TestUpgradeDeadlineDoesNotEraseACommittedSubmission(t *testing.T) {
	// The fixture transaction commits at 12, before the approved height 13.
	f := newOutboxActionFixture(t, 13)
	path, base := f.initialize()
	src := &upgradeDeadlineSource{base, 11}
	s := f.open(path)
	prepareSigned(t, f, s, src)
	if err := s.Broadcast(context.Background(), f.files, src, false); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = f.open(path)
	defer s.Close()
	src.height = 13
	r, err := s.Reconcile(context.Background(), src)
	if err != nil || r.ProposalID != 7 || r.Code != 0 || src.broadcasts != 1 {
		t.Fatal("lost authenticated receipt after upgrade deadline", err)
	}
	if _, err = s.Prepare(context.Background(), f.rawRequest, rv.Digest(f.rawRequest), f.files, src); err == nil {
		t.Fatal("submitted the same candidate twice")
	}
}
