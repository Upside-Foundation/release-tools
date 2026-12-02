package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetadataRoundTripAndLength(t *testing.T) {
	m := Merge{V: 1, Repo: testRepo, Commit: strings.Repeat("a", 40), Sums: strings.Repeat("b", 64)}
	s, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(s) > MaxMetadataLen {
		t.Fatalf("metadata is %d bytes", len(s))
	}
	got, err := ParseMetadata(s)
	if err != nil || *got != m {
		t.Fatalf("got %+v %v", got, err)
	}
	t.Logf("metadata is %d of %d bytes: %s", len(s), MaxMetadataLen, s)
}

func TestMetadataRejectsLookalikes(t *testing.T) {
	c := strings.Repeat("a", 40)
	h := strings.Repeat("b", 64)
	for _, s := range []string{
		"upside-merge/1 a/b " + strings.ToUpper(c),
		"upside-merge/2 a/b " + c,
		"upside-merge/1 a/b " + c + " " + h + " extra",
		"upside-merge/1 a/b " + c + " ",
		"upside-merge/1  a/b " + c,
		"upside-merge/1 ab " + c,
		"upside-merge/1 a/b/c " + c,
		"upside-merge/1 a/b " + c[:39],
		"upside-merge/1 a/b " + c + " " + h[:63],
		"upside-merge/1 a/b " + c + "\n",
	} {
		if _, err := ParseMetadata(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	for _, s := range []string{"", "ipfs://Qm", `{"title":"t","summary":"s"}`, " upside-merge/1 a/b " + c} {
		if m, err := ParseMetadata(s); m != nil || err != nil {
			t.Errorf("%q should be ignored", s)
		}
	}
}

func TestSumsCanonical(t *testing.T) {
	s := Sums{"b": strings.Repeat("1", 64), "a": strings.Repeat("2", 64)}
	b := s.Bytes()
	if !strings.HasPrefix(string(b), strings.Repeat("2", 64)+"  a\n") {
		t.Fatalf("not sorted: %q", b)
	}
	if _, err := ParseSums(b); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Repeat("1", 64) + "  b\n" + strings.Repeat("2", 64) + "  a\n", // unsorted
		strings.Repeat("1", 64) + " *b\n",                                     // binary-mode marker
		strings.Repeat("1", 64) + "  ../b\n",
		strings.Repeat("1", 64) + "  b",
	} {
		if _, err := ParseSums([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// The shape of a live mainnet response (proposal 3), trimmed.
const liveShape = `{"proposals":[{"id":"%ID%","messages":[{"@type":"/cosmos.distribution.v1beta1.MsgCommunityPoolSpend","authority":"up10d07y265gmmuvt4z0w9aw880jnsr700jwh8mz8","recipient":"up1g0mk","amount":[{"denom":"aup","amount":"1"}]}],"status":"PROPOSAL_STATUS_PASSED","final_tally_result":{"yes_count":"1","abstain_count":"0","no_count":"0","no_with_veto_count":"0"},"submit_time":"2026-10-09T20:42:20.733961105Z","deposit_end_time":"2026-10-11T20:42:20.733961105Z","total_deposit":[{"denom":"aup","amount":"100000"}],"voting_start_time":"2026-10-09T20:42:20.733961105Z","voting_end_time":"2026-10-10T20:42:20.733961105Z","metadata":"","title":"t","summary":"s","proposer":"up1x","expedited":true,"failed_reason":""}],"pagination":{"next_key":null,"total":"1"}}`

func server(t *testing.T, id string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cosmos/gov/v1/proposals" || r.URL.Query().Get("proposal_status") != statusPassed {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(strings.ReplaceAll(liveShape, "%ID%", id)))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestChainParsesLiveShapeAndRequiresAgreement(t *testing.T) {
	a, b, c := server(t, "3"), server(t, "3"), server(t, "4")
	ps, err := (&Chain{Endpoints: []string{a.URL, b.URL}}).PassedProposals(context.Background())
	if err != nil || len(ps) != 1 || ps[0].ID != 3 || ps[0].VotingEndTime.Year() != 2026 {
		t.Fatalf("got %+v %v", ps, err)
	}
	if _, err := (&Chain{Endpoints: []string{a.URL, c.URL}}).PassedProposals(context.Background()); err == nil {
		t.Fatal("accepted disagreeing endpoints")
	}
}
