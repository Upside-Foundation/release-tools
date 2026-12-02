package cometproof

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
)

func TestHeaderChainRejectsCorruptSameHeightCommit(t *testing.T) {
	b, e, _ := captured(t)
	chain := HeaderChain{Anchor: e.Anchor, Headers: []Block{e.Anchor}}
	now := b.Checkpoint.Time.Add(time.Second)
	if _, err := VerifyHeaderChain(context.Background(), chain, b.Authority.Scope.ChainID, b.Checkpoint, b.Bounds(), now); err != nil {
		t.Fatal(err)
	}
	var commit rpc.ResultCommit
	if err := cmtjson.Unmarshal(chain.Headers[0].Commit, &commit); err != nil {
		t.Fatal(err)
	}
	for i := range commit.Commit.Signatures {
		if len(commit.Commit.Signatures[i].Signature) > 0 {
			commit.Commit.Signatures[i].Signature[0] ^= 0xff
		}
	}
	var err error
	chain.Headers[0].Commit, err = cmtjson.Marshal(commit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyHeaderChain(context.Background(), chain, b.Authority.Scope.ChainID, b.Checkpoint, b.Bounds(), now); err == nil {
		t.Fatal("accepted matching header hash with corrupt commit signatures")
	}
}

func serveResult(w http.ResponseWriter, raw []byte) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":%s}`, raw)
}

func TestSourceCollectsAuthenticatedEvidenceAcrossValidatorPages(t *testing.T) {
	b, e, now := captured(t)
	var final rpc.ResultCommit
	if err := cmtjson.Unmarshal(e.Headers[0].Commit, &final); err != nil {
		t.Fatal(err)
	}
	var pages atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		part := e.Anchor
		if q.Get("height") == strconv.FormatInt(final.Height, 10) {
			part = e.Headers[0]
		}
		switch r.URL.Path {
		case "/rpc/status":
			serveResult(w, []byte(fmt.Sprintf(`{"node_info":{"network":%q},"sync_info":{"catching_up":false,"latest_block_height":%q}}`, b.Authority.Scope.ChainID, strconv.FormatInt(final.Height, 10))))
		case "/rpc/commit":
			serveResult(w, part.Commit)
		case "/rpc/validators":
			var v rpc.ResultValidators
			if err := cmtjson.Unmarshal(part.Validators, &v); err != nil {
				t.Error(err)
				http.Error(w, "fixture", 500)
				return
			}
			if q.Get("per_page") != "100" {
				t.Error("missing explicit page size")
			}
			switch q.Get("page") {
			case "1":
				v.Validators = v.Validators[:2]
			case "2":
				v.Validators = v.Validators[2:]
			default:
				http.Error(w, "unexpected page", 400)
				return
			}
			pages.Add(1)
			v.Count = len(v.Validators)
			raw, err := cmtjson.Marshal(v)
			if err != nil {
				t.Error(err)
				http.Error(w, "fixture", 500)
				return
			}
			serveResult(w, raw)
		case "/rpc/abci_query":
			if q.Get("path") != `"/store/upside/key"` || q.Get("data") != "0x08" || q.Get("height") != strconv.FormatInt(final.Height-1, 10) || q.Get("prove") != "true" {
				t.Error("query did not request the exact current-policy key at the committed height")
			}
			serveResult(w, e.Query)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	s, err := NewSource(server.URL + "/rpc")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.Fetch(context.Background(), b.Authority.Scope, b.Checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	if pages.Load() != 4 {
		t.Fatalf("got %d validator pages, want 4", pages.Load())
	}
	if _, err := Verify(context.Background(), raw, b.Authority, b.Checkpoint, b.Bounds(), now); err != nil {
		t.Fatal(err)
	}
}

func TestSourceRejectsIncompleteOrInconsistentValidatorPages(t *testing.T) {
	for _, name := range []string{"count", "empty", "oversized total", "height", "changing total", "missing page"} {
		t.Run(name, func(t *testing.T) {
			b, e, _ := captured(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/commit" {
					serveResult(w, e.Anchor.Commit)
					return
				}
				var v rpc.ResultValidators
				if err := cmtjson.Unmarshal(e.Anchor.Validators, &v); err != nil {
					t.Error(err)
					http.Error(w, "fixture", 500)
					return
				}
				if r.URL.Query().Get("page") == "1" {
					v.Validators = v.Validators[:2]
					v.Count = 2
					switch name {
					case "count":
						v.Count = 1
					case "empty":
						v.Validators = nil
						v.Count = 0
					case "oversized total":
						v.Total = 1001
					case "height":
						v.BlockHeight++
					}
				} else {
					if name == "missing page" {
						http.NotFound(w, r)
						return
					}
					v.Validators = v.Validators[2:]
					v.Count = 1
					v.Total++
				}
				raw, err := cmtjson.Marshal(v)
				if err != nil {
					t.Error(err)
					http.Error(w, "fixture", 500)
					return
				}
				serveResult(w, raw)
			}))
			defer server.Close()
			s, err := NewSource(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.block(context.Background(), b.Checkpoint.Height); err == nil {
				t.Fatal("accepted incomplete validator evidence")
			}
		})
	}
}

func TestSourceRejectsRedirectsAndMalformedResponses(t *testing.T) {
	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1); serveResult(w, []byte(`{}`)) }))
	defer target.Close()
	for _, name := range []string{"redirect", "http failure", "rpc error", "missing result", "malformed json", "oversized response", "timeout"} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch name {
				case "redirect":
					http.Redirect(w, r, target.URL, http.StatusFound)
				case "http failure":
					http.Error(w, "unavailable", http.StatusServiceUnavailable)
				case "rpc error":
					_, _ = w.Write([]byte(`{"result":{},"error":{"code":-1}}`))
				case "missing result":
					_, _ = w.Write([]byte(`{"error":null}`))
				case "malformed json":
					_, _ = w.Write([]byte(`{"result":`))
				case "oversized response":
					_, _ = w.Write([]byte(strings.Repeat(" ", MaxEvidence+1)))
				case "timeout":
					<-r.Context().Done()
				}
			}))
			defer server.Close()
			s, err := NewSource(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			if name == "timeout" {
				s.client.Timeout = 20 * time.Millisecond
			}
			if _, err := s.get(context.Background(), "status", url.Values{}); err == nil {
				t.Fatal("accepted invalid response")
			}
		})
	}
	if redirected.Load() != 0 {
		t.Fatal("followed a redirect")
	}
}

func TestSourceChecksChainAndSynchronizationBeforeCollectingProofs(t *testing.T) {
	for _, name := range []string{"different chain", "catching up", "before checkpoint"} {
		t.Run(name, func(t *testing.T) {
			b, _, _ := captured(t)
			chain, catching, height := b.Authority.Scope.ChainID, false, b.Checkpoint.Height
			switch name {
			case "different chain":
				chain = "other"
			case "catching up":
				catching = true
			case "before checkpoint":
				height--
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/status" {
					t.Error("collected proof after rejecting status")
				}
				serveResult(w, []byte(fmt.Sprintf(`{"node_info":{"network":%q},"sync_info":{"catching_up":%t,"latest_block_height":%q}}`, chain, catching, strconv.FormatUint(height, 10))))
			}))
			defer server.Close()
			s, err := NewSource(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Fetch(context.Background(), b.Authority.Scope, b.Checkpoint); err == nil {
				t.Fatal("accepted wrong chain or unsynchronized node")
			}
		})
	}
}

func TestSourceTransportURLRestrictions(t *testing.T) {
	for _, raw := range []string{"http://example.com", "http://192.168.1.1", "ftp://localhost", "https://example.com/#fragment", "/relative"} {
		if _, err := NewSource(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	for _, raw := range []string{"http://127.0.0.1:26657", "http://[::1]:26657", "https://example.com/rpc"} {
		if _, err := NewSource(raw); err != nil {
			t.Fatalf("rejected %q: %v", raw, err)
		}
	}
}
