package submission

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	abci "github.com/cometbft/cometbft/abci/types"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

func TestRPCCollectsVerifiableReceiptAfterDroppedBroadcast(t *testing.T) {
	f := newOutboxFixture(t)
	var mu sync.Mutex
	accepted := false
	broadcasts := 0
	hash, _ := hex.DecodeString(rv.Digest(f.signed))
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		reply := func(v any) {
			raw, err := cmtjson.Marshal(v)
			if err != nil {
				t.Error(err)
				http.Error(w, "marshal", 500)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": json.RawMessage(raw)})
		}
		if r.Method == http.MethodGet {
			height, _ := strconv.ParseUint(r.URL.Query().Get("height"), 10, 64)
			switch r.URL.Path {
			case "/status":
				var status rpc.ResultStatus
				status.NodeInfo.Network = "upside_61879-1"
				status.SyncInfo.LatestBlockHeight = 11
				if accepted {
					status.SyncInfo.LatestBlockHeight = 14
				}
				reply(status)
			case "/commit":
				var v rpc.ResultCommit
				if cmtjson.Unmarshal(f.blocks[height].Commit, &v) != nil {
					http.Error(w, "height", 400)
					return
				}
				reply(v)
			case "/validators":
				var v rpc.ResultValidators
				if cmtjson.Unmarshal(f.blocks[height].Validators, &v) != nil {
					http.Error(w, "height", 400)
					return
				}
				reply(v)
			case "/abci_query":
				if height != 10 || r.URL.Query().Get("path") != "\"/store/upside/key\"" || r.URL.Query().Get("prove") != "true" {
					t.Error("wrong policy query")
				}
				var v rpc.ResultABCIQuery
				_ = cmtjson.Unmarshal(f.query, &v)
				reply(v)
			default:
				http.NotFound(w, r)
			}
			return
		}
		var req struct {
			Method string                     `json:"method"`
			Params map[string]json.RawMessage `json:"params"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			http.Error(w, "json", 400)
			return
		}
		switch req.Method {
		case "broadcast_tx_sync":
			var tx string
			_ = json.Unmarshal(req.Params["tx"], &tx)
			raw, err := base64.StdEncoding.DecodeString(tx)
			if err != nil || !bytes.Equal(raw, f.signed) {
				t.Error("RPC did not send exact retained bytes")
			}
			accepted = true
			broadcasts++
			// The upstream accepted the bytes, then the network lost the response.
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
		case "tx":
			var h string
			var prove bool
			_ = json.Unmarshal(req.Params["hash"], &h)
			_ = json.Unmarshal(req.Params["prove"], &prove)
			if h != base64.StdEncoding.EncodeToString(hash) || !prove {
				t.Error("invalid CometBFT tx query encoding")
			}
			if !accepted {
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "not found"}})
				return
			}
			reply(rpc.ResultTx{Hash: hash, Height: 12, Index: 1, Tx: types.Tx(f.signed), Proof: f.included.Tx, TxResult: *f.included.Result})
		case "block_results":
			var h string
			_ = json.Unmarshal(req.Params["height"], &h)
			if h != "12" {
				t.Error("wrong execution height")
			}
			reply(rpc.ResultBlockResults{Height: 12, TxsResults: []*abci.ExecTxResult{{Code: 1}, f.included.Result}})
		default:
			http.Error(w, "method", 400)
		}
	})
	primary := httptest.NewServer(handler)
	defer primary.Close()
	witness := httptest.NewServer(handler)
	defer witness.Close()
	p := f.profile
	p.RPC = []string{primary.URL, witness.URL}
	source := RPC{}
	ctx := context.Background()
	current, err := source.Current(ctx, p, p.Checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := verifyCurrent(ctx, p, p.Checkpoint, current, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = source.Lookup(ctx, p, anchor, rv.Digest(f.signed)); err == nil {
		t.Fatal("not-found treated as proof")
	}
	if _, err = source.Broadcast(ctx, p, f.signed); err == nil {
		t.Fatal("lost response appeared successful")
	}
	evidence, err := source.Lookup(ctx, p, anchor, rv.Digest(f.signed))
	if err != nil {
		t.Fatal(err)
	}
	id, h, code, err := verifyInclusion(ctx, p, anchor, f.signed, *evidence, f.now)
	if err != nil || id != 7 || h != 12 || code != 0 {
		t.Fatalf("receipt %d/%d/%d: %v", id, h, code, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if broadcasts != 1 {
		t.Fatal("HTTP transport retried a mutating POST")
	}
}
func TestRPCTransportRejectsAmbiguousResponses(t *testing.T) {
	for _, mode := range []string{"redirect", "http-error", "rpc-error", "missing-result", "oversize", "checktx-funding-failure"} {
		t.Run(mode, func(t *testing.T) {
			redirected := 0
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected++ }))
			defer target.Close()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch mode {
				case "redirect":
					http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
				case "http-error":
					http.Error(w, "unavailable", 503)
				case "rpc-error":
					w.Write([]byte(`{"result":{},"error":{"code":-1}}`))
				case "missing-result":
					w.Write([]byte(`{"jsonrpc":"2.0","id":1}`))
				case "oversize":
					w.Write(bytes.Repeat([]byte("x"), MaxDocument+1))
				case "checktx-funding-failure":
					raw, _ := cmtjson.Marshal(rpc.ResultBroadcastTx{Code: 5, Codespace: "sdk"})
					_ = json.NewEncoder(w).Encode(map[string]any{"result": json.RawMessage(raw)})
				}
			}))
			defer server.Close()
			if _, err := (RPC{}).Broadcast(context.Background(), Profile{RPC: []string{server.URL}}, []byte("test")); err == nil {
				t.Fatal("ambiguous response accepted")
			}
			if redirected != 0 {
				t.Fatal("followed credential/transaction redirect")
			}
		})
	}
}
