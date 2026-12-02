package submission

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

type RPC struct{}

func endpoint(raw string, allow bool) error {
	u, e := url.Parse(raw)
	if e != nil {
		return e
	}
	ip := net.ParseIP(u.Hostname())
	if u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.Path != "" || (u.Scheme != "https" && !(allow && u.Scheme == "http" && ip != nil && ip.IsLoopback())) {
		return fmt.Errorf("invalid pinned submission endpoint")
	}
	return nil
}
func sources(p Profile) ([]*cp.Source, error) {
	var all []*cp.Source
	for _, u := range p.RPC {
		s, e := cp.NewSource(u)
		if e != nil {
			for _, x := range all {
				x.Close()
			}
			return nil, e
		}
		all = append(all, s)
	}
	return all, nil
}
func (RPC) Current(ctx context.Context, p Profile, anchor cp.Checkpoint) (CurrentEvidence, error) {
	return accountOrPolicyEvidence(ctx, p, anchor, "upside", []byte{rp.CurrentKey})
}
func (RPC) Account(ctx context.Context, p Profile, anchor cp.Checkpoint) (CurrentEvidence, error) {
	key, err := accountStoreKey(p)
	if err != nil {
		return CurrentEvidence{}, err
	}
	return accountOrPolicyEvidence(ctx, p, anchor, "acc", key)
}
func accountOrPolicyEvidence(ctx context.Context, p Profile, anchor cp.Checkpoint, store string, key []byte) (CurrentEvidence, error) {
	return scopedEvidence(ctx, p, anchor, store, key, 0)
}

func (RPC) AccountAt(ctx context.Context, p Profile, anchor cp.Checkpoint, height uint64) (CurrentEvidence, error) {
	key, err := accountStoreKey(p)
	if err != nil || height < 2 {
		return CurrentEvidence{}, fmt.Errorf("valid submission account and height required")
	}
	return scopedEvidence(ctx, p, anchor, "acc", key, height)
}

func scopedEvidence(ctx context.Context, p Profile, anchor cp.Checkpoint, store string, key []byte, height uint64) (CurrentEvidence, error) {
	var e CurrentEvidence
	b, _ := rp.ParseBootstrap(p.Bootstrap)
	all, err := sources(p)
	if err != nil {
		return e, err
	}
	defer func() {
		for _, s := range all {
			s.Close()
		}
	}()
	if height == 0 {
		for _, s := range all {
			h, err := s.LatestHeight(ctx, b.ChainID)
			if err != nil {
				return e, err
			}
			if h > height {
				height = h
			}
		}
	}
	for i, s := range all {
		chain, err := s.Headers(ctx, anchor, height)
		if err != nil {
			return e, err
		}
		if i == 0 {
			query, err := s.StoreQuery(ctx, store, key, height-1)
			if err != nil {
				return e, err
			}
			e.Primary = cp.Evidence{Anchor: chain.Anchor, Headers: chain.Headers, Query: query}
		} else {
			e.Witnesses = append(e.Witnesses, chain)
		}
	}
	return e, nil
}
func rpcCall(ctx context.Context, base, method string, params any, out any) error {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("submission RPC redirect refused") }}
	response, err := client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, MaxDocument+1))
	if err != nil {
		return err
	}
	if response.StatusCode != 200 || len(raw) > MaxDocument {
		return fmt.Errorf("submission RPC response unavailable or oversized")
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if json.Unmarshal(raw, &envelope) != nil || len(envelope.Result) == 0 || (len(envelope.Error) > 0 && string(envelope.Error) != "null") {
		return fmt.Errorf("submission RPC outcome unavailable; retain pending transaction")
	}
	return cmtjson.Unmarshal(envelope.Result, out)
}
func (RPC) Broadcast(ctx context.Context, p Profile, raw []byte) (string, error) {
	var r rpc.ResultBroadcastTx
	err := rpcCall(ctx, p.RPC[0], "broadcast_tx_sync", map[string]string{"tx": base64.StdEncoding.EncodeToString(raw)}, &r)
	if err != nil {
		return "", err
	}
	if r.Code != 0 {
		return hex.EncodeToString(r.Hash), fmt.Errorf("CheckTx rejected code %d (%s); reconcile before any retry; funding is external", r.Code, r.Codespace)
	}
	return hex.EncodeToString(r.Hash), nil
}
func (RPC) Lookup(ctx context.Context, p Profile, anchor cp.Checkpoint, hash string) (*Inclusion, error) {
	var found rpc.ResultTx
	decoded, _ := hex.DecodeString(hash)
	if err := rpcCall(ctx, p.RPC[0], "tx", map[string]any{"hash": base64.StdEncoding.EncodeToString(decoded), "prove": true}, &found); err != nil {
		return nil, err
	}
	if found.Height < 1 || rv.Digest(found.Tx) != hash {
		return nil, fmt.Errorf("transaction lookup identity mismatch")
	}
	b, _ := rp.ParseBootstrap(p.Bootstrap)
	all, err := sources(p)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, s := range all {
			s.Close()
		}
	}()
	var results rpc.ResultBlockResults
	if err = rpcCall(ctx, p.RPC[0], "block_results", map[string]string{"height": strconv.FormatInt(found.Height, 10)}, &results); err != nil {
		return nil, err
	}
	if results.Height != found.Height || int(found.Index) >= len(results.TxsResults) {
		return nil, fmt.Errorf("execution result unavailable")
	}
	for _, r := range results.TxsResults {
		if r == nil {
			return nil, fmt.Errorf("invalid execution result list")
		}
	}
	e := &Inclusion{Tx: found.Proof, Result: results.TxsResults[found.Index], ResultProof: types.NewResults(results.TxsResults).ProveResult(int(found.Index))}
	height := uint64(found.Height + 1)
	for _, s := range all {
		h, err := s.LatestHeight(ctx, b.ChainID)
		if err != nil {
			return nil, err
		}
		if h > height {
			height = h
		}
	}
	for i, s := range all {
		chain, err := s.Headers(ctx, anchor, height)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			at, err := s.Headers(ctx, anchor, uint64(found.Height))
			if err != nil {
				return nil, err
			}
			after, err := s.Headers(ctx, anchor, uint64(found.Height+1))
			if err != nil {
				return nil, err
			}
			headers := append(at.Headers, after.Headers...)
			if height > uint64(found.Height+1) {
				headers = append(headers, chain.Headers...)
			}
			chain.Headers = headers
			e.Chain = chain
		} else {
			e.Witnesses = append(e.Witnesses, chain)
		}
	}
	return e, nil
}
