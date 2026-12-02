package cometproof

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	status "github.com/Upside-Foundation/release-tools/releasestatus"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
)

// Source only collects untrusted evidence. It cannot authenticate a header or
// policy. Redirects and environment proxies are disabled; results are bounded.
type Source struct {
	base   *url.URL
	client *http.Client
}

func NewSource(raw string) (*Source, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" {
		return nil, ErrProof
	}
	ip := net.ParseIP(u.Hostname())
	loopback := u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return nil, ErrProof
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &Source{base: u, client: &http.Client{Timeout: 5 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrProof }}}, nil
}

// Close releases idle transport connections. It does not cancel an active call.
func (s *Source) Close() { s.client.CloseIdleConnections() }

// LatestHeight is an untrusted hint. Signed headers, not status, establish trust.
func (s *Source) LatestHeight(ctx context.Context, chainID string) (uint64, error) {
	if chainID == "" || len(chainID) > 50 {
		return 0, ErrProof
	}
	raw, err := s.get(ctx, "status", nil)
	if err != nil {
		return 0, err
	}
	var observed rpc.ResultStatus
	if cmtjson.Unmarshal(raw, &observed) != nil || observed.NodeInfo.Network != chainID || observed.SyncInfo.CatchingUp || observed.SyncInfo.LatestBlockHeight < 2 {
		return 0, ErrProof
	}
	return uint64(observed.SyncInfo.LatestBlockHeight), nil
}

// Headers collects a direct transition at an exact height. It never discovers
// alternate peers, supplies trust, or silently substitutes a different height.
func (s *Source) Headers(ctx context.Context, anchor Checkpoint, height uint64) (HeaderChain, error) {
	if !validCheckpoint(anchor) || height < anchor.Height || height > math.MaxInt64 {
		return HeaderChain{}, ErrProof
	}
	first, err := s.block(ctx, anchor.Height)
	if err != nil {
		return HeaderChain{}, err
	}
	final := first
	if height != anchor.Height {
		final, err = s.block(ctx, height)
		if err != nil {
			return HeaderChain{}, err
		}
	}
	return HeaderChain{Anchor: first, Headers: []Block{final}}, nil
}

var storeName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,127}$`)

// StoreQuery requests exact membership evidence at an application height.
// The caller must authenticate it before interpreting any returned value.
func (s *Source) StoreQuery(ctx context.Context, store string, key []byte, height uint64) (json.RawMessage, error) {
	if !storeName.MatchString(store) || len(key) == 0 || len(key) > 1024 || height == 0 || height > math.MaxInt64 {
		return nil, ErrProof
	}
	return s.get(ctx, "abci_query", url.Values{"path": {`"/store/` + store + `/key"`}, "data": {fmt.Sprintf("0x%x", key)}, "height": {strconv.FormatUint(height, 10)}, "prove": {"true"}})
}
func (s *Source) get(ctx context.Context, method string, params url.Values) (json.RawMessage, error) {
	u := *s.base
	u.Path = strings.TrimRight(u.Path, "/") + "/" + method
	q := u.Query()
	for key, values := range params {
		q[key] = values
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, ErrProof
	}
	response, err := s.client.Do(req)
	if err != nil {
		return nil, ErrProof
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, ErrProof
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, MaxEvidence+1))
	if err != nil || len(data) > MaxEvidence {
		return nil, ErrProof
	}
	var result struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if json.Unmarshal(data, &result) != nil || len(result.Result) == 0 || len(result.Error) != 0 && string(result.Error) != "null" {
		return nil, ErrProof
	}
	return result.Result, nil
}
func (s *Source) block(ctx context.Context, height uint64) (Block, error) {
	h := strconv.FormatUint(height, 10)
	commit, err := s.get(ctx, "commit", url.Values{"height": {h}})
	if err != nil {
		return Block{}, err
	}
	// Aggregate complete pages; validation/authentication occurs in Verify.
	var all rpc.ResultValidators
	for page := 1; page <= 10; page++ {
		data, err := s.get(ctx, "validators", url.Values{"height": {h}, "per_page": {"100"}, "page": {strconv.Itoa(page)}})
		if err != nil {
			return Block{}, err
		}
		var part rpc.ResultValidators
		if cmtjson.Unmarshal(data, &part) != nil || part.Total < 1 || part.Total > 1000 || part.Count != len(part.Validators) || part.Count == 0 || uint64(part.BlockHeight) != height {
			return Block{}, ErrProof
		}
		if page == 1 {
			all.BlockHeight = part.BlockHeight
			all.Total = part.Total
		} else if all.Total != part.Total {
			return Block{}, ErrProof
		}
		all.Validators = append(all.Validators, part.Validators...)
		if len(all.Validators) > all.Total {
			return Block{}, ErrProof
		}
		if len(all.Validators) == all.Total {
			all.Count = all.Total
			validators, err := cmtjson.Marshal(all)
			return Block{commit, validators}, err
		}
	}
	return Block{}, ErrProof
}

// Fetch currently supplies a direct light-client transition. Large validator-set
// changes may need intermediate headers; failure never resets the anchor.
func (s *Source) Fetch(ctx context.Context, scope status.Scope, anchor Checkpoint) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if !validCheckpoint(anchor) || !status.ValidScope(scope) {
		return nil, ErrProof
	}
	raw, err := s.get(ctx, "status", nil)
	if err != nil {
		return nil, err
	}
	var observed rpc.ResultStatus
	if cmtjson.Unmarshal(raw, &observed) != nil || observed.NodeInfo.Network != scope.ChainID || observed.SyncInfo.CatchingUp || observed.SyncInfo.LatestBlockHeight < 2 || uint64(observed.SyncInfo.LatestBlockHeight) < anchor.Height {
		return nil, ErrProof
	}
	height := uint64(observed.SyncInfo.LatestBlockHeight)
	first, err := s.block(ctx, anchor.Height)
	if err != nil {
		return nil, err
	}
	final := first
	if height != anchor.Height {
		final, err = s.block(ctx, height)
		if err != nil {
			return nil, err
		}
	}
	query, err := s.get(ctx, "abci_query", url.Values{"path": {`"/store/` + status.StoreName + `/key"`}, "data": {fmt.Sprintf("0x%02x", status.CurrentKey)}, "height": {strconv.FormatUint(height-1, 10)}, "prove": {"true"}})
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(Evidence{Anchor: first, Headers: []Block{final}, Query: query})
	if err != nil || len(data) > MaxEvidence {
		return nil, ErrProof
	}
	return data, nil
}
