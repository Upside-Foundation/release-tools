package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const statusPassed = "PROPOSAL_STATUS_PASSED"

// Proposal holds the fields of a gov v1 proposal that the relay reads.
type Proposal struct {
	ID            uint64
	Status        string
	Title         string
	Metadata      string
	VotingEndTime time.Time
	// Messages are the proposal's messages, re-encoded with sorted keys so
	// that answers from different nodes compare byte for byte.
	Messages []json.RawMessage
}

type restProposal struct {
	ID            string            `json:"id"`
	Status        string            `json:"status"`
	Title         string            `json:"title"`
	Metadata      string            `json:"metadata"`
	VotingEndTime time.Time         `json:"voting_end_time"`
	Messages      []json.RawMessage `json:"messages"`
}

type restProposalsPage struct {
	Proposals  []restProposal `json:"proposals"`
	Pagination struct {
		NextKey string `json:"next_key"`
	} `json:"pagination"`
}

// Chain reads passed proposals from several REST endpoints and accepts an
// answer only when every endpoint gives the same one. A single endpoint can
// lie or lag; requiring agreement means an attacker has to control all of
// them. Any disagreement is an error and the relay does nothing that run.
type Chain struct {
	Endpoints []string // Cosmos REST base URLs, e.g. https://host/blockchain
	HTTP      *http.Client
}

func (c *Chain) PassedProposals(ctx context.Context) ([]Proposal, error) {
	if len(c.Endpoints) == 0 {
		return nil, fmt.Errorf("no chain endpoints configured")
	}
	var first []Proposal
	var firstCanon string
	for i, ep := range c.Endpoints {
		ps, err := c.fetchPassed(ctx, ep)
		if err != nil {
			return nil, fmt.Errorf("endpoint %s: %w", ep, err)
		}
		canon, err := json.Marshal(ps)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			first, firstCanon = ps, string(canon)
			continue
		}
		if string(canon) != firstCanon {
			return nil, fmt.Errorf("endpoints %s and %s disagree about passed proposals", c.Endpoints[0], ep)
		}
	}
	return first, nil
}

func (c *Chain) fetchPassed(ctx context.Context, base string) ([]Proposal, error) {
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	var out []Proposal
	nextKey := ""
	for page := 0; ; page++ {
		if page > 1000 {
			return nil, fmt.Errorf("more than 1000 pages of proposals")
		}
		q := url.Values{}
		q.Set("proposal_status", statusPassed)
		q.Set("pagination.limit", "100")
		if nextKey != "" {
			q.Set("pagination.key", nextKey)
		}
		u := strings.TrimRight(base, "/") + "/cosmos/gov/v1/proposals?" + q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		resp, err := hc.Do(req)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
		}
		var pg restProposalsPage
		if err := json.Unmarshal(body, &pg); err != nil {
			return nil, fmt.Errorf("GET %s: %w", u, err)
		}
		for _, rp := range pg.Proposals {
			p, err := rp.toProposal()
			if err != nil {
				return nil, err
			}
			out = append(out, p)
		}
		if pg.Pagination.NextKey == "" {
			break
		}
		nextKey = pg.Pagination.NextKey
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (rp restProposal) toProposal() (Proposal, error) {
	id, err := strconv.ParseUint(rp.ID, 10, 64)
	if err != nil {
		return Proposal{}, fmt.Errorf("proposal id %q: %w", rp.ID, err)
	}
	if rp.Status != statusPassed {
		return Proposal{}, fmt.Errorf("proposal %d has status %s in a passed-only query", id, rp.Status)
	}
	p := Proposal{ID: id, Status: rp.Status, Title: rp.Title, Metadata: rp.Metadata, VotingEndTime: rp.VotingEndTime.UTC()}
	for _, m := range rp.Messages {
		var v any
		if err := json.Unmarshal(m, &v); err != nil {
			return Proposal{}, fmt.Errorf("proposal %d message: %w", id, err)
		}
		canon, err := json.Marshal(v) // maps marshal with sorted keys
		if err != nil {
			return Proposal{}, err
		}
		p.Messages = append(p.Messages, canon)
	}
	return p, nil
}

const msgSoftwareUpgrade = "/cosmos.upgrade.v1beta1.MsgSoftwareUpgrade"

// releasePlatform is the only target scripts/build-release.sh produces.
const releasePlatform = "linux/amd64"

// UpgradeChecksums returns, for each MsgSoftwareUpgrade in the proposal, the
// checksums its plan.info gives to cosmovisor. A software upgrade whose info
// is not inline JSON with a checksum on every binary is an error: validators
// run cosmovisor with DAEMON_DOWNLOAD_MUST_HAVE_CHECKSUM=true and would refuse
// it anyway, and the relay should not publish a release the chain cannot use.
func (p Proposal) UpgradeChecksums() (map[string]string, []string, bool, error) {
	found := false
	out := map[string]string{}
	var names []string
	for _, raw := range p.Messages {
		var m struct {
			Type string `json:"@type"`
			Plan struct {
				Name string `json:"name"`
				Info string `json:"info"`
			} `json:"plan"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, nil, false, err
		}
		if m.Type != msgSoftwareUpgrade {
			continue
		}
		if found {
			return nil, nil, true, fmt.Errorf("proposal %d: expected one software upgrade plan", p.ID)
		}
		found = true
		names = append(names, m.Plan.Name)
		var info struct {
			Binaries map[string]string `json:"binaries"`
		}
		if err := json.Unmarshal([]byte(m.Plan.Info), &info); err != nil || len(info.Binaries) == 0 {
			return nil, nil, true, fmt.Errorf("proposal %d: upgrade plan info is not inline JSON with binaries", p.ID)
		}
		for platform, u := range info.Binaries {
			if platform != releasePlatform {
				return nil, nil, true, fmt.Errorf("proposal %d: upgrade binary platform %q is not built by scripts/build-release.sh (%s)", p.ID, platform, releasePlatform)
			}
			h, err := upgradeChecksum(u)
			if err != nil {
				return nil, nil, true, fmt.Errorf("proposal %d: upgrade binary for %s: %w", p.ID, platform, err)
			}
			out[platform] = h
		}
	}
	return out, names, found, nil
}

// upgradeChecksum returns the sha256 hex of a cosmovisor download URL. The URL
// must carry exactly one checksum parameter, of the form sha256:<64 hex>.
// Cosmovisor's downloader reads only the first checksum parameter, so a URL
// with two could be checked against a different hash than the one here.
func upgradeChecksum(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	vals := u.Query()["checksum"]
	if len(vals) != 1 {
		return "", fmt.Errorf("URL has %d checksum parameters, want exactly 1", len(vals))
	}
	algo, h, ok := strings.Cut(vals[0], ":")
	if !ok || algo != "sha256" || !sha256Re.MatchString(h) {
		return "", fmt.Errorf("checksum %q is not sha256:<64 lowercase hex>", vals[0])
	}
	return h, nil
}
