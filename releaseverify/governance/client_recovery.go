package governance

import (
	"context"
	"fmt"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const ClientRecoverySchema = "upside-release-recovery/1"
const MaxClientRecovery = 4*rv.MaxDocument + 1024

// ClientRecovery preserves exact signed record, source and investigation bytes.
// No private key or externally supplied replacement checkpoint is accepted.
type ClientRecovery struct {
	Schema        string `json:"schema"`
	Record        []byte `json:"record"`
	Sources       []byte `json:"sources"`
	Investigation []byte `json:"investigation"`
}

func (c *Client) Incident() (Incident, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.incident()
}

func (c *Client) incident() (Incident, error) {
	if _, err := c.policyAgreement(); err != nil {
		return Incident{}, err
	}
	if c.store == nil || c.monitor == nil {
		return Incident{}, fmt.Errorf("client closed")
	}
	i, err := c.monitor.Incident()
	if err != nil {
		return Incident{}, err
	}
	s, err := c.store.Status()
	if err != nil {
		return Incident{}, err
	}
	if i.RetainedTrust.Checkpoint != s.Checkpoint {
		return Incident{}, fmt.Errorf("incident trust differs from current store checkpoint")
	}
	return i, nil
}

func (c *Client) reviewRecovery(ctx context.Context, raw []byte, pin string) (ClientRecovery, Recovery, error) {
	var p ClientRecovery
	if err := ctx.Err(); err != nil {
		return p, Recovery{}, err
	}
	if _, err := c.incident(); err != nil {
		return p, Recovery{}, err
	}
	if !digestOK(pin) || rv.Digest(raw) != pin {
		return p, Recovery{}, fmt.Errorf("recovery package fingerprint mismatch")
	}
	if err := decodeCanonicalDocument(raw, MaxClientRecovery, &p); err != nil {
		return p, Recovery{}, err
	}
	if p.Schema != ClientRecoverySchema || len(p.Record) > rv.MaxDocument || len(p.Sources) > rv.MaxDocument || len(p.Investigation) > rv.MaxDocument {
		return p, Recovery{}, fmt.Errorf("invalid recovery package")
	}
	s, err := parseSources(p.Sources, rv.Digest(p.Sources))
	if err != nil {
		return p, Recovery{}, err
	}
	for _, endpoint := range append([]Endpoint{s.Primary}, s.Witnesses...) {
		u, _ := endpointURL(endpoint.URL)
		if !c.profile.LoopbackTest && u.Scheme != "https" {
			return p, Recovery{}, fmt.Errorf("recovery sources violate pinned transport policy")
		}
	}
	r, err := c.monitor.ReviewRecovery(p.Record, p.Sources, p.Investigation)
	if err != nil {
		return p, Recovery{}, err
	}
	if err := ctx.Err(); err != nil {
		return p, Recovery{}, err
	}
	return p, r, nil
}

// ReviewRecovery is read-only. A later apply must revalidate the package against
// its then-current journal head, checkpoint and time; this result is not a token.
func (c *Client) ReviewRecovery(ctx context.Context, raw []byte, pin string) (Recovery, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, r, err := c.reviewRecovery(ctx, raw, pin)
	return r, err
}

// Recover consumes an already signed, independently selected recovery package.
// It writes only a monitor resolution; the release store remains unchanged.
func (c *Client) Recover(ctx context.Context, raw []byte, pin string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, _, err := c.reviewRecovery(ctx, raw, pin)
	if err != nil {
		return err
	}
	return c.monitor.Recover(p.Record, p.Sources, p.Investigation)
}
