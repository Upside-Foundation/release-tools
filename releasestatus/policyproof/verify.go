// Package policyproof authenticates the governed release-policy registry. A
// signed transition history alone never authorizes client policy adoption.
package policyproof

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
)

const Schema = "upside-policy-candidate/1"
const MaxCandidate = 12 << 20

// Candidate carries the complete signed history from the independently enrolled
// policy. Registry state, rather than a submitter's assertion, proves execution.
type Candidate struct {
	Schema    string   `json:"schema"`
	Bootstrap []byte   `json:"bootstrap"`
	History   [][]byte `json:"history"`
}

func Parse(raw []byte) (Candidate, error) {
	var c Candidate
	if len(raw) == 0 || len(raw) > MaxCandidate {
		return c, fmt.Errorf("policy candidate size")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	canonical, err := rp.Canonical(c)
	if err != nil || d.Decode(new(any)) != io.EOF || !bytes.Equal(raw, canonical) || c.Schema != Schema || len(c.History) == 0 || len(c.History) > rp.MaxHistory {
		return c, fmt.Errorf("invalid canonical policy candidate")
	}
	if _, err := rp.Replay(c.Bootstrap, c.History); err != nil {
		return c, err
	}
	return c, nil
}

// Successor checks scope, the enrollment root and a complete, strictly growing
// history. Supplying a newly approved key as a new root is never accepted.
func Successor(raw, previous []byte, initial rp.Policy, deployment, channel string) (Candidate, []byte, error) {
	c, err := Parse(raw)
	if err != nil {
		return c, nil, err
	}
	b, err := rp.ParseBootstrap(c.Bootstrap)
	if err != nil {
		return c, nil, err
	}
	initialBytes, err := rp.Canonical(initial)
	if err != nil || b.Deployment != deployment || b.Channel != channel || b.ChainID != initial.ChainID || !bytes.Equal(b.Policy, initialBytes) {
		return c, nil, fmt.Errorf("policy root differs from enrollment")
	}
	if len(previous) > 0 {
		p, err := Parse(previous)
		if err != nil {
			return c, nil, err
		}
		if !bytes.Equal(p.Bootstrap, c.Bootstrap) || len(c.History) <= len(p.History) {
			return c, nil, fmt.Errorf("policy rollback or root substitution")
		}
		for i := range p.History {
			if !bytes.Equal(p.History[i], c.History[i]) {
				return c, nil, fmt.Errorf("policy history fork")
			}
		}
	}
	record, err := rp.Replay(c.Bootstrap, c.History)
	return c, record, err
}

// Verify requires current registry membership at the exact fixed store/key,
// authenticated from retained consensus trust. Time and trust are caller-owned.
func Verify(ctx context.Context, raw, previous, evidence []byte, initial rp.Policy, deployment, channel string, pin cp.Checkpoint, bounds cp.Bounds, now time.Time) (rp.Record, cp.Checkpoint, error) {
	fail := func(err error) (rp.Record, cp.Checkpoint, error) { return rp.Record{}, cp.Checkpoint{}, err }
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	_, want, err := Successor(raw, previous, initial, deployment, channel)
	if err != nil {
		return fail(err)
	}
	value, checkpoint, err := cp.VerifyMembership(ctx, evidence, initial.ChainID, pin, bounds, now, "upside", []byte{rp.CurrentKey})
	if err != nil {
		return fail(err)
	}
	if !bytes.Equal(value, want) {
		return fail(fmt.Errorf("policy history is not the current governed registry"))
	}
	r, err := rp.ParseRecord(value)
	if err != nil {
		return fail(err)
	}
	applied, err := time.Parse(time.RFC3339Nano, r.AppliedAt)
	if err != nil || applied.After(checkpoint.Time) {
		return fail(fmt.Errorf("policy activation is after proven checkpoint"))
	}
	return r, checkpoint, nil
}
