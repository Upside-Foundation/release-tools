package governance

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func channelManifest(t *testing.T, policy rv.Policy, channel string) ([]byte, rv.GovernanceRequest) {
	t.Helper()
	a, _, _, _ := fixture(t)
	m := decode[rv.Manifest](t, a.manifest)
	m.Channel, m.ChainID, m.PolicySHA256 = channel, policy.ChainID, rv.Digest(canonical(t, policy))
	m.Expires = time.Now().UTC().Add(time.Hour).Truncate(time.Second).Format(time.RFC3339)
	raw := canonical(t, m)
	return raw, rv.GovernanceRequest{ManifestSHA256: rv.Digest(raw), PolicySHA256: m.PolicySHA256, ChainID: m.ChainID, Channel: m.Channel, Action: m.Action, Sequence: m.Sequence, Previous: m.Previous}
}

func TestUngatedEnrollmentRequiresRegistryPin(t *testing.T) {
	for _, channel := range []string{"dev", "testnet"} {
		t.Run(channel, func(t *testing.T) {
			p, e := clientFixture(t)
			b := decode[rv.Bootstrap](t, e.Bootstrap)
			b.Channel, p.Channel = channel, channel
			b.Policy.TestnetGovernance = false
			b.RegistryRequired = false
			e.Bootstrap = canonical(t, b)
			p.BootstrapSHA256 = rv.Digest(e.Bootstrap)
			m := decode[MonitorConfig](t, e.Monitor)
			m.Channel, m.Policy, m.StoreBootstrapSHA256 = channel, b.Policy, p.BootstrapSHA256
			e.Monitor = canonical(t, m)
			p.MonitorSHA256 = rv.Digest(e.Monitor)
			raw := canonical(t, p)
			if err := EnrollClient(context.Background(), raw, rv.Digest(raw), canonical(t, e)); err == nil || !strings.Contains(err.Error(), "requires registry verification") {
				t.Fatal("unmanaged store enrolled", err)
			}
		})
	}
}

// Synthetic signed consensus proofs test client persistence and gate selection.
// A live localnet separately establishes that chain execution follows the rules.
func TestChannelPolicyAdoptionAndInterruptedActivation(t *testing.T) {
	for _, change := range []struct {
		channel, name string
		before, after bool
	}{{"dev", "dev", false, false}, {"testnet", "enable", false, true}, {"testnet", "disable", true, false}} {
		channel := change.channel
		for _, stage := range []string{"complete", "outcome", "before-activation", "after-activation"} {
			t.Run(change.name+"/"+stage, func(t *testing.T) {
				f := newChannelPolicyTransitionFixture(t, channel, change.before, change.after)
				c, ctx := f.client, context.Background()
				before, _ := c.Status()
				if stage == "complete" {
					if err := c.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)); err != nil {
						t.Fatal(err)
					}
				} else {
					c.monitor.step = func(step string) {
						n := c.monitor.state.sequence
						if stage == "outcome" && step == "after-event-directory-sync" && n == 2 || stage == "before-activation" && step == "before-event-write" && n == 2 || stage == "after-activation" && step == "after-event-directory-sync" && n == 3 {
							panic("policy crash")
						}
					}
					catchPolicyCrash(t, func() { _ = c.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)) })
				}
				if err := c.Close(); err != nil {
					t.Fatal(err)
				}
				var err error
				f.client, err = OpenClient(f.profile, rv.Digest(f.profile))
				if err != nil {
					t.Fatal(err)
				}
				c = f.client
				state, err := c.Status()
				if err != nil {
					t.Fatal(err)
				}
				if stage == "outcome" || stage == "before-activation" {
					if !state.Policy.Pending || releaseVoteRequired(c.monitor.activePolicy(), channel) != change.before {
						t.Fatal("gate changed before durable monitor adoption")
					}
					if err := c.Update(ctx, nil, ""); !errors.Is(err, ErrPolicyPending) {
						t.Fatal("pending adoption did not block update", err)
					}
					if _, err := c.Install(ctx, nil, "", "pending"); !errors.Is(err, ErrPolicyPending) {
						t.Fatal("pending adoption did not block installation", err)
					}
					if err := c.ResumePolicy(ctx); err != nil {
						t.Fatal(err)
					}
				}
				state, err = c.Status()
				if err != nil || state.Policy.Pending || state.Policy.RegistrySequence != 1 || state.Policy.PolicySHA256 == before.Policy.PolicySHA256 {
					t.Fatal("wrong adopted authority", err)
				}
				if releaseVoteRequired(c.monitor.activePolicy(), channel) != change.after {
					t.Fatal("wrong gate after adoption")
				}
				manifest, _ := channelManifest(t, c.monitor.activePolicy(), channel)
				candidate := canonical(t, ClientCandidate{Schema: ClientCandidateSchema, Manifest: manifest})
				_, collector, err := c.candidate(candidate, rv.Digest(candidate))
				if collector != nil {
					collector.Close()
				}
				if change.after && err == nil || !change.after && err != nil {
					t.Fatal("candidate did not use adopted gate", err)
				}
				archive, err := c.ExportJournal(ctx, "channel")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := ReviewJournalArchive(ctx, archive.Directory, archive.ArchiveSHA256, c.profile.MonitorSHA256); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestUngatedCollectionRequiresRegistryAndWitnesses(t *testing.T) {
	for _, mode := range []string{"accepted", "registry-unavailable", "registry-forged", "witness-unavailable", "witness-conflict"} {
		t.Run(mode, func(t *testing.T) {
			f := newChannelPolicyFixture(t, "dev", false)
			ctx, c := context.Background(), f.client
			if err := c.AdoptPolicy(ctx, f.candidate, rv.Digest(f.candidate)); err != nil {
				t.Fatal(err)
			}
			policy, _, trust, _ := c.store.PolicyState()
			manifest, req := channelManifest(t, policy, "dev")
			f.advance()
			switch mode {
			case "registry-unavailable":
				f.primaryMode.Store(1)
			case "registry-forged":
				f.primaryMode.Store(2)
			case "witness-unavailable":
				f.witnessMode.Store(1)
			case "witness-conflict":
				f.witnessMode.Store(3)
			}
			collector, err := c.monitor.Verifier(c.profile.BootstrapSHA256, manifest, nil, 0, true)
			if err != nil {
				t.Fatal(err)
			}
			defer collector.Close()
			_, err = collector.VerifyCheckpoint(ctx, req, trust, time.Now().UTC())
			if mode == "accepted" && err != nil || mode != "accepted" && err == nil {
				t.Fatal("wrong witnessed result", err)
			}
			state, _ := c.Status()
			if state.Monitor.Quarantined != (mode == "witness-conflict") {
				t.Fatal("wrong quarantine state")
			}
		})
	}
}

func TestUngatedRegistryProofCannotBypassCurrentAuthority(t *testing.T) {
	for _, channel := range []string{"dev", "testnet"} {
		f := newChannelPolicyFixture(t, channel, false)
		c := f.client
		old, _, trust, _ := c.store.PolicyState()
		if err := c.AdoptPolicy(context.Background(), f.candidate, rv.Digest(f.candidate)); err != nil {
			t.Fatal(err)
		}
		current, _, adoptedTrust, _ := c.store.PolicyState()
		trust.RegistryRecordSHA256 = adoptedTrust.RegistryRecordSHA256
		manifest, req := channelManifest(t, current, channel)
		proof := Proof{Schema: RegistryProofSchema, Proposal: json.RawMessage("null"), PendingPlan: json.RawMessage("null"), PolicyRegistry: f.proof}
		for _, mode := range []string{"accepted", "retired-policy", "wrong-request", "proposal-smuggling", "plan-smuggling", "missing-registry", "expired", "vote-required"} {
			t.Run(channel+"/"+mode, func(t *testing.T) {
				p, policy, raw, request, now := proof, current, manifest, req, time.Now().UTC()
				switch mode {
				case "retired-policy":
					policy = old
					raw, request = channelManifest(t, old, channel)
				case "wrong-request":
					request.ManifestSHA256 = strings.Repeat("0", 64)
				case "proposal-smuggling":
					p.ProposalID = 1
				case "plan-smuggling":
					p.PendingPlan = f.proof
				case "missing-registry":
					p.PolicyRegistry = nil
				case "expired":
					now = now.Add(trust.MaxProofAge)
				case "vote-required":
					policy.TestnetGovernance = true
					raw, request = channelManifest(t, policy, "testnet")
				}
				a, err := New(raw, nil, canonical(t, p), policy)
				if err == nil {
					_, err = a.VerifyCheckpoint(context.Background(), request, trust, now)
				}
				if mode == "accepted" && err != nil || mode != "accepted" && err == nil {
					t.Fatal("wrong registry-proof result", err)
				}
			})
		}
	}
}
