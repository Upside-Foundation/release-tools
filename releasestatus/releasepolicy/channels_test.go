package releasepolicy

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestChannelBootstrapScopes(t *testing.T) {
	raw, _, _, _, _ := fixture(t)
	var b Bootstrap
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	for _, deployment := range []string{"mainnet", "testnet", "devnet", "localnet", "unknown", ""} {
		for _, channel := range []string{"main", "testnet", "dev", "unknown", ""} {
			b.Deployment, b.Channel = deployment, channel
			want := deployment == "mainnet" && channel == "main" || deployment == "testnet" && channel == "testnet" || deployment == "devnet" && channel == "dev" || deployment == "localnet" && (channel == "main" || channel == "testnet" || channel == "dev")
			_, err := Initial(canon(t, b))
			if (err == nil) != want {
				t.Fatalf("%s/%s: %v", deployment, channel, err)
			}
		}
	}
}

func TestChannelGateUsesCurrentPolicy(t *testing.T) {
	for _, channel := range []string{"main", "testnet", "dev"} {
		for _, enabled := range []bool{false, true} {
			t.Run(channel+map[bool]string{false: "-off", true: "-on"}[enabled], func(t *testing.T) {
				bootstrap, _, c, keys, now := fixture(t)
				b, _ := ParseBootstrap(bootstrap)
				p, _ := ParsePolicy(b.Policy)
				p.TestnetGovernance = enabled
				b.Channel, b.Policy = channel, canon(t, p)
				bootstrap = canon(t, b)
				current, err := Initial(bootstrap)
				if err != nil {
					t.Fatal(err)
				}
				want := channel == "main" || channel == "testnet" && enabled
				got, err := RequiresGovernance(bootstrap, current)
				if err != nil || got != want {
					t.Fatal(got, err)
				}
				c.Body.BootstrapSHA256, c.Body.PreviousRecordSHA256, c.Body.CurrentPolicySHA256 = Digest(bootstrap), Digest(current), Digest(b.Policy)
				p.TestnetGovernance = !enabled
				c.Body.NextPolicy = canon(t, p)
				sign(t, &c, keys, "alice", "bob")
				next, err := Next(bootstrap, current, canon(t, c), now)
				if channel != "testnet" {
					if err == nil {
						t.Fatal("changed another channel's gate")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				// Preparation, signing and replacement bytes cannot change current authority.
				got, err = RequiresGovernance(bootstrap, current)
				if err != nil || got != enabled {
					t.Fatal("replacement authorized itself", got, err)
				}
				got, err = RequiresGovernance(bootstrap, next)
				if err != nil || got == enabled {
					t.Fatal("adopted gate not applied", got, err)
				}
				review, err := ReviewReplacement(bootstrap, current, canon(t, c.Body), now)
				if err != nil || review.Channel != channel || review.Current.TestnetGovernance != enabled || review.Next.TestnetGovernance == enabled {
					t.Fatal("review omitted transition", err)
				}
				assembled, err := AssembleReplacement(bootstrap, current, canon(t, c.Body), Digest(canon(t, review)), c.Signatures, now)
				if err != nil || !bytes.Equal(assembled, canon(t, c)) {
					t.Fatal(err)
				}
				history := [][]byte{canon(t, HistoryEntry{canon(t, c), now.Format(time.RFC3339Nano)})}
				replayed, err := Replay(bootstrap, history)
				if err != nil || !bytes.Equal(replayed, next) {
					t.Fatal("channel replay", err)
				}
				c.Signatures = c.Signatures[:1]
				if _, err := Next(bootstrap, current, canon(t, c), now); err == nil {
					t.Fatal("toggle waived quorum")
				}
			})
		}
	}
}

func TestGovernanceRequirementRejectsInvalidState(t *testing.T) {
	b, current, _, _, _ := fixture(t)
	r, _ := ParseRecord(current)
	for _, mode := range []string{"missing-bootstrap", "missing-record", "root", "initial", "chain", "noncanonical"} {
		t.Run(mode, func(t *testing.T) {
			root, record := bytes.Clone(b), bytes.Clone(current)
			changed := r
			switch mode {
			case "missing-bootstrap":
				root = nil
			case "missing-record":
				record = nil
			case "root":
				changed.BootstrapSHA256 = Digest([]byte("other"))
				record = canon(t, changed)
			case "initial", "chain":
				p, _ := ParsePolicy(changed.Policy)
				if mode == "initial" {
					p.TestnetGovernance = true
				} else {
					p.ChainID = "wrong-chain"
					changed.Sequence = 1
					changed.PreviousRecordSHA256 = Digest(current)
					changed.ChangeSHA256 = Digest([]byte("change"))
					changed.AppliedAt = "2026-11-02T00:00:00Z"
				}
				changed.Policy = canon(t, p)
				record = canon(t, changed)
			case "noncanonical":
				record = append(record, ' ')
			}
			got, err := RequiresGovernance(root, record)
			if err == nil || !got {
				t.Fatal("invalid state granted a vote-free path", got, err)
			}
		})
	}
}
