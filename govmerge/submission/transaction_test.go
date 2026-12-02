package submission

import (
	"bytes"
	"strings"
	"testing"

	base "cosmossdk.io/api/cosmos/base/v1beta1"
	gov "cosmossdk.io/api/cosmos/gov/v1"
	tx "cosmossdk.io/api/cosmos/tx/v1beta1"
	upgrade "cosmossdk.io/api/cosmos/upgrade/v1beta1"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"github.com/cosmos/btcutil/bech32"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// Public deterministic fixture key. Never use it for a funded wallet.
func transactionFixture(t *testing.T, action string) (Profile, Request, rv.AdmissionBody, *secp.PrivateKey) {
	t.Helper()
	key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{23}, 32))
	pub := key.PubKey()
	h := sha3.NewLegacyKeccak256()
	h.Write(pub.SerializeUncompressed()[1:])
	bits, e := bech32.ConvertBits(h.Sum(nil)[12:], 8, 5, true)
	if e != nil {
		t.Fatal(e)
	}
	wallet, e := bech32.Encode("up", bits)
	if e != nil {
		t.Fatal(e)
	}
	p := Profile{Wallet: wallet, PublicKey: pub.SerializeCompressed(), AccountNumber: 17, Denom: "aup"}
	r := Request{AccountSequence: 9, Gas: 300000, Fee: "100", Deposit: "2000000", TimeoutHeight: 500}
	a := rv.AdmissionBody{ChainID: "upside_61879-1", Action: action, Proposal: rv.ProposalIntent{Title: "Upside component release v1", Summary: "An exact reviewed candidate", Metadata: rv.Schema + " " + strings.Repeat("a", 64)}}
	if action == "software-upgrade" {
		a.Proposal.Title = "Upside software upgrade v1"
		a.Proposal.Upgrade = rv.UpgradeIntent{Authority: wallet, Name: "fixture-upgrade", Height: 100000}
	}
	return p, r, a, key
}
func signedFixture(key *secp.PrivateKey, s SigningRequest) []byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(s.SignDoc)
	compact := ecdsa.SignCompact(key, h.Sum(nil), false)
	signature := append(bytes.Clone(compact[1:]), compact[0]-27)
	return marshal(&tx.TxRaw{BodyBytes: s.Body, AuthInfoBytes: s.AuthInfo, Signatures: [][]byte{signature}})
}
func TestExactTransactionPreservesBothProposalTypes(t *testing.T) {
	for _, action := range []string{"component-release", "software-upgrade"} {
		t.Run(action, func(t *testing.T) {
			p, r, a, key := transactionFixture(t, action)
			if e := walletKey(p.Wallet, p.PublicKey); e != nil {
				t.Fatal(e)
			}
			s := signingRequest(p, r, a, strings.Repeat("b", 64))
			raw := signedFixture(key, s)
			if e := verifySigned(p, s, raw); e != nil {
				t.Fatal(e)
			}
			var body tx.TxBody
			if e := proto.Unmarshal(s.Body, &body); e != nil {
				t.Fatal(e)
			}
			if len(body.Messages) != 1 || body.Messages[0].TypeUrl != "/cosmos.gov.v1.MsgSubmitProposal" || body.TimeoutHeight != r.TimeoutHeight {
				t.Fatal("unexpected transaction envelope")
			}
			var proposal gov.MsgSubmitProposal
			if e := proto.Unmarshal(body.Messages[0].Value, &proposal); e != nil {
				t.Fatal(e)
			}
			if proposal.Proposer != p.Wallet || proposal.Metadata != a.Proposal.Metadata || proposal.Title != a.Proposal.Title || len(proposal.InitialDeposit) != 1 || proposal.InitialDeposit[0].Amount != r.Deposit {
				t.Fatal("approved proposal changed")
			}
			if action == "component-release" {
				if len(proposal.Messages) != 0 {
					t.Fatal("component release triggered a chain message")
				}
			} else {
				if len(proposal.Messages) != 1 || proposal.Messages[0].TypeUrl != "/cosmos.upgrade.v1beta1.MsgSoftwareUpgrade" {
					t.Fatal("wrong upgrade message")
				}
				var msg upgrade.MsgSoftwareUpgrade
				if e := proto.Unmarshal(proposal.Messages[0].Value, &msg); e != nil {
					t.Fatal(e)
				}
				if msg.Authority != a.Proposal.Upgrade.Authority || msg.Plan.Name != a.Proposal.Upgrade.Name || msg.Plan.Height != a.Proposal.Upgrade.Height || msg.Plan.Info != a.Proposal.Metadata || msg.Plan.Time == nil || !msg.Plan.Time.AsTime().IsZero() {
					t.Fatal("upgrade plan changed")
				}
			}
		})
	}
}
func TestSignerCannotReplaceApprovedTransactionFields(t *testing.T) {
	p, r, a, key := transactionFixture(t, "software-upgrade")
	want := signingRequest(p, r, a, strings.Repeat("b", 64))
	mutations := map[string]func(*tx.TxBody, *tx.AuthInfo){
		"additional-message": func(b *tx.TxBody, _ *tx.AuthInfo) { b.Messages = append(b.Messages, b.Messages[0]) },
		"authz-wrapper":      func(b *tx.TxBody, _ *tx.AuthInfo) { b.Messages[0].TypeUrl = "/cosmos.authz.v1beta1.MsgExec" },
		"memo":               func(b *tx.TxBody, _ *tx.AuthInfo) { b.Memo = "changed" },
		"timeout":            func(b *tx.TxBody, _ *tx.AuthInfo) { b.TimeoutHeight++ },
		"extension":          func(b *tx.TxBody, _ *tx.AuthInfo) { b.ExtensionOptions = []*anypb.Any{{TypeUrl: "/fixture.extension"}} },
		"fee":                func(_ *tx.TxBody, a *tx.AuthInfo) { a.Fee.Amount = []*base.Coin{{Denom: "aup", Amount: "999999"}} },
		"fee-payer":          func(_ *tx.TxBody, a *tx.AuthInfo) { a.Fee.Payer = p.Wallet },
		"fee-granter":        func(_ *tx.TxBody, a *tx.AuthInfo) { a.Fee.Granter = p.Wallet },
		"gas":                func(_ *tx.TxBody, a *tx.AuthInfo) { a.Fee.GasLimit++ },
		"nonce":              func(_ *tx.TxBody, a *tx.AuthInfo) { a.SignerInfos[0].Sequence++ },
		"extra-signer":       func(_ *tx.TxBody, a *tx.AuthInfo) { a.SignerInfos = append(a.SignerInfos, a.SignerInfos[0]) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			var body tx.TxBody
			var auth tx.AuthInfo
			_ = proto.Unmarshal(want.Body, &body)
			_ = proto.Unmarshal(want.AuthInfo, &auth)
			mutate(&body, &auth)
			changed := want
			changed.Body = marshal(&body)
			changed.AuthInfo = marshal(&auth)
			changed.SignDoc = marshal(&tx.SignDoc{BodyBytes: changed.Body, AuthInfoBytes: changed.AuthInfo, ChainId: a.ChainID, AccountNumber: p.AccountNumber})
			if e := verifySigned(p, want, signedFixture(key, changed)); e == nil {
				t.Fatal("valid signer substituted transaction fields")
			}
		})
	}
	for _, field := range []string{"chain", "account"} {
		t.Run(field, func(t *testing.T) {
			doc := &tx.SignDoc{BodyBytes: want.Body, AuthInfoBytes: want.AuthInfo, ChainId: a.ChainID, AccountNumber: p.AccountNumber}
			if field == "chain" {
				doc.ChainId = "other-chain"
			} else {
				doc.AccountNumber++
			}
			changed := want
			changed.SignDoc = marshal(doc)
			if e := verifySigned(p, want, signedFixture(key, changed)); e == nil {
				t.Fatal("signature from another account or chain accepted")
			}
		})
	}
	raw := signedFixture(key, want)
	var decoded tx.TxRaw
	_ = proto.Unmarshal(raw, &decoded)
	decoded.Signatures = append(decoded.Signatures, decoded.Signatures[0])
	if verifySigned(p, want, marshal(&decoded)) == nil {
		t.Fatal("extra signature accepted")
	}
	if verifySigned(p, want, append(raw, 0x20, 0x01)) == nil {
		t.Fatal("unknown protobuf field accepted")
	}
	other := secp.PrivKeyFromBytes(bytes.Repeat([]byte{24}, 32))
	if verifySigned(p, want, signedFixture(other, want)) == nil {
		t.Fatal("foreign wallet accepted")
	}
}
func TestOfficialWalletPrefixesAndKeyBinding(t *testing.T) {
	p, _, _, _ := transactionFixture(t, "component-release")
	_, bits, e := bech32.Decode(p.Wallet, 90)
	if e != nil {
		t.Fatal(e)
	}
	for _, prefix := range []string{"up", "tup", "upside", "cosmos"} {
		wallet, e := bech32.Encode(prefix, bits)
		if e != nil {
			t.Fatal(e)
		}
		err := walletKey(wallet, p.PublicKey)
		if (err == nil) != (prefix == "up" || prefix == "tup") {
			t.Fatalf("prefix %s: %v", prefix, err)
		}
	}
	if walletKey(p.Wallet, secp.PrivKeyFromBytes(bytes.Repeat([]byte{24}, 32)).PubKey().SerializeCompressed()) == nil {
		t.Fatal("address does not bind enrolled key")
	}
}
