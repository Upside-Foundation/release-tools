package submission

import (
	"bytes"
	"fmt"
	"time"

	base "cosmossdk.io/api/cosmos/base/v1beta1"
	key "cosmossdk.io/api/cosmos/crypto/secp256k1"
	gov "cosmossdk.io/api/cosmos/gov/v1"
	signing "cosmossdk.io/api/cosmos/tx/signing/v1beta1"
	tx "cosmossdk.io/api/cosmos/tx/v1beta1"
	upgrade "cosmossdk.io/api/cosmos/upgrade/v1beta1"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"github.com/cosmos/btcutil/bech32"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const ethKeyType = "/ethermint.crypto.v1.ethsecp256k1.PubKey"

func walletKey(wallet string, raw []byte) error {
	k, e := secp.ParsePubKey(raw)
	if e != nil || !bytes.Equal(raw, k.SerializeCompressed()) {
		return fmt.Errorf("invalid compressed submission key")
	}
	prefix, bits, e := bech32.Decode(wallet, 90)
	if e != nil || (prefix != "up" && prefix != "tup") {
		return fmt.Errorf("invalid submission wallet address")
	}
	address, e := bech32.ConvertBits(bits, 5, 8, false)
	if e != nil {
		return e
	}
	h := sha3.NewLegacyKeccak256()
	h.Write(k.SerializeUncompressed()[1:])
	want := h.Sum(nil)[12:]
	if !bytes.Equal(address, want) {
		return fmt.Errorf("submission wallet differs from enrolled public key")
	}
	return nil
}
func marshal(v proto.Message) []byte {
	b, e := proto.MarshalOptions{Deterministic: true}.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}

// This first transport supports only Upside's single eth_secp256k1 DIRECT signer.
// No authz, fee grants, extra messages, extensions, tips, memo, or delegated fees.
func signingRequest(p Profile, r Request, a rv.AdmissionBody, pin string) SigningRequest {
	proposal := &gov.MsgSubmitProposal{Proposer: p.Wallet, Title: a.Proposal.Title, Summary: a.Proposal.Summary, Metadata: a.Proposal.Metadata, Expedited: a.Proposal.Expedited, InitialDeposit: []*base.Coin{{Denom: p.Denom, Amount: r.Deposit}}}
	if a.Action == "software-upgrade" {
		// The pinned SDK's gogo Plan encodes its non-nullable deprecated time
		// field as Go's zero time. Match those bytes before asking it to sign.
		proposal.Messages = []*anypb.Any{{TypeUrl: "/cosmos.upgrade.v1beta1.MsgSoftwareUpgrade", Value: marshal(&upgrade.MsgSoftwareUpgrade{Authority: a.Proposal.Upgrade.Authority, Plan: &upgrade.Plan{Name: a.Proposal.Upgrade.Name, Time: timestamppb.New(time.Time{}), Height: a.Proposal.Upgrade.Height, Info: a.Proposal.Metadata}})}}
	}
	body := marshal(&tx.TxBody{Messages: []*anypb.Any{{TypeUrl: "/cosmos.gov.v1.MsgSubmitProposal", Value: marshal(proposal)}}, TimeoutHeight: r.TimeoutHeight})
	auth := marshal(&tx.AuthInfo{SignerInfos: []*tx.SignerInfo{{PublicKey: &anypb.Any{TypeUrl: ethKeyType, Value: marshal(&key.PubKey{Key: p.PublicKey})}, ModeInfo: &tx.ModeInfo{Sum: &tx.ModeInfo_Single_{Single: &tx.ModeInfo_Single{Mode: signing.SignMode_SIGN_MODE_DIRECT}}}, Sequence: r.AccountSequence}}, Fee: &tx.Fee{Amount: []*base.Coin{{Denom: p.Denom, Amount: r.Fee}}, GasLimit: r.Gas}})
	doc := marshal(&tx.SignDoc{BodyBytes: body, AuthInfoBytes: auth, ChainId: a.ChainID, AccountNumber: p.AccountNumber})
	return SigningRequest{Schema: "upside-submission-signing/1", RequestSHA256: pin, ChainID: a.ChainID, AccountNumber: p.AccountNumber, Body: body, AuthInfo: auth, SignDoc: doc}
}

func verifySigned(p Profile, s SigningRequest, raw []byte) error {
	if len(raw) == 0 || len(raw) > MaxTransaction {
		return fmt.Errorf("signed transaction size")
	}
	var t tx.TxRaw
	if e := proto.Unmarshal(raw, &t); e != nil {
		return e
	}
	if len(t.ProtoReflect().GetUnknown()) != 0 || !bytes.Equal(raw, marshal(&t)) || !bytes.Equal(t.BodyBytes, s.Body) || !bytes.Equal(t.AuthInfoBytes, s.AuthInfo) || len(t.Signatures) != 1 || len(t.Signatures[0]) != 65 {
		return fmt.Errorf("signed transaction differs from exact signing request")
	}
	sig := t.Signatures[0]
	if sig[64] > 1 {
		return fmt.Errorf("invalid recovery byte")
	}
	var r, z secp.ModNScalar
	if r.SetByteSlice(sig[:32]) || z.SetByteSlice(sig[32:64]) || r.IsZero() || z.IsZero() || z.IsOverHalfOrder() {
		return fmt.Errorf("noncanonical transaction signature")
	}
	h := sha3.NewLegacyKeccak256()
	h.Write(s.SignDoc)
	pub, _ := secp.ParsePubKey(p.PublicKey)
	if !ecdsa.NewSignature(&r, &z).Verify(h.Sum(nil), pub) {
		return fmt.Errorf("transaction signature mismatch")
	}
	return nil
}
