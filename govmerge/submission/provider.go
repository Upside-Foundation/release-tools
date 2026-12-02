package submission

import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"

	tx "cosmossdk.io/api/cosmos/tx/v1beta1"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

const ProviderSignatureAlgorithm = "secp256k1-keccak256-prehashed-der"

// ProviderSignature is public evidence, not a request to a signing service.
// A credentialed adapter must map its provider's exact key identity and response
// into this format. The verifier never contacts that provider or holds keys.
type ProviderSignature struct {
	Schema       string `json:"schema"`
	KeyID        string `json:"key_id"`
	Algorithm    string `json:"algorithm"`
	SignatureDER []byte `json:"signature_der"`
}

type ProviderSignatureCheck struct {
	Schema           string `json:"schema"`
	Scope            string `json:"scope"`
	ProfileSHA256    string `json:"profile_sha256"`
	PacketSHA256     string `json:"packet_sha256"`
	ResponseSHA256   string `json:"response_sha256"`
	RequestSHA256    string `json:"request_sha256"`
	SignDocKeccak256 string `json:"sign_doc_keccak256"`
	TxSHA256         string `json:"tx_sha256"`
	NormalizedHighS  bool   `json:"normalized_high_s"`
}

// CheckProviderSignature checks mathematical and encoding compatibility only.
// It does not authorize a job, verify current chain state, prove key custody or
// grant production approval. In particular, a key label is not provider attestation.
func CheckProviderSignature(profile []byte, profilePin string, packet []byte, packetPin, keyID string, response []byte) (ProviderSignatureCheck, error) {
	check, _, err := providerTransaction(profile, profilePin, packet, packetPin, keyID, response)
	return check, err
}

func providerTransaction(profile []byte, profilePin string, packet []byte, packetPin, keyID string, response []byte) (ProviderSignatureCheck, []byte, error) {
	var result ProviderSignatureCheck
	p, d, err := providerPacket(profile, profilePin, packet, packetPin, keyID)
	if err != nil {
		return result, nil, err
	}
	var r ProviderSignature
	if err = exact(response, 8<<10, &r); err != nil {
		return result, nil, err
	}
	if r.Schema != "upside-provider-signature/1" || r.KeyID != keyID || r.Algorithm != ProviderSignatureAlgorithm {
		return result, nil, fmt.Errorf("provider response or device enrollment changed")
	}
	s := d.Signing
	// DER must be minimal, complete and contain exactly two positive scalars.
	var integers struct{ R, S *big.Int }
	if len(r.SignatureDER) < 8 || len(r.SignatureDER) > 72 {
		return result, nil, fmt.Errorf("DER signature size")
	}
	rest, err := asn1.Unmarshal(r.SignatureDER, &integers)
	if err != nil || len(rest) != 0 || integers.R == nil || integers.S == nil || integers.R.Sign() <= 0 || integers.S.Sign() <= 0 || integers.R.BitLen() > 256 || integers.S.BitLen() > 256 {
		return result, nil, fmt.Errorf("invalid DER signature")
	}
	encoded, err := asn1.Marshal(integers)
	if err != nil || !bytes.Equal(encoded, r.SignatureDER) {
		return result, nil, fmt.Errorf("noncanonical DER signature")
	}
	var rs, ss secp.ModNScalar
	if rs.SetByteSlice(integers.R.Bytes()) || ss.SetByteSlice(integers.S.Bytes()) || rs.IsZero() || ss.IsZero() {
		return result, nil, fmt.Errorf("DER scalar outside secp256k1 order")
	}
	high := ss.IsOverHalfOrder()
	if high {
		ss.Negate()
	}
	h := sha3.NewLegacyKeccak256()
	h.Write(s.SignDoc)
	hash := h.Sum(nil)
	pub, _ := secp.ParsePubKey(p.PublicKey)
	if !ecdsa.NewSignature(&rs, &ss).Verify(hash, pub) {
		return result, nil, fmt.Errorf("provider signature does not match enrolled key and Keccak digest")
	}
	// Providers normally return R/S without the Ethereum recovery bit. Recover
	// both permitted choices and require the exact independently enrolled key.
	signature := make([]byte, 65)
	rb, sb := rs.Bytes(), ss.Bytes()
	copy(signature[:32], rb[:])
	copy(signature[32:64], sb[:])
	found := false
	for v := byte(0); v < 2; v++ {
		compact := append([]byte{27 + v}, signature[:64]...)
		got, _, e := ecdsa.RecoverCompact(compact, hash)
		if e == nil && bytes.Equal(got.SerializeCompressed(), p.PublicKey) {
			signature[64] = v
			found = true
			break
		}
	}
	if !found {
		return result, nil, fmt.Errorf("unsupported recovery identity")
	}
	raw := marshal(&tx.TxRaw{BodyBytes: s.Body, AuthInfoBytes: s.AuthInfo, Signatures: [][]byte{signature}})
	if err = verifySigned(p, s, raw); err != nil {
		return result, nil, err
	}
	result = ProviderSignatureCheck{Schema: "upside-provider-signature-check/1", Scope: "signature-compatibility-only", ProfileSHA256: profilePin, PacketSHA256: packetPin, ResponseSHA256: rv.Digest(response), RequestSHA256: s.RequestSHA256, SignDocKeccak256: hex.EncodeToString(hash), TxSHA256: rv.Digest(raw), NormalizedHighS: high}
	return result, raw, nil
}

func providerPacket(profile []byte, profilePin string, packet []byte, packetPin, keyID string) (Profile, DeviceRequest, error) {
	p, err := parseProfile(profile, profilePin)
	var d DeviceRequest
	if err != nil {
		return p, d, err
	}
	if !digest(packetPin) || rv.Digest(packet) != packetPin || len(keyID) == 0 || len(keyID) > 2048 {
		return p, d, fmt.Errorf("independent packet fingerprint and fixed provider key identity required")
	}
	if err = exact(packet, maxSigningPacket, &d); err != nil {
		return p, d, err
	}
	if d.Schema != "upside-submission-device/1" || d.ProfileSHA256 != profilePin {
		return p, d, fmt.Errorf("device enrollment changed")
	}
	policy, err := rv.ParsePolicy(p.Policy)
	if err != nil {
		return p, d, err
	}
	s := d.Signing
	if s.Schema != "upside-submission-signing/1" || !digest(s.RequestSHA256) || s.ChainID != policy.ChainID || s.AccountNumber != p.AccountNumber || len(s.Body) == 0 || len(s.AuthInfo) == 0 || len(s.Body)+len(s.AuthInfo) > MaxTransaction {
		return p, d, fmt.Errorf("invalid signing request scope")
	}
	want := marshal(&tx.SignDoc{BodyBytes: s.Body, AuthInfoBytes: s.AuthInfo, ChainId: s.ChainID, AccountNumber: s.AccountNumber})
	if !bytes.Equal(want, s.SignDoc) {
		return p, d, fmt.Errorf("SignDoc differs from exact signing request")
	}
	return p, d, nil
}
