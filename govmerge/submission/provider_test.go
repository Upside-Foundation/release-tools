package submission

import (
	"bytes"
	"crypto/sha256"
	"encoding/asn1"
	"math/big"
	"testing"

	tx "cosmossdk.io/api/cosmos/tx/v1beta1"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
	"google.golang.org/protobuf/proto"
)

func publicProviderResponse(t testing.TB, raw []byte, high bool) []byte {
	t.Helper()
	var value tx.TxRaw
	if err := proto.Unmarshal(raw, &value); err != nil || len(value.Signatures) != 1 || len(value.Signatures[0]) != 65 {
		t.Fatal("invalid fixture TxRaw", err)
	}
	sig := value.Signatures[0]
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:64])
	if high {
		s.Sub(secp.Params().N, s)
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		t.Fatal(err)
	}
	return canonical(t, ProviderSignature{Schema: "upside-provider-signature/1", KeyID: "disposable-fixture-key", Algorithm: ProviderSignatureAlgorithm, SignatureDER: der})
}

func TestProviderSignatureCompatibility(t *testing.T) {
	for _, upgradeHeight := range []int64{0, 100000} {
		f := newOutboxActionFixture(t, upgradeHeight)
		a := fixtureDecode[rv.Admission](t, f.request.Admission)
		s := signingRequest(f.profile, f.request, a.Body, rv.Digest(f.rawRequest))
		packet := canonical(t, DeviceRequest{Schema: "upside-submission-device/1", ProfileSHA256: rv.Digest(f.rawProfile), Signing: s})
		for _, high := range []bool{false, true} {
			response := publicProviderResponse(t, f.signed, high)
			report, raw, err := providerTransaction(f.rawProfile, rv.Digest(f.rawProfile), packet, rv.Digest(packet), "disposable-fixture-key", response)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(raw, f.signed) || report.NormalizedHighS != high || report.Scope != "signature-compatibility-only" || report.TxSHA256 != rv.Digest(raw) {
				t.Fatal("changed transaction or qualification scope")
			}
		}
	}
}

func TestProviderSignatureRejectsSubstitution(t *testing.T) {
	f := newOutboxFixture(t)
	a := fixtureDecode[rv.Admission](t, f.request.Admission)
	s := signingRequest(f.profile, f.request, a.Body, rv.Digest(f.rawRequest))
	d := DeviceRequest{Schema: "upside-submission-device/1", ProfileSHA256: rv.Digest(f.rawProfile), Signing: s}
	packet := canonical(t, d)
	good := fixtureDecode[ProviderSignature](t, publicProviderResponse(t, f.signed, false))
	for name, mutate := range map[string]func(*ProviderSignature){
		"wrong-key-label": func(r *ProviderSignature) { r.KeyID = "other" },
		"wrong-algorithm": func(r *ProviderSignature) { r.Algorithm = "ECDSA_SHA_256" },
		"wrong-schema":    func(r *ProviderSignature) { r.Schema = "other" },
		"trailing-DER":    func(r *ProviderSignature) { r.SignatureDER = append(r.SignatureDER, 0) },
		"zero-scalar":     func(r *ProviderSignature) { r.SignatureDER = []byte{48, 6, 2, 1, 0, 2, 1, 1} },
		"negative-scalar": func(r *ProviderSignature) { r.SignatureDER = []byte{48, 6, 2, 1, 255, 2, 1, 1} },
		"oversized-scalar": func(r *ProviderSignature) {
			v := new(big.Int).Lsh(big.NewInt(1), 256)
			v.Add(v, big.NewInt(1))
			r.SignatureDER, _ = asn1.Marshal(struct{ R, S *big.Int }{v, big.NewInt(1)})
		},
		"order-scalar": func(r *ProviderSignature) {
			r.SignatureDER, _ = asn1.Marshal(struct{ R, S *big.Int }{secp.Params().N, big.NewInt(1)})
		},
		"nonminimal-scalar": func(r *ProviderSignature) { r.SignatureDER = []byte{48, 7, 2, 2, 0, 1, 2, 1, 1} },
	} {
		t.Run(name, func(t *testing.T) {
			r := good
			r.SignatureDER = bytes.Clone(good.SignatureDER)
			mutate(&r)
			if _, err := CheckProviderSignature(f.rawProfile, rv.Digest(f.rawProfile), packet, rv.Digest(packet), good.KeyID, canonical(t, r)); err == nil {
				t.Fatal("accepted changed response")
			}
		})
	}
	for name, mutate := range map[string]func(*DeviceRequest){
		"profile":   func(d *DeviceRequest) { d.ProfileSHA256 = rv.Digest([]byte("other")) },
		"chain":     func(d *DeviceRequest) { d.Signing.ChainID = "other" },
		"account":   func(d *DeviceRequest) { d.Signing.AccountNumber++ },
		"body":      func(d *DeviceRequest) { d.Signing.Body = append(d.Signing.Body, 0) },
		"auth-info": func(d *DeviceRequest) { d.Signing.AuthInfo = append(d.Signing.AuthInfo, 0) },
		"sign-doc":  func(d *DeviceRequest) { d.Signing.SignDoc = append(d.Signing.SignDoc, 0) },
	} {
		t.Run(name, func(t *testing.T) {
			v := fixtureDecode[DeviceRequest](t, packet)
			mutate(&v)
			b := canonical(t, v)
			if _, err := CheckProviderSignature(f.rawProfile, rv.Digest(f.rawProfile), b, rv.Digest(b), good.KeyID, canonical(t, good)); err == nil {
				t.Fatal("accepted changed request")
			}
		})
	}
	for _, kind := range []string{"sha256", "double-keccak", "wrong-key"} {
		t.Run(kind, func(t *testing.T) {
			h := sha3.NewLegacyKeccak256()
			h.Write(s.SignDoc)
			sum := h.Sum(nil)
			key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{23}, 32))
			if kind == "sha256" {
				v := sha256.Sum256(s.SignDoc)
				sum = v[:]
			}
			if kind == "double-keccak" {
				h.Reset()
				h.Write(sum)
				sum = h.Sum(nil)
			}
			if kind == "wrong-key" {
				key = secp.PrivKeyFromBytes(bytes.Repeat([]byte{24}, 32))
			}
			r := good
			r.SignatureDER = ecdsa.Sign(key, sum).Serialize()
			if _, err := CheckProviderSignature(f.rawProfile, rv.Digest(f.rawProfile), packet, rv.Digest(packet), r.KeyID, canonical(t, r)); err == nil {
				t.Fatal("accepted incompatible signature")
			}
		})
	}
	if _, err := CheckProviderSignature(f.rawProfile, rv.Digest(f.rawProfile), packet, rv.Digest([]byte("changed")), good.KeyID, canonical(t, good)); err == nil {
		t.Fatal("ignored packet pin")
	}
}
