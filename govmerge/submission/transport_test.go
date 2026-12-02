package submission

import (
	"bytes"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"testing"
)

func TestTransportValidatesExactMessages(t *testing.T) {
	f := newOutboxFixture(t)
	pin := rv.Digest(f.rawRequest)
	pp := rv.Digest(f.rawProfile)
	a := fixtureDecode[rv.Admission](t, f.request.Admission)
	device := canonical(t, DeviceRequest{"upside-submission-device/1", pp, signingRequest(f.profile, f.request, a.Body, pin)})
	request := canonical(t, SigningPacket{"upside-submission-packet/1", pp, pin, f.rawRequest})
	for kind, raw := range map[string][]byte{"request": request, "device": device, "signed": f.signed} {
		if e := ValidateTransport(f.rawProfile, pp, f.rawRequest, pin, kind, raw, f.now); e != nil {
			t.Fatal(kind, e)
		}
		bad := bytes.Clone(raw)
		bad[len(bad)/2] ^= 1
		if e := ValidateTransport(f.rawProfile, pp, f.rawRequest, pin, kind, bad, f.now); e == nil {
			t.Fatal("corrupt transport", kind)
		}
	}
	if e := ValidateTransport(f.rawProfile, pp, f.rawRequest, pin, "wallet-key", []byte("secret"), f.now); e == nil {
		t.Fatal("arbitrary file kind")
	}
}
