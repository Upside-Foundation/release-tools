package submission

import (
	"bytes"
	"fmt"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"time"
)

// ValidateTransport reuses the existing request/signature checks before public
// files enter an immutable inbox. It grants no live signing or broadcast authority.
func ValidateTransport(profile []byte, profilePin string, request []byte, pin, kind string, raw []byte, now time.Time) error {
	p, e := parseProfile(profile, profilePin)
	if e != nil {
		return e
	}
	r, a, e := verifyRequest(p, request, pin, nil, now)
	if e != nil {
		return e
	}
	signing := signingRequest(p, r, a, pin)
	switch kind {
	case "request":
		var packet SigningPacket
		if e = exact(raw, MaxPacket, &packet); e != nil {
			return e
		}
		if packet.Schema != "upside-submission-packet/1" || packet.ProfileSHA256 != profilePin || packet.RequestSHA256 != pin || !bytes.Equal(packet.Request, request) {
			return fmt.Errorf("transport request differs from selected job")
		}
	case "device":
		want, _ := rv.Canonical(DeviceRequest{Schema: "upside-submission-device/1", ProfileSHA256: profilePin, Signing: signing})
		if !bytes.Equal(raw, want) {
			return fmt.Errorf("device request differs from rebuilt selected job")
		}
	case "signed":
		return verifySigned(p, signing, raw)
	default:
		return fmt.Errorf("unsupported transport kind")
	}
	return nil
}
