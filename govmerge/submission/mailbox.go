package submission

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const MaxPacket = 12 << 20
const maxSigningPacket = 1 << 20

var ErrAwaitingSignature = errors.New("awaiting external signature")

// Mailbox contains public requests and signed transactions, never private keys.
// Its directory is provisioned separately. Files are immutable and named by the
// exact request digest; shared files are untrusted input to both processes.
type Mailbox struct{ root *os.Root }

type SigningPacket struct {
	Schema        string `json:"schema"`
	ProfileSHA256 string `json:"profile_sha256"`
	RequestSHA256 string `json:"request_sha256"`
	Request       []byte `json:"request"`
}

type DeviceRequest struct {
	Schema        string         `json:"schema"`
	ProfileSHA256 string         `json:"profile_sha256"`
	Signing       SigningRequest `json:"signing"`
}

func OpenMailbox(path string) (*Mailbox, error) {
	r, err := privateRoot(path)
	if err != nil {
		return nil, err
	}
	return &Mailbox{root: r}, nil
}
func (m *Mailbox) Close() error { return m.root.Close() }

func (m *Mailbox) write(name string, b []byte, limit int) error {
	if len(b) == 0 || len(b) > limit {
		return fmt.Errorf("mailbox file exceeds size bound")
	}
	if old, err := readFile(m.root, name, limit); err == nil {
		if !bytes.Equal(old, b) {
			return fmt.Errorf("mailbox identity already contains different bytes")
		}
		// An exact file left before a directory sync is safe to reuse only after
		// syncing it and the directory again.
		f, err := m.root.Open(name)
		if err != nil {
			return err
		}
		err = f.Sync()
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		return syncRoot(m.root)
	} else if !os.IsNotExist(err) {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmp := "mailbox-pending-" + hex.EncodeToString(nonce[:])
	f, err := m.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer m.root.Remove(tmp)
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	// Link commits without replacing an existing name, including a competing
	// writer. A crash leaves either an exact final file or a harmless temp file.
	if err = m.root.Link(tmp, name); err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("mailbox destination appeared concurrently; retry exact request")
		}
		return err
	}
	return syncRoot(m.root)
}

func (m *Mailbox) PublishRequest(profilePin string, raw []byte, pin string) error {
	if !digest(profilePin) || !digest(pin) || rv.Digest(raw) != pin || len(raw) > MaxDocument {
		return fmt.Errorf("invalid signing packet identity")
	}
	b, err := rv.Canonical(SigningPacket{Schema: "upside-submission-packet/1", ProfileSHA256: profilePin, RequestSHA256: pin, Request: raw})
	if err != nil {
		return err
	}
	return m.write(pin+".request.json", b, MaxPacket)
}
func (m *Mailbox) ReadRequest(profilePin, pin string) ([]byte, error) {
	if !digest(profilePin) || !digest(pin) {
		return nil, fmt.Errorf("invalid signing packet pin")
	}
	b, err := readFile(m.root, pin+".request.json", MaxPacket)
	if err != nil {
		return nil, err
	}
	var p SigningPacket
	if err = exact(b, MaxPacket, &p); err != nil {
		return nil, err
	}
	if p.Schema != "upside-submission-packet/1" || p.ProfileSHA256 != profilePin || p.RequestSHA256 != pin || rv.Digest(p.Request) != pin || len(p.Request) > MaxDocument {
		return nil, fmt.Errorf("signing packet differs from enrolled job")
	}
	return bytes.Clone(p.Request), nil
}
func (m *Mailbox) PublishSigned(pin string, raw []byte) error {
	if !digest(pin) {
		return fmt.Errorf("invalid response identity")
	}
	return m.write(pin+".txraw", raw, MaxTransaction)
}
func (m *Mailbox) ReadSigned(pin string) ([]byte, error) {
	if !digest(pin) {
		return nil, fmt.Errorf("invalid response identity")
	}
	b, err := readFile(m.root, pin+".txraw", MaxTransaction)
	if os.IsNotExist(err) {
		return nil, ErrAwaitingSignature
	}
	return b, err
}

// FileDevice is the portable signing-file adapter. The device directory is
// accessible only to the protected gate and the separately managed signer.
// The response is an exact TxRaw, verified before any worker can receive it.
type FileDevice struct {
	Mailbox       *Mailbox
	ProfileSHA256 string
}

func (d FileDevice) Sign(ctx context.Context, s SigningRequest) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d.Mailbox == nil || !digest(d.ProfileSHA256) || !digest(s.RequestSHA256) {
		return nil, fmt.Errorf("invalid signing device enrollment")
	}
	b, err := rv.Canonical(DeviceRequest{Schema: "upside-submission-device/1", ProfileSHA256: d.ProfileSHA256, Signing: s})
	if err != nil {
		return nil, err
	}
	if err = d.Mailbox.write(s.RequestSHA256+".signing.json", b, maxSigningPacket); err != nil {
		return nil, err
	}
	return d.Mailbox.ReadSigned(s.RequestSHA256)
}
