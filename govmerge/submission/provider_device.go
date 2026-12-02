package submission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"golang.org/x/crypto/sha3"
)

// DERProvider runs only in the separately controlled credential boundary. The
// implementation must make at most one signing attempt and never choose a key,
// endpoint or algorithm from the request. The gate authorizes; this device does
// not turn an arbitrary device packet into a governance approval.
type DERProvider interface {
	SignDigest(context.Context, []byte) (ProviderSignature, error)
}

var ErrProviderOutcomeUnknown = errors.New("provider outcome unknown: recover the exact response or resolve the request through the signer gate; automatic signing retry refused")

type providerEnrollment struct {
	Schema        string `json:"schema"`
	ProfileSHA256 string `json:"profile_sha256"`
	KeyID         string `json:"key_id"`
}

// ProviderDevice retains immutable intents and responses before returning any
// transaction. Its private state must survive restart. A missing response after
// an intent is not permission to sign again. Loss/rollback of this directory is
// unsupported: stop and revoke device access before any recovery.
type ProviderDevice struct {
	mu         sync.Mutex
	box        *Mailbox
	lock       *os.File
	profile    []byte
	pin, keyID string
	poisoned   bool
	step       func(string)
}

func InitializeProvider(path string, profile []byte, pin, keyID string) error {
	if _, err := parseProfile(profile, pin); err != nil {
		return err
	}
	if len(keyID) == 0 || len(keyID) > 2048 {
		return fmt.Errorf("fixed provider key identity required")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("absolute canonical device state required")
	}
	parent, err := privateRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer parent.Close()
	if err = parent.Mkdir(filepath.Base(path), 0700); err != nil {
		return err
	}
	root, err := parent.OpenRoot(filepath.Base(path))
	if err != nil {
		return err
	}
	defer root.Close()
	b, err := rv.Canonical(providerEnrollment{"upside-provider-enrollment/1", pin, keyID})
	if err != nil {
		return err
	}
	if err = (&Mailbox{root: root}).write("enrollment.json", b, 8192); err != nil {
		return err
	}
	lock, err := root.OpenFile("lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	err = lock.Sync()
	closeErr := lock.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = syncRoot(root); err != nil {
		return err
	}
	return syncRoot(parent)
}

func OpenProvider(path string, profile []byte, pin, keyID string) (*ProviderDevice, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("absolute canonical device state required")
	}
	if _, err := parseProfile(profile, pin); err != nil {
		return nil, err
	}
	box, err := OpenMailbox(path)
	if err != nil {
		return nil, err
	}
	d := &ProviderDevice{box: box, profile: bytes.Clone(profile), pin: pin, keyID: keyID}
	fail := func(err error) (*ProviderDevice, error) { d.Close(); return nil, err }
	if i, e := box.root.Lstat("lock"); e == nil && (!i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0) {
		return fail(fmt.Errorf("invalid provider lock"))
	} else if e != nil && !os.IsNotExist(e) {
		return fail(e)
	}
	d.lock, err = box.root.OpenFile("lock", os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return fail(err)
	}
	if err = lockFile(d.lock); err != nil {
		return fail(err)
	}
	raw, err := readFile(box.root, "enrollment.json", 8192)
	if err != nil {
		return fail(err)
	}
	want, err := rv.Canonical(providerEnrollment{"upside-provider-enrollment/1", pin, keyID})
	if err != nil {
		return fail(err)
	}
	if !bytes.Equal(raw, want) || len(keyID) == 0 || len(keyID) > 2048 {
		return fail(fmt.Errorf("provider enrollment changed"))
	}
	return d, nil
}
func (d *ProviderDevice) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.lock != nil {
		d.lock.Close()
		d.lock = nil
	}
	if d.box != nil {
		err := d.box.Close()
		d.box = nil
		return err
	}
	return nil
}
func (d *ProviderDevice) at(s string) {
	if d.step != nil {
		d.step(s)
	}
}
func (d *ProviderDevice) usable() error {
	if d.box == nil || d.poisoned {
		return fmt.Errorf("provider state closed or persistence uncertain; reopen required")
	}
	held, err := d.lock.Stat()
	if err != nil {
		return err
	}
	current, err := d.box.root.Lstat("lock")
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(held, current) {
		return fmt.Errorf("provider lock missing or changed")
	}
	enrollment, err := readFile(d.box.root, "enrollment.json", 8192)
	want, _ := rv.Canonical(providerEnrollment{"upside-provider-enrollment/1", d.pin, d.keyID})
	if err != nil || !bytes.Equal(enrollment, want) {
		return fmt.Errorf("provider enrollment missing or changed")
	}
	return nil
}
func (d *ProviderDevice) persist(name string, b []byte, limit int) error {
	err := d.box.write(name, b, limit)
	if err != nil {
		d.poisoned = true
	}
	return err
}

// SignPacket accepts packets only from the protected gate. This API is not a
// public signing endpoint. Profile/key enrollment and exact packet pins are
// independent inputs supplied by the deployment, never by the worker.
func (d *ProviderDevice) SignPacket(ctx context.Context, packet []byte, pin string, provider DERProvider) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	_, req, err := providerPacket(d.profile, d.pin, packet, pin, d.keyID)
	if err != nil {
		return nil, err
	}
	id := req.Signing.RequestSHA256
	if raw, found, e := d.archivedResponse(packet, pin, id); found || e != nil {
		return raw, e
	}
	intent := id + ".intent.json"
	old, err := readFile(d.box.root, intent, maxSigningPacket)
	if err == nil {
		if !bytes.Equal(old, packet) {
			return nil, fmt.Errorf("provider request identity already reserved for different bytes")
		}
		response, e := readFile(d.box.root, id+".response.json", 8192)
		if os.IsNotExist(e) {
			return nil, ErrProviderOutcomeUnknown
		}
		if e != nil {
			return nil, e
		}
		_, raw, e := providerTransaction(d.profile, d.pin, packet, pin, d.keyID, response)
		if e != nil {
			return nil, e
		}
		// Re-sync a response that may have survived a crash before directory sync.
		if e = d.persist(id+".response.json", response, 8192); e != nil {
			return nil, e
		}
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		return raw, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	if _, e := d.box.root.Lstat("archives/" + id); !os.IsNotExist(e) {
		return nil, fmt.Errorf("provider archive exists without its retained active intent; recovery required")
	}
	if provider == nil {
		return nil, fmt.Errorf("signing provider required")
	}
	// Local credential/configuration checks may fail before intent exists. They
	// must not sign or make any remote call. Existing responses bypass this check.
	if ready, ok := provider.(interface{ Ready(context.Context) error }); ok {
		if err = ready.Ready(ctx); err != nil {
			return nil, err
		}
	}
	// A response without its intent is corruption/state loss, not fresh work.
	if _, e := d.box.root.Lstat(id + ".response.json"); !os.IsNotExist(e) {
		return nil, fmt.Errorf("provider response exists without intent or cannot be inspected")
	}
	dir, err := d.box.root.Open(".")
	if err != nil {
		return nil, err
	}
	names, err := dir.Readdirnames(maxProviderArchives + 3*MaxHistory + 32)
	dir.Close()
	if err != nil {
		return nil, err
	}
	count := 0
	for _, name := range names {
		if strings.HasSuffix(name, ".intent.json") {
			count++
		}
	}
	if len(names) >= maxProviderArchives+3*MaxHistory+32 || count >= MaxHistory {
		return nil, fmt.Errorf("provider history capacity reached; reviewed archival required")
	}
	if err = d.persist(intent, packet, maxSigningPacket); err != nil {
		return nil, err
	}
	d.at("provider-intent-durable")
	if err = ctx.Err(); err != nil {
		return nil, ErrProviderOutcomeUnknown
	}
	d.at("before-provider-call")
	h := sha3.NewLegacyKeccak256()
	h.Write(req.Signing.SignDoc)
	r, err := provider.SignDigest(ctx, h.Sum(nil))
	d.at("after-provider-call")
	if err != nil {
		return nil, ErrProviderOutcomeUnknown
	}
	response, err := rv.Canonical(r)
	if err != nil {
		return nil, err
	}
	raw, err := d.importResponse(packet, pin, response)
	if err != nil {
		return nil, err
	}
	d.at("before-provider-return")
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return raw, nil
}

// ImportResponse resolves an uncertain call using an independently retained
// response. It never calls the provider and cannot replace an existing response.
func (d *ProviderDevice) ImportResponse(packet []byte, pin string, response []byte) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return nil, err
	}
	return d.importResponse(packet, pin, response)
}
func (d *ProviderDevice) importResponse(packet []byte, pin string, response []byte) ([]byte, error) {
	_, req, err := providerPacket(d.profile, d.pin, packet, pin, d.keyID)
	if err != nil {
		return nil, err
	}
	if raw, found, e := d.archivedResponse(packet, pin, req.Signing.RequestSHA256); found || e != nil {
		if e != nil {
			return nil, e
		}
		index, e := d.archiveIndex(req.Signing.RequestSHA256)
		if e != nil || rv.Digest(response) != index.ResponseSHA256 {
			return nil, fmt.Errorf("recovery response differs from archived response")
		}
		return raw, nil
	}
	intent, err := readFile(d.box.root, req.Signing.RequestSHA256+".intent.json", maxSigningPacket)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(intent, packet) {
		return nil, fmt.Errorf("recovered response does not match retained intent")
	}
	_, raw, err := providerTransaction(d.profile, d.pin, packet, pin, d.keyID, response)
	if err != nil {
		return nil, err
	}
	if err = d.persist(req.Signing.RequestSHA256+".response.json", response, 8192); err != nil {
		return nil, err
	}
	d.at("provider-response-durable")
	return raw, nil
}
