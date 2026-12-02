// Package handoff moves selected public release data. Delivery is not authority.
package handoff

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const MaxFiles = 128
const MaxBytes = rv.MaxRelease + (32 << 20)

type Member struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Length int64  `json:"length"`
}
type Receipt struct {
	Schema   string   `json:"schema"`
	Identity string   `json:"identity"`
	Members  []Member `json:"members"`
}

func Digest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func Exact(raw []byte, limit int, out any) error {
	if len(raw) < 1 || len(raw) > limit {
		return fmt.Errorf("document size")
	}
	if e := json.Unmarshal(raw, out); e != nil {
		return e
	}
	b, e := rv.Canonical(out)
	if e != nil || !bytes.Equal(b, raw) {
		return fmt.Errorf("noncanonical document")
	}
	return nil
}
func SafeDirectory(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("absolute canonical directory required")
	}
	real, e := filepath.EvalSymlinks(path)
	if e != nil || real != path {
		return fmt.Errorf("directory missing or redirected")
	}
	i, e := os.Lstat(path)
	if e != nil {
		return e
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	if !i.IsDir() || i.Mode().Perm()&0077 != 0 || !ok || st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("directory must be private and owned by this service")
	}
	return nil
}
func Separate(paths ...string) error {
	for i, p := range paths {
		if e := SafeDirectory(p); e != nil {
			return fmt.Errorf("%s: %w", p, e)
		}
		for _, q := range paths[:i] {
			if p == q || strings.HasPrefix(p, q+"/") || strings.HasPrefix(q, p+"/") {
				return fmt.Errorf("service data directories overlap")
			}
		}
	}
	return nil
}
func syncFile(r *os.Root, name string) error {
	f, e := r.Open(name)
	if e != nil {
		return e
	}
	defer f.Close()
	if e = f.Sync(); e != nil {
		return e
	}
	return cf.Sync(r)
}

// Put commits one immutable regular file. Exact retries repair durability;
// conflicting bytes or redirected files are never overwritten.
func Put(r *os.Root, name string, b []byte, limit int, step func(string) error) error {
	if filepath.Base(name) != name || name == "." || name == ".." || name == "" || len(b) < 1 || len(b) > limit {
		return fmt.Errorf("invalid handoff file")
	}
	old, e := cf.ReadAt(r, name, limit)
	if e == nil {
		if !bytes.Equal(old, b) {
			return fmt.Errorf("handoff conflict for %s", name)
		}
		return syncFile(r, name)
	}
	if !os.IsNotExist(e) {
		return e
	}
	var id [16]byte
	if _, e = rand.Read(id[:]); e != nil {
		return e
	}
	tmp := ".handoff-" + hex.EncodeToString(id[:])
	f, e := r.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer r.Remove(tmp)
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		return e
	}
	if step != nil {
		if e = step("file-synced"); e != nil {
			return e
		}
	}
	if e = r.Link(tmp, name); e != nil {
		if os.IsExist(e) {
			old, re := cf.ReadAt(r, name, limit)
			if re == nil && bytes.Equal(old, b) {
				return syncFile(r, name)
			}
		}
		return e
	}
	if step != nil {
		if e = step("file-linked"); e != nil {
			return e
		}
	}
	return cf.Sync(r)
}
func receipt(id string, files map[string][]byte) (Receipt, error) {
	out := Receipt{Schema: "upside-delivery/1", Identity: id, Members: []Member{}}
	if !Digest(id) || len(files) < 1 || len(files) > MaxFiles {
		return out, fmt.Errorf("invalid delivery selection")
	}
	total := 0
	for name, b := range files {
		parts := strings.Split(name, "/")
		if len(parts) > 2 || len(parts) < 1 || name == "delivery.json" {
			return out, fmt.Errorf("invalid member path")
		}
		for _, p := range parts {
			if p == "" || p == "." || p == ".." || strings.HasPrefix(p, ".") || strings.ContainsAny(p, "\\\x00") {
				return out, fmt.Errorf("unsafe member path")
			}
		}
		total += len(b)
		if len(b) < 1 || len(b) > rv.MaxArtifact || total > MaxBytes {
			return out, fmt.Errorf("delivery size bound")
		}
		out.Members = append(out.Members, Member{name, rv.Digest(b), int64(len(b))})
	}
	sort.Slice(out.Members, func(i, j int) bool { return out.Members[i].Name < out.Members[j].Name })
	return out, nil
}
func Deliver(dir, id string, files map[string][]byte) error { return deliver(dir, id, files, nil) }
func deliver(dir, id string, files map[string][]byte, step func(string) error) error {
	spec, e := receipt(id, files)
	if e != nil {
		return e
	}
	if e = SafeDirectory(dir); e != nil {
		return e
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		return e
	}
	defer r.Close()
	lock, e := r.OpenFile(".delivery-lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return fmt.Errorf("delivery already active: %w", e)
	}
	if e = Retired(dir, id); e != nil {
		return e
	}
	if e = r.Mkdir(id, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	info, e := r.Lstat(id)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("delivery root redirected")
	}
	dst, e := r.OpenRoot(id)
	if e != nil {
		return e
	}
	defer dst.Close()
	for _, m := range spec.Members {
		target := dst
		parts := strings.Split(m.Name, "/")
		if len(parts) == 2 {
			if e = dst.Mkdir(parts[0], 0700); e != nil && !os.IsExist(e) {
				return e
			}
			i, err := dst.Lstat(parts[0])
			if err != nil || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("delivery member directory redirected")
			}
			target, e = dst.OpenRoot(parts[0])
			if e != nil {
				return e
			}
		}
		e = Put(target, parts[len(parts)-1], files[m.Name], rv.MaxArtifact, step)
		if target != dst {
			target.Close()
		}
		if e != nil {
			return e
		}
	}
	if step != nil {
		if e = step("members-durable"); e != nil {
			return e
		}
	}
	raw, _ := rv.Canonical(spec)
	if e = Put(dst, "delivery.json", raw, 1<<20, step); e != nil {
		return e
	}
	if e = cf.Sync(dst); e != nil {
		return e
	}
	return cf.Sync(r)
}

// CheckDelivery verifies the completion marker AND every retained byte. The
// marker is an integrity receipt, never proof of source or signing authority.
func CheckDelivery(dir, id string, files map[string][]byte) error {
	spec, e := receipt(id, files)
	if e != nil {
		return e
	}
	if e = SafeDirectory(dir); e != nil {
		return e
	}
	root := filepath.Join(dir, id)
	if e = SafeDirectory(root); e != nil {
		return e
	}
	r, e := os.OpenRoot(root)
	if e != nil {
		return e
	}
	defer r.Close()
	raw, e := cf.ReadAt(r, "delivery.json", 1<<20)
	if e != nil {
		return e
	}
	want, _ := rv.Canonical(spec)
	if !bytes.Equal(raw, want) {
		return fmt.Errorf("delivery receipt differs")
	}
	for _, m := range spec.Members {
		target := r
		parts := strings.Split(m.Name, "/")
		if len(parts) == 2 {
			i, e := r.Lstat(parts[0])
			if e != nil || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("redirected delivery")
			}
			target, e = r.OpenRoot(parts[0])
			if e != nil {
				return e
			}
		}
		b, e := cf.ReadAt(target, parts[len(parts)-1], rv.MaxArtifact)
		if target != r {
			target.Close()
		}
		if e != nil {
			return e
		}
		if !bytes.Equal(b, files[m.Name]) {
			return fmt.Errorf("delivery bytes differ")
		}
	}
	return nil
}

// WriteObservation atomically replaces one public monitoring snapshot only.
func WriteObservation(dir, name string, b []byte) error {
	if e := SafeDirectory(dir); e != nil {
		return e
	}
	if filepath.Base(name) != name || strings.HasPrefix(name, ".") || len(b) < 1 || len(b) > 65536 {
		return fmt.Errorf("invalid observation")
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		return e
	}
	defer r.Close()
	var id [16]byte
	if _, e = rand.Read(id[:]); e != nil {
		return e
	}
	tmp := ".observation-" + hex.EncodeToString(id[:])
	defer r.Remove(tmp)
	if e = cf.WriteAt(r, tmp, b); e != nil {
		return e
	}
	if e = r.Rename(tmp, name); e != nil {
		return e
	}
	return cf.Sync(r)
}
