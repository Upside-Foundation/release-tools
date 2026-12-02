package releaseverify

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

func requireRegularOrAbsent(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file", name)
	}
	return nil
}

func readRegular(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return nil, fmt.Errorf("invalid file type/size: %s", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("file exceeds limit: %s", name)
	}
	return b, nil
}

func writeSynced(root *os.Root, name string, data []byte, mode os.FileMode) (err error) {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func syncWithin(root *os.Root, path string) error {
	f, err := root.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func randomName(prefix string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

// The state rename is the activation point. Any persistence error poisons this
// handle because an error after rename may still have activated the new state.
// Reopen determines which complete state survived; never auto-reset or retry
// with a caller-selected old sequence.
func (s *Store) persist(next clientState) (err error) {
	defer func() {
		if err != nil {
			s.poisoned = true
		}
	}()
	b, err := Canonical(next)
	if err != nil {
		return err
	}
	if len(b) > maxState {
		return fmt.Errorf("state exceeds size bound")
	}
	tmp, err := randomName("state-")
	if err != nil {
		return err
	}
	defer s.root.Remove(tmp)
	if err := writeSynced(s.root, tmp, b, 0600); err != nil {
		return err
	}
	activation := next.Sequence > s.state.Sequence
	if activation {
		s.step("before-activation")
	}
	if err := s.root.Rename(tmp, "state.json"); err != nil {
		return err
	}
	if activation {
		s.step("after-activation")
	}
	if err := syncWithin(s.root, "."); err != nil {
		return err
	}
	s.state = next
	return nil
}

// Metadata is kept inside the same atomic state record, rather than allowing a
// missing cache file to be interpreted by TUF as a new client. Temporary caches
// are reconstructed only from that record, and are never a source of trust.
func (s *Store) makeCache() (string, error) {
	name, err := randomName("cache-")
	if err != nil {
		return "", err
	}
	if err := s.root.Mkdir(name, 0700); err != nil {
		return "", err
	}
	if len(s.state.Metadata) == 0 {
		return name, nil
	}
	if err := s.root.Mkdir(name+"/metadata", 0700); err != nil {
		return "", err
	}
	for _, m := range s.state.Metadata {
		if err := writeSynced(s.root, name+"/metadata/"+m.Name, m.Bytes, 0600); err != nil {
			return "", err
		}
	}
	if err := writeSynced(s.root, name+"/bootstrap.sha256", []byte(s.bootstrap.RootSHA256), 0600); err != nil {
		return "", err
	}
	return name, nil
}

func (s *Store) readMetadata(cache string) ([]cachedMetadata, error) {
	d, err := s.root.Open(cache + "/metadata")
	if err != nil {
		return nil, err
	}
	defer d.Close()
	entries, err := d.ReadDir(65)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(entries) > 64 {
		return nil, fmt.Errorf("too many metadata files")
	}
	var out []cachedMetadata
	for _, e := range entries {
		if !nameRE.MatchString(e.Name()) || !strings.HasSuffix(e.Name(), ".json") {
			return nil, fmt.Errorf("unsupported metadata filename")
		}
		b, err := readRegular(s.root, cache+"/metadata/"+e.Name(), MaxDocument)
		if err != nil {
			return nil, err
		}
		out = append(out, cachedMetadata{e.Name(), b})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Authentication is performed by upstream TUF; this validates the saved cache's
// shape and rechecks expiry against the clock immediately before activation.
func validateMetadata(all []cachedMetadata, now time.Time) error {
	if len(all) == 0 {
		return nil
	}
	if len(all) > 64 {
		return fmt.Errorf("too many metadata files")
	}
	names := []string{}
	total := 0
	mandatory := map[string]bool{"root.json": false, "timestamp.json": false, "snapshot.json": false, "targets.json": false}
	for _, m := range all {
		if !nameRE.MatchString(m.Name) || !strings.HasSuffix(m.Name, ".json") || len(m.Bytes) == 0 || len(m.Bytes) > MaxDocument {
			return fmt.Errorf("invalid cached metadata")
		}
		total += len(m.Bytes)
		if total > 8<<20 {
			return fmt.Errorf("metadata exceeds size bound")
		}
		names = append(names, m.Name)
		var envelope struct {
			Signed struct {
				Type    string    `json:"_type"`
				Version int64     `json:"version"`
				Expires time.Time `json:"expires"`
			} `json:"signed"`
		}
		if err := json.Unmarshal(m.Bytes, &envelope); err != nil {
			return err
		}
		kind := "targets"
		if _, ok := mandatory[m.Name]; ok {
			mandatory[m.Name] = true
			kind = strings.TrimSuffix(m.Name, ".json")
		}
		if envelope.Signed.Type != kind || envelope.Signed.Version < 1 || envelope.Signed.Expires.IsZero() {
			return fmt.Errorf("invalid metadata role/version/expiry")
		}
		if !now.IsZero() && !now.Before(envelope.Signed.Expires) {
			return fmt.Errorf("metadata expired before activation: %s", m.Name)
		}
	}
	if !ordered(names) {
		return fmt.Errorf("metadata must be sorted and unique")
	}
	for name, present := range mandatory {
		if !present {
			return fmt.Errorf("missing trusted metadata: %s", name)
		}
	}
	return nil
}

func (s *Store) verifyDirectory(path string, m Manifest) error {
	info, err := s.root.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("release must be a private directory")
	}
	d, err := s.root.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	entries, err := d.ReadDir(len(m.Artifacts) + 1)
	if err != nil && err != io.EOF {
		return err
	}
	if len(entries) != len(m.Artifacts) {
		return fmt.Errorf("incomplete or extra stored release members")
	}
	for _, a := range m.Artifacts {
		b, err := readRegular(s.root, path+"/"+a.Name, a.Length)
		if err != nil {
			return err
		}
		if int64(len(b)) != a.Length || Digest(b) != a.SHA256 {
			return fmt.Errorf("stored artifact differs from approved bytes: %s", a.Name)
		}
	}
	return nil
}

func (s *Store) stage(digest string, m Manifest, files map[string][]byte) error {
	if err := VerifyArtifacts(m, files); err != nil {
		return err
	}
	destination := "releases/" + digest
	var incomplete bool
	if info, err := s.root.Lstat(destination); err == nil {
		if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return fmt.Errorf("invalid staging destination %s", destination)
		}
		if err := s.verifyDirectory(destination, m); err == nil {
			return nil
		} else if digest == s.state.ManifestSHA256 {
			return fmt.Errorf("active release failed verification: %w", err)
		}
		incomplete = true
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := randomName("release-")
	if err != nil {
		return err
	}
	if err := s.root.Mkdir(tmp, 0700); err != nil {
		return err
	}
	defer s.root.RemoveAll(tmp)
	for _, a := range m.Artifacts {
		if err := writeSynced(s.root, tmp+"/"+a.Name, files[a.Name], 0400); err != nil {
			return err
		}
	}
	if err := s.verifyDirectory(tmp, m); err != nil {
		return err
	}
	if err := syncWithin(s.root, tmp); err != nil {
		return err
	}
	if incomplete {
		// Preserve the old bytes for inspection. Only an inactive directory
		// is moved, after its replacement has been verified and synced.
		aside, err := randomName("incomplete-" + digest + "-")
		if err != nil {
			return err
		}
		if err := s.root.Rename(destination, "releases/"+aside); err != nil {
			return err
		}
		if err := syncWithin(s.root, "releases"); err != nil {
			return err
		}
	}
	if err := s.root.Rename(tmp, destination); err != nil {
		return err
	}
	if err := syncWithin(s.root, "releases"); err != nil {
		return err
	}
	return syncWithin(s.root, ".")
}
