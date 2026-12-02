// Package candidatefiles provides bounded, immutable public candidate transport.
package candidatefiles

import (
	"encoding/json"
	"fmt"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func ReadAt(root *os.Root, name string, limit int) ([]byte, error) {
	i, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !i.Mode().IsRegular() || i.Size() < 1 || i.Size() > int64(limit) {
		return nil, fmt.Errorf("%s must be a bounded regular file, not a symlink", name)
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	j, err := f.Stat()
	if err != nil || !os.SameFile(i, j) || !j.Mode().IsRegular() {
		return nil, fmt.Errorf("input changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, fmt.Errorf("input exceeds size bound")
	}
	return b, nil
}
func Read(path string, limit int) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("absolute canonical input path required")
	}
	r, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return ReadAt(r, filepath.Base(path), limit)
}
func WriteAt(root *os.Root, name string, b []byte) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	e := f.Close()
	if err != nil {
		return err
	}
	return e
}
func Sync(root *os.Root) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func WriteFile(path string, b []byte) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("absolute canonical output path required")
	}
	r, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer r.Close()
	if err = WriteAt(r, filepath.Base(path), b); err != nil {
		return err
	}
	return Sync(r)
}
func Load(dir, pin string) ([]byte, map[string][]byte, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, nil, fmt.Errorf("absolute candidate directory required")
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	raw, err := ReadAt(r, "candidate.json", sub.MaxDocument)
	if err != nil {
		return nil, nil, err
	}
	if rv.Digest(raw) != pin {
		return nil, nil, fmt.Errorf("candidate fingerprint differs from selected review")
	}
	var c sub.Candidate
	if err = json.Unmarshal(raw, &c); err != nil {
		return nil, nil, err
	}
	m, err := rv.ParseManifest(append(append([]byte{}, c.Manifest...), '\n'))
	if err != nil {
		return nil, nil, err
	}
	i, err := r.Lstat("artifacts")
	if err != nil || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("candidate artifact directory missing or redirected")
	}
	art, err := r.OpenRoot("artifacts")
	if err != nil {
		return nil, nil, err
	}
	defer art.Close()
	dirFile, err := art.Open(".")
	if err != nil {
		return nil, nil, err
	}
	names, err := dirFile.Readdirnames(len(m.Artifacts) + 1)
	dirFile.Close()
	if err != nil && err != io.EOF {
		return nil, nil, err
	}
	if len(names) != len(m.Artifacts) {
		return nil, nil, fmt.Errorf("candidate artifact directory has missing or extra members")
	}
	files := map[string][]byte{}
	total := 0
	for _, a := range m.Artifacts {
		b, e := ReadAt(art, a.Name, rv.MaxArtifact)
		if e != nil {
			return nil, nil, fmt.Errorf("artifact %s: %w", a.Name, e)
		}
		total += len(b)
		if total > rv.MaxRelease {
			return nil, nil, fmt.Errorf("candidate artifact set exceeds release bound")
		}
		files[a.Name] = b
	}
	return raw, files, nil
}
