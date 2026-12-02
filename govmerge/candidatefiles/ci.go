package candidatefiles

import (
	"encoding/json"
	"fmt"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"io"
	"os"
	"path/filepath"
)

// ReadSet refuses extra/missing members, symlinks and aggregate overflow.
func ReadSet(dir string, names []string) (map[string][]byte, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, fmt.Errorf("absolute canonical directory required")
	}
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("missing or redirected directory")
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		return nil, e
	}
	defer r.Close()
	f, e := r.Open(".")
	if e != nil {
		return nil, e
	}
	defer f.Close()
	found, e := f.Readdirnames(len(names) + 1)
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(found) != len(names) {
		return nil, fmt.Errorf("unexpected input set")
	}
	out := map[string][]byte{}
	total := 0
	for _, n := range names {
		if filepath.Base(n) != n || n == "." || n == ".." || n == "" {
			return nil, fmt.Errorf("unsafe input name")
		}
		if _, ok := out[n]; ok {
			return nil, fmt.Errorf("duplicate input")
		}
		b, e := ReadAt(r, n, rv.MaxArtifact)
		if e != nil {
			return nil, e
		}
		total += len(b)
		if total > rv.MaxRelease {
			return nil, fmt.Errorf("input set exceeds bound")
		}
		out[n] = b
	}
	return out, nil
}
func ArtifactNames(a []rv.Artifact) []string {
	names := []string{}
	for _, v := range a {
		names = append(names, v.Name)
	}
	return names
}
func LoadCI(dir, pin string) ([]byte, map[string][]byte, error) {
	raw, e := Read(filepath.Join(dir, "bundle.json"), sub.MaxDocument)
	if e != nil {
		return nil, nil, e
	}
	if rv.Digest(raw) != pin {
		return nil, nil, fmt.Errorf("CI bundle fingerprint mismatch")
	}
	var b sub.CIBundle
	if e = json.Unmarshal(raw, &b); e != nil {
		return nil, nil, e
	}
	files, e := ReadSet(filepath.Join(dir, "artifacts"), ArtifactNames(b.Material.Artifacts))
	return raw, files, e
}
func NewDirectory(path string) (*os.Root, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("absolute new directory required")
	}
	r, e := os.OpenRoot(filepath.Dir(path))
	if e != nil {
		return nil, e
	}
	defer r.Close()
	if e = r.Mkdir(filepath.Base(path), 0700); e != nil {
		return nil, e
	}
	if e = Sync(r); e != nil {
		return nil, e
	}
	return r.OpenRoot(filepath.Base(path))
}
func WriteSet(root *os.Root, dir string, files map[string][]byte) error {
	if e := root.Mkdir(dir, 0700); e != nil {
		return e
	}
	r, e := root.OpenRoot(dir)
	if e != nil {
		return e
	}
	defer r.Close()
	for n, b := range files {
		if filepath.Base(n) != n || n == "." || n == ".." {
			return fmt.Errorf("unsafe file name")
		}
		if e = WriteAt(r, n, b); e != nil {
			return e
		}
	}
	return Sync(r)
}
