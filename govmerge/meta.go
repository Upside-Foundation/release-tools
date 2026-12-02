package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// MaxMetadataLen is the gov module's default limit on proposal metadata.
// Mainnet keeps the default (app/app.go leaves govConfig.MaxMetadataLen unset).
const MaxMetadataLen = 255

var (
	commitRe    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256Re    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	assetNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	versionRe   = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
)

// Merge is the part of a proposal's metadata that asks for a merge to main.
// The metadata field is one line:
//
//	upside-merge/1 OWNER/REPO COMMIT [SUMS]
//
// SUMS is the SHA-256 of the release's SHA256SUMS file, present exactly when
// the commit has a RELEASE_VERSION file.
//
// The line is deliberately not JSON. The gov module parses JSON metadata as
// {title, summary, ...} and rejects the proposal unless those fields equal the
// proposal's own title and summary, which would not fit in 255 bytes.
type Merge struct {
	V      int    `json:"v"`
	Repo   string `json:"repo"`
	Commit string `json:"commit"`
	Sums   string `json:"sums,omitempty"`
}

const metadataPrefix = "upside-merge/"

// ParseMetadata returns the merge request in a proposal's metadata, or nil if
// the metadata is not a merge request at all. Metadata that starts like a
// merge request but is malformed is an error, so it is reported rather than
// silently ignored.
func ParseMetadata(s string) (*Merge, error) {
	if !strings.HasPrefix(s, metadataPrefix) {
		return nil, nil
	}
	f := strings.Split(s, " ")
	if len(f) != 3 && len(f) != 4 {
		return nil, fmt.Errorf("merge metadata has %d fields, want 3 or 4: %q", len(f), s)
	}
	m := &Merge{Repo: f[1], Commit: f[2]}
	if f[0] != metadataPrefix+"1" {
		return nil, fmt.Errorf("unsupported merge metadata version %q", f[0])
	}
	m.V = 1
	if len(f) == 4 {
		m.Sums = f[3]
		if m.Sums == "" {
			return nil, fmt.Errorf("merge metadata has an empty sums field")
		}
	}
	return m, m.Validate()
}

var repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

func (m *Merge) Validate() error {
	if m.V != 1 {
		return fmt.Errorf("unsupported merge metadata version %d", m.V)
	}
	if !repoRe.MatchString(m.Repo) {
		return fmt.Errorf("repo %q is not owner/name", m.Repo)
	}
	if !commitRe.MatchString(m.Commit) {
		return fmt.Errorf("commit %q is not a full lowercase SHA-1", m.Commit)
	}
	if m.Sums != "" && !sha256Re.MatchString(m.Sums) {
		return fmt.Errorf("sums %q is not a lowercase SHA-256", m.Sums)
	}
	return nil
}

// Encode returns the metadata string to put in the proposal.
func (m *Merge) Encode() (string, error) {
	if err := m.Validate(); err != nil {
		return "", err
	}
	s := fmt.Sprintf("%s%d %s %s", metadataPrefix, m.V, m.Repo, m.Commit)
	if m.Sums != "" {
		s += " " + m.Sums
	}
	if len(s) > MaxMetadataLen {
		return "", fmt.Errorf("metadata is %d bytes, over the %d byte limit", len(s), MaxMetadataLen)
	}
	return s, nil
}

// Sums is a parsed SHA256SUMS file: file name to lowercase hex digest.
type Sums map[string]string

// BuildSums hashes every regular file in dir except SHA256SUMS itself and the
// per-file .sha256 and source tarballs that scripts/build-release.sh leaves.
func BuildSums(dir string) (Sums, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	sums := Sums{}
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || name == "SHA256SUMS" ||
			strings.HasSuffix(name, ".sha256") || strings.HasPrefix(name, "src-") {
			continue
		}
		// GitHub renames some asset names and upload-artifact drops
		// dotfiles; either would make the release differ from the vote.
		if !assetNameRe.MatchString(name) {
			return nil, fmt.Errorf("release file name %q is not [A-Za-z0-9][A-Za-z0-9._+-]*", name)
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(b)
		sums[name] = hex.EncodeToString(h[:])
	}
	if len(sums) == 0 {
		return nil, fmt.Errorf("no release files in %s", dir)
	}
	return sums, nil
}

// Bytes renders the file in sha256sum format, sorted by name, so the same set
// of files always gives the same bytes and the same hash.
func (s Sums) Bytes() []byte {
	names := make([]string, 0, len(s))
	for n := range s {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	for _, n := range names {
		fmt.Fprintf(&buf, "%s  %s\n", s[n], n)
	}
	return buf.Bytes()
}

func (s Sums) Digest() string {
	h := sha256.Sum256(s.Bytes())
	return hex.EncodeToString(h[:])
}

// ParseSums reads sha256sum output. It rejects anything it would not itself
// write, so two parsers cannot disagree about what a file lists.
func ParseSums(b []byte) (Sums, error) {
	sums := Sums{}
	for i, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		hexd, name, ok := strings.Cut(line, "  ")
		if !ok || !sha256Re.MatchString(hexd) || name == "" || strings.ContainsAny(name, "/\\ \t") {
			return nil, fmt.Errorf("SHA256SUMS line %d is malformed: %q", i+1, line)
		}
		if _, dup := sums[name]; dup {
			return nil, fmt.Errorf("SHA256SUMS lists %s twice", name)
		}
		sums[name] = hexd
	}
	if !bytes.Equal(sums.Bytes(), b) {
		return nil, fmt.Errorf("SHA256SUMS is not in canonical form (sorted, two spaces, trailing newline)")
	}
	return sums, nil
}
