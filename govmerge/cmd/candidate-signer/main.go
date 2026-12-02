// candidate-signer is a separate custody-side executable. Never install keys
// in CI or the submission/publication worker. The file adapter is explicit and
// optional; managed/hardware custody qualification is a separate deployment step.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if e := run(ctx, os.Args[1:], os.Stdout, func() time.Time { return time.Now().UTC() }); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run(ctx context.Context, args []string, out io.Writer, now func() time.Time) error {
	if len(args) == 0 || (args[0] != "review" && args[0] != "sign") {
		return fmt.Errorf("usage: candidate-signer review|sign [flags]")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	profile := f.String("profile", "", "independently enrolled profile")
	pp := f.String("profile-sha256", "", "independent profile pin")
	dir := f.String("candidate", "", "candidate directory")
	pin := f.String("candidate-sha256", "", "selected candidate pin")
	ci := f.String("ci-bundle", "", "CI bundle.json")
	cip := f.String("ci-sha256", "", "selected CI bundle pin")
	cfg := f.String("ci-config-sha256", "", "independently enrolled CI recipe configuration")
	role := f.String("role", "", "maintainer or builder")
	identity := f.String("identity", "", "enrolled identity")
	output := f.String("out", "", "new review or response file")
	approved := f.String("approved-review-sha256", "", "explicitly approved canonical review fingerprint")
	keyFile := f.String("key-file", "", "private PKCS8 Ed25519 PEM file in separate custody environment")
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return fmt.Errorf("no positional arguments")
	}
	if args[0] == "review" && (*approved != "" || *keyFile != "") {
		return fmt.Errorf("review never accepts signing options")
	}
	if !filepath.IsAbs(*output) || filepath.Clean(*output) != *output {
		return fmt.Errorf("absolute new output file required")
	}
	if _, e := os.Lstat(*output); !os.IsNotExist(e) {
		return fmt.Errorf("output must not exist")
	}
	// Keep approvals/reviews outside the frozen candidate.
	base, e := filepath.EvalSymlinks(*dir)
	if e != nil {
		return e
	}
	parent, e := filepath.EvalSymlinks(filepath.Dir(*output))
	if e != nil {
		return e
	}
	rel, e := filepath.Rel(base, parent)
	if e != nil {
		return e
	}
	if rel == "." || (rel != ".." && !bytes.HasPrefix([]byte(rel), []byte(".."+string(filepath.Separator)))) {
		return fmt.Errorf("output must be outside candidate")
	}
	p, e := cf.Read(*profile, sub.MaxDocument)
	if e != nil {
		return e
	}
	raw, files, e := cf.Load(*dir, *pin)
	if e != nil {
		return e
	}
	bundle, e := cf.Read(*ci, sub.MaxDocument)
	if e != nil {
		return e
	}
	in := sub.CandidateSigningInput{Profile: p, ProfileSHA256: *pp, Candidate: raw, CandidateSHA256: *pin, Files: files, CIBundle: bundle, CIBundleSHA256: *cip, CIConfigSHA256: *cfg, Role: *role, Identity: *identity}
	review, e := sub.ReviewCandidateSigning(in, now())
	if e != nil {
		return e
	}
	canonical, e := rv.Canonical(review)
	if e != nil {
		return e
	}
	if args[0] == "review" {
		if e = cf.WriteFile(*output, canonical); e != nil {
			return e
		}
		pretty, _ := json.MarshalIndent(review, "", "  ")
		_, e = fmt.Fprintf(out, "%s\nReview SHA256: %s\nReview is not an approval. Independently verify builder provenance before signing.\n", pretty, rv.Digest(canonical))
		return e
	}
	if rv.Digest(canonical) != *approved {
		return fmt.Errorf("explicit approved review fingerprint required")
	}
	// The key is not opened until every public input and approval pin is checked.
	key, e := readKey(*keyFile)
	if e != nil {
		return e
	}
	defer clear(key)
	if hex.EncodeToString(key.Public().(ed25519.PublicKey)) != review.PublicKey {
		return fmt.Errorf("private key does not match enrolled identity")
	}
	response, e := sub.CandidateSign(ctx, in, *approved, now, func(ctx context.Context, m []byte) ([]byte, error) {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		return ed25519.Sign(key, m), nil
	})
	if e != nil {
		return e
	}
	if e = cf.WriteFile(*output, response); e != nil {
		return e
	}
	_, e = fmt.Fprintf(out, "Approval %s\nIdentity: %s / %s\nNo wallet transaction, submission or publication performed.\n", rv.Digest(response), *role, *identity)
	return e
}
func readKey(path string) (ed25519.PrivateKey, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("absolute private key path required")
	}
	r, e := os.OpenRoot(filepath.Dir(path))
	if e != nil {
		return nil, e
	}
	defer r.Close()
	i, e := r.Lstat(filepath.Base(path))
	if e != nil {
		return nil, e
	}
	if !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 || i.Size() < 1 || i.Size() > 4096 {
		return nil, fmt.Errorf("key must be a private regular file, at most 4096 bytes")
	}
	f, e := r.OpenFile(filepath.Base(path), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	j, e := f.Stat()
	if e != nil || !os.SameFile(i, j) || !j.Mode().IsRegular() || j.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("key changed while opening")
	}
	b, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil {
		return nil, e
	}
	defer clear(b)
	if len(b) > 4096 {
		return nil, fmt.Errorf("key too large")
	}
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("exactly one unencrypted PKCS8 private key required")
	}
	defer clear(block.Bytes)
	k, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return nil, fmt.Errorf("invalid PKCS8 key")
	}
	key, ok := k.(ed25519.PrivateKey)
	if !ok || len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("Ed25519 key required")
	}
	return key, nil
}
