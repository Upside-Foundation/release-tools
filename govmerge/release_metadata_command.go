package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	rm "github.com/Upside-Foundation/release-tools/govmerge/releasemetadata"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func loadMetadataInputs(dir, pin, profile, profilePin, root, rootPin string) (rm.Inputs, error) {
	i := rm.Inputs{PackagePin: pin, ProfilePin: profilePin, RootPin: rootPin, Files: map[string][]byte{}}
	var err error
	if i.Profile, err = cf.Read(profile, sub.MaxDocument); err != nil {
		return i, err
	}
	if i.Root, err = cf.Read(root, rv.MaxDocument); err != nil {
		return i, err
	}
	if i.Package, err = cf.Read(filepath.Join(dir, "package.json"), sub.MaxDocument); err != nil {
		return i, err
	}
	if rv.Digest(i.Package) != pin {
		return i, fmt.Errorf("package fingerprint mismatch")
	}
	documents, err := sub.MetadataDocuments(i.Package)
	if err != nil {
		return i, err
	}
	m, err := rv.ParseManifest(documents["release-manifest.json"])
	if err != nil {
		return i, err
	}
	total := 0
	for _, a := range m.Artifacts {
		b, e := cf.Read(filepath.Join(dir, "artifacts", a.Name), rv.MaxArtifact)
		if e != nil {
			return i, e
		}
		total += len(b)
		if total > rv.MaxRelease {
			return i, fmt.Errorf("artifact set exceeds bound")
		}
		i.Files[a.Name] = b
	}
	return i, nil
}

func cmdReleaseMetadata(mode string, args []string, out io.Writer, now time.Time) error {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	profile := fs.String("profile", "", "independently selected candidate preparation profile")
	profilePin := fs.String("profile-sha256", "", "enrolled profile fingerprint")
	dir := fs.String("package", "", "prepared publication package directory")
	pin := fs.String("package-sha256", "", "selected package fingerprint")
	root := fs.String("root", "", "independently provisioned signed TUF root")
	rootPin := fs.String("root-sha256", "", "enrolled TUF root fingerprint")
	request := fs.String("request", "", "portable metadata request")
	requestPin := fs.String("approved-request-sha256", "", "explicitly approved exact metadata request")
	role := fs.String("role", "", "targets, snapshot or timestamp")
	version := fs.Int64("version", 0, "positive metadata version, managed per channel repository")
	expires := fs.String("expires", "", "UTC expiry no later than package/root/predecessor")
	predecessor := fs.String("predecessor", "", "fully signed targets for snapshot, or snapshot for timestamp")
	keyFile := fs.String("key-file", "", "enrolled Ed25519 PKCS8 private key; signer only")
	var responses candidateList
	fs.Var(&responses, "signature", "one portable signature response; repeat")
	targets := fs.String("targets", "", "fully signed targets metadata")
	snapshot := fs.String("snapshot", "", "fully signed snapshot metadata")
	timestamp := fs.String("timestamp", "", "fully signed timestamp metadata")
	dest := fs.String("out", "", "new output file, or new repository directory for stage")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *dest == "" {
		return fmt.Errorf("new output required; no positional arguments")
	}
	allowed := map[string]bool{"profile": true, "profile-sha256": true, "package": true, "package-sha256": true, "root": true, "root-sha256": true, "out": true}
	switch mode {
	case "release-metadata-prepare":
		for _, s := range []string{"role", "version", "expires", "predecessor"} {
			allowed[s] = true
		}
	case "release-metadata-sign":
		for _, s := range []string{"request", "approved-request-sha256", "key-file"} {
			allowed[s] = true
		}
	case "release-metadata-assemble":
		for _, s := range []string{"request", "approved-request-sha256", "signature"} {
			allowed[s] = true
		}
	case "release-metadata-stage":
		for _, s := range []string{"targets", "snapshot", "timestamp"} {
			allowed[s] = true
		}
	default:
		return fmt.Errorf("unknown metadata operation")
	}
	var wrong string
	fs.Visit(func(f *flag.Flag) {
		if !allowed[f.Name] {
			wrong = f.Name
		}
	})
	if wrong != "" {
		return fmt.Errorf("option %s is not valid for %s", wrong, mode)
	}
	i, err := loadMetadataInputs(*dir, *pin, *profile, *profilePin, *root, *rootPin)
	if err != nil {
		return err
	}
	var result []byte
	switch mode {
	case "release-metadata-prepare":
		var prev []byte
		if *predecessor != "" {
			prev, err = cf.Read(*predecessor, rv.MaxDocument)
			if err != nil {
				return err
			}
		}
		result, err = rm.Prepare(i, *role, *version, *expires, prev, now)
	case "release-metadata-sign", "release-metadata-assemble":
		raw, e := cf.Read(*request, sub.MaxDocument)
		if e != nil {
			return e
		}
		// All untrusted package/request inputs must pass before opening a key.
		if e = rm.Review(i, raw, *requestPin, now); e != nil {
			return e
		}
		if mode == "release-metadata-sign" {
			info, e := os.Lstat(*keyFile)
			if e != nil {
				return e
			}
			if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
				return fmt.Errorf("private key must be a private regular file")
			}
			b, e := cf.Read(*keyFile, 16384)
			if e != nil {
				return e
			}
			defer clear(b)
			block, rest := pem.Decode(b)
			if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
				return fmt.Errorf("one PKCS8 key required")
			}
			defer clear(block.Bytes)
			parsed, e := x509.ParsePKCS8PrivateKey(block.Bytes)
			if e != nil {
				return e
			}
			key, ok := parsed.(ed25519.PrivateKey)
			if !ok {
				return fmt.Errorf("Ed25519 key required")
			}
			defer clear(key)
			result, err = rm.Sign(i, raw, *requestPin, key, now)
		} else {
			if len(responses) > 32 {
				return fmt.Errorf("too many metadata responses")
			}
			parts := [][]byte{}
			for _, p := range responses {
				b, e := cf.Read(p, rv.MaxDocument)
				if e != nil {
					return e
				}
				parts = append(parts, b)
			}
			result, err = rm.Assemble(i, raw, *requestPin, parts, now)
		}
	case "release-metadata-stage":
		values := [][]byte{}
		for _, p := range []string{*targets, *snapshot, *timestamp} {
			b, e := cf.Read(p, rv.MaxDocument)
			if e != nil {
				return e
			}
			values = append(values, b)
		}
		files, e := rm.Repository(i, values[0], values[1], values[2], now)
		if e != nil {
			return e
		}
		if !filepath.IsAbs(*dest) || filepath.Clean(*dest) != *dest {
			return fmt.Errorf("absolute new staging directory required")
		}
		if e = os.Mkdir(*dest, 0700); e != nil {
			return e
		}
		for _, name := range []string{"metadata", "targets"} {
			if e = os.Mkdir(filepath.Join(*dest, name), 0700); e != nil {
				return e
			}
		}
		names := []string{}
		for name := range files {
			if name != "metadata/timestamp.json" {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		names = append(names, "metadata/timestamp.json")
		for _, name := range names {
			if e = cf.WriteFile(filepath.Join(*dest, name), files[name]); e != nil {
				return e
			}
		}
		marker, _ := rv.Canonical(struct{ Schema, PackageSHA256, RootSHA256, TargetsSHA256, SnapshotSHA256, TimestampSHA256 string }{"upside-staged-metadata/1", *pin, *rootPin, rv.Digest(values[0]), rv.Digest(values[1]), rv.Digest(values[2])})
		if e = cf.WriteFile(filepath.Join(*dest, "complete.json"), marker); e != nil {
			return e
		}
		_, e = fmt.Fprintf(out, "Staged complete metadata generation for package %s. Current policy and publication checks remain required.\n", *pin)
		return e
	}
	if err != nil {
		return err
	}
	if err = cf.WriteFile(*dest, result); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s\n", rv.Digest(result))
	return err
}
