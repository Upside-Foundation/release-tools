package releaseverify

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

// Repository uses the upstream TUF client for metadata, rotation, expiration,
// rollback and target checks. Use one instance at a time per private cache.
// Cache ownership, clock and initial root authentication are trust prerequisites.
type Repository struct {
	client     *updater.Updater
	quarantine string
}

func validURL(raw string, loopback bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return loopback && u.Scheme == "http" && ip != nil && ip.IsLoopback()
}

// OpenRepository takes a separately authenticated initial root fingerprint.
// It never downloads a root to establish initial trust. The cache preserves the
// latest root and metadata across runs; deleting it discards rollback memory.
// allowLoopbackHTTP exists only for a disposable local test server.
func OpenRepository(metadataURL, targetsURL, cache string, initialRoot []byte, rootSHA256 string, allowLoopbackHTTP bool) (*Repository, error) {
	if !validURL(metadataURL, allowLoopbackHTTP) || !validURL(targetsURL, allowLoopbackHTTP) ||
		!hashRE.MatchString(rootSHA256) || Digest(initialRoot) != rootSHA256 || len(initialRoot) > MaxDocument || cache == "" {
		return nil, fmt.Errorf("invalid repository URL, cache or bootstrap root fingerprint")
	}
	if err := os.MkdirAll(cache, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(cache)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("cache must be a private directory (0700)")
	}
	metaDir := filepath.Join(cache, "metadata")
	rootPath := filepath.Join(metaDir, "root.json")
	pinPath := filepath.Join(cache, "bootstrap.sha256")
	root := initialRoot
	pin, err := os.ReadFile(pinPath)
	if err == nil {
		if string(pin) != rootSHA256 {
			return nil, fmt.Errorf("cache belongs to a different bootstrap root")
		}
		root, err = os.ReadFile(rootPath)
		if err != nil {
			return nil, fmt.Errorf("trusted cache incomplete: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	} else if _, err := os.Lstat(metaDir); !os.IsNotExist(err) {
		return nil, fmt.Errorf("refusing metadata cache without its bootstrap pin")
	}
	cfg, err := config.New(metadataURL, root)
	if err != nil {
		return nil, err
	}
	cfg.LocalMetadataDir = metaDir
	cfg.LocalTargetsDir = filepath.Join(cache, "downloads")
	cfg.RemoteTargetsURL = targetsURL
	// Prevent scheme/origin changes through redirects and bound stalled requests.
	httpClient := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return fmt.Errorf("repository redirects disabled") }}
	if err := cfg.SetDefaultFetcherHTTPClient(httpClient); err != nil {
		return nil, err
	}
	if err := cfg.SetDefaultFetcherRetry(time.Millisecond, 1); err != nil {
		return nil, err
	}
	u, err := updater.New(cfg)
	if err != nil {
		return nil, err
	}
	if pin == nil {
		f, err := os.OpenFile(pinPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil, err
		}
		_, werr := f.WriteString(rootSHA256)
		cerr := f.Close()
		if werr != nil {
			return nil, werr
		}
		if cerr != nil {
			return nil, cerr
		}
	}
	if err := u.Refresh(); err != nil {
		return nil, fmt.Errorf("TUF refresh: %w", err)
	}
	return &Repository{u, cache}, nil
}

func (r *Repository) target(name string, limit int64) ([]byte, error) {
	if !nameRE.MatchString(name) {
		return nil, fmt.Errorf("invalid target name")
	}
	info, err := r.client.GetTargetInfo(name)
	if err != nil {
		return nil, err
	}
	if info.Length < 1 || info.Length > limit {
		return nil, fmt.Errorf("target %s exceeds size bound", name)
	}
	// Upstream TUF persists targets even when this application later rejects
	// their release authorization. Never leave those bytes at a predictable
	// artifact-name path. This private temporary directory is not an installation.
	dir, err := os.MkdirTemp(r.quarantine, "quarantine-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	_, data, err := r.client.DownloadTarget(info, filepath.Join(dir, "unapproved-target"), "")
	return data, err
}

// FetchRelease returns a complete verified byte set or nothing. Nothing is
// executed, unpacked, or placed in a program search path. The digest is chosen
// by the operator/governance, not discovered from an untrusted "latest" label.
func (r *Repository) FetchRelease(ctx context.Context, manifestSHA256 string, p Policy, req Request, gov GovernanceVerifier) (Manifest, map[string][]byte, error) {
	b, err := r.fetchRelease(ctx, manifestSHA256, p, req, gov)
	return b.manifest, b.files, err
}

type verifiedRelease struct {
	manifest Manifest
	bytes    []byte
	evidence Evidence
	files    map[string][]byte
}

func (r *Repository) fetchRelease(ctx context.Context, manifestSHA256 string, p Policy, req Request, gov GovernanceVerifier) (verifiedRelease, error) {
	fail := func(err error) (verifiedRelease, error) { return verifiedRelease{}, err }
	if !hashRE.MatchString(manifestSHA256) {
		return fail(fmt.Errorf("invalid selected manifest digest"))
	}
	b, err := r.target(manifestSHA256+".manifest.json", MaxDocument)
	if err != nil {
		return fail(err)
	}
	if Digest(b) != manifestSHA256 {
		return fail(fmt.Errorf("selected manifest was substituted"))
	}
	eb, err := r.target(manifestSHA256+".evidence.json", MaxDocument)
	if err != nil {
		return fail(err)
	}
	e, err := ParseEvidence(eb)
	if err != nil {
		return fail(err)
	}
	m, err := VerifyAuthorization(ctx, b, p, e, req, gov)
	if err != nil {
		return fail(err)
	}
	files := map[string][]byte{}
	for _, a := range m.Artifacts {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		files[a.Name], err = r.target(a.Name, a.Length)
		if err != nil {
			return fail(err)
		}
	}
	if err := VerifyArtifacts(m, files); err != nil {
		return fail(err)
	}
	return verifiedRelease{m, b, e, files}, nil
}
