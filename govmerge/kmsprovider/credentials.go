package kmsprovider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// SessionFile reads a separately provisioned short-lived session. It does not
// consult environment credentials, home configuration, metadata, subprocesses
// or the AWS default credential chain. Only the device process may read it.
type SessionFile struct {
	Path string
	now  func() time.Time
}
type session struct {
	AccessKeyID     string    `json:"AccessKeyId"`
	SecretAccessKey string    `json:"SecretAccessKey"`
	SessionToken    string    `json:"SessionToken"`
	Expiration      time.Time `json:"Expiration"`
}

func (s SessionFile) Retrieve(ctx context.Context) (aws.Credentials, error) {
	fail := func() (aws.Credentials, error) {
		return aws.Credentials{}, fmt.Errorf("private, unexpired temporary session file required")
	}
	if err := ctx.Err(); err != nil {
		return aws.Credentials{}, err
	}
	if !filepath.IsAbs(s.Path) || filepath.Clean(s.Path) != s.Path {
		return fail()
	}
	root, err := os.OpenRoot(filepath.Dir(s.Path))
	if err != nil {
		return fail()
	}
	defer root.Close()
	info, err := root.Lstat(filepath.Base(s.Path))
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() < 1 || info.Size() > 16384 {
		return fail()
	}
	f, err := root.Open(filepath.Base(s.Path))
	if err != nil {
		return fail()
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return fail()
	}
	data, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(data) > 16384 {
		return fail()
	}
	var v session
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if dec.Decode(&v) != nil {
		return fail()
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return fail()
	}
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	if len(v.AccessKeyID) < 16 || len(v.AccessKeyID) > 128 || len(v.SecretAccessKey) < 20 || len(v.SecretAccessKey) > 256 || len(v.SessionToken) < 16 || len(v.SessionToken) > 8192 || !v.Expiration.After(now.Add(time.Minute)) || v.Expiration.After(now.Add(24*time.Hour)) {
		return fail()
	}
	return aws.Credentials{AccessKeyID: v.AccessKeyID, SecretAccessKey: v.SecretAccessKey, SessionToken: v.SessionToken, CanExpire: true, Expires: v.Expiration, Source: "explicit-temporary-session-file"}, nil
}
