package kmsprovider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

const fixtureARN = "arn:aws:kms:us-west-2:111122223333:key/01234567-89ab-cdef-0123-456789abcdef"

type httpFunc func(*http.Request) (*http.Response, error)

func (f httpFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }
func fixtureCredentials() aws.CredentialsProvider {
	return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: "EXAMPLEACCESSKEY00000", SecretAccessKey: "example-only-no-real-credentials", SessionToken: "example-only-session-token", CanExpire: true, Expires: time.Now().Add(time.Hour)}, nil
	})
}
func response(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": []string{"application/x-amz-json-1.1"}}, Body: io.NopCloser(strings.NewReader(body))}
}
func TestKMSExactRequest(t *testing.T) {
	digest := bytes.Repeat([]byte{42}, 32)
	calls := 0
	c, e := newClient("us-west-2", fixtureARN, fixtureCredentials(), httpFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != "https://kms.us-west-2.amazonaws.com/" || r.Method != "POST" || r.Header.Get("X-Amz-Target") != "TrentService.Sign" || !strings.Contains(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") || r.Header.Get("X-Amz-Security-Token") == "" {
			t.Fatal("unexpected signed HTTP request")
		}
		var body struct {
			KeyID       string `json:"KeyId"`
			Message     []byte `json:"Message"`
			MessageType string `json:"MessageType"`
			Algorithm   string `json:"SigningAlgorithm"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if e := dec.Decode(&body); e != nil {
			t.Fatal(e)
		}
		if body.KeyID != fixtureARN || !bytes.Equal(body.Message, digest) || body.MessageType != "DIGEST" || body.Algorithm != "ECDSA_SHA_256" {
			t.Fatal("request changed")
		}
		return response(200, fmt.Sprintf(`{"KeyId":%q,"SigningAlgorithm":"ECDSA_SHA_256","Signature":%q}`, fixtureARN, base64.StdEncoding.EncodeToString([]byte{48, 6, 2, 1, 1, 2, 1, 1}))), nil
	}))
	if e != nil {
		t.Fatal(e)
	}
	out, e := c.SignDigest(context.Background(), digest)
	if e != nil || out.KeyID != fixtureARN || calls != 1 {
		t.Fatal(e, calls)
	}
}
func TestKMSRejectsResponseAndNeverRetries(t *testing.T) {
	for _, mode := range []string{"outage", "lost-reply", "redirect", "wrong-key", "wrong-algorithm", "oversized", "invalid-json", "short-signature"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			c, e := newClient("us-west-2", fixtureARN, fixtureCredentials(), httpFunc(func(*http.Request) (*http.Response, error) {
				calls++
				key, alg := fixtureARN, "ECDSA_SHA_256"
				sig := []byte{48, 6, 2, 1, 1, 2, 1, 1}
				switch mode {
				case "outage":
					return response(503, `{"__type":"KMSInternalException","message":"temporary"}`), nil
				case "lost-reply":
					return nil, fmt.Errorf("simulated connection loss")
				case "redirect":
					v := response(307, "")
					v.Header.Set("Location", "http://169.254.169.254/")
					return v, nil
				case "wrong-key":
					key = strings.Replace(key, "01234567", "11234567", 1)
				case "wrong-algorithm":
					alg = "ECDSA_SHA_384"
				case "oversized":
					return response(200, strings.Repeat(" ", 16385)), nil
				case "invalid-json":
					return response(200, "no"), nil
				case "short-signature":
					sig = []byte{1}
				}
				return response(200, fmt.Sprintf(`{"KeyId":%q,"SigningAlgorithm":%q,"Signature":%q}`, key, alg, base64.StdEncoding.EncodeToString(sig))), nil
			}))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = c.SignDigest(context.Background(), make([]byte, 32)); e == nil {
				t.Fatal("invalid response accepted")
			}
			if calls != 1 {
				t.Fatal("API retry", calls)
			}
		})
	}
}
func TestKMSRejectsEnrollmentAndDigest(t *testing.T) {
	for _, key := range []string{"alias/test", strings.Replace(fixtureARN, ":key/", ":alias/", 1), strings.Replace(fixtureARN, "us-west-2", "us-east-1", 1), strings.Replace(fixtureARN, "01234567-89ab-cdef-0123-456789abcdef", "mrk-0123456789abcdef", 1)} {
		if _, e := New("us-west-2", key, fixtureCredentials()); e == nil {
			t.Fatal("accepted changed key")
		}
	}
	calls := 0
	c, e := newClient("us-west-2", fixtureARN, fixtureCredentials(), httpFunc(func(*http.Request) (*http.Response, error) { calls++; return nil, fmt.Errorf("unexpected") }))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = c.SignDigest(context.Background(), make([]byte, 31)); e == nil || calls != 0 {
		t.Fatal("invalid digest reached provider")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = c.SignDigest(ctx, make([]byte, 32)); e == nil || calls != 0 {
		t.Fatal("canceled call reached provider")
	}
}
func TestKMSSessionFile(t *testing.T) {
	now := time.Date(2026, 11, 30, 17, 0, 0, 0, time.UTC)
	for _, mode := range []string{"valid", "expired", "too-long", "not-temporary", "unknown-field", "world-readable", "symlink", "oversized", "missing"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "session.json")
			v := session{"EXAMPLEACCESSKEY00000", "example-only-no-real-credentials", "example-only-session-token", now.Add(time.Hour)}
			switch mode {
			case "expired":
				v.Expiration = now
			case "too-long":
				v.Expiration = now.Add(25 * time.Hour)
			case "not-temporary":
				v.SessionToken = ""
			}
			b, _ := json.Marshal(v)
			if mode == "unknown-field" {
				b = append(b[:len(b)-1], []byte(`,"command":"do-not-run"}`)...)
			}
			if mode == "oversized" {
				b = bytes.Repeat([]byte("x"), 16385)
			}
			if mode != "missing" {
				if e := os.WriteFile(path, b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "world-readable" {
				os.Chmod(path, 0644)
			}
			if mode == "symlink" {
				target := path
				path = filepath.Join(dir, "link")
				os.Symlink(target, path)
			}
			out, e := (SessionFile{Path: path, now: func() time.Time { return now }}).Retrieve(context.Background())
			if mode == "valid" {
				if e != nil || !out.CanExpire {
					t.Fatal(e)
				}
			} else if e == nil || out.SecretAccessKey != "" {
				t.Fatal("unsafe credential source accepted")
			}
		})
	}
}
