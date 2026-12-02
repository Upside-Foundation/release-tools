// Package kmsprovider is used only by the separate credentialed device binary.
// The worker and protected gate do not load this package or AWS credentials.
package kmsprovider

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"time"

	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

var keyPattern = regexp.MustCompile(`^arn:aws:kms:([a-z]{2}-[a-z]+-[0-9]):[0-9]{12}:key/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type Client struct {
	api         *kms.Client
	key         string
	credentials aws.CredentialsProvider
}

type boundedHTTP struct {
	client aws.HTTPClient
	host   string
}

func (b boundedHTTP) Do(r *http.Request) (*http.Response, error) {
	if r.Method != "POST" || r.URL.Scheme != "https" || r.URL.Host != b.host || r.URL.Path != "/" || r.URL.RawQuery != "" || r.URL.User != nil {
		return nil, fmt.Errorf("KMS destination changed")
	}
	res, err := b.client.Do(r)
	if err != nil {
		return nil, err
	}
	if res == nil || res.Body == nil {
		return nil, fmt.Errorf("empty KMS HTTP response")
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 16385))
	res.Body.Close()
	if err != nil || len(raw) > 16384 {
		return nil, fmt.Errorf("KMS response exceeds transport bound")
	}
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

func ValidateKey(region, key string) error {
	match := keyPattern.FindStringSubmatch(key)
	if len(match) != 2 || match[1] != region {
		return fmt.Errorf("one fixed commercial-region key ARN required; aliases and multi-region keys refused")
	}
	return nil
}

func New(region, key string, credentials aws.CredentialsProvider) (*Client, error) {
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 16 << 10, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1}
	httpClient := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("KMS redirects refused") }}
	return newClient(region, key, credentials, httpClient)
}

func newClient(region, key string, credentials aws.CredentialsProvider, httpClient aws.HTTPClient) (*Client, error) {
	if err := ValidateKey(region, key); err != nil {
		return nil, err
	}
	if credentials == nil || httpClient == nil {
		return nil, fmt.Errorf("explicit temporary credentials and bounded transport required")
	}
	host := "kms." + region + ".amazonaws.com"
	api := kms.New(kms.Options{Region: region, Credentials: credentials, HTTPClient: boundedHTTP{httpClient, host}, Retryer: aws.NopRetryer{}, BaseEndpoint: aws.String("https://" + host)})
	return &Client{api: api, key: key, credentials: credentials}, nil
}

// Ready is a local-only credential check used before the device reserves an
// intent. SessionFile never accesses network, environment or subprocesses.
func (c *Client) Ready(ctx context.Context) error {
	v, err := c.credentials.Retrieve(ctx)
	if err != nil || !v.CanExpire || v.SessionToken == "" || !v.Expires.After(time.Now().Add(time.Minute)) {
		return fmt.Errorf("temporary provider session is unavailable; renew the session before signing")
	}
	return nil
}

func (c *Client) SignDigest(ctx context.Context, digest []byte) (sub.ProviderSignature, error) {
	if len(digest) != 32 {
		return sub.ProviderSignature{}, fmt.Errorf("exact 32-byte Keccak digest required")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := c.api.Sign(ctx, &kms.SignInput{KeyId: aws.String(c.key), Message: append([]byte(nil), digest...), MessageType: types.MessageTypeDigest, SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha256})
	// Do not put provider responses, authorization headers or credentials in logs.
	// The durable device treats ANY API error as uncertain and never auto-retries.
	if err != nil {
		return sub.ProviderSignature{}, fmt.Errorf("KMS signing request failed; retain intent and resolve outcome")
	}
	if out == nil || aws.ToString(out.KeyId) != c.key || out.SigningAlgorithm != types.SigningAlgorithmSpecEcdsaSha256 || len(out.Signature) < 8 || len(out.Signature) > 72 {
		return sub.ProviderSignature{}, fmt.Errorf("KMS response identity, algorithm or size mismatch")
	}
	return sub.ProviderSignature{Schema: "upside-provider-signature/1", KeyID: c.key, Algorithm: sub.ProviderSignatureAlgorithm, SignatureDER: append([]byte(nil), out.Signature...)}, nil
}
