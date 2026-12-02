package kmsprovider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"golang.org/x/crypto/sha3"
)

// Replay actual localnet transaction bytes through the real AWS SDK request
// serializer/signer and durable device using an in-process HTTP fake. No socket,
// live AWS credentials or provider key is used.
func TestKMSCapturedSubmission(t *testing.T) {
	dir := os.Getenv("UPSIDE_KMS_CAPTURE")
	if dir == "" {
		t.Skip("set public localnet capture directory")
	}
	read := func(name string) []byte {
		t.Helper()
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	profile := read("profile.json")
	for _, action := range []string{"component-release", "software-upgrade"} {
		for _, lost := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/lost=%v", action, lost), func(t *testing.T) {
				packet := read(action + "-device-request.json")
				want := read(action + "-signed.bin")
				var req sub.DeviceRequest
				var responseBody sub.ProviderSignature
				if e := json.Unmarshal(packet, &req); e != nil {
					t.Fatal(e)
				}
				if e := json.Unmarshal(read(action+"-provider-response.json"), &responseBody); e != nil {
					t.Fatal(e)
				}
				responseBody.KeyID = fixtureARN
				publicResponse, e := rv.Canonical(responseBody)
				if e != nil {
					t.Fatal(e)
				}
				h := sha3.NewLegacyKeccak256()
				h.Write(req.Signing.SignDoc)
				digest := h.Sum(nil)
				calls := 0
				client, e := newClient("us-west-2", fixtureARN, fixtureCredentials(), httpFunc(func(r *http.Request) (*http.Response, error) {
					calls++
					var request struct {
						Message []byte `json:"Message"`
					}
					if e := json.NewDecoder(r.Body).Decode(&request); e != nil {
						t.Fatal(e)
					}
					if !bytes.Equal(request.Message, digest) {
						t.Fatal("wrong captured digest", hex.EncodeToString(request.Message))
					}
					if lost {
						return nil, fmt.Errorf("response deliberately lost after signing")
					}
					return response(200, fmt.Sprintf(`{"KeyId":%q,"SigningAlgorithm":"ECDSA_SHA_256","Signature":%q}`, fixtureARN, base64.StdEncoding.EncodeToString(responseBody.SignatureDER))), nil
				}))
				if e != nil {
					t.Fatal(e)
				}
				parent := t.TempDir()
				os.Chmod(parent, 0700)
				path := filepath.Join(parent, "device")
				if e = sub.InitializeProvider(path, profile, rv.Digest(profile), fixtureARN); e != nil {
					t.Fatal(e)
				}
				d, e := sub.OpenProvider(path, profile, rv.Digest(profile), fixtureARN)
				if e != nil {
					t.Fatal(e)
				}
				raw, e := d.SignPacket(context.Background(), packet, rv.Digest(packet), client)
				if lost {
					if !errors.Is(e, sub.ErrProviderOutcomeUnknown) || len(raw) != 0 {
						t.Fatal(e)
					}
				} else if e != nil || !bytes.Equal(raw, want) {
					t.Fatal("different signed transaction", e)
				}
				d.Close()
				d, e = sub.OpenProvider(path, profile, rv.Digest(profile), fixtureARN)
				if e != nil {
					t.Fatal(e)
				}
				defer d.Close()
				if lost {
					if _, e = d.SignPacket(context.Background(), packet, rv.Digest(packet), client); !errors.Is(e, sub.ErrProviderOutcomeUnknown) {
						t.Fatal(e)
					}
					if _, e = d.ImportResponse(packet, rv.Digest(packet), publicResponse); e != nil {
						t.Fatal(e)
					}
				}
				raw, e = d.SignPacket(context.Background(), packet, rv.Digest(packet), client)
				if e != nil || !bytes.Equal(raw, want) || calls != 1 {
					t.Fatal("replay signed again or changed bytes", e, calls)
				}
			})
		}
	}
}

func TestKMSProviderCommandRecovery(t *testing.T) {
	dir, binary := os.Getenv("UPSIDE_KMS_CAPTURE"), os.Getenv("UPSIDE_PROVIDER_BINARY")
	if dir == "" || binary == "" {
		t.Skip("set public capture and Linux provider binary")
	}
	read := func(name string) []byte {
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	profile := read("profile.json")
	packet := read("component-release-device-request.json")
	want := read("component-release-signed.bin")
	parent := t.TempDir()
	os.Chmod(parent, 0700)
	state := filepath.Join(parent, "state")
	boxPath := filepath.Join(parent, "device")
	os.Mkdir(boxPath, 0700)
	base := []string{"--state", state, "--profile", filepath.Join(dir, "profile.json"), "--profile-sha256", rv.Digest(profile), "--key-arn", fixtureARN, "--region", "us-west-2"}
	invoke := func(op string, extra ...string) []byte {
		t.Helper()
		args := append([]string{op}, base...)
		args = append(args, extra...)
		c := exec.Command(binary, args...)
		c.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + parent}
		b, e := c.CombinedOutput()
		if e != nil {
			t.Fatal(e, string(b))
		}
		return b
	}
	invoke("init")
	calls := 0
	client, e := newClient("us-west-2", fixtureARN, fixtureCredentials(), httpFunc(func(*http.Request) (*http.Response, error) { calls++; return nil, fmt.Errorf("lost reply") }))
	if e != nil {
		t.Fatal(e)
	}
	d, e := sub.OpenProvider(state, profile, rv.Digest(profile), fixtureARN)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = d.SignPacket(context.Background(), packet, rv.Digest(packet), client); !errors.Is(e, sub.ErrProviderOutcomeUnknown) {
		t.Fatal(e)
	}
	d.Close()
	var r sub.ProviderSignature
	if e = json.Unmarshal(read("component-release-provider-response.json"), &r); e != nil {
		t.Fatal(e)
	}
	r.KeyID = fixtureARN
	b, e := rv.Canonical(r)
	if e != nil {
		t.Fatal(e)
	}
	responsePath := filepath.Join(parent, "response.json")
	if e = os.WriteFile(responsePath, b, 0600); e != nil {
		t.Fatal(e)
	}
	common := []string{"--packet", filepath.Join(dir, "component-release-device-request.json"), "--packet-sha256", rv.Digest(packet), "--device", boxPath}
	recovered := invoke("recover-response", append(common, "--response", responsePath)...)
	replayed := invoke("sign", append(common, "--session-file", filepath.Join(parent, "intentionally-absent-session.json"))...)
	if !bytes.Equal(recovered, replayed) || calls != 1 {
		t.Fatal("command replay did not reuse response")
	}
	var req sub.DeviceRequest
	json.Unmarshal(packet, &req)
	got, e := os.ReadFile(filepath.Join(boxPath, req.Signing.RequestSHA256+".txraw"))
	if e != nil || !bytes.Equal(got, want) {
		t.Fatal("command published different bytes", e)
	}
	t.Log("offline response recovery and retry with absent credentials published identical captured TxRaw")
}
