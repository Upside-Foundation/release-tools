package governance

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	cmted "github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	ct "github.com/cometbft/cometbft/proto/tendermint/types"
	cv "github.com/cometbft/cometbft/proto/tendermint/version"
	rpc "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// Current-time synthetic anchor/root, with a real validator signature. No vote,
// payload or live network is fabricated here; command authorization is tested
// separately against the disposable localnet's actual proposals and artifacts.
func clientFixture(t *testing.T) (ClientProfile, ClientEnrollment) {
	t.Helper()
	_, b, _, _ := fixture(t)
	b.Schema, b.Deployment, b.RegistryRequired = rv.BootstrapSchema, "localnet", true
	now := time.Now().UTC().Add(-time.Second)
	key := cmted.GenPrivKey()
	set := types.NewValidatorSet([]*types.Validator{types.NewValidator(key.PubKey(), 10)})
	h := &types.Header{Version: cv.Consensus{Block: version.BlockProtocol}, ChainID: b.Policy.ChainID, Height: 10, Time: now, ValidatorsHash: set.Hash(), NextValidatorsHash: set.Hash(), AppHash: bytes.Repeat([]byte{1}, 32), ProposerAddress: set.Validators[0].Address}
	id := types.BlockID{Hash: h.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{2}, 32)}}
	v := &types.Vote{ValidatorAddress: key.PubKey().Address(), ValidatorIndex: 0, Height: h.Height, Round: 0, Timestamp: now, Type: ct.PrecommitType, BlockID: id}
	var err error
	v.Signature, err = key.Sign(types.VoteSignBytes(h.ChainID, v.ToProto()))
	if err != nil {
		t.Fatal(err)
	}
	commit, err := cmtjson.Marshal(rpc.ResultCommit{SignedHeader: types.SignedHeader{Header: h, Commit: &types.Commit{Height: h.Height, Round: 0, BlockID: id, Signatures: []types.CommitSig{v.CommitSig()}}}, CanonicalCommit: true})
	if err != nil {
		t.Fatal(err)
	}
	validators, err := cmtjson.Marshal(rpc.ResultValidators{BlockHeight: h.Height, Validators: set.Validators, Count: 1, Total: 1})
	if err != nil {
		t.Fatal(err)
	}
	root := metadata.Root(time.Now().UTC().Add(time.Hour).Truncate(time.Second))
	root.Signed.ConsistentSnapshot = true
	var signers []signature.Signer
	for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
		n := 1
		if role == "root" || role == "targets" {
			n = 2
		}
		root.Signed.Roles[role].Threshold = n
		for i := 0; i < n; i++ {
			_, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			public, err := metadata.KeyFromPublicKey(private.Public())
			if err != nil {
				t.Fatal(err)
			}
			if err := root.Signed.AddKey(public, role); err != nil {
				t.Fatal(err)
			}
			if role == "root" {
				signer, err := signature.LoadSigner(private, crypto.Hash(0))
				if err != nil {
					t.Fatal(err)
				}
				signers = append(signers, signer)
			}
		}
	}
	for _, signer := range signers {
		if _, err := root.Sign(signer); err != nil {
			t.Fatal(err)
		}
	}
	rawRoot, err := root.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	b.Checkpoint = rv.Checkpoint{Height: h.Height, Hash: hex.EncodeToString(h.Hash()), Time: now.Format(time.RFC3339Nano)}
	b.RootSHA256 = rv.Digest(rawRoot)
	rawBootstrap := canonical(t, b)
	sources := SourceSet{Schema: SourcesSchema, ChainID: b.Policy.ChainID, Primary: Endpoint{"primary", "operator-a", "https://primary.example.invalid"}, Witnesses: []Endpoint{{"witness", "operator-b", "https://witness.example.invalid"}}}
	m := MonitorConfig{Schema: MonitorSchema, InstanceID: rv.Digest([]byte(t.Name())), StoreBootstrapSHA256: rv.Digest(rawBootstrap), Policy: b.Policy, Channel: b.Channel, Sources: sources}
	rawMonitor := canonical(t, m)
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	p := ClientProfile{Schema: ClientProfileSchema, StateDirectory: filepath.Join(parent, "client"), Deployment: "localnet", ChainID: b.Policy.ChainID, Channel: b.Channel, Platform: "linux-arm64", BootstrapSHA256: rv.Digest(rawBootstrap), MonitorSHA256: rv.Digest(rawMonitor), MetadataURL: "https://updates.example.invalid/metadata", TargetsURL: "https://updates.example.invalid/targets"}
	e := ClientEnrollment{Schema: ClientEnrollmentSchema, Bootstrap: rawBootstrap, Root: rawRoot, Anchor: cp.Block{Commit: commit, Validators: validators}, Monitor: rawMonitor}
	return p, e
}

func TestClientEnrollmentAndStatusDoNotAuthorizeARelease(t *testing.T) {
	p, e := clientFixture(t)
	raw := canonical(t, p)
	pin := rv.Digest(raw)
	if err := EnrollClient(context.Background(), raw, pin, canonical(t, e)); err != nil {
		t.Fatal(err)
	}
	c, err := OpenClient(raw, pin)
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.Status()
	if err != nil || s.ProfileSHA256 != pin || s.Store.Sequence != 0 || s.Store.ManifestSHA256 != "genesis" || s.Monitor.Sequence != 0 || s.Monitor.Quarantined {
		t.Fatalf("unexpected enrolled state: %+v %v", s, err)
	}
	if second, err := OpenClient(raw, pin); err == nil {
		second.Close()
		t.Fatal("concurrent client acquired store")
	}
	if err := EnrollClient(context.Background(), raw, pin, canonical(t, e)); err == nil {
		t.Fatal("existing client overwritten")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c, err = OpenClient(raw, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	after, err := c.Status()
	if err != nil || after != s {
		t.Fatal("reopen lost enrolled identity", err)
	}
	for _, name := range []string{"store", "monitor", "installations"} {
		info, err := os.Lstat(filepath.Join(p.StateDirectory, name))
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			t.Fatal("unsafe client directory", name, err)
		}
	}
}

func TestClientProfileAndEnrollmentRejectSubstitutionBeforeWriting(t *testing.T) {
	for _, mode := range []string{"profile-pin", "noncanonical", "unknown-field", "relative-path", "path-traversal", "dev", "deployment", "platform", "http-repository", "url-credentials", "bootstrap-pin", "monitor-pin", "policy", "channel", "anchor", "root", "sources-http", "canceled-context"} {
		t.Run(mode, func(t *testing.T) {
			p, e := clientFixture(t)
			original := p.StateDirectory
			switch mode {
			case "relative-path":
				p.StateDirectory = "relative/client"
			case "path-traversal":
				p.StateDirectory = filepath.Dir(original) + "/parent/../client"
			case "dev":
				p.Channel = "dev"
			case "deployment":
				p.Deployment = "../bad"
			case "platform":
				p.Platform = "source"
			case "http-repository":
				p.MetadataURL = "http://127.0.0.1:1/metadata"
			case "url-credentials":
				p.MetadataURL = "https://secret@updates.example.invalid/metadata"
			case "bootstrap-pin":
				p.BootstrapSHA256 = strings.Repeat("0", 64)
			case "monitor-pin":
				p.MonitorSHA256 = strings.Repeat("0", 64)
			case "policy":
				m := decode[MonitorConfig](t, e.Monitor)
				m.Policy.Components[0].Repository = "other/repository"
				e.Monitor = canonical(t, m)
				p.MonitorSHA256 = rv.Digest(e.Monitor)
			case "channel":
				p.Channel = "testnet"
			case "anchor":
				e.Anchor.Commit = []byte(`{}`)
			case "root":
				e.Root = []byte(`{}`)
			case "sources-http":
				m := decode[MonitorConfig](t, e.Monitor)
				m.Sources.Primary.URL = "http://127.0.0.1:1"
				e.Monitor = canonical(t, m)
				p.MonitorSHA256 = rv.Digest(e.Monitor)
			}
			raw := canonical(t, p)
			if mode == "noncanonical" {
				raw = append(raw, ' ')
			}
			if mode == "unknown-field" {
				raw = append([]byte(`{"unrecognized":true,`), raw[1:]...)
			}
			pin := rv.Digest(raw)
			if mode == "profile-pin" {
				pin = strings.Repeat("0", 64)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled-context" {
				cancel()
			}
			if err := EnrollClient(ctx, raw, pin, canonical(t, e)); err == nil {
				t.Fatal("unsafe enrollment accepted")
			}
			if _, err := os.Lstat(original); !os.IsNotExist(err) {
				t.Fatal("invalid enrollment wrote state", err)
			}
		})
	}
}

func TestClientRefusesMissingChangedAndPartialState(t *testing.T) {
	for _, mode := range []string{"missing", "marker", "marker-symlink", "marker-permissions", "store", "monitor", "profile", "directory-symlink"} {
		t.Run(mode, func(t *testing.T) {
			p, e := clientFixture(t)
			raw := canonical(t, p)
			pin := rv.Digest(raw)
			if mode != "missing" {
				if err := EnrollClient(context.Background(), raw, pin, canonical(t, e)); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "marker":
				if err := os.Remove(filepath.Join(p.StateDirectory, "enrolled")); err != nil {
					t.Fatal(err)
				}
			case "marker-symlink":
				src := filepath.Join(p.StateDirectory, "enrolled")
				if err := os.Rename(src, src+"-saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(src+"-saved", src); err != nil {
					t.Fatal(err)
				}
			case "marker-permissions":
				if err := os.Chmod(filepath.Join(p.StateDirectory, "enrolled"), 0644); err != nil {
					t.Fatal(err)
				}
			case "store", "monitor":
				src := filepath.Join(p.StateDirectory, mode)
				if err := os.Rename(src, src+"-saved"); err != nil {
					t.Fatal(err)
				}
			case "profile":
				p.MetadataURL = "https://different.example.invalid/metadata"
				raw = canonical(t, p)
				pin = rv.Digest(raw)
			case "directory-symlink":
				if err := os.Rename(p.StateDirectory, p.StateDirectory+"-saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(p.StateDirectory+"-saved", p.StateDirectory); err != nil {
					t.Fatal(err)
				}
			}
			if c, err := OpenClient(raw, pin); err == nil {
				c.Close()
				t.Fatal("missing or replaced state accepted")
			}
			if mode != "missing" {
				if err := EnrollClient(context.Background(), raw, pin, canonical(t, e)); err == nil {
					t.Fatal("partial state reset")
				}
			}
		})
	}
}

func TestClientRejectsUnselectedCandidateAndUnsafeNames(t *testing.T) {
	p, e := clientFixture(t)
	raw := canonical(t, p)
	pin := rv.Digest(raw)
	if err := EnrollClient(context.Background(), raw, pin, canonical(t, e)); err != nil {
		t.Fatal(err)
	}
	c, err := OpenClient(raw, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	v := ClientCandidate{Schema: ClientCandidateSchema, Manifest: readTest(t, "manifest.json"), Admission: readTest(t, "admission.json"), ProposalID: 1}
	candidate := canonical(t, v)
	for _, tc := range []struct{ name, pin, want string }{{"../escape", rv.Digest(candidate), "invalid installation name"}, {".hidden", rv.Digest(candidate), "invalid installation name"}, {"candidate", strings.Repeat("0", 64), "candidate fingerprint mismatch"}, {"candidate", rv.Digest(candidate), "candidate is not the selected release"}} {
		if _, err := c.Install(context.Background(), candidate, tc.pin, tc.name); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("want %q, got %v", tc.want, err)
		}
	}
	s, err := c.Status()
	if err != nil || s.Monitor.Sequence != 0 || s.Store.Sequence != 0 {
		t.Fatal("invalid request modified authorization state", err)
	}
	entries, err := os.ReadDir(filepath.Join(p.StateDirectory, "installations"))
	if err != nil || len(entries) != 0 {
		t.Fatal("invalid candidate wrote installation", err)
	}
}
