package releaseverify

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExplicitEnrollmentModes(t *testing.T) {
	f := installationFixture(t)
	r := newTUF(t, f)
	raw, _ := bootstrapFixture(t, f, r)
	var initial Bootstrap
	if err := decodeCanonical(raw, &initial); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"explicit-dev", "ambiguous-dev", "standalone-testnet", "unmanaged-testnet", "managed-testnet", "standalone-main", "main", "legacy", "missing-deployment", "wrong-deployment", "excess-proof-age"} {
		t.Run(mode, func(t *testing.T) {
			b := initial
			b.Channel, b.StandaloneDev, b.RegistryRequired, b.Deployment = "dev", true, false, ""
			switch mode {
			case "ambiguous-dev":
				b.StandaloneDev = false
			case "standalone-testnet":
				b.Channel = "testnet"
			case "unmanaged-testnet":
				b.Channel, b.StandaloneDev, b.Deployment = "testnet", false, "localnet"
			case "managed-testnet":
				b.Channel, b.StandaloneDev, b.RegistryRequired, b.Deployment = "testnet", false, true, "localnet"
			case "standalone-main":
				b.Channel = "main"
			case "main":
				b.Channel, b.StandaloneDev, b.Deployment = "main", false, "localnet"
			case "legacy":
				b.Schema, b.StandaloneDev = LegacyBootstrapSchema, false
			case "missing-deployment":
				b.StandaloneDev, b.RegistryRequired = false, true
			case "wrong-deployment":
				b.StandaloneDev, b.RegistryRequired, b.Deployment = false, true, "mainnet"
			case "excess-proof-age":
				b.StandaloneDev, b.RegistryRequired, b.Deployment, b.MaxProofAgeSeconds = false, true, "localnet", MaxLiveProofAgeSeconds+1
			}
			data := canonical(t, b)
			_, err := VerifyBootstrap(data, r.rootBytes, Digest(data), time.Now().UTC())
			want := mode == "explicit-dev" || mode == "managed-testnet" || mode == "main"
			if (err == nil) != want {
				t.Fatal("wrong enrollment result", err)
			}
			path := filepath.Join(t.TempDir(), "store")
			err = InitializeStore(path, data, r.rootBytes, Digest(data))
			if (err == nil) != want {
				t.Fatal("wrong initialize result", err)
			}
			if !want {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("invalid enrollment created state", err)
				}
			}
		})
	}
}

func TestLegacyStoreCanBeReadButCannotAuthorize(t *testing.T) {
	f := installationFixture(t)
	r := newTUF(t, f)
	s, path, _ := newStoreFixture(t, f, r)
	b := s.bootstrap
	b.Schema, b.StandaloneDev, b.RegistryRequired, b.Deployment = LegacyBootstrapSchema, false, false, ""
	state := s.state
	state.Bootstrap = canonical(t, b)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	data := canonical(t, state)
	if err := os.WriteFile(filepath.Join(path, "state.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	legacy, err := OpenStore(path, Digest(state.Bootstrap))
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	if _, err := legacy.Status(); err != nil {
		t.Fatal(err)
	}
	if err := updateFixture(t, legacy, f, r, nil); err == nil || !strings.Contains(err.Error(), "legacy enrollment") {
		t.Fatal(err)
	}
	if _, err := legacy.Install(context.Background(), installRequest(t)); err == nil || !strings.Contains(err.Error(), "legacy enrollment") {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(path, "state.json")); err != nil || string(got) != string(data) {
		t.Fatal("read-only legacy state changed", err)
	}
}

func TestUngatedTestnetCannotSkipRegistryInLibrary(t *testing.T) {
	f := newFixture(t)
	f.m.Channel, f.req.Channel = "testnet", "testnet"
	f.p.TestnetGovernance = false
	f.resign(t)
	if _, err := VerifyAuthorization(context.Background(), canonical(t, f.m), f.p, f.e, f.req, nil); err == nil {
		t.Fatal("ungated testnet skipped registry verification")
	}
}
