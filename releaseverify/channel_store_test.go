package releaseverify

import (
	"context"
	"path/filepath"
	"testing"
)

func TestRegistryRequiredStoreCannotSkipLiveChecks(t *testing.T) {
	for _, channel := range []string{"dev", "testnet"} {
		t.Run(channel, func(t *testing.T) {
			f := installationFixture(t)
			f.m.Channel, f.req.Channel = channel, channel
			f.resign(t)
			r := newTUF(t, f)
			raw, _ := bootstrapFixture(t, f, r)
			var b Bootstrap
			if err := decodeCanonical(raw, &b); err != nil {
				t.Fatal(err)
			}
			b.RegistryRequired = true
			b.StandaloneDev, b.Deployment = false, "localnet"
			raw = canonical(t, b)
			path := filepath.Join(t.TempDir(), "registry-client")
			if err := InitializeStore(path, raw, r.rootBytes, Digest(raw)); err != nil {
				t.Fatal(err)
			}
			s, err := OpenStore(path, Digest(raw))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := updateFixture(t, s, f, r, nil); err == nil {
				t.Fatal("missing current registry adapter accepted")
			}
			g := storeGovernance(t, s, f)
			if err := updateFixture(t, s, f, r, g); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Install(context.Background(), installRequest(t)); err == nil {
				t.Fatal("installation skipped live registry check")
			}
		})
	}
}
