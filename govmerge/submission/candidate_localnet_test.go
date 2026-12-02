package submission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// The real command path uses public deterministic fixture identities. It never
// creates production signing material; all artifacts remain non-executable data.
func rehearseCandidateCommands(t *testing.T, ctx context.Context, relay, out, action, profileFile string, profile, request []byte, artifactDir string) string {
	t.Helper()
	r := fixtureDecode[Request](t, request)
	m := fixtureDecode[rv.Manifest](t, r.Manifest)
	a := fixtureDecode[rv.Admission](t, r.Admission)
	inputs := filepath.Join(out, action+"-candidate-inputs")
	if e := os.Mkdir(inputs, 0700); e != nil {
		t.Fatal(e)
	}
	save := func(path string, b []byte) {
		t.Helper()
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	save(filepath.Join(inputs, "readiness.json"), r.Readiness)
	save(filepath.Join(inputs, "summary.txt"), []byte(a.Body.Proposal.Summary))
	dir := filepath.Join(out, action+"-candidate")
	args := []string{"--profile", profileFile, "--profile-sha256", rv.Digest(profile), "--out", dir, "--readiness", filepath.Join(inputs, "readiness.json"), "--summary-file", filepath.Join(inputs, "summary.txt"), "--action", m.Action, "--sequence", strconv.FormatUint(m.Sequence, 10), "--previous", m.Previous, "--expires", m.Expires, "--not-before", a.Body.NotBefore, "--account-sequence", strconv.FormatUint(r.AccountSequence, 10), "--gas", strconv.FormatUint(r.Gas, 10), "--fee", r.Fee, "--deposit", r.Deposit, "--timeout-height", strconv.FormatUint(r.TimeoutHeight, 10)}
	for _, id := range m.Authors {
		args = append(args, "--author", id)
	}
	for _, s := range m.Sources {
		args = append(args, "--source", s.Component+"="+s.Commit)
	}
	for _, in := range m.Inputs {
		b := []byte("test inputs")
		if rv.Digest(b) != in.SHA256 {
			t.Fatal("unknown localnet fixture input")
		}
		path := filepath.Join(inputs, in.Name)
		save(path, b)
		args = append(args, "--input", in.Name+"="+path)
	}
	for _, art := range m.Artifacts {
		args = append(args, "--artifact", art.Component+":"+art.Platform+":"+art.Name+"="+filepath.Join(artifactDir, art.Name))
	}
	if a.Body.Proposal.Expedited {
		args = append(args, "--expedited")
	}
	if action == "software-upgrade" {
		u := a.Body.Proposal.Upgrade
		args = append(args, "--upgrade-name", u.Name, "--upgrade-height", strconv.FormatInt(u.Height, 10), "--upgrade-authority", u.Authority)
	}
	run := func(op string, args []string) ([]byte, error) {
		t.Helper()
		cmd := exec.CommandContext(ctx, relay, append([]string{op}, args...)...)
		return cmd.CombinedOutput()
	}
	require := func(op string, args []string) []byte {
		t.Helper()
		b, e := run(op, args)
		if e != nil {
			t.Fatalf("%s: %v %s", op, e, b)
		}
		return b
	}
	save(filepath.Join(out, action+"-candidate-prepare.txt"), require("candidate-prepare", args))
	raw, e := os.ReadFile(filepath.Join(dir, "candidate.json"))
	if e != nil {
		t.Fatal(e)
	}
	pin := rv.Digest(raw)
	save(filepath.Join(out, action+"-candidate.json"), raw)
	base := []string{"--profile", profileFile, "--profile-sha256", rv.Digest(profile), "--candidate", dir, "--candidate-sha256", pin}
	unsigned := require("candidate-review", append(append([]string{}, base...), "--json"))
	save(filepath.Join(out, action+"-candidate-unsigned-review.json"), unsigned)
	blocked, e := run("candidate-assemble", append(append([]string{}, base...), "--out", filepath.Join(inputs, "must-not-exist.json")))
	if e == nil {
		t.Fatal("unsigned command assembled")
	}
	save(filepath.Join(out, action+"-candidate-unsigned-rejection.txt"), blocked)
	if _, e = os.Stat(filepath.Join(inputs, "must-not-exist.json")); !os.IsNotExist(e) {
		t.Fatal("unsigned output exists")
	}
	review := fixtureDecode[CandidateReview](t, unsigned)
	approved := append([]string{}, base...)
	for _, req := range review.Signing {
		for i := 1; i <= 2; i++ {
			id := req.Role + "-" + strconv.Itoa(i)
			seed := bytes.Repeat([]byte{byte(i)}, 32)
			if req.Role == "builder" {
				seed[0] += 10
			}
			key := ed25519.NewKeyFromSeed(seed)
			responsePath := filepath.Join(out, action+"-candidate-"+id+".json")
			receiptArgs := append(append([]string{}, base...), "--role", req.Role, "--identity", id, "--out", responsePath)
			for n, msg := range req.Messages {
				b, e := hex.DecodeString(msg.MessageHex)
				if e != nil {
					t.Fatal(e)
				}
				path := filepath.Join(inputs, id+"-"+strconv.Itoa(n)+".hex")
				save(path, []byte(hex.EncodeToString(ed25519.Sign(key, b))))
				receiptArgs = append(receiptArgs, "--signature-file", path)
			}
			require("candidate-receipt", receiptArgs)
			approved = append(approved, "--approval", responsePath)
		}
	}
	save(filepath.Join(out, action+"-candidate-approved-review.json"), require("candidate-review", append(append([]string{}, approved...), "--json")))
	save(filepath.Join(out, action+"-candidate-review.txt"), require("candidate-review", approved))
	assembledPath := filepath.Join(out, action+"-candidate-request.json")
	require("candidate-assemble", append(append([]string{}, approved...), "--out", assembledPath))
	assembled, e := os.ReadFile(assembledPath)
	if e != nil || !bytes.Equal(assembled, request) {
		t.Fatal("candidate commands changed approved request", e)
	}
	frozenArtifacts := filepath.Join(dir, "artifacts")
	save(filepath.Join(out, action+"-candidate-preflight.txt"), require("submit-preflight", []string{"--profile", profileFile, "--profile-sha256", rv.Digest(profile), "--request", assembledPath, "--request-sha256", rv.Digest(assembled), "--artifacts", frozenArtifacts}))
	return frozenArtifacts
}
