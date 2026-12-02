package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func candidateTestRead(t *testing.T, path string) []byte {
	t.Helper()
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func candidateTestWrite(t *testing.T, path string, b []byte) {
	t.Helper()
	if e := os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
}
func candidateTestDecode[T any](t *testing.T, b []byte) T {
	t.Helper()
	var v T
	if e := json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	return v
}
func candidateTestFixture(t *testing.T, action string) (string, sub.Request, rv.Manifest, rv.Admission, time.Time) {
	t.Helper()
	root, e := filepath.Abs(filepath.Join("testdata", "candidate", action))
	if e != nil {
		t.Fatal(e)
	}
	r := candidateTestDecode[sub.Request](t, candidateTestRead(t, filepath.Join(root, "request.json")))
	m := candidateTestDecode[rv.Manifest](t, r.Manifest)
	a := candidateTestDecode[rv.Admission](t, r.Admission)
	at, e := time.Parse(time.RFC3339, a.Body.NotBefore)
	if e != nil {
		t.Fatal(e)
	}
	return root, r, m, a, at.Add(30 * time.Second)
}
func candidateTestArgs(t *testing.T, root, output, summary string, r sub.Request, m rv.Manifest, a rv.Admission) []string {
	t.Helper()
	p := candidateTestRead(t, filepath.Join(root, "profile.json"))
	args := []string{"--profile", filepath.Join(root, "profile.json"), "--profile-sha256", rv.Digest(p), "--out", output, "--readiness", filepath.Join(root, "readiness.json"), "--summary-file", summary, "--action", m.Action, "--sequence", strconv.FormatUint(m.Sequence, 10), "--previous", m.Previous, "--expires", m.Expires, "--not-before", a.Body.NotBefore, "--account-sequence", strconv.FormatUint(r.AccountSequence, 10), "--gas", strconv.FormatUint(r.Gas, 10), "--fee", r.Fee, "--deposit", r.Deposit, "--timeout-height", strconv.FormatUint(r.TimeoutHeight, 10)}
	for _, id := range m.Authors {
		args = append(args, "--author", id)
	}
	for _, s := range m.Sources {
		args = append(args, "--source", s.Component+"="+s.Commit)
	}
	for _, in := range m.Inputs {
		args = append(args, "--input", in.Name+"="+filepath.Join(root, in.Name))
	}
	for _, art := range m.Artifacts {
		args = append(args, "--artifact", art.Component+":"+art.Platform+":"+art.Name+"="+filepath.Join(root, art.Name))
	}
	if m.Action == "software-upgrade" {
		u := a.Body.Proposal.Upgrade
		args = append(args, "--upgrade-name", u.Name, "--upgrade-height", strconv.FormatInt(u.Height, 10), "--upgrade-authority", u.Authority)
	}
	return args
}
func TestCandidateCommandsFullOperatorPath(t *testing.T) {
	for _, action := range []string{"component-release", "software-upgrade"} {
		t.Run(action, func(t *testing.T) {
			root, r, m, a, now := candidateTestFixture(t, action)
			tmp := t.TempDir()
			dir := filepath.Join(tmp, "candidate")
			summary := filepath.Join(tmp, "summary.txt")
			candidateTestWrite(t, summary, []byte(a.Body.Proposal.Summary))
			args := candidateTestArgs(t, root, dir, summary, r, m, a)
			var output bytes.Buffer
			if e := cmdCandidate("candidate-prepare", args, &output, now); e != nil {
				t.Fatal(e)
			}
			prepared := candidateTestRead(t, filepath.Join(dir, "candidate.json"))
			pin := rv.Digest(prepared)
			base := []string{"--profile", filepath.Join(root, "profile.json"), "--profile-sha256", rv.Digest(candidateTestRead(t, filepath.Join(root, "profile.json"))), "--candidate", dir, "--candidate-sha256", pin}
			output.Reset()
			if e := cmdCandidate("candidate-review", append(append([]string{}, base...), "--json"), &output, now); e != nil {
				t.Fatal(e)
			}
			review := candidateTestDecode[sub.CandidateReview](t, output.Bytes())
			if review.ReadyForSubmission || len(review.Blockers) != 3 {
				t.Fatal("unsigned candidate was ready")
			}
			if e := cmdCandidate("candidate-prepare", args, &output, now); e == nil {
				t.Fatal("existing candidate overwritten")
			}
			if !bytes.Equal(candidateTestRead(t, filepath.Join(dir, "candidate.json")), prepared) {
				t.Fatal("failed repeat changed candidate")
			}
			evidence := candidateTestDecode[rv.Evidence](t, r.Evidence)
			withApprovals := append([]string{}, base...)
			for _, group := range []struct {
				role string
				sigs []rv.Signature
			}{{"maintainer", evidence.Maintainers}, {"builder", evidence.Builders}} {
				for _, sig := range group.sigs {
					receipt := filepath.Join(tmp, sig.Identity+".json")
					sigPath := filepath.Join(tmp, sig.Identity+".hex")
					candidateTestWrite(t, sigPath, []byte(sig.Value+"\n"))
					receiptArgs := append(append([]string{}, base...), "--role", group.role, "--identity", sig.Identity, "--signature-file", sigPath, "--out", receipt)
					if group.role == "maintainer" {
						for _, ad := range a.Signatures {
							if ad.Identity == sig.Identity {
								path := filepath.Join(tmp, sig.Identity+"-admission.hex")
								candidateTestWrite(t, path, []byte(ad.Value))
								receiptArgs = append(receiptArgs, "--signature-file", path)
							}
						}
					}
					// Public deterministic fixture identity, never a funded/production key.
					n, _ := strconv.Atoi(strings.Split(sig.Identity, "-")[1])
					seed := bytes.Repeat([]byte{byte(n)}, 32)
					if group.role == "builder" {
						seed[0] += 10
					}
					msg := []byte(sub.CandidateReviewDomain + group.role + "\x00" + pin)
					reviewSig := hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), msg))
					reviewPath := filepath.Join(tmp, sig.Identity+"-review.hex")
					candidateTestWrite(t, reviewPath, []byte(reviewSig))
					receiptArgs = append(receiptArgs, "--signature-file", reviewPath)
					output.Reset()
					if e := cmdCandidate("candidate-receipt", receiptArgs, &output, now); e != nil {
						t.Fatal(e)
					}
					withApprovals = append(withApprovals, "--approval", receipt)
				}
			}
			output.Reset()
			if e := cmdCandidate("candidate-review", withApprovals, &output, now); e != nil {
				t.Fatal(e)
			}
			if !strings.Contains(output.String(), "Local approvals complete") || !strings.Contains(output.String(), "nothing has been submitted") {
				t.Fatal("review scope unclear", output.String())
			}
			requestPath := filepath.Join(tmp, "request.json")
			if e := cmdCandidate("candidate-assemble", append(append([]string{}, withApprovals...), "--out", requestPath), &output, now); e != nil {
				t.Fatal(e)
			}
			if !bytes.Equal(candidateTestRead(t, requestPath), candidateTestRead(t, filepath.Join(root, "request.json"))) {
				t.Fatal("command assembled different approved request")
			}
			if e := cmdCandidate("candidate-assemble", append(append([]string{}, withApprovals...), "--out", requestPath), &output, now); e == nil {
				t.Fatal("request overwritten")
			}
			if e := cmdCandidate("candidate-assemble", append(append([]string{}, base...), "--out", filepath.Join(tmp, "unsigned.json")), &output, now); e == nil {
				t.Fatal("unsigned request emitted")
			}
			if _, e := os.Stat(filepath.Join(tmp, "unsigned.json")); !os.IsNotExist(e) {
				t.Fatal("partial unauthorized output exists")
			}
			if e := cmdCandidate("candidate-assemble", append(append([]string{}, withApprovals...), "--out", filepath.Join(dir, "request.json")), &output, now); e == nil {
				t.Fatal("frozen candidate modified")
			}
			// Changing only the proposal invalidates old portable responses, while
			// comparison still works without treating the old candidate as current.
			next := filepath.Join(tmp, "changed")
			changedArgs := append([]string{}, args...)
			for i := range changedArgs {
				if changedArgs[i] == dir {
					changedArgs[i] = next
				}
			}
			candidateTestWrite(t, summary, []byte(a.Body.Proposal.Summary+" changed"))
			if e := cmdCandidate("candidate-prepare", changedArgs, &output, now); e != nil {
				t.Fatal(e)
			}
			changedBase := append([]string{}, base...)
			for i := range changedBase {
				if changedBase[i] == dir {
					changedBase[i] = next
				}
				if changedBase[i] == pin {
					changedBase[i] = rv.Digest(candidateTestRead(t, filepath.Join(next, "candidate.json")))
				}
			}
			output.Reset()
			if e := cmdCandidate("candidate-review", append(append([]string{}, changedBase...), "--compare-to", filepath.Join(dir, "candidate.json"), "--compare-sha256", pin), &output, now); e != nil {
				t.Fatal(e)
			}
			if !strings.Contains(output.String(), "Proposal consent changed") || !strings.Contains(output.String(), "prior portable approval responses cannot be reused") {
				t.Fatal("approval invalidation not visible")
			}
			if e := cmdCandidate("candidate-review", append(changedBase, "--approval", filepath.Join(tmp, "maintainer-1.json")), &output, now); e == nil {
				t.Fatal("stale approval imported")
			}
		})
	}
}
func TestCandidateCommandsRejectChangedFilesAndIgnoredFlags(t *testing.T) {
	root, r, m, a, now := candidateTestFixture(t, "component-release")
	for _, attack := range []string{"extra-artifact", "changed-artifact", "symlink-artifact", "wrong-pin", "expired", "ignored-flag", "incomplete-comparison"} {
		t.Run(attack, func(t *testing.T) {
			tmp := t.TempDir()
			dir := filepath.Join(tmp, "candidate")
			summary := filepath.Join(tmp, "summary.txt")
			candidateTestWrite(t, summary, []byte(a.Body.Proposal.Summary))
			var out bytes.Buffer
			if e := cmdCandidate("candidate-prepare", candidateTestArgs(t, root, dir, summary, r, m, a), &out, now); e != nil {
				t.Fatal(e)
			}
			pin := rv.Digest(candidateTestRead(t, filepath.Join(dir, "candidate.json")))
			args := []string{"--profile", filepath.Join(root, "profile.json"), "--profile-sha256", rv.Digest(candidateTestRead(t, filepath.Join(root, "profile.json"))), "--candidate", dir, "--candidate-sha256", pin}
			at := now
			switch attack {
			case "extra-artifact":
				candidateTestWrite(t, filepath.Join(dir, "artifacts", "extra"), []byte("bad"))
			case "changed-artifact":
				candidateTestWrite(t, filepath.Join(dir, "artifacts", m.Artifacts[0].Name), []byte("changed"))
			case "symlink-artifact":
				path := filepath.Join(dir, "artifacts", m.Artifacts[0].Name)
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(filepath.Join(root, m.Artifacts[0].Name), path); e != nil {
					t.Fatal(e)
				}
			case "wrong-pin":
				args[len(args)-1] = strings.Repeat("0", 64)
			case "expired":
				at = now.Add(2 * time.Hour)
			case "ignored-flag":
				args = append(args, "--expedited")
			case "incomplete-comparison":
				args = append(args, "--compare-to", filepath.Join(dir, "candidate.json"))
			}
			if e := cmdCandidate("candidate-review", args, &out, at); e == nil {
				t.Fatal("unsafe review accepted")
			}
		})
	}
}
