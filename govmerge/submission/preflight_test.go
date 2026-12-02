package submission

import (
	"bytes"
	"strings"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func TestPreflightLocalScopeAndBlockers(t *testing.T) {
	for _, mode := range []string{"ready", "missing-artifact", "changed-artifact", "quorum", "readiness", "expired", "spend", "wrong-request", "wrong-profile", "multiple"} {
		t.Run(mode, func(t *testing.T) {
			f := newOutboxFixture(t)
			raw := f.rawRequest
			profilePin := rv.Digest(f.rawProfile)
			now := f.now
			switch mode {
			case "missing-artifact", "multiple":
				f.files = map[string][]byte{}
			case "changed-artifact":
				f.files["upside-linux-arm64"] = []byte("changed")
			case "expired":
				now = now.Add(2 * time.Hour)
			case "wrong-profile":
				profilePin = rv.Digest([]byte("other"))
			}
			switch mode {
			case "quorum", "multiple":
				r := f.request
				e := fixtureDecode[rv.Evidence](t, r.Evidence)
				e.Maintainers = e.Maintainers[:1]
				r.Evidence = canonical(t, e)
				raw = canonical(t, r)
			case "readiness":
				r := f.request
				r.Readiness = []byte("{}")
				raw = canonical(t, r)
			case "spend":
				r := f.request
				r.Fee = "999999999"
				raw = canonical(t, r)
			}
			pin := rv.Digest(raw)
			if mode == "wrong-request" {
				pin = rv.Digest([]byte("other"))
			}
			before := bytes.Clone(raw)
			report := Preflight(f.rawProfile, profilePin, raw, pin, f.files, now)
			if report.Scope != "local-candidate-only" || report.LocalChecksPassed != (mode == "ready") || report.Next == "" || !bytes.Equal(before, raw) {
				t.Fatal(report)
			}
			if mode != "ready" && len(report.Blockers) == 0 {
				t.Fatal("blocked without explanation")
			}
			if mode == "multiple" && len(report.Blockers) < 2 {
				t.Fatal("hid independent blockers")
			}
			if mode == "ready" && !strings.Contains(report.Next, "authenticate current policy") {
				t.Fatal("preflight claimed chain authority")
			}
		})
	}
}
