package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	"github.com/prometheus/common/expfmt"
)

func TestSubmissionMetricsTransitions(t *testing.T) {
	for _, tc := range []struct {
		phase           string
		err             bool
		active, failure float64
	}{
		{"starting", false, 1, 0}, {"awaiting-device", false, 1, 0},
		{"awaiting-signature", false, 1, 0}, {"awaiting-receipt", true, 1, 0},
		{"confirmed", false, 0, 0}, {"failed", false, 0, 1},
		{"expired", false, 0, 0},
		{"sealed", true, 1, 0}, {"recovery-required", true, 1, 0},
		{"confirmed", true, 1, 0},
	} {
		t.Run(tc.phase+"/"+map[bool]string{true: "error", false: "ok"}[tc.err], func(t *testing.T) {
			p := sub.Progress{Role: "worker", Phase: tc.phase, RequestSHA256: "DO-NOT-EXPORT", TxSHA256: "ALSO-PRIVATE-TO-LOG", ProposalID: 999, Attempts: 2}
			b, err := submissionMetricsText(p, time.Unix(1234, 0), tc.err)
			if err != nil {
				t.Fatal(err)
			}
			var parser expfmt.TextParser
			m, err := parser.TextToMetricFamilies(strings.NewReader(string(b)))
			if err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]float64{"active": tc.active, "terminal_failure": tc.failure, "last_step_timestamp_seconds": 1234, "attempts": 2} {
				if got := m["upside_submission_"+name].Metric[0].GetGauge().GetValue(); got != want {
					t.Fatalf("%s: got %v want %v", name, got, want)
				}
			}
			if strings.Contains(string(b), p.RequestSHA256) || strings.Contains(string(b), p.TxSHA256) || strings.Contains(string(b), "999") {
				t.Fatal("high-cardinality identifiers leaked to metrics")
			}
		})
	}
	for _, p := range []sub.Progress{{Role: "intruder", Phase: "idle"}, {Role: "worker", Phase: "arbitrary\"label"}} {
		if _, err := submissionMetricsText(p, time.Unix(1234, 0), false); err == nil {
			t.Fatal("accepted unbounded label")
		}
	}
}

func TestSubmissionMetricsAtomicFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	m, err := openSubmissionMetrics(dir, "signer")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	p := sub.Progress{Role: "signer", Phase: "awaiting-device"}
	if err = m.Write(p, time.Unix(1234, 0), false); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "submission-signer.prom")
	before, _ := os.ReadFile(name)
	for _, point := range []string{"before-rename", "after-rename"} {
		m.step = func(got string) error {
			if got == point {
				return errors.New("injected disk failure")
			}
			return nil
		}
		p.Phase = "confirmed"
		if err = m.Write(p, time.Unix(2345, 0), false); err == nil {
			t.Fatal("failure hidden")
		}
		got, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		want := before
		if point == "after-rename" {
			want, _ = submissionMetricsText(p, time.Unix(2345, 0), false)
		}
		if string(got) != string(want) {
			t.Fatal("partially published metrics")
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) != 1 {
			t.Fatal("temporary file leaked after handled failure")
		}
	}
	info, _ := os.Stat(name)
	if info.Mode().Perm() != 0640 {
		t.Fatal("incorrect monitoring file permissions")
	}
	if err = m.Write(sub.Progress{Role: "worker", Phase: "idle"}, time.Unix(2345, 0), false); err == nil {
		t.Fatal("role substitution accepted")
	}
}

func TestSubmissionMetricsRejectsUnsafePaths(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "metrics")
	if err := os.Mkdir(dir, 0750); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ dir, other string }{
		{alias, ""}, {"relative", ""}, {dir, dir}, {dir, base},
		{dir, filepath.Join(dir, "outbox")}, {dir, alias},
	} {
		if m, err := openSubmissionMetrics(tc.dir, "worker", tc.other); err == nil {
			m.Close()
			t.Fatalf("accepted unsafe paths: %+v", tc)
		}
	}
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	if m, err := openSubmissionMetrics(dir, "worker"); err == nil {
		m.Close()
		t.Fatal("accepted group-writable metrics")
	}
}

func TestSubmissionMetricsDoesNotFollowDestinationSymlink(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "metrics")
	os.Mkdir(dir, 0700)
	victim := filepath.Join(base, "private-state")
	os.WriteFile(victim, []byte("preserve"), 0600)
	os.Symlink(victim, filepath.Join(dir, "submission-worker.prom"))
	m, err := openSubmissionMetrics(dir, "worker", victim)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if err = m.Write(sub.Progress{Role: "worker", Phase: "idle"}, time.Unix(1234, 0), false); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(victim)
	if string(b) != "preserve" {
		t.Fatal("wrote through destination symlink")
	}
}
