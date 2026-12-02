package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
)

// Metrics are observations, never signing authority. The directory contains
// only public gauges and is separately readable by node_exporter. The service
// holds its outbox lock before opening this writer, so there is one writer.
type submissionMetrics struct {
	root *os.Root
	role string
	step func(string) error // filesystem fault injection in tests
}

func openSubmissionMetrics(dir, role string, isolatedPaths ...string) (*submissionMetrics, error) {
	if role != "worker" && role != "signer" {
		return nil, fmt.Errorf("invalid metrics role")
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, fmt.Errorf("absolute canonical metrics directory required")
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return nil, fmt.Errorf("metrics directory must exist without symlink aliases")
	}
	for _, path := range isolatedPaths {
		if path == "" {
			continue
		}
		path, err = filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		if resolved, e := filepath.EvalSymlinks(path); e == nil {
			path = resolved
		}
		if path == dir || strings.HasPrefix(path, dir+string(os.PathSeparator)) || strings.HasPrefix(dir, path+string(os.PathSeparator)) {
			return nil, fmt.Errorf("metrics must be separate from service inputs and private state")
		}
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	info, err := r.Stat(".")
	if err != nil {
		r.Close()
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm()&0027 != 0 || !ok || st.Uid != uint32(os.Geteuid()) {
		r.Close()
		return nil, fmt.Errorf("metrics directory must be owned by the service, with no group write or other access")
	}
	return &submissionMetrics{root: r, role: role}, nil
}

func (m *submissionMetrics) Close() error { return m.root.Close() }

func submissionMetricsText(p sub.Progress, at time.Time, failed bool) ([]byte, error) {
	if p.Role != "worker" && p.Role != "signer" || at.Unix() <= 0 {
		return nil, fmt.Errorf("invalid monitoring observation")
	}
	switch p.Phase {
	case "starting", "idle", "prepared", "signed", "broadcast", "handoff", "awaiting-signature", "awaiting-device", "awaiting-receipt", "confirmed", "failed", "expired", "sealed", "recovery-required":
	default:
		return nil, fmt.Errorf("invalid monitoring phase")
	}
	active, stepError, terminalFailure := 1, 0, 0
	if (p.Phase == "confirmed" || p.Phase == "failed" || p.Phase == "expired") && !failed {
		active = 0
	}
	if failed {
		stepError = 1
	}
	if p.Phase == "failed" {
		terminalFailure = 1
	}
	var b strings.Builder
	gauge := func(name, help, value string) {
		fmt.Fprintf(&b, "# HELP upside_submission_%s %s\n# TYPE upside_submission_%s gauge\nupside_submission_%s{role=%q} %s\n", name, help, name, name, p.Role, value)
	}
	gauge("last_step_timestamp_seconds", "Time of the last completed service observation, or startup.", fmt.Sprint(at.Unix()))
	gauge("active", "One while the selected job requires service work.", fmt.Sprint(active))
	gauge("step_error", "One when the latest step returned an error; not proof of transaction failure.", fmt.Sprint(stepError))
	gauge("terminal_failure", "One after authenticated committed transaction failure.", fmt.Sprint(terminalFailure))
	gauge("attempts", "Durably recorded broadcast attempts, or signer handoff count.", fmt.Sprint(p.Attempts))
	gauge("execution_code", "Authenticated transaction execution code, zero before a receipt.", fmt.Sprint(p.ExecutionCode))
	fmt.Fprintf(&b, "# HELP upside_submission_phase Current bounded service phase.\n# TYPE upside_submission_phase gauge\nupside_submission_phase{role=%q,phase=%q} 1\n", p.Role, p.Phase)
	return []byte(b.String()), nil
}

func (m *submissionMetrics) Write(p sub.Progress, at time.Time, failed bool) error {
	if p.Role != m.role {
		return fmt.Errorf("metrics role changed")
	}
	b, err := submissionMetricsText(p, at, failed)
	if err != nil {
		return err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	name := "submission-" + m.role + ".prom"
	tmp := ".submission-" + hex.EncodeToString(nonce[:])
	f, err := m.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer m.root.Remove(tmp)
	if _, err = f.Write(b); err == nil {
		// Explicitly allow the monitoring group, independent of service umask.
		err = f.Chmod(0640)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if m.step != nil {
		if err = m.step("before-rename"); err != nil {
			return err
		}
	}
	// Rename replaces a symlink itself, never writes through it. Private state
	// is excluded above; only this fixed public metric filename is replaced.
	if err = m.root.Rename(tmp, name); err != nil {
		return err
	}
	if m.step != nil {
		if err = m.step("after-rename"); err != nil {
			return err
		}
	}
	d, err := m.root.Open(".")
	if err != nil {
		return err
	}
	err = d.Sync()
	if e := d.Close(); err == nil {
		err = e
	}
	return err
}
