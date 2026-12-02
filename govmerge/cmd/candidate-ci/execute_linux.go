//go:build linux

package main

import (
	"bytes"
	"context"
	"fmt"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const maxCheckOutput = 1 << 20

type boundedLog struct {
	mu       sync.Mutex
	b        bytes.Buffer
	overflow bool
	cancel   context.CancelFunc
}

func (w *boundedLog) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	room := maxCheckOutput - w.b.Len()
	if n > room {
		w.b.Write(p[:room])
		w.overflow = true
		w.cancel()
		return n, nil
	}
	w.b.Write(p)
	return n, nil
}
func executeCheck(parent context.Context, r sub.CIRecipe, program []byte, snapshot string) ([]byte, int, error) {
	scratch, e := os.MkdirTemp("", "upside-ci-")
	if e != nil {
		return nil, -1, e
	}
	defer os.RemoveAll(scratch)
	path := filepath.Join(scratch, "check")
	if e = os.WriteFile(path, program, 0500); e != nil {
		return nil, -1, e
	}
	if e = os.Mkdir(filepath.Join(scratch, "home"), 0700); e != nil {
		return nil, -1, e
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(r.TimeoutSeconds)*time.Second)
	defer cancel()
	log := &boundedLog{cancel: cancel}
	cmd := exec.CommandContext(ctx, path, r.Arguments...)
	cmd.Dir = snapshot
	// No ambient credentials/environment. The pinned check may explicitly select
	// VM-owned toolchains/caches. This is not a substitute for VM containment.
	cmd.Env = []string{"PATH=/usr/local/go/bin:/usr/bin:/bin", "HOME=" + filepath.Join(scratch, "home"), "TMPDIR=" + scratch, "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOWORK=off", "UPSIDE_CI_SNAPSHOT=" + snapshot}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = time.Second
	cmd.Stdout = log
	cmd.Stderr = log
	if e = cmd.Start(); e != nil {
		return nil, -1, e
	}
	e = cmd.Wait()
	// Also stop descendants that closed their pipes and outlived the parent.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	code := cmd.ProcessState.ExitCode()
	log.mu.Lock()
	defer log.mu.Unlock()
	if log.overflow {
		e = fmt.Errorf("check output exceeds bound")
	}
	if ctx.Err() != nil {
		e = fmt.Errorf("check interrupted: %w", ctx.Err())
	}
	return bytes.Clone(log.b.Bytes()), code, e
}
