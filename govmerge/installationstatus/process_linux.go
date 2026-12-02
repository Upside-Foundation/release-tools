//go:build linux

package installationstatus

import (
	"fmt"
	rs "github.com/Upside-Foundation/release-tools/releasestatus"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"io"
	"os"
	"strconv"
	"strings"
)

func processStart(pid int) (string, error) {
	b, e := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if e != nil {
		return "", e
	}
	end := strings.LastIndex(string(b), ")")
	if end < 0 || len(b) > 65536 {
		return "", fmt.Errorf("invalid process stat")
	}
	parts := strings.Fields(string(b[end+1:]))
	if len(parts) < 20 {
		return "", fmt.Errorf("incomplete process stat")
	}
	if _, e = strconv.ParseUint(parts[19], 10, 64); e != nil {
		return "", e
	}
	return parts[19], nil
}
func observeProcess(pid int, a rs.InstalledArtifact) (Process, error) {
	p := Process{Component: a.Component.Name, PID: pid, ArtifactSHA256: a.Component.ArtifactSHA256}
	start, e := processStart(pid)
	if e != nil {
		return p, e
	}
	path := fmt.Sprintf("/proc/%d/exe", pid)
	f, e := os.Open(path)
	if e != nil {
		return p, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() != a.Length {
		return p, fmt.Errorf("running executable length differs")
	}
	b, e := io.ReadAll(io.LimitReader(f, a.Length+1))
	if e != nil || int64(len(b)) != a.Length || rv.Digest(b) != a.Component.ArtifactSHA256 {
		return p, fmt.Errorf("running executable differs from installed component")
	}
	after, e := processStart(pid)
	st2, se := os.Stat(path)
	if e != nil || se != nil || after != start || !os.SameFile(st, st2) {
		return p, fmt.Errorf("process changed while observing")
	}
	p.Start = start
	return p, nil
}
