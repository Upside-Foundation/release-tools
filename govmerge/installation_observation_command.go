package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	obs "github.com/Upside-Foundation/release-tools/govmerge/installationstatus"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"io"
	"strconv"
	"strings"
)

func cmdInstallationObserve(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("installation-observe", flag.ContinueOnError)
	config := f.String("config", "", "independently enrolled local installation observer configuration")
	pin := f.String("config-sha256", "", "independently enrolled configuration fingerprint")
	var process candidateList
	f.Var(&process, "process", "component=local-pid; repeat")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return fmt.Errorf("no positional arguments")
	}
	pids := map[string]int{}
	for _, v := range process {
		parts := strings.SplitN(v, "=", 2)
		if len(parts) != 2 {
			return fmt.Errorf("process requires component=pid")
		}
		pid, e := strconv.Atoi(parts[1])
		if e != nil || pid < 1 || pids[parts[0]] != 0 {
			return fmt.Errorf("invalid or duplicate process")
		}
		pids[parts[0]] = pid
	}
	b, e := cf.Read(*config, rv.MaxDocument)
	if e != nil {
		return e
	}
	r, e := obs.Observe(ctx, b, *pin, pids)
	if e != nil {
		return e
	}
	if e = json.NewEncoder(out).Encode(r); e != nil {
		return e
	}
	if r.Problem != "" {
		return fmt.Errorf("installation observation blocked: %s", r.Problem)
	}
	return nil
}
