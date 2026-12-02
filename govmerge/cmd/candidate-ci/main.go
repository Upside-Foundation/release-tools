// candidate-ci executes independently enrolled checks in an externally isolated
// build VM. It has no signing keys, network clients or release authority.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"io"
	"os"
	"path/filepath"
	"time"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if e := run(ctx, os.Args[1:], os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("candidate-ci", flag.ContinueOnError)
	profile := f.String("profile", "", "enrolled profile")
	pp := f.String("profile-sha256", "", "independent profile pin")
	material := f.String("material", "", "canonical material manifest")
	mp := f.String("material-sha256", "", "selected material pin")
	config := f.String("config", "", "independently enrolled CI configuration")
	cp := f.String("config-sha256", "", "independent configuration pin")
	artifacts := f.String("artifacts", "", "exact artifact directory")
	inputs := f.String("inputs", "", "exact build-input directory")
	output := f.String("out", "", "new bundle directory")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return fmt.Errorf("no positional arguments")
	}
	p, e := cf.Read(*profile, sub.MaxDocument)
	if e != nil {
		return e
	}
	m, e := cf.Read(*material, rv.MaxDocument)
	if e != nil {
		return e
	}
	if rv.Digest(m) != *mp {
		return fmt.Errorf("material fingerprint mismatch")
	}
	c, e := cf.Read(*config, rv.MaxDocument)
	if e != nil {
		return e
	}
	var mat sub.CIMaterial
	if e = json.Unmarshal(m, &mat); e != nil {
		return e
	}
	files, e := cf.ReadSet(*artifacts, cf.ArtifactNames(mat.Artifacts))
	if e != nil {
		return e
	}
	names := []string{}
	for _, in := range mat.Inputs {
		names = append(names, in.Name)
	}
	ins, e := cf.ReadSet(*inputs, names)
	if e != nil {
		return e
	}
	mat, cfg, e := sub.ValidateCIInputs(p, *pp, m, c, *cp, files, ins)
	if e != nil {
		return e
	}
	// Pin every recipe before creating output or executing any candidate check.
	programs := make([][]byte, len(cfg.Recipes))
	programBytes := 0
	for i, recipe := range cfg.Recipes {
		programs[i], e = cf.Read(recipe.Program, rv.MaxArtifact)
		if e != nil {
			return e
		}
		if rv.Digest(programs[i]) != recipe.ProgramSHA256 {
			return fmt.Errorf("CI program fingerprint mismatch")
		}
		programBytes += len(programs[i])
		if programBytes > rv.MaxRelease {
			return fmt.Errorf("CI program set exceeds bound")
		}
	}
	root, e := cf.NewDirectory(*output)
	if e != nil {
		return e
	}
	defer root.Close()
	if e = cf.WriteSet(root, "artifacts", files); e != nil {
		return e
	}
	if e = cf.WriteSet(root, "inputs", ins); e != nil {
		return e
	}
	if e = cf.WriteAt(root, "material.json", m); e != nil {
		return e
	}
	if e = cf.WriteAt(root, "config.json", c); e != nil {
		return e
	}
	b := sub.CIBundle{Schema: "upside-ci-bundle/1", Material: mat, Config: cfg, Results: []sub.CIResult{}}
	for i, recipe := range cfg.Recipes {
		if e = ctx.Err(); e != nil {
			return e
		}
		start := time.Now().UTC()
		log, code, e := executeCheck(ctx, recipe, programs[i], *output)
		end := time.Now().UTC()
		if writeErr := cf.WriteAt(root, fmt.Sprintf("check-%02d.log", i), log); writeErr != nil {
			return writeErr
		}
		result := sub.CIResult{Check: recipe.Check, MaterialSHA256: *mp, ConfigSHA256: *cp, StartedAt: start.Format(time.RFC3339Nano), CompletedAt: end.Format(time.RFC3339Nano), ExitCode: code, OutputSHA256: rv.Digest(log)}
		raw, _ := rv.Canonical(result)
		if we := cf.WriteAt(root, fmt.Sprintf("check-%02d.json", i), raw); we != nil {
			return we
		}
		if e != nil {
			return fmt.Errorf("CI check %q failed: %w", recipe.Check.Name, e)
		}
		// Reload snapshots; a check cannot silently replace the reviewed payloads.
		current, err := cf.ReadSet(filepath.Join(*output, "artifacts"), cf.ArtifactNames(mat.Artifacts))
		if err != nil {
			return err
		}
		currentInputs, err := cf.ReadSet(filepath.Join(*output, "inputs"), names)
		if err != nil {
			return err
		}
		if _, _, err = sub.ValidateCIInputs(p, *pp, m, c, *cp, current, currentInputs); err != nil {
			return err
		}
		b.Results = append(b.Results, result)
	}
	raw, e := rv.Canonical(b)
	if e != nil {
		return e
	}
	if _, e = sub.CIPlan(p, *pp, raw, rv.Digest(raw), *cp, files, time.Now().UTC()); e != nil {
		return e
	}
	// Completion marker last; partial/failed runs do not yield a usable bundle.
	if e = cf.WriteAt(root, "bundle.json", raw); e != nil {
		return e
	}
	if e = cf.Sync(root); e != nil {
		return e
	}
	_, e = fmt.Fprintf(out, "CI bundle %s\nDirectory: %s\nUnsigned observations; independent builder approval is still required.\n", rv.Digest(raw), *output)
	return e
}
