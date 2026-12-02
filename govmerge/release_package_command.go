package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func cmdReleasePackage(args []string, out io.Writer, now time.Time) error {
	f := flag.NewFlagSet("release-package", flag.ContinueOnError)
	profile := f.String("profile", "", "enrolled submission preparation profile")
	profilePin := f.String("profile-sha256", "", "independent profile fingerprint")
	request := f.String("request", "", "exact approved submitted request")
	requestPin := f.String("request-sha256", "", "selected submitted request fingerprint")
	proposal := f.Uint64("proposal-id", 0, "selected proposal ID; not an approval claim")
	artifacts := f.String("artifacts", "", "complete prebuilt candidate artifacts")
	destination := f.String("out", "", "new private candidate package directory")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *proposal == 0 {
		return fmt.Errorf("selected proposal required; no positional arguments")
	}
	p, err := cf.Read(*profile, sub.MaxDocument)
	if err != nil {
		return err
	}
	raw, err := cf.Read(*request, sub.MaxDocument)
	if err != nil {
		return err
	}
	var r sub.Request
	if err = json.Unmarshal(raw, &r); err != nil {
		return err
	}
	m, err := rv.ParseManifest(r.Manifest)
	if err != nil {
		return err
	}
	files, err := cf.ReadSet(*artifacts, cf.ArtifactNames(m.Artifacts))
	if err != nil {
		return err
	}
	pkg, err := sub.PrepareGovernedPackage(p, *profilePin, raw, *requestPin, *proposal, files, now)
	if err != nil {
		return err
	}
	documents, err := sub.MetadataDocuments(pkg)
	if err != nil {
		return err
	}
	root, err := cf.NewDirectory(*destination)
	if err != nil {
		return err
	}
	defer root.Close()
	if err = cf.WriteSet(root, "artifacts", files); err != nil {
		return err
	}
	for name, b := range documents {
		if name != "package.json" {
			if err = cf.WriteAt(root, name, b); err != nil {
				return err
			}
		}
	}
	if err = cf.Sync(root); err != nil {
		return err
	}
	// Completion marker last. Existing/partial output is preserved, never reset.
	if err = cf.WriteAt(root, "package.json", pkg); err != nil {
		return err
	}
	if err = cf.Sync(root); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"scope": "private candidate metadata inputs; official publication still requires live governance verification", "package_sha256": rv.Digest(pkg), "request_sha256": *requestPin, "proposal_id": *proposal})
}
