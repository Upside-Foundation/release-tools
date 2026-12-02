package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

type candidateList []string

func (v *candidateList) String() string { return strings.Join(*v, ", ") }
func (v *candidateList) Set(s string) error {
	if len(*v) >= 64 {
		return fmt.Errorf("at most 64 values per option")
	}
	*v = append(*v, s)
	return nil
}

func candidateReadAt(r *os.Root, n string, l int) ([]byte, error) { return cf.ReadAt(r, n, l) }
func candidateRead(p string, l int) ([]byte, error)               { return cf.Read(p, l) }
func candidateWriteAt(r *os.Root, n string, b []byte) error       { return cf.WriteAt(r, n, b) }
func candidateSync(r *os.Root) error                              { return cf.Sync(r) }
func candidateWriteFile(p string, b []byte) error                 { return cf.WriteFile(p, b) }
func candidateWriteDirectory(path string, raw []byte, files map[string][]byte, review sub.CandidateReview) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("absolute canonical output directory required")
	}
	parent, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer parent.Close()
	if err = parent.Mkdir(filepath.Base(path), 0700); err != nil {
		return fmt.Errorf("output must be new; existing candidates are never overwritten: %w", err)
	}
	root, err := parent.OpenRoot(filepath.Base(path))
	if err != nil {
		return err
	}
	defer root.Close()
	if err = root.Mkdir("artifacts", 0700); err != nil {
		return err
	}
	art, err := root.OpenRoot("artifacts")
	if err != nil {
		return err
	}
	defer art.Close()
	for name, b := range files {
		if err = candidateWriteAt(art, name, b); err != nil {
			return err
		}
	}
	if err = candidateSync(art); err != nil {
		return err
	}
	rawReview, err := rv.Canonical(review)
	if err != nil {
		return err
	}
	if err = candidateWriteAt(root, "review.json", rawReview); err != nil {
		return err
	}
	if err = candidateWriteAt(root, "REVIEW.txt", []byte(candidateText(review))); err != nil {
		return err
	}
	for _, req := range review.Signing {
		b, e := rv.Canonical(req)
		if e != nil {
			return e
		}
		if e = candidateWriteAt(root, req.Role+"-signing.json", b); e != nil {
			return e
		}
	}
	// The canonical candidate is written last. Partial outputs have no usable
	// candidate, and every read still verifies its independent pin and artifacts.
	if err = candidateWriteAt(root, "candidate.json", raw); err != nil {
		return err
	}
	if err = candidateSync(root); err != nil {
		return err
	}
	return candidateSync(parent)
}

func candidateLoad(d, p string) ([]byte, map[string][]byte, error) { return cf.Load(d, p) }

func candidateText(r sub.CandidateReview) string {
	var b strings.Builder
	m := r.Manifest
	a := r.Admission
	t := r.Transaction
	fmt.Fprintf(&b, "Candidate %s\nProfile %s\nScope: local preparation only; no live chain authorization.\n\n%s on %s / %s\nRelease sequence: %d; predecessor: %s\nPolicy: %s\nManifest: %s\nExpires: %s\nAuthors: %s\n", r.CandidateSHA256, r.ProfileSHA256, m.Action, m.ChainID, m.Channel, m.Sequence, m.Previous, m.PolicySHA256, r.ManifestSHA256, m.Expires, strings.Join(m.Authors, ", "))
	if r.AdmissionSHA256 != "" {
		fmt.Fprintf(&b, "Admission: %s\n", r.AdmissionSHA256)
	}
	fmt.Fprintln(&b, "\nSources:")
	for _, s := range m.Sources {
		fmt.Fprintf(&b, "  %s: %s @ %s\n", s.Component, s.Repository, s.Commit)
	}
	fmt.Fprintln(&b, "\nBuild inputs (declared closure; builder verification required):")
	for _, in := range m.Inputs {
		fmt.Fprintf(&b, "  %s  %s\n", in.Name, in.SHA256)
	}
	fmt.Fprintln(&b, "\nArtifacts (bytes verified locally):")
	for _, a := range m.Artifacts {
		fmt.Fprintf(&b, "  %s: %s / %s, %d bytes, %s\n", a.Name, a.Component, a.Platform, a.Length, a.SHA256)
	}
	fmt.Fprintln(&b, "\nReadiness (reported checks; builder attestation required):")
	for _, c := range r.Readiness.Checks {
		fmt.Fprintf(&b, "  %q version %q: passed=%t at %s\n", c.Check.Name, c.Check.Version, c.Passed, c.CompletedAt)
	}
	if r.NotBefore != "" {
		fmt.Fprintf(&b, "\nOfficial prerelease: approval window %s to %s.\nNo proposal submission or wallet transaction. Current registry policy must still be verified before publication and installation.\n", r.NotBefore, m.Expires)
	} else {
		fmt.Fprintf(&b, "\nProposal:\n  Title: %q\n  Summary: %q\n  Metadata: %q\n  Expedited: %t\n  Submitter: %s\n  Consent window: %s to %s\n", a.Proposal.Title, a.Proposal.Summary, a.Proposal.Metadata, a.Proposal.Expedited, a.Submitter, a.NotBefore, a.Expires)
		if m.Action == "software-upgrade" {
			fmt.Fprintf(&b, "  Upgrade: %s at height %d; authority %s\n", a.Proposal.Upgrade.Name, a.Proposal.Upgrade.Height, a.Proposal.Upgrade.Authority)
		} else {
			fmt.Fprintln(&b, "  No software-upgrade message.")
		}
		fmt.Fprintf(&b, "\nTransaction: account sequence %d; timeout height %d\n  Gas %d (limit %d); fee %s %s (limit %s); deposit %s %s (limit %s)\n  Current account, chain height, policy and release sequence still require authenticated service checks.\n", t.AccountSequence, t.TimeoutHeight, t.Gas, r.MaxGas, t.Fee, r.Denom, r.MaxFee, t.Deposit, r.Denom, r.MaxDeposit)
	}
	fmt.Fprintf(&b, "\nAccepted maintainer responses: %s\nAccepted builder responses: %s\n", strings.Join(r.Maintainers, ", "), strings.Join(r.Builders, ", "))
	for _, c := range r.Changes {
		fmt.Fprintf(&b, "Change: %s\n", c)
	}
	if r.ReadyForPublication {
		fmt.Fprintln(&b, "\nLocal approvals complete. Assemble the prerelease package for authenticated publication; nothing has been published or installed.")
	} else if r.ReadyForSubmission {
		fmt.Fprintln(&b, "\nLocal approvals complete. Assemble the request for the submission service; nothing has been submitted. Publication still requires its own governance and artifact verification.")
	} else {
		fmt.Fprintln(&b, "\nApproval blockers:")
		for _, s := range r.Blockers {
			fmt.Fprintf(&b, "  - %s\n", s)
		}
	}
	return b.String()
}

func cmdCandidate(op string, args []string, out io.Writer, now time.Time) error {
	f := flag.NewFlagSet(op, flag.ContinueOnError)
	profile := f.String("profile", "", "independently enrolled submission or prerelease preparation profile")
	profilePin := f.String("profile-sha256", "", "independent profile fingerprint")
	output := f.String("out", "", "new directory for prepare/prerelease assemble; new file for submission assemble/receipt")
	dir := f.String("candidate", "", "prepared candidate directory")
	pin := f.String("candidate-sha256", "", "independently selected candidate fingerprint")
	asJSON := f.Bool("json", false, "machine-readable review")
	var approvals candidateList
	f.Var(&approvals, "approval", "portable response file; repeat for each signer")
	compare := f.String("compare-to", "", "previous candidate.json to compare; informational only")
	comparePin := f.String("compare-sha256", "", "selected previous candidate fingerprint")
	action := f.String("action", "", "component-release or software-upgrade")
	sequence := f.Uint64("sequence", 0, "selected next release sequence; verified again by services")
	previous := f.String("previous", "", "selected predecessor digest or genesis")
	expires := f.String("expires", "", "candidate/admission expiry in UTC seconds")
	notBefore := f.String("not-before", "", "consent start in UTC, after readiness completed")
	readiness := f.String("readiness", "", "canonical completed CI readiness report; never synthesized as passed")
	ciDir := f.String("ci-bundle", "", "completed CI bundle directory; replaces readiness/source/input/artifact flags")
	ciPin := f.String("ci-sha256", "", "selected CI bundle fingerprint")
	ciConfigPin := f.String("ci-config-sha256", "", "independently enrolled CI configuration fingerprint")
	summary := f.String("summary-file", "", "proposal summary text file")
	expedited := f.Bool("expedited", false, "request the existing expedited proposal type")
	upgradeName := f.String("upgrade-name", "", "software-upgrade plan name")
	upgradeHeight := f.Int64("upgrade-height", 0, "software-upgrade activation height")
	authority := f.String("upgrade-authority", "", "independently selected upgrade authority address")
	accountSequence := f.Uint64("account-sequence", 0, "selected wallet sequence; service authenticates it again")
	gas := f.Uint64("gas", 0, "bounded proposal transaction gas")
	fee := f.String("fee", "", "proposal fee in profile denomination")
	deposit := f.String("deposit", "", "proposal deposit in profile denomination")
	timeout := f.Uint64("timeout-height", 0, "transaction timeout height")
	var authors, sources, inputs, artifacts, signatures candidateList
	f.Var(&authors, "author", "author identity; repeat")
	f.Var(&sources, "source", "component=40-character commit; repository comes from enrolled policy")
	f.Var(&inputs, "input", "input-name=/absolute/path; hashes exact supplied bytes")
	f.Var(&artifacts, "artifact", "component:platform:name=/absolute/path; retains exact bytes")
	role := f.String("role", "", "maintainer or builder for receipt")
	identity := f.String("identity", "", "enrolled signer identity for receipt")
	f.Var(&signatures, "signature-file", "external hex signature file in signing-request order; includes review signature")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("no positional arguments")
	}
	// Reject ignored options; a typo or wrong operation must not silently change
	// what the operator believes is being reviewed or assembled.
	allowed := map[string]bool{"profile": true, "profile-sha256": true}
	var permitted []string
	switch op {
	case "candidate-prepare":
		permitted = []string{"ci-bundle", "ci-sha256", "ci-config-sha256", "out", "action", "sequence", "previous", "expires", "not-before", "readiness", "summary-file", "expedited", "upgrade-name", "upgrade-height", "upgrade-authority", "account-sequence", "gas", "fee", "deposit", "timeout-height", "author", "source", "input", "artifact"}
	case "candidate-review":
		permitted = []string{"candidate", "candidate-sha256", "approval", "json", "compare-to", "compare-sha256"}
	case "candidate-assemble":
		permitted = []string{"candidate", "candidate-sha256", "approval", "out"}
	case "candidate-receipt":
		permitted = []string{"candidate", "candidate-sha256", "role", "identity", "signature-file", "out"}
	default:
		return fmt.Errorf("unknown candidate operation")
	}
	for _, s := range permitted {
		allowed[s] = true
	}
	var ignored string
	f.Visit(func(v *flag.Flag) {
		if !allowed[v.Name] {
			ignored = v.Name
		}
	})
	if ignored != "" {
		return fmt.Errorf("--%s is not valid for %s", ignored, op)
	}
	p, err := candidateRead(*profile, sub.MaxDocument)
	if err != nil {
		return err
	}
	prerelease, err := sub.IsPrereleasePreparation(p, *profilePin)
	if err != nil {
		return err
	}
	if prerelease && op == "candidate-prepare" {
		forbidden := map[string]bool{"summary-file": true, "expedited": true, "upgrade-name": true, "upgrade-height": true, "upgrade-authority": true, "account-sequence": true, "gas": true, "fee": true, "deposit": true, "timeout-height": true}
		f.Visit(func(v *flag.Flag) {
			if forbidden[v.Name] {
				ignored = v.Name
			}
		})
		if ignored != "" {
			return fmt.Errorf("--%s is not valid for prerelease preparation", ignored)
		}
	}
	if op == "candidate-prepare" {
		var pub sub.Profile
		if err = json.Unmarshal(p, &pub); err != nil {
			return err
		}
		pol, err := rv.ParsePolicy(pub.Policy)
		if err != nil {
			return err
		}
		plan := sub.CandidatePlan{Action: *action, Sequence: *sequence, Previous: *previous, Expires: *expires, NotBefore: *notBefore, Authors: authors, Expedited: *expedited, Upgrade: rv.UpgradeIntent{Authority: *authority, Name: *upgradeName, Height: *upgradeHeight}, Transaction: sub.CandidateTransaction{AccountSequence: *accountSequence, Gas: *gas, Fee: *fee, Deposit: *deposit, TimeoutHeight: *timeout}}
		if *ciDir == "" {
			if *ciPin != "" || *ciConfigPin != "" {
				return fmt.Errorf("CI options require a bundle")
			}
			plan.Readiness, err = candidateRead(*readiness, rv.MaxDocument)
			if err != nil {
				return err
			}
		} else if *readiness != "" || len(sources) > 0 || len(inputs) > 0 || len(artifacts) > 0 {
			return fmt.Errorf("CI bundle cannot be mixed with readiness/source/input/artifact options")
		}
		if !prerelease {
			s, err := candidateRead(*summary, 4096)
			if err != nil {
				return err
			}
			plan.Summary = string(s)
		}
		for _, arg := range sources {
			name, commit, ok := strings.Cut(arg, "=")
			if !ok {
				return fmt.Errorf("source must be component=commit")
			}
			repo := ""
			for _, c := range pol.Components {
				if c.Component == name {
					repo = c.Repository
				}
			}
			if repo == "" {
				return fmt.Errorf("component %q is outside enrolled policy", name)
			}
			plan.Sources = append(plan.Sources, rv.Source{Component: name, Repository: repo, Commit: commit})
		}
		inputBytes := 0
		for _, arg := range inputs {
			name, path, ok := strings.Cut(arg, "=")
			if !ok {
				return fmt.Errorf("input must be name=path")
			}
			b, e := candidateRead(path, rv.MaxArtifact)
			if e != nil {
				return e
			}
			inputBytes += len(b)
			if inputBytes > rv.MaxRelease {
				return fmt.Errorf("build input set exceeds preparation bound")
			}
			plan.Inputs = append(plan.Inputs, rv.Input{Name: name, SHA256: rv.Digest(b)})
		}
		files := map[string][]byte{}
		total := 0
		for _, arg := range artifacts {
			label, path, ok := strings.Cut(arg, "=")
			parts := strings.Split(label, ":")
			if !ok || len(parts) != 3 {
				return fmt.Errorf("artifact must be component:platform:name=path")
			}
			if _, exists := files[parts[2]]; exists {
				return fmt.Errorf("duplicate artifact name")
			}
			b, e := candidateRead(path, rv.MaxArtifact)
			if e != nil {
				return e
			}
			total += len(b)
			if total > rv.MaxRelease {
				return fmt.Errorf("artifact set exceeds release bound")
			}
			files[parts[2]] = b
			plan.Artifacts = append(plan.Artifacts, rv.Artifact{Name: parts[2], Component: parts[0], Platform: parts[1]})
		}
		if *ciDir != "" {
			bundle, ciFiles, e := cf.LoadCI(*ciDir, *ciPin)
			if e != nil {
				return e
			}
			ciPlan, e := sub.CIPlan(p, *profilePin, bundle, *ciPin, *ciConfigPin, ciFiles, now)
			if e != nil {
				return e
			}
			if ciPlan.Action != plan.Action {
				return fmt.Errorf("candidate action differs from CI material")
			}
			plan.Sources = ciPlan.Sources
			plan.Inputs = ciPlan.Inputs
			plan.Artifacts = ciPlan.Artifacts
			plan.Readiness = ciPlan.Readiness
			files = ciFiles
		}
		raw, err := sub.PrepareCandidate(p, *profilePin, plan, files, now)
		if err != nil {
			return err
		}
		review, err := sub.ReviewPreparedCandidate(p, *profilePin, raw, rv.Digest(raw), files, nil, now)
		if err != nil {
			return err
		}
		if err = candidateWriteDirectory(*output, raw, files, review); err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "Prepared candidate %s\nDirectory: %s\nReview with candidate-review using this fingerprint and your independently enrolled profile. No signatures or submission created.\n", rv.Digest(raw), *output)
		return err
	}
	raw, files, err := candidateLoad(*dir, *pin)
	if err != nil {
		return err
	}
	responses := [][]byte{}
	for _, path := range approvals {
		b, e := candidateRead(path, 16384)
		if e != nil {
			return e
		}
		responses = append(responses, b)
	}
	review, err := sub.ReviewPreparedCandidate(p, *profilePin, raw, *pin, files, responses, now)
	if err != nil {
		return err
	}
	if op == "candidate-review" {
		if (*compare == "") != (*comparePin == "") {
			return fmt.Errorf("comparison requires both path and fingerprint")
		}
		if *compare != "" {
			old, e := candidateRead(*compare, sub.MaxDocument)
			if e != nil {
				return e
			}
			review.Changes, e = sub.CompareCandidates(old, *comparePin, raw, *pin)
			if e != nil {
				return e
			}
		}
		if *asJSON {
			return json.NewEncoder(out).Encode(review)
		}
		_, err = io.WriteString(out, candidateText(review))
		return err
	}
	// Never write an approval/request into the frozen candidate directory.
	base, err := filepath.EvalSymlinks(*dir)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(*output) || filepath.Clean(*output) != *output {
		return fmt.Errorf("absolute new output file required")
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(*output))
	if err != nil {
		return err
	}
	if parent == base || strings.HasPrefix(parent, base+string(filepath.Separator)) {
		return fmt.Errorf("output must be outside the frozen candidate directory")
	}
	var result []byte
	if op == "candidate-receipt" {
		values := []string{}
		for _, path := range signatures {
			b, e := candidateRead(path, 129)
			if e != nil {
				return e
			}
			values = append(values, strings.TrimSuffix(string(b), "\n"))
		}
		result, err = sub.CandidateReceipt(p, *profilePin, raw, *pin, files, *role, *identity, values, now)
	} else {
		result, err = sub.AssembleCandidate(p, *profilePin, raw, *pin, files, responses, now)
	}
	if err != nil {
		return err
	}
	if prerelease && op == "candidate-assemble" {
		documents, e := sub.PrereleaseDocuments(result)
		if e != nil {
			return e
		}
		root, e := cf.NewDirectory(*output)
		if e != nil {
			return e
		}
		defer root.Close()
		if e = cf.WriteSet(root, "artifacts", files); e != nil {
			return e
		}
		for n, b := range documents {
			if n == "package.json" {
				continue
			}
			if e = cf.WriteAt(root, n, b); e != nil {
				return e
			}
		}
		if e = cf.Sync(root); e != nil {
			return e
		}
		if e = cf.WriteAt(root, "package.json", result); e != nil {
			return e
		}
		if e = cf.Sync(root); e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(map[string]string{"operation": op, "package_sha256": rv.Digest(result), "path": *output, "scope": "local-preparation-only; current registry verification required"})
	}
	if err = candidateWriteFile(*output, result); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]string{"operation": op, "sha256": rv.Digest(result), "path": *output, "scope": "local-preparation-only"})
}
