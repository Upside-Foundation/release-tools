package submission

import (
	"bytes"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

// CI reports are unsigned observations. Only independently enrolled builders
// can attest their origin; neither a successful process nor these hashes do so.
type CIMaterial struct {
	Schema        string        `json:"schema"`
	ProfileSHA256 string        `json:"profile_sha256"`
	Action        string        `json:"action"`
	Sources       []rv.Source   `json:"sources"`
	Inputs        []rv.Input    `json:"inputs"`
	Artifacts     []rv.Artifact `json:"artifacts"`
}
type CIRecipe struct {
	Check          Check    `json:"check"`
	Program        string   `json:"program"`
	ProgramSHA256  string   `json:"program_sha256"`
	Arguments      []string `json:"arguments"`
	TimeoutSeconds uint64   `json:"timeout_seconds"`
}
type CIConfig struct {
	Schema        string     `json:"schema"`
	ProfileSHA256 string     `json:"profile_sha256"`
	Recipes       []CIRecipe `json:"recipes"`
}
type CIResult struct {
	Check          Check  `json:"check"`
	MaterialSHA256 string `json:"material_sha256"`
	ConfigSHA256   string `json:"config_sha256"`
	StartedAt      string `json:"started_at"`
	CompletedAt    string `json:"completed_at"`
	ExitCode       int    `json:"exit_code"`
	OutputSHA256   string `json:"output_sha256"`
}
type CIBundle struct {
	Schema   string     `json:"schema"`
	Material CIMaterial `json:"material"`
	Config   CIConfig   `json:"config"`
	Results  []CIResult `json:"results"`
}

func ciTime(s string) (time.Time, error) {
	t, e := time.Parse(time.RFC3339Nano, s)
	if e != nil || t.UTC().Format(time.RFC3339Nano) != s {
		return t, fmt.Errorf("CI timestamps require canonical UTC")
	}
	return t, nil
}
func ValidateCIInputs(profile []byte, profilePin string, material, config []byte, configPin string, files, inputs map[string][]byte) (CIMaterial, CIConfig, error) {
	var m CIMaterial
	var c CIConfig
	p, e := parsePreparationProfile(profile, profilePin)
	if e != nil {
		return m, c, e
	}
	if e = exact(material, rv.MaxDocument, &m); e != nil {
		return m, c, e
	}
	if !digest(configPin) || rv.Digest(config) != configPin {
		return m, c, fmt.Errorf("CI configuration does not match independent enrollment")
	}
	if e = exact(config, rv.MaxDocument, &c); e != nil {
		return m, c, e
	}
	if m.Schema != "upside-ci-material/1" || c.Schema != "upside-ci-config/1" || m.ProfileSHA256 != profilePin || c.ProfileSHA256 != profilePin {
		return m, c, fmt.Errorf("CI schema/profile mismatch")
	}
	if len(c.Recipes) != len(p.Checks) {
		return m, c, fmt.Errorf("CI recipes must cover every enrolled check")
	}
	for i, r := range c.Recipes {
		if r.Check != p.Checks[i] || !filepath.IsAbs(r.Program) || filepath.Clean(r.Program) != r.Program || !digest(r.ProgramSHA256) || r.TimeoutSeconds < 1 || r.TimeoutSeconds > 1800 || r.Arguments == nil || len(r.Arguments) > 64 {
			return m, c, fmt.Errorf("invalid CI recipe %d", i)
		}
		for _, a := range r.Arguments {
			if len(a) > 4096 || strings.ContainsRune(a, 0) {
				return m, c, fmt.Errorf("invalid CI argument")
			}
		}
	}
	b, _ := rp.ParseBootstrap(p.Bootstrap)
	pol, _ := rv.ParsePolicy(p.Policy)
	// Reuse the release verifier's shape/scope checks, with a synthetic future
	// expiry solely for structure validation. No authorization is created here.
	probe := rv.Manifest{Schema: rv.Schema, ChainID: b.ChainID, Channel: b.Channel, Action: m.Action, Sequence: 1, Previous: "genesis", PolicySHA256: rv.Digest(p.Policy), Expires: "2099-01-01T00:00:00Z", Authors: []string{pol.Maintainers[0].ID}, Sources: m.Sources, Inputs: m.Inputs, Artifacts: m.Artifacts, ReadinessSHA256: strings.Repeat("0", 64)}
	raw, _ := rv.Canonical(probe)
	if _, e = rv.ReviewCandidate(raw, pol, rv.Request{ChainID: b.ChainID, Channel: b.Channel, NextSequence: 1, Previous: "genesis", Now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}); e != nil {
		return m, c, e
	}
	if e = rv.VerifyArtifacts(probe, files); e != nil {
		return m, c, e
	}
	for _, in := range m.Inputs {
		if strings.HasPrefix(in.Name, "ci-") {
			return m, c, fmt.Errorf("ci- input names are reserved")
		}
	}
	if inputs != nil {
		if len(inputs) != len(m.Inputs) {
			return m, c, fmt.Errorf("CI input set mismatch")
		}
		total := 0
		for _, in := range m.Inputs {
			v, ok := inputs[in.Name]
			total += len(v)
			if !ok || rv.Digest(v) != in.SHA256 || total > rv.MaxRelease {
				return m, c, fmt.Errorf("CI input bytes differ")
			}
		}
	}
	return m, c, nil
}

// CIPlan verifies exact CI material/results, then returns only the fields CI
// supplies. Release/proposal/transaction selections still come from the operator.
func CIPlan(profile []byte, profilePin string, raw []byte, pin, configPin string, files map[string][]byte, now time.Time) (CandidatePlan, error) {
	var b CIBundle
	var plan CandidatePlan
	if !digest(pin) || rv.Digest(raw) != pin {
		return plan, fmt.Errorf("CI bundle fingerprint mismatch")
	}
	if e := exact(raw, MaxDocument, &b); e != nil {
		return plan, e
	}
	if b.Schema != "upside-ci-bundle/1" {
		return plan, fmt.Errorf("unknown CI bundle schema")
	}
	material, _ := rv.Canonical(b.Material)
	config, _ := rv.Canonical(b.Config)
	m, c, e := ValidateCIInputs(profile, profilePin, material, config, configPin, files, nil)
	if e != nil {
		return plan, e
	}
	if len(b.Results) != len(c.Recipes) {
		return plan, fmt.Errorf("incomplete CI results")
	}
	ready := Readiness{Schema: "upside-submission-readiness/1", Sources: m.Sources, Artifacts: m.Artifacts, Checks: []ReadinessCheck{}}
	var previous time.Time
	for i, r := range b.Results {
		start, se := ciTime(r.StartedAt)
		end, ee := ciTime(r.CompletedAt)
		if r.Check != c.Recipes[i].Check || r.MaterialSHA256 != rv.Digest(material) || r.ConfigSHA256 != configPin || r.ExitCode != 0 || !digest(r.OutputSHA256) || se != nil || ee != nil || end.Before(start) || end.After(now) || start.Before(previous) || end.Sub(start) > time.Duration(c.Recipes[i].TimeoutSeconds+5)*time.Second {
			return plan, fmt.Errorf("unsuccessful, mismatched or invalid CI result %d", i)
		}
		previous = end
		// Round up, never backdate completion to consent from earlier in this second.
		completed := end.Truncate(time.Second)
		if end.Nanosecond() != 0 {
			completed = completed.Add(time.Second)
		}
		ready.Checks = append(ready.Checks, ReadinessCheck{r.Check, completed.Format(time.RFC3339), true})
	}
	results, _ := rv.Canonical(b.Results)
	plan.Action = m.Action
	plan.Sources = slices.Clone(m.Sources)
	plan.Artifacts = slices.Clone(m.Artifacts)
	plan.Inputs = slices.Clone(m.Inputs)
	plan.Inputs = append(plan.Inputs, rv.Input{Name: "ci-configuration", SHA256: configPin}, rv.Input{Name: "ci-material", SHA256: rv.Digest(material)}, rv.Input{Name: "ci-results", SHA256: rv.Digest(results)})
	slices.SortFunc(plan.Inputs, func(a, b rv.Input) int { return strings.Compare(a.Name, b.Name) })
	plan.Readiness, e = rv.Canonical(ready)
	return plan, e
}
func candidateMatchesCI(c Candidate, m rv.Manifest, plan CandidatePlan) bool {
	return m.Action == plan.Action && slices.Equal(m.Sources, plan.Sources) && slices.Equal(m.Inputs, plan.Inputs) && slices.Equal(m.Artifacts, plan.Artifacts) && bytes.Equal(candidateReadiness(c), plan.Readiness)
}
