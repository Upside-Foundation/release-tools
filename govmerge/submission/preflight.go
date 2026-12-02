package submission

import (
	"fmt"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

type PreflightReport struct {
	Schema            string   `json:"schema"`
	Scope             string   `json:"scope"`
	RequestSHA256     string   `json:"request_sha256"`
	ManifestSHA256    string   `json:"manifest_sha256,omitempty"`
	Action            string   `json:"action,omitempty"`
	Channel           string   `json:"channel,omitempty"`
	LocalChecksPassed bool     `json:"local_checks_passed"`
	Blockers          []string `json:"blockers"`
	Next              string   `json:"next"`
}

// Preflight checks local candidate inputs without reserving a wallet, reading
// state, contacting RPC, signing or submitting. A passed report is informational:
// Prepare/SignerStep still authenticate current policy/account/chain evidence.
func Preflight(profile []byte, profilePin string, raw []byte, pin string, files map[string][]byte, now time.Time) PreflightReport {
	out := PreflightReport{Schema: "upside-submission-preflight/1", Scope: "local-candidate-only", RequestSHA256: pin, Blockers: []string{}, Next: "Fix the listed candidate inputs, rebuild changed artifacts and obtain fresh approvals for changed candidate bytes."}
	p, err := parseProfile(profile, profilePin)
	if err != nil {
		out.Blockers = append(out.Blockers, "Enrollment: "+err.Error())
		return out
	}
	var r Request
	if !digest(pin) || rv.Digest(raw) != pin {
		out.Blockers = append(out.Blockers, "Request fingerprint does not match selected bytes.")
		return out
	}
	if err = exact(raw, MaxDocument, &r); err != nil {
		out.Blockers = append(out.Blockers, "Request: "+err.Error())
		return out
	}
	m, err := rv.ParseManifest(r.Manifest)
	if err != nil {
		out.Blockers = append(out.Blockers, "Manifest: "+err.Error())
		return out
	}
	out.ManifestSHA256 = rv.Digest(r.Manifest)
	out.Action = m.Action
	out.Channel = m.Channel
	for _, a := range m.Artifacts {
		b, ok := files[a.Name]
		switch {
		case !ok:
			out.Blockers = append(out.Blockers, fmt.Sprintf("Artifact %s: missing; build or retrieve the exact approved bytes.", a.Name))
		case int64(len(b)) != a.Length || rv.Digest(b) != a.SHA256:
			out.Blockers = append(out.Blockers, fmt.Sprintf("Artifact %s: length or SHA256 differs from the candidate.", a.Name))
		}
	}
	if _, _, err = verifyRequest(p, raw, pin, nil, now); err != nil {
		out.Blockers = append(out.Blockers, "Approvals/readiness/transaction limits: "+err.Error())
	}
	if len(out.Blockers) == 0 {
		if err = rv.VerifyArtifacts(m, files); err != nil {
			out.Blockers = append(out.Blockers, "Artifacts: "+err.Error())
		}
	}
	if len(out.Blockers) == 0 {
		out.LocalChecksPassed = true
		out.Next = "Select this exact request for the submission service. It must authenticate current policy, account sequence and chain height before signing. Submission starts the vote; publication waits for governance and its own verification."
	}
	return out
}
