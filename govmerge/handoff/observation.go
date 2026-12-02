package handoff

import (
	"fmt"
	"slices"
	"time"
)

type Observation struct {
	Schema         string `json:"schema"`
	Role           string `json:"role"`
	ProfileSHA256  string `json:"profile_sha256"`
	ManifestSHA256 string `json:"manifest_sha256"`
	RequestSHA256  string `json:"request_sha256"`
	Component      string `json:"component"`
	At             string `json:"at"`
	Phase          string `json:"phase"`
	Problem        string `json:"problem"`
	ProposalID     uint64 `json:"proposal_id"`
}

func CheckObservation(o Observation, role, profile, manifest, request, component string, now time.Time, maxAge time.Duration) error {
	if o.Schema != "upside-release-observation/1" || o.Role != role || o.ProfileSHA256 != profile || o.ManifestSHA256 != manifest || o.RequestSHA256 != request || o.Component != component {
		return fmt.Errorf("observation belongs to another release/service")
	}
	at, e := time.Parse(time.RFC3339Nano, o.At)
	if e != nil || at.UTC().Format(time.RFC3339Nano) != o.At || at.After(now) || now.Sub(at) > maxAge || maxAge < time.Second || maxAge > time.Hour {
		return fmt.Errorf("observation is stale or has an invalid clock")
	}
	if len(o.Problem) > 2048 {
		return fmt.Errorf("observation problem exceeds bound")
	}
	phases := []string{"starting", "idle", "prepared", "signed", "broadcast", "handoff", "awaiting-signature", "awaiting-device", "awaiting-receipt", "confirmed", "failed", "expired", "sealed", "recovery-required"}
	if role == "publisher" {
		phases = []string{"authorized", "published", "blocked"}
	}
	if role != "worker" && role != "signer" && role != "publisher" {
		return fmt.Errorf("unknown observation role")
	}
	if !slices.Contains(phases, o.Phase) {
		return fmt.Errorf("invalid service phase")
	}
	return nil
}
