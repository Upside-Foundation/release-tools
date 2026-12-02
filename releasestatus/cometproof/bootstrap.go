package cometproof

import (
	status "github.com/Upside-Foundation/release-tools/releasestatus"
	"time"
)

const BootstrapSchema = "upside-status-bootstrap/1"

type Bootstrap struct {
	Schema               string           `json:"schema"`
	Authority            status.Authority `json:"authority"`
	Checkpoint           Checkpoint       `json:"checkpoint"`
	TrustPeriodSeconds   int64            `json:"trust_period_seconds"`
	MaxAgeSeconds        int64            `json:"max_age_seconds"`
	MaxClockDriftSeconds int64            `json:"max_clock_drift_seconds"`
}

func (b Bootstrap) Bounds() Bounds {
	return Bounds{time.Duration(b.TrustPeriodSeconds) * time.Second, time.Duration(b.MaxAgeSeconds) * time.Second, time.Duration(b.MaxClockDriftSeconds) * time.Second}
}
func ParseBootstrap(data []byte, pin string) (Bootstrap, error) {
	var b Bootstrap
	if len(pin) != 64 || status.Digest(data) != pin || status.Decode(data, &b) != nil || b.Schema != BootstrapSchema || b.Authority.Validate() != nil || !validCheckpoint(b.Checkpoint) || b.TrustPeriodSeconds <= 0 || b.TrustPeriodSeconds > 365*24*60*60 || b.MaxAgeSeconds <= 0 || b.MaxAgeSeconds > b.TrustPeriodSeconds || b.MaxClockDriftSeconds < 0 || b.MaxClockDriftSeconds > 300 || b.Bounds().Validate() != nil {
		return b, ErrProof
	}
	return b, nil
}
