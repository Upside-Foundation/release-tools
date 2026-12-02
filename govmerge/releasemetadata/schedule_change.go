package releasemetadata

import (
	"bytes"
	"fmt"
	"time"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const maxScheduleChanges = 128

// Schedule controls when the local manager requests fresh metadata signatures.
// It cannot change release authority, signature thresholds, roots or profiles.
type Schedule struct {
	Schema               string `json:"schema"`
	TargetsSeconds       int64  `json:"targets_seconds"`
	SnapshotSeconds      int64  `json:"snapshot_seconds"`
	TimestampSeconds     int64  `json:"timestamp_seconds"`
	RefreshBeforeSeconds int64  `json:"refresh_before_seconds"`
}
type ScheduleChange struct {
	SourceStateSHA256 string   `json:"source_state_sha256"`
	PreviousSHA256    string   `json:"previous_sha256"`
	ObservedAt        string   `json:"observed_at"`
	Schedule          Schedule `json:"schedule"`
}
type ScheduleChangeResult struct {
	Schema         string `json:"schema"`
	Revision       uint64 `json:"revision"`
	ScheduleSHA256 string `json:"schedule_sha256"`
	StateSHA256    string `json:"state_sha256"`
}

func (s Schedule) validate() error {
	if s.Schema != "upside-metadata-schedule/1" || s.RefreshBeforeSeconds < 1 || s.TimestampSeconds <= s.RefreshBeforeSeconds || s.SnapshotSeconds < s.TimestampSeconds || s.TargetsSeconds < s.SnapshotSeconds || s.TargetsSeconds > 31*24*3600 {
		return fmt.Errorf("invalid metadata schedule: refresh margin < timestamp <= snapshot <= targets <= 31 days required")
	}
	return nil
}
func schedulePin(s Schedule) string { b, _ := rv.Canonical(s); return rv.Digest(b) }
func (m *Manager) initialSchedule() Schedule {
	c := m.config
	return Schedule{"upside-metadata-schedule/1", c.TargetsSeconds, c.SnapshotSeconds, c.TimestampSeconds, c.RefreshBeforeSeconds}
}
func (m *Manager) currentSchedule() Schedule {
	if n := len(m.state.ScheduleChanges); n > 0 {
		return m.state.ScheduleChanges[n-1].Schedule
	}
	return m.initialSchedule()
}

func validateScheduleEvent(previous, next State) error {
	before, after := len(previous.ScheduleChanges), len(next.ScheduleChanges)
	if after < before || after > before+1 {
		return fmt.Errorf("metadata schedule history removed or skipped")
	}
	prefix, _ := rv.Canonical(next.ScheduleChanges[:before])
	want, _ := rv.Canonical(previous.ScheduleChanges)
	if before > 0 && !bytes.Equal(prefix, want) {
		return fmt.Errorf("retained metadata schedule changed")
	}
	if after == before {
		return nil
	}
	raw, _ := rv.Canonical(previous)
	added := next.ScheduleChanges[before]
	if previous.Event == 0 || previous.Pending != nil || added.SourceStateSHA256 != rv.Digest(raw) || added.ObservedAt != next.Clock {
		return fmt.Errorf("metadata schedule change differs from source state")
	}
	unchanged := next
	unchanged.Event, unchanged.PreviousEvent, unchanged.Clock = previous.Event, previous.PreviousEvent, previous.Clock
	unchanged.ScheduleChanges = previous.ScheduleChanges
	same, _ := rv.Canonical(unchanged)
	if !bytes.Equal(raw, same) {
		return fmt.Errorf("metadata schedule change modified release state or enrollment")
	}
	return nil
}

func (m *Manager) validateScheduleChanges(state State) error {
	if len(state.ScheduleChanges) > maxScheduleChanges {
		return fmt.Errorf("metadata schedule history capacity reached")
	}
	previous := schedulePin(m.initialSchedule())
	clock, err := time.Parse(time.RFC3339Nano, state.Clock)
	if err != nil {
		return err
	}
	var previousTime time.Time
	seen := map[string]bool{}
	for _, c := range state.ScheduleChanges {
		at, err := time.Parse(time.RFC3339Nano, c.ObservedAt)
		if err != nil || at.UTC().Format(time.RFC3339Nano) != c.ObservedAt || at.Before(previousTime) || at.After(clock) || !hf.Digest(c.SourceStateSHA256) || seen[c.SourceStateSHA256] || c.PreviousSHA256 != previous || schedulePin(c.Schedule) == previous {
			return fmt.Errorf("invalid retained metadata schedule transition")
		}
		if err = c.Schedule.validate(); err != nil {
			return err
		}
		seen[c.SourceStateSHA256] = true
		previous, previousTime = schedulePin(c.Schedule), at
	}
	revision := uint64(len(state.ScheduleChanges))
	if state.Active != nil && state.Active.Plan.ScheduleRevision > revision || state.Pending != nil && state.Pending.Plan.ScheduleRevision != revision {
		return fmt.Errorf("metadata generation schedule history missing or changed")
	}
	return nil
}

// ChangeSchedule records an explicit local operator configuration change. It is
// not a signed authorization: the next complete role set must still pass normal
// package checks and obtain every existing TUF role's signatures. Enrollment,
// release identity and version floors are retained; pending work blocks changes.
func (m *Manager) ChangeSchedule(raw []byte, pin, statePin string, now time.Time) (ScheduleChangeResult, error) {
	var result ScheduleChangeResult
	state, err := m.Status()
	if err != nil {
		return result, err
	}
	if !hf.Digest(pin) || !hf.Digest(statePin) || rv.Digest(raw) != pin {
		return result, fmt.Errorf("exact schedule and source state fingerprints required")
	}
	var schedule Schedule
	if err = hf.Exact(raw, 4096, &schedule); err != nil {
		return result, err
	}
	if err = schedule.validate(); err != nil {
		return result, err
	}
	for n, c := range state.ScheduleChanges {
		if c.SourceStateSHA256 != statePin {
			continue
		}
		if c.Schedule != schedule {
			return result, fmt.Errorf("metadata schedule retry changed input")
		}
		if err = cf.Sync(m.records); err != nil {
			return result, err
		}
		if err = cf.Sync(m.root); err != nil {
			return result, err
		}
		encoded, _ := rv.Canonical(state)
		return ScheduleChangeResult{"upside-metadata-schedule-result/1", uint64(n + 1), pin, rv.Digest(encoded)}, nil
	}
	encoded, _ := rv.Canonical(state)
	if rv.Digest(encoded) != statePin {
		return result, fmt.Errorf("metadata source state changed")
	}
	if state.Pending != nil {
		return result, fmt.Errorf("resolve pending metadata generation before changing schedule")
	}
	if schedule == m.currentSchedule() {
		return result, fmt.Errorf("metadata schedule is unchanged")
	}
	if len(state.ScheduleChanges) >= maxScheduleChanges {
		return result, fmt.Errorf("metadata schedule history capacity reached")
	}
	state.ScheduleChanges = append(state.ScheduleChanges, ScheduleChange{statePin, schedulePin(m.currentSchedule()), now.UTC().Format(time.RFC3339Nano), schedule})
	if err = m.save(state, now); err != nil {
		return result, err
	}
	encoded, _ = rv.Canonical(m.state)
	return ScheduleChangeResult{"upside-metadata-schedule-result/1", uint64(len(m.state.ScheduleChanges)), pin, rv.Digest(encoded)}, nil
}
