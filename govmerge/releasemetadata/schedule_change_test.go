package releasemetadata

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func nextSchedule() Schedule {
	return Schedule{"upside-metadata-schedule/1", 900, 300, 90, 15}
}

func TestScheduleChangePreservesEnrollmentAndRequiresFreshSignatures(t *testing.T) {
	i, keys, cfg, now := lifecycleFixture(t)
	path, m := newManager(t, cfg, now)
	activateFixture(t, m, i, keys, now)
	before, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	oldTimestamp := readTest(t, filepath.Join(path, "repository/metadata/timestamp.json"))
	server := httptest.NewServer(http.FileServer(http.Dir(filepath.Join(path, "repository"))))
	defer server.Close()
	cache := filepath.Join(t.TempDir(), "cache")
	openClient := func() error {
		_, err := rv.OpenRepository(server.URL+"/metadata", server.URL+"/targets", cache, i.Root, i.RootPin, true)
		return err
	}
	if err = openClient(); err != nil {
		t.Fatal(err)
	}
	schedule := canon(t, nextSchedule())
	statePin := rootStatePin(t, m)
	at := now.Add(time.Second)
	result, err := m.ChangeSchedule(schedule, rv.Digest(schedule), statePin, at)
	if err != nil {
		t.Fatal(err)
	}
	if result.Revision != 1 || m.state.Floors != before.Floors || !bytes.Equal(canon(t, m.state.Active), canon(t, before.Active)) || !bytes.Equal(cfg, readTest(t, filepath.Join(path, "config.json"))) {
		t.Fatal("schedule change reset release state or rewrote enrollment")
	}
	if !bytes.Equal(oldTimestamp, readTest(t, filepath.Join(path, "repository/metadata/timestamp.json"))) {
		t.Fatal("schedule change published unsigned metadata")
	}
	if retry, err := m.ChangeSchedule(schedule, rv.Digest(schedule), statePin, at); err != nil || retry != result {
		t.Fatal("retry", retry, err)
	}
	m.Close()
	m, err = OpenManager(path, cfg, rv.Digest(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	p, err := m.Reserve(i, at)
	if err != nil {
		t.Fatal(err)
	}
	if p.Role != "targets" || m.state.Floors != [3]int64{2, 2, 2} || m.state.Pending.Plan.ScheduleRevision != 1 {
		t.Fatal("complete new role set not reserved")
	}
	if _, err = m.Activate(i, p.PlanSHA256, at); err == nil {
		t.Fatal("unsigned schedule generation activated")
	}
	if _, err = m.Accept(i, p.PlanSHA256, [][]byte{before.Active.Documents[0]}, at); err == nil {
		t.Fatal("prior signatures reused for changed expiry/version")
	}
	for n, secs := range []int64{900, 300, 90} {
		if m.state.Pending.Plan.Expires[n] != at.Add(time.Duration(secs)*time.Second).Format(time.RFC3339) {
			t.Fatal("schedule not used", n)
		}
	}
	p = completeSignatures(t, m, i, keys, p, at)
	if _, err = m.Activate(i, p.PlanSHA256, at); err != nil {
		t.Fatal(err)
	}
	if err = openClient(); err != nil {
		t.Fatal("client rejected newly signed generation", err)
	}
	if current, err := m.Reserve(i, at.Add(time.Second)); err != nil || current.State != "current" || current.NextRefresh != at.Add(75*time.Second).Format(time.RFC3339) {
		t.Fatal("new refresh margin not used", current, err)
	}
	if _, err = m.ArchiveHistory(); err != nil {
		t.Fatal(err)
	}
	m.Close()
	m, err = OpenManager(path, cfg, rv.Digest(cfg))
	if err != nil {
		t.Fatal("archive lost schedule transition", err)
	}
	defer m.Close()
	if m.currentSchedule() != nextSchedule() || m.state.Floors != [3]int64{2, 2, 2} {
		t.Fatal("archival reset schedule or floors")
	}
	broken := decodeTest[State](t, canon(t, m.state))
	broken.ScheduleChanges = nil
	if err = m.validateScheduleChanges(broken); err == nil {
		t.Fatal("active schedule history loss accepted")
	}
	writeTest(t, filepath.Join(path, "repository/metadata/timestamp.json"), oldTimestamp)
	if err = openClient(); err == nil {
		t.Fatal("client accepted metadata rollback")
	}
}

func TestScheduleChangeRejectsUnsafeInputs(t *testing.T) {
	for _, kind := range []string{"schedule-pin", "state-pin", "unknown-field", "schema", "zero-margin", "margin", "order", "limit", "unchanged", "clock", "pending", "activating"} {
		t.Run(kind, func(t *testing.T) {
			i, keys, cfg, now := lifecycleFixture(t)
			path, m := newManager(t, cfg, now)
			if kind == "pending" || kind == "activating" {
				p, err := m.Reserve(i, now)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "activating" {
					p = completeSignatures(t, m, i, keys, p, now)
					m.step = func(point string) error {
						if point == "timestamp-activated" {
							return errors.New("interrupted activation")
						}
						return nil
					}
					if _, err = m.Activate(i, p.PlanSHA256, now); err == nil {
						t.Fatal("fault not reached")
					}
					m.Close()
					m, err = OpenManager(path, cfg, rv.Digest(cfg))
					if err != nil {
						t.Fatal(err)
					}
					defer m.Close()
				}
			}
			before := rootStatePin(t, m)
			pin, at := before, now.Add(time.Second)
			s := nextSchedule()
			switch kind {
			case "schema":
				s.Schema = "other"
			case "zero-margin":
				s.RefreshBeforeSeconds = 0
			case "margin":
				s.RefreshBeforeSeconds = s.TimestampSeconds
			case "order":
				s.SnapshotSeconds = s.TargetsSeconds + 1
			case "limit":
				s.TargetsSeconds = 32 * 24 * 3600
			case "unchanged":
				s = m.currentSchedule()
			case "clock":
				at = now.Add(-time.Second)
			case "state-pin":
				pin = rv.Digest([]byte("wrong"))
			}
			raw := canon(t, s)
			if kind == "unknown-field" {
				raw = append(append([]byte{}, raw[:len(raw)-1]...), []byte(",\"root_sha256\":\"replacement\"}")...)
			}
			digest := rv.Digest(raw)
			if kind == "schedule-pin" {
				digest = rv.Digest([]byte("wrong"))
			}
			if _, err := m.ChangeSchedule(raw, digest, pin, at); err == nil {
				t.Fatal("unsafe change accepted")
			}
			if rootStatePin(t, m) != before {
				t.Fatal("rejected change modified state")
			}
		})
	}
}

func TestScheduleChangeRetryCannotRevertLaterChanges(t *testing.T) {
	_, _, cfg, now := lifecycleFixture(t)
	_, m := newManager(t, cfg, now)
	first := canon(t, nextSchedule())
	initialPin := rootStatePin(t, m)
	if _, err := m.ChangeSchedule(first, rv.Digest(first), initialPin, now); err != nil {
		t.Fatal(err)
	}
	second := nextSchedule()
	second.TimestampSeconds = 80
	raw := canon(t, second)
	if _, err := m.ChangeSchedule(raw, rv.Digest(raw), rootStatePin(t, m), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	before := rootStatePin(t, m)
	if result, err := m.ChangeSchedule(first, rv.Digest(first), initialPin, now.Add(2*time.Second)); err != nil || result.Revision != 1 {
		t.Fatal("historical retry", err)
	}
	if rootStatePin(t, m) != before || m.currentSchedule() != second {
		t.Fatal("old retry reverted schedule")
	}
	if _, err := m.ChangeSchedule(raw, rv.Digest(raw), initialPin, now.Add(2*time.Second)); err == nil {
		t.Fatal("changed retry accepted")
	}
}

func TestScheduleChangeCannotReviveExpiredReleaseOrLoseHistory(t *testing.T) {
	i, keys, cfg, now := lifecycleFixture(t)
	_, m := newManager(t, cfg, now)
	activateFixture(t, m, i, keys, now)
	prior, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	raw := canon(t, nextSchedule())
	at := now.Add(3 * time.Hour)
	if _, err := m.ChangeSchedule(raw, rv.Digest(raw), rootStatePin(t, m), at); err != nil {
		t.Fatal(err)
	}
	before := rootStatePin(t, m)
	if _, err := m.Reserve(i, at); err == nil {
		t.Fatal("schedule change revived expired package/root")
	}
	if rootStatePin(t, m) != before {
		t.Fatal("expired reservation mutated state")
	}
	broken := decodeTest[State](t, canon(t, m.state))
	broken.ScheduleChanges[0].PreviousSHA256 = rv.Digest([]byte("wrong"))
	if err := m.validateScheduleChanges(broken); err == nil {
		t.Fatal("broken enrollment link accepted")
	}
	broken = decodeTest[State](t, canon(t, m.state))
	broken.Floors[0]++
	if err := validateScheduleEvent(prior, broken); err == nil {
		t.Fatal("schedule transition changed floors")
	}
}

func TestScheduleChangeProcessDeath(t *testing.T) {
	if path := os.Getenv("SCHEDULE_CRASH_STATE"); path != "" {
		cfg := readTest(t, path+".config")
		raw := readTest(t, path+".schedule")
		at, err := time.Parse(time.RFC3339Nano, os.Getenv("SCHEDULE_CRASH_AT"))
		if err != nil {
			t.Fatal(err)
		}
		m, err := OpenManager(path, cfg, rv.Digest(cfg))
		if err != nil {
			t.Fatal(err)
		}
		m.step = func(point string) error {
			if point == os.Getenv("SCHEDULE_CRASH_POINT") {
				os.Exit(75)
			}
			return nil
		}
		_, err = m.ChangeSchedule(raw, rv.Digest(raw), os.Getenv("SCHEDULE_CRASH_PIN"), at)
		t.Fatal("crash not reached", err)
	}
	for _, point := range []string{"record-synced", "head-synced"} {
		t.Run(point, func(t *testing.T) {
			i, keys, cfg, now := lifecycleFixture(t)
			path, m := newManager(t, cfg, now)
			activateFixture(t, m, i, keys, now)
			pin := rootStatePin(t, m)
			raw, at := canon(t, nextSchedule()), now.Add(time.Second)
			writeTest(t, path+".config", cfg)
			writeTest(t, path+".schedule", raw)
			m.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestScheduleChangeProcessDeath$")
			cmd.Env = []string{"PATH=/usr/bin:/bin", "SCHEDULE_CRASH_STATE=" + path, "SCHEDULE_CRASH_POINT=" + point, "SCHEDULE_CRASH_PIN=" + pin, "SCHEDULE_CRASH_AT=" + at.Format(time.RFC3339Nano)}
			out, err := cmd.CombinedOutput()
			var exited *exec.ExitError
			if !errors.As(err, &exited) || exited.ExitCode() != 75 {
				t.Fatalf("missed crash: %v %s", err, out)
			}
			m, err = OpenManager(path, cfg, rv.Digest(cfg))
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			result, err := m.ChangeSchedule(raw, rv.Digest(raw), pin, at)
			if err != nil || result.Revision != 1 || len(m.state.ScheduleChanges) != 1 || m.state.Floors != [3]int64{1, 1, 1} || m.state.Active == nil {
				t.Fatal("crash recovery lost state or duplicated change", err)
			}
		})
	}
}
