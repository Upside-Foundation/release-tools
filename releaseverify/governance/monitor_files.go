package governance

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

func monitorFile(r *os.Root, name string, limit int) ([]byte, error) {
	i, err := r.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 || i.Size() < 1 || i.Size() > int64(limit) {
		return nil, fmt.Errorf("invalid private monitor file: %s", name)
	}
	f, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(i, opened) {
		return nil, fmt.Errorf("monitor file changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(b) > limit {
		return nil, fmt.Errorf("monitor file unavailable or oversized")
	}
	return b, nil
}
func monitorSync(r *os.Root, name string) error {
	f, err := r.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func monitorWrite(r *os.Root, name string, data []byte) (err error) {
	f, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() {
		if e := f.Close(); err == nil {
			err = e
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

// InitializeMonitor creates only a new directory, never repairs or resets one.
// The caller authenticates configPin independently of any release/RPC data.
func InitializeMonitor(path string, config []byte, configPin string) error {
	if _, err := parseMonitor(config, configPin); err != nil {
		return err
	}
	if err := os.Mkdir(path, 0700); err != nil {
		return err
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := monitorWrite(r, "config.json", config); err != nil {
		return err
	}
	if err := monitorWrite(r, "lock", []byte(configPin+"\n")); err != nil {
		return err
	}
	if err := r.Mkdir("events", 0700); err != nil {
		return err
	}
	if err := monitorSync(r, "events"); err != nil {
		return err
	}
	if err := monitorSync(r, "."); err != nil {
		return err
	}
	f, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func OpenMonitor(path, configPin string) (*Monitor, error) {
	i, err := os.Lstat(path)
	if err != nil || !i.IsDir() || i.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("monitor must be a private directory")
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	m := &Monitor{root: r, pin: configPin, clock: time.Now, step: func(string) {}}
	fail := func(err error) (*Monitor, error) { m.Close(); return nil, err }
	lockData, err := monitorFile(r, "lock", 65)
	if err != nil || !bytes.Equal(lockData, []byte(configPin+"\n")) {
		return fail(fmt.Errorf("missing or changed monitor lock"))
	}
	before, err := r.Lstat("lock")
	if err != nil {
		return fail(err)
	}
	m.lock, err = r.OpenFile("lock", os.O_RDWR, 0)
	if err != nil {
		return fail(err)
	}
	after, err := m.lock.Stat()
	if err != nil || !os.SameFile(before, after) {
		return fail(fmt.Errorf("monitor lock changed while opening"))
	}
	if err := lockMonitor(m.lock); err != nil {
		return fail(err)
	}
	raw, err := monitorFile(r, "config.json", rv.MaxDocument)
	if err != nil {
		return fail(err)
	}
	m.config, err = parseMonitor(raw, configPin)
	if err != nil {
		return fail(err)
	}
	m.state.head = configPin
	m.state.sources, _ = rv.Canonical(m.config.Sources)
	i, err = r.Lstat("events")
	if err != nil || !i.IsDir() || i.Mode().Perm()&0077 != 0 {
		return fail(fmt.Errorf("missing private events directory"))
	}
	d, err := r.Open("events")
	if err != nil {
		return fail(err)
	}
	entries, err := d.ReadDir(MaxJournalEvents + 1)
	closeErr := d.Close()
	if err != nil && err != io.EOF {
		return fail(err)
	}
	if closeErr != nil {
		return fail(closeErr)
	}
	if len(entries) > MaxJournalEvents {
		return fail(fmt.Errorf("monitor journal exceeds limit"))
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for j, e := range entries {
		name := fmt.Sprintf("%06d.json", j+1)
		if e.Name() != name {
			return fail(fmt.Errorf("missing or unexpected journal event"))
		}
		raw, err := monitorFile(r, "events/"+name, maxMonitorEvent)
		if err != nil {
			return fail(err)
		}
		var event MonitorEvent
		if err := decodeCanonicalDocument(raw, maxMonitorEvent, &event); err != nil {
			return fail(err)
		}
		if err := m.apply(event, raw); err != nil {
			return fail(err)
		}
	}
	return m, nil
}

func (m *Monitor) append(e MonitorEvent, now time.Time) (err error) {
	defer func() {
		if err != nil {
			m.poisoned = true
		}
	}()
	e.Schema = m.eventSchema(e)
	e.Sequence = m.state.sequence + 1
	e.Previous = m.state.head
	e.ObservedAt = now.UTC().Format(time.RFC3339Nano)
	raw, err := rv.Canonical(e)
	if err != nil || len(raw) > maxMonitorEvent {
		return fmt.Errorf("event exceeds journal bound")
	}
	// Validate on a separate state before touching durable storage. No state
	// pointers are mutated by apply; each transition replaces its owned values.
	next := &Monitor{config: m.config, pin: m.pin, state: m.state}
	if err := next.apply(e, raw); err != nil {
		return err
	}
	m.step("before-event-write")
	if err := monitorWrite(m.root, fmt.Sprintf("events/%06d.json", e.Sequence), raw); err != nil {
		return err
	}
	m.step("after-event-file-sync")
	if err := monitorSync(m.root, "events"); err != nil {
		return err
	}
	m.state = next.state
	m.step("after-event-directory-sync")
	return nil
}
