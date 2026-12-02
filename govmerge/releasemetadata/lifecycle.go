package releasemetadata

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	hf "github.com/Upside-Foundation/release-tools/govmerge/handoff"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

var roles = [3]string{"targets", "snapshot", "timestamp"}

type Progress struct {
	State         string `json:"state"`
	PlanSHA256    string `json:"plan_sha256,omitempty"`
	Role          string `json:"role,omitempty"`
	Request       []byte `json:"request,omitempty"`
	RequestSHA256 string `json:"request_sha256,omitempty"`
	NextRefresh   string `json:"next_refresh,omitempty"`
}

func (m *Manager) inputs(i Inputs, now time.Time) (sub.PrereleasePackage, rv.Manifest, *metadata.Metadata[metadata.RootType], error) {
	p, v, root, err := i.checked(now)
	if err != nil {
		return p, v, root, err
	}
	b, err := sub.PreparationScope(i.Profile, i.ProfilePin)
	if err != nil {
		return p, v, root, err
	}
	if i.ProfilePin != m.config.ProfileSHA256 || i.RootPin != m.currentRootPin() || b.Deployment != m.config.Deployment || v.ChainID != m.config.ChainID || v.Channel != m.config.Channel {
		return p, v, root, fmt.Errorf("metadata manager scope differs from package")
	}
	return p, v, root, nil
}
func nextRole(g *Generation) int {
	for n := g.Plan.FirstRole; n < 3; n++ {
		if len(g.Documents[n]) == 0 {
			return n
		}
	}
	return 3
}
func (m *Manager) pending(i Inputs, now time.Time) (Progress, error) {
	p := m.state.Pending
	if p == nil {
		return Progress{}, fmt.Errorf("no reserved metadata generation")
	}
	if p.Plan.PackageSHA256 != i.PackagePin {
		return Progress{}, fmt.Errorf("different package pending; finish or explicitly abandon its exact plan")
	}
	if m.generationRootPin(p.Plan) != i.RootPin {
		return Progress{}, fmt.Errorf("pending generation belongs to another root")
	}
	if _, _, _, err := m.inputs(i, now); err != nil {
		return Progress{}, err
	}
	index := nextRole(p)
	result := Progress{PlanSHA256: planPin(p.Plan), State: "ready-to-activate"}
	if index == 3 {
		return result, nil
	}
	var predecessor []byte
	if index > 0 {
		predecessor = p.Documents[index-1]
	}
	request, err := Prepare(i, roles[index], p.Plan.Versions[index], p.Plan.Expires[index], predecessor, now)
	if err != nil {
		return Progress{}, err
	}
	result.State = "awaiting-signatures"
	result.Role = roles[index]
	result.Request = request
	result.RequestSHA256 = rv.Digest(request)
	return result, nil
}

// Reserve chooses only the roles due for renewal. Release identity and approval
// expiry never change during a refresh. Reservation is durable before any request.
func (m *Manager) Reserve(i Inputs, now time.Time) (Progress, error) {
	state, err := m.Status()
	if err != nil {
		return Progress{}, err
	}
	pkg, manifest, root, err := m.inputs(i, now)
	if err != nil {
		return Progress{}, err
	}
	if state.Pending != nil {
		return m.pending(i, now)
	}
	first := 0
	schedule := m.currentSchedule()
	plan := Plan{Schema: "upside-metadata-plan/1", ConfigSHA256: m.pin, PackageSHA256: i.PackagePin, ManifestSHA256: rv.Digest(i.Package), Created: now.UTC().Format(time.RFC3339Nano)}
	plan.ScheduleRevision = uint64(len(state.ScheduleChanges))
	plan.ManifestSHA256 = rv.Digest(pkg.Manifest)
	if len(state.RootRotations) > 0 {
		plan.RootSHA256 = i.RootPin
	}
	plan.ReleaseSequence = manifest.Sequence
	plan.PreviousManifest = manifest.Previous
	generation := Generation{}
	if state.Active != nil {
		old := state.Active
		plan.PreviousGeneration = planPin(old.Plan)
		if i.PackagePin == old.Plan.PackageSHA256 && m.generationRootPin(old.Plan) == i.RootPin && old.Plan.ScheduleRevision == plan.ScheduleRevision {
			first = 3
			due := now.Add(time.Duration(schedule.RefreshBeforeSeconds) * time.Second)
			for n := 0; n < 3; n++ {
				expiry, e := time.Parse(time.RFC3339, old.Plan.Expires[n])
				if e != nil {
					return Progress{}, e
				}
				if !expiry.After(due) {
					first = n
					break
				}
			}
			if first == 3 {
				expiry, _ := time.Parse(time.RFC3339, old.Plan.Expires[2])
				return Progress{State: "current", PlanSHA256: planPin(old.Plan), NextRefresh: expiry.Add(-time.Duration(schedule.RefreshBeforeSeconds) * time.Second).Format(time.RFC3339)}, nil
			}
			generation.Documents = old.Documents
			plan.Versions = old.Plan.Versions
			plan.Expires = old.Plan.Expires
		} else if i.PackagePin != old.Plan.PackageSHA256 && (manifest.Sequence != old.Plan.ReleaseSequence+1 || manifest.Previous != old.Plan.ManifestSHA256) {
			return Progress{}, fmt.Errorf("new package is not the active release's exact successor")
		}
	} else if manifest.Sequence != 1 || manifest.Previous != "genesis" {
		return Progress{}, fmt.Errorf("new metadata repository requires sequence one; existing deployments need a reviewed migration")
	}
	plan.FirstRole = first
	limits := [3]int64{schedule.TargetsSeconds, schedule.SnapshotSeconds, schedule.TimestampSeconds}
	maximum, _ := time.Parse(time.RFC3339, manifest.Expires)
	if root.Signed.Expires.Before(maximum) {
		maximum = root.Signed.Expires
	}
	for n := first; n < 3; n++ {
		if state.Floors[n] < 0 || state.Floors[n] == math.MaxInt64 {
			return Progress{}, fmt.Errorf("metadata version exhausted")
		}
		expiry := now.Add(time.Duration(limits[n]) * time.Second).UTC().Truncate(time.Second)
		if maximum.Before(expiry) {
			expiry = maximum
		}
		if n > 0 {
			parent, _ := time.Parse(time.RFC3339, plan.Expires[n-1])
			if parent.Before(expiry) {
				expiry = parent
			}
		}
		if !expiry.After(now.Add(time.Duration(schedule.RefreshBeforeSeconds) * time.Second)) {
			return Progress{}, fmt.Errorf("approval/root expiry too close for refresh; obtain a new approved package or root")
		}
		state.Floors[n]++
		plan.Versions[n] = state.Floors[n]
		plan.Expires[n] = expiry.UTC().Format(time.RFC3339)
		generation.Documents[n] = nil
	}
	generation.Plan = plan
	state.Pending = &generation
	if err = m.save(state, now); err != nil {
		return Progress{}, err
	}
	return m.pending(i, now)
}

func (m *Manager) Accept(i Inputs, planDigest string, responses [][]byte, now time.Time) (Progress, error) {
	state, err := m.Status()
	if err != nil {
		return Progress{}, err
	}
	if state.Pending == nil || planPin(state.Pending.Plan) != planDigest {
		return Progress{}, fmt.Errorf("exact pending metadata plan required")
	}
	progress, err := m.pending(i, now)
	if err != nil {
		return progress, err
	}
	index := nextRole(state.Pending)
	if index == 3 {
		return Progress{}, fmt.Errorf("metadata signatures already complete")
	}
	signed, err := Assemble(i, progress.Request, progress.RequestSHA256, responses, now)
	if err != nil {
		return Progress{}, err
	}
	state.Pending.Documents[index] = signed
	if err = m.save(state, now); err != nil {
		return Progress{}, err
	}
	return m.pending(i, now)
}
func (m *Manager) repository() (*os.Root, *os.Root, *os.Root, error) {
	repo, err := child(m.root, "repository")
	if err != nil {
		return nil, nil, nil, err
	}
	meta, err := child(repo, "metadata")
	if err != nil {
		repo.Close()
		return nil, nil, nil, err
	}
	targets, err := child(repo, "targets")
	if err != nil {
		meta.Close()
		repo.Close()
		return nil, nil, nil, err
	}
	return repo, meta, targets, nil
}
func pointer(meta *os.Root) ([]byte, error) {
	b, err := cf.ReadAt(meta, "timestamp.json", rv.MaxDocument)
	if os.IsNotExist(err) {
		return nil, nil
	}
	return b, err
}
func (m *Manager) expectedPointer(meta *os.Root, state State) (bool, error) {
	b, err := pointer(meta)
	if err != nil {
		return false, err
	}
	if state.Pending != nil && len(state.Pending.Documents[2]) > 0 && bytes.Equal(b, state.Pending.Documents[2]) {
		return true, nil
	}
	var old []byte
	if state.Active != nil {
		old = state.Active.Documents[2]
	}
	if !bytes.Equal(b, old) {
		return false, fmt.Errorf("active metadata pointer lost or changed; no rollback or overwrite")
	}
	return false, nil
}

// Activate writes immutable files first and timestamp last. Retained older files
// remain available to readers holding an older timestamp. Repeating after process
// death reconciles exact bytes; it never allocates or signs replacements.
func (m *Manager) Activate(i Inputs, planDigest string, now time.Time) (Progress, error) {
	started := time.Now()
	state, err := m.Status()
	if err != nil {
		return Progress{}, err
	}
	if state.Pending == nil {
		if state.Active != nil && planPin(state.Active.Plan) == planDigest && state.Active.Plan.PackageSHA256 == i.PackagePin {
			repo, meta, targets, e := m.repository()
			if e != nil {
				return Progress{}, e
			}
			defer repo.Close()
			defer meta.Close()
			defer targets.Close()
			if _, e = m.expectedPointer(meta, state); e != nil {
				return Progress{}, e
			}
			at, e := time.Parse(time.RFC3339Nano, state.Active.Plan.Created)
			if e != nil {
				return Progress{}, e
			}
			if _, _, _, e = m.inputs(i, at); e != nil {
				return Progress{}, e
			}
			files, e := m.repositoryFiles(i, state.Active.Documents, at)
			if e != nil {
				return Progress{}, e
			}
			for name, want := range files {
				parts := strings.SplitN(name, "/", 2)
				dest := targets
				if parts[0] == "metadata" {
					dest = meta
				}
				b, e := cf.ReadAt(dest, parts[1], rv.MaxArtifact)
				if e != nil || !bytes.Equal(b, want) {
					return Progress{}, fmt.Errorf("activated metadata member lost or changed: %s", name)
				}
			}
			return Progress{State: "active", PlanSHA256: planDigest}, nil
		}
		return Progress{}, fmt.Errorf("exact pending metadata plan required")
	}
	pending := state.Pending
	if planPin(pending.Plan) != planDigest || pending.Plan.PackageSHA256 != i.PackagePin || nextRole(pending) != 3 {
		return Progress{}, fmt.Errorf("exact fully signed pending generation required")
	}
	repo, meta, targets, err := m.repository()
	if err != nil {
		return Progress{}, err
	}
	defer repo.Close()
	defer meta.Close()
	defer targets.Close()
	selected, err := m.expectedPointer(meta, state)
	if err != nil {
		return Progress{}, err
	}
	checkTime := now
	if selected {
		if !pending.Activating {
			return Progress{}, fmt.Errorf("timestamp advanced without durable activation intent")
		}
		// Historical validation records an effect already observed, even if its
		// approval has since expired. It never grants a fresh installation or refresh.
		checkTime, err = time.Parse(time.RFC3339Nano, pending.Plan.Created)
		if err != nil {
			return Progress{}, err
		}
	}
	if _, _, _, err = m.inputs(i, checkTime); err != nil {
		return Progress{}, err
	}
	files, err := m.repositoryFiles(i, pending.Documents, checkTime)
	if err != nil {
		return Progress{}, err
	}
	if !selected && !pending.Activating {
		pending.Activating = true
		if err = m.save(state, now); err != nil {
			return Progress{}, err
		}
		state, err = m.Status()
		if err != nil {
			return Progress{}, err
		}
		pending = state.Pending
	}
	names := []string{}
	for name := range files {
		if name != "metadata/timestamp.json" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		parts := strings.SplitN(name, "/", 2)
		dest := targets
		if parts[0] == "metadata" {
			dest = meta
		}
		if selected {
			b, e := cf.ReadAt(dest, parts[1], rv.MaxArtifact)
			if e != nil || !bytes.Equal(b, files[name]) {
				return Progress{}, fmt.Errorf("activated metadata member lost or changed: %s", name)
			}
		} else {
			if err = hf.Put(dest, parts[1], files[name], rv.MaxArtifact, nil); err != nil {
				return Progress{}, err
			}
			if m.step != nil {
				if err = m.step("immutable-file-synced"); err != nil {
					m.closed = true
					return Progress{}, err
				}
			}
		}
	}
	if !selected {
		finished := now.Add(time.Since(started))
		if _, _, _, err = m.inputs(i, finished); err != nil {
			return Progress{}, err
		}
		for _, expiry := range pending.Plan.Expires {
			end, _ := time.Parse(time.RFC3339, expiry)
			if !end.After(finished) {
				return Progress{}, fmt.Errorf("metadata expired during activation")
			}
		}
		if err = m.usable(); err != nil {
			return Progress{}, err
		}
		if _, err = m.expectedPointer(meta, state); err != nil {
			return Progress{}, err
		}
		if err = replace(meta, "timestamp.json", pending.Documents[2]); err != nil {
			m.closed = true
			return Progress{}, err
		}
		if m.step != nil {
			if err = m.step("timestamp-activated"); err != nil {
				m.closed = true
				return Progress{}, err
			}
		}
	} else {
		// A previous rename may have become visible before its directory sync failed.
		// Make that observed selection durable before recording completion.
		if err = cf.Sync(meta); err != nil {
			m.closed = true
			return Progress{}, err
		}
	}
	pending.Activating = false
	state.Active = pending
	state.Pending = nil
	if err = m.save(state, now.Add(time.Since(started))); err != nil {
		return Progress{}, err
	}
	return Progress{State: "active", PlanSHA256: planDigest}, nil
}

// Abandon burns reserved versions. If timestamp already advanced, reconcile its
// activation first. Old immutable files are retained and can never be overwritten.
func (m *Manager) Abandon(planDigest string, now time.Time) error {
	state, err := m.Status()
	if err != nil {
		return err
	}
	if state.Pending == nil || planPin(state.Pending.Plan) != planDigest {
		return fmt.Errorf("exact pending metadata plan required")
	}
	repo, meta, targets, err := m.repository()
	if err != nil {
		return err
	}
	defer repo.Close()
	defer meta.Close()
	defer targets.Close()
	selected, err := m.expectedPointer(meta, state)
	if err != nil {
		return err
	}
	if selected {
		return fmt.Errorf("timestamp already advanced; reconcile activation first")
	}
	state.Pending = nil
	return m.save(state, now)
}

// Cycle is a bounded scheduler iteration. Requests are immutable public files;
// independent signers return one response named <request-digest>.<key-id>.json.
// It has no signing key and never treats an inbox file as policy authority.
func (m *Manager) Cycle(i Inputs, inbox, outbox string, now time.Time) (Progress, error) {
	if err := hf.Separate(inbox, outbox); err != nil {
		return Progress{}, err
	}
	// Inputs and mailboxes must not overlap the manager's private repository/state.
	statePath := m.root.Name()
	for _, path := range []string{inbox, outbox} {
		if path == statePath || strings.HasPrefix(path, statePath+"/") || strings.HasPrefix(statePath, path+"/") {
			return Progress{}, fmt.Errorf("metadata mailboxes overlap manager state")
		}
	}
	state, err := m.Status()
	if err != nil {
		return Progress{}, err
	}
	if state.Pending != nil && state.Pending.Activating {
		return m.Activate(i, planPin(state.Pending.Plan), now)
	}
	progress, err := m.Reserve(i, now)
	if err != nil {
		return progress, err
	}
	in, err := os.OpenRoot(inbox)
	if err != nil {
		return Progress{}, err
	}
	defer in.Close()
	out, err := os.OpenRoot(outbox)
	if err != nil {
		return Progress{}, err
	}
	defer out.Close()
	for n := 0; n < 3; n++ {
		if progress.State == "current" || progress.State == "active" {
			return progress, nil
		}
		if progress.State == "ready-to-activate" {
			return m.Activate(i, progress.PlanSHA256, now)
		}
		if err = hf.Put(out, progress.RequestSHA256+".request.json", progress.Request, sub.MaxDocument, nil); err != nil {
			return Progress{}, err
		}
		dir, e := in.Open(".")
		if e != nil {
			return Progress{}, e
		}
		names, e := dir.Readdirnames(4097)
		dir.Close()
		if len(names) > 4096 {
			return Progress{}, fmt.Errorf("metadata inbox requires archival")
		}
		if e != nil && e != io.EOF {
			return Progress{}, e
		}
		sort.Strings(names)
		responses := [][]byte{}
		for _, name := range names {
			prefix := progress.RequestSHA256 + "."
			if !strings.HasPrefix(name, prefix) {
				continue
			}
			id := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".json")
			if !strings.HasSuffix(name, ".json") || !hf.Digest(id) {
				return Progress{}, fmt.Errorf("invalid metadata response name")
			}
			b, e := cf.ReadAt(in, name, rv.MaxDocument)
			if e != nil {
				return Progress{}, e
			}
			d, e := parse(progress.Role, b)
			if e != nil {
				return Progress{}, e
			}
			s := *signatures(d)
			if len(s) != 1 || s[0].KeyID != id {
				return Progress{}, fmt.Errorf("metadata response key does not match filename")
			}
			responses = append(responses, b)
		}
		root, e := metadata.Root().FromBytes(i.Root)
		if e != nil {
			return Progress{}, e
		}
		if len(responses) < root.Signed.Roles[progress.Role].Threshold {
			return progress, nil
		}
		progress, err = m.Accept(i, progress.PlanSHA256, responses, now)
		if err != nil {
			return progress, err
		}
	}
	if progress.State == "ready-to-activate" {
		return m.Activate(i, progress.PlanSHA256, now)
	}
	return progress, nil
}
