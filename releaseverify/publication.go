package releaseverify

import (
	"bytes"
	"context"
	"fmt"
)

// Publication contains private copies of the selected, verified bytes. It is
// an observation, not a transferable authorization token. Publishers must call
// Publication again immediately before each external write and compare identity.
type Publication struct {
	Manifest []byte
	Files    map[string][]byte
}

// Publication refreshes chain authorization for a release already selected by
// Store.Update from the candidate TUF repository. It cannot admit a candidate,
// skip signatures, bypass sequencing, or authorize from an offline dev store.
// No installer receipt is created. Selection before publication makes retries
// possible without advancing the release sequence a second time.
func (s *Store) Publication(ctx context.Context, digest string, verifier CheckpointVerifier) (Publication, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result Publication
	if err := s.usable(); err != nil {
		return result, err
	}
	if err := s.bootstrap.liveEnrollment(); err != nil {
		return result, err
	}
	if !s.chainRequired() || verifier == nil {
		return result, fmt.Errorf("publication requires authenticated current chain state")
	}
	if s.state.Sequence == 0 || !hashRE.MatchString(digest) || digest != s.state.ManifestSHA256 {
		return result, fmt.Errorf("publication candidate is not the selected release")
	}
	if err := s.validateState(); err != nil {
		return result, err
	}
	m, err := ParseManifest(s.state.Manifest)
	if err != nil {
		return result, err
	}
	p, err := s.activePolicy()
	if err != nil {
		return result, err
	}
	pb, _ := Canonical(p)
	if m.PolicySHA256 != Digest(pb) {
		return result, fmt.Errorf("selected release uses a retired policy")
	}
	files := make(map[string][]byte, len(m.Artifacts))
	for _, a := range m.Artifacts {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		b, err := readRegular(s.root, "releases/"+digest+"/"+a.Name, a.Length)
		if err != nil {
			return result, err
		}
		files[a.Name] = b
	}
	if err := VerifyArtifacts(m, files); err != nil {
		return result, err
	}
	// Collect after disk reads. Retain the authenticated checkpoint even if the
	// eventual remote write fails. Publication never weakens trust on retry.
	if err := s.authorizeInstallation(ctx, m, verifier); err != nil {
		return result, err
	}
	return Publication{Manifest: bytes.Clone(s.state.Manifest), Files: files}, nil
}
