// Package governance authenticates current release authority with consensus
// proofs and, when the adopted policy requires it, an admitted release proposal.
// Evidence supplies no keys, trust pins, clock or approval flag.
// Witness discovery, automatic recovery and proposal submission are not provided.
package governance

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"time"

	gov "cosmossdk.io/api/cosmos/gov/v1"
	upgrade "cosmossdk.io/api/cosmos/upgrade/v1beta1"
	cp "github.com/Upside-Foundation/release-tools/releasestatus/cometproof"
	rp "github.com/Upside-Foundation/release-tools/releasestatus/releasepolicy"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
	"google.golang.org/protobuf/proto"
)

const ProofSchema = "upside-governance-proof/2"

// AppliedUpgradeProofSchema is installation-only. Publication always requires
// the admitted plan to remain pending before its activation height.
const AppliedUpgradeProofSchema = "upside-applied-upgrade-proof/1"

// RegistryProofSchema proves current authority without claiming that a vote ran.
const RegistryProofSchema = "upside-release-registry-proof/1"
const LegacyProofSchema = "upside-governance-proof/1"
const MaxProof = 4 << 20

// Proof contains canonical cometproof.Evidence objects (compact JSON, no newline).
// PendingPlan is required only for governed software upgrades. Every proof must end at
// the same checkpoint so an earlier plan or policy cannot accompany a later vote.
type Proof struct {
	Schema         string          `json:"schema"`
	ProposalID     uint64          `json:"proposal_id"`
	Proposal       json.RawMessage `json:"proposal"`
	PendingPlan    json.RawMessage `json:"pending_plan"`
	PolicyRegistry json.RawMessage `json:"policy_registry,omitempty"`
	CompletedPlan  json.RawMessage `json:"completed_plan,omitempty"`
}

func decodeProof(raw []byte) (Proof, error) {
	var p Proof
	if len(raw) == 0 || len(raw) > MaxProof {
		return p, fmt.Errorf("invalid governance proof size")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, err
	}
	canon, err := rv.Canonical(p)
	if err != nil || d.Decode(new(any)) != io.EOF || !bytes.Equal(canon, raw) {
		return Proof{}, fmt.Errorf("invalid canonical governance proof")
	}
	switch p.Schema {
	case AppliedUpgradeProofSchema:
		if p.ProposalID == 0 || len(p.PolicyRegistry) == 0 || len(p.CompletedPlan) == 0 || !bytes.Equal(p.PendingPlan, []byte("null")) {
			return Proof{}, fmt.Errorf("invalid applied upgrade proof fields")
		}
	case RegistryProofSchema:
		if p.ProposalID != 0 || !bytes.Equal(p.Proposal, []byte("null")) || !bytes.Equal(p.PendingPlan, []byte("null")) || len(p.PolicyRegistry) == 0 {
			return Proof{}, fmt.Errorf("registry proof must not claim a proposal or upgrade plan")
		}
	case ProofSchema, LegacyProofSchema:
		if p.ProposalID == 0 || (p.Schema == LegacyProofSchema && len(p.PolicyRegistry) != 0) || (p.Schema == ProofSchema && len(p.PolicyRegistry) == 0) {
			return Proof{}, fmt.Errorf("invalid governed proof fields")
		}
	default:
		return Proof{}, fmt.Errorf("unsupported release proof schema")
	}
	if p.Schema != AppliedUpgradeProofSchema && len(p.CompletedPlan) != 0 {
		return Proof{}, fmt.Errorf("completed upgrade evidence requires installation proof schema")
	}
	return p, nil
}

func releaseVoteRequired(p rv.Policy, channel string) bool {
	return channel == "main" || channel == "testnet" && p.TestnetGovernance
}

// No-vote releases carry no proposal admission. Manifest approvals and builder
// signatures are checked by the release store; this boundary binds their exact
// candidate to the current policy before collecting registry evidence.
func verifyReleaseInput(manifest, admission []byte, policy rv.Policy, req rv.GovernanceRequest, proposalID uint64, now time.Time) (rv.AdmissionBody, error) {
	if releaseVoteRequired(policy, req.Channel) {
		if proposalID == 0 {
			return rv.AdmissionBody{}, fmt.Errorf("proposal required by current policy")
		}
		return rv.VerifyAdmission(admission, manifest, policy, req, now)
	}
	fail := func() (rv.AdmissionBody, error) {
		return rv.AdmissionBody{}, fmt.Errorf("invalid release without governance")
	}
	m, err := rv.ParseManifest(manifest)
	if err != nil || policy.Validate() != nil || proposalID != 0 || len(admission) != 0 || (m.Channel != "dev" && m.Channel != "testnet") {
		return fail()
	}
	p, _ := rv.Canonical(policy)
	want := rv.GovernanceRequest{ManifestSHA256: rv.Digest(manifest), PolicySHA256: rv.Digest(p), ChainID: policy.ChainID, Channel: m.Channel, Action: m.Action, Sequence: m.Sequence, Previous: m.Previous}
	expires, _ := time.Parse(time.RFC3339, m.Expires)
	if req != want || m.ChainID != policy.ChainID || m.PolicySHA256 != want.PolicySHA256 || now.IsZero() || !now.Before(expires) {
		return fail()
	}
	return rv.AdmissionBody{}, nil
}

func chainTrust(tr rv.ChainTrust) (cp.Checkpoint, cp.Bounds, error) {
	t, err := time.Parse(time.RFC3339Nano, tr.Checkpoint.Time)
	if err != nil || t.IsZero() || t.UTC().Format(time.RFC3339Nano) != tr.Checkpoint.Time || tr.Checkpoint.Height < 1 {
		return cp.Checkpoint{}, cp.Bounds{}, fmt.Errorf("invalid enrolled checkpoint")
	}
	return cp.Checkpoint{Height: uint64(tr.Checkpoint.Height), Hash: tr.Checkpoint.Hash, Time: t.UTC()}, cp.Bounds{TrustPeriod: tr.TrustPeriod, MaxAge: tr.MaxProofAge, MaxClockDrift: tr.MaxClockDrift}, nil
}

// VerifyEnrollment checks a bootstrap whose exact fingerprint the operator
// authenticated separately. A self-signed document or RPC-selected fingerprint
// does not provide that independence. No files are created or replaced.
func VerifyEnrollment(ctx context.Context, bootstrap, root []byte, pin string, anchor cp.Block, now time.Time) (rv.Bootstrap, error) {
	return verifyEnrollment(ctx, bootstrap, root, pin, anchor, now, false)
}

// VerifyHistoricalEnrollment is read-only replay at the recorded observation;
// it does not make a legacy enrollment eligible for live client/store use.
func VerifyHistoricalEnrollment(ctx context.Context, bootstrap, root []byte, pin string, anchor cp.Block, now time.Time) (rv.Bootstrap, error) {
	return verifyEnrollment(ctx, bootstrap, root, pin, anchor, now, true)
}

func verifyEnrollment(ctx context.Context, bootstrap, root []byte, pin string, anchor cp.Block, now time.Time, historical bool) (rv.Bootstrap, error) {
	if err := ctx.Err(); err != nil {
		return rv.Bootstrap{}, err
	}
	verify := rv.VerifyBootstrap
	if historical {
		verify = rv.VerifyHistoricalBootstrap
	}
	b, err := verify(bootstrap, root, pin, now)
	if err != nil {
		return rv.Bootstrap{}, err
	}
	cpin, bounds, err := chainTrust(Trust(b))
	if err != nil {
		return rv.Bootstrap{}, err
	}
	if err := cp.VerifyAnchor(ctx, anchor, b.Policy.ChainID, cpin, bounds, now); err != nil {
		return rv.Bootstrap{}, err
	}
	return b, nil
}

// Trust returns the bootstrap's initial checkpoint. After enrollment, callers
// must use the store's retained checkpoint; never reset it to this initial value.
func Trust(b rv.Bootstrap) rv.ChainTrust {
	return b.ChainTrust(b.Checkpoint)
}

// Adapter owns immutable copies of the exact candidate, signed admission and
// evidence. Store.Update supplies the retained trust/expected transition and
// checks again at activation. Expired evidence must be recollected, never waived.
type Adapter struct {
	manifest, admission, proof []byte
	policy                     rv.Policy
	historical                 bool
	installation               bool
	completedOnly              bool
}

var _ rv.CheckpointVerifier = (*Adapter)(nil)

func New(manifest, admission, proof []byte, policy rv.Policy) (*Adapter, error) {
	return newAdapter(manifest, admission, proof, policy, false)
}

func newAdapter(manifest, admission, proof []byte, policy rv.Policy, historical bool) (*Adapter, error) {
	if len(manifest) > rv.MaxDocument || len(admission) > rv.MaxDocument {
		return nil, fmt.Errorf("invalid candidate size")
	}
	if _, err := rv.ParseManifest(manifest); err != nil {
		return nil, err
	}
	p, err := decodeProof(proof)
	if err != nil {
		return nil, err
	}
	if p.Schema == LegacyProofSchema && !historical {
		return nil, fmt.Errorf("current policy registry proof required; legacy evidence is historical only")
	}
	pb, err := rv.Canonical(policy)
	if err != nil {
		return nil, err
	}
	parsed, err := rv.ParsePolicy(pb)
	if err != nil {
		return nil, err
	}
	return &Adapter{manifest: bytes.Clone(manifest), admission: bytes.Clone(admission), proof: bytes.Clone(proof), policy: parsed, historical: historical, installation: historical}, nil
}

// VerifyHistoricalCheckpoint replays archived evidence at a recorded observation
// time. It deliberately returns no CheckpointVerifier: this is not a live
// authorization adapter and must never be used to authorize installation.
func VerifyHistoricalCheckpoint(ctx context.Context, manifest, admission, proof []byte, policy rv.Policy, req rv.GovernanceRequest, tr rv.ChainTrust, observedAt time.Time) (rv.Checkpoint, error) {
	a, err := newAdapter(manifest, admission, proof, policy, true)
	if err != nil {
		return rv.Checkpoint{}, err
	}
	return a.VerifyCheckpoint(ctx, req, tr, observedAt)
}

func (a *Adapter) VerifyCheckpoint(ctx context.Context, req rv.GovernanceRequest, tr rv.ChainTrust, now time.Time) (rv.Checkpoint, error) {
	fail := func(err error) (rv.Checkpoint, error) { return rv.Checkpoint{}, err }
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if a == nil {
		return fail(fmt.Errorf("missing governance adapter"))
	}
	if !a.historical && (!digestOK(tr.RegistryRootSHA256) || !digestOK(tr.RegistryRecordSHA256) || tr.MaxProofAge > time.Duration(rv.MaxLiveProofAgeSeconds)*time.Second) {
		return fail(fmt.Errorf("current enrolled registry root, record and bounded proof age required"))
	}
	p, err := decodeProof(a.proof)
	if err != nil {
		return fail(err)
	}
	admission, err := verifyReleaseInput(a.manifest, a.admission, a.policy, req, p.ProposalID, now)
	if err != nil {
		return fail(err)
	}
	governed := releaseVoteRequired(a.policy, req.Channel)
	applied := p.Schema == AppliedUpgradeProofSchema
	if a.completedOnly && !applied {
		return fail(fmt.Errorf("initial installation requires the latest completed upgrade"))
	}
	if applied && (!a.installation || !governed || req.Action != "software-upgrade") {
		return fail(fmt.Errorf("completed upgrade evidence is only valid for governed installation"))
	}
	if governed == (p.Schema == RegistryProofSchema) {
		return fail(fmt.Errorf("proof type differs from current policy's governance requirement"))
	}
	pin, bounds, err := chainTrust(tr)
	if err != nil {
		return fail(err)
	}
	var checkpoint cp.Checkpoint
	if governed {
		key := make([]byte, 9) // SDK proposal prefix 0 + big-endian ID.
		binary.BigEndian.PutUint64(key[1:], p.ProposalID)
		value, proven, err := cp.VerifyMembership(ctx, p.Proposal, req.ChainID, pin, bounds, now, "gov", key)
		if err != nil {
			return fail(fmt.Errorf("proposal membership: %w", err))
		}
		checkpoint = proven
		if err := verifyProposalMode(value, p.ProposalID, admission, checkpoint, applied); err != nil {
			return fail(err)
		}
	}
	if p.Schema != LegacyProofSchema {
		value, registryCheckpoint, err := cp.VerifyMembership(ctx, p.PolicyRegistry, req.ChainID, pin, bounds, now, "upside", []byte{rp.CurrentKey})
		if err != nil {
			return fail(fmt.Errorf("current policy registry membership: %w", err))
		}
		if governed && registryCheckpoint != checkpoint {
			return fail(fmt.Errorf("proposal and policy registry use different checkpoints"))
		}
		checkpoint = registryCheckpoint
		record, err := rp.ParseRecord(value)
		if err != nil {
			return fail(fmt.Errorf("current policy registry record: %w", err))
		}
		policyBytes, _ := rv.Canonical(a.policy)
		if tr.RegistryRootSHA256 != "" && (record.BootstrapSHA256 != tr.RegistryRootSHA256 || rv.Digest(value) != tr.RegistryRecordSHA256) {
			return fail(fmt.Errorf("current registry differs from enrolled root or adopted history"))
		}
		if !bytes.Equal(record.Policy, policyBytes) || rv.Digest(record.Policy) != req.PolicySHA256 {
			return fail(fmt.Errorf("release policy differs from current on-chain registry; adopt current authority before installing"))
		}
		if record.Sequence > 0 {
			applied, err := exactTime(record.AppliedAt)
			if err != nil || applied.After(checkpoint.Time) {
				return fail(fmt.Errorf("policy activation is after proven checkpoint"))
			}
		}
	} else if !a.historical {
		return fail(fmt.Errorf("current policy registry proof required"))
	}
	if applied {
		// SDK v0.2.0 stores completed upgrades at 0x01 || uint64(height) || name,
		// with value 0x01. The absent 0x02 boundary's immediate predecessor must
		// be this exact key: an older completed upgrade cannot be reinstalled.
		value, doneCheckpoint, err := cp.VerifyPredecessor(ctx, p.CompletedPlan, req.ChainID, pin, bounds, now, "upgrade", []byte{2}, completedPlanKey(admission.Proposal.Upgrade))
		if err != nil || !bytes.Equal(value, []byte{1}) || doneCheckpoint != checkpoint || uint64(admission.Proposal.Upgrade.Height) >= checkpoint.Height {
			return fail(fmt.Errorf("latest completed upgrade proof invalid or differs from admission/checkpoint"))
		}
	} else if governed && req.Action == "software-upgrade" {
		// cosmossdk.io/x/upgrade v0.2.0 stores the pending Plan at upgrade/0x00.
		value, planCheckpoint, err := cp.VerifyMembership(ctx, p.PendingPlan, req.ChainID, pin, bounds, now, "upgrade", []byte{0})
		if err != nil {
			return fail(fmt.Errorf("pending upgrade membership: %w", err))
		}
		if planCheckpoint != checkpoint {
			return fail(fmt.Errorf("proposal and pending plan use different checkpoints"))
		}
		var plan upgrade.Plan
		if err := proto.Unmarshal(value, &plan); err != nil {
			return fail(err)
		}
		if err := matchPlan(&plan, admission, checkpoint.Height); err != nil {
			return fail(err)
		}
	} else if !bytes.Equal(p.PendingPlan, []byte("null")) {
		return fail(fmt.Errorf("component release must not include an upgrade proof"))
	}
	return rv.Checkpoint{Height: int64(checkpoint.Height), Hash: checkpoint.Hash, Time: checkpoint.Time.UTC().Format(time.RFC3339Nano)}, nil
}

func verifyProposal(value []byte, id uint64, a rv.AdmissionBody, checkpoint cp.Checkpoint) error {
	return verifyProposalMode(value, id, a, checkpoint, false)
}

func verifyProposalMode(value []byte, id uint64, a rv.AdmissionBody, checkpoint cp.Checkpoint, applied bool) error {
	var p gov.Proposal
	if err := proto.Unmarshal(value, &p); err != nil {
		return err
	}
	if len(p.ProtoReflect().GetUnknown()) != 0 || p.Id != id || p.Status != gov.ProposalStatus_PROPOSAL_STATUS_PASSED || p.FailedReason != "" {
		return fmt.Errorf("proposal did not pass successfully under supported semantics")
	}
	if p.SubmitTime == nil || p.SubmitTime.CheckValid() != nil || p.VotingStartTime == nil || p.VotingStartTime.CheckValid() != nil || p.VotingEndTime == nil || p.VotingEndTime.CheckValid() != nil ||
		p.SubmitTime.AsTime().After(p.VotingStartTime.AsTime()) || !p.VotingEndTime.AsTime().After(p.VotingStartTime.AsTime()) || p.VotingEndTime.AsTime().After(checkpoint.Time) {
		return fmt.Errorf("proposal voting interval is not complete in authenticated chain time")
	}
	intent := rv.ProposalIntent{Title: p.Title, Summary: p.Summary, Metadata: p.Metadata, Expedited: p.Expedited}
	switch a.Action {
	case "component-release":
		if len(p.Messages) != 0 {
			return fmt.Errorf("component proposal contains messages")
		}
	case "software-upgrade":
		if len(p.Messages) != 1 || p.Messages[0] == nil || p.Messages[0].TypeUrl != "/cosmos.upgrade.v1beta1.MsgSoftwareUpgrade" || len(p.Messages[0].ProtoReflect().GetUnknown()) != 0 {
			return fmt.Errorf("proposal must contain exactly one supported software upgrade")
		}
		var msg upgrade.MsgSoftwareUpgrade
		if err := proto.Unmarshal(p.Messages[0].Value, &msg); err != nil {
			return err
		}
		if len(msg.ProtoReflect().GetUnknown()) != 0 || msg.Authority != a.Proposal.Upgrade.Authority {
			return fmt.Errorf("upgrade authority or semantics differ from admission")
		}
		planHeight := checkpoint.Height
		if applied {
			// Temporal eligibility is instead established by the latest completed
			// upgrade proof. All proposal/plan identity checks remain mandatory.
			planHeight = 0
		}
		if err := matchPlan(msg.Plan, a, planHeight); err != nil {
			return err
		}
		intent.Upgrade = rv.UpgradeIntent{Authority: msg.Authority, Name: msg.Plan.Name, Height: msg.Plan.Height}
	default:
		return fmt.Errorf("ineligible proposal action")
	}
	return a.MatchProposal(p.Proposer, p.SubmitTime.AsTime(), intent)
}

func completedPlanKey(plan rv.UpgradeIntent) []byte {
	key := make([]byte, 9+len(plan.Name))
	key[0] = 1
	binary.BigEndian.PutUint64(key[1:9], uint64(plan.Height))
	copy(key[9:], plan.Name)
	return key
}

func matchPlan(p *upgrade.Plan, a rv.AdmissionBody, height uint64) error {
	if p == nil {
		return fmt.Errorf("upgrade plan missing")
	}
	//lint:ignore SA1019 Explicitly reject deprecated client-state semantics.
	client := p.UpgradedClientState
	//lint:ignore SA1019 Only absent/zero legacy time is supported.
	legacyTime := p.Time
	if p.Name != a.Proposal.Upgrade.Name || p.Height != a.Proposal.Upgrade.Height || p.Height < 1 || uint64(p.Height) <= height || p.Info != a.Proposal.Metadata || client != nil || len(p.ProtoReflect().GetUnknown()) != 0 ||
		legacyTime != nil && (legacyTime.CheckValid() != nil || !legacyTime.AsTime().IsZero() || len(legacyTime.ProtoReflect().GetUnknown()) != 0) {
		return fmt.Errorf("upgrade plan differs from admission or activation already reached")
	}
	return nil
}
