# Release verification prototype

First implementation slice of [ADR-009](https://github.com/Upside-Foundation/upside-network/blob/08b9997471a7cb68042d09355dad7be42afdd752/docs/release-assurance/adr-009.md)
and Loom task #54. The verifier and relay share the root Go module in this repository.

**This does not complete milestone M1 or enable production releases.** The command
verifies bytes; the experimental store saves/selects them and can install a complete
bundle into a new private directory with a receipt. It never runs artifacts or
replaces an existing installation. A [reusable governance adapter](governance/README.md)
now verifies signed admission and consensus proofs. Production trust enrollment,
publisher, signing service, wallet, emergency bypass and GitHub configuration are
not enabled.

## Implemented

- A canonical manifest binds exact source commits, input digests, final artifact
  names/hashes/lengths, chain, channel, eligible action, policy, expiry and transition.
  Trusted policy maps component names to repositories; candidates cannot substitute
  another repository or relabel network code as a component release.
- Two of exactly three maintainers approve it, including a non-author. At least two
  builders attest to the same complete manifest. Ed25519 signatures have separate
  maintainer and builder domains. Duplicate identities, keys and administrators
  cannot satisfy the threshold. Administrators are trusted policy assertions;
  software cannot prove that two machines have independent human control.
- Mainnet always requires a governance verifier. Testnet's optional gate adds
  governance to existing approvals. Dev releases still need approvals, but no vote.
  Dev **merge admission** is outside this module and remains governance-free.
- Upstream `go-tuf/v2 v2.4.2` verifies metadata, target bytes, expiration, rollback
  and root rotation. Publisher/TUF authority alone cannot authorize a release.
- An external root fingerprint and local policy establish trust. The private cache
  retains trusted roots and metadata across runs. Missing/expired metadata blocks
  verification. This code never disables verification or replaces working software.
- Complete artifact verification returns the verified bytes, avoiding a subsequent
  read from mutable publisher paths. Partial/mixed sets and extra local members fail.
  TUF downloads use a private temporary quarantine removed on return; the cache's
  predictable artifact-name paths are never installation output. An abrupt process
  termination may leave quarantine directories that must not be executed or trusted.

## Run

Run these commands only inside a verified isolated VM with the pinned Go 1.26.10
toolchain and verified dependencies already available offline.

```sh
cd releaseverify
GOTOOLCHAIN=local go test -race -count=1 -timeout=90s ./...
GOTOOLCHAIN=local go vet ./...
GOTOOLCHAIN=local go test -run='^$' -fuzz='^FuzzManifest$' -fuzztime=10s -parallel=2 .
GOTOOLCHAIN=local go build ./cmd/releaseverify
```

`releaseverify inspect --manifest FILE` validates structure and prints the digest
and compact proposal metadata. Its output explicitly does **not** grant authority.

`releaseverify verify` accepts `--policy`, `--root`, `--root-sha256`,
`--metadata-url`, `--targets-url`, `--cache`, `--digest`, `--chain`, `--channel`,
`--sequence` and `--previous`. All trust and transition arguments must come from
trusted local configuration or explicit operator selection. It prints a
`verified-not-installed` result only after all checks pass. Production CLI governed
channels currently fail with `authenticated governance verifier required`.

Use one process per cache, a private directory and trusted parent directories.
Do not use downloaded policy as a trust root. Deleting/replacing local cache or
resetting sequence/predecessor discards rollback protection. The command flags
are not a production state database. The separate experimental store below owns
transition state and locking. The separate
[`releaseclient`](https://github.com/Upside-Foundation/upside-network/blob/411a7c5644f8d3ebdaf2cb99f6d258cf81aee40e/docs/release-assurance/governed-client.md) now exposes
pinned enrollment, status, authenticated updates and governed installation.

## Installation receipts

`Store.Install` and `releaseverify install` derive a receipt from the active
verified bundle, copy its files to a new private destination, recheck their hashes
and authorization freshness, and publish `installation.json` last. The returned
receipt hash belongs in the CLI's trusted local configuration. Downloading a
receipt and hash together from a publisher does not establish that trust.

Governed installation requires a live `InstallRequest.Governance` verifier even
after a successful update. The trusted caller must use the monitor's guarded
collector. Authorization is refreshed before copying and again before receipt
publication, retaining accepted checkpoints without changing the release. The
lightweight `releaseverify` command has no monitor wiring, so its governed installs
fail closed. The separate `releaseclient` always supplies the guarded monitor;
ungoverned installs remain available through the existing path.

This first version requires a complete CLI/daemon bundle in one manifest, selects
one platform, and includes the declared dependencies. It rejects incomplete or
ambiguous sets and existing destinations. It does not combine independently
released components, execute payloads, unpack archives, or alter PATH/config.
See the [command, tests and limitations](https://github.com/Upside-Foundation/upside-network/blob/08b9997471a7cb68042d09355dad7be42afdd752/docs/release-assurance/verified-installation.md).

## Durable client state experiment

`InitializeStore` requires a new directory, canonical `Bootstrap` bytes, the initial
TUF root and an independently authenticated bootstrap SHA-256. The bundle binds
the channel, entire signing/component policy, initial root fingerprint, chain
checkpoint and explicit trust/freshness bounds. The trust period must be shorter
than the chain's unbonding period. There is no trust-on-first-download mode.

New enrollments use `upside-bootstrap/2`. Standalone offline operation explicitly
requires `standalone_dev: true` and is limited to dev. Managed enrollment pins
`deployment`, derives the exact registry root and caps live proof age at 300
seconds. Dev and ungated testnet must pin `registry_required: true`; testnet and
main cannot use the standalone verifier path. Version-1 stores remain readable
for status/evidence, but cannot authorize updates, installations or policy commits.
No automatic migration resets their trust or history.

`OpenStore` requires the same bootstrap fingerprint on every restart and takes an
exclusive process lock. `Store.Update` accepts a selected manifest digest and
repository URLs. It derives the next sequence and previous digest from stored
state; callers cannot reset them using command flags. Governed channels require
a `CheckpointVerifier` that authenticates the header transition and eligible
proposal against the persisted anchor. The new governance module implements this
interface; older localnet fixtures retain their historical test-only adapters.

The store commits refreshed TUF metadata before downloading payloads, so rejected
candidates do not discard a successful refresh's rollback memory. Metadata is
inside one atomic state record; missing cache files cannot silently establish a
new trust baseline. An interrupted/failed refresh does not commit partial metadata.
Only a complete successful refresh advances that metadata baseline.

Artifacts are written to a new private directory, synced and verified on disk.
Manifest expiration, metadata expiration and governance freshness are checked
again after network and disk work. A single atomic state replacement selects the
complete artifact directory and advances the release sequence, digest and verified
checkpoint together. Old artifact directories are retained. `Status` rechecks the
active files and reports their directory; it does not grant permission to run
package scripts or install unverified dependencies.

Tests cover process termination before/after the activation rename, concurrent
processes, missing/corrupt state, symlinks, rollback/replay, failed downloads,
expiration during staging, stale/conflicting checkpoints and actual TUF root key
rotation across restart. A live localnet test also persists a checkpoint derived
from real validator signatures and ICS23 proofs, reopens it and rejects replay.

This slice supports Linux and macOS local filesystems with working `flock`,
`fsync` and atomic same-filesystem rename. It trusts the local user, directory
ancestors and system clock. It cannot detect restoration of an entire old disk
snapshot or a local attacker who can rewrite both state and artifacts. Missing or
corrupt state fails closed; recovery never silently resets it. A persistence error
invalidates the handle because a rename may already have committed; reopen before
deciding what to do. Forced-exit tests do not simulate every storage/power failure.

Enrollment currently starts at sequence 1 from `genesis`. Bootstrapping existing
release history, periodic checkpoint advancement without a release, checkpoint
expiry recovery, policy/verifier rotation, witness checks, cleanup of abandoned
staging directories and a protected execution/installation adapter remain work.
An expired chain anchor blocks governed updates even if a remote node offers a
newer header. TUF root rotation is supported; it does not rotate signing policy.

## Real CLI experiment

The selected dependency is `github.com/cosmos/btcutil v1.0.5`, actually imported by
the CLI's Bech32 address code. It is publicly available; the CLI itself still has
its existing visibility. No repository was made public for this experiment.

```sh
python3 scripts/build_cli_pilot.py \
  --cli-repo /path/to/upside-cli \
  --commit dd84ec13cfadb98cb98ede45ff56bc88201c3121 \
  --output /path/to/new-experiment
RELEASE_PILOT_DIR=/path/to/new-experiment GOTOOLCHAIN=go1.26.10 \
  go test -race -count=1 -run TestRealCLICandidate -v .
```

Python 3.12+ is required. The script exports the pinned Git tree twice, uses separate
build directories/caches, pins Go 1.26.10, Linux amd64, CGO off and build flags,
verifies Go modules, records the module closure and hashes, and compares the final
CLI and dependency archive. It does not execute either build. Both builds use one
host and its shared module/toolchain cache, so they establish local repeatability
only. They are **not** independent builder evidence.

The integration test serves those exact bytes through a disposable local TUF
repository, verifies two maintainer and builder signatures, and checks the expected
governance request using a **test-only fixture**. Private test keys remain in memory.
It also proves that absent governance evidence fails. Public test evidence and
explicitly limited results are saved in the experiment directory. This is neither
a Cosmos vote nor a clean-machine installation.

The subsequent [localnet installation experiment](https://github.com/Upside-Foundation/upside-network/blob/08b9997471a7cb68042d09355dad7be42afdd752/tools/releaseverify/localnet/README.md#install-and-run-the-verified-cli-in-isolation)
connects a fresh Cosmos vote, current-time proof verification and TUF download to
a temporary CLI installation and offline container startup. It is opt-in and
test-only. The new installation command above copies verified store contents but
never runs payloads; the earlier experiment does not validate its receipt handoff.

## Protocol boundaries

Canonical bytes are compact Go `encoding/json` output for the declared structs,
in field order, followed by one newline. Array identities must be unique and sorted.
Decoding followed by exact re-encoding rejects duplicate/aliased fields, unknown
fields, alternate number encodings and trailing content. This is an explicit
versioned format, not RFC 8785. A change needs a schema version and renewed approvals.

Signatures cover a domain string (including its terminating NUL) followed by the
lowercase SHA-256 of the canonical manifest. The public keys/identity mapping come
from the separately trusted policy. Its own canonical digest must match the manifest.
Policy rotation and maintainer additions are not implemented; a candidate cannot
replace its policy. There is no hidden threshold reduction or recovery flag.

Proposal metadata is `upside-release/1 <manifest-sha256>` (81 bytes). Metadata alone
does not confer eligibility. `GovernanceVerifier` must authenticate final chain state,
an eligible passed action, Foundation admission, and this exact manifest/policy/
chain/channel/transition. Existing multi-RPC agreement in govmerge is deliberately
not connected as a proof verifier. Test fixtures must never become a production
adapter. Component releases cannot include the reserved network component.

Input and readiness digests commit to evidence; this first slice does not parse or
prove dependency closure, admission, author identity, build isolation, or compatibility
test completeness. Those facts must be established by the protected review/build
pipeline before its keys sign. Reproducibility cannot establish that approved source
or its compiler is free from malicious behavior.

All downloaded documents and targets are bounded: 1 MiB per release document,
256 MiB per artifact and 256 MiB total. The per-file limit accommodates the fresh
stripped Linux arm64 daemon (173,165,522 bytes); the aggregate limit is unchanged.
Boundary tests cover exact limits and one-byte overflow. The full network/WASM
platform matrix still needs a sizing review. HTTPS is required in the CLI;
loopback HTTP is available only to the library's explicit local-test option.

## Governance localnet

Signed pre-submission approval is implemented as a separate admission record.
It binds the manifest/transition, wallet, validity window and exact supported
proposal intent to two maintainer signatures, including a non-author. The
read-only `verify-admission` command requires an independently enrolled policy
fingerprint and explicit candidate/transition selection. Success does not claim
a passed vote or authorize a release. See the
[admission contract](https://github.com/Upside-Foundation/upside-network/blob/411a7c5644f8d3ebdaf2cb99f6d258cf81aee40e/docs/release-assurance/proposal-admission.md).

[The localnet experiment](https://github.com/Upside-Foundation/upside-network/blob/08b9997471a7cb68042d09355dad7be42afdd752/tools/releaseverify/localnet/README.md) adds real regular and expedited
votes on three disposable validators. Its original test-only adapter verifies validator
signatures and ICS23 proposal-state proofs, then checks the exact component
release intent and admitted submitter before calling the authorization verifier.
Recorded public evidence can be replayed in CI without node wallets or a running
chain. This remains separate from the production command and does not establish
production trust bootstrap or independent administration. The combined installer
test also checks the exact `MsgSoftwareUpgrade` authority, manifest, plan name and
future activation height; it does not execute the scheduled chain upgrade.

The newer consensus mode uses the reusable governance adapter for store activation.
It authenticates bootstrap enrollment and current plan membership as well as the
passed proposal. A live cancellation leaves the old proposal passed but blocks
authorization. See the [proof contract](https://github.com/Upside-Foundation/upside-network/blob/08b9997471a7cb68042d09355dad7be42afdd752/docs/release-assurance/governance-proof.md).

## Remaining M1 gates

1. Review the implemented admission contract and reusable consensus adapter;
   finish independent bootstrap acquisition, proof collection/retention, witnesses,
   freshness/recovery rules and protected installation integration.
2. Provision two builders under independent administration and independent signing
   custody. Re-run and attest to the real candidate without a shared administrator.
3. Implement scoped exact-byte publication with retry/completion semantics.
4. Review and integrate the experimental durable store with a protected installer;
   add trusted initial verifier delivery and governed verifier/policy updates.
   Verify before hooks run.
5. Complete admission/compatibility evidence validation, revocation/recovery cases,
   full independent review and clean-machine installation/attack demonstrations.

Upstream references: [go-tuf](https://github.com/theupdateframework/go-tuf),
[TUF metadata](https://theupdateframework.io/docs/metadata/).
