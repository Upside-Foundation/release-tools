# Governance proof verifier

This separate module implements `releaseverify.CheckpointVerifier` using signed
proposal admission, CometBFT headers and ICS23 membership proofs. It also checks
that a software upgrade is still scheduled at the same authenticated height.
Installation additionally supports proof of the latest completed upgrade through
`releaseclient update-install`; publication retains the pending-plan requirement.
See [completed-upgrade installation](https://github.com/Upside-Foundation/upside-network/blob/411a7c5644f8d3ebdaf2cb99f6d258cf81aee40e/docs/release-assurance/completed-upgrade-installation.md).
It shares the consensus proof core in `github.com/Upside-Foundation/release-tools/releasestatus/cometproof` with the CLI.

Dev and ungated testnet releases use current registry and witness proofs without
a proposal. They retain TUF, two-maintainer (including a non-author) and builder
approval checks. Testnet follows only the durably adopted gate; current registry
agreement remains mandatory after disabling it. See the managed client contract
for the pinned `registry_required` enrollment field and evidence formats.

See the [contract, commands and production limitations](https://github.com/Upside-Foundation/upside-network/blob/08b9997471a7cb68042d09355dad7be42afdd752/docs/release-assurance/governance-proof.md).
The read-only executable is `./cmd/releasegovernance`. The experimental
[`releaseclient`](https://github.com/Upside-Foundation/upside-network/blob/411a7c5644f8d3ebdaf2cb99f6d258cf81aee40e/docs/release-assurance/governed-client.md) adds pinned
profile enrollment, status, guarded updates and fresh-authorized installation.
Its incident and recovery operations inspect quarantine, review signed consent
without mutation, and apply two-maintainer recovery while retaining chain trust.
They never load private keys or authorize releases by themselves.
`releaseclient export-journal` retains a complete snapshot;
`releasegovernance review-journal` independently replays its pinned evidence
offline. See the [archive contract](https://github.com/Upside-Foundation/upside-network/blob/411a7c5644f8d3ebdaf2cb99f6d258cf81aee40e/docs/release-assurance/journal-archive.md).
Export preserves quarantine and the journal capacity limit. `review-rotation` and
`rotate-journal` require two signatures on the exact head and verified archive;
they retain all predecessors and incident/trust state. See [signed rotation](https://github.com/Upside-Foundation/upside-network/blob/411a7c5644f8d3ebdaf2cb99f6d258cf81aee40e/docs/release-assurance/journal-rotation.md).

`releaseclient adopt-policy`, `resume-policy` and `retry-policy` authenticate and
retain governed authority changes; see [policy adoption](https://github.com/Upside-Foundation/upside-network/blob/411a7c5644f8d3ebdaf2cb99f6d258cf81aee40e/docs/release-assurance/policy-adoption.md).
`releasegovernance review-policy` exposes the complete current/replacement policy
and signing bytes. `assemble-policy` verifies detached current-maintainer
signatures against the retained review fingerprint. These offline commands need
independently authenticated bootstrap/current-record pins and never load private
keys or establish that governance passed. `releaseclient export-policy-review`
can supply public retained policy evidence after adoption; `--review-state` and
its independently trusted fingerprint replace manual registry inputs. Export,
review and assembly enforce the original proof-age limit; export does not
refresh an old proof. `releaseclient refresh-policy` directly queries the enrolled
primary and witnesses for fresh proof of the exact adopted history, using the
durable attempt/store/acknowledgement flow. It cannot change policy or bypass
expired trust. Refresh events and archives use version 5; historical bytes remain
unchanged. See [review and assembly](https://github.com/Upside-Foundation/upside-network/blob/411a7c5644f8d3ebdaf2cb99f6d258cf81aee40e/docs/release-assurance/policy-review.md).

Portable signing uses `prepare-policy-signing`, `review-policy-signing`,
`prepare-policy-signing-receipt` and `check-policy-signing`. Requests carry public
review/evidence for one current maintainer; responses bind the existing policy
signature to the exact request with a separate signed receipt. All operations
recheck independent pins, scope, current authority and expiry. They neither read
keys nor invoke signing programs. See the [file exchange and limits](https://github.com/Upside-Foundation/upside-network/blob/411a7c5644f8d3ebdaf2cb99f6d258cf81aee40e/docs/release-assurance/portable-policy-signing.md).

Run builds/tests only inside
a verified isolated VM with reviewed pinned dependencies. From this module:

```sh
go test -mod=readonly -race ./...
go vet -mod=readonly ./...
go build -mod=readonly -trimpath -o /work/build/releasegovernance ./cmd/releasegovernance
go build -mod=readonly -trimpath -o /work/build/releaseclient ./cmd/releaseclient
```

Tests use public historical evidence from `testdata/consensus-status`
at its recorded time. They never install or execute historical artifacts.
`NewCollector` adds bounded live collection from a separately pinned primary and
one to three mandatory witnesses. `NewWitnessed` replays the resulting public
transcript without network access. See the contract for failure and trust rules.
`Monitor.Verifier` journals attempts and authenticated conflicts, blocks collection
after incomplete attempts or conflicts, and requires two maintainer signatures
to resume with the same retained trust. It checks freshness again after durable
writes. See [the recovery contract](https://github.com/Upside-Foundation/upside-network/blob/411a7c5644f8d3ebdaf2cb99f6d258cf81aee40e/docs/release-assurance/witness-recovery.md).
Production trust lifecycle, expired-trust recovery, indefinite retention/publication,
key custody and service deployment are still open. The local module replacements
are development wiring, not immutable published dependency versions.
