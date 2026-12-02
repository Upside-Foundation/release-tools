# Upside release tools

The `releasestatus` Go module contains the release status and policy records,
signature checks, installation receipts, and CometBFT proof verification used
by the Upside daemon, CLI and release services. Its import path is
`github.com/Upside-Foundation/release-tools/releasestatus`.

Run `go test ./...` from `releasestatus/` in the development VM. The module
includes signed proof fixtures. The chain integration and live localnet
harness remain in the network repository.

Consumers pin an immutable module version and its Go checksums. This initial
extraction is local. Use a file-based Go proxy containing the exact module
revision until the repository is published. Builds use the consumer's own
`go.mod`, including its CometBFT fork selection.
