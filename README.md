# Upside release tools

`govmerge` reads governance decisions, verifies release candidates, and coordinates publication. `releaseverify` verifies manifests, signatures, installation metadata, and governance proofs. These packages belong to the root Go module. The separately versioned [releasestatus module](releasestatus/) defines the policy, receipt, and proof types shared with the chain and CLI.

Build and test from this checkout in the development VM with the pinned Go toolchain and verified dependencies available:

```sh
go build -mod=readonly -o /tmp/govmerge ./govmerge
go test -mod=readonly ./...
(cd releasestatus && go test -mod=readonly ./...)
```

The relay tests run against local fixtures. The optional live submission rehearsal also takes the node and relay binaries, a new capture directory, and `SUBMISSION_CAPTURE_SCRIPT` pointing to `tools/releaseverify/localnet/capture.py` from the selected network revision. The network repository owns the validator harness and pins the relay revision used by its workflows.

Until the local revisions are published, supply their exact Go module archives through an offline file proxy. Each consumer pins the shared module and its checksums in its own dependency files.
