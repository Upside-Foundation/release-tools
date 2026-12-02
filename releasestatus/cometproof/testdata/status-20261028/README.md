# Historical status proof

Public evidence from the disposable three-validator localnet experiment on
28 October 2026. The validators and maintainer identities were temporary test
identities under one administrator. No private keys are included.

`bootstrap.json` binds the test authority and initial checkpoint.
`allowed-evidence.json` proves the first governance-executed current policy.
Tests replay it relative to its captured header time. It is not current evidence,
a production trust root, an official release, or proof of independent custody.

These artifacts predate the VM-only development rule. Replaying them offline in
a VM does not replace a fresh isolated localnet/CLI integration run.
