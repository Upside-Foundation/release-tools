# Independent weak-key vectors

`weak-keys.json` contains 63 fixed Ed25519 encodings. Tests do not derive them
from the curve library being tested:

- Five small-order y coordinates, in both sign-bit forms, were checked against
  libsodium 1.0.18 `ge25519_has_small_order` (lines 1022–1074):
  https://github.com/jedisct1/libsodium/blob/1.0.18/src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c#L1022
- All 38 encodings with y in `[2^255 - 19, 2^255 - 1]`, in both sign-bit forms,
  exhaust the out-of-range field encodings. The identity and order-two points
  with sign bit one are also noncanonical (zero x cannot have sign bit one).
- `02` followed by 31 zero bytes is an off-curve encoding retained as a negative
  control. These classifications are independent of the policy parser.
- Fourteen mixed-order points are `B + iT` and `-B + iT`, for `i=1..7`, where
  `B` is the standard basepoint and `T` is the fixed order-eight `26e895...fc05`
  point above. `check_mixed_order.py` reproduces these bytes with Python integer
  arithmetic, independently of the production curve dependency. It checks
  on-curve decoding, `[8]Q != identity`, `[l]Q != identity`, and `[8l]Q = identity`
  for each result. Run this test-only oracle inside the offline VM. It is an
  independent arithmetic cross-check, not an external third-party audit.

The inspected libsodium source SHA-256 was
`40291bba865beab9817381460cda1d977a106c11cf4c393f854e25979d84bfc7`.
It was read as text only, not installed or executed. The existing generated
torsion/mixed-order tests remain supplemental coverage, not the external oracle.

The exact corpus SHA-256 is
`31c85eb25a1d4bd8b8294a2225d2a6e0a70e6fd55f539731544338ca5536e112`.
The shared parser test pins those bytes: 40 noncanonical and 23 canonical-invalid
cases. For all 40 noncanonical cases, it requires the canonicality error specifically.
This catches removal of the explicit check even when another subgroup check
would also reject the point. Independent cases run for both maintainer and
builder keys through parsing, stored records, bootstrap, replacement and replay,
plus chain import, stateless message validation and governance proposal admission.
Those outer boundaries assert rejection; checked import additionally requires a
key-specific error using an otherwise matching final-record expectation.
Canonical-invalid inputs must produce the precise weak-key parser error, so an
unrelated duplicate, malformed name or invalid encoding cannot mask the test.
Fixed `B` and `-B` positive controls must still be accepted. Their discrete
logarithms are known; these are test-only points, never production authorities.
