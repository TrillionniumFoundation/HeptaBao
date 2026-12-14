# Complete local qualification: a4f5f27572065f7faa77d8d7fed65e6c94c2ec1e

All 537 discovered tests passed in the exact clean checkout, with 323,275
returned native bridge calls and zero failures, errors, skips, expected failures
or unexpected successes. Every isolated worker and the complete observation
multiset passed. Source commit, tree and hashes remained unchanged.

- Tree: `8ac73a3191e334f17afc93f71bd2387f95b3390f`
- Qualification SHA-256: `4729a8fd273e806b72957a83483792d3bbf469561449a0c1a28557b21c392f9e`
- Elapsed qualification: 247.149527 seconds

All 24 registered native libraries and 93 public entrypoints were then built
from the same candidate. Every linked HIA source and the manifest match the
qualification map. Both standalone profiles, domain-lifecycle-time and
raw-json-reject, have actual build receipts bound to the candidate's original
application bytes. Required tests execute their ELF images, including the
fixed-syscall confinement checks. An explicitly admitted same-pin complete
cold qualification supplies the compiler; this observation is separate from
fresh compiler replay and actual remote GitHub Actions results.

The prefixed next-lastwins and next-kms reviews are distinct observations for
subsequent uncommitted implementations. They do not extend this exact
candidate's implemented scope. Every later candidate needs its own complete gate.

Zero whole crates are retired. Full rewrite, production service migration,
external providers, network transport and durability gates remain open.
