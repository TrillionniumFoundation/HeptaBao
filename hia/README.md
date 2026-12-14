# HeptaBao native HIA rewrite

This directory contains actual HIA Core v8 programs compiled directly to Linux
x86-64 machine code. The canonical language suffix is `.hepta`. These programs
are an incremental replacement of selected business kernels. **The full
HeptaBao rewrite and the production entrypoint migration are incomplete.**
The Rust service remains the product entrypoint. No legacy implementation or
historical acceptance evidence has been removed by this migration.

## Build and execute

Prerequisites: Linux x86-64, Python 3.11 or newer for compilation and tests,
Git, and the GNU `ld` linker. The runtime artifacts contain native code for the
HIA operations; Python is a declared compiler/test transport dependency.

The compiler is pinned to Hepta commit
[`dafd797f12c3175241d5977166a243db51b2cea7`](https://github.com/TrillionniumFoundation/Hepta/commit/dafd797f12c3175241d5977166a243db51b2cea7).
Loading checks the exact commit, tracked source and importable untracked files.
No alternative compiler is selected after a refusal. Use `-B` to avoid adding
Python bytecode to the compiler checkout.

```sh
python3 -B -m hia.tools.toolchain fetch
python3 -B -m hia.tools.build --out ../heptabao-hia-build
python3 -B -m unittest hia.tests.test_domain hia.tests.test_lease hia.tests.test_policy hia.tests.test_native_bridge -v
HEPTABAO_RUSTC=/path/to/rustc python3 -B -m unittest hia.tests.test_rust_differential -v
```

`HEPTABAO_HIA_TOOLCHAIN` or `--toolchain` selects an existing checkout of the
same immutable compiler commit. `build` requires a new output directory and
produces a shared ELF library for each module and `build.json`, which binds
source hashes, Core hashes, artifact hashes and the compiler pin. These are
native kernel libraries, not a replacement HTTP server or deployment package.

## Current implemented scope

| Module | HIA behavior | Remaining crate/product work |
| --- | --- | --- |
| Domain | Exact Id and CanonicalPath validation, bounded range validation, segment prefix checks, relative offsets, child-path byte construction, checked Tick addition, secret-length validation, range zeroization and equality | JSON parser, owned secret lifecycle, service integration |
| Policy | Validate full rule/assignment packets and evaluate original default-deny, path-segment and Sudo semantics | Policy store mutations, full server policy language, service integration |
| Token | Issue/validate/renew/revoke with exact revocation ticks and read-only expiration checks | Token ID store, metadata, entity revocation, service integration |
| Mount | Namespace-scoped longest-prefix routing, complete snapshot validation and route metadata | Store mutations, service integration |
| Retention | Full policy checks, saturating prune count and begin/seal/verify/fail backup coordinator with actual digest/receipt bytes | Physical backups, persistence, scheduler and service integration |
| Lease | Issue, validate, legacy renew, bounded renew, revoke; full unsigned arithmetic, expiration and generation semantics | ID-indexed store, owner/scope metadata, prefix revocation, service integration |

`hia/project.json` names the supported build entrypoints. Helper symbols are
not additional supported product APIs. The domain prefix functions return
explicit `0` or `1`; invalid input is a high-bit error, which must never be
interpreted as truthy authorization. The HIA caller must compare to `1`.

The lease request and record are each exactly 32 bytes, with little-endian
unsigned fields. Their layouts and error mapping are documented in
`hia/tests/test_lease.py`. The implementation intentionally preserves the
original distinction: legacy renew marks expiration without incrementing the
generation, while bounded renew and validate increment on the first transition.
No malformed wire input may mutate its record.

## Validation and runtime boundaries

`NativeModule` builds the checked source itself, then invokes the actual ELF
in a separate process. It copies each supplied byte range into distinct owned
allocations, checks read-only inputs and surrounding canaries, and returns
mutable output bytes explicitly. Compilation is reused across bounded batches;
a native trap, child failure or deadline poisons the session and is never
silently retried. Buffer extents, scalar widths, ABI status and application
status are separate checks. The Core VM is an independent reference path and
is not the native execution path.

The first integrated local run covers 11 domain tests and 19 lease tests,
including all byte values in identifier positions, randomized path corpora,
full unsigned overflow boundaries, sticky expiration and atomic rejection.
Bridge controls additionally exercise actual native bounds traps and
nontermination deadlines. Passing these checks does not establish whole-crate
replacement, cross-platform execution, secret lifecycle security, external
provider compatibility or production qualification.

## Whole-project completion

The starting source at `80f3725694008349f2e756ae5177ee1825521fa8` contains
53 Rust workspace crates, 1,199 Rust files and 711,903 physical lines under
`crates/`, including tests. The main `heptabao-server` implementation is a
separate large surface from the smaller `heptabao-service-core` composition.
Migrating a domain or lease kernel does not switch that server to HIA.
Android, Chromium, Go bridges, Python clients, SQL integration and all required
compatibility lanes also need explicit migration or retained-interface decisions.
`rewrite_complete` and `production_entrypoint_migrated` stay false until those
requirements have executable evidence.

## Original-source differential execution

The Rust oracle compiles unchanged domain declarations and entire original
lease/policy modules. A test-only adapter exposes private lease record bytes and
calls the real methods. Policy packet marshalling constructs the real
`PolicyStore`, whose original `authorize` method supplies the business result.
No Rust code is linked into the HIA artifacts. The oracle requires an explicit
`HEPTABAO_RUSTC` or an available `rustc`; missing compilation is a failed gate,
not a skipped success. The local comparison used Rust 1.95.0.

The initial deterministic corpus contains 21,504 cases: 8,192 identifier/path,
2,048 prefix/relative, 1,024 child-path, 6,144 lease boundary transitions,
2,048 lease trajectory steps and 2,048 policy cases. Wire-only rejection checks
compare the test adapter contract; the preserved Rust methods remain the oracle
for business semantics. Invalid UTF-8 has separate HIA byte-admission tests
because the original Rust domain API accepts `String`.

The `HIA native kernels` workflow executes the full discovered HIA suite and
original-source comparisons on Ubuntu x86-64 with the immutable Hepta pin.
Workflow presence is not evidence that GitHub has allocated a runner or that
the current remote run passed; inspect the actual run conclusion.

`python3 -B -m hia.tools.inventory` recomputes the complete workspace
denominator and lists the remaining product gates. `--require-complete`
currently exits nonzero by design: a green kernel test suite is not full
rewrite completion. The inventory reports zero whole crates replaced until
complete replacement and integration have evidence.

## Memory and token semantics

`tick_checked_add` writes an eight-byte unsigned result only after validating
the output extent and checking the full `u64` sum. `secret_zeroize` clears the
provided byte range; this is a primitive, not an assertion that every secret
copy in the Rust service has been erased. `secret_equal` visits all bytes for
equal-length inputs and does not exit early on byte differences. No timing
side-channel or whole-process zeroization guarantee is inferred from that loop.

Token validation and renewal preserve the original nonsticky expiry: an expired
check leaves the token record unchanged, unlike lease validation. A separate
revocation flag distinguishes `Some(0)` from no revocation. The token oracle
compiles the original `TokenStore` methods and compares entire records. Mount
routing preserves namespace scope, enabled state, longest segment prefix,
backend/plugin identity, generation and the relative-path offset. Its snapshot
parser refuses all malformed trailing rows before writing output.

For a source-bound report of every discovered test and every completed native
bridge call, run:

```sh
HEPTABAO_RUSTC=/path/to/rustc python3 -B -m hia.tools.qualify --output ../heptabao-hia-qualification.json
```

A passing qualification requires executed tests, zero failures/errors/skips,
actual native calls and unchanged checked source during the run. The report
keeps `whole_rewrite_complete=false` and records a dirty working tree explicitly.

The token corpus adds 7,168 original-Rust comparisons; retention adds 7,680
(policy, prune, full coordinator transitions and continuous trajectories).
Retention handles all 32 digest bytes and preserves failure-side mutations: a
verify mismatch changes the state to Failed while preserving the receipt;
only successful seal increments generation. These are backup coordination
semantics and do not claim that a real backup was generated or restored.
