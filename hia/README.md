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
| Token | Issue/validate/renew/revoke with exact revocation ticks and read-only expiration checks | Token debug redaction and current server integration |
| Token store | All five collection methods, real TokenId/entity/policy sets, sorted insertion, batch entity revocation and direct HIA lifecycle calls | Capacity above 128 tokens, 64 policies per token or 1 MiB, persistence and current server integration |
| Primary-server ACL | Actual rendered-path validation/matching, five-level priority, identical-pattern capability union, deny and separate sudo grant | Policy language parsing/templates/time/parameters/wrapping, authentication and route integration |
| Mount | Namespace-scoped longest-prefix routing, complete snapshot validation and route metadata | Current server integration; bounded store implemented separately |
| Retention | Full policy checks, saturating prune count and begin/seal/verify/fail backup coordinator with actual digest/receipt bytes | Physical backups, persistence, scheduler and service integration |
| Telemetry | Exact event labels, canonical last-value-wins inputs, all event getters, ordered append/count/get/events | Capacity above 128 events, current server metrics and durable audit integration |
| KV | Full bounded version history: CAS write/read/current/delete/undelete/destroy/list, actual values, compaction and tail erasure | Capacity above 1 MiB including metadata, durable encryption, concurrency and current server integration |
| Mount store | All four store methods, complete metadata, sorted insertion/removal, capacity reuse and original HIA route calls | Capacity above 512 mounts or 1 MiB, persistence and current server integration |
| Identity | All nine store methods: real entity/group/alias/policy bytes, bidirectional memberships, disabled state and sorted effective policy union | Capacity above 128 relation rows, persistence and server authorization integration |
| Namespace | Bounded full store: root/create/get/disable/seal, legacy and strict resolution, complete path qualification and sorted ID results | Capacity above 32 namespaces, persistence and main server integration |
| Protocol | Canonical target bytes, complete query validation/sorting, canonical comparison, methods and operation classification | HTTP framing, headers, deadlines, secret Drop and server integration |
| Lease | Issue, validate, legacy renew, bounded renew, revoke; full unsigned arithmetic, expiration and generation semantics | Current server integration; bounded store implemented separately |
| Lease store | All six methods with actual IDs, owners, scope, kind and HIA lifecycle calls, including prefix revocation and error-side expiry | Capacity above 512 records or 1 MiB, persistence and current server integration |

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
HEPTABAO_RUSTC=/path/to/rustc HEPTABAO_HIA_COMPILER=/path/to/qualified/compiler.bin HEPTABAO_HIA_COLD_REPORT=/path/to/complete/cold.json python3 -B -m hia.tools.qualify --output ../heptabao-hia-qualification.json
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

## Standalone HIA executable

`command.hepta` is a real application entrypoint compiled by the admitted HIA
selfhost compiler into a static Linux x86-64 ELF. It accepts one bounded binary
request on stdin and returns one binary response on stdout. Its domain,
lease/token lifecycle and backup coordinator operations execute without Python, Rust, libc or a dynamic
loader in the application process. Build custody and qualification still use
Python. This command filter is a migration entrypoint; the network service,
persistent storage and the main server remain outstanding.

A fresh pinned compiler replay and application build use:

```sh
python3 -B -m hia.tools.toolchain fetch
python3 -B -m hia.tools.bootstrap_cli --output ../heptabao-cli-bootstrap
export HEPTABAO_HIA_COMPILER="$(realpath ../heptabao-cli-bootstrap/compiler.bin)"
export HEPTABAO_HIA_COLD_REPORT="$(realpath ../heptabao-cli-bootstrap/cold.json)"
python3 -B -m hia.tools.build_cli --output ../heptabao-kernel
HEPTABAO_RUSTC=/path/to/rustc python3 -B -m hia.tools.qualify --output ../heptabao-qualification.json
```

The upstream complete cold replay includes B1/B2/B3, modified-source generations
and all qualification families under its fixed 180-second owner budget. A local
fresh replay exceeded that budget after 16 of 38 phases and did not publish a
compiler. Separately, an existing same-pin full cold qualification with 5,049
passing nested checks was admitted and used for actual CLI execution. These are
different observations. Explicit `--reuse-compiler` and `--reuse-cold-report`
options on `bootstrap_cli` validate retained complete evidence and record
`qualification_mode=reused-complete-cold`. CI calls fresh replay; failure cannot
silently select a prebuilt compiler or a subset report.

The packet ABI is `HBAOCMD1` followed by four little-endian u32 fields
`operation, A length, B length, reserved=0`, then A and B. Operations 1 and 2
validate ID/path in A and require empty B; operations 3 and 4 compute prefix
match/relative offset using A and B; operation 5 accepts a 32-byte lease request
and 32-byte record. Operation 6 takes the 32-byte token request and 40-byte
record; operation 7 takes the 64-byte backup request and 80-byte coordinator
record. The response is `HBAORES1`, u32 business status, u32 payload
length and payload. Lifecycle responses include the full updated record. Envelope,
capacity and I/O failures use process exit codes 2, 3 and 4; unexpected arguments
use 64. The upstream syscall transport caps input/output/workspace at 1 MiB.

Required CLI tests execute the actual copied ELF with empty PATH and apply an
additional seccomp restriction allowing only its fixed read/write/mmap/exit
transport plus execve. A native extra-syscall negative control must be killed;
unavailable confinement fails qualification. Optional ptrace diagnostics are
separate and are never counted as passed or silently skipped required tests.

Protocol adds 14,336 original-Rust value comparisons, and mount routing adds
3,072 original-Rust snapshot/output comparisons. Protocol differential extraction
retains exact original value functions and excludes secret-memory Drop and HTTP
framing. Complete memory ownership and HTTP integration remain separate gates.

## Bounded namespace store

`namespace_transition` performs all namespace state operations in HIA over real
ID, parent ID and path bytes. Its store has 1..32 slots, validates complete tree
relationships and unused bytes, and preserves exact legacy fallback versus
strict ancestor checks. Failure leaves both store and output unchanged; disable
and subtree seal use saturating generations. Seal returns actual IDs sorted by
bytes. The fixed packet formats and full slot layout are documented in
`tests/test_namespace.py`. These bounded-store decisions are explicit ABI
choices; they do not turn the original dynamic BTreeMap into a completed
unbounded replacement. The namespace differential corpus adds 5,120 actual
Rust comparisons, including continuous state trajectories and atomic errors.

## Bounded identity store

`identity_validate` and `identity_transition` implement the nine original store
methods, using 1..128 fixed relation rows containing actual IDs. The HBI1
snapshot validates all owners, reverse membership edges, global alias identity,
ordering, padding and unused slots before executing a request. Entity and group
names may share bytes; their original namespaces remain distinct. Disabled
entities still support the original reads and mutations and are refused only
where the original effective-policy method refuses them.

Effective policies are an actual sorted, deduplicated union. Group creation and
both membership directions preflight all capacity, so a failed operation cannot
publish half a relationship. Existing memberships and policy attachments remain
idempotent when capacity is full. `tests/test_identity.py` defines every wire
field; new profile errors 8/9/10 distinguish wire, capacity and output extent
from original errors 1..7. The complete original Rust identity module supplies
7,168 differential results, comparing full state and output bytes.

## Packed KV and mount stores

The KV profile stores real paths, ticks, versions and binary values. Failed CAS
publishes no ghost key. Batch destruction prechecks every requested version,
counts duplicates once, compacts removed bytes and zeroes the released tail.
Listing preserves original inclusion of deleted/destroyed keys. The 1 MiB state
limit includes metadata: a maximum-size 1 MiB secret cannot fit and receives
capacity result 259. Caller inputs and earlier snapshots remain caller-owned;
current-state erasure does not claim destruction of every copy. The 5,376 Rust
comparisons exclude domain Drop/JSON while using the original entire KV module.

The HMS1 mount store wraps the existing HBM1 table. HIA owned buffers and loans
call the original HIA route function directly for snapshot admission and routing.
The store supports mount, set_enabled, unmount and route, complete plugin metadata,
saturating generations and actual capacity reuse. Its 5,120 Rust comparisons
check complete states/results and failure atomicity. Maximum combined tests use
512 records with all ID, namespace, path and plugin fields at their limits.

Full formats and profile errors are documented in `tests/test_kv.py` and
`tests/test_mount_store.py`. The [migration gates](MIGRATION_GATES.md) distinguish
these standalone crate profiles from the primary server's actual runtime owners.

## Bounded telemetry events and storage

The event constructor retains actual name and label bytes, applies the exact
six-key allowlist and preserves BTreeMap last-value-wins input semantics. All
720 six-label permutations and all 64 subsets execute in native tests. Label
values keep the original domain ID rules. The HBT1 store preserves event order
and duplicates, validates its complete snapshot, and returns actual event bytes.
The profile has 1..128 events. Its 7,168 original-Rust comparisons cover event
construction/getters, complete stores, continuous appends and malformed state.
`tests/test_telemetry.py` defines the HBL1/HBE1/HBT1/HBS1 packets. This in-memory
store is separate from current server metrics or a durable audit sink.

## Bounded token metadata store

`token_store_transition` implements all five original standalone TokenStore
methods, including `revoke_entity`, over real token/entity IDs and complete sorted
policy sets. It calls the published `token_transition` through exact owned
request/record buffers for every lifecycle decision. Collection mutation stays
atomic after complete snapshot admission. Expiry remains read-only, a zero
revocation tick remains distinct from no revocation, generation saturates, and
revocation retains records and their capacity. The profile permits 128 tokens,
64 policies per token and 1 MiB including metadata. The 5,120 original-Rust
comparisons include full metadata, continuous traces and maximum combined
boundaries. `tests/test_token_store.py` specifies HTS1 and the 4320/4352-byte
request/output packets. This standalone model does not replace server token
handlers or persistent key custody.

## Primary-server ACL decision kernels

`server_acl.hepta` ports the actual production `auth.rs`/`auth_acl.rs` decision
surface, separate from the standalone policy crate. Its six exports validate
rendered paths, match wildcard segments, compare all five rule priorities,
validate a complete rule packet, evaluate capabilities and inspect the selected
rule. Only the highest-priority matching pattern contributes; capabilities merge
only among identical selected patterns, and deny overrides that union. Sudo is
a separate required grant and does not supply the requested ordinary capability.
All nine original capability names and exact UTF-8 byte semantics are retained.

HBACL001 accepts at most 4,096 already selected live/rendered rules and 1 MiB.
Original functions are compiled verbatim by the Rust oracle for 26,624 comparisons,
including every capability subset and sudo combination. Exact maximum-packet
and complete-output atomicity cases also execute. The packet deliberately does
not represent JSON/HCL parsing, identity rendering, validity selection, parameter
or wrapping constraints, authentication or full route authorization. These
remain explicit integration gates. Full ABI and error precedence are specified
in `tests/test_server_acl.py`.

## Bounded lease metadata store

`lease_store_transition` implements all six original LeaseStore methods over
actual lease IDs, owner IDs, canonical scope and Secret/Authentication kind.
It reuses `transition` through exact owned 32-byte request/record buffers.
Validate, legacy renew and bounded renew retain their distinct expiry-side
mutations and generation increments; an Expired error can legitimately change
state while leaving output untouched. Other failures preserve both buffers.
The complete snapshot and unused tail validate before any prefix revocation.
A validation-only lifecycle call uses a private copy and cannot persist expiry.

HLS1 permits 512 records and 1 MiB including metadata, with 1,184-byte requests
and 1,216-byte outputs. Revoke ignores the supplied clock as the original does;
prefix revocation matches actual path segments, skips terminal states and returns
the exact new revocation count. All six methods, continuous state trajectories,
wire errors and maximum combined fields are compared in 5,120 actual original-Rust
cases. `tests/test_lease_store.py` specifies the complete format and error order.
These bounded standalone models do not establish current server lease integration.

## Fresh compiler replay and retained evidence

After the initial local timeout, the complete fixed-pin cold replay was executed
on the configured Linux x86-64 ai395 host. It completed in 71.609 seconds with
all 5,049 nested checks passing, retaining the upstream 180-second budget,
source isolation, B1/B2/B3 and modified-source generations. No existing compiler
image or subset report was selected. The
[execution observation](evidence/cold-dafd797-ai395/observation.json) binds the
original reports and compiler by SHA-256 and records their retained archive.
This is separate from the local application qualifications, which explicitly
reuse an admitted earlier complete same-pin compiler qualification.

Explicit bootstrap reuse now preserves the exact nested report alongside the
unaltered cold report and compiler. The nested bytes must match the hash already
recorded in the cold report; a changed copy is refused even if another original
is available. Fresh replay still requires its actual newly produced nested
report. Original removal, changed/missing evidence and subsequent reuse have
executed regressions. GitHub workflow runs still require their own conclusions.

## Complete qualification with isolated test processes

The default `hia.tools.qualify` executes every discovered test module in a fresh
owned process. The aggregate requires the exact complete test-ID multiset,
matching source commit/tree/hashes, a clean unchanged checkout, zero failures,
errors or skips, and actual native calls across the complete suite. Individual
module reports explicitly say `complete_suite=false`; they cannot stand in for
the aggregate. Logs, hashes, return codes and observed memory peaks are retained
per module. An interrupted run never counts as a pass, and prior reports are not
silently reused. This bounds retained Python/compiler state between modules.
The compiler cold-replay budget and qualification families are unchanged.
`--in-process` remains an explicitly selected diagnostic mode.

The aggregate binds every Rust source and Cargo manifest in the maintained
workspace, including original consumer files outside a selected module's owner.
Both execution modes require every selected test to have a successful observation;
expected failures and unexpected successes are explicit nonpassing outcomes.
Project bytecode is refused, and workers use a new empty pycache prefix with -B.
Workers bind their parent lifetime, remain in owned process groups, and receive
private temporary directories cleaned by the parent after every observed exit.
The parent retains exit status before releasing the process-group leader.
