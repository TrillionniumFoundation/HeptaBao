# HeptaBao native HIA rewrite

This directory contains actual HIA Core v8 programs compiled directly to Linux
x86-64 machine code. The canonical language suffix is `.hepta`. These programs
are an incremental replacement of selected business kernels. **The full
HeptaBao rewrite and the production entrypoint migration are incomplete.**
The Rust service remains the product entrypoint. No legacy implementation or
historical acceptance evidence has been removed by this migration.

The [native journal session](journal/README.md) now includes explicit
`publish_checkpoint`, `initialize_empty` and `load` alongside open/create_new,
append, truncate, read and close. Checkpoint captures all six expected and
replacement artifacts, compares the actual current bytes in HIA, then prepares
and publishes the replacement in the original order. Every artifact retains
its 64 MiB bound. Later read or root errors retain priority over an earlier
byte mismatch, and every method result retains the same writer fence.

The checkpoint component passed all 25 original-Rust/native session methods:
295 paired outcomes and filesystem snapshots, 1,122 fence observations,
six actual 64 MiB inputs, final-byte mismatches in all three expected artifacts,
and real EPIPE cleanup. The 4,325-case Core/native checkpoint matrix and the
retained load, initialization, create_new, original-phase and transport matrices
passed against the same native build. The permanent gate adds the complete
phase matrix as its 26th method. Component results remain distinct from the
new commit's required complete CI and final artifact publication. All Rust
crates and the original production entrypoint remain in place.

## Build and execute

Prerequisites: Linux x86-64, Python 3.11 or newer for compilation and tests,
Git, and the GNU `ld` linker. The runtime artifacts contain native code for the
HIA operations; Python is a declared compiler/test transport dependency.

The compiler is pinned to Hepta commit
[`a4b61a87fb59eaa432f2aa37f43209624c90f853`](https://github.com/TrillionniumFoundation/Hepta/commit/a4b61a87fb59eaa432f2aa37f43209624c90f853).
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
source hashes, Core hashes, artifact hashes and the compiler pin. The build
receipt checks that its manifest and every linked HIA source retain the exact
bytes actually compiled, including repeated inputs across modules. It records
the source commit/tree and dirty state. This input binding does not claim that
every unrelated repository file was held unchanged during compilation. These are
native kernel libraries, not a replacement HTTP server or deployment package.

## Current implemented scope

| Module | HIA behavior | Remaining crate/product work |
| --- | --- | --- |
| Domain | Exact Id and CanonicalPath validation, bounded range validation, segment prefix checks, relative offsets, child-path byte construction, checked Tick addition, secret-length validation, range zeroization and equality | Complete JSON API and capacities, owned secret lifecycle, service integration |
| Policy | Validate full rule/assignment packets and evaluate original default-deny, path-segment and Sudo semantics | Full server policy language and service integration; bounded store implemented separately |
| Policy store | Insert/get/remove complete policy values and authorize through the original HIA policy kernel, with sorted IDs and preserved rule order | Capacity above 512 policies, 4096 total rules, 256 assigned IDs or 1 MiB; persistence and primary server integration |
| Token | Issue/validate/renew/revoke with exact revocation ticks and read-only expiration checks | Token debug redaction and current server integration |
| Token store | All five collection methods, real TokenId/entity/policy sets, sorted insertion, batch entity revocation and direct HIA lifecycle calls | Capacity above 128 tokens, 64 policies per token or 1 MiB, persistence and current server integration |
| Domain JSON | Strict original Reject and LastWins semantics in separate entries within the declared profile, decoded UTF-8 strings/keys, complete typed hierarchy and unchanged numeric lexemes | Original capacities and other JSON APIs, numeric conversion, owned secret lifecycle and server integration |
| KMS contracts | Actual catalog registration, capability/version/state decisions and lifecycle transitions; context, version, wrapped-length and retry-disposition rules | Provider calls, encryption, wrapped-payload ownership, persistence and server integration |
| Durable/server integrity helpers | Original length-framed SHA256, recovery reference and snapshot checksum format; selected Transit HMAC-SHA256 tag/verify branch | Other algorithms, full Transit and backup APIs, key custody, providers, encrypted durability and service integration |
| Primary-server auth admission | Six complete expiry/revision/TTL pure functions, full unsigned values and original error-side mutation | JSON fields, actual CAS transactions, lifecycle/authorization and persistent server integration |
| Primary-server ACL | Actual rendered-path validation/matching, five-level priority, identical-pattern capability union, deny and separate sudo grant | Policy language parser, composition with the template/constraints/time kernels, authentication and route integration |
| Primary-server identity templates | Actual selector parsing, template segmentation/path validation, ordered selectors and complete render options | Authoritative Identity projection, policy parser and authorization composition |
| Primary-server policy evaluation | Original capability/wrapping loops compose live policy/rule checks, template rendering and ACL decisions; missing-default fallback uses the actual 16 compiled rules | Full authentication/Principal/Identity, parameter and control-group decisions, policy writes, persistence and service entrypoint |
| Primary-server parameter and wrapping constraints | Actual selected-pattern constraint merging, typed deep/value matching, required/allowed/denied parameters and TTL bounds | JSON parsing and serialized-size admission, principal exemptions and authorization integration |
| Primary-server time | Nanosecond timestamp/duration arithmetic, coarse/precise authority distinctions, policy/rule expiry and service/batch validity predicates | Clock sampling, policy parsing, lease-record admission and authentication integration |
| Primary-server HTTP helpers | Actual query/logical-path decoding, URI escape checks, media matching and JSON ingress body budgets | Request framing, headers, JSON, authentication, sockets/TLS and production dispatch |
| Primary-server rate limiter | Complete original constructor and explicit-time token bucket transitions, full u128 and 65,536-entry capacity | Clock sampling, synchronized ownership, listener and response integration |
| Primary-server scalar parsing | Complete signed i64 radix/underscore grammar and present wrapping-header TTL semantics | Token fields, absent-header handling and HTTP integration |
| Primary-server duration parsing | Complete original duration parser, software binary64 operations and exact diagnostic bytes | Inputs above the bounded profile, token field selection and service integration |
| Plugin SDK paths | All five actual SDK metadata/path functions with radix precedence, login wildcard matching and LIST/SCAN normalization | Metadata parsing, principal admission and current server SDK routing |
| Plugin descriptor and registry | Descriptor constructors/getters and all six registry methods with real IDs, command, protocol, checksum, status and generation | Capacity above 512 records or 1 MiB, generic result payload ownership and persistent server integration |
| Plugin manifest and environment | Actual limits/sandbox/manifest constructors, kind-operation admission and complete 64-entry secret-environment insert/iteration | Executable verification, plugin process custody, provider transport, caller-copy lifecycle and server integration |
| Mount | Namespace-scoped longest-prefix routing, complete snapshot validation and route metadata | Current server integration; bounded store implemented separately |
| Retention | Full policy checks, saturating prune count and begin/seal/verify/fail backup coordinator with actual digest/receipt bytes | Physical backups, persistence, scheduler and service integration |
| Service request registry | All seven original methods, full request-key/binding bytes, four operation variants and original invariant-error mutations | Storage above 512 rows or 1 MiB; persistence and primary-server request ledger |
| ServiceCore model | Real HIA authentication/authorization/routing, four KV operations, request binding, unknown-outcome recovery, telemetry and three concrete hooks | Joint configuration above 1 MiB; arbitrary external callbacks, persistence/concurrency and the separate primary server |
| Operator outcomes and reconciliation | All three outcome constructors, every public action state, and record/get/resolve using complete request and recovery IDs | Capacity above 512 records, persistence and service integration |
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

The following earlier `dafd797` observations precede the current pin upgrade.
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
record. Operation 8 takes an exact 80-byte HBPTM001 time request in A and empty
B, returning the complete 32-byte time result. It uses explicit request time
and does not sample a clock. The response is `HBAORES1`, u32 business status, u32 payload
length and payload. Lifecycle responses include the full updated record. Envelope,
capacity and I/O failures use process exit codes 2, 3 and 4; unexpected arguments
use 64. The upstream syscall transport caps input/output/workspace at 1 MiB.

For operation 8, the result starts as 32 zero bytes. Core wire/business errors
return their original status with that zero result and transport exit zero;
outer envelope errors still produce no response. Full time wire/apply adapters
are byte-bound to the original HIA functions during build, with only the
already-proven request descriptor length and adapter call target changed.
The temporary request tail is cleared after evaluation. The native ELF, shared
HIA kernel and original Rust agree on 128 time-boundary requests across all
16 inner operations. Separate tests cover malformed inner packets, envelope
errors, complete mutable ranges and Core ownership closure.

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

## Historical compiler replay and retained evidence

After the initial local timeout, the earlier `dafd797` cold replay was executed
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

Application qualification uses at most two module processes. Large journal and
service fixtures start first; every discovered module still executes once and
the aggregate keeps deterministic module order. Fatal driver errors cancel
queued work, stop active owned process groups and reap their leaders. The
180-second module deadline and 5-second reap bound remain. This scheduling
occurs after cold qualification and does not change its two-oracle-worker cap,
180-second budget, compiler limits or qualification families. Reports record
the module worker limit and launch order. A cancelled or missing module cannot
contribute a successful aggregate.

## Primary-server parameter and wrapping constraints

`server_policy_constraints.hepta` implements the actual `Decision` parameter
and wrapping behavior in `auth_acl.rs` and `auth_acl_wrapping.rs`. It reuses
HIA ACL path matching and priority. Only identical highest-priority patterns
merge. Required keys remain case sensitive, allowed/denied keys use the
original ASCII normalization, empty candidate lists retain their original
meaning, and glob matching applies only at the original top level. Numeric
values never compare equal at this policy boundary, including inside nested
arrays/objects. This unusual original behavior is preserved.

The typed packet retains actual UTF-8 strings, arrays, sorted object keys and
finite binary64 bytes. Bounds are 4,096 nodes/rules, depth 32 and 1 MiB; each
typed candidate is limited to 16,384 bytes. That last wire bound is distinct
from the original parser's serialized-JSON length check, which remains upstream.
Wrapping merges the shortest nonzero bounds and preserves absent TTL versus
`Some(0)`. It runs before method/parameter checks. Only GET, HEAD, POST, PUT and
PATCH evaluate parameters, as in the original call graph. The 15,360 Rust
comparisons compile the unchanged methods against the real pinned
`serde_json::Value`; no replacement JSON value type supplies the answer.
See `tests/test_server_policy_constraints.py` for the complete ABI and scope.

## Primary-server nanosecond time semantics

`server_policy_time_apply` covers actual Timestamp, DurationNanos and
AuthorityTime arithmetic plus Deadline, Rule, Policy, service-token and
batch-token validity predicates. It keeps the original distinction between a
coarse clock and a precise observation: missing precise authority is an error,
not an invented clock value. Policy/precise expiration is inclusive at equality;
legacy coarse expiration remains exclusive. The batch predicate retains its
whole-second creation anchor. No valid-from policy field is invented.

The fixed 80-byte request and 32-byte output represent 16 operations, including
signed remaining-time truncation, duration rounding, checked overflow and
expiry-at-compile with an actual optional observation. Failed operations leave
all output bytes unchanged. The deterministic original-Rust corpus has 17,408
comparisons, with separate Core VM resource checks. Policy parsing, actual clock
sampling/advancement, strict-future write admission, lease-record admission and
full authentication remain outside this kernel. The full wire is in
`tests/test_server_policy_time.py`.

## Primary-server HTTP byte helpers

`server_http.hepta` implements five complete functions from the actual server's
`http.rs`: media matching, JSON ingress body budgets, URI escape validation,
query decoding and native logical-path decoding. These rules are distinct from
the standalone protocol crate. Exact decoded bytes, error precedence, query
plus handling, the no-percent logical-path fast path and the conditional encoded
length restriction are preserved. Output changes only after successful business
validation and sufficient capacity; every error preserves the complete output.
Decoder scratch is erased and released at normal exits.

Each input is bounded to 1 MiB. Non-ASCII alphanumeric classification is generated
from the actual Rust 1.95.0 compiler's Unicode 17.0.0 profile: 841 ranges, with all
1,114,112 code points compared by the differential suite. The original-function
corpus has 65,536 comparisons. The oracle's owning byte adapter does not certify
the original Rust zeroize Drop implementation; it compares the original byte
business functions. Request-head/header framing, JSON, tokens, authentication,
sockets/TLS and response writing remain product work. See
`tests/test_server_http.py` for the exact bounded profile.

## Plugin SDK paths, descriptors and registry

`plugin_paths.hepta` covers all five pure `sdk_paths.rs` functions used by the
primary server and plugin host. Root patterns retain literal radix behavior,
last duplicate precedence and longer exact-pattern shadowing; login paths retain
the separate wildcard pattern set, including empty-segment matches. LIST/SCAN
append a slash only when the original function does. HSP1 preserves up to 4,096
ordered patterns and 1 MiB. The original metadata limits remain boolean business
results, separate from packet admission. The actual-Rust corpus contains 25,714
comparisons. The format is in `tests/test_plugin_paths.py`.

`plugin_contracts.hepta` covers descriptor construction/replacement, all seven
getters and register/get/enable/disable/revoke/upgrade. Returned data retains
actual command bytes, ID, kind, 32-byte checksum, protocol, status and generation.
Replacement checks generation overflow; lifecycle updates saturate; upgrade
accepts a greater generation and does not add an extra increment. HPC1 permits
512 descriptors and 1 MiB including metadata. All 7,168 Rust comparisons use
the original crate implementation. Generic call-outcome payload ownership and
persistent integration remain separate. See `tests/test_plugin_contracts.py`.

## Plugin manifest and secret environment

`plugin_manifest.hepta` implements actual limit/sandbox/manifest admission,
operation names/tags, kind-operation capability sets and all secret-environment
construction/insertion/iteration semantics. It preserves the original
NotEnabled, CapabilityDenied, InvalidEnvironment, InvalidLimits error order.
The standalone sandbox constructor rejects an all-zero checksum; the manifest
constructor preserves the original public-field binding behavior without
silently re-running that constructor.

The environment uses a 4,624-byte index and a separate value pool up to 1 MiB,
retaining the full original 64 entries with 16 KiB per value. Values are actual
UTF-8 and may contain newlines; NUL and empty values are rejected. Replacement
at full entry capacity remains permitted, preserves sorted iteration and clears
unused tails after shrinking. Complete snapshot admission precedes mutation,
and errors preserve every mutable buffer. The 8,192 Rust comparisons link the
actual pinned `zeroize::Zeroizing<String>`. This does not establish zeroization
of arbitrary caller copies, plugin execution or provider memory. Exact packets
and error mappings are in `tests/test_plugin_manifest.py`.

## Preparing the additional original-Rust oracle dependencies

The complete suite needs Rust 1.95.0 plus real pinned serde_json dependencies
and zeroize. Fetching is explicit; each dependency preparation requires a new
output directory and verifies the upstream Git revision, clean source, Cargo
version/lock metadata, compiler identity and resulting library hash. Git source
pins are the integrity boundary; lockfile archive checksums are recorded metadata,
not a claim that a crates.io archive was downloaded and checked.

```sh
python3 -B -m hia.tests.server_policy_constraints_oracle \
  --rustc /path/to/rustc-1.95.0 --sources /new/serde-sources \
  --output /new/serde-deps --fetch
python3 -B -m hia.tests.plugin_manifest_rust_oracle \
  --rustc /path/to/rustc-1.95.0 --source /new/zeroize-source \
  --build-dependencies /new/zeroize-deps --fetch
export HEPTABAO_CONSTRAINTS_RUST_DEPS=/new/serde-deps
export HEPTABAO_PLUGIN_MANIFEST_DEPS=/new/zeroize-deps
```

Keep these variables when running the complete qualification shown above. The
workflow executes the same explicit preparation with Rust 1.95.0. These libraries
are oracle dependencies only; no Rust library is linked into the HIA artifacts.
The [fresh source-build observations](evidence/oracle-dependencies-fresh-source/README.md)
retain both successful explicit fetch/build executions, dependency verification
and a real linked Rust probe. They do not substitute for a candidate's complete
HIA application qualification or a GitHub workflow conclusion.

## Bounded mount uniqueness performance repair

A complete qualification found the existing 512-row maximum-field route exceeded
the original 5-second native deadline. The HIA validator now uses two private
row-offset arrays and a bottom-up merge sort over the actual namespace/path
bytes. Duplicate admission changes from O(n² × field length) to
O(n log n × field length), with at most 4,096 bytes of index memory. Original
row order, route offsets, all-field validation and output/error semantics remain.
Both arrays and loans close on each normal result; the store's existing two
route calls and the deadline are unchanged. The
[retained failure and repair observations](evidence/mount-index-qualification-repair/README.md)
include the old failed qualification and actual original-Rust regressions.

## Primary-server identity template rendering

`server_policy_template.hepta` ports the complete pure template boundary in
`auth_acl_template.rs`: field/selector parsing, parts, policy-path validation,
selector collection, render and render_with_options. Entity, alias, group ID,
group name, metadata and custom metadata retain their actual UTF-8 bytes.
Selector collections preserve order and duplicates. Only directive interiors
receive the original Rust Unicode trim. The complete template parses before
value lookup, so an early missing binding cannot hide later malformed syntax.

All eight option combinations preserve the original wildcard/slash/empty-value
behavior and error precedence. The original no-template fast path is retained,
including ordinary empty text and plain paths above the template-specific
length limit. Substitutions are not recursively expanded. The new HTV1 binding
snapshot contains up to 4,096 sorted unique key/value rows and 1 MiB, completely
admitted before business execution. Output is unchanged for errors and None;
success writes only the actual prefix. Private temporary bytes are cleared and
released at normal exits. Caller-owned snapshots have a separate lifecycle.

The 18,696 original-Rust comparisons compile the full unchanged template module
and source-bound auth helpers with the real zeroize dependency. Unicode trim
and control properties are checked against the actual Rust compiler. These
pure functions do not produce an authoritative Identity projection or replace
Principal/route authorization. `tests/test_server_policy_template.py` contains
the full wire, statuses, options and scope.

## Primary-server expiry, revision and TTL admission

`server_auth_admission.hepta` implements six complete pure functions from the
actual server `auth.rs`: checked_expiry, unlimited_zero, require_auth_revision,
require_absent_auth_revision, next_auth_revision and normalize_ttl. All scalar
values retain the original full u64 range. New typed-wire admission is separate
from business errors. `None` and `Some(0)` are distinct; revision zero advances
to two, and the maximum revision returns the original exhaustion error.

TTL normalization first replaces both zero inputs with their supplied defaults,
then checks the original limits. A business error preserves these original
mutations; adding a blanket rollback would change the Rust behavior. New wire
errors leave all bytes unchanged. The fixed-width ABI, original error mapping
and mutation rules are documented in `tests/test_server_auth_admission.py`.
The actual original six functions and MAX_TTL declaration are source-bound in
the Rust oracle. Its 11,264 comparisons cover expiry, revision, TTL and wire
admission. These helpers do not implement a mount CAS transaction, JSON field
parsing, authoritative clock sampling or the authenticated service itself.

## Native bounded JSON Reject decoder

`domain_json_decode` accepts raw JSON bytes and writes a real decoded tree. JSON
grammar, UTF-8, escapes and surrogate pairs execute in HIA. Duplicate keys are
checked after decoding and within each object. Parent/child/sibling relations,
decoded strings and decoded keys are actual output data. Numeric tokens retain
the original input ranges, including negative zero, fractions, exponents and
values outside machine integer ranges; no floating-point conversion occurs.
Consumers must retain the matching input while using those ranges.

The declared profile allows 512 KiB input, 8,192 value nodes and depth 32 with
root depth zero. The largest arena is 983,104 bytes; the private parser workspace
is 131,072 bytes. Parsing occurs in private buffers and only a successful arena
is copied into the caller's output. Errors preserve the full output; success
preserves its unused tail. Normal exits release both private allocations. This
ownership check does not establish secret erasure or equivalence to Rust Drop.
The header, 56-byte nodes, pool and error statuses are documented in
`tests/domain_json_support.py`.

The 15 parser functions are a project-local, exactly renamed copy of
`examples/hia_bootstrap/agent_data_json.hepta` at the pinned Hepta commit.
`tests/domain_json_provenance.json` binds upstream bytes, each permitted name
replacement, the resulting parser and the HIA publication wrapper. Tests repeat
the mapping and compare full bytes. The original complete domain `json.rs` is
compiled unchanged for the Rust oracle, using the real pinned serde_json and
zeroize dependencies. Its official serde_core traits are linked under the
serde extern name; no substitute Value, Number or trait implementation is used.

The 8,209 original-source comparisons observe actual decoded values and exact
number lexemes. This includes explicitly distinguished larger-profile inputs
that Rust accepts and this HIA profile refuses. LastWins has its own native entry
described below. Original 16/32 MiB capacities, deserialize, HA response helpers,
lossless-format decisions, Number conversion/classification, foreign Value
materialization and its sensitive lifecycle, and current server dispatch remain
separate work.

## Standalone raw JSON process

A second executable consumes raw JSON on stdin and writes the complete decoded
`HIADATA1` arena on stdout:

```sh
python3 -B -m hia.tools.build_json_cli --output ../heptabao-json
```

It uses the same admitted selfhost compiler and existing fixed stdin/stdout
transport. The delivered ELF runs with an empty PATH and no Python, Rust, libc,
linker or dynamic loader. Its 16 HIA functions consist of one process adapter
and the frozen, exactly renamed parser. Application parsing does not allocate:
the entry uses the transport's separate 1 MiB output and workspace buffers.

The input profile remains Reject, 512 KiB, 8,192 nodes and value depth 32. Exit
zero returns a real arena; grammar/Unicode/decoded-key duplicates exit 2 and
profile/capacity refusals exit 3, both with empty stdout. Arguments exit 64;
I/O or mmap failures exit 4. An I/O failure can follow a partial stdout write.
Numbers and literal nodes still reference the original input, which consumers
must retain while interpreting those ranges.

Entry admission requires output at least 983,104 bytes and workspace at least
131,072 bytes. A precheck refusal leaves both unchanged. After parsing, success
clears the complete workspace and unused output tail; failure clears both
working buffers. This dedicated process adapter writes into internal scratch
while parsing; its publication rule is no stdout on parse failure. The separate
shared `domain_json_decode` entry keeps its caller-output atomicity contract.

Sixteen required tests execute the actual ELF, including a copied standalone
binary, fixed-syscall confinement, original Rust/shared HIA comparisons, the
simultaneous maximum input/node profile, complete Core/native buffers and source
binding failures. Every process observation retains the five-second deadline.
Qualification records both executable builds with their application-source,
compiler, cold-report and final ELF identities. This process does not provide
LastWins, the original larger JSON capacities, foreign Value/Drop ownership,
network transport or the production service entrypoint.

## Standalone LastWins process

Build the separate native LastWins executable with the same qualified compiler:

```sh
python3 -B -m hia.tools.build_json_cli --duplicate-policy LastWins --output ../heptabao-json-lastwins
```

The resulting ELF reads one raw JSON document and writes a compact HIADATA1
arena without Python, Rust or libc at runtime. It uses fixed transport buffers:
512 KiB input, 8192 total input nodes, depth 32. Replaced values still count
toward admission. Numeric and literal ranges refer to the original input,
which the consumer must retain. Success clears workspace and output tail;
parse failure clears both working buffers and publishes no stdout. The atomic
library API and standalone owned-allocation evidence remain separate. The
subsequent `29ce89e` upgrade closes the backend allocation prerequisite through
actual independent ELF witnesses without broadening this JSON process ABI.

Twelve compaction helpers are shared between library and executable. Exact
selfhost call types require 38 internal `readbuf` declarations in five helpers
to become `mutbuf`; operations and control flow are unchanged. Provenance binds
the original and adapted functions. Qualification records Reject and LastWins
as separate executable profiles.

## Native LastWins JSON decoder

`domain_json_lastwins_decode` adds the original explicit LastWins policy as a
separate native entry. The frozen Reject parser and wrapper remain unchanged.
Two exactly recorded call redirects remove duplicate refusal from the initial
parser, while preserving complete grammar, Unicode and node construction. All
input values count toward the profile, including overwritten values and their
entire subtrees. Invalid or oversized old values cannot be hidden by a later
replacement.

The HIA reducer performs a stable bounded index merge sort using original parent
identity and complete decoded key bytes. Only equal keys inside the same object
are combined. It retains the last occurrence, propagates removed ancestor
markers, computes a complete old-to-new node map, then rewrites parents,
siblings, first-child links and child counts. Array elements remain distinct.
Kept strings and keys move left in source order into a compact pool; numbers
retain their exact original-input ranges. Publication checks the final retained
arena size. An overwritten near-limit string can therefore produce a correctly
small output without exposing obsolete nodes or strings.

The profile remains 512 KiB input, 8,192 total input value nodes and depth 32.
Every normal path after allocation clears the full private arena and workspace
before releasing their owners. This is distinct from Rust's replacement-time
Drop sequence, caller input erasure, Number ownership and abnormal-termination
guarantees. Those lifecycle and production obligations remain open.

Twenty-two tests include 8,209 actual original-Rust comparisons, full capacity
and overwritten-subtree boundaries, unchanged Reject behavior and Core
observations immediately before both private allocations are dropped. A
separate reviewer added 62 original-Rust comparisons and three complete
Core/native cleanup observations. No mismatch was found within this profile.
The source transformation, exact functions, public ABI and limitations are
recorded in `tests/domain_json_lastwins_provenance.json` and the companion
support module. The separate raw-JSON LastWins process above shares the same parser and compaction helpers.

## Native ServiceCore request registry

`service_request_registry` implements all seven original `RequestRegistry`
methods in `heptabao-service-core`: construction, counts, begin, abort,
mark-resolved, mark-unresolved and resolve-unresolved. The full key contains
principal, namespace and request IDs. The binding retains the original path,
operation, complete binary write value and full 64-bit optional version/CAS;
`None` and `Some(0)` remain distinct. Read, Write, Delete and List bindings all
remain representable.

The original business capacity counts unresolved plus resolved requests and
excludes pending requests. This capacity is retained as a full 64-bit value.
The separate HRG1 storage profile admits up to 512 rows and 1 MiB including
metadata. Keys are ordered by the three complete ID byte strings, independent
of encoded lengths. Duplicate detection and binding mismatch retain the
original lookup precedence. Additional wire/storage errors are atomic.

The original invariant errors can mutate state: mark-resolved removes pending
before detecting an already-resolved key; mark-unresolved removes pending and
replaces an existing unresolved binding before returning the invariant error;
resolve-unresolved removes the unresolved entry before detecting the resolved
collision. The HIA implementation and full-state differential tests preserve
these effects. Released state bytes and temporary owned binding copies are
cleared, without claiming to erase caller copies or prior snapshots.

The independent oracle compiles all eleven unchanged original source crates
needed by ServiceCore, including real `SecretValue` and its zeroization
implementation, and runs the original ServiceCore regressions. The ABI and
explicit capacity/error semantics are in `tests/test_service_request_registry.py`.
This registry still needs its ServiceCore caller. The primary Rust server owns
a separate durable request ledger; this module does not replace that ledger.

## Native operator outcomes and reconciliation

`operator_outcome_create` and `operator_outcome_action` implement the three
original outcome constructors and the complete public phase/commit/resolution
state space. Any resolved outcome returns `DoNotRetry`. Unresolved entered
outcomes with unknown commit state require authoritative readback. States
admitted by the original public fields remain representable, including
combinations not produced by the three constructors.

`operator_store_transition` implements record, get and resolve from
`heptabao-operator-api`. The HOS1 snapshot stores complete 136-byte records in
bytewise key order. Each key is the recovery reference when present, otherwise
the request ID, so distinct recovery references may share an external request
ID. The profile admits zero through 512 records. Duplicate, missing and
already-resolved errors retain original precedence; the separate capacity and
wire errors are explicit profile restrictions. Failed calls preserve state and
output. Successful lookup returns the complete record; other successful calls
clear the output buffer.

The independent oracle compiles the complete unchanged operator crate,
appends only a wire adapter, executes its original unit tests and calls its
actual constructors, action and collection methods. Native tests also cover
full-length IDs, sorted insertion, capacity boundaries and malformed snapshots.
The ABI is documented in `tests/test_operator.py`. This is an in-memory bounded
store; persistent operator recovery and the real service caller remain open.

## Native policy collection

`policy_store_insert`, `policy_store_get`, `policy_store_remove` and
`policy_store_authorize` implement the four original `PolicyStore` collection
methods. The HPS1 state embeds the existing complete policy table, keeps IDs
in bytewise BTreeMap order, and retains each policy's rule order and duplicate
rules. Reads and removals return complete policy values. Authorization calls
the existing native `policy_authorize` entry.

The declared profile admits 512 policies, 4096 total rules, 256 assigned IDs,
and 1 MiB of state including metadata. Duplicate and missing policy errors
precede additional capacity errors. Failed calls preserve all caller state and
output; successful removal compacts and clears released state bytes. The
independent oracle compiles the complete unchanged Rust policy crate and calls
its actual constructors and collection methods. ABI, errors and boundaries are
documented in `tests/test_policy_store.py`. The primary server has a separate
policy implementation whose parser, durability and integration remain open.

## Native KMS contract catalog

`kms_contracts` implements the actual `heptabao-kms-contracts` catalog methods
and pure value decisions. Seven public entries initialize and validate the
catalog, apply its seven operations, validate key versions and wrapped lengths,
validate a wrapping context, and select the original retry disposition. The
source links the existing domain identifier validator; it does not substitute
another identifier grammar.

The bounded `HBKMSC01` snapshot contains 1 to 512 fixed 96-byte records, sorted
by complete identifier bytes. Records retain the real key version, generation,
state, destruction deadline and five-bit capability set. A complete snapshot
check covers every live row, reserved byte and unused row. The 112-byte
`HBKMRQ01` command distinguishes registration, lookup, operation admission,
disable, enable, destruction scheduling and destruction. The companion test
module documents all offsets, statuses and exact output extents.

The original error ordering and mutations are retained. In particular,
disable, enable, schedule and destroy change the state before checking whether
the generation can increment. Generation overflow therefore returns the
original error with the changed state and old maximum generation, while leaving
the result buffer untouched. Successful operation admission also leaves that
buffer untouched. The new 512-record capacity refusal is a declared HIA profile
rule; it does not preempt the original missing-capability or duplicate-key
errors. Registration checks those original rules first.

Context validation keeps the namespace and purpose identifier decisions and
nonzero 32-byte associated-data digest. Key versions retain the full unsigned
64-bit domain. Wrapped-length validation enforces the original nonempty 2 MiB
limit without claiming payload construction or ownership. Retry disposition
preserves all original outcome/error combinations, including the distinction
between a known failure before provider entry and an unknown outcome requiring
reconciliation. The pure result does not execute a retry or contact a provider.

The differential oracle compiles the complete unchanged original KMS crate and
the complete real domain library, including its JSON and SecretValue owners,
against the actual pinned serde_json, serde_core and zeroize artifacts. It
appends only transport and bounded-snapshot adapters. Nineteen required tests
execute the four original KMS tests, 4,096 seeded catalog comparisons, all
capacity boundaries and capability/state decisions, unsigned limits and
Core/native observations. An independent review adds 43 actual original-Rust
comparisons and six Core/native observations. Provider execution, encryption,
key custody, full WrappedValue/Drop behavior, persistence and production
integration remain open.

## Composed primary-server policy evaluation

`server_policy_evaluation` ports the complete original
`AuthState::policy_allows_observed` and `wrapping_policy_allows` methods. Its
native calls compose the existing time, template, ACL and wrapping-constraint
kernels. Policy names are considered in the original order: sorted token policy
names, followed by sorted identity policy names. Namespace/name lookup, policy
and rule expiry, rendering errors, path specificity, identical-path unions and
the final boolean decision keep the original ordering. An error from an earlier
policy cannot be bypassed by a later grant.

An absent `default` policy loads the actual original default. The oracle
compiles `auth_default_policy.rs` with the unchanged original JSON/HCL policy
parser and control-stanza projection; the resulting 16 rules are compared with
the native default bytes. An explicitly stored default, including an expired
default, suppresses this fallback exactly as in the source. The native runtime
does not ask Rust or Python to parse or decide the request.

`HPEV0001` snapshots contain only the fields read by these two methods. They
are not a serialized replacement for all Policy, Principal or Identity state.
`HPER0001` requests carry the namespace, path, capability or wrapping TTL, the
two sorted assignment sets and explicit coarse/precise authority time. `HTV1`
bindings supply real decoded identity strings. The profile permits 128 policies,
1,024 rules, 1 MiB snapshot/request buffers, 128 names per assignment set and
128 identity bindings within 16,384 bytes. Full snapshot admission precedes the
business loop. Errors preserve the output; success writes the 16-byte result
and preserves the remainder. Private buffers are cleared and released on normal
returns.

The Rust comparison compiles the original decision methods, ACL/template
modules, real default compiler and the parser/time closure against actual
locked serde_json, zeroize and chrono dependencies. The dependency recipe
builds chrono 0.4.45, num-traits 0.2.19 and autocfg 1.5.1 from fixed clean Git
commits, executes required build scripts and binds the compiled artifact hashes.
Cargo.lock archive checksums are recorded as version metadata; this recipe's
source identity is the recorded Git commit. CI prepares these dependencies from
fresh directories and exports `HEPTABAO_POLICY_EVALUATION_DEPS`.

Twenty-one required tests include 6,144 seeded actual-original comparisons,
joint capacity boundaries, complete default-byte comparison, preserved first
errors and five Core/native resource observations. The five-second native call
deadline is unchanged. These two policy-stage booleans do not replace token
authentication, live Identity acquisition, namespace admission, parameter
constraints, control-group authorization, API policy writes, persistence or the
production service dispatcher.

## Native integrity bytes and selected Transit HMAC

Five `server_integrity` entries implement actual helpers from the primary
server and durable-service owners. `durable_digest32` retains the exact little
endian 64-bit length prefixes around the domain and payload. The recovery
reference keeps the original fixed domain, 32-byte binding and full unsigned
generation/intent sequence, then encodes the first 16 digest bytes as 32 lower
case hexadecimal bytes. Snapshot sums preserve all 152 output bytes, including
both digests, two spaces, the fixed filenames and final newlines.

The two Transit entries implement the original `sha2-256` HMAC branch over real
key, message and tag bytes. Keys longer than 64 bytes are hashed before forming
the original inner/outer pads. Verification returns the same boolean as the
original `verify_slice`, including non-32-byte tags. No host hash routine
computes application data. The five SHA256 functions are copied from the fixed
Hepta source with only the recorded module/function/call-name mapping; tests
reconstruct and compare the complete bytes and individual function hashes.

The durable profile permits domain and payload lengths totaling 512 KiB.
Metadata, HMAC keys, messages and supplied tags each permit 512 KiB. Fixed
binding/state digests retain their 32-byte types. Success writes only the
specified output and preserves its tail; normal errors preserve all output.
Private working buffers are explicitly cleared before normal release. These
observations do not establish machine constant-time behavior, Rust Drop
equivalence, caller-copy erasure or cleanup after abnormal termination.

The comparison oracle compiles the unchanged original helper spans. Its Transit
functions retain their complete original algorithm matches, although this HIA
profile selects only SHA256. Thirteen real Rust dependencies, including sha2
0.10.9, hmac 0.12.1 and sha3 0.10.9, are built from release archives whose SHA256
matches Cargo.lock. Every extracted source file is checked before and after
compilation, and artifact hashes are retained. The CI recipe recreates those
dependencies and exports `HEPTABAO_INTEGRITY_RUST_DEPS`.

Twenty required tests include 8,210 actual original-Rust comparisons, published
SHA/HMAC vectors, padding/key boundaries, full finite input profiles and eight
Core/native observations. The author observed 31 private buffers as all-zero
immediately before their actual Core drops. Independent review adds 60 original
Rust comparisons, eight admission checks and six complete Core/native cases,
and verifies all 13 dependency archives against their extracted sources. Full
Transit handling, other algorithms, backup containers, randomness, AES/AEAD,
providers, key custody and authenticated durable storage remain open.

## Native signed integers and wrapping-header TTL

`server_scalar_parsing_signed_int` preserves the complete original signed i64
parser: decimal mode, base-zero hexadecimal/binary/octal prefixes, legacy octal,
prefix underscores, signs and left-to-right syntax/overflow decisions. Values
retain the full two's-complement i64 range. The finite profile allows 65,536
input bytes. A valid UTF-8 non-ASCII character retains the original syntax error;
invalid UTF-8 is a separately identified byte-ABI error.

`server_scalar_parsing_wrap_ttl` ports the original parser for a present header
value. It retains the original ASCII/64-byte boundary, bare seconds, arbitrary
ordered and repeated h/m/s segments, checked unsigned arithmetic, terminal-digit
rule and 32-day limit. Its successful zero is `Some(0)`, with distinct semantics
from an absent header. It does not accept fractional values or silently round.

Both entries write exactly eight little endian result bytes on success and keep
the output tail unchanged. Errors preserve the entire output. The added output
admission precedes parsing; mode, encoding and profile errors remain separate
from the original syntax/range/HTTP errors. No dynamic HIA allocation is used.

The oracle compiles the complete unchanged token-duration and Go-quoting
modules, with the original alias, and the complete original HTTP ParseError
type/implementations, bad helper and wrapping parser. It checks every original
HTTP error field. Nineteen required tests include 4,096 seeded signed cases,
2,048 wrapping cases, the complete ASCII lexical class, full numeric/profile
boundaries and 14 Core/native/original observations. Independent review adds
78 Rust-oracle byte-ABI cases and seven Core/native cases. The complete
fractional duration parser is implemented separately below. Token field
handling, header presence/framing and service dispatch remain open.

## Native primary-server rate limiting

`server_rate_limit_apply` implements the original HTTP `RateLimiter::new` and
`allow_at` methods. The full constructor domain is retained: rates from 1 to
100,000, bursts from 1 to 1,000,000 and maximum entries from 64 to 65,536. The
actual defaults remain 200/400/4096. Four mutable pages of at most 1 MiB each
hold all 65,536 records without changing the native bridge's per-buffer limit.

Each call preserves complete unsigned 128-bit time and token fields. Paired
64-bit values and 32-bit multiplication limbs implement the original saturating
subtraction, multiplication and addition before the burst clamp and debit.
IPv4 and IPv6 retain their exact network bytes, Rust ordering and distinct
variants, including IPv4-mapped IPv6. Admission checks all records, ordering,
reserved bytes, page lengths and the entire unused tail before changing state.

The original mutation order matters. An existing peer never causes idle
collection. An absent peer causes collection only when the map is full; the
strict retention threshold is elapsed time below 60 seconds. Collection that
leaves the map full returns false while retaining the deletions. An insufficient
token result still updates refill and last time; a backward observation also
replaces the previous time. These are successful business results with state
changes. Wire, policy and output-admission errors preserve every mutable byte.

The seven-buffer ABI carries a 64-byte request, 64-byte state header, four
record pages and an output buffer. Status zero writes exactly 16 output bytes
and preserves the output tail. The header projects constructor-valid policy;
records retain full u128 values. A projected count may exceed the configured
maximum within physical capacity, allowing the original partial-collection
branch to be tested. `started: Instant` is not projected because `allow_at`
does not read it; this interface never fabricates a clock sample.

Eighteen tests include 6,144 original-Rust differential cases, complete
65,536-record insertion and collection across all page boundaries, and four
Core/native/resource checks. The oracle compiles the unchanged constants,
structs, full original implementation and default functions with real Rust
`BTreeMap`, `IpAddr` and u128 arithmetic. Independent review adds 91 complete
Rust-oracle observations and five Core comparisons, including full tables and
cross-page holes. All five Core cases allocate no owners and retain no loans.
The unchanged five-second native bound covered the measured cases. Clock
sampling, synchronization, listener behavior and production integration remain
open; the original in-memory limiter has no persistence API to retire here.

## Complete native duration parser and original floating results

`server_duration_parse` ports the complete original token-duration parser,
including empty input, signed integral seconds, days, all segment units,
fractional nanoseconds, signed i64 limits and exact error text. The two original
Unicode microsecond spellings remain distinct accepted byte sequences. Days
parsing retains its priority over the segment grammar. Both its Go Unicode
quote and the time parser's byte quote retain their original behavior, including
the latter's unescaped DEL byte. The Go print table is copied from the actual
742 original ranges, independently of the Python or host Unicode database.

The fixed HIA pin has no floating scalar opcode. Seven application helpers
therefore implement the original nonnegative binary64 operations using exact
significands and integer limbs. They preserve 106-bit multiplication, division,
guard/round/sticky bits, nearest-ties-even, subnormal values, positive infinity
and Rust's saturating conversion to u64. This is a software implementation of
the original floating operations, with rounding after each operation. It does
not claim general signed or NaN-payload arithmetic equivalence.

This distinction is observable: the original fraction
`0.999999999999999999999999s` evaluates to 1,000,000,000 nanoseconds after
binary64 rounding. Long runs of fractional leading zeroes can make the original
scale infinite; HIA retains that path and its resulting zero contribution.
The separate `server_duration_fraction_probe` diagnostic returns the actual
significant value, scale/ratio/product bit patterns, nanoseconds and converted
significant bits, so each original floating step can be compared directly.

The parser accepts at most 65,536 UTF-8 input bytes, 24 bytes to 1 MiB of output,
and 64 bytes to 1 MiB of caller workspace. Success and original business errors
write `HBDUR001`, a status and payload length, followed by the signed i64 result
or the exact original error text. Unused output bytes remain unchanged. Added
admission errors preserve output; early admission also preserves workspace.
After parsing begins, every normal return clears the complete workspace,
including a late output-capacity error. HIA performs no dynamic allocation.

Seventeen tests include 4,096 complete parser cases, 2,048 fraction bit-pattern
cases, 4,096 binary64 comparisons and 2,647 valid Unicode table boundary points.
Fourteen Core/native/original observations check results and resource state.
The oracle compiles the complete unchanged duration and Go-print modules and
original alias; the fraction observer compiles the exact original arithmetic
block. Independent review adds 551 original-Rust observations and seven Core
comparisons. Full 65,536-byte inputs and the 524,317-byte largest exercised
error payload execute within the unchanged five-second call bound. These are
finite comparisons, with token-field integration and production dispatch still
open.

## Native listener consistency-duration parsing

`server_consistency_duration_parse` implements the complete original listener
duration parser. Its grammar is distinct from token duration: only optional
plus, the literal zero special case and explicit time-unit segments are
accepted. The original 128-byte rule and 60-second budget remain business
checks. Full u64 overflow, per-segment error order, both microsecond spellings
and the original binary64 fractional results are retained. Four reused helpers
are bound to their complete earlier HIA bodies with only declared function and
call-name changes.

The three-buffer entry accepts UTF-8 input, output of at least eight bytes and
workspace of at least 48 bytes, each no larger than 1 MiB. Success writes one
little endian u64 nanosecond value and preserves the output tail. Both original
errors preserve all output. Every admitted normal return clears the entire
workspace; admission errors preserve both mutable buffers. Inputs above the
original 128-byte limit still receive the original invalid-duration result,
after UTF-8 admission. No dynamic HIA allocation occurs.

An independent review compiles the complete unchanged original Rust module.
Sixteen tests include 7,248 real Rust/native comparisons, 16 Core/native/original
observations and six explicitly separate Core-only over-extent checks. Exact
1 MiB buffers execute natively under the unchanged five-second call bound.
The first independent run's incorrect hand-written near-one-minute expectation
and its raw failure remain in the evidence folder; the original Rust and HIA
agreed, and only that test expectation was corrected. Listener configuration,
clock/deadline capture, consistency waiting and transport integration remain
open.

## Policy evaluation maximum-profile repair

A complete candidate run exposed a five-second timeout in the existing joint
maximum snapshot, rule and Identity-binding fixture. The fix builds a private
offset index after complete Identity-map admission and uses binary lookup of
the original sorted keys. Complete template-function source bindings preserve
parsing, rendering decisions and first-error order. The 1,032-byte private
index is cleared and released on every normal business return.

The final five-source graph also retains the native compiler's fixed limit of
16 parameters per function or block. Immutable render flags are recomputed
inside the rendering block instead of carried around the rule loop. The
original fixture and deadlines were not changed. Author and independent
measurements of that fixture were about 1.140 and 0.720 seconds respectively;
these measurements do not replace full candidate qualification or establish a
general timing guarantee. Failed and repaired observations are retained in
`evidence/policy-evaluation-performance-repair/`.

## Native consistency request-header state

The three `server_consistency_headers` entries implement complete original
`RawHeaders::default`, `push` and `finish` behavior. A canonical snapshot stores
the actual index and two possible policy strings; finish returns cluster/value
bytes, index presence, policy presence, await-state and fallback. Admission
checks the entire snapshot and unused tail before a decision. Original and
wire errors preserve every external mutable byte. Successful finish writes
only its used result prefix and preserves the output tail.

The original 12 KiB index limit, exact header names, policy cardinality and
first-error order remain. The base64 decoder retains required padding and
allowed nonzero trailing bits. Known JSON fields use the original strict
string rules; unknown fields retain the actual IgnoredAny rules and iterative
deep-container handling. No new depth-32 or depth-128 limit was introduced.
Duplicate fields, ASCII case matching, null behavior and the actual serde_json
arbitrary-precision Number visitor are compared against the original crates.

Native tests include 3,072 deterministic original-Rust cases and Core resource
observations for cleared private owners. The original 5-second native and
180-second worker limits remain. CI builds the real locked base64 and serde
closure from checksum-verified official archives and records its identity.

Snapshots are 32 bytes to 1 MiB. This covers the current HTTP reader's 16 KiB
header domain, while the original standalone policy-string API is unbounded.
The header profile does not replace HTTP framing, waiting, response metadata
production, caller-buffer Drop ownership or the production service. Complete
bounded Headers::decide and listener Settings helpers are implemented separately.

## Owned executable compiler upgrade

The earlier `29ce89e` pin added owned allocation to independent executables.
The current registry uses `a4b61a87fb59eaa432f2aa37f43209624c90f853`, as described
under complete bounded handle executable below. Its
retained full cold replay on ai395 completed in 75.175 seconds, passed all 5,149
nested checks and retained the 180-second budget. The
[recorded 29ce89e admission observation](evidence/cold-29ce89e-ai395/observation.json)
binds the 677,160-byte compiler, full nested report and 1,138 compiler source
files. This integration explicitly reuses that completed run. CI still performs
a fresh complete replay. Copied JSON/SHA primitives keep their original `dafd797`
source attribution and exact byte/hash checks.

The policy graph requires explicit read borrows around 48 calls with 51 mutable
arguments. The patch preserves all public signatures and business operations;
two regression tests reverse the edits to the complete original source and Core.
The HIA-only test framer is a bounded witness, not a production policy CLI.

## Bounded native ServiceCore composition

`service_core_handle` executes the original model's Read/Write/Delete/List flow
through fourteen HIA source modules. Authentication, effective policy union,
namespace qualification, mount routing, actual KV bytes, request binding,
post-commit outcomes and telemetry run in HIA. Its external ABI has eight
borrowed ranges; five read-only configuration stores share an explicitly bounded
1 MiB envelope. The [complete ABI](SERVICE_CORE_ABI.md) specifies formats,
statuses and every added capacity limit.

`service_core_resolve_unknown` preserves original reconciliation order. Business
errors publish preceding mutations, including consumed recovery sequences and
already committed KV operations. Additional profile errors instead roll back all
five operational snapshots and the FailOnce flag. Both paths preserve output on
failure. Every ServiceCore-owned temporary copy is cleared before drop; this
does not erase caller snapshots or durable storage.

The oracle compiles the complete original ServiceCore and dependency source,
reruns fourteen original regressions and compares full returned state. Native
and Core checks additionally cover profile refusal, the exact combined limit,
malformed inputs, mutation order and drop-time resource observations. The
primary server, external callbacks, concurrency, encrypted persistence and
network entrypoint still require migration.

## Native consistency settings and decisions

`server_consistency_decision` implements the five complete original Settings,
index and Headers::decide methods. The [ABI](SERVER_CONSISTENCY_DECISION_ABI.md)
retains full u64 counters, optional index presence, original error precedence,
listener-duration rounding, the minimum wait clamp and exact output-tail rules.
The response-index API keeps its original absence of the separate RawHeaders
12 KiB limit. All external borrowed extents retain the 1 MiB native bound.

Twenty component tests passed with 6,144 generated and 540 directed original-Rust
comparisons, 14 Core comparisons and 18 observed zeroed private-owner drops.
Real observations, clock sampling, admit/sleep/locking, transport deadlines,
forwarding and response publication remain production integration work.

The [exact e06dd82 GitHub observation](evidence/ci-e06dd82/observation.json)
records the preceding complete suite: 818 tests and 419,054 native calls with
zero failures, errors or skips, a clean unchanged source tree, and a fresh
29ce89e cold replay with 5,149 passing checks. This historical receipt identifies
its exact commit; later source trees need their own qualification.

## Standalone ServiceCore recovery executable

The [recovery process ABI](SERVICE_CORE_RECOVERY_CLI.md) exposes complete bounded
`resolve_unknown` as a source-bound HIA ELF. Full snapshots retain business-error
prefix mutations and atomic profile refusals within a combined 1 MiB packet.
The standard builder reconstructs the verified call closure and records every
reversible explicit read loan under unchanged compiler limits. CI runs original
Rust, shared HIA, Core and actual process comparisons and uploads the executable.
The later complete standalone `handle` artifact is described below; the primary
network service and encrypted persistent recovery still require migration.

## Scoped owned SecretValue and HTTP execution deadlines

`domain_secret_owned` adds internal owner-valued construction, move, clone,
clone_from, source-bound exposed loans, equality, redacted Debug and explicit
clear-before-drop. The [owned-region ABI](SECRET_VALUE_OWNED_ABI.md) exposes only
the scoped borrowed-byte copy entry. Real native allocator observations cover
1 MiB values and the original MAX+1 constructor rejection. Twenty-seven HIA
tests and all ten original domain regressions passed. Nominal custom Drop,
foreign owners, arbitrary formatting and broad storage integration remain open.

`server_http_execution_deadline_with_response_reserve` ports the entire original
HTTP response-reserve function. It accepts u64 nanosecond offsets from one real
host-selected monotonic origin. Ten tests include 6,940 original Rust/actual
Instant comparisons, 24 Core comparisons and the original regression. It does
not sample clocks or implement admit, locks, sleep or HTTP publication.

The [complete 3c608b4 GitHub run](evidence/ci-3c608b4/observation.json) records
838 tests and 425,766 native calls with zero failures/errors/skips. This is an
exact historical source binding, not evidence for later integration changes.

## Mount route arity and full native qualification

The mount router now extracts its original ordered row validation into a
read-only scalar helper. The complete ServiceCore graph verifies within the
unchanged 16-argument domain; no public signature, state layout, original
callsite or compiler limit changed. The retained
[mount evidence](evidence/mount-arity-refactor/README.md) records before/after
native, original Rust, Core and independent ELF-control observations.
Function/instruction limits and typed module linking remain separate work.

The recorded predecessor
[25451a4](https://github.com/TrillionniumFoundation/HeptaBao/commit/25451a4a50eededeb6b0951384dadb5dbf7422f1)
passed [GitHub run 49308568089](https://github.com/TrillionniumFoundation/HeptaBao/actions/runs/49308568089):
881 tests, 435,063 native calls and a fresh-source compiler replay with all
5,149 checks passing. [Its receipt](evidence/ci-25451a4/observation.json)
binds that exact commit/tree, full downloaded artifact and report hashes.
Those historical results do not qualify a later source tree.

## Complete handle snapshot command

The ServiceCore shared-native module now also exports the
[HHQ1/HHP1 handle command](SERVICE_HANDLE_COMMAND_ABI.md). HIA admits and copies
the complete request/configuration/state packet, calls the original composed
service, returns all mutable bytes and clears its eight private copies.
The permanent suite exercises original native/Rust trajectories and full Core
framing, ownership, capacity and u64-clock cases. Typed native module linking
and a separately executed standalone handle artifact remain distinct gates.

## Complete bounded handle executable

The fifth standalone entrypoint builds the complete `service_core_handle_command` graph as fourteen natural HCL1 native modules. The mapper checks the full Core graph, preserves all 323 functions and their original signatures, records reversible explicit read reborrows, and removes verifier-only import bodies before native object admission. The selected HIA object producer and linker emit the executable; its runtime uses Linux syscalls without Python, Rust, libc or a dynamic loader.

Build with the pinned compiler and its matching complete cold report:

```sh
python3 -B -m hia.tools.build_service_handle_cli --output /absolute/new/handle-cli
```

The builder consumes `HEPTABAO_HIA_TOOLCHAIN`, `HEPTABAO_HIA_COMPILER` and `HEPTABAO_HIA_COLD_REPORT`, refuses an existing output directory, and retains source/Core/module/object/link/ELF identities in `build.json`. [The handle CLI ABI](SERVICE_HANDLE_CLI_ABI.md) describes the combined 1 MiB HHQ1/HHP1 packet and exact error behavior. The [shared command ABI](SERVICE_HANDLE_COMMAND_ABI.md) retains its separate variable-output-capacity contract.

Permanent product tests execute handle and resolve operations through their respective ELF processes and feed the complete returned state into later trace steps. Shared HIA remains the setup and differential reference; variable outer output-capacity and pre-drop owner-byte observations remain shared/Core scope. Qualification reports record these backends separately. CI runs a fresh full compiler cold build, the mandatory normal object/linker test families, all application modules, and both complete service executable builds.

This snapshot command does not start the primary HTTP/TLS server or implement encrypted persistence, concurrent transactions, HA or external provider calls. Whole-rewrite and production-entrypoint flags remain false.
