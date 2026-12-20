# Full rewrite completion gates

The executable registry is [project.json](project.json). Run
`python3 -B -m hia.tools.inventory --output INVENTORY.json` to recompute source
counts, supported HIA profiles and the primary server's actual Cargo dependency
closure. A profile's passing tests establish the behavior that those tests
executed. They do not establish replacement of an entire product or platform.

## Source owners and integration

The starting repository at `80f3725694008349f2e756ae5177ee1825521fa8`
has 53 Rust workspace crates and 1,199 Rust files under `crates/`, containing
711,903 physical lines including tests. The normal and target-specific path
dependency closure of `heptabao-server` has 12 crates. Development dependencies
are excluded. The [current runtime map](../docs/modules/CURRENT_RUNTIME_MAP.md)
identifies each actual owner.

Most initial HIA modules port standalone contract/model crates. In particular,
the running server's identity, KV, lease, namespace, token, policy and HTTP
implementations are internal server modules, separate from similarly named
workspace crates. The full rewrite must migrate both maintained surfaces and
their consumers. No percentage derived from module count or source lines is
accepted as product completion.

## Primary runtime surfaces now implemented as HIA kernels

The registry also contains ports of actual primary-runtime owners:

| Original source owner | Implemented bounded HIA surface | Integration still required |
| --- | --- | --- |
| Domain json.rs | Separate Reject/LastWins parsing and decoded lexical trees within 512 KiB / 8192 total input nodes / depth 32 | Original capacities, other JSON APIs, number/value lifecycle and service integration |
| Server auth.rs admission | Six complete expiry/revision/TTL pure functions | Actual CAS transactions, JSON fields, clock and authenticated service |
| Server auth.rs / auth_acl.rs | Rendered path matching/priority/capabilities and parameter decisions | Policy parser, identity projection, Principal and route authorization |
| Server auth_acl_template.rs | Complete selector/parts/render pure boundary | Authoritative Identity projection and full policy authorization |
| Server auth.rs / auth_acl_wrapping.rs evaluation | Complete capability/wrapping policy loops, original ordering, time/template/ACL composition and actual default fallback | Full Principal/Identity, parameter/control-group decisions, policy writes and production service |
| Server auth_acl_wrapping.rs | Original TTL bound merge and checks | Principal exemptions and actual request flow |
| Server auth_token_precision.rs / auth_policy_expiration.rs | Nanosecond arithmetic, authority distinction and validity predicates | Clock capture, parser/write admission and authenticated record selection |
| Server http.rs | Five original target/query/media/body-budget helpers | Full framing, JSON, transport and server entrypoint |
| Server http.rs RateLimiter | Complete constructor and explicit-time allow_at transitions with full u128 and 65,536 entries | Instant sampling, synchronization, listener and service integration |
| Server token-duration / HTTP scalar parsers | Complete signed integer and present wrapping-header TTL helpers | Token fields, header absence/framing and service integration |
| Server auth_token_duration.rs | Complete duration parser, original binary64 steps and exact error formatting | Capacity above 65,536 bytes, token-field/API selection and production integration |
| Server http_consistency_duration.rs | Complete listener-duration grammar, original 128-byte rule and 60-second budget | Listener configuration, clock/deadline capture, consistency waiting and production transport |
| Server http_consistency.rs RawHeaders | Complete default/push/finish, original base64 and IndexValue serde visitor | Authoritative observations, response index creation, waiting, HTTP framing and production listener |
| Server http_consistency.rs Settings / IndexValue / ResponseIndex / Headers | Complete defaults, checked listener settings, full-width index parsing and pure decision ordering | Live observations, actual clock/lock/sleep/deadlines, forwarding, response publication and production admit integration |
| Plugin contracts lib.rs / sdk_paths.rs | Descriptor/registry methods and complete SDK path rules | Persistent registry, generic payload ownership and SDK authorization |
| Plugin host lib.rs | Manifest, limits, sandbox, kind-operation sets and secret environment | Executable verification, process custody, provider calls and cleanup |
| Durable-service / server snapshot / Transit helpers | Original framed SHA256, recovery reference, snapshot sums and selected HMAC-SHA256 tag/verify | Full APIs, other algorithms, providers/key custody, machine timing and encrypted durability |

These entries use unchanged original Rust functions as differential oracles.
The constraints oracle uses actual pinned serde_json; the manifest oracle uses
actual pinned zeroize. The composed evaluation oracle also builds actual pinned
chrono and the complete original default-policy parser closure. Their source-build receipts are separate from HIA library
artifacts. The HTTP byte oracle declares its owning adapter and does not claim
original Rust Drop verification. Capacity, typed-wire admission and excluded
upstream owners are listed per profile in the registry and test ABI documents.
None of these entries makes a whole crate or production service complete.

The standalone model crate `heptabao-service-core` now has a bounded HIA
composition of its actual token, identity, namespace, policy, mount, KV,
telemetry, request registry and operator stores. It executes all four operations,
unknown-outcome recovery and three concrete post-commit hook behaviors. Its
[ABI](SERVICE_CORE_ABI.md) distinguishes original business-error mutations from
additional atomic profile refusals. This shared-native model does not replace
the separate primary server or arbitrary external commit callbacks.

The standalone `heptabao-kms-contracts` surface also has a bounded native
catalog and pure value/retry decisions. It preserves original state mutation
before generation-overflow errors and uses the unchanged complete KMS/domain
crates as its oracle. This contract port does not implement a provider,
cryptographic key custody, wrapped-payload ownership or a server integration.

## Outstanding product gates

| Gate | Concrete work and evidence needed |
| --- | --- |
| Full original behavior | Map every maintained crate/API and every client/platform surface to its HIA replacement; execute original regressions and independent comparisons. Explicit capacity changes remain API changes. |
| Primary service | Implement the current `heptabao-server` dispatcher, actual internal auth/ACL, identity, KV, lease, namespace and engine state. Prove that real entrypoints call HIA and that old paths no longer provide the behavior. |
| Native I/O and transport | Existing standalone ELFs include command/JSON/model filters and physical journal/restore components with a held directory owner. Network, HTTP/TLS, timers, provider transports and production dispatch still require declared effects, resource ownership and real process acceptance. |
| Secret and crypto ownership | Complete owned secret copying, Drop/zeroization, cryptographic providers, seals/rekey, key custody and plaintext release rules. Erasure of one current state buffer is narrower than erasure of caller copies or old snapshots. |
| Durability and recovery | Complete original-method qualification of finish_restore, implement publish_restore and immutable-object/public-owner interfaces, and migrate encrypted DurableService codecs, request ledgers, compaction, crash/restart recovery and backup/restore. Standalone physical components still require production Service callers. |
| HA and distributed state | Migrate concrete Raft runtime, mTLS peer transport, ReadIndex, membership and snapshots; execute partition, leader-change, duplicate and crash fault cases. |
| Provider and plugin compatibility | Preserve current KMS/Wrapper/gRPC, plugin process custody, PostgreSQL and online authentication protocols, including refusal, timeout, restart and cleanup semantics. |
| Client and platform boundaries | Migrate or explicitly retain supported Android, Chromium, Python SDK/CLI, Go bridge and SQL lifecycle owners. Execute real consumer contracts and the supported OS/architecture matrix. |
| Full acceptance and retirement | Run product compatibility/recovery/security gates on the replacement entrypoint, bind receipts to the exact candidate, and satisfy the repository's closure contract before retiring maintained legacy code. |

The [closure operating contract](../docs/execution/HEPTABAO_BLOCKER_CLOSURE_OPERATING_CONTRACT_V1.md)
continues to govern evidence. Kernel successes, queued jobs, historical passes,
new fixtures, source counts and local green reports cannot substitute for the
missing product observations.

## Compiler and runtime boundaries

The current registry pins Hepta
[`a4b61a87fb59eaa432f2aa37f43209624c90f853`](https://github.com/TrillionniumFoundation/Hepta/tree/a4b61a87fb59eaa432f2aa37f43209624c90f853).
Its complete source and qualification boundary is recorded under the typed native
module section below. The `29ce89e` cold and application observations in this
section are historical, source-bound observations.
Shared kernel libraries use its checked native backend and declared libc memory
imports. The standalone filters use the admitted selfhost compiler and its fixed
`selfhost_exec` syscall transport. Their artifact profiles remain distinct.

The [historical allocation probe](evidence/policy-cli-owned-allocation-blocker/README.md)
records diagnostic 64 under the earlier `dafd797` pin. The current qualified
compiler supports owned mmap/munmap execution. Actual independent ELF witnesses
now allocate and release buffers and execute the complete composed policy graph.
That graph additionally needs 51 explicit read reborrows at 48 calls in 14
functions. Public signatures and original business operations remain unchanged;
the new source-provenance tests reverse every edit to the exact original bytes.
The policy witness admits at most 1 MiB of combined framed input. It does not
establish a production policy CLI, the simultaneous maximum of separate ABI
buffers, or a complete standalone ServiceCore/network service. At that historical checkpoint, a separate recovery
executable ran full bounded resolve_unknown. The later complete handle
executable is described in the typed native module section below. LastWins already executed
under the earlier pin and uses fixed transport buffers instead of owned buffers.

`bootstrap_cli` retains the complete cold replay, fixed 180-second budget, full
qualification families and cleanup checks. The earlier pin's local timeout and
later 71.609-second success remain in the
[historical observation](evidence/cold-dafd797-ai395/observation.json).
The historical `29ce89e` pin's retained complete ai395 cold replay finished in 75.175 seconds
with all 5,149 nested checks passing, including 100 owned-executable checks.
This integration explicitly reuses that completed qualification and revalidates
its full nested report and all 1,138 source files. The
[recorded 29ce89e observation](evidence/cold-29ce89e-ai395/observation.json) distinguishes
the recorded fresh run from this reuse. A separate
[GitHub observation for e06dd82](evidence/ci-e06dd82/observation.json) now records
an actual fresh-source replay with 5,149 checks and the complete application
suite: 818 tests, 419,054 native calls, zero failures/errors/skips, and clean
unchanged source. Its commit/tree binding applies only to that recorded candidate.

GitHub Actions has a separate required observation: inspect the actual workflow
run conclusion for the candidate. A workflow definition or queued run is not a
remote pass. Local qualification receipts record source commit/tree, source
hashes, native image hashes, observed tests and failures; they retain
`whole_rewrite_complete=false` and `production_entrypoint_migrated=false`.

## Verification and publication

Each code batch is compiled and exercised before moving `main`. The GitHub Git
data tree must equal the locally committed tree. When qualification uses a
candidate GitHub commit before the ref update, a clean detached checkout of that
exact commit supplies the source binding. Publication uses an expected-parent
lease and a non-force update; a changed parent must be inspected and integrated.

Retained [local evidence](evidence/ee55721007858738b5e6b1a719a27ed286aefed1/README.md)
describes its recorded candidate. Current source can be later than those
receipts, so rerun the current gate before claiming its results for a new tree.

## Explicit owned regions and real-time host boundaries

[SecretValue owned-region APIs](SECRET_VALUE_OWNED_ABI.md) now execute internal
owned construction, copy/move/clone, returned loans and explicit destruction.
Tests observe initialized logical bytes immediately before actual shared-native
free. Automatic nominal custom Drop, foreign ownership and abnormal-exit erasure
remain outside this interface; no original crate is retired by this addition.

The actual HTTP execution-reserve helper now has a full-u64-offset native port,
compared to the unchanged original function using real std::time::Instant.
The production admit loop still owns multiple real clock samples, TLS deadline
scope, Service/HA locks and expiry checks, real observations, sleep after lock
release, authenticated forwarding, audit and response publication. Arithmetic
on supplied timestamps does not substitute for those effects.

## Complete-ServiceCore compilation blockers

The original mount router carried up to 23 values across seven blocks.
The source-preserving extraction now reduces the route/helper to at most
13 block/edge parameters. All 14 source modules verify together, with every
function/block/edge/operation arity at most 15. The
[reconstruction and execution evidence](evidence/mount-arity-refactor/README.md)
retains both original callsites, every public signature, the original validation
order and the complete original source identity. CI also rejects a changed
validation predicate even if its candidate source hash is updated.

This closes the mount block-width obstacle within the existing 16-argument
domain. The complete graph still contains 322 functions and 10,366 operations.
The current selfhost module limits of 128 functions and 8,192 instructions
remain unchanged. Natural typed object production/linking, explicit read
reborrows at existing mutable-to-read-only calls, and execution of full handle
through the resulting standalone artifact are the separate integration boundary
addressed by the later typed native module observations below.

The [complete handle snapshot command](SERVICE_HANDLE_COMMAND_ABI.md) is also
registered in the shared-native ServiceCore module. Its combined 1 MiB wire
contract and complete returned-state comparisons are explicit. This framing
integration does not close typed standalone module linking, the separate
primary server, encrypted storage or network/HA integration.

## Typed native module and complete handle boundary

The bounded handle process has a dedicated ordinary build path using immutable Hepta `a4b61a87fb59eaa432f2aa37f43209624c90f853`. Its source tree is exactly the tree admitted by the retained [complete source cold and normal post-cold observations](evidence/cold-core-loan-feature/observation.json). The retained cold ran before the remote commit metadata existed; the local and published commit IDs are recorded separately. Application CI performs its own fresh cold qualification on the published pin and requires both native component test families before running HeptaBao.

No original compiler capacity or budget is enlarged. The complete ServiceCore graph retains every function and business operation, with explicit non-escaping read reborrows, independently reversible source/Core provenance and typed imports. The resulting handle process and recovery process operate on complete caller snapshots. Setup/comparison calls and variable output capacities retain their stated shared/Core backend; actual ELF execution is recorded separately from shared-native call totals.

The [05b9cdc CI observation](evidence/ci-05b9cdc/observation.json) belongs to that exact earlier tree: 916 tests and 440,597 native calls. It also records two separate main-push cold timeouts; completed phases do not substitute for a missing final qualification report. Later candidates require their own complete source-bound CI evidence. The primary server, persistence, crypto custody, HA, platform matrix, clients and old-runtime retirement gates remain open.
