# Bounded HIA ServiceCore ABI

`hia/src/service_core.hepta` composes the actual HIA token, identity, namespace,
policy, mount, KV, telemetry, request-registry and reconciliation stores. It
implements all four original operations, `handle`, `resolve_unknown`, and HIA
state for Noop, FailOnce and AlwaysFail post-commit hooks. Python test support
only encodes requests, invokes native exports and observes returned snapshots.

## Public exports

```text
service_core_handle(q:readbuf, now:u64, configuration:readbuf,
  kv:mutbuf, telemetry:mutbuf, registry:mutbuf, reconciliation:mutbuf,
  control:mutbuf, out:mutbuf) -> u32

service_core_resolve_unknown(reference:readbuf, resolution:u8,
  registry:mutbuf, reconciliation:mutbuf, control:mutbuf, out:mutbuf) -> u32

service_core_control_init(hook:u8, state:mutbuf) -> u32
service_core_control_validate(state:readbuf) -> u32
```

`handle` uses eight borrowed ranges, within the fixed compiler's native byte-ABI
limit. All five configuration stores are read-only throughout the call. The HIA
wrapper creates private copies to call existing store interfaces and clears each
copy before dropping it. The five operational stores and output are staged
separately in HIA-owned buffers.

## Wire formats

Integers are unsigned little-endian. Reserved bytes and unused field tails must
be zero. IDs and paths retain the original domain grammar and error values.

| Packet | Header and payload |
| --- | --- |
| `HCF1` configuration | Header 32 bytes: magic at 0; five u32 lengths at 4/8/12/16/20; zero bytes 24..31. Complete token, identity, namespace, policy and mount snapshots follow in that order. No trailing padding. |
| `HSQ1` request | Header 32 bytes: operation u8 at 4; option u8 at 5; request/token/namespace ID lengths u8 at 6/7/8; zeros 9..11; path/value lengths u32 at 12/16; zeros 20..23; version-or-CAS u64 at 24. Actual ID, path and value bytes follow. |
| `HSO1` output | Header 16 bytes: kind u8 at 4; payload length u32 at 8; remaining header bytes zero. Completed payload is the complete existing KV output; Unknown payload is the actual recovery reference; Resolved has no payload. Successful output tail is zero. |
| `HSC1` control | Header 32 bytes: capacity u32 at 4; count u32 at 8; hook u8 at 12; failed u8 at 13; zeros 14..15; next sequence u64 at 16; zeros 24..31. Exactly `capacity * 272` row bytes follow. |

Operations are Read=0, Write=1, Delete=2, List=3. Only Read/Write accept an
option. `None` has option=0 and scalar=0; `Some(0)` remains distinct. Only Write
contains a value, and its `SecretValue` must be nonempty. Response kinds are
Read=1, Written=2, Deleted=3, Listed=4, Unknown=5, Resolved=6.

Each control row contains reference length u8 at 0, zero at 1, complete HRK1 key
length u16 at 2, zeros 4..7, reference[64] at 8 and complete HRK1 key[200] at 72.
Rows are strictly sorted by reference bytes. The map retains actual principal,
namespace and request IDs. It does not replace keys or bindings with hashes.
Hook values are Noop=0, FailOnce=1, AlwaysFail=2. Resolution values are
ConfirmedCommitted=1, ConfirmedNotCommitted=2, Compensated=3.

## Original errors and additional profile refusals

Service errors retain their enum order: Duplicate=1, BindingMismatch=2,
RegistrySaturated=3, RegistryInvariant=4, InvalidRegistryCapacity=5,
MissingRecoveryReference=6, RecoveryReferenceOverflow=7, Unauthorized=8,
UnsupportedBackend=9. Nested error tags are Domain=0x1000, Identity=0x2000,
Token=0x3000, Namespace=0x4000, Mount=0x5000, KV=0x6000,
Telemetry=0x7000 and Operator=0x8000, OR the original error index. Nested domain
errors propagate the Domain tag, including `NamespaceError::Domain`.

New bounded-profile refusals use `0x80000000 | (stage << 16) | code`. Stages are
outer=0, identity=2, token=3, namespace=4, mount=5, policy=6, KV=7, telemetry=8,
control=9, registry=10 and operator=11. Outer codes are invalid request/extent=1,
output capacity=2 and invalid configuration bundle=3. Other stage codes retain
their component's wire/capacity errors. Control uses invalid wire=1/capacity=2.

The complete configuration packet is limited to **1 MiB jointly**, a new
composition limit. The complete request, output and each operational state are
also limited to 1 MiB. Output must have at least 16 bytes; the KV operation may
need additional space before the final service envelope is built. Control has
0..512 slots, and every underlying store's existing profile bounds still apply.
Registry business capacity remains the original nonzero u64/usize value,
independent of physical row/body capacity.

## Publication and cleanup

Original business success and business errors publish all preceding real state
mutations. Authorization failure does not reserve a sequence. A KV error after
`begin` consumes its reserved sequence and aborts pending. A failed post-commit
hook leaves the actual KV commit, creates an unresolved binding and recovery
mapping, records an OutcomeRecord and emits the original telemetry event.
Later original errors preserve this prefix. `resolve_unknown` resolves the
operator record before resolving the registry and removing the recovery map.

Additional profile refusals discard **all five** staged operational stores,
including the sequence and FailOnce flag. This atomic refusal is an explicit
bounded adaptation; it is distinct from original business error side effects.
Every error preserves output. All service-owned temporary buffers are cleared
before drop; Core VM observations inspect their bytes at the actual drop site.
This does not erase caller snapshots or persistent storage.

## Validation and remaining scope

`test_service_core.py` covers actual native composition, complete output bytes,
all five state buffers, hook rollback, business error prefix effects, 256 malformed
requests, every component's invalid wire, the exact 1 MiB configuration boundary,
Core VM/native full-state parity, and temporary allocation cleanup.

`test_service_core_rust_differential.py` compiles all nine original Rust dependency
crates in full, uses actual serde/zeroize/SecretValue, reruns all 14 original
ServiceCore regressions, and compares complete state observations over fixed
traces, 1,024 seeded request steps and 256 seeded configuration steps. No Python
implementation supplies business outcomes or repairs HIA results.

This is a shared-native bounded service composition. The primary Rust server,
its persistence/network/crypto/concurrency integration and arbitrary external
post-commit callbacks remain separate work. This ABI does not establish a
standalone HIA server, unbounded stores, concurrent callback visibility or
equivalence to Rust destructor timing.
