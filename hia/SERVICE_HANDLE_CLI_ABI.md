# Complete ServiceCore handle snapshot command

`heptabao-handle` executes the complete HIA `service_core_handle` path for one
snapshot request. It includes authentication, identity and policy checks,
namespace and mount resolution, the selected in-memory engine operation,
request-registry transitions, reconciliation, hooks, and telemetry represented
by the existing bounded ServiceCore ABI.

The command runs as a static Linux x86-64 ELF. It accepts no command-line
arguments, reads one frame from standard input, writes one response frame to
standard output, and exits. It does not open a network listener or own durable
snapshot storage. The caller owns storage and coordination of the snapshots.

## Build and run

Run from the HeptaBao checkout with the repository's pinned Hepta checkout and
its matching complete cold qualification:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m hia.tools.build_service_handle_cli \
  --toolchain /path/to/pinned/Hepta \
  --compiler /path/to/qualification.evidence/B3.image.bin \
  --cold-report /path/to/cold.json \
  --output /path/to/new-output-directory

/path/to/new-output-directory/heptabao-handle < request.hhq > response.hhp
```

The output directory must not exist. The optional environment variables
`HEPTABAO_HIA_COMPILER` and `HEPTABAO_HIA_COLD_REPORT` provide the same explicit
inputs when the corresponding command-line options are omitted. Toolchain
selection continues to use the normal HeptaBao toolchain loader and pin.

The builder first admits the complete cold source contract. It invokes the
ordinary `build_hia_core_loan_module_object` and
`build_hia_core_loan_module_linker` builders, then selects their exact generated
manifests with `ObjectImageSelection` and `LinkerImageSelection`. No prototype
image, external system linker, fallback compiler, or alternate profile is used.

All original application functions remain in their fourteen natural modules.
The handle framer is placed in the ServiceCore module, keeping the original
nine-argument `service_core_handle` call internal. Cross-module interfaces have
at most six scalar or borrowed-buffer parameters and a scalar or empty return.
Module-local buffer-returning helpers remain internal.

## Request frame: HHQ1

Every integer is unsigned little-endian. The fixed header is 48 bytes.

| Offset | Width | Field |
|---:|---:|---|
| 0 | 4 bytes | ASCII `HHQ1` |
| 4 | u32 | Request byte length |
| 8 | u32 | Configuration byte length |
| 12 | u32 | KV-state byte length |
| 16 | u32 | Telemetry-state byte length |
| 20 | u32 | Request-registry-state byte length |
| 24 | u32 | Reconciliation-state byte length |
| 28 | u32 | Hook/control-state byte length |
| 32 | u32 | Service-output-buffer byte length |
| 36 | u32 | Reserved; must be zero |
| 40 | u64 | The original ServiceCore `now` argument, with all 64 bits retained |

The eight byte sequences immediately follow the header in the same order as
their length fields: request, configuration, KV, telemetry, request registry,
reconciliation, hook/control, and service output. The total input length must
equal 48 plus the sum of those eight lengths. Trailing bytes are rejected.

Each state sequence is the entire bounded buffer, including its capacity and
unused tail. A length field is the number of bytes in that supplied snapshot,
not its internal logical record count. The service-output buffer also carries
its initial bytes; those bytes matter to the existing error and rollback rules.
The command does not synthesize state, expand a capacity, or reinterpret the
request/configuration and component wire formats. Those are admitted by the
same HIA ServiceCore and component functions used by the shared entry.

The limit is **1,048,576 bytes for the complete request frame**, including its
header. It is not an independent 1 MiB allowance for every field.

## Response frame: HHP1

The fixed header is 32 bytes. It is followed by all six returned mutable
snapshots, retaining their complete original buffer extents.

| Offset | Width | Field |
|---:|---:|---|
| 0 | 4 bytes | ASCII `HHP1` |
| 4 | u32 | Exact `service_core_handle` result |
| 8 | u32 | KV-state byte length |
| 12 | u32 | Telemetry-state byte length |
| 16 | u32 | Request-registry-state byte length |
| 20 | u32 | Reconciliation-state byte length |
| 24 | u32 | Hook/control-state byte length |
| 28 | u32 | Service-output-buffer byte length |

The payload order is KV, telemetry, request registry, reconciliation,
hook/control, and service output. Request and configuration are inputs and are
not echoed. The receiver must check the complete response extent before using
the returned snapshots.

The service result remains distinct from the process exit status. A successfully
written `HHP1` frame can contain a business error or an atomic profile refusal.
Original business errors retain the original prefix side effects; the existing
profile-refusal rules retain their existing rollback behavior. The command
preserves both through the complete returned snapshots. Successful service
output retains the service's own zero-tail rule; error output follows the
service's original preservation rules.

The stdio entry supplies a fixed 1 MiB outer response buffer. For a valid request
frame, the response size is 32 plus the six mutable lengths, so it fits that
outer buffer. Tests of shorter outer buffers exercise the shared/Core framer
ABI separately; an outer-capacity result is not represented as a stdio result.

## Framing errors and process results

A command-framing rejection returns exactly eight bytes: ASCII `HHE1` followed
by little-endian u32 `0x8003ffff`. It exits with status zero when that frame is
written successfully. A service-level rejection instead appears in `HHP1`.

| Process result | Meaning |
|---:|---|
| 0 | A returned HIA frame was written successfully |
| 2 | The selected HIA entry returned its reserved `0xffffffff` failure value |
| 3 | Input exceeds 1 MiB, or the selected entry reports output capacity failure |
| 4 | A checked mmap, read, or write operation returned an error |
| 64 | Extra command-line arguments were supplied |

The stdio transport retains ordinary signal behavior. A signal termination is
not converted into one of these exit codes. A receiver must not treat partial
stdout from an unsuccessful process as a complete response.

## Build receipt and source custody

`build.json` binds the selected compiler and complete cold-source manifest,
every original application source, the builder and mapper source, both complete
Core identities, the reversible mapping, every typed import/export signature,
all fourteen native objects, both ordinary helper builds and manifest
selections, the native link packet and descriptor, and the final executable.

`mapping.json` and the retained transformed sources allow exact reconstruction
of the original source bytes and Core operations. The full original graph is
verified before partitioning, and the transformed graph is verified again.
Verification-only import bodies are removed at exact function boundaries after
the public assembly renderer checks them; they are never passed to the native
object producer. Native imports are metadata declarations bound to the real
callee signatures and effects.

The builder rechecks application sources, build scripts, compiler, cold report,
and the full selected toolchain source inventory around compilation and
publication. Every output is read back. An existing output directory is never
replaced. No limit is raised to admit the program.

## Verification scope

The permanent CLI tests compose the existing 33 framed ServiceCore tests. Their
complete handle calls execute `heptabao-handle`; mixed `resolve_unknown` calls
execute the existing ordinary recovery ELF. Both use actual returned ELF bytes
as the next state. Shared HIA remains the independent comparison and the owner
of constructor/setup operations. Original Rust traces and its own regressions
remain independent comparisons.

The product tests record per-entry and per-fixture execution counts. They also
retain shared/Core checks for variable outer output capacities and Core
observations of owner drops. Core observations do not establish what was in an
ELF process's mappings immediately before unmap. The command is a complete
bounded ServiceCore handle entry; production network service, external hooks,
durable storage, and concurrent orchestration remain separate integrations.
