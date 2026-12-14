# Standalone ServiceCore recovery

Build with the pinned qualified compiler and complete cold report:

```sh
python3 -B -m hia.tools.build_service_recovery_cli --output /path/to/new-build
```

The directory contains `heptabao-recovery`, canonical `program.hepta` and a
source-bound `build.json`. The Linux x86-64 ELF requires no Python, Rust, libc,
dynamic loader or external linker at runtime. It accepts one stdin packet per
process and writes one stdout response. It executes the complete existing HIA
`service_core_resolve_unknown` operation for the standalone ServiceCore model.
The production server and its durable recovery mechanism still require migration.

## Request

All integers are little-endian. The 32-byte request header is:

| Offset | Size | Meaning |
| --- | --- | --- |
| 0 | 4 | ASCII HRQ1 |
| 4 | 4 | Recovery-reference byte count |
| 8 | 4 | Resolution; must fit the original u8 |
| 12 | 4 | Complete request-registry byte count |
| 16 | 4 | Complete reconciliation byte count |
| 20 | 4 | Complete ServiceCore control byte count |
| 24 | 4 | Initial output-buffer byte count |
| 28 | 4 | Reserved zero |

The five byte ranges follow in that order and must account for every input byte.
The combined header and payload are limited to 1 MiB. Formats and original
business/profile statuses are in [SERVICE_CORE_ABI.md](SERVICE_CORE_ABI.md).
The existing operation admits snapshot capacities, unused tails, empty
identifiers and resolution values in its original order. The framer adds no
recovery decision.

## Response and publication

A valid frame produces a 24-byte HRP1 header: magic at offset 0, original u32
status at offset 4, then registry, reconciliation, control and output byte
counts at offsets 8, 12, 16 and 20. Four complete updated ranges follow.
The read-only reference is not returned.

The caller must use returned snapshots. Original business errors can publish
preceding operator/registry changes; additional profile errors retain atomic
rollback. The service output is preserved on errors. On success the existing
ServiceCore clears its entire output buffer before writing the HSO1 prefix,
so its remaining output tail is zero. Extra bytes outside the framer's
declared result prefix remain unchanged in the shared three-buffer test ABI.
The process writes only that returned prefix.

Malformed frames return eight bytes: HRE1 and u32 0x8002ffff, with transport
exit status 0. The fixed upstream transport rejects input above 1 MiB with
exit 3, I/O or mapping failure with exit 4, and unexpected arguments with
exit 64. SIGPIPE behavior is inherited. There is no fallback process or host
business interpreter.

## Compiler and ownership evidence

The build verifies all source functions, selects the complete recovery call
closure, and makes implicit mutbuf-to-readbuf call loans explicit. Only
scalar/void-returning callees qualify. Each insertion reverses to the exact
original verified Core operations. Business operations, public signatures,
publication order and compiler budgets remain unchanged.

The first independent image contains 51 functions, 251 blocks and 1,726
instructions after 40 explicit read arguments. Its 92,968-byte ELF has SHA256
`b8304da11c723c4449127fa4738e8d5c9ee33711f0c420d5f9cc1d2d69fd427f`.
The product builder subsequently rebuilt identical executable bytes.

The recorded witness passed 11 tests, 262 full-state recovery comparisons,
six whole-framer Core/shared/ELF comparisons and 14 malformed-frame/transport
observations. It also reran all 14 original ServiceCore Rust regressions.
Core runs observed 55 cleared owner drops and zero remaining owners, local
loans or live bytes. This is not a direct inspection of native pages before
munmap. Source and executable hashes accompany the actual process checks.

The framer's five private copies and existing recovery temporaries are cleared
before normal drop. Caller snapshots, transport buffers, persistent copies
and abnormal process termination remain separate custody boundaries.
The combined packet does not represent simultaneous independent ABI maxima.
Full handle, networking, persistence, concurrency and whole-product replacement
are not established by this recovery executable.

The [product component observation](evidence/service-recovery-cli/observation.json)
records the final reusable test module: six tests, 265 full-state recovery
comparisons, seven Core cases, eight original composed fixtures and all fourteen
original Rust regressions. The zero-length-owner regression asserts five distinct
owners and five normal drops with zero allocator calls; empty ownership does not
imply allocated bytes. This component run used a dirty development tree with
before/after source hashes. It does not replace clean candidate qualification.
