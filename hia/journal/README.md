# Native HIA journal owner session

This candidate implements a bounded Linux x86-64 journal session. HIA owns request
admission, directory identity checks, method ordering, partial I/O progress and
backend error classification. The fixed platform transport holds actual directory
and file descriptors for the session lifetime.

The transport is a symbolic instruction program. A cold-compiled HIA encoder
derives REX/ModRM/SIB fields, records labels, resolves relative branches and calls,
and packs the compiled policy into a static ELF. The builder reads no assembly
file or assembled code template and invokes no assembler, object copier or linker.
Python orchestrates the build; the executable needs no Python, Rust, libc, child
process or dynamic loader.

## Build and protocol

After preparing the pinned complete-source cold compiler:

```sh
python hia/journal/build_durable_journal_cli.py --output /absolute/new/output
/absolute/new/output/heptabao-journal /absolute/journal/root
```

The compiler environment variables are `HEPTABAO_HIA_TOOLCHAIN`,
`HEPTABAO_HIA_COMPILER` and `HEPTABAO_HIA_COLD_REPORT`. The builder rejects existing
output directories, changed sources, stale generated HIA and mismatched compiler
source closure. Each stdin request has a 32-byte little-endian header: `HJQ1`,
`u32` operation, `u64` expected length, `u64` target length and `u64` payload length,
followed by the exact payload. HIA validates unused fields.

| Operation | Value | Meaning |
| --- | ---: | --- |
| Append | 1 | Append captured bytes at the expected journal length |
| Truncate | 2 | Shorten to the target after checking the expected length |
| Read | 3 | Return physical journal bytes |
| Close | 4 | Release the directory owner before acknowledging closure |

Responses contain `HJR1`, a `u32` status and a `u64` observed length. Successful
reads append that many bytes. The journal limit is 64 MiB. This process acquires
its own directory lock; it must not try to reacquire a directory held by its parent
Rust backend. Mutation failures preserve actual partial or complete disk bytes.
Physical read/truncate commands do not replace service authentication or generation
compare-and-swap policy.

## Qualification and remaining scope

Core verification, actual HIA compilation and HIA ELF construction have passed.
An independent decoder checked all 342 transport instructions, operands, labels,
the actual policy call, embedded policy bytes and ELF permissions. The capacity
precheck now uses a HIA dry layout. Its native refusal cases and the complete
real-file/Rust differential matrix remain under qualification; this publication
does not assert that those pending suites passed.

The sources contain 38 policy and 16 encoder functions. This is a fixed platform
descriptor owner, not a compiler-proven general linear descriptor capability.
Full temporary-file cleanup, encrypted codecs, generation bundles and CURRENT/CAS,
complete recovery, durable service integration, production HTTP/TLS and HA remain
open. No whole Rust crate is retired; production entrypoint migration and full
rewrite completion remain false.
