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
python3 -B -m hia.journal.build_durable_journal_cli --output /absolute/new/output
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

The component qualification produced a 78,886-byte static executable with SHA256
`5ff65fda9ef8b0ca03ec2bdd712241055da7fa75410321718ec92a462345c76a`.
An independent decoder checked all 342 transport instructions, operands, labels,
the actual policy call, embedded policy bytes and ELF permissions. Twenty refusal
packets preserved complete output and workspace bytes, and three successful
packets reproduced the exact ELF. The capacity precheck uses a HIA dry layout.

The real session harness passed 23 methods against the complete original Rust
crate with its append-only private-read observation bridge. A separate injected
phase matrix compared 116 cases through Core and native code; its injected
observations are not claims of physical disk failures. Real kernel resource-limit,
closed-pipe and directory-input cases are recorded separately from strace-injected
syscall faults. Source-bound component receipts are under
`hia/evidence/durable-journal-native-session/`.

The permanent application suite adds 24 journal methods, three transport
methods and three oracle artifact admission methods. CI first builds the original journal oracle with pinned Rust 1.98.0,
checks the three original backend regressions, and publishes a portable receipt
without rewriting the original producer identity. The consuming job checks the
manifest digest supplied by the prerequisite job, the exact checkout commit/tree,
the complete original Rust source map, and all products before executing them.
Both jobs retain a 15-minute limit; the existing 180-second cold and module limits
and five-second executable exchanges remain unchanged. The full candidate suite
and its exact GitHub artifacts still require their own passing results; the
component receipts do not substitute for that qualification.

The sources contain 38 policy and 16 encoder functions. This is a fixed platform
descriptor owner, not a compiler-proven general linear descriptor capability.
Full temporary-file cleanup, encrypted codecs, generation bundles and CURRENT/CAS,
complete recovery, durable service integration, production HTTP/TLS and HA remain
open. No whole Rust crate is retired; production entrypoint migration and full
rewrite completion remain false.
