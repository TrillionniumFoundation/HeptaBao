# Native HIA journal owner session

This candidate implements a bounded Linux x86-64 journal session. HIA owns request
admission, directory identity checks, method ordering, partial I/O progress and
backend error classification. After acquiring the writer fence, HIA cleans the
36 reserved temporary names in the original order. The fixed platform transport holds actual directory
and file descriptors for the session lifetime.

The transport is a symbolic instruction program. A cold-compiled HIA encoder
derives REX/ModRM/SIB fields, records labels, resolves relative branches and calls,
and packs the compiled policy into a static ELF. The builder reads no assembly
file or assembled code template and invokes no assembler, object copier or linker.
Python orchestrates the build; the executable needs no Python, Rust, libc, child
process or dynamic loader.

## Current create_new component

The exact `--create-new` argument selects bounded original FileBackend::create_new.
HIA preserves literal Rust Path parent ordering, mkdir mode 0777 subject to umask,
created parents on failure, the writer fence and all 36 cleanup names. Missing
`a/.` returns original Io=5 without creating `a`. Enumeration uses a separate
descriptor and the original first-non-dot decision; no inventory or per-entry
metadata check is added. Getdents EINTR retries, ENOENT ends iteration, and scan
close precedes acknowledgement. Successful construction creates no artifacts.

The component has 67 policy and 20 encoder functions; 44 preceding policy functions
remain byte-identical. Its 151208-byte ELF has SHA256
`fb572a38f4bb8de8ba85f5e2cd2f561614cf7de5cd0dd031199336bf7af2203f`.
Independent decoding verified 459 instructions and 59 labels; 23 actual packer
calls passed. Real execution passed twelve methods, 42 full response/filesystem
pairs, three live-fence cases and 40 syscall traces. Two initial fixture failures
are retained: umask affected a precondition and both implementations contradicted
the original `a/.` expectation. Their corrected run has no failures/errors/skips.

New phases passed 1168 Core calls: 329 native phase comparisons, 827 original
Rust Path helper calls across 101 paths and twelve Vec checks. Helpers are not
native-call counts. Earlier 380 cleanup and original 116 phase comparisons remain.
Discovery retained all 991 old methods and added thirteen: 1004 in 86 modules.
These component/discovery results do not replace fresh candidate qualification.
All existing limits and strict original-Rust producer admission remain unchanged.

Exact 79b533f historically passed HIA run 49387403565: 991 tests, 85 modules,
446173 shared native calls, fresh cold 140.291637807s with 5149+11 checks and
post-cold 30+9. That result qualifies its own sources only. The complete original
Rust product run is separate; cancellation does not mean PASS. Explicit artifact
initialization, complete durability, primary service migration and crate retirement
remain open. The following section retains preceding component evidence.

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

## Historical open/cleanup qualification

The constructor component qualification produced a 102,509-byte static executable with SHA256
`1ee12a223a6c1ad2749023a929899b1653ca9cf92a95163c5bbc01d5440bc9fe`.
An independent decoder checked all 356 transport instructions, operands, labels,
the actual policy call, embedded policy bytes and ELF permissions. Twenty refusal
packets preserved complete output and workspace bytes, and three successful
packets reproduced the exact ELF. The capacity precheck uses a HIA dry layout.

The preceding journal component harness passed 23 methods against the complete original Rust
crate with its append-only private-read observation bridge. A separate injected
phase matrix compared 116 cases through Core and native code; its injected
observations are not claims of physical disk failures. Real kernel resource-limit,
closed-pipe and directory-input cases are recorded separately from strace-injected
syscall faults. Source-bound component receipts are under
`hia/evidence/durable-journal-native-session/`. The exact preceding candidate
`e947b0b` also passed its complete 981-test GitHub run `49374564860`; that result
belongs to the preceding sources and does not qualify the constructor changes.

The permanent application suite retains 24 journal methods, three transport
methods and three oracle artifact admission methods, and adds ten constructor
methods. The basic stale-temporary regression now requires both implementations
to remove the same file. The original 116-phase matrix remains, and 380 additional
constructor cases compare every input/output/work buffer through Core and native
execution. CI first builds the original journal oracle with pinned Rust 1.98.0,
checks the three original backend regressions, and publishes a portable receipt
without rewriting the original producer identity. The consuming job checks the
manifest digest supplied by the prerequisite job, the exact checkout commit/tree,
the complete original Rust source map, and all products before executing them.
Both jobs retain a 15-minute limit; the existing 180-second cold and module limits
and five-second executable exchanges remain unchanged. The full candidate suite
and its exact GitHub artifacts still require their own passing results; the
component receipts do not substitute for that qualification.

The constructor component ran 41 actual, untraced original-Rust/native session
pairs covering all 36 directory-error positions, regular leaves, symlinks,
hardlinks, FIFOs and immediate lock reacquisition. The traced nine-method attempt
failed because the local container refused ptrace; it is retained as a failure,
with no skips. A separate, completed run on the observation host then passed all
nine methods: 73 paired sessions, 320 raw events and 146 syscall trace files, with
zero failures, errors or skips. Its strict original-Rust producer manifest is
`5ed2a6796e5ac2781b1601d0acb69c3d39ceeb2f65b665932bbc5f3d50647983`;
it is distinct from the official GitHub producer used for the local supplement.
The strict permanent tests retain actual syscall observations,
injected unlink/metadata/fsync failures, close-before-error acknowledgement and
concurrent root replacement. Their complete result must come from the current
candidate's qualification. Both journal modules freeze their final observation
snapshots before the next module can reuse the session fixtures, including in the
diagnostic in-process suite. Component records are under
`hia/evidence/durable-journal-constructor/`.

The preceding open/cleanup sources contained 47 policy and 20 encoder functions. Four natural encoder
sections preserve the original dry-layout passes and compiler limits; before
adding cleanup actions, this refactor reproduced the preceding ELF byte for byte.
The two new transport actions perform one `unlinkat` or one directory `fsync`.
HIA selects the name, controls ordering and classifies the raw result, including
the original distinction between ordinary and immutable temporary files. Only
directory-fsync EINTR is retried. Every immutable successful deletion is followed
by the original directory verification, sync and post-verification sequence.

This is a fixed platform
descriptor owner, not a compiler-proven general linear descriptor capability.
Explicit `initialize_empty` publication, other FileBackend artifact APIs, encrypted
codecs, generation bundles and CURRENT/CAS,
complete recovery, durable service integration, production HTTP/TLS and HA remain
open. No whole Rust crate is retired; production entrypoint migration and full
rewrite completion remain false.
