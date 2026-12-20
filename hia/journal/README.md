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

## Checkpoint component

Operation 7 implements original `FileBackend::publish_checkpoint`. HIA admits
the three expected lengths and the three replacement lengths, captures all six
byte strings, reads the complete current bundle and verifies the root before
deciding StaleWriter. A mismatch in an earlier artifact never suppresses a
later filesystem error. Exact byte equality runs in the compiled HIA policy;
the fixed transport supplies borrowed owners and does not decide equality.

After a matching current bundle, HIA verifies the root again, prepares and
syncs the three temporary files, then renames and syncs the directory after
each active leaf in the original order. Partial writes, EINTR, stale temporary
links, secondary cleanup failures and OutcomeUnknown retain the original
behavior. Method results retain the directory owner and writer fence.

The final policy has 127 functions and 6,834 assignments within the unchanged
128-function/8,192-instruction compiler profile. Of the preceding 117 policy
functions, 115 bodies are byte-identical. The transport has 24 encoder functions,
908 instructions, 92 labels and 1,001 symbolic rows; the preceding 805 tuples
remain in order. Independent decoding checked all 269 relative references.
The 349,608-byte ELF has SHA256
`2bc28fa311feff376c8395a5c277cd5b13778b2fc423be3296de097bd32a123a`.

All 25 real original-Rust/HIA methods passed: 295 paired outcomes and complete
filesystem snapshots, plus 1,122 writer-fence observations. Cases include six
actual 64 MiB inputs, complete final file-byte comparisons, last-byte mismatches
in each 64 MiB expected artifact, fault precedence and real stdout EPIPE.
Each exchange retains one five-second deadline. All 4,325 injected-policy
entry comparisons passed through Core and the same native image, including
249 borrowed equality cases, 959 private-ABI controls, 313 scenarios and 346
injected observations. The 36 legacy full-state comparisons are separately
counted Core observations.

The same generation passed the retained load (3,234 native), initialization
(1,811 Core, 1,783 native), create_new (1,168 Core, including 329 native and
827 actual original Rust Path calls), original 116-phase and 23 transport
packer controls. An initial source-capacity failure and an outdated unknown-op
control remain recorded alongside their resolved runs. The permanent suite
executes the 25 session methods and the complete policy matrix, with strict
candidate-bound original-oracle admission and source readback.
[Checkpoint evidence](../evidence/durable-journal-checkpoint/README.md) records
the exact sources, raw observations and remaining integration gates. Encrypted
restore, complete durable-service behavior and production migration remain open.

## Historical load component

Operation 6 implements original `FileBackend::load`: read `state.hbs`,
`ledger.hbl` and `journal.hbj` in order, then verify the root once more before
returning all three opaque byte strings. Each artifact accepts zero through
67,108,864 bytes. The transport retains separate owners for the three read
mappings until the complete response can be emitted.

HIA preserves the original guarded open, metadata and read order. Outer root
identity changes remain InvalidRoot; nested guard failures become Io. It reads
through `take(MAXIMUM + 1).read_to_end` and checks the captured metadata length
only after EOF or that limit. A later read error therefore remains Io even
after extra bytes have arrived. Only reads retry EINTR. File Drop ignores
close errors, method errors retain the writer fence, and load mutates no files.

The load-generation policy has 117 functions: 100 of the preceding 102 functions are
byte-identical, with only request/phase dispatch expanded. Five helpers and
phases 62 through 71 add load. The encoder has 22 functions in six sections,
726 instructions, 78 labels and 805 symbolic rows; all preceding 666 tuples
remain in their original order. Compiler limits are unchanged.

The load matrix actually passed 3,234 complete Core/native entry comparisons,
448 scenarios, 529 injected observations, 271 private-ABI controls and 33
complete old-policy comparisons. Each comparison checks the return value
and all three caller buffers byte for byte. These injected size/errno cases
allocate no maximum artifact and make no real-filesystem claim.

The same native build passed the retained 1,811-case initialization matrix
(1,783 native comparisons and 28 Core helper calls) and the 1,168-case
create_new matrix (329 native comparisons, 827 original Rust Path helper
calls and 12 Vec checks). The old 116-case matrix, 23 transport packer cases
and complete independent instruction decoding passed as well. The
289,466-byte ELF has SHA256
`9e6a92c2986b63eea5952512fe76aef4355fe73433d94c2ca06e82781507783e`.

All seventeen real original-Rust/native load methods passed on Desktop:
121 paired observations and 232 writer-fence checks in 23.661177732 seconds.
The run compared every byte of three actual 64 MiB artifacts and checked
truncation/growth, error ordering, explicit mapping release and EPIPE exit
74. Each exchange retained its original five-second deadline. The preceding
AI395 attempt encountered storage quota exhaustion; its failure is retained.

Permanent discovery retained all 1,022 preceding tests and added eighteen,
for 1,040 unique methods across 88 modules. All 158 Python files compiled for
syntax. Discovery executes no test methods; the unchanged candidate-bound
producer gate and the complete fresh CI remain required.

The permanent gate uses strict candidate-bound producer admission and the
ordinary native builder, followed by frozen observations and source readback.
The original Rust wire calls public `backend.load()` directly. The producer's
method description adds load; executable build and admission rules are
unchanged. [Complete load evidence](../evidence/durable-journal-load/README.md)
separates component results from the new commit's required full CI. Encrypted
recovery, whole-backend replacement and production service migration remain
incomplete.

## Historical initialize_empty component

Operation 5 implements original `FileBackend::initialize_empty` for the three
caller-sealed opaque artifacts. HIA admits each length independently up to
64 MiB, then the fixed transport captures all three complete bodies before
the method checks the root or active names. Empty artifacts are valid. The
maximum combined body is 192 MiB; the three mappings have separate owners.

HIA checks absence of `state.hbs`, `ledger.hbl` and `journal.hbj` in that
order. Unrelated directory entries are allowed. It prepares and file-syncs
`state.tmp`, `ledger.tmp` and `journal.tmp` before publishing the first
active name. Publication then renames snapshot, ledger and journal in order,
with the original verified directory sync after every rename.

The error path preserves the original partial state. Preparation failures
clean only the applicable prepared prefix. A failed first rename returns
Io; a later failed rename returns OutcomeUnknown and cleans the remaining
temporary suffix. A directory-sync failure after rename returns
OutcomeUnknown and retains remaining prepared files. Cleanup errors do not
replace the initiating error. Successful and failed method responses retain
the same writer fence, so later requests use the existing owner.

The policy has 102 HIA functions; 65 of the 67 create_new functions remain
byte-identical, while request admission and phase dispatch admit the new
operation. The encoder has 21 functions in five natural instruction sections.
The first four-section attempt exceeded the fixed compiler's per-function
SSA capacity in `program_actions`; its failed build and source cursor 171001
are retained. Compiler indices include parameters and must not be confused
with textual value labels. Splitting at the existing `read_request` boundary
kept all 591 instructions, 74 labels and 666 authoring rows, while reducing
the largest function to 1,311 SSA definitions. The compiler and its limits
did not change.

The new executable was built by the ordinary builder with the complete
retained a4 cold qualification explicitly admitted as reuse. This is not a
new cold replay. The source-bound injected matrix passed 1,783 complete
Core/native state comparisons, 28 additional Core helper calls and 30
complete comparisons against the old policy across 240 scenarios. Those
injected observations are separate from the real original-Rust/native
session gate.

The completed component session gate passed all seventeen methods with
154 full response/filesystem comparisons, 274 retained-writer-fence checks,
208 syscall traces and 1,210 raw events. It actually transmitted and compared
three files of 67,108,864 bytes each: 201,326,592 physical bytes compared,
with both implementations retaining the fence and releasing it on close.
All methods ran without a selector or a skip in 3.057942898 seconds, with
the original five-second exchange budget. The result and independent
readback are in [the evidence directory](../evidence/durable-journal-initialize-empty/README.md).
The 244,837-byte ELF has SHA256
`ee9f5e3440b9be468a81b86ce20899621bde945689aad9455e5ddc918475b4d5`.
The Rust component links the original backend and reuses an earlier complete
producer; this is not the new candidate's fresh original-Rust CI producer.

Permanent qualification retains all earlier test methods and adds seventeen
real-session methods plus the injected-policy method. The old unknown
operation and phase controls move from newly implemented values 5 and 42
to still-undefined values 6 and 62, with their refusal assertions and case
counts retained. Actual discovery found 1,022 methods in 87 modules, retaining
every one of the 1,004 preceding IDs. Full candidate qualification, all final
publication artifacts and complete original Rust product qualification
must each be observed independently. Whole-backend and production-service
replacement remain false.

## Historical create_new component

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
Rust product run is separate; cancellation does not mean PASS. That historical
snapshot predates the initialization component above. Complete durability,
primary service migration and crate retirement remain open.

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
followed by the exact payload for append. HIA validates unused fields for
operations 1 through 4. Operation 5 instead interprets the three u64 fields
as snapshot, ledger and journal lengths, followed by those three exact bodies
in the same order; no intermediate length fields or padding are present.
Operation 6 requires all three u64 fields to be zero and has no request body.
Operation 7 places the three expected lengths in the base header, followed by
24 bytes containing the three replacement lengths. All six lengths are admitted
before any body capture. The six bodies follow in expected snapshot/ledger/journal
then replacement snapshot/ledger/journal order, with no intervening padding.

| Operation | Value | Meaning |
| --- | ---: | --- |
| Append | 1 | Append captured bytes at the expected journal length |
| Truncate | 2 | Shorten to the target after checking the expected length |
| Read | 3 | Return physical journal bytes |
| Close | 4 | Release the directory owner before acknowledging closure |
| Initialize | 5 | Capture all three sealed bodies, require absent active artifacts, then prepare and publish the bundle |
| Load | 6 | Read all three existing artifacts and return the complete bundle after the final root check |
| Checkpoint | 7 | Compare all current artifact bytes with the expected bundle, then prepare and publish the replacement |

Responses contain `HJR1`, a `u32` status and a `u64` observed length. Successful
journal reads append that many bytes. A successful load sets the response length
to `24 + snapshot_length + ledger_length + journal_length`; its body contains
those three u64 lengths followed by the three byte strings in that order.
The complete load response is `40 + sum(lengths)` bytes. Load errors and
initialization and checkpoint replies have length zero. Each
individual artifact limit is 64 MiB; initialization admits up to 192 MiB and
checkpoint admits up to 384 MiB of captured input bodies. During checkpoint,
the transport owns six input mappings and one current-read mapping, bounded
by 448 MiB plus the current read's one-byte overrun observation. This process acquires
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
Other FileBackend artifact APIs, encrypted codecs, generation bundles and CURRENT/CAS,
complete recovery, durable service integration, production HTTP/TLS and HA remain
open. No whole Rust crate is retired; production entrypoint migration and full
rewrite completion remain false.

## Finish restore profile

The explicit `--restore-profile finish` option builds the HIA entry
`durable_restore_finish_step`; the default query profile keeps its prior entry.
Operation 11 carries replacement snapshot/ledger/journal lengths in the 32-byte
header, an eight-byte intent length, then intent and those three captured bodies.
Each field is bounded at 64 MiB. Intent beyond the original 8,192-byte method
limit is captured before the original root check and method rejection.

The finish policy performs complete marker equality in HIA and publishes ledger,
journal, then snapshot. All rename failures and publication directory-sync
failures map to `OutcomeUnknown`; final stage cleanup is best effort. Generation 2
retries interrupted file and directory sync at phases 140, 147 and 152, preserving
the original root-check order. Its 35 functions and 6,660 instructions passed
1,460 full-buffer Core/native comparisons across 204 scenarios. The actual
permanent policy module also passed its ordinary application build and full
matrix in 58.488567 seconds within the existing 180-second limit.

The permanent public session module contains 18 methods and calls the admitted
original `FileBackend::finish_restore`. Actual public-session equivalence and
complete candidate CI remain pending successful receipts. Details and preserved
historical results are in `hia/evidence/finish-restore/README.md` and
`hia/journal/FINISH_RESTORE_POLICY.md`. Production integration, `publish_restore`
and immutable-object APIs remain open.

