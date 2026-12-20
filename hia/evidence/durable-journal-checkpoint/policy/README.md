# Checkpoint policy: complete checked entry and retained regressions

The generation 2 policy adds the public `FileBackend::publish_checkpoint`
operation to the same ordinary native journal executable. The policy contains
127 functions and 6,834 Core assignments. The unchanged pinned compiler accepts
it within its 128-function and 8,192-instruction limits. The policy source
reproduces byte-for-byte from its self-contained Python generator.

The preceding load policy contains 117 functions. 115 function bodies remain
byte-for-byte identical; only `durable_journal_phase_10` and
`durable_journal_step` change to admit and dispatch the new operation. Ten new
checkpoint helpers share the existing load and publication implementations.
The current complete Core identity is
`4c8c27d3968b98813c4658fc679a22da8f7285359a5a2ab66b7fa4d9ca5fbdc2`.

## Observed checks

Every row below ran against the same generation 2 policy image
`5bb3bfdb7c01bd13f3dde17d4d673348985462f4a7ccaf6aa979ee78fe5db074`
and ordinary-built executable
`2bc28fa311feff376c8395a5c277cd5b13778b2fc423be3296de097bd32a123a`.

| Matrix | Candidate Core calls | Actual native entry comparisons | Other observations |
| --- | ---: | ---: | --- |
| Checkpoint | 4,325 | 4,325 | 313 scenarios, 346 injected observations, 249 actual borrowed byte comparisons, 959 private ABI cases, 36 baseline Core calls |
| Retained load | 3,234 | 3,234 | 448 scenarios, 529 injected observations, 33 baseline Core calls |
| Retained initialize | 1,811 | 1,783 | 28 direct helper calls are Core-only;240 scenarios, 258 injected observations, 30 baseline Core calls |
| Retained create | 1,168 | 329 | 827 Path helper and 12 Vec cases use the actual pinned Rust 1.98 standard-library oracle |
| Retained journal controls | 116 | 116 |All preceding 116 controls remain |

The aggregate is 10,654 candidate Core calls, 9,787 native entry comparisons,
and 99 additional baseline Core calls. These are matrix calls, not unittest
method counts. The new checkpoint matrix took 99.28 seconds, load 102.68 seconds,
initialize 63.92 seconds, and create 10.40 seconds. The local supervisors preserve
the 180-second module and five-second reap bounds and add a 2 GiB address-space
ceiling. The reference machine retains eight million steps per call, 16 MiB
memory, and 256 call depth. Rust exchanges retain the five-second limit.

The create matrix executed on `ai395` as durable job
`1a278906454-10ced-1c9fc`; its authoritative terminal record reports succeeded,
exit 0, complete durable output, and no timeout. The remote source and image
bytes were checked against local hashes before and after the unmodified
fixture. Its compressed report was read back independently and checked
against both compressed and uncompressed hashes.

These matrices inject filesystem outcomes and metadata. The 249 borrowed
comparison cases use actual small payloads through the checked native entry
and compare every output/work byte with Core. Maximum-size cases in this
matrix are length observations. Real original-Rust versus native filesystem
sessions, actual maximum payloads, traces, lock retention, and reuse are
separately recorded in the checkpoint sessions evidence.

## Operation and continuation ABI

Wire operation 7 carries three expected lengths in the existing 32-byte header,
then three replacement lengths in an additional 24-byte table. All six opaque
bodies are captured before entering the public method. Expected lengths are
capacity-checked before reading the replacement table; replacement lengths are
checked before capturing bodies. Opcode 8 is the generic unknown-operation
control. Phase 101 is the generic unknown-phase control.

| Work offsets | Meaning |
| --- | --- |
| 448,456,464 |Expected snapshot, ledger, journal lengths |
| 472,480,488 |Replacement lengths in the same order |
| 496 |Capture group:0 expected, 1 replacement |
| 504 |Cumulative exact-byte equality |
| 544 |Explicit borrowed equality call flag |

Offset 544 avoids the native sleep fields at 512 through 536 and signal-action
fields beginning at 560. The borrowed call uses the same policy image and is
accepted only for operation 7, phase 81, group 1, an artifact index below 3,
bounded declared lengths, consistent read progress, and the actual selected
expected/current lengths. It returns 0 or 1 without mutating its buffers.

| Virtual phases | Behavior |
| --- | --- |
| 72 |Replacement-length table |
| 73 |Expected then replacement body capture |
| 74–83 |Existing load phases 62–71; phase 81 performs comparison and close |
| 84 |Verified start of replacement publication; index 0 and published 0 required |
| 85–100 |Existing initialization publication phases 46–61, without absence checks |

Transport actions 32,33,34 read the extra table, capture a selected body, and
perform the borrowed comparison. The HIA router temporarily selects the
existing load or publication operation only while calling its unchanged
body; every exposed continuation restores operation 7 and its virtual phase.

All three current files and the final root verification complete before
staleness is returned. A mismatch accumulates without preventing later read
or root errors from taking precedence. Replacement publication uses the
existing ordered temporary writes, file synchronization, renames, directory
synchronization, and cleanup/OutcomeUnknown decisions. The writer owner
remains available after method errors.

## Preserved failures and repairs

Generation 1 passed Core validation but failed the unchanged ordinary native
compiler at its 8,192-instruction bound. It also contained 155 functions,
exceeding the 128-function profile. Generation 2 replaces 29 duplicated wrapper
functions with one shared continuation router; no compiler cap was raised.

The first reference-driver matrix incorrectly completed a short read after
the injected prefix while expecting an EOF error. The repaired case explicitly
injects EOF. The full generation 1 matrix then found a real private ABI defect:
phase 84 accepted index 1 before replacement publication. Generation 2 requires
index 0 and published 0. Both failed reports and the focused counterexample
remain in `history/`.

One retained load framing negative initially treated the newly admitted
opcode 7 as unknown. It now uses opcode 8. The old private load phase still
refuses operation 7, and all 3,234 retained cases passed after the correction.
The 393-call failing attempt is retained.

A local native-matrix attempt was interrupted when the shared environment
went offline. It produced no report and is unqualified. The fresh bounded
run is the passing matrix above. An earlier remote generation 1 launch never
returned a job identity despite same-key reconciliation; its outcome remains
unknown in the history. No successful result is inferred from either attempt.

This component does not activate the production entrypoint, replace the
remaining durable backend APIs, or establish a generic file-descriptor owner
proof. Complete fresh CI and the original product gates remain separate.
