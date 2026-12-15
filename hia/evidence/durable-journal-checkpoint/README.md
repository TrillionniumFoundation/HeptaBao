# Native checkpoint integration

This candidate adds original `FileBackend::publish_checkpoint` behavior to the
standalone HIA journal session and retains the product-regression fixes from
`485d27f0f24d4f41be6d93a495cdf18164f188e9`. The production server remains Rust.

## Implemented behavior

Operation 7 admits three expected lengths in its 32-byte HJQ1 header and three
replacement lengths in a following 24-byte table. It captures all six bodies,
each at most 64 MiB, before entering filesystem policy. The native HIA policy
reads each current artifact, compares every byte through its own borrowed
equality function, and completes all reads and the final root verification
before returning StaleWriter. Later filesystem errors retain their priority.

A matching bundle follows the original replacement sequence: verify again,
prepare and sync all three temporary files, then rename and sync the directory
after each active leaf. Failure handling preserves the original cleanup prefix,
partial publication, OutcomeUnknown classification and writer fence. The
executable uses Linux x86-64 syscalls without Python, Rust, libc or a dynamic
loader at runtime.

The policy has 127 functions and 6,834 assignments; the 128-function and
8,192-instruction compiler limits are unchanged. Of the preceding 117 policy
functions, 115 bodies remain byte-identical. The transport encoder has 24 HIA
functions. Its independently decoded program contains 908 instructions,
92 labels and 269 relative references. The exact ELF is 349,608 bytes with
SHA-256 `2bc28fa311feff376c8395a5c277cd5b13778b2fc423be3296de097bd32a123a`.

## Observed component execution

| Evidence | Actual result |
| --- | --- |
| Real original-Rust/HIA checkpoint fixture | 25 methods, 295 complete outcome/filesystem pairs, 1,122 fence observations; PASS |
| Maximum inputs and equality | Six actual 64 MiB bodies, full final-byte comparison, and last-byte stale cases for each expected artifact; PASS |
| New checkpoint phase matrix | 4,325 Core/native comparisons, 313 scenarios, 346 injected observations, 249 borrowed equality cases and 959 private ABI controls; PASS |
| Retained load matrix | 3,234 Core/native comparisons; PASS |
| Retained initialization matrix | 1,811 Core calls, including 1,783 native comparisons; PASS |
| Retained create_new matrix | 1,168 Core calls, including 329 native comparisons and 827 actual Rust Path comparisons; PASS |
| Retained original journal controls | 116 Core/native comparisons; PASS |
| Permanent transport controls | 3 methods and 23 actual native packer calls; PASS |
| Scheduling controls | 13 methods, including real cancellation/reaping and two-lane bounds; PASS |
| Artifact workflow controls | 102 security tests and all 39 installed workflow checks; PASS |

The five policy matrices total 10,654 candidate Core calls, 9,787 native entry
comparisons and 99 separately counted baseline Core calls. Injected errno and
metadata cases are distinct from the real filesystem fixture. The actual
checkpoint fixture includes ordered publication, real short writes, root-name
replacement, stale links, secondary cleanup failures, retained ownership and
stdout EPIPE. Each exchange retains one five-second deadline. Independent audit rechecked all
572 syscall traces, 432 injected faults or delays, 2,310 session events and
2,159 matched native mmap/munmap owners. The largest observed full-size exchange
was 0.695594 seconds on that host.

The real fixture ran on `ai395` as durable job `1a2788be2ee-10ced-1c9dd`.
The native build re-admitted all 1,151 source hashes from the retained pinned
cold qualification; it does not claim a newly executed cold bootstrap.
The original Rust executable remains byte-exact and its original source is
unchanged. A later evidence audit found that 83 historical compilation-input
files had been removed; those bindings are compilation-time evidence, not a
new observation of a complete retained build tree. Fresh candidate-bound
oracle production and complete CI remain required.

## Integration checks and CI repairs

The integrated policy and transport regenerate byte for byte. Discovery retains
all 1,040 preceding HIA test IDs and adds 26 checkpoint methods and four scheduling
controls: 1,070 unique methods across 89 modules. Discovery does not execute
these methods. The integration record separately checks source syntax, catalog
counts and all installed workflow contracts.

Application qualification now schedules at most two independent module processes
after the unchanged cold qualification. Every module retains its private
temporary directory, process group, parent-lifetime guard, 180-second deadline
and five-second reap bound. A fatal driver error cancels queued work and reaps
live workers. No discovered tests or source-admission checks were removed.

The original producer now exposes the pinned upload action's artifact ID.
The consumer downloads that exact producer output and retains the same manifest
digest binding. This fixes the observed consumer-only rerun that looked for an
attempt-2 artifact when its successful producer had uploaded during attempt 1.
The reviewed selector grants no cross-run, repository, token, pattern or merge
override. A live rerun after integration remains separate evidence.

Generation 1 compilation and private-ABI failures, fixture corrections, local
ptrace denial, interrupted execution and unknown remote attempts are retained.
They are not converted into passing observations.

## Evidence map

- [Real sessions and authoritative execution receipts](sessions/final-handoff-receipt.json)
- [Complete session/trace/build archive](sessions/paired25-evidence.tar.gz)
- [Independent session audit](sessions/independent-audit.json)
- [Integration discovery and source checks](integration.json)
- [Full migration denominator](inventory.json)
- [Policy matrices and preserved history](policy/README.md)
- [Native build](../checkpoint-transport/native-build-local-v2.json)
- [Independent instruction decoding](../checkpoint-transport/disassembly-local-v2.json)
- [Permanent transport observations](../checkpoint-transport/transport-regression-local-v2.json)
- [Artifact rerun fix](../journal-artifact-rerun-fix-v1.json)
- [Bounded scheduling controls](../ci-scheduling/verification.json)
- [Atomic cancellation-control marker regression](atomic-control.json)

## Remaining completion gates

The current exact candidate needs its own complete native CI, final artifact
publication and original-product head/merge qualification. Earlier successful
workflow conclusions qualify their own sources only. Queued, interrupted or
cancelled runs are not passing gates.

The repository still has 53 Rust crates, 1,199 Rust files and 711,961 Rust lines
including tests; 12 crates belong to the primary server dependency closure.
The native catalog has 53 HIA source files and 985 function definitions. Zero
whole crates have been retired. Staged restore, encrypted persistence and
recovery, network/TLS, providers, HA, clients, other native platforms and the
production entrypoint remain migration work. Checkpoint completion does not
close those broader gates.
