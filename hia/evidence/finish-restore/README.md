# Native finish_restore component

The new `durable_restore_finish_step` HIA entry accepts operation 11 through the
explicit `finish` builder profile. It keeps all 21 prior query functions and the
complete original 128-function journal image. The wire captures intent, snapshot,
ledger and journal before calling the public backend operation.

## Recorded component observations

The frozen policy has 35 functions and 6,639 instructions. Its ordinary-builder
image passed 1,236 full-buffer Core/native comparisons across 203 scenarios,
including 343 private-state atomic refusals, 35 borrowed byte comparisons and
120 unchanged query-entry delegations. These are injected component observations.

The typed HIA transport encoder has 30 functions and 5,659 instructions. Its
ordinary two-image build produced the 617,302-byte executable with SHA-256
`0e22234bb464005acbf2450ab0c1c3635402dff94956138642744f24b96b6c3b`.
The independent decoder checked all 1,763 instructions and their targets.
The retained permanent helpers passed 69 packet and 52 SHA-kernel native calls.

`root-component-custody.json` binds every policy delivery file, all nine
transport sources, all 51 complete build-archive members, and all 13 archived
application inputs to the current source bytes. The source generator reproduced
the HIA policy byte for byte. The qualified compiler was reused; this commit
does not claim a new cold qualification.

The fresh original Rust reference completed its three backend regressions in
113.404 seconds. Its public operation-11 wire branch calls the actual
`FileBackend::finish_restore` without modifying the original method body.
The completed stdout receipt is preserved separately from the later unavailable
process-status query.

## Open method-equivalence check

Actual filesystem pairing is still in progress. In particular, review identified
that the original Rust file-sync implementation may retry `EINTR` internally;
the new phases 140, 147 and 152 require direct original-method confirmation.
The Core/native PASS above is not evidence that this public behavior agrees.
Any source fix needs a newly bound ordinary build and a new matrix; the current
source and receipts remain the recorded version.

The intended active publication order is ledger, journal, then snapshot, with
durability boundaries after each rename. Every rename error, including the
first, maps to `OutcomeUnknown`. Once all three active leaves are published,
stage cleanup and final directory-sync failures do not invalidate success.

## Remaining gates

Public filesystem sessions, complete retained regressions against the finish
artifact, permanent candidate-bound qualification and production integration
remain open. `publish_restore`, immutable-object storage methods and encrypted
service recovery are separate remaining product work. The production Rust
entrypoint and whole-rewrite completion flags are unchanged.

All existing budgets remain: five seconds per complete exchange, 180 seconds
per module, three seconds per observer, two oracle workers, and the existing
cold-build and CI job time limits. Compiler refusals and the interrupted archive
write are preserved in the policy and transport evidence rather than discarded.
