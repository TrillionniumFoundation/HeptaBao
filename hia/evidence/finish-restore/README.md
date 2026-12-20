# Native finish_restore component

The `durable_restore_finish_step` HIA entry accepts operation 11 through the
explicit `finish` builder profile. It keeps all 21 prior query functions and the
complete original 128-function journal image. The wire captures intent, snapshot,
ledger and journal before calling the public backend operation.

## Current source: capacity-terminal exit correction

The current source preserves the original operation-11 capacity contract:
replacement or intent lengths beyond the wire bound receive status 10 and end
the session with exit 0. Malformed or truncated framing still ends with exit 64.
The HIA `finish_reply` now selects that exit value before the existing terminal
reply and root release. All other 34 HIA functions, the 21 frozen query functions,
the original Rust wire and the complete 18-method public session suite remain
unchanged.

The regenerated policy contains 35 functions and 6,663 instructions, with SHA-256
`edbea23506987440e67f40e6c8edff2f65023b2c7780a3fe06d7f2f68312356f`.
The permanent policy gate binds these exact new bytes. Its existing capacity
cases now require the original exit 0 and terminal state; malformed-frame cases
retain exit 64. The complete 1,460-comparison matrix and all public sessions must
run on the newly built artifact. Source regeneration alone does not qualify it.

## Recorded generation-2 results

Generation 2 contains 35 functions and 6,660 instructions. It retries a raw
`EINTR` result in file-sync phase 140 and directory-sync phases 147 and 152.
The transport performs one syscall and returns its result; retry policy belongs
to HIA. Returning the same action does not add a root check or modify a buffer.
The original Rust operation retries these interrupted sync calls. The transport
source review and six existing original-Rust/native checkpoint pairs are recorded
in `fsync-eintr-review-v1.json`.

The newly bound ordinary build produced the 618,337-byte executable with SHA-256
`1cea2513736502bfe80c9e0373040f0cb83cb02f2881bb8afacc11520137a4a4`.
Its restore image has SHA-256
`527528cc4075f67ead45faa4906cce327fc34d292e56e70348653c32b836931d`.
The old journal and transport images are byte-for-byte unchanged. The independent
decoder checked all 1,763 transport instructions. The 51-member complete build,
its archived application inputs and the readback checks are under
`transport-generation2/`.

The full generation-2 injected policy matrix passed 1,460 complete Core/native
buffer comparisons across 204 scenarios, including 343 private-state atomic
refusals, 35 borrowed equality comparisons and 120 old-entry delegations.
A separate run of the actual permanent
`hia.tests.test_journal_finish_restore_policy` module invoked the ordinary builder
and passed that whole matrix in 58.488567 seconds. It ran one test with zero
failures, errors or skips, retained the 180-second module deadline and checked
all 22 isolated source-closure inputs unchanged. Its full observation, stdout,
stderr, exact inputs and process receipt are under
`permanent-policy-generation2/`. This run uses the qualified compiler and cold
receipt already recorded; it does not claim a new cold build or complete
candidate CI.

The permanent collector includes both the finish policy module and the public
session module. The latter calls the actual original `FileBackend::finish_restore`
through operation 11, requires the admitted private original executable and
ordinary finish native build, and retains failures, partial results, full
filesystem observations and process cleanup. The collector's eleven structural
and observation-preservation controls are recorded under `ci-wiring/`.

## Original method and historical evidence

The fresh original Rust reference completed three backend regressions in
113.404 seconds. Its operation-11 bridge calls the original method body without
rewriting it. The completed stdout receipt remains separate from the later
unavailable process-status query.

The original publication order is ledger, journal, then snapshot, with a durable
boundary after each rename. Every rename failure, including the first, maps to
`OutcomeUnknown`. After all three active leaves are published, the six staging
removals and final directory-sync errors cannot invalidate success.

Generation 1 and its 1,236-case component PASS remain preserved in the previous
commit and evidence archives. That matrix used an incorrect interrupted-sync
expectation; it never established public method equivalence. The first compiler
name-limit refusal and the interrupted archive write are also retained.
`root-component-custody.json` describes those generation-1 bytes, not generation 2.

## Remaining gates

The generation-2 public session has an actual failure: an over-capacity request
returns status 10 in both implementations, then the original Rust exits 0 while
HIA exits 64. Seventeen of eighteen test methods passed; the complete suite
failed. The original operation-11 wire returns `Ok(0)` for both capacity checks;
the generation-2 `finish_reply` incorrectly sets every terminal reply to exit 64.
The first fixture had also incorrectly expected 64 from the original reference;
that fixture error and the subsequent product mismatch are distinct retained
failures. The source correction above still requires a newly bound build and a
full public rerun. The generation-2 component matrix and permanent policy PASS
above do not qualify the corrected source or close the public behavior gate.

Complete retained regressions against the final artifact, complete candidate-bound
qualification and production integration also remain open. An unknown remote
launch or unavailable status is not a PASS.

`publish_restore`, fifteen immutable-object methods, encrypted service recovery
and production integration are separate remaining product work. The production
Rust entrypoint remains active; no whole Rust crate is retired and the full
rewrite completion flag remains false.

Existing budgets remain: five seconds per complete exchange, 180 seconds per
module, three seconds per observer, two oracle workers, and the existing cold
build and CI job limits. The larger staged/profile runtime archive transfer is
still pending even though its complete detailed session reports and independent
reviews are committed.

