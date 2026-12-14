# Durable journal initialization: component evidence

This batch implements the fixed Linux x86-64 `FileBackend::initialize_empty`
profile in HIA. The production Rust entrypoint remains active and no Rust crate
is retired. Full candidate CI must execute the new source tree; these component
receipts do not supply that candidate's original-Rust producer.

## Executed results

| Gate | Observed result |
| --- | --- |
| Ordinary pinned compiler build | PASS; 102 policy functions, 21 encoder functions; 244,837-byte ELF |
| Real original-Rust/HIA sessions | PASS; all 17 methods, 154 response/filesystem pairs, 274 retained-fence checks |
| Maximum actual payload | Three 67,108,864-byte bodies; all 201,326,592 file bytes compared |
| Syscall observations | 208 complete trace files and 1,210 raw session events |
| Updated initialization matrix | 1,811 Core calls: 1,783 complete native comparisons and 28 helper calls |
| Legacy initialization comparison | 30 complete old-policy comparisons; 240 scenarios and 258 injected observations |
| Updated create_new matrix | 1,168 Core calls: 329 native phase comparisons, 827 original Path helpers and 12 Vec checks |
| Original journal matrix | Retained complete report of 116 native/Core cases, independently parsed and hashed |
| Transport gate | Retained 3-method report, 23 native calls and independent 591-instruction / 74-label decoding |
| Permanent test discovery | 1,022 methods in 87 modules; all 1,004 old IDs retained; 155 Python sources parsed |
| Complete new candidate CI | Pending its own source-bound workflow |
| Production service replacement | Incomplete |

The maximum-size method ran in the full seventeen-method command without
`--only` and without skips. Both real implementations retained their writer
fence after initialization and released it on explicit close. The fixture
compares file bytes in bounded chunks; hashes are additional evidence rather
than a substitute for the byte comparison.

The component runtime job is `1a276d697a7-10ced-1b65b`, with authoritative
exit zero, complete durable output and elapsed time 3.057942898 seconds.
`sessions/handoff.json` contains the full command, its request digest, all
twelve pinned inputs and the compiler version. `sessions/independent-audit.json`
rechecks every pinned input, every trace and the complete maximum-size row.
The accompanying archive retains all 208 traces, the original full report,
build receipt, executable and verification inputs.

`policy/matrices.json` records the updated fixtures' separate completed
processes. Native comparisons include all three mutable buffers. The injected
phase observations are separate from actual filesystem sessions and do not
claim physical disk-failure reproduction.

`transport/handoff.json` keeps the failed four-section build and the successful
five-section build. The correction inserts the existing `read_request`
section boundary; it changes no symbolic instruction and raises no compiler
limit. The main executable build and the transport-test build have distinct
receipts and the same executable bytes. The old regression process's original
supervisor identifier was not recovered; its full reports, command return
codes and fresh independent byte readback are retained without claiming a new
authoritative supervisor status for that historical job.

## Evidence organization

- `sessions/`: complete physical differential, traces, independent audit and export script.
- `policy/`: complete updated initialization/create_new matrices and wrapper review.
- `transport/`: failed and passing builds, old phase matrix, transport calls and disassembly.
- `permanent-discovery.json` and `permanent-discovery.json.gz`: compact summary and complete old/new test-ID lists.
- `original-wire-component.json` and `original-wire-smoke.json`: unchanged original backend linked through the added operation-5 wire observation.
- `policy-generation-history.json`: initial rejected policy generation and corrected source history.

All existing budgets remain: five-second executable exchanges, 180-second
module and cold qualification, three-second cold cleanup and transport
observation, five-second worker reap, at most two oracle workers, and the
15-minute HIA CI job. The complete original Rust workspace is a separate gate
with its existing 360-minute job budget.

The preceding exact-head product job for commit `79b533f` failed nine
server-library tests; the failure is recorded in
[the original-product observation](../ci-79b533f/rust-workspace-failure.json).
That failure remains open. A passing HIA component does not turn the whole
Rust product workflow into PASS.
