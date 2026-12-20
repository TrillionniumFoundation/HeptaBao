# Batched HIA staged-restore reads

The two-image journal executable now handles `staged_restore_replacement`
and `staged_restore_commitments` with bounded native SHA-256 compression.
The checked HIA policy owns the domain, declared lengths, chunk cursor,
partial-block carry, final padding, digest framing and method error order.
A HIA instruction encoder produces the scalar compression kernel and its
labels directly from typed instruction operands. It does not embed an
assembler-produced executable or call a host hashing library at runtime.

The final executable is 480,182 bytes, SHA-256
`1fb2d16222113ea140d8f8ba0199d2b0ff568c7454127509f013c9d22d4c0738`.
Its complete ordinary build receipt is bound by SHA-256
`f55a30aa36ae7fc082d318ea54a6546ce0b5d812ef9ed1599ce91e7699e4f2de`.
The original 128-function journal/profile policy remains unchanged.

## Completed checks and their scope

- The generation3 policy has 21 functions and 3,417 instructions. Its full
  recorded matrix passed 4,277 complete Core/native comparisons across 1,137
  scenarios, including 1,122 injected observations, 1,074 atomic private-ABI
  refusals, 259 unchanged legacy delegations and 48 independently modeled
  compression observations. The matrix took 110.289 seconds under the original
  180-second module deadline.
- The transport's four permanent tests passed 69 packet calls and 52 actual
  native SHA kernel calls. Those tests used the same scalar transport with
  generation2 policy; the final generation3 artifact was then built and decoded
  separately. The SHA vectors include arbitrary chaining states, complete
  64 KiB batches, padding boundaries and a chained million-byte message.
- A fresh source-bound Rust reference and the final native artifact passed
  26 filesystem test methods, 444 complete pairs and 2,088 writer-fence checks.
  The separate retained suite passed 98 test methods on the same pair of
  executables. Complete durable process receipts are preserved here. The full
  session report is 14,315,154 bytes, SHA-256
  `1d3c3a28be291b52848fc03da3785fc58fc4e29b9952b787a6ee1b075b667f18`;
  its full lossless report, the retained report, independent audit and archive manifest
  are now under `actual-sessions/`. The larger trace/source/runtime archives are
  still being transferred from the completed operator-host export.
- The root review regenerated both policy and transport source text exactly,
  checked all 33 source/evidence Git object identities, rehashed all 1,039
  members of three complete archives, checked all 11 live application source
  inputs, revalidated the entire native pack receipt and independently decoded
  every final executable instruction and target. This review reused completed
  native artifacts and did not rerun native execution or claim a fresh cold
  compilation.

The permanent session and complete policy modules are separate so each keeps
the existing 180-second module budget. Each logical exchange still has one
five-second deadline. Shared original-oracle admission remains read-only and
the candidate workers execute verified private copies.

## Preserved failures

Earlier pure-HIA whole-payload compression exceeded the unchanged five-second
method deadline. The scalar component's earlier 384 MiB aggregate timing probe
also reached its separate three-second observer limit. Both records remain
preserved in the prior and scalar-component archives. Generation3's stale
unknown-phase test and actual carry-cursor bound failure are retained under
`history/`; the repaired final matrix is a distinct completed observation.
The checkpoint CI shared-chmod setup failure remains under
`../shared-oracle-isolation/` with its complete original qualification report.

## Remaining product boundary

Fresh combined candidate CI is pending. These are physical FileBackend
components; they do not yet implement `publish_restore`, `finish_restore`,
the fifteen immutable-object methods, encrypted DurableService recovery or
production server integration. The project completion and production-entry
flags remain false. Test-method counts are not counts of public backend APIs.
