# Restore profile: checked policy and retained phase matrices

This addition implements the original FileBackend::restore_profile method in the checked HIA journal policy. Public wire operation 8 accepts the existing 32-byte HJQ1 request with all three reserved u64 fields zero. A successful reply has status 0, length 16, and the stored directory descriptor's device and inode as two little-endian u64 values.

The policy performs the original descriptor verification first. An unsuccessful fstat observation returns BackendError::Io, including EINTR. A successful observation with the wrong directory type, device, or inode returns InvalidRoot. The original method does not revalidate the directory pathname, read artifacts, or reject a zero link count. It returns the stored descriptor identity only after successful verification.

## Source and native identity

The parent application is checkpoint commit 031010ba959c85460d03741b6b533f7bdcf11f48. The generated source contains 128 functions and 6,979 HIA instructions. The pinned ordinary native compiler accepted it under the unchanged limits of 128 functions and 8,192 instructions. The complete Core SHA-256 is 7995a274aaa75b16ea5e19f0b3f37bc49db4af32165a9a38fe76ae31702c6c4f.

The source retains 125 of the 127 checkpoint function bodies byte for byte. Only durable_journal_phase_10 and durable_journal_step change; durable_journal_restore_profile is the single added function. The new fixture also binds the older load baseline and verifies 115 retained function bodies. source-custody.json records every source hash and every retained checkpoint body hash; profile-summary.json binds the exact source, original Rust code, fixture, clean pinned compiler, native image, and ordinary build receipt.

All six matrices executed the same native image, SHA-256 5c8df0b6403f5badce310704200b150f942fe33db2bc871f2e3754cb4ab66bfb. Its ordinary build receipt is 67fcb337a67cca639359e1d276f59437314816b7bb3974f09b7e9345f4faa222 and its complete ELF is 5e9dace6e57adf2102371fbb2d0e95b00da864fc96cd32a642d18b78b632ef8f. The compiler remains the clean Hepta commit a4b61a87fb59eaa432f2aa37f43209624c90f853, tree acda5cbd4f810bdc873046e64c01a0749634583b.

## Executed matrix results

| Matrix | Candidate Core calls | Native comparisons | Separate baseline Core calls |
| --- | ---: | ---: | ---: |
| Restore profile | 665 | 665 | 43 |
| Checkpoint | 4,325 | 4,325 | 36 |
| Load | 3,234 | 3,234 | 33 |
| Initialize empty | 1,811 | 1,783 | 30 |
| Create new | 1,168 | 329 | 0 |
| Original journal policy | 116 | 116 | 0 |
| Total | 11,319 | 10,452 | 142 |

Initialize retains 28 direct helper Core calls. Create retains 827 comparisons against the pinned original Rust Path helper and 12 original vector cases; its 329 injected phase cases also ran against native HIA. Counts are unchanged from the prior checkpoint fixtures except the new restore-profile matrix. Generic unknown-operation controls move to operation 9, and generic unknown-phase controls move to phase 102, because operation 8 and phase 101 are now defined. Private old-operation refusal tests remain.

The new matrix covers 98 complete successful identity scenarios, both constructor modes, all u64 identity extremes, 301 root observations, 52 private ABI cases, malformed reserved fields, response-write failures, error precedence, wrong descriptor types, bitwise device/inode mismatches, and request reuse after errors. Each candidate step compares its action and complete output/work buffers with the source-backed reference and the actual native image. Its 43 baseline calls compare complete legacy states.

The profile matrix completed in 6.52 seconds in durable job 1a278abf061-10ced-1cb1f. The retained matrices completed sequentially in durable job 1a278b08eeb-10ced-1cb60, whose authoritative status is succeeded, exit 0, with complete durable output. Their measured fixture times were 41.67 seconds for checkpoint, 42.42 for load, 20.37 for initialize, and 9.55 for create. No module timeout or test case was removed. Each retained module retained the 180-second wall-clock limit and five-second process-group termination/reaping budget. The original Rust helper compiler was the existing pinned Rust 1.98 toolchain; no new toolchain or alternate implementation was substituted.

## Private ABI

The existing 1,024-byte work buffer is unchanged. The new operation uses phase 101 and existing action 4 to obtain the root descriptor observation. On success, checked HIA authors the entire 16-byte identity body at COMPONENT offset 131072 and the HJR1 reply header, sets REPLYLEN to 32, END to zero, and PHASE to 9, then requests bounded output through action 35. Error replies use existing action 15. The next dispatch uses the unchanged phase-9 response continuation.

The phase requires operation 8, zero expected/target/length/progress/next/end fields, and an inactive checkpoint borrowed-call flag. Existing minimum buffer sizes and constructor-mode checks remain. The native adapter performs bounded output and ownership cleanup; identity interpretation and BackendError selection stay in checked HIA.

## Reproduction

The permanent test wrapper is maintained with the real session fixture by the sessions workstream. The standalone policy fixture takes the same CLI shape as the checkpoint fixture:

```text
python -B hia/journal/verify_restore_profile_policy.py \
  --repository REPOSITORY \
  --toolchain PINNED_HEPTA_CHECKOUT \
  --source hia/journal/durable_journal_policy.hepta \
  --baseline hia/journal/baseline-checkpoint-policy.hepta \
  --generator hia/journal/generate_durable_journal.py \
  --reference-fixture hia/journal/verify_create_policy.py \
  --native-build ORDINARY_NATIVE_BUILD \
  --output UNIQUE_REPORT.json.gz
```

The fixture checks the exact regenerated policy, source-backed identity semantics, retained bodies, clean compiler checkout, and ordinary native build binding before and after execution. The older fixtures remain independent and are rerun against the new image. retained-matrices-runner.py and retained-matrices-process-v1.json.gz preserve the actual commands, wall-clock enforcement, child exit codes, source-stability checks, and per-module report hashes.

## Evidence and limitations

The six compressed reports contain all compared states and observations. regression-summary.json contains their actual counts and identities. durable-process-custody.json.gz preserves launch requests and authoritative process states. source-staging.json.gz records the 19 source and reference files staged before execution.

The phase matrices inject syscall results and metadata; they do not pretend to perform real filesystem faults. Actual original-Rust/native descriptor, lock, pathname, and error-reuse sessions are supplied separately by the sessions workstream. This addition does not migrate the production Rust entry point or claim completion of the whole durable backend.

development-history.json retains the interrupted local fixture-writing attempt, the corrected unexecuted draft/editor assertion, and the ordinary build's ENOSPC failure followed by an unchanged-source successful build in available storage. The full ordinary build was subsequently recovered and hash-verified on ai395; recovery is not represented as a fresh compiler execution. Earlier checkpoint failures and receipts remain frozen in the preceding checkpoint evidence directory.

