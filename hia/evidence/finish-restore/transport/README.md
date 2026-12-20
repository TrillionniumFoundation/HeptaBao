# finish_restore native transport evidence

This candidate extends the frozen two-image staged-query transport with public
wire operation 11 and HIA-requested actions 41 through 44. The existing journal
image remains byte-identical. The restore image uses the actual
`durable_restore_finish_step` entry selected by the ordinary builder's `finish`
profile. The method policy and real Rust/HIA session fixture have separate owners
and evidence; this transport record does not claim the full backend rewrite.

## Input ownership and comparison

The 32-byte HJQ1 header carries the three replacement lengths. Action 41 reads the
additional eight-byte intent length. Action 42 then captures intent, snapshot,
ledger, and journal, in that order. Each body is bounded by the unchanged 64 MiB
wire limit. Three replacements retain the existing CFG slots 48 through 95 and
count at 96. The additional intent pointer, extent, and total capture count use
CFG 160, 168, and 176. Empty bodies have no mapping and still advance the capture
count. Each mapping becomes an owned cleanup obligation before its read starts,
including short or failed input reads.

Only a complete intent read copies `min(intent_length, 8192)` raw bytes into
output offset 204800. The source and destination are distinct owned regions.
HIA emits the explicitly typed CLD and REP MOVSB instructions; the transport
neither interprets intent magic nor compares its bytes. HIA determines whether
an oversized or malformed intent is stale after the required root verification.

Action 43 is permitted only in operation 11, phase 130, with cookie 0x31465248,
four complete captures, all three replacement owners, a closed snapshot file,
and the bounded current snapshot mapping. It temporarily sets WORK 728, calls
the actual restore policy entry with that mapping as its read-only input and the
ordinary full output/work buffers, requires a Boolean return, resets the flag,
and retires the snapshot read mapping. The HIA function performs byte equality.

Action 44 validates phase 139 and the selected replacement owner, then reuses the
existing single-write primitive with bounded offset and length. HIA controls the
ledger, journal, snapshot order and all short-write, EINTR, publication, and
cleanup outcomes. Response, next-request, failure, and exit paths retire intent
and replacement owners. Existing actions and all 1641 old symbolic rows remain
verbatim; 257 new rows supply dispatch, ownership, comparison, and cleanup.

## Actual checks

The complete encoder passed Core verification and native compilation using the
unchanged a4b61a87 pinned toolchain and its 1151-file cold source admission. It has
30 functions and 5659 instructions. The compiler image and matching cold report
are reused artifacts, not a fresh cold qualification. Native limits, 1 MiB
packing bounds, per-call three-second observer deadline, and the method exchange
deadline are unchanged.

The ordinary two-image build succeeded with root's builder source
`6c3f27cbefe59381412b96bc5187d919e301d576c9125789b510b45718d028d1`
and finish policy source
`774980f6adaeca79f1ed03aec51f65f88b7b836e15ad5cb1109b0b6b6cf66ca5`.
The emitted ELF is 617302 bytes, SHA-256
`0e22234bb464005acbf2450ab0c1c3635402dff94956138642744f24b96b6c3b`.
An independent decoder checked all 1763 native instructions, all 127 labels,
every relative reference, both complete policy images, and both padding gaps.
It also matched the separately authored textual assembly oracle, including the
new bounded byte-copy instructions. No assembler, linker, or executable template
produced the transport.

The repository's permanent helper code then ran directly against that complete
ordinary build: 69 native packer calls (39 malformed refusals, 11 capacity
refusals, 19 successful exact ELF emissions) and 52 native compression calls
(41 valid vectors/chaining cases and 11 atomic refusals). Every successful pack
was independently decoded. Full output/workspace observations and untouched
tails passed. These direct helper calls took 14.472241469 seconds; unittest
setup was not repeated and no session execution is counted here. The unchanged
1816-byte SHA kernel retains SHA-256
`82e1249e6fb2704791892f6a9bba44fa95fe0a0088d91159d638e84a5720a5f9`.

## Retained artifacts and limits of this record

The complete compiler component, ordinary build, independent review, and helper
observations are losslessly archived with per-member byte lengths and SHA-256
manifests. A workspace ENOSPC error occurred while closing the first helper
archive after all native controls had passed. Its exact partial bytes and error
record are retained. A separate archive was completed in task-owned tmpfs; no
test was rerun and no gate was relaxed to recover the export.

The successful build was handed to the real-session fixture owner for original
Rust/HIA comparisons. Its method equivalence and fault results, broader CI, and
remaining public restore operations are outside this component proof. A later
policy source revision requires a newly bound ordinary build; these receipts
remain evidence of the exact source identities above.
