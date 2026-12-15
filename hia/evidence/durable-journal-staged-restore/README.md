# Native staged restore reads and commitments

This component adds a second checked HIA policy image for the original
`staged_restore_replacement` and `staged_restore_commitments` methods.
The original 128-function journal image is retained byte for byte. A native
HIA encoder emits the complete standalone ELF, places both policy images and
resolves their labels. There is no runtime Python, Rust, assembler or linker.

## Implemented behavior

HJQ1 operation 9 reads `restore-new-state.hbs`, `restore-new-ledger.hbl` and
`restore-new-journal.hbj` in order. Its response contains a 24-byte length
table and the three complete captured files. It preserves the original
method's absence of an extra final directory check after all three reads.

Operation 10 reads the six old/new staged files in the original order. Each
commitment contains its complete little-endian u64 length and SHA-256 digest.
The hashed bytes are the little-endian domain length, the exact domain
`heptabao.durable-service.restore-component.v1`, the little-endian file length
and the complete file contents. Reads are bounded at 64 KiB. As in the
original method, a raw interrupted read is an I/O error, and each successful
file receives a final check of the held directory descriptor.

The method state machines, framing, hashing and error choices are HIA.
Both new requests require their three reserved u64 fields to be zero.
Method errors retain the held directory owner and writer fence.

## Evidence already executed

The corrected pure-HIA policy has 20 functions and 3,069 instructions. Its
full matrix passed 4,036 complete-buffer Core/native comparisons across
1,136 scenarios, including 1,122 injected faults, 945 atomic private ABI
refusals and 259 unchanged legacy delegations. The run took 46.66 seconds
within the unchanged 180-second module budget. The full compressed matrix,
source identities and native compilation receipt are retained under
`hia/journal/evidence/staged-restore/`.

The first policy generation exposed an atomicity defect: a malformed SHA
cursor could cause a commitment-length write before rejection. The corrected
generation checks the cursor before any mutation. The actual failed probe
and the original source/compilation/performance evidence are retained.

The ordinary two-image build and three permanent transport tests were first
executed with the earlier policy generation. Those historical tests include
69 actual native packer calls: 39 malformed refusals, 11 capacity refusals and
19 successful outputs. Every successful output was independently decoded;
all 1,073 instructions, 104 labels, 345 references, both images and padding
gaps matched. The complete 478-member archive preserves all raw observations
and the original standalone image. It is historical transport evidence; it
does not qualify the subsequently corrected policy's filesystem behavior.

The root's independent packer-layout run contains another 69 calls using two
opaque existing policy images. It did not execute the emitted ELF. Its
363-member archive preserves 183,543,864 raw bytes in a lossless 420,756-byte
XZ file. A subsequent 51-control host review verifies compiled-image binding,
full packer-output hashes, exact return values, selected source dependencies
and execution of captured source instead of stale cached Python bytecode.

The corrected second-generation policy also has a completed ordinary build:
465,205-byte ELF, SHA256
48b28f7b67e6edee096968a1c471f967262e4268ae44f30afa6228113cb375ac.
Its complete 34-member archive was independently rehashed. The actual native
packer receipt, all live application sources and all decoded instructions,
references, image bytes and padding matched. This is the current corrected
component build; real staged filesystem sessions remain pending.

The original Rust wire adapter now calls both staged public methods directly.
Its existing operations 1 through 8 are byte-identical after removing the two
new branches. Unknown-operation controls now use operation 11. A fresh
candidate-bound original producer is required for these new branches.

## Open acceptance gates

The pure scalar HIA hash did not finish six full 64 MiB artifacts within the
five-second whole-exchange deadline. The actual failed run remains evidence;
this component does not reduce file sizes or extend that deadline. A separate
bounded-batch scalar compression implementation is being developed.

Actual original-Rust/native filesystem pairs for these two methods, a fresh
candidate-bound complete native suite, and complete product qualification
remain required. The registered executable is a component, not an activated
production service. Restore publication/finish, encrypted recovery,
HTTP/TLS/provider integration and whole-crate retirement remain open.

The 128-function/8,192-instruction limits, 1 MiB native packer buffers,
five-second exchange budget, 180-second module budget, two-oracle concurrency
and workflow limits are unchanged. The cold compiler is the recorded a4b61a87
artifact with its complete source closure readmitted; no new cold compiler
qualification is claimed here.
