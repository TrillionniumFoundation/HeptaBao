# Native journal restore_profile: policy and strict filesystem delivery

This component adds the original FileBackend descriptor-identity method as
HJQ1 operation 8. The three request u64 fields must be zero. The HIA policy
verifies the held directory descriptor, then writes its stored device and inode
as two little-endian u64 values. Success returns HJR1 status 0 and 16 body
bytes; method failures keep the writer fence. The pathname is not reopened.

## Executed component evidence

The unchanged a4b61a87 cold compiler produced an ordinary standalone native
build with 128 policy functions and 24 encoder functions. The executable is
356,322 bytes, SHA256
5e9dace6e57adf2102371fbb2d0e95b00da864fc96cd32a642d18b78b632ef8f.
The complete 1,151-source cold closure was readmitted; the cold compiler was
reused from the recorded CI artifact, not rebuilt in this component session.

All six policy matrices ran against the same native policy image. Their
11,319 candidate Core calls, 10,452 native comparisons and 142 separate
baseline Core calls passed. These are controlled policy observations, not
real kernel filesystem sessions.

| Matrix | Candidate Core calls | Native comparisons |
| --- | ---: | ---: |
| restore_profile | 665 | 665 |
| checkpoint | 4,325 | 4,325 |
| load | 3,234 | 3,234 |
| initialize | 1,811 | 1,783 |
| create | 1,168 | 329 |
| earlier policy | 116 | 116 |

The 125 retained checkpoint function bodies are byte-identical; only the
request dispatcher and step entry changed, and one profile helper was added.
The full policy uses 6,979 instructions within the unchanged 128-function and
8,192-instruction native limits. The independent transport decoder matched
all 941 instructions, 93 labels and 286 references. All three permanent
transport tests and their 23 actual native packer calls passed.

The policy subdirectory contains the complete compressed matrices, process
custody, source hashes, historical attempts and summary records.
The sibling restore-profile-transport evidence directory contains the ordinary
build, complete native archive, independent decode, permanent test observations
and retained ENOSPC/TLS failures. Source and evidence maps were independently
checked before publication.

## Strict original-Rust and native filesystem sessions

The pinned-original Rust fixture was freshly rebuilt with an explicitly owned,
unbuffered stdout descriptor. It writes a fixed 16-byte header and then the
body. The original backend source and method calls remain unchanged. Its three
original backend regressions passed again.

All 16 public-method test cases passed, covering 95 original-Rust/native pairs,
310 writer-fence observations and 190 complete syscall traces. Each successful
16-byte body was first checked against the device and inode of its own actual
opened directory; only then were distinct fixture identities normalized.
Ten terminal-output pairs retain exact output-prefix assertions. Eight cases
use real directory identities containing byte 0x0a; all 20 terminal traces
show no process-exit output retry. The original five-second whole-exchange
budget and two-oracle concurrency limit remain unchanged.

The same executable then passed all 82 retained public-method tests: journal
23 methods / 318 comparisons, initialization 17 / 154, load 17 / 121, and
checkpoint 25 / 295. A separate final audit rehashed all 2,659 live original
source and compilation inputs and all 387 registry archive checksums. This is
live compilation-input evidence, not a portable compiler distribution.

The sibling `../restore-profile-sessions/` directory contains the strict and
retained compressed reports, complete independent audit, archive manifest,
source drivers and authoritative process receipts. The initial buffered
adapter failures, temporary-storage failure, unknown earlier attempts and
unexecuted permissive draft are retained. The permissive draft was not used
for the passing run. Large complete trace/runtime archives have been verified
on the execution host; their separate Git transfer is still pending in this
commit, as recorded by the integration receipt.

## Remaining gates and scope

The permanent 17-method candidate-bound profile gate is now wired into native
qualification. Sixteen methods exercise real filesystem sessions; the other
method runs the complete 665-case policy matrix. This commit does not claim a
fresh execution of that combined CI wrapper, full discovery or full native CI.
Candidate-bound complete native CI and product head/merge CI remain required.

Staged restore publication and commitments, finish_restore, encrypted recovery,
and the production HTTP/TLS entrypoint remain open. The retained denominator is
53 crates, 1,199 Rust source files and 711,961 Rust lines including tests, with
no whole crate retired.
