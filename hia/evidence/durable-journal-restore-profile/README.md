# Native journal restore_profile: component delivery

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

## Current gates

The fresh pinned-original Rust fixture compiled successfully and reran its
three original backend regressions. The initial 15-method paired filesystem
run exposed a reference-adapter issue: global line-buffered Rust stdout could
retry a failed prefix during process-exit cleanup when the device/inode body
contained a newline byte. Its failures and exact traces are retained.

The owned wire adapter is being changed to explicit unbuffered stdout with a
single fixed header write followed by the body. The original backend source
is unchanged. Strict failure-output comparisons will be rerun; this delivery
does not waive those assertions or claim the paired filesystem gate passed.
Candidate-bound complete native CI and product head/merge CI remain required.

This delivery does not implement staged restore publication, staged artifact
commitments, finish_restore, encrypted recovery, or the production HTTP/TLS
entrypoint. The retained denominator is 53 crates, 1,199 Rust source files and
711,961 Rust lines including tests, with no whole crate retired.
