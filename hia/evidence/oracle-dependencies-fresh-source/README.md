# Fresh source builds for the additional original-Rust oracles

These observations record explicit network fetches into previously nonexistent
source/output paths, using Rust 1.95.0. Both actual CLI entrypoints completed:
serde_json plus four pinned dependencies, and zeroize 1.8.1. The builders then
verified the dependency receipts and an additional Rust program linked and used
actual Value, RawValue, arbitrary-precision JSON and Zeroizing<String>.

The source boundary is each exact upstream Git commit, clean checkout, package
version and current Cargo.lock metadata. The lockfile archive checksum is not
evidence that a crates.io archive was downloaded. Library hashes and compiler
identity bind the artifacts that were actually built. These are differential
oracle dependencies; they are not linked into the HIA libraries.

The evidence files bind the workflow, builders and lockfile observed at the time
of execution. This is not a GitHub hosted-workflow conclusion or qualification
of the complete HeptaBao product. New candidates still require full source-bound
application qualification.
