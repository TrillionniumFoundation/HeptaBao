# Immutable shared original oracle under concurrent qualification

Native CI run 49489984977, consumer job 152373242827, completed at checkpoint
commit 031010ba959c85460d03741b6b533f7bdcf11f48 with one setup error. It ran
1,052 successful tests; the 18 load tests did not start. The complete artifact
16858909186 was downloaded, its published SHA-256 matched, and all 2,298 ZIP
members passed CRC verification. The exact failed module report and log are
preserved here. This failed run remains a failure.

The cause was a mutation of the shared original Rust executable by the test
admission path. Every module called chmod(0500) on that same artifact, both
during setup and final validation. Even a same-mode chmod updates ctime. A
concurrent module correctly detected the change during its strict file read.

Admission now reads the shared artifact without changing its permissions.
After all original candidate, manifest, source, compiler and binary checks,
each module copies the verified bytes into its private temporary directory,
sets permissions on that private file and verifies it again. Teardown checks
the private executable as well as the complete original shared admission.
The existing ctime, inode, regular-file, single-link and byte-hash checks are
retained. Two module workers and all runtime deadlines are unchanged.

Six permanent regression tests cover two concurrent private copies, a
deterministic reproduction of the same-mode chmod race, digest mismatch,
symlink/hardlink refusal, preservation of an existing destination and detection
of a changed private executable. The targeted local run passed all six using
the actual unchanged source functions extracted from the corrected module.
This local test did not execute a native oracle or the full candidate package;
the fresh complete CI result is a separate acceptance gate.

The source review confirms that the prepared-admission AST only loses the
shared chmod call. All its validation remains; the file-identity functions and
original journal test classes are unchanged. The full failed qualification
report is also preserved here as ci180-qualification.json.xz. Decompression
reproduces all 33,646,661 original bytes; qualification-archive.json records
both hashes and the completed readback. The complete failed-module report and
log remain separately available for direct review.
