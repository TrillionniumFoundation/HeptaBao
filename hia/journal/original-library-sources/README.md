# Original library source references

These versioned upstream snapshots are read-only references for the create_new
phase fixture. They are not compiled into the HIA executable. The standalone
Rust reference calls the installed Rust 1.98 standard Path and Vec operations.

| File | Original source |
| --- | --- |
| rust-1.98-fs.rs | https://github.com/rust-lang/rust/blob/1.98.0/library/std/src/fs.rs |
| rust-1.98-path.rs | https://github.com/rust-lang/rust/blob/1.98.0/library/std/src/path.rs |
| rust-1.98-unix-fs.rs | https://github.com/rust-lang/rust/blob/1.98.0/library/std/src/sys/fs/unix.rs |
| rustix-1.1.6-linux-dir.rs | https://github.com/bytecodealliance/rustix/blob/v1.1.6/src/backend/linux_raw/fs/dir.rs |

The corresponding upstream MIT license texts are retained beside these files.
The phase fixture pins all four snapshots, actual compiler and standard reference,
original HeptaBao backend/guard, HIA policy, baseline and matching native image.
It covers 101 paths (827 helper calls), twelve Vec cases, and 329 injected phases
compared against the native entry. Helper calls are not counted as native calls.

After the local execution-host outage, the 1840-byte standard reference was
reconstructed in a new format (SHA256
966feb80b71a910b1c7bf48663d8b6680dfc02a276a1d76fbd04b7141181788e).
It is not the preceding 1702-byte reference. The unchanged permanent phase
fixture compiles and executes the current reference in each candidate run.
