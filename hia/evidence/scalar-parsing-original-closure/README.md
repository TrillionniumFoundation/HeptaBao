# Original signed integer and wrapping TTL observations

The author executed 19 required tests, including 4,096 seeded signed and 2,048
wrapping cases and 14 Core/native/original comparisons. Independent review read
the actual emitted HIA and complete original Rust parser closures, then executed
78 additional Rust-oracle byte-ABI observations and seven Core/native cases.
The observations cover original parsing and the explicitly separate output,
mode, finite-capacity and UTF-8 admission rules. All results and complete output
bytes agree; successful tails and failed outputs remain unchanged.

The review retains source hashes, original Rust staged-source hashes and exact
Core identity. All sources remained unchanged; the existing five-second native
deadline was retained. Core cases allocate no owned memory and leave no live
owner, byte or loan. The original HTTP error type and all error fields are
observed, and successful zero remains Some(0).

The signed parser's 64 KiB input cap is a new finite profile. Full parse_duration
floating-point semantics, token-field ownership, header absence/framing and
production HTTP integration are not established by these two entrypoints. These
prepublication observations require subsequent exact-candidate qualification.
