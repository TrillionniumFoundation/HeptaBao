# Original primary HTTP rate-limiter closure

The author receipt binds all four unchanged candidate files and records 18
passing tests, 6,144 original-Rust differential cases and four Core resource
observations. The oracle compiles the actual constants, structs, complete
RateLimiter implementation and defaults extracted from `http.rs`.

Independent review read the original source, its projection, the complete HIA
generator and generated arithmetic, state admission and page-copy paths. Its
91 additional complete Rust-oracle observations and five Core comparisons pass.
These include all four page boundaries, 65,536 records, full u128 carry and
saturation cases, original false-result side effects and output atomicity.
The largest measured independent native call was below 0.460 seconds, within
the unchanged five-second call deadline. This finite observation is not a
worst-case execution-time proof.

The interface projects the original constructor and `allow_at` state. It does
not implement Instant sampling, synchronization, listener routing or response
emission, and does not establish production service equivalence.
