# Original listener duration parser closure

The complete unchanged `http_consistency_duration.rs` is compiled by real Rust
1.95.0. The native implementation retains the original 128-byte input rule and
60-second budget, full u64 overflow ordering, all units and original binary64
fraction rounding. Root authored the new evaluate/parse functions; another
agent independently reviewed them and authored the committed test suite.

The independent final run passed 16 tests, 7,248 actual Rust/native comparisons,
16 Core/native/original cases and six separately labeled Core-only extent
checks. All native calls retain five seconds; the suite retains 180 seconds.
The original HIA SHA is
`753cb3956179116989421fbf99ac7a70c307d6720f50f95fec4eb62af08e3ea1`.
The frozen linked Core SHA is
`8ab1a30da997c00530412eb229f6947d30ce103b726ad0e577cdd4141e78ec9e`.

The first independent run failed one hand-written expected value: the actual
original Rust and HIA both return 59,999,999,999 ns for the near-one-minute
fraction. The raw failed run and correction record remain here; no business
source changed to repair the test. Reused fraction helpers are exact source
bindings, and are not described as independently authored arithmetic.

Success writes eight result bytes and preserves the output tail. Original
business errors preserve all output. All admitted normal returns clear the
whole caller workspace; byte-admission errors preserve it. No dynamic HIA
allocation, actual listener, waiting loop or production cutover is claimed.
The final candidate must separately pass the complete clean-source suite.
