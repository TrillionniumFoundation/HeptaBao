# Native consistency decisions

This module implements the complete pure `Settings::default`, `Settings::checked`,
`IndexValue::raft_index`, `ResponseIndex::raft_index_for_cluster` and
`Headers::decide` methods owned by `crates/heptabao-server/src/http_consistency.rs`.
The original complete listener-duration implementation and real serde/base64
visitors provide the differential oracle. These are primary-server helpers;
the production listener still requires migration.

## Wire contract

All five native exports return status0 on success and write only the documented
result prefix. All read-only inputs and each output tail remain unchanged.
Settings original errors are 1 invalid fallback, 2 invalid listener duration,
3 over listener budget. New typed-admission256, invalid input string UTF-8257
and output-capacity260 errors preserve every external byte.

settings_default(out) and settings_checked(request,wait,fallback,out) produce
32-byte HBCS0001: fallback u32 at8 (0 Fail/1 Forward), missing_forward u32 at12,
complete Duration seconds u64 at16, nanoseconds u32 at24 and zero u32 at28.
Request16 HBCQ0001 has wait/fallback presence and missing_forward bytes8/9/10;
bytes11..15 are zero. Absent optional strings require empty byte buffers.
Typed strings are validated before the original method. Inside that method,
fallback validation still precedes wait parsing and its minimum25ms clamp.
The frozen complete listener-duration kernel is called with owned 8/48-byte
buffers, preserving its actual binary64 fractional rounding and60s budget.

raft_index(value,out) and response_index(encoded,cluster,out) produce24-byte
HBIX0001, presence u32 at8, zero u32 at12 and full u64 index at16. None and
Some(u64::MAX) remain distinct. Canonical index text retains the exact prefix
and decimal formatting test of original IndexValue::raft_index. The response
operation calls the frozen actual base64/IndexValue visitor kernels. It does
not inherit RawHeaders'12KiB check: the original ResponseIndex method has none.

decide(headers,observation,settings,out) directly consumes the frozen32-byte
HBCR0001 header plus its declared cluster/value byte ranges. It also consumes
the HBCS0001 result above. Their remaining result-buffer tails are outside
the typed logical records and are ignored, matching the producers' preserved
output-tail contract; no header or settings metadata is hidden in a tail.
Both records are completely typed-admitted before the decision.

Observation is exactly64+cluster_length bytes. HBCO0001 has presence, standby,
committed presence, applied presence u32 at8/12/16/20, committed/applied u64
at24/32, cluster length u32 at40 and elapsed u32 at44; bytes48..63 are zero.
Absent observation/Option fields have zero encodings. Its actual UTF-8
cluster follows. The decision output16 HBCD0001 has u32 enum at8:
0 Continue,1 Forward,2 Await,3 Reject; bytes12..15 are zero.

Each foreign extent is bounded to1MiB. String and record contents retain full
bytes, u64 counters and all valid Duration seconds/nanoseconds. Headers flag
combinations are typed rather than restricted to combinations produced by
RawHeaders. decide never reads Settings.wait for a decision, just as Rust.
This group excludes the admit loop, Instant sampling, sleep, locking, forwarding
transport and response publication. No production listener integration is
claimed. All private owners are cleared before drop on normal success/error.

## Source binding and validation

The linked HIA sources, in order, are `server_acl`, `server_duration_binary64`,
`server_consistency_duration`, `server_consistency_headers` and
`server_consistency_decision`. The complete verified Core SHA256 is
`9c0ade0c6c8c6b0cf73ca7f375d536d71160dfee1ba45cc31ef7ad2c4830b95f`.

The [independent component observation](evidence/consistency-decision/observation.json)
records 20 passing tests, 6,144 generated original-Rust comparisons, 540 directed
comparisons, 14 Core comparisons and 18 zeroed private-owner drops. The HIA source
and tests were frozen without changing business code or assertions and exercised
against application e06dd82a and clean Hepta 29ce89e. That component observation
does not claim a complete suite for a later integration tree.

Run both suites with the existing verified Rust dependency environment:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v \
  hia.tests.test_server_consistency_decision \
  hia.tests.test_server_consistency_decision_rust_differential
```
