# Complete candidate replay and KV source-order correction

Candidate `06c3677b179dcc94612bbb01c23b8c9b0af20f4b`, tree
`5392b7caef7dfb42f9a8b5e8b3e44047f57db7cf`, passed all 692 tests and
392,644 native calls in one complete clean-source replay. It had no failures,
errors, skips, expected failures or unexpected successes. Source bytes and
commit/tree identity remained unchanged throughout. The unchanged module
deadline and native bounds were retained. The complete 32-module / 116-export
build also completed.

A further exact-Core comparison found one mismatch: KV tests link kv.hepta
before domain.hepta, while the build registry listed the reverse order. Both
use the same exact source bytes and exports, but their canonical Core hashes
and native images differ. This is not recorded as an exact-image match.
The original failed binding observation remains in this folder.

This change orders the KV registry sources exactly as its existing tests.
No HIA function, test input or test deadline is changed. The next candidate
requires its own full replay and build-to-qualification source/Core check;
this earlier passing report is retained as historical evidence only.

The raw per-module report/log capsule was verified frame by frame, compressed
and completely read back before the uncompressed cache was removed. Its exact
original and compressed hashes are recorded separately. Full crate retirement
and the production server migration remain incomplete.
