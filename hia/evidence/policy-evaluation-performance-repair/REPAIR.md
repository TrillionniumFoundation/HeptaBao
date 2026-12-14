# Repair of the observed maximum-profile timeout

The failed complete candidate report and raw worker log remain in this folder.
The previous linear selector lookup repeated up to 128 full key comparisons
for each rendered selector in each token/identity policy pass. The original
1 MiB snapshot / 1,024-rule / 128-binding fixture exceeded its five-second
native bound. Ten later errors were the expected closed-module consequence
of that first timeout, not ten separate business mismatches.

The replacement builds a private 1,032-byte offset index once, only after
complete canonical HTV1 admission. The original byte ordering permits binary
lookup. Two complete source-bound template adapters add a read-only index
argument and redirect only the lookup and render calls; original parsing,
flags, errors, output checks and ordering remain intact. The index is cleared
and dropped with the other private owners on every normal business return.

The frozen final source is
`934e0e3cb95ba30b90a4dfe61802eb9fff848c903ccff220f0d82b088b78e5e3`.
Its complete linked Core is
`80d8af57028fa6277b6bcf7035be3e22934354d8b610a84e2875502bd4dd4f8b`.
The five-source graph has 109 functions and 865 blocks, all with at most 16
parameters. Render flags are recomputed from the unchanged admitted header
instead of carried as an extra loop parameter. No backend limit was raised.

The author run passed 24 tests, 6,144 previous differential cases, 41 additional
original-Rust cases and five Core resource cases. Independent review added 151
original-Rust cases and seven Core resource observations. The unchanged full
maximum fixture took about 1.140 seconds in the author run and 0.720 seconds
in independent review. These are observations from these runs, not a general
performance guarantee; the original five-second native and 180-second worker
deadlines remain unchanged. Complete candidate qualification is still a
separate publication gate.
