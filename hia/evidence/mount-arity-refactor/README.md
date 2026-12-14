# Mount route arity and exact source provenance

The canonical change extracts the existing ordered row validation into
`mount_route_row_validate`, with a read-only table, five scalar inputs and the
same scalar status. The caller re-reads already validated immutable metadata.
No public signature, original callsite, error precedence or state layout changes.

Seven original wide blocks could not fit the existing 16-argument domain through
dead-parameter removal alone. The route/helper now use at most 13 block/edge
parameters. The complete 14-source ServiceCore graph verifies with 322 functions,
1,568 blocks and 10,366 operations; its maximum arity is 15.
The unchanged whole-module function/instruction limits still require typed
module linking for a complete standalone handle executable.

## Actual observations

`observation.json` and `evidence.json.gz` bind the original
3c608b417730a3d250c26d6868fb83a97902d623 baseline, candidate mount source and
29ce89eda8ecfaf914f458db23f361bee2314cf7 toolchain. Before and after each passed
42 tests, 8,966 native calls and 13 Core calls, without failures, errors or skips.
The full ordered input/output digest is identical. The cases include unchanged
original Rust route/store comparisons and joint maximum mount table fields.

The canonical arity patch alone reaches diagnostic 25 at preexisting implicit
mutable-to-read-only calls. A separate reversible explicit-reborrow control
produced a 58,657-byte ELF and passed 18 unchanged mount tests with 3,548
independent executable runs, including 3,114 original Rust comparisons.
Its exact compiler admission reused the already complete cold qualification;
it was not a new cold replay. The control is not a production CLI and is not
the canonical source. Six read reborrows remain for the typed-module mapper.

The first wide-block diagnostic 15 and raw-concatenation diagnostic 45 remain in
the evidence. No qualification budget, compiler bound or application capacity
was enlarged. These receipts apply to their recorded sources, not automatically
to every later repository commit.

## Reproduction

The permanent `hia.tests.test_mount_arity_provenance` test verifies both full
Core graphs, exact reconstruction of all 46,846 original mount source bytes,
unchanged public signatures and original callsites. Its negative control
changes a validation predicate and updates the candidate hash; reconstruction
must still reject the changed semantics against the original source identity.

Run from a clean checkout with the pinned toolchain and actual Rust compiler:

```sh
python3 -B -m unittest hia.tests.test_mount_arity_provenance -v
python3 -B hia/evidence/mount-arity-refactor/run_regressions.py \
  --repository . --output /tmp/mount-regressions-new
python3 -B hia/evidence/mount-arity-refactor/build_witness.py \
  --repository . \
  --provenance hia/evidence/mount-arity-refactor/provenance.json \
  --compiler "$HEPTABAO_HIA_COMPILER" --cold "$HEPTABAO_HIA_COLD_REPORT" \
  --output /tmp/mount-witness-new
python3 -B hia/evidence/mount-arity-refactor/run_witness.py \
  --repository . --witness /tmp/mount-witness-new \
  --output /tmp/mount-executions-new
```

Supply new output directories. Runtime fixture calls retain the five-second
limit and empty PATH; whole-framer Core checks retain 1,000,000 steps. The
test-only HMC1 frame admits 1 MiB combined input, not simultaneous maxima for
independent application buffers.
