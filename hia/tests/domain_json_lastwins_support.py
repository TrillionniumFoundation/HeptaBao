"""Test contract for domain_json_lastwins_decode(input,output)->u32.

Uses the exact same arena protocol as Reject: surviving child chains retain
last-occurrence source order and numeric ranges refer to original input bytes.
Every input value, including all subsequently replaced descendants, counts
against 8192 input nodes and root-zero depth32. Input remains at most512KiB.
The complete source syntax and all old values are admitted before reduction.
The final tree is compact: parent, sibling and container child indices are all
rewritten; there are no orphaned or duplicate-key nodes, and its UTF-8 pool has
no discarded strings/keys. Only the final used arena is published, so output
capacity is based on the retained tree. Output is atomic on all normal errors.

LastWins uses the existing Reject syntax/budget/input/output error values;
DUPLICATE is not returned by this new entry. Its only external export is
'domain_json_lastwins_decode'. Parse, compact and other helpers are internal and
require source-owned validated data, not arbitrary external arena admission.

The public wrapper explicitly clears its complete private arena and workspace
on every normal path after allocation, before owner.drop. The smaller obsolete
arena tail is also cleared after reduction. This does not claim zeroization on
traps/process termination, Rust Number allocation erasure, replacement-time
Drop sequencing, foreign object lifecycle, or the caller's borrowed raw input.
Original Rust clears a replaced Value only after decoding its replacement; the
HIA implementation instead validates everything first, then compacts and clears
its private storage before return. Actual final values and all-input validation
are equivalent within this profile; the temporal allocation lifecycle differs.
"""
from hia.tests.domain_json_support import ROOT,SOURCES as REJECT_SOURCES
SOURCES=(*REJECT_SOURCES,ROOT/'hia/src/domain_json_lastwins_parser.hepta',ROOT/'hia/src/domain_json_lastwins_compact.hepta',ROOT/'hia/src/domain_json_lastwins.hepta')
ENTRY='domain_json_lastwins_decode'
