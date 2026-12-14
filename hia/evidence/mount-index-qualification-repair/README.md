# Mount uniqueness qualification repair

The clean exact candidate `a1f6a2a52ab22a4a587bd0b5f576e8900c4727b5`
executed the complete 313-test suite and failed. Its existing normal maximum
mount-state route exceeded the unchanged 5-second native call budget. The bridge
closed that module; later errors in the same class are retained rather than
reported as successful native execution. The original failed aggregate and
module log are retained exactly. Log files use a JSON envelope: the `utf8`
field reconstructs the original bytes, checked against `bytes` and `sha256`;
no original whitespace is removed or normalized.

The earlier implementation compared every namespace/path pair, repeatedly
scanning their complete shared prefixes. The repaired HIA builds two bounded
row-offset arrays, merge-sorts them by exact namespace/path bytes, checks
adjacent keys, and releases both owners. It keeps original table order and
returned offsets; no hash substitutes for equality. Validation still covers
every field and row before output. The existing store call structure, complete
maximum-state test, original Rust and 5-second native deadline are unchanged.

The four retained module logs record 39 passing tests and 8,237 actual original-
Rust comparisons. These module runs are not a complete qualification. The timing
observation re-executes the same 630,808-byte, 512-row delete/insert/route trace.
Observed post-fix wall times are 0.114652, 0.079446 and 0.148278 seconds. Different
system load means this is not a controlled speedup benchmark. It records actual
success within the original budget and does not erase the earlier failure.

Root independently reviewed the bounded merge indices, complete admission,
unchanged table/error behavior and owner/loan exits before candidate freezing.
A new complete exact-candidate qualification is required before publication.
