# Complete local qualification: 948b00585e4e8caf5b666cac7d2d960efd8b62e8

The retained report is the unmodified complete observation from a clean
detached checkout of this exact GitHub candidate before main was advanced.
It records all 318 discovered tests, 142,151 completed native
bridge calls, zero failures/errors/skips/expected failures/unexpected successes,
and unchanged source commit, tree and hashes. Every isolated module passed
and its temporary directory was removed.

- Source tree: `2593d1972640440d3dc6b3246a4e89bf2c22b2f7`
- Qualification SHA-256: `2aa56b20058253f69e4c1d1a3d92f0a30d4150cf94cbe08add5df9f06b4ad0d2`
- Elapsed execution: 215.447815 seconds
- Hepta pin: `dafd797f12c3175241d5977166a243db51b2cea7`

The CLI tests explicitly reused an admitted complete same-pin compiler
qualification. The independently recorded fresh-source cold replay is separate
evidence. The earlier maximum-state mount deadline failure is retained in
[mount repair evidence](../mount-index-qualification-repair/README.md). Its
replacement uses exact-byte merge-sorted indices and passes the unchanged
5-second call budget.

This report covers the complete discovered implemented-kernel suite at this
commit. It does not establish a GitHub Actions conclusion, whole-crate
replacement, production service integration or complete HIA migration.
