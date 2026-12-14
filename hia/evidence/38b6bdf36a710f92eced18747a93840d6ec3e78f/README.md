# Complete local qualification: 38b6bdf36a710f92eced18747a93840d6ec3e78f

The exact candidate passed all 452 discovered tests and returned
283,574 actual native bridge calls. There were zero failures, errors, skips,
expected failures or unexpected successes. The clean detached checkout and
complete source hashes remained unchanged. Every isolated module passed.

- Tree: `3d8999d346e0163b03d9573d1cbdef08163c939d`
- Qualification SHA-256: `d4b71df1e3c72540770e5c1163c31b03fd18896f366309b520a164d266fe6594`
- Elapsed qualification: 200.002742 seconds

The same checkout then compiled all 21 registered native module libraries and
80 public entrypoints. The build manifest and each linked source hash match the
qualification source map. This is separate from an independent directed plugin
path review: 1,692 original-Rust comparisons passed, retaining radix order and
shadowing, duplicates, login wildcard fallback and maximum ordered-packet
behavior. The review report binds those unchanged source and Core identities.

The complete CLI suite reused an admitted same-pin cold compiler qualification.
The dependency fetch/build observations and fresh compiler replay are distinct
records. A local pass does not imply a GitHub Actions conclusion, full crate
replacement, production entrypoint migration or completion of the whole rewrite.
