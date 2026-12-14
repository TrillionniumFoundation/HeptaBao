# Original product regression closure candidate

The exact `79b533f` product job 152027085358 (run 49394244968) failed nine
server-library tests: 3,769 passed and eight existing ignored. The original
failure excerpt remains in `../ci-79b533f/rust-workspace-failure.json`.
This candidate repairs the seven affected source/fixture files. Source review
and Rust 1.98 formatting have passed; actual behavior and full product CI
remain pending and must not be inferred from these preflight results.

| Original failures | Cause and change |
| --- | --- |
| Four legacy JWT format tests | They created current roles carrying the schema147 policy owner, then assigned a historical header. The historical fixture path now uses the repository's existing pre147 role constructor before first publication. Modern fixture paths and all original test bodies remain. |
| Token API origin negative cases | A syntactically valid JWT login path could be accepted without a Token API issuer. Unroled Token API origins now require the exact `auth/token/create` or `auth/token/create-orphan` issuer. Role-owned origins retain the original exact role-path equality. |
| JWT service lookup path | The persisted JWT auth mount now supplies the original `auth/{mount}/login` public path, alongside existing role metadata. |
| Two empty batch-policy lookup tests | The established wire contract includes a present JSON null for an empty batch policy slice. The assertions now require `Some(Null)`; absence is still rejected. Login arrays, nonempty policies, identity and cold-reopen assertions remain. |
| Expired retained PKI lease lookup | The reviewed 33b814c compatibility change already requires exact 400 and has passing expired/revoked cold regressions. The stale 404 fixture is updated to strict 400; production PKI code is unchanged. |

The PKI evidence does not reuse the old normalized comparison that accepted
either 400 or 404 as proof of exact 400. The existing AppRole and 2.7.1
batch comparison fixtures establish the present-null contract; no issuer
exception was added merely to satisfy inconsistent old assertions.

The two production edits are narrow: Token API issuer-path validation and JWT
lookup path projection. Production schema/reader-floor admission, root-policy
rejection, identity/namespace ownership and the existing full qualification
workflow remain unchanged. All 35 original test methods and 253 assertion
macros in the three compatibility fixture files remain. The other two
historical fixture files retain their complete original test bodies.

## Evidence and validation

`jwt-repair.json` and `compatibility-repair.json` bind the exact original
failures, source identities, prior contract evidence and actual format
processes. Their adjacent patch and preflight files retain the reviewable edits.
No server behavior result is claimed by those reports.

The parent initializer commit `1d141263` independently passed HIA run
[49419165428](https://github.com/TrillionniumFoundation/HeptaBao/actions/runs/49419165428):
1,022 tests in 87 modules and 446,173 shared native calls, with both original
producer and native consumer successful and final artifacts uploaded.
Its source-bound CI results do not qualify this new Rust source tree.

The earlier Python 3.12 candidate's complete artifact audit is retained in
`../ci-1e0858a/`: 21,623 independent checks, every 1,588 application and
1,151 compiler source blob, 86 module reports, 40 libraries, six executables
and all original-producer members. That audit did not rerun product tests.

No test filter, deadline, worker limit, compiler selection, workflow trust
rule or mandatory product gate is relaxed. Full original Rust product
qualification and the full HIA rewrite remain incomplete.
