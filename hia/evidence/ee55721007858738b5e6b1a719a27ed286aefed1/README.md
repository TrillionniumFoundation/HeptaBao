# Observed native qualification

Candidate: `ee55721007858738b5e6b1a719a27ed286aefed1`.
Source tree: `4ae22a0215ecda126509982389b67adf04426556`.

The complete local suite ran on this exact fetched GitHub commit in a clean,
detached checkout. It executed 143 tests, 70,348 native bridge calls and the
standalone CLI tests, with zero failures, errors or skips. `qualification.json`
retains source and executable bindings, all test observations and actual native
compile receipts. `build.json` binds the seven native shared libraries.

The CLI used an explicitly admitted existing complete same-pin cold compiler
qualification. Fresh cold replay and GitHub-hosted CI success are not inferred
from this local result. All full-rewrite and production-entrypoint claims remain
false in these original receipts.
