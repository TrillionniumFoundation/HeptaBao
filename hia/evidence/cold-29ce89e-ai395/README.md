# Owned executable compiler admission

The application pins Hepta `29ce89eda8ecfaf914f458db23f361bee2314cf7`.
Its retained complete source-only cold run on ai395 finished in 75.175 seconds
under the original 180-second budget. All 38 phases, 11 cold checks and 5,149
nested checks passed, including 100 owned-executable checks.

This integration explicitly **reuses** that completed qualification. Actual
bootstrap admission binds the full retained nested report, compiler image and
all 1,138 source files. It does not claim a fresh replay here. The observation
separates recorded fresh execution from current reuse and records exact report,
compiler, generation and retained archive hashes. The independent readback
report verifies the retained source/archive/receipt chain.

CI still performs a fresh complete replay. Reproduce it with `toolchain fetch`
and `bootstrap_cli --output <new-directory>` as documented in the HIA README.
Explicit reuse needs the real compiler, cold report and full nested report;
these small observations cannot substitute for those qualification inputs.

The old diagnostic-64 refusal belongs to the earlier `dafd797` pin. Independent
ELF allocation and policy-composition witnesses now execute with the new pin.
Explicit read reborrows preserve the old signatures and business operations.
These backend prerequisites do not migrate the primary server or establish a
GitHub Actions runner result.
