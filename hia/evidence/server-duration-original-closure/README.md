# Complete original duration parser

The author receipt binds the five new files and records 17 passing tests:
4,096 parser cases, 2,048 fraction intermediate-bit cases, 4,096 binary64
comparisons, 2,647 Unicode boundary points and 14 Core/native observations.
The initial software-binary64 probe separately records 8,870 actual Rust
comparisons. The main application parser retains the complete original
duration and error behavior within its stated 65,536-byte input profile.

Independent review read the original module, complete software-binary64
authoring code and parser/quote control flow, and checked the emitted program
against real Rust. It adds 551 observations and seven Core comparisons, all
passing with unchanged source hashes. These include rounding ties, arbitrary
positive finite multiply/divide cases, Rust saturating casts, original error
order, byte versus Unicode quoting, infinite scale, full profiles, and exact
524,317-byte error payloads. All seven Core cases retain no owned allocations,
live owners or outstanding loans.

The arithmetic claim is the original parser's reachable nonnegative domain.
The diagnostic helper is a checked observation interface; it does not turn
these helpers into a general signed/NaN-payload floating library. No host
parser, host float calculation or host quote routine performs application
business logic. Token-field, transport and production-service integration
remain separate open gates.
