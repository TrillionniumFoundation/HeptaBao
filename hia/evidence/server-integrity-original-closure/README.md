# Actual durable/server integrity helper observations

The author report binds 20 tests, 8,210 actual original-Rust comparisons and
eight Core/native cases to the exact candidate HIA source bytes. All 31 observed
private owners were zero before their actual drops. The independent reviewer
ran 60 additional original-Rust comparisons, eight admission checks and six
Core/native cases, observed complete outputs/tails and checked actual pre-drop
bytes. All observations passed with unchanged source hashes and the existing
five-second native deadline. The maximum independently observed native call was
0.715397 seconds; it is an execution observation rather than a comparative
performance benchmark.

The unchanged original helper spans and complete original Transit algorithm
matches are compiled with real locked RustCrypto dependencies. All 13 downloaded
release archives match Cargo.lock SHA256 values; extracted files were verified
again by the independent reviewer. The separate dependency receipt records all
source and artifact hashes. SHA256 HIA provenance is independently reconstructed
from the fixed Hepta source using only the explicit name mappings.

This selected profile does not establish full Transit APIs, other digest
algorithms, machine constant-time behavior, complete authentication security,
key custody, Rust Drop equivalence, abnormal-termination erasure, backup parsing
or authenticated durable storage. A new exact candidate still requires its own
complete qualification and actual artifact build before publication. Local
observations do not establish remote GitHub Actions success.
