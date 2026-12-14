# Complete handle command observations

`observations.tar.gz` retains the actual frozen source/witness and all observations
identified in `observation.json`. It includes the first failed assertion and
the full allocation-origin diagnostic; these records were not rewritten.

The complete witness passed 32 methods, 1,629 whole-state comparisons, six whole
framer Core cases and all fourteen original Rust regressions. An independent
wire review also executed ten Core/native boundary cases, including exact
full-u64 clock forwarding, refusal before owner allocation/business calls and
exact response capacity. All observations bind the declared 25451a4 baseline
and 29ce toolchain, not every subsequent repository version.

The initial witness incorrectly expected all nested component metadata buffers
to be cleared. The corrected scope checks all eight command owners, all
service_core_* owners, balanced resources and absence of the unique fixture
secret in every recorded dropped buffer. It preserves observations for other
metadata owners without claiming global metadata erasure.

The frozen v1 witness also has a selected-run reporting limitation: its
replacement_combined_boundary_test_executed field is hardcoded true. The full
32-method run did execute that test. A narrow diagnostic run must be interpreted
using its selected method and actual test log. The permanent command test module
does not use that reporting shortcut.

The permanent suite now includes the independent wire review as an additional
method. Run it from a clean candidate with the exact compiler and original Rust:

```sh
python3 -B -m hia.tools.qualify --test-file test_service_handle_command.py \
  --output /tmp/service-handle-candidate.json
```

The [command ABI](../../SERVICE_HANDLE_COMMAND_ABI.md) states framing, capacities
and ownership. A standalone native linked executable and the separate production
server require their own actual observations.
