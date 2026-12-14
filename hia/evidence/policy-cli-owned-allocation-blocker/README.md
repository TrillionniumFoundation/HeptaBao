# Open blocker: owned allocation in the pinned standalone backend

At Hepta `dafd797f12c3175241d5977166a243db51b2cea7`, the actual admitted
selfhost compiler emits and executes a borrowed-buffer-only standalone control.
The same compiler rejects the ordinary `buffer.new`/borrow/clear/drop control in
`selfhost_exec` mode with diagnostic 64 and leaves the entire compiler output
unchanged. Publication is refused. The complete linked policy source receives
the same diagnostic; no policy framing or business execution is claimed.

Both Core and the existing shared-library backend execute the allocation control
and agree on all outputs and cleanup. Selecting `selfhost_elf` instead creates
an ET_REL object with allocator imports, which is not a standalone executable.
The fixed source's `owned_instruction` requires object mode 1; standalone mode
2 has no corresponding owned allocator. This is an implementation boundary,
not a missing timeout retry or a passing standalone qualification.

The probe retains actual source/compiler/receipt hashes, positive controls and
failed output publication. `reproduce.py --help` describes explicit input paths
and a new output directory. Original detailed binary request/output files stay
in the probe directory named in the receipt; the selected source fixtures and
complete observation are retained here. The script does not modify a compiler,
relax a gate or supply a foreign allocator. The JSON CLI negative-test review is
a separate successful observation of its checkout-location repair.

The blocker remains open. Its resolution requires a real allocator/effect
implementation, independent regression evidence and a qualified compiler
upgrade, or a separately proven application profile that preserves the required
semantics. An object file, host allocator service or removed allocation is not
evidence that the requested standalone policy application now runs.
