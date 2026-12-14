# Complete ServiceCore handle snapshot command

`service_core_handle_command(readbuf, mutbuf, mutbuf) -> u32` frames a call to
the existing bounded `service_core_handle`. The third buffer is reserved
workspace and remains unchanged. This shared-native command needs separately
qualified typed object production, linking and stdin/stdout transport before
it can be described as an independent executable.

Authentication, authorization, routing, all four KV operations, request binding,
operator outcomes, the three supported post-commit hooks and telemetry execute
through the original composed HIA functions. No host-language business decision
is substituted. The [ServiceCore ABI](SERVICE_CORE_ABI.md) defines component
wires, statuses, capacities and original business-error side effects.

## Request

All integers are little-endian. The 48-byte header is followed by eight complete
buffers, including their unused capacity, in the order below.

| Offset | Type | Meaning |
| --- | --- | --- |
| 0 | 4 bytes | `HHQ1` |
| 4 | u32 | Request wire length |
| 8 | u32 | Combined configuration length |
| 12 | u32 | KV state length |
| 16 | u32 | Telemetry state length |
| 20 | u32 | Request registry length |
| 24 | u32 | Reconciliation state length |
| 28 | u32 | Control state length |
| 32 | u32 | Initial service output length |
| 36 | u32 | Reserved; must be zero |
| 40 | u64 | Original `now` tick without narrowing |
| 48 | payloads | Request, configuration, KV, telemetry, registry, reconciliation, control, initial output |

The input must exactly match its header plus payload lengths and fit within
1 MiB. Trailing bytes are refused. The outer output must fit the command profile
and have room for the entire response. Admission precedes owner allocation and
the business call. Malformed or insufficient-capacity frames change no service
state.

The combined 1 MiB profile is distinct from the direct ServiceCore ABI's
independent buffer extents. Its original maximum test remains in the original
test module; the command executes an exact combined-maximum test.

## Response

The returned u32 is the response length. After the 32-byte header, the six
complete mutable buffers follow in the same order as their request payloads.

| Offset | Type | Meaning |
| --- | --- | --- |
| 0 | 4 bytes | `HHP1` |
| 4 | u32 | Original ServiceCore status |
| 8 | u32 | KV length |
| 12 | u32 | Telemetry length |
| 16 | u32 | Registry length |
| 20 | u32 | Reconciliation length |
| 24 | u32 | Control length |
| 28 | u32 | Service output length |
| 32 | payloads | Complete updated KV, telemetry, registry, reconciliation, control and service output |

Every mutable byte is returned, including original business-error side effects.
The command adds no rollback beyond ServiceCore's own rules. Service output
tails are cleared on the specified success path and preserved on its error
paths. Outer output bytes beyond the returned response length remain unchanged.

Frame refusal writes `HHE1` followed by u32 `0x8003ffff` and returns 8. If the
outer output is shorter than eight bytes, return 0 without writing. Empty
payloads are structurally valid and reach original ServiceCore admission when
response capacity exists.

## Ownership and observations

After admission the command owns eight private payload copies. It calls the
real nine-argument ServiceCore entry, serializes the complete result, then
clears, ends loans and drops all eight buffers in reverse allocation order on
normal returns. Empty payloads still have distinct Core owners, without
requiring allocator calls for zero-sized storage.

Whole-command Core executions record every allocation origin. They require all
eight command owners and every `service_core_*` owner to be zero before drop,
balanced allocation/free counts and zero live owners, bytes and local loans.
Other component metadata owners are recorded separately. This does not claim
erasure of all component metadata, caller-held snapshots or abnormal termination.
A unique synthetic write secret is checked against every observed dropped buffer.

## Permanent regression coverage

`hia.tests.test_service_handle_command` executes fourteen applicable original
native methods and all fifteen original Rust differential methods through the
framing adapter. The adapter compares status and every returned state byte to
actual direct HIA execution, then uses the framed result for later operations.
The unchanged Rust oracle also executes its fourteen original unit regressions.

Four command-specific methods cover malformed frames, short output, empty
owners, the exact combined 1 MiB boundary, outer output tails, full-u64 clock forwarding, allocation-free refusals and
sixteen complete Core/native cases. Core retains its original 8,000,000-step budget. The separate
primary server, transport, concurrency, encrypted persistence and durable
recovery remain migration work.
