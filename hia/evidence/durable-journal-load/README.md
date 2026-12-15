# Durable journal load: source and component evidence

This candidate adds the public `FileBackend::load` fragment to the native HIA journal session. It is based on commit `1d141263d7d7787344e1c01618e1699688daab48` and contains 22 source/documentation changes. The Rust production server, encrypted recovery and whole-backend migration remain incomplete.

## Result and scope

| Check actually performed | Result |
| --- | --- |
| HIA policy structure and Core verification | 117 functions; 100 of the previous 102 functions remain byte-identical; only request/phase dispatch changes among the old functions |
| Core-first load matrix | 3,234 candidate Core calls, 33 old-policy calls, 448 scenarios; no native execution in this first report |
| Complete load Core/native matrix | 3,234 full return-value and three-buffer comparisons; 448 scenarios, 529 injected observations and 271 private-ABI cases |
| Retained initialization matrix on the same native build | 1,811 cases: 1,783 native comparisons plus 28 Core helper calls |
| Retained create_new matrix on the same native build | 1,168 cases: 329 native comparisons, 827 original Rust Path calls and 12 Vec checks |
| Retained phase and native packer gates | 116 full Core/native cases; 23 native packer cases, including 20 refusal cases with complete output/workspace preservation |
| Independent transport decode | All 726 instructions, 78 labels, 805 symbolic rows and 208 references; no dynamic loader or writable/executable segment |
| Real original-Rust/native load sessions | All 17 methods, 121 paired observations, 232 writer-fence checks, 204 straces and 964 session events |
| Real maximum payload | Every byte of three actual 67,108,864-byte artifacts compared; maximum complete response 201,326,632 bytes |
| Native ownership and output failure | All 174 observed native read mappings explicitly unmapped; physical EPIPE exit 74 and fence release checked |
| Permanent discovery | All 1,022 previous IDs retained; 18 added, giving 1,040 unique IDs in 88 modules; 158 Python files syntax-compiled |
| Controlled wrapper lifecycle review | Strict producer refusal propagates; cleanup runs after pin failures; observations are deeply frozen; final-binding failures propagate |

Discovery executes no test methods. The controlled lifecycle review uses mocks only for rejection and cleanup paths. Neither is a substitute for the permanent suite. The real component run used the byte-pinned public Rust wire and an independently built original oracle; it does not claim admission of a new candidate-bound CI producer.

The three matrices use one ordinary native build with the retained, matching compiler cold qualification. They do not claim a fresh cold replay. The complete CI for the new commit must build and admit its own source-bound Rust producer, run all 1,040 permanent tests, build the final artifacts, and preserve the resulting reports. Workflow trust and the separate original-product Rust suite remain separate gates.

## Semantics preserved

Operation 6 accepts a 32-byte HJQ1 request whose three u64 fields are zero. It opens `state.hbs`, `ledger.hbl` and `journal.hbj` in order through the original guard sequence, reads each to EOF or MAXIMUM + 1, and then checks the captured metadata length. A read error after extra bytes remains Io. Only read EINTR retries. File close errors are ignored like Rust Drop, and a final root identity verification precedes output. Method errors retain the writer fence; load changes no files.

A successful HJR1 payload contains three u64 lengths followed by the three complete opaque bodies. The transport keeps separate mapping owners until the whole response is emitted, and releases them on success, intermediate failure and output failure. The actual-size filesystem test and the injected length-only matrix are recorded separately.

The old negative controls now use opcode 7 and phase 72 because opcode 6 and phases 62–71 have acquired defined behavior. No old test is removed. Private initialization continuations still reject opcode 6. The producer helper changes only two descriptive literals to list load; compilation, source binding and admission code remain byte-identical.

## Exact identities

| Item | SHA256 |
| --- | --- |
| Policy source, 329,174 bytes | `25078b74706ca6404a3232229bb6e0f15610c9802a1681ed159101d27092b054` |
| Policy generator, 94,197 bytes | `e526c4b1cad9c3b4369e31d5d7d66bbc846164ab5b81483e509b2884b46058ca` |
| Native ELF, 289,466 bytes | `9e6a92c2986b63eea5952512fe76aef4355fe73433d94c2ca06e82781507783e` |
| Ordinary build receipt, 146,914 bytes | `be549d4a77da7859e50a2813802d05473486ee61c662f39deac8d9596dca6e35` |
| Real load fixture, 50,566 bytes | `e365bb1fd9cbe00b1b75ca779d4be634402174fe84a5655102545c2b156e7c1e` |
| Complete real-session report, 1,976,406 bytes | `eefd501e42055c5f906f72c7dab589d5c3acc8e3db9f9ff8743193ac87c12b7b` |
| Complete 232-member session archive, 634,962 bytes | `7e855a0055a822248a9d9408372573848f6fb497beb1b53173573a00a756c4b3` |

The actual native source catalog contains 53 files, 973 functions, 80,168 lines and 4,094,559 bytes. This is the union of the project module/executable sources, not every historical or fixture HIA file in Git. The new 102-function initialization baseline is evidence and is not registered as a new native product module.

## Evidence map

- [Exact source map](source-map.json) and [final source readback](source-custody.json).
- [Process requests, statuses and retained failures](execution-custody.json).
- [Policy structure preservation](policy/source-preservation.json), [scenario design](policy/matrix-design.json), [Core-first full report](policy/core-first.json.gz), and [three-matrix summary](policy/three-native-matrices.json).
- Full compressed [load](policy/load.json.gz), [initialization](policy/initialize.json.gz) and [create_new](policy/create.json.gz) matrix reports.
- [Permanent discovery](permanent/discovery.json), [all old/new IDs](permanent/complete-discovery.json.gz), [old 1,022-ID baseline](permanent/baseline-1022-tests.json.gz), and [wrapper lifecycle review](permanent/wrapper-lifecycle-review.json).
- [Transport component receipt](transport/component-receipt.json), [build](transport/ordinary-build.json), [full instruction decode](transport/independent-decode.json), [regression](transport/regression.json), and [three-literal permanent-test delta](transport/test-count-delta.json).
- [Real-session handoff](sessions/component-handoff.json), [full report](sessions/verification.json.gz), [independent audit](sessions/independent-audit.json), [232-member archive](sessions/complete17-evidence.tar.gz), and [member manifest](sessions/archive-manifest.json).
- [Original-only reference archive](sessions/original-reference/original17-evidence.tar.gz), [wire/producer source review](wire-producer-binding.json), and [complete catalog inventory](catalog-inventory.json).

## Retained failures and limits

The first original-only fixture observer assumed the 16-byte response header arrived in one write. Rust LineWriter split a status-10 header into 5 and 11 bytes. The corrected observer reconstructs the actual stdout stream; protocol, payload and error assertions are unchanged. The failed fixture, raw output and original-only reference records remain in the archive.

The first complete paired attempt on AI395 failed with EDQUOT while creating actual maximum-size files in /tmp, despite statvfs reporting available space. Its entire 81,617-byte stderr, stdout, partial report and traces are retained. No quota or access control was changed. The same pinned inputs were transferred byte for byte to a separate Desktop workspace with adequate storage, where the complete 17-method run passed in 23.661177732 seconds. The original producer source closure remains in its original location.

Unknown remote launches are retained as historically unknown and were fenced against future launch using the original exact request identities. They are never counted as passed tests. A source-export report formatting failure treated a JSON list as an object; its failed status and traceback are retained, and the corrected exporter passed without changing any implementation or assertion.

All existing limits remain: 64 MiB per artifact; five seconds for each complete exchange, including streaming load output; fixed compiler limits; unchanged permanent CI budgets. No method is skipped, no assertion is weakened, and no maximum-size test is reduced. Component success does not claim completion of the full HIA rewrite or activation of the production service.
