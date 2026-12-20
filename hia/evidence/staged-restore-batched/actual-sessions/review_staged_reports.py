"""Reanalyse completed JSON evidence. Never import or execute a tested artifact."""
from pathlib import Path
from hashlib import sha256, sha1
from collections import Counter
import json
import lzma
import struct

BASE = Path(__file__).resolve().parent / "staged"
EXPECTED = {
    "verification.json.xz": (453036, "446e055f6aa7979509d8c1e4da2d0dba7c8de2e9aea1b3cd338bce887737924b", "256bc12fac88a820f76b05cc3417cfcd77daccc9"),
    "retained-verification.json.xz": (355200, "f12c536de401c99c1b4ba7f4377b59448561dd4c4666efa7f0a2658ddcd82fa6", "090f5e10a62291c06e8156bd787f83abda6775bb"),
    "independent-audit.json": (1868932, "badb7d507dc0b4f2ba1ef22b0b6bd22e5a1aaaedbe62fe28d7405fb8eae03b7e", "a397e77c2b9b237413520b04c864f3b4fef0c994"),
    "archive-manifest.json": (673087, "dd01ed4fd390c2d8a718e0ec2603e1c93f369d7237d13baa43da8d7cea253f3c", "881203fa87b906f51a123870924640a6d7d1af69"),
}
checks, files, documents, decoded = [], {}, {}, {}


def check(name, result, detail=None):
    row = {"check": name, "status": "PASS" if result else "FAIL"}
    if detail is not None:
        row["detail"] = detail
    checks.append(row)
    return bool(result)


def identity(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
            "git_blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def small_identity(row):
    return {k: row[k] for k in ("bytes", "sha256")}


for name, (size, digest, blob) in EXPECTED.items():
    raw = (BASE / name).read_bytes()
    files[name] = identity(raw)
    check("input:" + name, files[name] == {"bytes": size, "sha256": digest, "git_blob": blob})
    decoded[name] = lzma.decompress(raw) if name.endswith(".xz") else raw
    documents[name] = json.loads(decoded[name])

v = documents["verification.json.xz"]
r = documents["retained-verification.json.xz"]
a = documents["independent-audit.json"]
m = documents["archive-manifest.json"]
for name, d in documents.items():
    check("report_status:" + name, d["status"] == "PASS")
check("staged_failures_errors_skips_empty", all(not v[k] for k in ("failures", "errors", "skips")))
for name, raw_key, audit_key in (("verification.json.xz", "staged_report", "staged_verification"),
                                ("retained-verification.json.xz", "retained_report", "retained_verification")):
    check("archive_compressed_binding:" + name, small_identity(m[raw_key]) == small_identity(files[name]))
    check("audit_uncompressed_binding:" + name, small_identity(a[audit_key]) == small_identity(identity(decoded[name])))
check("archive_audit_binding", small_identity(m["audit"]) == small_identity(files["independent-audit.json"]))

pairs, traces, events = v["paired_observations"], v["syscall_evidence"], v["raw_session_events"]
trace_by_path = {t["path"]: t for t in traces}
method_counts = Counter(p["method"] for p in pairs)
check("complete_26_method_selection", all(len(v[k]) == len(set(v[k])) == 26 and set(v[k]) == set(v["available_methods"])
      for k in ("available_methods", "requested_methods", "selected_methods")))
check("every_staged_method_has_observations", set(method_counts) == set(v["selected_methods"]))
check("staged_tests_count", v["tests_run"] == 26)
check("staged_trace_paths_unique", len(trace_by_path) == len(traces) == 888)
check("staged_trace_role_counts", Counter(t["role"] for t in traces) == {"hia": 444, "original-rust": 444})
pair_reviews = []
for p in pairs:
    roles = p["responses"]
    conditions = {
        "complete_response_flag": p["complete_response_equal"] is True,
        "response_records_equal": roles["hia"] == roles["original-rust"],
        "complete_filesystem_flag": p["complete_recursive_filesystem_equal"] is True,
        "complete_pair": p["partial"] is False and p["original_only"] is False,
        "trace_bindings": all(small_identity(t) == small_identity(trace_by_path[t["path"]])
                              and trace_by_path[t["path"]]["role"] == role for role, t in p["trace_files"].items()),
        "fence_states_match": [f["held"] for f in p["fence_observations"] if f["role"] == "hia"] ==
                              [f["held"] for f in p["fence_observations"] if f["role"] == "original-rust"],
    }
    if "before" in p:
        conditions["before_snapshots_equal"] = p["before"]["hia"] == p["before"]["original-rust"]
        conditions["after_snapshots_equal"] = p["after"]["hia"] == p["after"]["original-rust"]
        conditions["external_mutation_flag_consistent"] = (p["method_did_not_change_filesystem"] is False) == ("physical_mutations" in p)
    if "expected_exit" in p:
        prefix = bytes.fromhex(p["intended_complete_wire_hex"])[:p["expected_prefix_bytes"]]
        conditions["terminal_prefix_exact"] = all(bytes.fromhex(x["stdout_hex"]) == prefix and x["observed_stdout_bytes"] == len(prefix)
                                                   and x["exit"] == p["expected_exit"] and x["stderr_hex"] == "" for x in roles.values())
    pair_reviews.append({"label": p["label"], "method": p["method"], "operation": p["operation"],
                         "status": "PASS" if all(conditions.values()) else "FAIL", "checks": conditions})
check("all_staged_pair_record_checks", all(p["status"] == "PASS" for p in pair_reviews),
      [p for p in pair_reviews if p["status"] != "PASS"])
counted = {
    "pairs": len(pairs), "traces": len(traces),
    "injected_or_delayed_calls": sum(len(t.get("injections", [])) for t in traces),
    "physical_mutation_pairs": sum("physical_mutations" in p for p in pairs),
    "fence_checks": sum(len(p["fence_observations"]) for p in pairs),
    "framing_only_pairs": sum(p.get("framing_only", False) for p in pairs),
    "terminal_pairs": sum("expected_exit" in p for p in pairs),
    "actual_epipe_pairs": sum(p.get("actual_closed_stdout", False) for p in pairs),
    "no_exit_retry_trace_count": sum(t.get("no_stdout_retry_after_terminal_failure_or_at_exit", False) for t in traces),
    "all_exchange_count": sum("whole_exchange_seconds" in e for e in events),
    "maximum_exchange_seconds": max(e["whole_exchange_seconds"] for e in events if "whole_exchange_seconds" in e),
}
check("independently_recounted_session_counts", counted == a["session_counts"], counted)
check("staged_summary_counts", len(pairs) == v["paired_observation_count"] and counted["fence_checks"] == v["method_fence_check_count"])
check("all_injected_calls_have_fault_records", all(len(t.get("injections", [])) == len(t.get("observed_faults", [])) for t in traces))
expected_events = [e for e in events if "expected_status" in e]
check("all_recorded_expected_statuses", all(e["status"] == e["expected_status"] and e["complete"] for e in expected_events), len(expected_events))
timed = [e for e in events if "whole_exchange_seconds" in e or "exchange_seconds" in e]
check("staged_unchanged_five_second_budget", v["single_whole_exchange_deadline_seconds"] == 5 and a["fixed_exchange_deadline_seconds"] == 5
      and all(e["single_whole_exchange_deadline_seconds"] == 5 and 0 <= e.get("whole_exchange_seconds", e.get("exchange_seconds")) < 5 for e in timed), len(timed))
timing = {role: max(e.get("whole_exchange_seconds", e.get("exchange_seconds", 0)) for e in timed if e["role"] == role)
          for role in ("hia", "original-rust")}
maximum = [e for e in events if e.get("operation") == 10 and e.get("lengths") == [64 << 20] * 6]
check("maximum_commitment_pair_present", len(maximum) == 2 and {e["role"] for e in maximum} == {"hia", "original-rust"})
for e in maximum:
    body = bytes.fromhex(e["commitments_hex"])
    wire = struct.pack("<4sIQ", b"HJR1", e["status"], len(body)) + body
    check("maximum_commitment_wire_digest:" + e["role"], len(body) == 240 and len(wire) == e["reply_wire_bytes"] == 256
          and sha256(wire).hexdigest() == e["reply_sha256"] == a["full_capacity_independent_recalculation"]["maximum_commitment_reply_sha256_recomputed"]
          and [struct.unpack_from("<Q", body, i * 40)[0] for i in range(6)] == [64 << 20] * 6)
check("maximum_capacity_bounds", v["per_artifact_limit_bytes"] == 64 << 20 and v["complete_maximum_commitment_input_bytes"] == 6 * (64 << 20)
      and v["complete_maximum_replacement_reply_bytes"] == 16 + 24 + 3 * (64 << 20))

ref = v["binding"]["original_reference"]
original = ref["fresh_original_reference_identity"]
execution = ref["fresh_original_execution"]
source_maps = [ref["original_and_compiled_sources_plus_build_inputs_before"], v["binding"]["original_and_compiled_sources_plus_build_inputs_after"],
               r["original_compilation_inputs_before"], r["original_compilation_inputs_after"], a["source_and_build_input_manifest"]]
check("all_five_source_custody_maps_identical", all(len(x) == 2659 and x == source_maps[0] for x in source_maps))
check("original_source_count", len(original["original_source_identities"]) == ref["original_source_file_count"] == ref["compiled_source_file_count"] == 1254)
archives = original["archives"]["archives"]
check("registry_archive_checksum_records", len(archives) == 387 and all(x["sha256"] == x["lockfile_checksum"] for x in archives))
check("native_binary_binding", v["binding"]["native_build"]["executable_sha256"] == r["exact_native_sha256"] == a["native_executable"]["sha256"])
check("original_binary_binding", original["executable"]["sha256"] == execution["executable"]["sha256"] == r["exact_original_sha256"] == a["original_reference_executable"]["sha256"])
check("fresh_original_execution_binding", execution["status"] == "PASS" and execution["returncode"] == 0 and execution["original_backend_tests_passed"] == 3
      and execution["identity_sha256"] == a["original_producer"]["sha256"] and execution["backend_source_modification"] is False)
check("retained_admission_digest", r["complete_staged_admission_report"]["sha256"] == sha256(decoded["verification.json.xz"]).hexdigest())
native_artifacts = v["binding"]["native_build"]["artifacts"]
check("31_native_artifact_identity_records", len(native_artifacts) == 31 and set(native_artifacts) == set(v["binding"]["all_native_build_artifacts_verified"])
      and all(small_identity(x) == small_identity(v["binding"]["all_native_build_artifacts_verified"][name]) for name, x in native_artifacts.items()))

module_reviews, retained_pairs, retained_traces = [], [], []
for module in r["modules"]:
    name = module["module"]
    check("retained_module_completion:" + name, module["status"] == "PASS" and module["tests_run"] == module["expected_methods"] == len(module["all_methods"])
          and len(set(module["all_methods"])) == len(module["all_methods"]) and all(not module[k] for k in ("errors", "failures", "skips")))
    if module["source_binding"]:
        check("retained_module_binding:" + name, module["source_binding"]["admission_complete"] is True and module["source_binding"]["source_and_executables_unchanged"] is True
              and module["source_binding"]["staged_admission_sha256"] == r["complete_staged_admission_report"]["sha256"])
    rows = []
    for p in module["paired_observations"]:
        semantics = "exact_response"
        ok = p["complete_recursive_filesystem_equal"] is True and p["partial"] is False
        if name == "profile":
            semantics = "per_root_physical_identity_then_normalized_response"
            ok = ok and p["normalized_response_equal"] is True
            if p.get("complete_raw_response_equal") is False:
                ok = ok and p["physical_identity_is_checked_per_root_before_normalization"] is True
                for role, response in p["responses"].items():
                    owner = p["owner_identities"][role]
                    ok = ok and response["exact_reply_matches_this_opened_root"] is True and bytes.fromhex(response["body_hex"]) == struct.pack("<QQ", owner["device"], owner["inode"])
        elif p.get("complete_response_equal") is not True:
            semantics = "expected_terminal_outcome"
            ok = ok and p.get("complete_terminal_outcome_equal") is True and p.get("successful_response_claimed") is False
            ok = ok and all(x["exit"] == p["expected_exit"] for x in p["responses"].values())
        rows.append({"module": name, "label": p["label"], "method": p["method"], "status": "PASS" if ok else "FAIL", "semantics": semantics})
    check("retained_pair_semantics:" + name, all(x["status"] == "PASS" for x in rows), [x for x in rows if x["status"] != "PASS"])
    timed_rows = [e for e in module["raw_session_events"] if "whole_exchange_seconds" in e or "exchange_seconds" in e]
    declared = [value for e in module["raw_session_events"] for key, value in e.items() if key in ("single_whole_exchange_deadline_seconds", "single_whole_response_deadline_seconds")]
    check("retained_declared_budget:" + name, all(x == 5 for x in declared))
    check("retained_recorded_timings:" + name, all(0 <= e.get("whole_exchange_seconds", e.get("exchange_seconds")) < 5 for e in timed_rows))
    module_reviews.append({"module": name, "tests": module["tests_run"], "pairs": len(rows), "traces": len(module["syscall_evidence"]),
                           "timed_event_count": len(timed_rows), "declared_budget_event_count": len(declared),
                           "maximum_recorded_seconds": max((e.get("whole_exchange_seconds", e.get("exchange_seconds")) for e in timed_rows), default=None),
                           "method_names": module["all_methods"], "raw_response_difference_count": sum(p.get("complete_raw_response_equal") is False for p in module["paired_observations"]),
                           "terminal_response_exception_count": sum(p.get("complete_response_equal") is False for p in module["paired_observations"])})
    retained_pairs.extend(rows)
    retained_traces.extend(module["syscall_evidence"])
check("retained_98_methods", sum(x["tests"] for x in module_reviews) == r["tests_run"] == 98)
check("retained_1198_traces", len(retained_traces) == len(a["retained_trace_manifest"]) == a["retained_trace_count"] == 1198
      and all(small_identity(t) == a["retained_trace_manifest"][t["path"]] for t in retained_traces))
check("retained_module_counts_match_audit", {x["module"]: x["tests"] for x in module_reviews} == a["retained_method_counts"])

entries = m["evidence"]["entries"]
check("archive_manifest_entry_counts", len(entries) == m["evidence"]["entry_count"] == 3415
      and len(m["original_reference_runtime"]["entries"]) == m["original_reference_runtime"]["entry_count"] == 10)
for prefix, root_name, trace_rows in (("staged", "staged-restore-paired-native-v1", traces), ("retained", "staged-restore-retained98-v1", retained_traces)):
    check("every_trace_has_exact_archive_manifest_entry:" + prefix,
          all(small_identity(entries[prefix + "/" + t["path"].split("/" + root_name + "/", 1)[1]]) == small_identity(t) for t in trace_rows))
check("scope_flags_remain_open", v["whole_backend_replaced"] is False and v["whole_restore_protocol_replaced"] is False and v["production_server_activated"] is False
      and a["candidate_bound_CI"] is False and r["candidate_bound_CI"] is False and m["candidate_bound_CI_pending"] is True)

report = {
    "schema": "heptabao.staged-report.local-independent-reanalysis.v1",
    "status": "PASS" if all(c["status"] == "PASS" for c in checks) else "FAIL",
    "scope": "Reanalysis of four complete, locally rehashed original reports; no target executable, test, remote process or syscall fault operation was run.",
    "limitations": ["Archive transfer is pending after connection failures; the 32-chunk local prefix is not a complete archive.",
                    "Raw trace files, source files, build inputs and runtime binaries were not independently re-read by this review; their identity records are cross-bound across reports and archive manifests.",
                    "The 23 journal methods have module-level completion evidence and no paired_observations rows in the retained report; no per-method pair records are invented.",
                    "Retained initialize/journal record no event timings, and load records deadlines without elapsed event values; only recorded elapsed values are numerically checked here.",
                    "The six maximum-size component digest values are not independently recomputed from raw 384 MiB fixture contents in this local review. The 240-byte commitment wire body and its reply SHA-256 are recomputed."],
    "files": files, "checks": checks, "staged_counts": counted, "staged_method_counts": dict(method_counts),
    "staged_timing_maximum_seconds": timing, "staged_timed_event_count": len(timed), "staged_expected_status_event_count": len(expected_events),
    "staged_pair_reviews": pair_reviews, "retained_modules": module_reviews, "retained_pair_reviews": retained_pairs,
    "original_binary_sha256": r["exact_original_sha256"], "native_binary_sha256": r["exact_native_sha256"],
    "source_input_record_count": 2659, "original_source_file_count": 1254, "registry_archive_record_count": 387,
    "archive_manifest_members": {"evidence": 3415, "original_reference_runtime": 10},
    "candidate_bound_CI": False, "whole_backend_replaced": False, "whole_restore_protocol_replaced": False,
}
path = BASE / "local-independent-review.json"
path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
print(json.dumps({"status": report["status"], "path": str(path), "review_identity": identity(path.read_bytes()),
                  "check_count": len(checks), "failed_checks": [x for x in checks if x["status"] != "PASS"],
                  "staged_counts": counted, "timings": timing,
                  "retained_modules": [{k: v for k, v in x.items() if k != "method_names"} for x in module_reviews]}, sort_keys=True))
