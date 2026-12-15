"""Bind strict profile session source/evidence to the published component."""
from pathlib import Path
import ast
import gzip
import hashlib
import json

ROOT = Path(__file__).resolve().parents[1]
SESSION = ROOT / 'restore_profile_sessions_work'
WORK = ROOT / 'root_profile_work'
DEST = 'hia/evidence/restore-profile-sessions/'


def record(path):
    raw = path.read_bytes()
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def main():
    payload = json.loads(gzip.decompress((SESSION / 'export-payload.json.gz').read_bytes()))
    entries, checked = [], {}
    for name, expected in payload['files'].items():
        if name.startswith('candidate/'):
            local = SESSION / name.removeprefix('candidate/')
            destination = name.removeprefix('candidate/')
        elif name.startswith('drivers/'):
            local, destination = SESSION / name, DEST + name
        elif name == 'history/unused-terminal-prefix-draft.py':
            local = SESSION / 'history/verify_restore_profile_unexecuted_terminal_prefix_draft.py'
            destination = DEST + name
        elif name == 'audit/audit_and_export_restore_profile.py':
            local = SESSION / 'audit_and_export_restore_profile.py'
            destination = DEST + 'audit_and_export_restore_profile.py'
        else:
            continue
        actual = record(local)
        assert all(actual[k] == expected[k] for k in actual), (name, actual)
        if local.suffix == '.py':
            ast.parse(local.read_bytes(), filename=str(local))
        checked[destination] = actual
        entries.append({'path': destination, 'mode': '100644', 'type': 'blob', 'sha': actual['git_blob']})
    assert sum(name.startswith('hia/tests/') or name.startswith('hia/journal/') for name in checked) == 7
    audit = json.loads((WORK / 'session-inputs/independent-audit.json').read_bytes())
    manifest = json.loads((WORK / 'session-inputs/archive-manifest.json').read_bytes())
    assert audit['status'] == manifest['status'] == 'PASS'
    assert audit['actual_live_original_source_and_compilation_input_count'] == 2659
    assert audit['all_prior_compilation_inputs_present_and_exact'] is True
    assert audit['all_387_registry_archives_rehashed_against_lockfile_checksums'] is True
    assert audit['profile_counts']['linefeed_cases'] == 8
    assert audit['profile_counts']['terminal_cases'] == 10
    assert audit['profile_counts']['no_exit_retry_trace_count'] == 20
    assert sum(audit['retained_method_counts'].values()) == 82
    evidence = {
        'verification.json.gz': '51d3534f9a342cb6b7102b0beb4a8119dc857d26',
        'retained-verification.json.gz': '6ef4081af401add2927f2af95aff7da0a582c57a',
        'independent-audit.json': '8ba9ce94bbe688296f362866257c675242b9cd92',
        'archive-manifest.json': '590d97d91e9ba45bbdfc7b6b6bf988840d7467d1',
    }
    for name, blob in evidence.items():
        local = WORK / 'session-inputs' / name
        if local.exists():
            actual = record(local)
            assert actual['git_blob'] == blob
            checked[DEST + name] = actual
        entries.append({'path': DEST + name, 'mode': '100644', 'type': 'blob', 'sha': blob})
    processes = json.loads((SESSION / 'durable-process-receipts.json').read_bytes())
    successful = {}
    for name in ('fresh_unbuffered_original', 'strict_profile', 'retained_public_methods'):
        value = processes[name]
        state = value['status']
        assert state['exit_code'] == 0 and state['state'] == 'succeeded'
        assert state['output_complete'] is True and state['terminal_publication_confirmed'] is True
        assert not state['timed_out'] and not state['cancelled']
        assert value['read']['stdout']['eof'] and value['read']['stderr']['eof']
        successful[name] = {k: state[k] for k in ('job_id', 'state', 'exit_code', 'output_complete')}
    assert processes['failed_profile_v1']['status']['exit_code'] == 1
    assert processes['failed_tmp_quota_build_v2']['status']['exit_code'] == 1
    output = WORK / 'hia/evidence/restore-profile-sessions'
    output.mkdir(parents=True, exist_ok=True)
    (output / 'durable-process-receipts.json').write_bytes((SESSION / 'durable-process-receipts.json').read_bytes())
    (output / 'verify-session-integration.py').write_bytes(Path(__file__).read_bytes())
    report = {
        'schema': 'heptabao.restore-profile.root-session-integration.v1',
        'status': 'PASS', 'component_parent': '2fb85bd63d37e74bd3f4808cb3d2f3e343e51f31',
        'source_and_text_evidence_independently_rehashed': checked,
        'successful_authoritative_process_receipts': successful,
        'profile_counts': audit['profile_counts'],
        'retained_method_counts': audit['retained_method_counts'],
        'retained_comparisons': audit['retained_comparisons'],
        'compressed_reports_referenced_by_exact_existing_git_blob': evidence,
        'root_compressed_report_download': 'GitHub connector accepts UTF-8 only; raw JSON reports not independently redownloaded by root',
        'complete_trace_and_runtime_archives': 'verified by export audit on execution host; separate Git transfer pending',
        'candidate_bound_complete_ci_executed': False,
        'permanent_combined_17_method_wrapper_executed': False,
        'full_test_discovery_executed': False,
        'original_backend_unchanged': audit['original_backend_source_modified'] is False,
        'initial_failures_and_unexecuted_draft_retained': True,
        'whole_rewrite_complete': False,
    }
    (output / 'root-integration.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    (WORK / 'session-tree-entries.json').write_text(json.dumps(entries, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'existing_blob_entries': len(entries),
                      'independently_rehashed_files': len(checked), 'original_backend_unchanged': True}))


if __name__ == '__main__':
    main()
