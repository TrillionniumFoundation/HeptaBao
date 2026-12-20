"""Independently audit completed remote profile evidence and export exact files."""
from pathlib import Path
from hashlib import sha256, sha1
import ast
import base64
import gzip
import io
import json
import os
import re
import stat
import struct
import sys
import tarfile
import time

BASE = Path('/home/qq/heptabao-hia-3e83c36015e7-20261214')
PROFILE = BASE / 'restore-profile-paired-native-v2-unbuffered'
ORIGINAL = BASE / 'restore-profile-original-v5-unbuffered'
LEGACY = BASE / 'restore-profile-retained-public-methods-v1'
NATIVE = BASE / 'restore-profile-transport-native-v2-recovery/build'
FAILED = BASE / 'restore-profile-paired-native-v1'
OUT = BASE / 'restore-profile-export-v1'
RUST_SHA = '0b27a7d45e3bfa68ffe505b45d8f2f4795ad4ee25db68a2c96e4a8b36f98e2dd'
NATIVE_SHA = '5e9dace6e57adf2102371fbb2d0e95b00da864fc96cd32a642d18b78b632ef8f'
REPORT_SHA = '4d7fd1f73680e8a2212420d9b8bfbf7c69deaf0ffe9b8760e4d9a46b775b52a8'


def identity(path):
    path = Path(path)
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode), str(path)
    h, length = sha256(), 0
    with path.open('rb') as stream:
        while block := stream.read(1 << 20):
            h.update(block)
            length += len(block)
    after = path.lstat()
    for field in ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_mode', 'st_nlink'):
        assert getattr(before, field) == getattr(after, field), str(path)
    assert length == after.st_size
    return {'path': str(path), 'bytes': length, 'sha256': h.hexdigest(),
            'dev': after.st_dev, 'inode': after.st_ino,
            'mtime_ns': after.st_mtime_ns, 'ctime_ns': after.st_ctime_ns,
            'mode': after.st_mode, 'nlink': after.st_nlink}


def short_identity(path):
    actual = identity(path)
    return {key: actual[key] for key in ('path', 'bytes', 'sha256')}


def object_data(path, expected=None):
    before = identity(path)
    if expected is not None:
        assert before['sha256'] == expected, str(path)
    raw = Path(path).read_bytes()
    assert sha256(raw).hexdigest() == before['sha256']
    assert identity(path) == before
    return json.loads(raw)


def save_json(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write('\n')


def write_gzip(source, destination):
    with source.open('rb') as before, destination.open('xb') as target:
        with gzip.GzipFile(filename='', fileobj=target, mode='wb', mtime=0, compresslevel=9) as stream:
            while block := before.read(1 << 20):
                stream.write(block)


def archive(destination, entries):
    manifest = {}
    with destination.open('xb') as target:
        with gzip.GzipFile(filename='', fileobj=target, mode='wb', mtime=0, compresslevel=6) as zipped:
            with tarfile.open(fileobj=zipped, mode='w|', format=tarfile.PAX_FORMAT) as tar:
                for name, path in sorted(entries.items()):
                    assert not name.startswith('/') and '..' not in Path(name).parts
                    item = identity(path)
                    info = tarfile.TarInfo(name)
                    info.size, info.mtime, info.uid, info.gid = item['bytes'], 0, 0, 0
                    info.mode = 0o755 if Path(name).name in ('heptabao-journal', 'durable-journal-rust-oracle') else 0o644
                    with Path(path).open('rb') as stream:
                        tar.addfile(info, stream)
                    assert identity(path) == item
                    manifest[name] = {key: item[key] for key in ('bytes', 'sha256')}
    observed = {}
    with tarfile.open(destination, mode='r:gz') as tar:
        for member in tar:
            assert member.isfile() and member.name not in observed
            h, count = sha256(), 0
            with tar.extractfile(member) as stream:
                while block := stream.read(1 << 20):
                    h.update(block); count += len(block)
            observed[member.name] = {'bytes': count, 'sha256': h.hexdigest()}
    assert observed == manifest
    return {'artifact': short_identity(destination), 'entry_count': len(manifest),
            'all_entries_read_back_and_byte_hashed': True, 'entries': manifest}


def stdout_calls(path):
    result = []
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if not re.match(r'write\(1(?:<|,)', line):
            continue
        value = re.search(r'\)\s+=\s+(-?\d+)', line)
        assert value, line
        raw = ast.literal_eval('b' + re.findall(r'"(?:[^"\\]|\\.)*"', line)[0])
        result.append((number, int(value[1]), raw, line))
    return result


def audit_profile(data):
    assert data['status'] == 'PASS' and data['tests_run'] == 16
    assert data['complete_method_matrix'] and data['requested_methods'] == data['available_methods']
    assert data['selected_methods'] == data['available_methods']
    assert not any(data.get(key) for key in ('failures', 'errors', 'skips', 'error'))
    assert data['single_whole_exchange_deadline_seconds'] == 5
    rows, traces = data['paired_observations'], data['syscall_evidence']
    assert len(rows) == data['paired_observation_count'] == 95
    assert len(traces) == 190
    trace_paths = {item['path']: item for item in traces}
    assert len(trace_paths) == 190
    counts = {'profile_cases': 0, 'malformed_cases': 0, 'terminal_cases': 0,
              'linefeed_cases': 0, 'actual_epipe_cases': 0, 'injected_syscalls': 0,
              'no_exit_retry_trace_count': 0, 'fence_checks': 0}
    for row in rows:
        assert not row['partial'] and row['normalized_response_equal']
        assert row['complete_recursive_filesystem_equal']
        assert set(row['responses']) == {'original-rust', 'hia'}
        counts['fence_checks'] += len(row['fence_observations'])
        assert set(row['trace_files']) == {'original-rust', 'hia'}
        if 'owner_identities' in row:
            owners = row['owner_identities']
            assert set(owners) == {'original-rust', 'hia'}
            assert (owners['original-rust']['device'], owners['original-rust']['inode']) != (
                owners['hia']['device'], owners['hia']['inode'])
            for owner in owners.values():
                assert bytes.fromhex(owner['body_hex']) == struct.pack('<QQ', owner['device'], owner['inode'])
        if 'actual_linefeed_identity_fixture' in row:
            counts['linefeed_cases'] += 1
            for role, detail in row['actual_linefeed_identity_fixture'].items():
                assert b'\n' in bytes.fromhex(detail['body_hex'])
                assert detail['body_hex'] == row['owner_identities'][role]['body_hex']
                assert 0 <= detail['candidate_directories_created'] <= 4096
        terminal = row.get('expected_exit') == 74
        if terminal:
            counts['terminal_cases'] += 1
            assert row['complete_terminal_output_prefix_equal'] and row['failed_stdout_streams_equal']
            assert row['complete_terminal_outcome_equal'] and row['filesystem_unchanged']
            assert len({answer['stdout_hex'] for answer in row['responses'].values()}) == 1
            counts['actual_epipe_cases'] += row['actual_closed_stdout']
            for role, answer in row['responses'].items():
                assert answer['exit'] == 74 and answer['stderr_hex'] == ''
                expected = struct.pack('<4sIQ', b'HJR1', 0, 16) + bytes.fromhex(row['owner_identities'][role]['body_hex'])
                assert answer['intended_complete_wire_hex'] == expected.hex()
                assert answer['stdout_hex'] == expected[:row['expected_prefix_bytes']].hex()
        else:
            if row.get('method_not_called_filesystem_unchanged'):
                counts['malformed_cases'] += 1
            else:
                counts['profile_cases'] += 1
                assert row['physical_identity_is_checked_per_root_before_normalization']
                assert row['profile_did_not_change_filesystem'] and row['before'] == row['after']
            for role, answer in row['responses'].items():
                wire = bytes.fromhex(answer['complete_wire_hex'])
                magic, code, length = struct.unpack('<4sIQ', wire[:16])
                assert magic == b'HJR1' and code == answer['status'] and length == answer['length']
                assert wire[16:].hex() == answer['body_hex']
                if code == 0:
                    assert length == 16 and wire[16:] == bytes.fromhex(row['owner_identities'][role]['body_hex'])
                    assert answer['exact_reply_matches_this_opened_root']
                else:
                    assert length == 0 and len(wire) == 16
        for role, evidence in row['trace_files'].items():
            assert trace_paths[evidence['path']] == evidence
            actual = identity(evidence['path'])
            assert all(actual[key] == evidence[key] for key in ('bytes', 'sha256'))
            assert evidence['role'] == role
            counts['injected_syscalls'] += len(evidence.get('injections', []))
            assert len(evidence.get('observed_faults', [])) == len(evidence.get('injections', []))
            if terminal:
                assert evidence['no_stdout_retry_after_terminal_failure_or_at_exit']
                assert evidence['exact_trace_bytes_match_observed_pipe_bytes']
                calls = stdout_calls(Path(evidence['path']))
                assert calls[0][1] == 16
                terminal_index = next(index for index, call in enumerate(calls[1:], 1) if call[1] <= 0)
                assert terminal_index == len(calls) - 1
                emitted = b''.join(raw[:count] for _, count, raw, _ in calls[1:] if count > 0)
                assert emitted.hex() == row['responses'][role]['stdout_hex']
                counts['no_exit_retry_trace_count'] += 1
    assert counts['fence_checks'] == data['method_fence_check_count'] == 310
    assert counts['terminal_cases'] == 10 and counts['linefeed_cases'] == 8
    assert counts['actual_epipe_cases'] == 2 and counts['no_exit_retry_trace_count'] == 20
    events = data['raw_session_events']
    exchanges = [event['whole_exchange_seconds'] for event in events if event.get('operation') == 8]
    assert exchanges and all(0 <= value <= 5 for value in exchanges)
    counts.update(raw_events=len(events), whole_op8_exchange_count=len(exchanges),
                  maximum_whole_op8_exchange_seconds=max(exchanges), trace_count=len(traces))
    return counts


def main():
    started = time.monotonic()
    payload = json.load(sys.stdin)
    OUT.mkdir(mode=0o700)
    sources = OUT / 'delivered'; sources.mkdir(mode=0o700)
    for name, item in payload['files'].items():
        raw = base64.b64decode(item['base64'], validate=True)
        assert len(raw) == item['bytes'] and sha256(raw).hexdigest() == item['sha256']
        assert sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == item['git_blob']
        path = sources / name; path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    save_json(OUT / 'durable-process-receipts.json', payload['durable_processes'])
    report_path = PROFILE / 'complete-paired16-v2/verification.json'
    report = object_data(report_path, REPORT_SHA)
    counts = audit_profile(report)
    original = object_data(ORIGINAL / 'oracle-identity.json', 'a045894da3f04fc655e8e6e7c2eab4ec6fda9c602958b3c263f08d2cee0f9639')
    executed = object_data(ORIGINAL / 'execution-receipt.json', 'b707c7f4c4e256fef98c5057d3e632123d6b683101838564d6c347320c92b017')
    assert executed['status'] == 'PASS' and executed['returncode'] == 0 and executed['original_backend_tests_passed'] == 3
    assert not executed['backend_source_modification'] and executed['all_original_method_calls_and_session_control_after_open_byte_identical_to_v4']
    assert original['status'] == 'ORIGINAL_RUST_METHODS_COMPILED_AND_REGRESSIONS_PASSED'
    assert original['original_backend_tests_passed'] == 3 and original['original_prefix_exact']
    assert not original['cargo_home']['target_was_reused']
    assert len(original['original_source_identities']) == 1254
    assert identity(ORIGINAL / 'durable-journal-rust-oracle')['sha256'] == RUST_SHA
    assert identity(NATIVE / 'heptabao-journal')['sha256'] == NATIVE_SHA
    native = object_data(NATIVE / 'build.json', '67fcb337a67cca639359e1d276f59437314816b7bb3974f09b7e9345f4faa222')
    assert native['executable_sha256'] == native['executable']['sha256'] == NATIVE_SHA
    before = report['binding']['original_and_compiled_sources_plus_build_inputs_before']
    assert before == report['binding']['original_and_compiled_sources_plus_build_inputs_after']
    custody = {name: identity(name) for name in before}
    assert custody == before
    legacy = object_data(LEGACY / 'verification.json')
    assert legacy['status'] == 'PASS' and legacy['tests_run'] == 82
    assert legacy['original_compilation_inputs_before'] == legacy['original_compilation_inputs_after'] == custody
    assert legacy['complete_original_source_and_build_input_custody_unchanged']
    assert len(legacy['modules']) == 4
    for item, count in zip(legacy['modules'], (23, 17, 17, 25)):
        assert item['status'] == 'PASS' and item['returncode'] == 0 and item['tests_run'] == count
        assert not any(item[key] for key in ('errors', 'failures', 'skips'))
        module = object_data(Path(item['report']['path']), item['report']['sha256'])
        assert module['status'] == 'PASS' and module['tests_run'] == count
        assert not any(module.get(key) for key in ('errors', 'failures', 'skips'))
    archive_records = original['archives']['archives']
    assert len(archive_records) == 387
    for expected in archive_records:
        actual = identity(expected['path'])
        assert actual['bytes'] == expected['bytes']
        assert actual['sha256'] == expected['sha256'] == expected['lockfile_checksum']
    for command in original['commands']:
        assert command['returncode'] == 0
        actual = identity(command['log']['path'])
        assert all(actual[key] == command['log'][key] for key in ('bytes', 'sha256'))
    tests_log = Path(original['commands'][-1]['log']['path']).read_text()
    assert len(re.findall(r'test result: ok\. 3 passed; 0 failed;', tests_log)) == 1
    phase_path = sources / 'phase/profile-native-v1.json.gz'
    with gzip.open(phase_path, 'rt') as stream:
        phase = json.load(stream)
    assert phase['status'] == 'PASS' and phase['case_count'] == phase['native_comparison_count'] == 665
    assert phase['native']['build_executable_sha256'] == NATIVE_SHA
    assert phase['complete_core_sha256'] == native['original_core_sha256']
    assert phase['function_count'] == 128 and phase['root_observation_count'] == 301
    assert phase['baseline_core_calls'] == 43 and phase['private_abi_case_count'] == 52
    failed = object_data(FAILED / 'complete-paired15-v1/verification.json', '60891861d77ee304ae8253c31e9a7c14cf7f20b7e08a67ba907221b1a7bd8b5e')
    assert failed['status'] == 'FAIL' and len(failed['failures']) == 2
    preserved_failures = []
    for stem in ('0083-stdout-error=EIO-original-rust.strace', '0084-stdout-retval=0-original-rust.strace'):
        path = FAILED / 'complete-paired15-v1' / stem
        calls = stdout_calls(path)
        assert calls[1][1] <= 0 and '(INJECTED)' in calls[1][3]
        assert calls[2][1] > 0 and calls[2][2] == calls[1][2]
        assert b'\n' in calls[1][2]
        preserved_failures.append(short_identity(path))
    for key in ('fresh_unbuffered_original', 'strict_profile', 'retained_public_methods'):
        status = payload['durable_processes'][key]['status']
        assert status['state'] == 'succeeded' and status['exit_code'] == 0
        assert status['output_complete'] and status['output_durable'] and not status['timed_out']
    audit = {
        'schema': 'heptabao.restore-profile.independent-final-audit.v1', 'status': 'PASS',
        'scope': 'public restore_profile, strict test transport and unchanged retained journal methods',
        'candidate_bound_CI': False, 'production_server_activated': False,
        'whole_restore_protocol_replaced': False, 'whole_backend_replaced': False,
        'original_backend_source_modified': False, 'wire_adapter_only_correction': True,
        'terminal_partial_output_assertions_not_weakened': True,
        'unused_permissive_draft_never_executed': True,
        'profile_counts': counts,
        'retained_method_counts': {item['module']: item['tests_run'] for item in legacy['modules']},
        'retained_comparisons': {item['module']: item['comparisons'] for item in legacy['modules']},
        'original_source_files': 1254, 'compiled_source_files': 1254,
        'actual_live_original_source_and_compilation_input_count': len(custody),
        'all_prior_compilation_inputs_present_and_exact': True,
        'source_and_build_input_manifest': custody,
        'all_387_registry_archives_rehashed_against_lockfile_checksums': True,
        'original_backend_regressions_reran_and_passed': 3,
        'profile_verification': short_identity(report_path),
        'retained_verification': short_identity(LEGACY / 'verification.json'),
        'original_reference_executable': short_identity(ORIGINAL / 'durable-journal-rust-oracle'),
        'native_executable': short_identity(NATIVE / 'heptabao-journal'),
        'original_producer': short_identity(ORIGINAL / 'oracle-identity.json'),
        'original_execution': short_identity(ORIGINAL / 'execution-receipt.json'),
        'phase_fixture': short_identity(phase_path),
        'preserved_original_adapter_failures': preserved_failures,
        'fixed_exchange_deadline_seconds': 5, 'maximum_oracle_workers': 2,
        'compiler_and_dependency_binaries_not_all_embedded_in_this_archive': True,
        'compiler_input_custody_is_full_live_rehash_evidence_not_a_portable_compiler_distribution': True,
    }
    audit['elapsed_seconds'] = time.monotonic() - started
    save_json(OUT / 'independent-audit.json', audit)
    write_gzip(report_path, OUT / 'verification.json.gz')
    write_gzip(LEGACY / 'verification.json', OUT / 'retained-verification.json.gz')
    evidence = {}
    for prefix, root in (('profile', PROFILE), ('retained', LEGACY), ('failed-profile-v1', FAILED),
                         ('native-build', NATIVE), ('delivered', sources)):
        for path in root.rglob('*'):
            if path.is_file():
                evidence[prefix + '/' + path.relative_to(root).as_posix()] = path
    for label in ('restore-profile-original-v2', 'restore-profile-original-v4', 'restore-profile-original-v5-unbuffered'):
        root = BASE / label
        for path in root.iterdir():
            if path.is_file() and (path.suffix in ('.json', '.log', '.py', '.rs')):
                evidence['original-builds/' + label + '/' + path.name] = path
    original_source = Path(original['original_source'])
    for relative in original['original_source_identities']:
        evidence['original-source/' + relative] = original_source / relative
    evidence['original-source/compiled-backend-with-observation-bridge.rs'] = Path(original['compiled_backend']['path'])
    evidence['audit/independent-audit.json'] = OUT / 'independent-audit.json'
    evidence['audit/durable-process-receipts.json'] = OUT / 'durable-process-receipts.json'
    full = archive(OUT / 'restore-profile-evidence.tar.gz', evidence)
    runtime = {name: ORIGINAL / name for name in ('durable-journal-rust-oracle', 'oracle-identity.json',
               'execution-receipt.json', 'journal_rust_oracle.py', 'durable_journal_rust_oracle.rs')}
    runtime['original-backend.rlib'] = Path(original['rlib']['path'])
    runtime['compiled-backend.rs'] = Path(original['compiled_backend']['path'])
    for command in original['commands']:
        path = Path(command['log']['path']); runtime['logs/' + path.name] = path
    reference = archive(OUT / 'original-reference-runtime.tar.gz', runtime)
    manifest = {'schema': 'heptabao.restore-profile.final-export.v1', 'status': 'PASS',
                'evidence': full, 'original_reference_runtime': reference,
                'original_runtime_archive_is_not_a_complete_compiler_or_dependency_distribution': True,
                'profile_report': short_identity(OUT / 'verification.json.gz'),
                'retained_report': short_identity(OUT / 'retained-verification.json.gz'),
                'audit': short_identity(OUT / 'independent-audit.json'),
                'all_qualification_failures_and_unused_draft_preserved': True}
    save_json(OUT / 'archive-manifest.json', manifest)
    outputs = [OUT / name for name in ('restore-profile-evidence.tar.gz', 'original-reference-runtime.tar.gz',
               'verification.json.gz', 'retained-verification.json.gz', 'independent-audit.json', 'archive-manifest.json')]
    print(json.dumps({'status': 'PASS', 'profile_counts': counts,
                      'retained_tests': 82, 'retained_compilation_input_count': len(custody),
                      'outputs': [short_identity(path) for path in outputs],
                      'elapsed_seconds': time.monotonic() - started}, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
