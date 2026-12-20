"""Independently audit the complete checkpoint pair report and every retained trace."""
from pathlib import Path
from hashlib import sha256, sha1
import ast
import gzip
import io
import json
import re
import stat
import sys
import tarfile

BASE = Path('/home/qq/heptabao-hia-3e83c36015e7-20261214')
RUN = BASE / 'checkpoint-paired-native-generation3-v1'
FINAL = RUN / 'complete-paired25-v1'
COMPONENT = BASE / 'checkpoint-wire-component-v1'
ORIGINAL_EXPORT = BASE / 'checkpoint-original-export-v3-generation3'
OUT = BASE / 'checkpoint-paired-export-generation3-v2'
MAXIMUM = 64 << 20
ROLES = {'original-rust', 'hia'}


def digest(raw):
    return sha256(raw).hexdigest()


def raw_file(path):
    path = Path(path)
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode), str(path)
    raw = path.read_bytes()
    after = path.lstat()
    keys = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_mode', 'st_nlink')
    assert all(getattr(before, key) == getattr(after, key) for key in keys), str(path)
    assert len(raw) == after.st_size
    return raw


def identity(path):
    path = Path(path)
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode), str(path)
    h = sha256()
    size = 0
    with path.open('rb') as stream:
        while block := stream.read(1 << 20):
            h.update(block)
            size += len(block)
    after = path.lstat()
    for key in ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_mode', 'st_nlink'):
        assert getattr(before, key) == getattr(after, key), str(path)
    assert size == after.st_size
    return {'path': str(path), 'bytes': size, 'sha256': h.hexdigest()}


def check_record(record):
    actual = identity(record['path'])
    assert all(actual[key] == record[key] for key in ('bytes', 'sha256')), record['path']
    return actual


def unique(pairs):
    result = {}
    for key, value in pairs:
        assert key not in result, key
        result[key] = value
    return result


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=unique)


def dump(path, data):
    with Path(path).open('x') as stream:
        json.dump(data, stream, sort_keys=True, indent=2)
        stream.write('\n')


def mapping_audit(lines, claimed):
    started = False
    pending = {}
    mapped = released = 0
    sizes = []
    for number, line in enumerate(lines, 1):
        if re.match(r'write\(1(?:<|,)', line) and '"HJR1' in line:
            started = True
        if not started:
            continue
        match = re.match(r'mmap\(NULL, (\d+),.*MAP_ANONYMOUS.*\)\s+=\s+(0x[0-9a-f]+)(?:\s|$)', line)
        if match:
            pointer = match[2]
            assert pointer not in pending, line
            pending[pointer] = int(match[1])
            sizes.append(int(match[1]))
            mapped += 1
        match = re.match(r'munmap\((0x[0-9a-f]+), (\d+)\)\s+=\s+(-?\d+)', line)
        if match and match[1] in pending:
            assert pending.pop(match[1]) == int(match[2]) and int(match[3]) == 0, line
            released += 1
    assert not pending and mapped == released
    assert claimed['all_request_mappings_explicitly_released']
    assert claimed['mapping_count'] == mapped and claimed['unmap_count'] == released
    if claimed['complete_input_capture_required']:
        wanted = [value for value in claimed['declared_input_lengths'] if value]
        actual = sorted(value for value in sizes if value in wanted)
        assert actual == sorted(wanted) == claimed['input_mapping_sizes']
    return {'mapped': mapped, 'released': released}


def main():
    payload = json.load(sys.stdin, object_pairs_hook=unique)
    OUT.mkdir(mode=0o700)
    dump(OUT / 'audit-input.json', payload)
    report_path = FINAL / 'verification.json'
    raw = raw_file(report_path)
    report = parse_json(raw)
    fixture = raw_file(RUN / 'verify_checkpoint.py')
    assert digest(fixture) == 'f1d674f3161dfcfbe071a3a57a229f7088efb20ff724fc5abb177286bad19da2'
    tree = ast.parse(fixture)
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'CheckpointTests')
    methods = sorted(node.name for node in cls.body if isinstance(node, ast.FunctionDef) and node.name.startswith('test_'))
    assert len(methods) == 25
    assert report['status'] == 'PASS' and report['native_executed'] and not report['original_only']
    assert report['tests_run'] == 25 and report['complete_method_matrix']
    assert report['selected_methods'] == report['available_methods'] == report['requested_methods'] == methods
    assert not report['failures'] and not report['errors'] and not report['skips']
    assert report['runtime_timeout_seconds_per_exchange'] == report['op7_single_whole_exchange_deadline_seconds'] == 5.0
    assert report['per_artifact_limit'] == MAXIMUM and report['maximum_total_input_body_bytes'] == 6 * MAXIMUM
    assert report['maximum_request_wire_bytes'] == 56 + 6 * MAXIMUM
    assert report['maximum_reply_payload_bytes'] == 0 and report['maximum_reply_wire_bytes'] == 16
    assert not report['fresh_candidate_original_rust_producer_claimed']
    assert not report['whole_backend_replaced'] and not report['production_server_activated']
    assert report['binding']['source_and_executables_unchanged'] and report['binding']['admission_complete']
    rows = report['paired_observations']
    assert len(rows) == len({row['label'] for row in rows}) == 295
    assert all(not row['partial'] and not row['original_only'] for row in rows)
    assert all(row['complete_recursive_filesystem_equal'] for row in rows)
    assert all(set(row['responses']) == ROLES for row in rows)
    assert all(row['responses']['original-rust'] == row['responses']['hia'] for row in rows)
    wire_pairs = sum(row.get('complete_response_equal') is True for row in rows)
    terminal_pairs = sum(row.get('complete_terminal_outcome_equal') is True for row in rows)
    assert wire_pairs == report['complete_wire_response_pair_count'] == 294
    assert terminal_pairs == report['complete_terminal_epipe_pair_count'] == 1
    assert wire_pairs + terminal_pairs == report['paired_observation_count'] == 295
    fences = sum(len(row['fence_observations']) for row in rows)
    assert fences == report['method_fence_check_count'] == 1122
    reservations = report['binding']['capacity_preflights']
    assert len(reservations) == 2
    for item in reservations:
        assert item['actual_allocation'] and item['reservation_released']
        assert item['required_bytes'] == item['actual_bytes'] == 768 << 20
        assert item['allocated_bytes'] >= 768 << 20
    pins = {}
    for name, wanted in report['pinned_inputs'].items():
        observed = identity(name)
        assert all(observed[key] == wanted[key] for key in ('bytes', 'sha256')), name
        pins[name] = observed
    full = [row for row in rows if row.get('full_size_case')]
    assert len(full) == 1
    negative = [row for row in rows if row.get('full_size_mismatch_case')]
    assert len(negative) == 3 and sorted(row['changed_component'] for row in negative) == [0, 1, 2]
    for row in full + negative:
        assert row['complete_input_body_bytes_per_role'] == 6 * MAXIMUM
        assert not row['hash_only_comparison']
        for role in ROLES:
            assert row['responses'][role]['request_bytes'] == 56 + 6 * MAXIMUM
            assert row['directly_compared_expected_filesystem_bytes'][role] == 3 * MAXIMUM
        if row in negative:
            assert row['changed_offset'] == MAXIMUM - 1 and row['expected_status'] == 9
            assert row['complete_unchanged_file_bytes_compared_per_role'] == 3 * MAXIMUM
            assert row['unchanged_disk_asserted']
    events = report['raw_session_events']
    maximum_events = [event for event in events if event.get('operation') == 7 and event.get('request_bytes') == 56 + 6 * MAXIMUM]
    assert len(maximum_events) == 8
    for role in ROLES:
        selected = [event for event in maximum_events if event['role'] == role]
        assert len(selected) == 4 and sorted(event['status'] for event in selected) == [0, 9, 9, 9]
        assert all(event['complete_input_body_bytes'] == 6 * MAXIMUM for event in selected)
    measured = [event for event in events if 'single_whole_exchange_deadline_seconds' in event]
    assert measured and all(event['single_whole_exchange_deadline_seconds'] == 5.0 and
                            0 <= event['exchange_seconds'] <= 5.0 for event in measured)
    traces = report['syscall_evidence']
    assert len(traces) == 572
    assert {role: sum(row['role'] == role for row in traces) for role in ROLES} == {'original-rust': 286, 'hia': 286}
    injected = mappings = releases = 0
    trace_identities = []
    for record in traces:
        assert not record.get('trace_parse_error')
        trace_identities.append(check_record(record))
        lines = raw_file(record['path']).decode().splitlines()
        calls = [line for line in lines if re.match(r'\w+\(', line)]
        for spec in record.get('injections', []):
            name, effect, ordinal = spec.split(':')
            number = int(ordinal.removeprefix('when='))
            selected = [line for line in calls if line.startswith(name + '(')][number - 1]
            marker = '(DELAYED)' if effect.startswith('delay_') else '(INJECTED)'
            assert marker in selected, (spec, selected)
            if effect.startswith('error='):
                assert '= -1 ' + effect.removeprefix('error=') + ' ' in selected
            if effect.startswith('retval='):
                assert int(re.search(r'\)\s+=\s+(-?\d+)', selected)[1]) == int(effect.removeprefix('retval='))
            injected += 1
        if record['role'] == 'hia':
            audited = mapping_audit(lines, record['native_mapping_closure'])
            mappings += audited['mapped']
            releases += audited['released']
        if record.get('actual_stdout_EPIPE'):
            assert record['three_renames_and_directory_syncs_precede_output_failure']
            failures = [i for i, line in enumerate(lines) if re.match(r'write\(1(?:<|,)', line) and 'EPIPE' in line]
            assert failures
            for temporary, leaf in zip(('state.tmp', 'ledger.tmp', 'journal.tmp'), ('state.hbs', 'ledger.hbl', 'journal.hbj')):
                renamed = [i for i, line in enumerate(lines) if re.match(r'renameat2?\(', line)
                           and re.findall(r'"([^"\\]*)"', line) == [temporary, leaf]
                           and re.search(r'\)\s+= 0(?:\s|$)', line)]
                assert len(renamed) == 1 and renamed[0] < failures[0]
    assert injected == 432 and mappings == releases
    component_path = COMPONENT / 'result/component-receipt.json'
    component_raw = raw_file(component_path)
    assert digest(component_raw) == '07dced15262bcc8aba8e3f538afb9709a2d699407a8f1c5bddf07d7b0d5fbf82'
    component = parse_json(component_raw)
    assert component['status'] == 'COMPONENT_COMPILED' and component['old_wire_recoverable_exact']
    assert component['original_source_file_count'] == 1254 and component['dependency_file_count'] == 156
    assert component['original_source_unchanged'] and component['dependency_identities_unchanged']
    assert not component['new_candidate_full_rust_producer'] and not component['new_original_regression_run']
    assert component['original_regression_result_reused'] == 3
    for key in ('executable', 'wire', 'rustc', 'original_producer_identity', 'original_producer_manifest', 'compiled_backend'):
        check_record(component[key])
    closure_checks = {}
    for prefix, before_name, after_name, expected in (
        ('original_source', 'original_source_before', 'original_source_after', 1254),
        ('dependency', 'all_dependency_identity_before', 'all_dependency_identity_after', 156)):
        check_record(component[before_name])
        check_record(component[after_name])
        before = parse_json(raw_file(component[before_name]['path']))
        after = parse_json(raw_file(component[after_name]['path']))
        assert before == after and len(before) == expected
        if prefix == 'original_source':
            observed = [check_record(record) for record in before.values()]
            closure_checks[prefix] = {'complete_live_rehash': True,
                'files_rehashed_after_pairing': len(observed),
                'bytes_rehashed': sum(record['bytes'] for record in observed)}
        else:
            retained = [record for record in before.values() if Path(record['path']).is_file()]
            missing = [record for record in before.values() if not Path(record['path']).is_file()]
            inventory = payload['retained_dependency_inventory']
            assert len(retained) == inventory['existing_count'] == 73
            assert len(missing) == inventory['missing_count'] == 83
            assert sorted(record['path'] for record in missing) == sorted(inventory['missing'])
            observed = [check_record(record) for record in retained]
            closure_checks[prefix] = {'complete_live_rehash': False,
                'historical_compilation_input_records': len(before),
                'complete_before_after_manifest_bytes_rechecked': True,
                'retained_files_rehashed_after_pairing': len(observed),
                'retained_bytes_rehashed': sum(record['bytes'] for record in observed),
                'unavailable_build_target_records': missing,
                'scope': 'The exact paired ELF and complete original source remain bound. All 156 inputs were recorded unchanged across historical compilation; only 73 retained inputs are available for this later live rehash. No current complete build-directory custody is claimed.'}
    build_input = parse_json(raw_file(COMPONENT / 'build-input.json'))
    wire = raw_file(component['wire']['path'])
    assert wire.decode().replace(build_input['added_block'], '', 1) == build_input['baseline_wire']
    original_path = BASE / 'checkpoint-real-sessions-v3-generation2/original-complete25-v3-generation2/verification.json'
    original_raw = raw_file(original_path)
    assert digest(original_raw) == 'a2117e7c594571a52af2af210a1dd4ac7d8563e6ede7be74abc73f88c4bad91e'
    original = parse_json(original_raw)
    assert original['status'] == 'ORIGINAL_ONLY_PASS' and original['selected_methods'] == methods
    assert len(original['paired_observations']) == 295 and original['tests_run'] == 25
    assert not original['errors'] and not original['failures'] and not original['skips']
    old_archive = ORIGINAL_EXPORT / 'original25-evidence.tar.gz'
    assert identity(old_archive)['sha256'] == 'c20b93a80472501dfaebcaede3df4899377d1fdcd34d4459b19797036bf136cb'
    old_manifest = parse_json(raw_file(ORIGINAL_EXPORT / 'archive-manifest.json'))
    old_members = {row['path']: row for row in old_manifest['members']}
    with tarfile.open(old_archive, 'r:gz') as tar:
        assert set(tar.getnames()) == set(old_members)
        for member in tar:
            assert member.isfile()
            member_raw = tar.extractfile(member).read()
            wanted = old_members[member.name]
            assert len(member_raw) == wanted['bytes'] and digest(member_raw) == wanted['sha256']
    build_raw = raw_file(RUN / 'build.json')
    assert digest(build_raw) == '211dca8dc7dd3e6f4c188d29211f0cb91102c4b397d06a83606eaddc1367aae7'
    build = parse_json(build_raw)
    assert build['status'] == 'NATIVE_JOURNAL_SESSION_BUILT'
    assert build['executable_sha256'] == '2bc28fa311feff376c8395a5c277cd5b13778b2fc423be3296de097bd32a123a'
    assert build['original_core_sha256'] == '4c8c27d3968b98813c4658fc679a22da8f7285359a5a2ab66b7fa4d9ca5fbdc2'
    capsule_path = RUN / 'native-build-capsule-v2.tar.gz'
    assert identity(capsule_path) == payload['native_build_capsule']
    capsule = {}
    with tarfile.open(capsule_path, 'r:gz') as tar:
        for member in tar:
            assert member.isfile() and not member.name.startswith('/') and '..' not in Path(member.name).parts
            assert member.name not in capsule
            capsule[member.name] = tar.extractfile(member).read()
    capsule_manifest = parse_json(capsule.pop('capsule-manifest.json'))
    assert set(capsule) == {row['path'] for row in capsule_manifest['members']}
    for member in capsule_manifest['members']:
        assert len(capsule[member['path']]) == member['bytes'] and digest(capsule[member['path']]) == member['sha256']
    for old_path, wanted in build['application_inputs'].items():
        member = capsule['application-inputs/' + Path(old_path).name]
        assert len(member) == wanted['bytes'] and digest(member) == wanted['sha256']
    for name, wanted in build['artifacts'].items():
        member = capsule['native-build/' + name]
        assert len(member) == wanted['bytes'] and digest(member) == wanted['sha256']
    assert capsule['native-build/build.json'] == build_raw
    assert capsule['native-build/heptabao-journal'] == raw_file(RUN / 'heptabao-journal')
    job = payload['successful_job']
    assert job['job_id'] == '1a2788be2ee-10ced-1c9dd' and job['state'] == 'succeeded' and job['exit_code'] == 0
    assert job['output_complete'] and job['output_durable'] and not job['timed_out']
    assert payload['successful_launch']['job']['id'] == job['job_id']
    assert payload['successful_launch']['job']['idempotency_key'] == 'bao-checkpoint-complete-paired25-20261215-v1'
    log = payload['successful_log']
    assert len(log['stderr'].encode()) == job['log_bytes']['stderr']['stored']
    assert len(log['stdout'].encode()) == job['log_bytes']['stdout']['stored']
    assert log['stderr'].count(' ... ok\n') == 25 and 'Ran 25 tests' in log['stderr'] and log['stderr'].endswith('\nOK\n')
    assert parse_json(log['stdout'])['status'] == 'PASS'
    audit = {
        'schema': 'heptabao.hia.checkpoint.paired25-independent-audit.v1', 'result': 'PASS',
        'scope': 'All 25 actual public publish_checkpoint session methods, exact original Rust/native responses and filesystem bytes; injected syscall observations are distinct from physical disk failures.',
        'report': identity(report_path), 'fixture': identity(RUN / 'verify_checkpoint.py'),
        'methods': methods, 'tests_run': 25, 'case_count': 295, 'paired_count': 295,
        'complete_wire_pairs': 294, 'complete_terminal_epipe_pairs': 1,
        'syscall_trace_count': len(traces), 'injected_syscall_or_delay_count': injected,
        'raw_session_event_count': len(events), 'fence_check_count': fences,
        'native_request_mappings_reaudited': mappings, 'native_request_unmaps_reaudited': releases,
        'runtime_deadline_seconds': 5.0, 'maximum_request_bytes': 56 + 6 * MAXIMUM,
        'maximum_input_body_bytes': 6 * MAXIMUM, 'maximum_case_exchanges': maximum_events,
        'maximum_case_final_direct_file_bytes_per_role': 3 * MAXIMUM,
        'full_width_last_byte_mismatch_cases': negative, 'capacity_preflights': reservations,
        'pinned_inputs_rechecked': pins, 'all_trace_files_rechecked': trace_identities,
        'successful_job': job, 'successful_launch': payload['successful_launch'],
        'component': component, 'original_source_live_custody_and_dependency_retention': closure_checks,
        'complete_historical_dependency_live_rehash_claimed': False,
        'retained_failed_audit_v1': payload['retained_failed_audit_v1'],
        'source_custody_reused_original_regression_count': 3, 'fresh_original_regression_run': False,
        'retained_original25_archive': identity(old_archive),
        'retained_original25_archive_all_members_rehashed': len(old_members),
        'retained_failures_and_unknowns': payload['retained_failures_and_unknowns'],
        'native_build': identity(RUN / 'build.json'), 'native_build_capsule': identity(capsule_path),
        'all_native_build_inputs_and_artifacts_rechecked': True,
        'whole_backend_replaced': False, 'production_server_activated': False,
        'candidate_permanent_producer_consumer_CI_qualification_claimed': False,
        'all_reports_traces_and_fixed_sources_retained': True,
    }
    audit_path = OUT / 'independent-audit.json'
    dump(audit_path, audit)
    compressed = gzip.compress(raw, compresslevel=9, mtime=0)
    report_gzip = OUT / 'verification.json.gz'
    with report_gzip.open('xb') as stream:
        stream.write(compressed)
    assert gzip.decompress(raw_file(report_gzip)) == raw
    members = {}

    def add(path, name):
        assert name not in members and not name.startswith('/') and '..' not in Path(name).parts
        members[name] = (Path(path), raw_file(path))

    for path in sorted(FINAL.rglob('*')):
        if path.is_file():
            add(path, 'complete-paired25/' + str(path.relative_to(FINAL)))
    for name in ('verify_checkpoint.py', 'verify_journal.py', 'verify_initialize_empty.py', 'build.json',
                 'native-build-capsule-v2.tar.gz', 'transfer-receipt.json', 'trace-preflight.txt'):
        add(RUN / name, 'candidate/' + name)
    add(old_archive, 'retained-original-evidence/original25-evidence.tar.gz')
    add(ORIGINAL_EXPORT / 'archive-manifest.json', 'retained-original-evidence/archive-manifest.json')
    add(ORIGINAL_EXPORT / 'independent-audit.json', 'retained-original-evidence/independent-audit.json')
    add(component_path, 'original-component/component-receipt.json')
    add(RUN / 'audit_and_export_paired25.py', 'retained-audit-failure-v1/audit_and_export_paired25.py')
    add(BASE / 'checkpoint-paired-export-generation3-v1/audit-input.json', 'retained-audit-failure-v1/input.json')
    add(Path(__file__), 'audit/audit_and_export_paired25.py')
    add(audit_path, 'audit/independent-audit.json')
    add(OUT / 'audit-input.json', 'audit/input.json')
    archive = OUT / 'paired25-evidence.tar.gz'
    with archive.open('xb') as stream, gzip.GzipFile(fileobj=stream, mode='wb', filename='', mtime=0, compresslevel=9) as zipped:
        with tarfile.open(fileobj=zipped, mode='w') as tar:
            for name, (path, data) in sorted(members.items()):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o600
                info.mtime = 0
                tar.addfile(info, io.BytesIO(data))
    with tarfile.open(archive, 'r:gz') as tar:
        assert tar.getnames() == sorted(members)
        for member in tar:
            assert member.isfile() and tar.extractfile(member).read() == members[member.name][1]
    manifest = {
        'schema': 'heptabao.hia.checkpoint.paired25-archive-manifest.v1',
        'archive': identity(archive), 'report_gzip': identity(report_gzip),
        'member_count': len(members), 'member_bytes': sum(len(data) for path, data in members.values()),
        'all_archive_members_read_back_equal': True,
        'original_rust_executable_not_duplicated_in_archive': component['executable'],
        'members': [{'path': name, 'source_path': str(path), 'bytes': len(data), 'sha256': digest(data)}
                    for name, (path, data) in sorted(members.items())],
    }
    manifest_path = OUT / 'archive-manifest.json'
    dump(manifest_path, manifest)
    outputs = {}
    for name in ('independent-audit.json', 'archive-manifest.json', 'paired25-evidence.tar.gz', 'verification.json.gz'):
        path = OUT / name
        data = raw_file(path)
        outputs[name] = {**identity(path), 'git_blob_sha1': sha1(('blob ' + str(len(data)) + '\0').encode() + data).hexdigest()}
    print(json.dumps({'result': 'PASS', 'outputs': outputs, 'tests_run': 25, 'pairs': 295,
                      'traces': len(traces), 'injected': injected, 'fence_checks': fences,
                      'native_mappings': mappings, 'max_exchange_seconds': max(event['exchange_seconds'] for event in maximum_events)}, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
