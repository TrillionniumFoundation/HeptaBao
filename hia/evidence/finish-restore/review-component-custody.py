"""Bind the frozen finish component to complete source and archive bytes.

This read-only review does not claim public filesystem equivalence or fresh CI.
"""
from pathlib import Path
from hashlib import sha256, sha1
import ast
import gzip
import json
import re
import tarfile
import types

BASE = Path(__file__).resolve().parents[1]
POLICY = BASE / 'finish_restore_policy_work'
TRANSPORT = BASE / 'finish_restore_transport_work'
OUT = BASE / 'finish_restore_root_work/hia/evidence/finish-restore'


def digest(raw):
    return sha256(raw).hexdigest()


def blob(raw):
    return sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def module(name, path):
    item = types.ModuleType(name); item.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec'), item.__dict__)
    return item


manifest = json.loads(gzip.decompress((POLICY / 'delivery-manifest.json.gz').read_bytes()))
verified = {}
for name, expected in manifest['files'].items():
    raw = (POLICY / name).read_bytes()
    assert len(raw) == expected['bytes'] and digest(raw) == expected['sha256'], name
    if name.endswith('.py'): ast.parse(raw, filename=name)
    verified[name] = {**expected, 'git_blob': blob(raw)}

generator = module('finish_review_author', POLICY / 'hia/journal/generate_finish_restore.py')
source = (POLICY / 'hia/journal/durable_finish_restore_policy.hepta').read_bytes()
assert '\n'.join(generator.code).encode() == source
old = re.findall(rb'^(fn [^(]+.*?^end\n)', generator._frozen_source, re.M | re.S)
assert len(old) == 21 and all(source.count(function) == 1 for function in old)

handoff = json.loads((TRANSPORT / 'transport-handoff-v1.json').read_bytes())
for item in handoff['source_files']:
    raw = Path(item['path']).read_bytes()
    assert len(raw) == item['bytes'] and digest(raw) == item['sha256'] and blob(raw) == item['git_blob']
    if item['repository_path'].endswith('.py'): ast.parse(raw)
    verified[item['repository_path']] = {key: item[key] for key in ('bytes', 'sha256', 'git_blob')}

archive = TRANSPORT / 'session-build-v2.tar.xz'
assert digest(archive.read_bytes()) == 'dbd1dd6b697e861274673b0ca9f2785ca9aaaad1a02fef627dedc182eaf71f23'
members = {}
with tarfile.open(archive, 'r:xz') as stream:
    inventory = stream.getmembers()
    assert len(inventory) == 51 and all(member.isfile() for member in inventory)
    archive_manifest = json.load(stream.extractfile('MANIFEST.json'))
    assert {member.name for member in inventory} == {'MANIFEST.json', *archive_manifest}
    for member in inventory:
        name = Path(member.name)
        assert not name.is_absolute() and '..' not in name.parts
        raw = stream.extractfile(member).read()
        if member.name != 'MANIFEST.json':
            expected = archive_manifest[member.name]
            assert len(raw) == expected['bytes'] and digest(raw) == expected['sha256'], member.name
        members[member.name] = raw
build = json.loads(members['build.json'])
assert digest(members['build.json']) == handoff['build']['build_sha256']
assert build['restore_profile'] == 'finish' and build['restore_entry'] == 'durable_restore_finish_step'
assert digest(members['heptabao-journal-restore']) == handoff['build']['executable_sha256']
assert build['original_functions_retained'] == 128
for relative, expected in build['artifacts'].items():
    raw = members[relative]
    assert len(raw) == expected['bytes'] and digest(raw) == expected['sha256'], relative
source_count = 0
for name, raw in members.items():
    if name.startswith('application-source/'):
        path = BASE / name.removeprefix('application-source/')
        assert path.read_bytes() == raw, name
        source_count += 1

matrix = json.loads(gzip.decompress((POLICY / 'ordinary-builder-core-native-full-v2.json.gz').read_bytes()))
assert matrix['status'] == 'PASS' and matrix['native_comparison_count'] == 1236
assert matrix['source_sha256'] == digest(source)
assert matrix['elapsed_seconds'] < 180
report = {'schema': 'heptabao.finish-restore.root-component-custody.v1',
    'status': 'SOURCE_AND_COMPLETED_COMPONENT_EVIDENCE_BOUND',
    'source_regenerated_byte_exact': True, 'unchanged_query_function_count': 21,
    'unchanged_journal_function_count': 128, 'archive_members_verified': len(members),
    'archived_application_sources_compared_to_live_files': source_count,
    'source_objects': verified, 'policy_source_sha256': digest(source),
    'ordinary_build_sha256': digest(members['build.json']),
    'native_executable_sha256': digest(members['heptabao-journal-restore']),
    'recorded_core_native_comparisons': matrix['native_comparison_count'],
    'core_native_results_are_injected_component_observations': True,
    'public_filesystem_equivalence_pass_claimed': False,
    'open_behavior_check': 'Actual Rust fsync EINTR retry behavior is being compared; current component parity is not public-method closure.',
    'initial_review_script_error': "Assumed a nested files field in MANIFEST.json; the actual transport archive uses a flat path map. Corrected after reading the complete manifest.",
    'new_native_execution_performed_by_this_review': False,
    'candidate_bound_CI_pass_claimed': False, 'production_server_activated': False}
OUT.mkdir(parents=True, exist_ok=True)
(OUT / 'root-component-custody.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(json.dumps({key: report[key] for key in ('status', 'archive_members_verified',
    'archived_application_sources_compared_to_live_files', 'policy_source_sha256', 'ordinary_build_sha256')}))
