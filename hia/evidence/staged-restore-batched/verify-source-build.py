"""Read and bind completed staged-restore sources and native build evidence.

This review regenerates source text and decodes an existing executable. It does
not run a compiler, native policy, filesystem session, or timing experiment.
"""
from pathlib import Path
from hashlib import sha256, sha1
import ast
import gzip
import json
import shutil
import sys
import tarfile
import tempfile
import types

BASE = Path(__file__).resolve().parents[1]
POLICY = BASE / 'staged_restore_policy_work'
TRANSPORT = BASE / 'staged_restore_work'
OUT = BASE / 'root_batched_work/hia/evidence/staged-restore-batched'


def digest(raw):
    return sha256(raw).hexdigest()


def blob(raw):
    return sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def module(name, path):
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec'), value.__dict__)
    return value


entries, checked, sources = [], [], {}


def add(target, path, expected):
    raw = path.read_bytes()
    identity = {'bytes': len(raw), 'sha256': digest(raw), 'git_blob': blob(raw)}
    assert identity['git_blob'] == expected['git_blob'], target
    for key in ('bytes', 'sha256'):
        if key in expected:
            assert identity[key] == expected[key], (target, key)
    entries.append({'path': target, 'mode': '100644', 'type': 'blob', 'sha': blob(raw)})
    checked.append({'path': target, 'local': str(path), **identity})
    if '/evidence/' not in target:
        sources[target] = path
    if target.endswith('.py'):
        ast.parse(raw, filename=target)


handoff_path = TRANSPORT / 'scalar_generation1/transport-handoff-v1.json'
handoff = json.loads(handoff_path.read_bytes())
for group in ('sources', 'evidence'):
    for target, expected in handoff[group].items():
        paths = (Path(handoff['source_root']) / target,
                 Path(handoff['source_root']) / Path(target).name,
                 TRANSPORT / Path(target).name,
                 TRANSPORT / 'evidence' / Path(target).name)
        candidates = [p for p in paths if p.is_file() and blob(p.read_bytes()) == expected['git_blob']]
        assert candidates, ('Missing exact local object', target)
        add(target, candidates[0], expected)
add('hia/evidence/staged-restore-batched/transport-handoff.json', handoff_path,
    {'git_blob': '1e949fdf832584b49a2ca968a422b66f3fe7567b'})

policy_objects = (
    ('hia/journal/generate_durable_restore.py', 'generation3/hia/journal/generate_durable_restore.py', '88fcb60040eb02107f72449e332ec0269b75c453'),
    ('hia/journal/durable_restore_policy.hepta', 'generation3/hia/journal/durable_restore_policy.hepta', 'a6300838eb931edfbbc96367a53b7edff9eeb7cc'),
    ('hia/journal/verify_staged_restore_policy.py', 'generation3/hia/journal/verify_staged_restore_policy.py', '7e9ccdc18ee84bb2d5a09b92a259391eac05aa45'),
    ('hia/evidence/staged-restore-batched/policy-native.json', 'staged-policy-native-v4.json', 'dc4a68cee8f6c5a5753fdbf640b24447949db94c'),
    ('hia/evidence/staged-restore-batched/policy-matrix.json.gz', 'staged-policy-matrix-v4.json.gz', '176f4ed0cee46cc97086e21eaa3c9eb5eb3f38b7'),
    ('hia/evidence/staged-restore-batched/policy-source-preservation.json', 'generation3-source-preservation.json', '013bd7a88f779be58ded94121fb0064d991a586d'),
    ('hia/evidence/staged-restore-batched/history/stale-phase-fixture-failure.json.gz', 'history/generation3-stale-unknown-phase-fixture-failure.json.gz', '539dfd4e21f8554ea3be4531c9e6d4dcf72f4d2d'),
    ('hia/evidence/staged-restore-batched/history/batch-cursor-bound-failure.json.gz', 'history/generation3-batch-cursor-bound-failure.json.gz', '730bd5fba1c8452b9e7e716d4a0999343de6a696'),
    ('hia/evidence/staged-restore-batched/compile-policy.py', 'compile_policy_v4.py', '15179ebdee7d7d9851c39729eb98e8e8010b8e07'),
)
for target, relative, git_blob in policy_objects:
    add(target, POLICY / relative, {'git_blob': git_blob})
assert len(entries) == len({row['path'] for row in entries}) == 33

sys.path.insert(0, str(BASE / 'restore_profile_policy_work'))
from hia.tools.toolchain import load_toolchain
load_toolchain(BASE / 'load_transport_work/local-toolchain-a4')
from hepta.hia_agent_assembly import _parse_assembly_document
from hepta.hia_program import verify_program

policy_raw = sources['hia/journal/durable_restore_policy.hepta'].read_bytes()
policy = verify_program(_parse_assembly_document(policy_raw))
assert policy.sha256 == '9862de92e97c96805ee495761d642c13af102654f32e064d4e8daf37430e1893'
author = module('root_batched_policy_author', sources['hia/journal/generate_durable_restore.py'])
assert '\n'.join(author.code).encode() == policy_raw
encoder = module('root_batched_transport_author', sources['hia/journal/generate_durable_restore_transport.py'])
generated, authoring = encoder.generate(POLICY / 'generation3/hia/journal/generate_durable_journal.py',
    sources['hia/journal/durable_restore_transport_program.py'])
assert generated.encode() == sources['hia/journal/durable_restore_transport.hepta'].read_bytes()
assert authoring == json.loads(sources['hia/journal/durable_restore_transport.authoring.json'].read_bytes())
transport = verify_program(_parse_assembly_document(generated.encode()))
assert transport.sha256 == '43a8ab32b48b0ab2ca071f5f755950883d8661dd7ecadfb7809ade9abd06bae1'
matrix = json.loads(gzip.decompress((POLICY / 'staged-policy-matrix-v4.json.gz').read_bytes()))
expected_counts = {'case_count': 4277, 'native_comparison_count': 4277, 'scenario_count': 1137,
    'private_abi_count': 1074, 'injection_count': 1122, 'legacy_delegation_count': 259,
    'compression_observation_count': 48, 'function_count': 21, 'legacy_function_count': 128}
for key, expected in expected_counts.items():
    assert matrix[key] == expected, key
assert matrix['status'] == 'PASS' and matrix['suite'] == 'full'
assert len(matrix['cases']) == 4277 and all(row['native_compared'] for row in matrix['cases'])
assert len(matrix['scenarios']) == 1137
assert matrix['source_sha256'] == digest(policy_raw) and matrix['complete_core_sha256'] == policy.sha256
assert matrix['elapsed_seconds'] < 180

archives = []
for name in ('scalar-component-v1.tar.xz', 'scalar-permanent-v1.tar.xz', 'batched-session-build-v1.tar.xz'):
    path = TRANSPORT / 'evidence' / name
    with tarfile.open(path, 'r:xz') as archive:
        members = archive.getmembers()
        assert len(members) == len({m.name for m in members})
        assert all(m.isfile() for m in members)
        document = json.loads(archive.extractfile('MANIFEST.json').read())
        manifest = document.get('files', document.get('members'))
        assert type(manifest) is dict
        assert set(manifest) == {m.name for m in members} - {'MANIFEST.json'}
        total = 0
        for member in members:
            if member.name == 'MANIFEST.json':
                continue
            stream = archive.extractfile(member)
            h = sha256(); count = 0
            while True:
                raw = stream.read(65536)
                if not raw:
                    break
                h.update(raw); count += len(raw)
            assert count == member.size == manifest[member.name]['bytes']
            assert h.hexdigest() == manifest[member.name]['sha256'], member.name
            total += count
        archives.append({'name': name, 'members': len(members), 'verified_payload_bytes': total,
                         'archive_sha256': digest(path.read_bytes()), 'all_member_hashes_equal': True})

with tarfile.open(TRANSPORT / 'evidence/batched-session-build-v1.tar.xz', 'r:xz') as archive:
    def read(name):
        return archive.extractfile(name).read()
    build_raw = read('build.json'); build = json.loads(build_raw)
    image, legacy, restore, encoder_image = map(read, ('heptabao-journal-restore', 'policy.image.bin',
                                                     'restore-policy.image.bin', 'transport.image.bin'))
    assert digest(build_raw) == 'f55a30aa36ae7fc082d318ea54a6546ce0b5d812ef9ed1599ce91e7699e4f2de'
    assert digest(image) == '1fb2d16222113ea140d8f8ba0199d2b0ff568c7454127509f013c9d22d4c0738'
    assert digest(restore) == matrix['native']['image_sha256']
    for path, expected in build['application_inputs'].items():
        raw = Path(path).read_bytes()
        assert len(raw) == expected['bytes'] and digest(raw) == expected['sha256'], path
    for name, expected in build['artifacts'].items():
        raw = read(name)
        assert len(raw) == expected['bytes'] and digest(raw) == expected['sha256'], name
    builder = module('root_batched_existing_builder', BASE / 'root_restore_work/hia/journal/build_durable_restore_cli.py')
    packet = builder.pack_input(legacy, restore)
    assert packet == read('native-pack.input.bin')
    assert builder.validate_pack_receipt(json.loads(read('native-pack.receipt.json')),
        read('native-pack.output.bin'), packet, encoder_image) == image
    layout = builder.validate_layout(image, legacy, restore)
    sys.path.insert(0, str(BASE / 'load_transport_work/candidate'))
    review = module('root_batched_independent_decoder', sources['hia/tests/restore_transport_review.py'])
    program_module = module('root_batched_symbolic_program', sources['hia/journal/durable_restore_transport_program.py'])
    program = program_module.PROGRAM
    oracle = sources['hia/tests/fixtures/restore_transport_oracle.S'].read_bytes()
    rows = review.check_program(program, vars(program_module), oracle)
    with tempfile.TemporaryDirectory(prefix='heptabao-root-batched-decode-', dir='/dev/shm') as temporary:
        executable = Path(temporary) / 'existing-elf'
        executable.write_bytes(image)
        decoder = shutil.which('objdump'); assert decoder
        decoded = review.verify_image(executable, image, legacy, restore, rows, decoder,
                                      require_long_branches=True)
    review.build_custody(build_raw, image, legacy, restore,
        'durable_restore_transport_program.py', digest(sources['hia/journal/durable_restore_transport_program.py'].read_bytes()))

report = {'schema': 'heptabao.staged-restore-batched-root-source-build-review.v1', 'status': 'PASS',
    'parent_commit': 'c9bd5b9a0bad9275aded14be74edb36a31296aae',
    'objects': checked, 'object_count': len(entries), 'source_objects': len(sources),
    'policy_source_regeneration_exact': True, 'transport_source_regeneration_exact': True,
    'policy_core_sha256': policy.sha256, 'transport_core_sha256': transport.sha256,
    'retained_complete_matrix': expected_counts, 'matrix_seconds': matrix['elapsed_seconds'],
    'archives': archives, 'ordinary_build_sha256': digest(build_raw),
    'executable_sha256': digest(image), 'executable_bytes': len(image),
    'application_source_pins_verified': len(build['application_inputs']),
    'complete_native_pack_receipt_revalidated': True, 'layout': layout,
    'independent_decoder': {key: value for key, value in decoded.items()
                            if key not in ('instructions', 'references', 'labels')},
    'scope': {'new_native_execution': False, 'fresh_cold_compilation': False,
        'source_and_completed_artifact_review_only': True,
        'paired_filesystem_sessions_verified_by_this_report': False,
        'whole_rewrite_complete': False}}
OUT.mkdir(parents=True, exist_ok=True)
(OUT / 'root-source-build-review.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
(OUT / 'verify-source-build.py').write_bytes(Path(__file__).read_bytes())
(BASE / 'root_batched_work/component-tree-entries.json').write_text(json.dumps(entries, indent=2) + '\n')
print(json.dumps({'status': report['status'], 'objects': len(entries), 'sources': len(sources),
    'archive_members': sum(row['members'] for row in archives), 'executable_sha256': digest(image),
    'policy_core_sha256': policy.sha256, 'transport_core_sha256': transport.sha256}))
