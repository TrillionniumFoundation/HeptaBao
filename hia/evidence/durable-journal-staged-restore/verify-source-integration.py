"""Check exact staged restore source/evidence objects before Git integration."""
from pathlib import Path
from hashlib import sha256, sha1
import ast
import gzip
import json
import sys
import types

BASE = Path(__file__).resolve().parents[1]
WORK = BASE / 'root_restore_work'
POLICY = BASE / 'staged_restore_policy_work'
TRANSPORT = BASE / 'staged_restore_work'
OUT = WORK / 'hia/evidence/durable-journal-staged-restore'


def sha(raw):
    return sha256(raw).hexdigest()


def blob(raw):
    return sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def module(name, path):
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec'), value.__dict__)
    return value


p = json.loads((POLICY / 'generation2-handoff.json').read_bytes())
t = json.loads((TRANSPORT / 'transport-component-handoff-v3.json').read_bytes())
entries, checked, sources = [], [], {}


def add(target, path, expected):
    raw = path.read_bytes()
    identity = {'bytes': len(raw), 'sha256': sha(raw), 'git_blob': blob(raw)}
    assert identity['git_blob'] == (expected.get('git_blob') or expected.get('blob')), target
    assert all(identity[k] == expected[k] for k in ('bytes', 'sha256')), target
    entries.append({'path': target, 'mode': '100644', 'type': 'blob', 'sha': blob(raw)})
    checked.append({'path': target, 'local': str(path), **identity})
    if target.endswith(('.py', '.hepta', '.S', '.authoring.json')) and '/evidence/' not in target:
        sources[target] = path
    if target.endswith('.py'):
        ast.parse(raw, filename=target)


for row in p['rows']:
    add(row['repository_path'], Path(row['local_path']), row)
for group in ('sources', 'evidence'):
    for target, expected in t[group].items():
        candidates = [Path(t['source_root']) / target, TRANSPORT / Path(target).name,
                      TRANSPORT / 'evidence' / Path(target).name]
        exact = [path for path in candidates if path.is_file() and blob(path.read_bytes()) == expected['git_blob']]
        assert exact, (target, 'Missing exact local blob')
        add(target, exact[0], expected)
assert len(entries) == len({row['path'] for row in entries}) == 29

sys.path.insert(0, str(BASE / 'restore_profile_policy_work'))
from hia.tools.toolchain import load_toolchain
load_toolchain(BASE / 'load_transport_work/local-toolchain-a4')
from hepta.hia_agent_assembly import _parse_assembly_document
from hepta.hia_program import verify_program

policy_raw = sources['hia/journal/durable_restore_policy.hepta'].read_bytes()
document = _parse_assembly_document(policy_raw)
policy = verify_program(document)
assert policy.sha256 == p['complete_core_sha256']
assert len(document['functions']) == p['functions'] == 20
author = module('root_staged_policy_author', sources['hia/journal/generate_durable_restore.py'])
assert '\n'.join(author.code).encode() == policy_raw
legacy_generator = POLICY / 'generation2/hia/journal/generate_durable_journal.py'
encoder = module('root_staged_transport_author', sources['hia/journal/generate_durable_restore_transport.py'])
generated, authoring = encoder.generate(legacy_generator, sources['hia/journal/durable_restore_transport_program.py'])
assert generated.encode() == sources['hia/journal/durable_restore_transport.hepta'].read_bytes()
assert authoring == json.loads(sources['hia/journal/durable_restore_transport.authoring.json'].read_bytes())
transport = verify_program(_parse_assembly_document(generated.encode()))
assert transport.sha256 == t['native_encoder']['core_sha256']
matrix = json.loads(gzip.decompress((POLICY / 'staged-policy-matrix-v2.json.gz').read_bytes()))
assert matrix['status'] == 'PASS' and matrix['suite'] == 'full'
assert matrix['case_count'] == matrix['native_comparison_count'] == len(matrix['cases']) == 4036
assert matrix['scenario_count'] == len(matrix['scenarios']) == 1136
assert matrix['source_sha256'] == sha(policy_raw)
assert matrix['complete_core_sha256'] == policy.sha256
assert matrix['private_abi_count'] == 945 and matrix['legacy_delegation_count'] == 259
assert matrix['injection_count'] == 1122
for name in ('builder-admission-v2.json', 'packer-admission-v1.json'):
    assert json.loads((WORK / 'evidence' / name).read_bytes())['status'] == 'PASS'
builder_raw = (WORK / 'hia/journal/build_durable_restore_cli.py').read_bytes()
assert sha(builder_raw) == '3c4ef983c9ae5688e3b92c92ed4cdb21f07b040f960630f19c4e366ac0768a5b'
project = json.loads((WORK / 'hia/project.json').read_bytes())
assert project['rewrite_complete'] is False and project['production_entrypoint_migrated'] is False
assert project['executables']['journal_restore_session']['production_service'] is False
for path in (WORK / 'hia/tools').glob('*.py'):
    ast.parse(path.read_bytes(), filename=str(path))
report = {'schema': 'heptabao.staged-restore-root-integration.v1', 'status': 'PASS',
          'parent_commit': 'b0945070403dc09c145b296f0d69389f1370981d',
          'objects': checked, 'object_count': len(entries), 'source_object_count': len(sources),
          'policy_core_sha256': policy.sha256, 'transport_core_sha256': transport.sha256,
          'policy_regeneration_exact': True, 'transport_regeneration_exact': True,
          'policy_generation': 2, 'policy_core_native_comparisons': 4036,
          'gen1_transport_archive_is_historical': True,
          'paired_staged_filesystem_gate': 'pending', 'maximum_five_second_commitment_gate': 'open',
          'fresh_cold_compiler_claimed': False, 'whole_rewrite_complete': False}
OUT.mkdir(parents=True, exist_ok=True)
(OUT / 'source-integration.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
(OUT / 'verify-source-integration.py').write_bytes(Path(__file__).read_bytes())
(WORK / 'component-tree-entries.json').write_text(json.dumps(entries, indent=2) + '\n')
print(json.dumps({k: report[k] for k in ('status', 'object_count', 'source_object_count',
                                      'policy_core_sha256', 'transport_core_sha256')}))
