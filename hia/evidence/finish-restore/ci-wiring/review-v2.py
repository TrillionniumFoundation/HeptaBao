"""Check both finish observation modules without executing their runtime fixtures."""
import ast
import copy
from hashlib import sha256, sha1
import json
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parent
source = ROOT / 'hia/tests/test_journal_finish_restore.py'
qualifier = ROOT / 'hia/tools/qualify.py'
baseline = ROOT.parent / 'root_batched_work/hia/tools/qualify.py'
policy_source = ROOT.parent / 'finish_restore_root_work/hia/tests/test_journal_finish_restore_policy.py'
fixture_source = Path('/dev/shm/heptabao-3e83c36015e7-finish-public-authoring/verify_finish_restore.py')
raw, current_raw, baseline_raw = source.read_bytes(), qualifier.read_bytes(), baseline.read_bytes()
policy_raw, fixture_raw = policy_source.read_bytes(), fixture_source.read_bytes()
assert sha256(baseline_raw).hexdigest() == '434bfbc2e0c127f0c8ec0acee4edfe0684f2ea15859cd851934d185232c4e735'
wrapper, current, old = ast.parse(raw), ast.parse(current_raw), ast.parse(baseline_raw)
policy_ast, fixture_ast = ast.parse(policy_raw), ast.parse(fixture_raw)
controls = {}


class RemoveNewTarget(ast.NodeTransformer):
    def visit_Constant(self, node):
        return None if node.value in ('test_journal_finish_restore.py',
                                      'test_journal_finish_restore_policy.py') else node


without = RemoveNewTarget().visit(copy.deepcopy(current))
assert ast.dump(without, include_attributes=False) == ast.dump(old, include_attributes=False)
for target in ('test_journal_finish_restore.py', 'test_journal_finish_restore_policy.py'):
    assert sum(isinstance(n, ast.Constant) and n.value == target for n in ast.walk(current)) == 1
controls['collector_adds_both_finish_modules_and_changes_no_other_AST'] = True
calls = [node for node in ast.walk(wrapper) if isinstance(node, ast.Call)]
builds = [node for node in calls if isinstance(node.func, ast.Attribute)
          and isinstance(node.func.value, ast.Name) and node.func.value.id == 'builder'
          and node.func.attr == 'build']
assert len(builds) == 1
assert next(ast.literal_eval(k.value) for k in builds[0].keywords if k.arg == 'restore_profile') == 'finish'
configs = [node for node in calls if isinstance(node.func, ast.Attribute)
           and node.func.attr == 'configure_support']
assert len(configs) == 1
assert [ast.unparse(node) for node in configs[0].args] == [
    'staged_support', 'profile_support', 'checkpoint_support', 'original_gate.fixtures', 'initialize_support']
controls['finish_profile_and_five_ordered_support_arguments_exact'] = True
assert b"receipt.get('restore_profile') != 'finish'" in raw
assert b"receipt.get('restore_entry') != 'durable_restore_finish_step'" in raw
assert b"if 'FileBackend::finish_restore' not in methods:" in raw
assert any(isinstance(n, ast.Constant) and n.value == b'if &header[..4] == b"HJQ1" && op == 11 {'
           for n in ast.walk(wrapper))
assert any(isinstance(n, ast.Constant) and n.value == b'backend.finish_restore(&intent, &replacement)'
           for n in ast.walk(wrapper))
assert b"if b'io::stdout()' in wire:" in raw
controls['ordinary_build_entry_public_method_op11_and_unbuffered_wire_required'] = True
fixture_functions = {node.name: node for node in fixture_ast.body if isinstance(node, ast.FunctionDef)}
for name, arguments in {
    'configure_support': ['staged', 'profile', 'checkpoint', 'shared', 'initialize'],
    'reset': [], 'admit_native': ['native', 'native_build', 'expected_sha'],
    'pin': ['path'], 'check_pins': [],
}.items():
    assert [arg.arg for arg in fixture_functions[name].args.args] == arguments
fixture_class = next(node for node in fixture_ast.body
                     if isinstance(node, ast.ClassDef) and node.name == 'FinishRestoreTests')
actual_methods = sorted(node.name for node in fixture_class.body
                        if isinstance(node, ast.FunctionDef) and node.name.startswith('test_'))
assert len(actual_methods) == 18
fixture_names = {node.id for node in ast.walk(fixture_ast) if isinstance(node, ast.Name)}
assert {'CONFIG', 'ROWS', 'TRACES', 'CLEANUPS', 'BINDING'} <= fixture_names
assert ast.unparse(fixture_class.bases[0]) == 'unittest.TestCase'
controls['actual_public_fixture_AST_matches_wrapper_API_and_eighteen_methods'] = True


class FixtureShape(unittest.TestCase):
    def test_complete(self):
        raise AssertionError('A fixture must not execute during this static review')

    def test_partial(self):
        raise AssertionError('A fixture must not execute during this static review')


checks = []
fixture = SimpleNamespace(
    FinishRestoreTests=FixtureShape,
    ROWS=[{'case': 'complete', 'complete_response_equal': True,
           'complete_recursive_filesystem_equal': True, 'fence_observations': [{'retained': True}],
           'physical_mutations': [{'before': 'aa', 'after': 'bb'}]},
          {'case': 'partial', 'complete_terminal_output_prefix_equal': True,
           'failure': {'traceback': 'complete traceback marker', 'partial_output_hex': '484a5231ff'}}],
    TRACES=[{'stdout': 'entire trace marker', 'stderr': 'trace failure marker', 'complete': False}],
    CLEANUPS=[{'reaped': True, 'stderr': 'cleanup marker', 'group': 177}],
    BINDING={'admission_complete': False, 'original': 'identity marker', 'partial': 'binding marker'},
    check_pins=lambda: checks.append('checked'))
shared = SimpleNamespace(OBSERVATIONS=[{'event': 'partial-read', 'actual_hex': '001122',
                                       'error': 'read failure marker'}])
module = ModuleType('test_journal_finish_restore')
module.__file__ = str(source)
environment = module.__dict__
environment.update(json=json, sessions=fixture, original_gate=SimpleNamespace(fixtures=shared),
    STATE={'setup_error': 'setup failure marker', 'final_binding_error': 'final failure marker',
           'source_and_executable_identities': {'/source': {'bytes': 17, 'sha256': 'digest'}},
           **{key: object() for key in ('temporary', 'work', 'private_rust', 'private_rust_bytes',
                                       'native', 'oracle_manifest')}},
    PINS={}, SELECTED=['test_complete', 'test_partial'], _FINAL_OBSERVATION=None)
keep = {'_check_pins', '_snapshot_observation', 'qualification_observation', 'JournalFinishRestoreTests'}
nodes = [node for node in wrapper.body if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in keep]
exec(compile(ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[])),
             'wrapper-selected-AST', 'exec'), environment)
suite = unittest.defaultTestLoader.loadTestsFromModule(module)
assert suite.countTestCases() == 2
controls['unittest_discovers_inherited_fixture_methods_without_executing_them'] = True
live = module.qualification_observation()
assert live['counts'] == {
    'selected_methods': 2, 'complete_reply_and_filesystem_pairs': 1,
    'strict_terminal_output_prefix_pairs': 1, 'backend_method_fence_observations': 1,
    'actual_physical_mutation_pairs': 1}
assert live['build_and_source_observation']['setup_error'] == 'setup failure marker'
assert live['paired_observations'][1]['failure']['traceback'] == 'complete traceback marker'
assert live['syscall_evidence'] == fixture.TRACES and live['owned_process_cleanup'] == fixture.CLEANUPS
assert live['raw_session_events'] == shared.OBSERVATIONS and live['session_source_binding'] == fixture.BINDING
assert live['scope']['runtime_timeout_seconds'] == 5 and live['scope']['cleanup_timeout_seconds'] == 3
assert live['scope']['maximum_parallel_oracles'] == 2
assert not live['scope']['suite_pass_claimed_by_this_snapshot']
controls['complete_live_partial_failure_trace_cleanup_and_source_binding_retained'] = True
frozen = copy.deepcopy(live)
environment['_FINAL_OBSERVATION'] = frozen
fixture.ROWS.append({'case': 'later-unrelated-record'})
first = module.qualification_observation()
assert first == frozen
first['paired_observations'][1]['failure']['traceback'] = 'mutated returned copy'
assert module.qualification_observation() == frozen
controls['final_snapshot_detached_from_later_state_and_returned_copy_mutation'] = True


class Pin:
    def __init__(self, data):
        self.data = data

    def read_bytes(self):
        return self.data


pin = Pin(b'original')
environment['PINS'] = {pin: b'original'}
module._check_pins()
assert checks == ['checked'] and environment['STATE']['source_and_executables_unchanged'] is True
pin.data = b'changed'
try:
    module._check_pins()
    raise AssertionError('Changed pin was accepted')
except RuntimeError as error:
    assert 'changed' in str(error)
assert environment['STATE']['source_and_executables_unchanged'] is False and checks == ['checked']
controls['source_drift_refused_before_fixture_pin_hook'] = True
policy_module = ModuleType('hia.tests.test_journal_finish_restore_policy')
policy_module.__file__ = str(ROOT / 'hia/tests/test_journal_finish_restore_policy.py')
policy_counts = next(ast.literal_eval(node.value) for node in policy_ast.body
    if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name)
    and target.id == 'EXPECTED_COUNTS' for target in node.targets))
policy_state = {'setup_error': 'policy setup failure marker',
    'complete_phase_observations': {'status': 'FAIL', 'cases': [
        {'case': 'complete', 'native_compared': True, 'all_work_bytes_equal': True},
        {'case': 'partial', 'native_compared': False, 'stderr': 'entire native error marker',
         'output_hex': '00ff', 'work_hex': '1122', 'failure': {'traceback': 'policy traceback marker'}}],
        'failure': {'message': 'full policy failure marker', 'partial_case_count': 2}},
    'temporary': object(), 'work': object()}
policy_environment = policy_module.__dict__
policy_environment.update(json=json, STATE=policy_state, EXPECTED_COUNTS=policy_counts,
    SELECTED=['test_01_complete_core_native_policy_and_atomic_private_boundary_matrix'],
    _FINAL_OBSERVATION=None)
policy_nodes = [node for node in policy_ast.body if isinstance(node, ast.FunctionDef)
                and node.name in ('_snapshot_observation', 'qualification_observation')]
assert len(policy_nodes) == 2
exec(compile(ast.fix_missing_locations(ast.Module(body=policy_nodes, type_ignores=[])),
             'policy-observation-selected-AST', 'exec'), policy_environment)
policy_live = policy_module.qualification_observation()
assert policy_live['profile'] == 'durable-journal-finish-policy'
assert policy_live['build_and_source_observation']['complete_phase_observations'] == policy_state['complete_phase_observations']
assert policy_live['build_and_source_observation']['setup_error'] == 'policy setup failure marker'
assert policy_live['scope']['unchanged_module_deadline_seconds'] == 180
assert not policy_live['scope']['suite_pass_claimed_by_this_snapshot']
assert 'work' not in policy_live['build_and_source_observation']
policy_environment['_FINAL_OBSERVATION'] = copy.deepcopy(policy_live)
policy_state['complete_phase_observations']['cases'].append({'case': 'later unrelated case'})
returned = policy_module.qualification_observation()
assert returned == policy_live
returned['build_and_source_observation']['complete_phase_observations']['cases'][1]['failure'].clear()
assert policy_module.qualification_observation() == policy_live
controls['actual_policy_snapshot_retains_complete_failure_partial_cases_and_detached_final_copy'] = True
policy_calls = []
policy_observe = policy_module.qualification_observation


def observe_policy():
    policy_calls.append('called')
    return policy_observe()


policy_module.qualification_observation = observe_policy
main = next(node for node in current.body if isinstance(node, ast.FunctionDef) and node.name == 'main')
start = next(index for index, node in enumerate(main.body) if isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id == 'standalone_execution' for target in node.targets))
collector = main.body[start:start + 3]
assert isinstance(collector[2], ast.For)
legacy = SimpleNamespace(__file__=str(ROOT / 'hia/tests/test_journal_load.py'),
                         qualification_observation=lambda: {'profile': 'legacy-load', 'partial': 'retained'})


def forbidden():
    raise AssertionError('Unselected or wrong-path observation hook was called')


outside = SimpleNamespace(__file__='/different/test_journal_finish_restore.py', qualification_observation=forbidden)
unselected = SimpleNamespace(__file__=str(ROOT / 'hia/tests/test_journal_checkpoint.py'),
                             qualification_observation=forbidden)
modules = {'test_journal_finish_restore': module, 'test_journal_load': legacy,
           'hia.tests.test_journal_finish_restore_policy': policy_module,
           'outside': outside, 'unselected': unselected, 'unittest.loader': SimpleNamespace()}
selected = ['test_journal_finish_restore.JournalFinishRestoreTests.test_complete',
            'test_journal_finish_restore.JournalFinishRestoreTests.test_partial',
            'hia.tests.test_journal_finish_restore_policy.JournalFinishRestorePolicyTests.test_01_complete_core_native_policy_and_atomic_private_boundary_matrix',
            'test_journal_load.LoadTests.test_retained', 'outside.Other.test_wrong_path',
            'unittest.loader._FailedTest.import_error']
namespace = {'REPOSITORY_ROOT': ROOT, 'Path': Path, 'sys': SimpleNamespace(modules=modules),
             'selected_ids': selected}
exec(compile(ast.fix_missing_locations(ast.Module(body=copy.deepcopy(collector), type_ignores=[])),
             'qualifier-collector-AST', 'exec'), namespace)
observed = namespace['standalone_execution']
assert len(observed) == 3
new = next(row for row in observed if row['profile'] == 'durable-journal-finish-restore')
assert new['selected_test_ids'] == selected[:2] and len(new['paired_observations']) == 2
assert new['paired_observations'][1]['failure']['traceback'] == 'complete traceback marker'
assert any(row['profile'] == 'legacy-load' for row in observed)
policy_observed = next(row for row in observed if row['profile'] == 'durable-journal-finish-policy')
assert policy_observed['selected_test_ids'] == selected[2:3] and policy_calls == ['called']
assert policy_observed['build_and_source_observation']['complete_phase_observations']['cases'][1]['failure']['traceback'] == 'policy traceback marker'
controls['collector_selects_both_finish_modules_once_retains_legacy_and_ignores_invalid_imports'] = True
outer = {'result': 'FAIL', 'errors': 1, 'failures': 1,
         'test_observations': [{'traceback': 'outer failure preserved'}],
         'standalone_execution_observations': observed}
assert json.loads(json.dumps(outer, sort_keys=True)) == outer
controls['JSON_preserves_outer_failures_and_all_nested_partial_results'] = True
pins = {}
captured = {source: raw, qualifier: current_raw, baseline: baseline_raw,
            policy_source: policy_raw, fixture_source: fixture_raw,
            Path(__file__).resolve(): Path(__file__).resolve().read_bytes()}
for path, data in captured.items():
    pins[str(path)] = {'bytes': len(data), 'sha256': sha256(data).hexdigest(),
                      'git_blob': sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()}
report = {'schema': 'heptabao.finish-restore-ci-wiring-review.v2', 'status': 'PASS',
          'controls': controls, 'control_count': len(controls), 'source_files': pins,
          'scope': 'AST, fixture-shape discovery and in-memory snapshot/collector checks only',
          'native_calls': 0, 'rust_calls': 0, 'fault_or_session_calls': 0,
          'real_fixture_imported': False, 'shared_staged_wrapper_modified': False,
          'actual_fixture_methods_from_captured_AST': actual_methods,
          'actual_policy_observation_functions_executed_in_memory': True,
          'limits_deadlines_or_concurrency_changed': False}
(ROOT / 'review-v2.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(json.dumps(report, sort_keys=True))
