"""Permanent checks of the two-image HIA restore encoder and its emitted transport.

The ordinary two-image finish-profile builder admits the selected compiler's
complete cold contract. Objdump only decodes the resulting bytes; it does not produce them.
The 69 packet calls use a private observation copy of the native child with
the original ABI and limits, adding whole-workspace identity observations.
These are packer observations, separate from restore-session and shared calls.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from hia.journal.build_durable_restore_cli import build
from hia.tests import restore_transport_native_support as native
from hia.tests import restore_transport_review as review
from hia.tests import restore_sha256_native_support as sha_native

REPO = Path(__file__).resolve().parents[2]
JOURNAL = REPO / 'hia' / 'journal'
ORACLE = REPO / 'hia' / 'tests' / 'fixtures' / 'restore_transport_oracle.S'
TRANSPORT_EXECUTION_OBSERVATIONS = []
TRANSPORT_BUILD_OBSERVATION = {}
TRANSPORT_DISASSEMBLY_OBSERVATIONS = []
SHA_KERNEL_OBSERVATIONS = []


class RestoreTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix='heptabao-restore-transport-test-')
        cls.addClassCleanup(temporary.cleanup)
        cls.work = Path(temporary.name)
        compiler = os.environ.get('HEPTABAO_HIA_COMPILER')
        cold = os.environ.get('HEPTABAO_HIA_COLD_REPORT')
        if not compiler or not cold:
            raise RuntimeError('Restore transport tests require the selected compiler and complete cold report')
        cls.executable = build(cls.work / 'build', toolchain=os.environ.get('HEPTABAO_HIA_TOOLCHAIN'),
            compiler=compiler, cold_report=cold, repo=REPO, policy_root=JOURNAL,
            restore_policy_root=JOURNAL, transport_root=JOURNAL, restore_profile='finish')
        cls.build_root = cls.executable.parent
        cls.build_raw = (cls.build_root / 'build.json').read_bytes()
        cls.build_report = json.loads(cls.build_raw)
        cls.build_sha256 = sha256(cls.build_raw).hexdigest()
        cls.pins = {Path(path): Path(path).read_bytes()
                    for path in cls.build_report['application_inputs']}
        cls.pins.update({path: path.read_bytes() for path in (
            ORACLE, Path(__file__).resolve(), Path(native.__file__).resolve(),
            Path(review.__file__).resolve(), Path(review.grammar.__file__).resolve(),
            Path(sha_native.__file__).resolve(),
            Path(native.__file__).with_name('journal_transport_observer_child.py'))})
        cls.pins.update({cls.build_root / name: (cls.build_root / name).read_bytes()
                        for name in ('build.json', 'transport.image.bin', 'policy.image.bin', 'restore-policy.image.bin', 'heptabao-journal-restore')})
        TRANSPORT_EXECUTION_OBSERVATIONS.clear()
        TRANSPORT_DISASSEMBLY_OBSERVATIONS.clear()
        SHA_KERNEL_OBSERVATIONS.clear()
        TRANSPORT_BUILD_OBSERVATION.clear()
        TRANSPORT_BUILD_OBSERVATION.update(
            build=cls.build_report, build_sha256=cls.build_sha256,
            scope='Ordinary matching-cold two-image build; native_pack is separate from the 69 test calls',
            test_native_calls_expected=69, native_session_executions=0)

    def tearDown(self):
        for path, raw in self.pins.items():
            self.assertEqual(path.read_bytes(), raw, 'Bound journal source or image changed: ' + str(path))

    def test_disassembly_matches_all_symbolic_instructions_and_targets(self):
        program_path = JOURNAL / 'durable_restore_transport_program.py'
        program, values = review.load_program(self.pins[program_path])
        rows = review.check_program(program, values, self.pins[ORACLE])
        objdump = Path(shutil.which('objdump') or '/usr/bin/objdump').resolve()
        objdump_raw = objdump.read_bytes()
        image = self.pins[self.executable]
        policy = self.pins[self.build_root / 'policy.image.bin']
        restore = self.pins[self.build_root / 'restore-policy.image.bin']
        result = review.verify_image(self.executable, image, policy, restore, rows, objdump, require_long_branches=True)
        review.build_custody(self.build_raw, image, policy, restore, program_path.name,
                             sha256(self.pins[program_path]).hexdigest())
        self.assertEqual(objdump.read_bytes(), objdump_raw, 'Diagnostic decoder changed')
        self.assertEqual(result['instruction_count'], 1763)
        self.assertEqual(len(result['labels']), 127)
        self.assertEqual(len(rows), 1898)
        self.assertTrue(result['all_instructions_and_targets_match'])
        self.assertTrue(result['all_policy_bytes_match'])
        self.assertTrue(result['both_padding_gaps_zero'])
        self.assertTrue(result['no_dynamic_or_wx'])
        self.assertEqual(result['external_policy_calls'], {'_policy': 2, '_restore_policy': 2})
        raw = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
        (self.work / 'transport-disassembly.json').write_bytes(raw)
        TRANSPORT_DISASSEMBLY_OBSERVATIONS.append({
            'backend': 'independent-objdump-diagnostic', 'executable_executed': False,
            'assembler_or_linker_used': False, 'encoder_imported_by_verifier': False,
            'image_sha256': sha256(image).hexdigest(), 'policy_sha256': sha256(policy).hexdigest(),
            'restore_policy_sha256': sha256(restore).hexdigest(),
            'program_sha256': sha256(self.pins[program_path]).hexdigest(),
            'assembly_oracle_sha256': sha256(self.pins[ORACLE]).hexdigest(),
            'decoder_sha256': sha256(objdump_raw).hexdigest(), 'build_sha256': self.build_sha256,
            'instruction_count': result['instruction_count'], 'label_count': len(result['labels']),
            'reference_count': len(result['references']), 'all_instructions_and_targets_match': True,
            'policy_bytes_equal': True, 'both_padding_gaps_zero': True, 'no_dynamic_or_wx': True,
            'full_disassembly_report_sha256': sha256(raw).hexdigest()})

    def test_malformed_and_capacity_refusals_preserve_full_output_and_workspace(self):
        report = native.observe_group(self.build_root, self.work / 'rejections', self.build_sha256,
                                      'rejections', TRANSPORT_EXECUTION_OBSERVATIONS)
        self.assertEqual(report['native_calls'], 50)
        self.assertEqual(report['malformed_refusals'], 39)
        self.assertEqual(report['capacity_refusals'], 11)
        self.assertEqual(report['successful_exact_elf_emissions'], 0)

    def test_successful_packets_emit_exact_elf_and_preserve_tails(self):
        report = native.observe_group(self.build_root, self.work / 'success', self.build_sha256,
                                      'success', TRANSPORT_EXECUTION_OBSERVATIONS)
        self.assertEqual(report['native_calls'], 19)
        self.assertEqual(report['malformed_refusals'], 0)
        self.assertEqual(report['capacity_refusals'], 0)
        self.assertEqual(report['successful_exact_elf_emissions'], 19)

    def test_scalar_kernel_vectors_chaining_and_atomic_refusals(self):
        report = sha_native.observe_kernel(self.build_root, self.work / 'scalar-kernel',
                                           SHA_KERNEL_OBSERVATIONS)
        self.assertEqual(report['native_calls'], 52)
        self.assertEqual(report['valid_calls'], 41)
        self.assertEqual(report['atomic_invalid_calls'], 11)
        self.assertTrue(report['all_outputs_exact'])
        self.assertTrue(report['all_inputs_workspaces_unchanged'])


def qualification_observation():
    """Snapshot available evidence; the outer qualifier owns the suite result."""
    records = TRANSPORT_EXECUTION_OBSERVATIONS
    returned = sum(row.get('native_call_returned') is True for row in records)
    groups = {group: sum(row.get('group') == group for row in records)
              for group in ('rejections', 'success')}
    result = {
        'schema': 'heptabao.hia.restore-transport-execution.v2',
        'profile': 'durable-restore-transport',
        'build_observation': TRANSPORT_BUILD_OBSERVATION,
        'entry_execution_counts': {
            'durable_restore_transport_pack': {
                'backend': 'cold-compiled-flat-x86-64', 'count': returned},
            'sha256_compress_blocks': {
                'backend': 'HIA-symbolic-native-instructions',
                'count': sum(r.get('native_call_returned') is True for r in SHA_KERNEL_OBSERVATIONS)}},
        'declared_test_case_counts': {'rejections': 50, 'success': 19, 'total': 69},
        'observed_test_case_counts': {**groups, 'total': len(records)},
        'packer_observations': records,
        'disassembly_observations': TRANSPORT_DISASSEMBLY_OBSERVATIONS,
        'sha256_kernel_observations': SHA_KERNEL_OBSERVATIONS,
        'scope': {
            'test_native_calls': 'Actual packer entry returns, separate from shared NativeModule counters',
            'build_native_pack': 'Separate ordinary-builder receipt; not included in the 69 test cases',
            'disassembly': 'Diagnostic only; no execution count',
            'restore_session_executed': False,
            'partial_observations_preserved': True,
            'suite_pass_claimed_by_this_snapshot': False}}
    return json.loads(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    unittest.main()
