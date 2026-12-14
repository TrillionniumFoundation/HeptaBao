"""Observation-admission controls; fixtures are not native qualification runs."""
from copy import deepcopy
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from hia.tools.qualify import Results, complete_success, json_executable_profile, test_ids
from hia.tools.qualify_isolated import validate_module, run_worker
from hia.tools.toolchain import HEPTA_COMMIT


class QualificationIsolationTests(unittest.TestCase):
    def test_json_artifact_observation_uses_the_built_duplicate_policy(self):
        for policy,profile in [('Reject','raw-json-reject'),('LastWins','raw-json-lastwins')]:
            receipt={'json_profile':{'duplicate_key_policy':policy},
                     'claims':{'last_wins_implemented':policy=='LastWins'}}
            self.assertEqual(json_executable_profile(receipt),profile)
            receipt['claims']['last_wins_implemented']=policy!='LastWins'
            with self.assertRaises(ValueError):json_executable_profile(receipt)
        for receipt in ({},{'json_profile':{'duplicate_key_policy':'FirstWins'}},
                        {'json_profile':{'duplicate_key_policy':'Reject'},'claims':{}}):
            with self.assertRaises(ValueError):json_executable_profile(receipt)

    def setUp(self):
        self.name='test_fixture.py';self.ids=['fixture.Case.test_observation']
        self.sources={'fixture.py':'fixture-source-hash'}
        self.report={'schema':'heptabao.hia-qualification.v1','result':'PASS',
            'execution_mode':'isolated-module','complete_suite':False,'test_file':self.name,
            'source_commit':'fixture-commit','source_tree':'fixture-tree','source_files':self.sources,
            'source_unchanged_during_run':True,'hepta_commit':HEPTA_COMMIT,
            'worker_parent_guard':True,'worker_parent_pid':os.getpid(),
            'selected_test_ids':self.ids,'tests_run':1,'failures':0,'errors':0,'skipped':0,
            'expected_failures':0,'unexpected_successes':0,
            'native_calls_returned':{},'total_native_calls_returned':0,
            'test_observations':[{'test':self.ids[0],'status':'pass'}]}

    def validate(self,report=None,returncode=0):
        validate_module(self.report if report is None else report,self.name,self.ids,
                        self.sources,'fixture-commit','fixture-tree',returncode)

    def test_non_native_control_module_can_contribute_only_its_observed_test(self):
        self.validate()
        self.assertFalse(self.report['complete_suite'])

    def test_missing_duplicate_or_changed_test_ids_are_refused(self):
        for ids in ([],self.ids*2,['fixture.Case.different']):
            report=deepcopy(self.report);report['selected_test_ids']=ids
            with self.assertRaises(ValueError):self.validate(report)
        report=deepcopy(self.report);report['test_observations']=[]
        with self.assertRaises(ValueError):self.validate(report)

    def test_source_identity_changes_are_refused(self):
        for key,value in [('source_commit','other'),('source_tree','other'),
                          ('source_files',{}),('source_unchanged_during_run',False)]:
            report=deepcopy(self.report);report[key]=value
            with self.assertRaises(ValueError):self.validate(report)

    def test_skip_failure_error_or_nonzero_exit_cannot_claim_pass(self):
        for key in ('skipped','errors','failures','expected_failures','unexpected_successes'):
            report=deepcopy(self.report);report[key]=1
            with self.assertRaises(ValueError):self.validate(report)
        with self.assertRaises(ValueError):self.validate(returncode=1)

    def test_native_call_totals_must_equal_observed_function_counts(self):
        for calls,total in [({'function':1},0),({'function':-1},-1),({'function':True},1)]:
            report=deepcopy(self.report)
            report.update(native_calls_returned=calls,total_native_calls_returned=total)
            with self.assertRaises(ValueError):self.validate(report)

    def test_missing_parent_ownership_cannot_claim_pass(self):
        for key,value in [('worker_parent_guard',False),('worker_parent_pid',-1)]:
            report=deepcopy(self.report);report[key]=value
            with self.assertRaises(ValueError):self.validate(report)

    def test_owned_worker_preserves_exit_status_and_reaps_timeout(self):
        with tempfile.TemporaryDirectory(prefix='heptabao-worker-control-') as directory:
            for code in (0,7):
                with (Path(directory)/str(code)).open('xb') as log:
                    self.assertEqual(code,run_worker([sys.executable,'-c',f'raise SystemExit({code})'],log,dict(os.environ)))
            with (Path(directory)/'deadline').open('xb') as log:
                with self.assertRaises(subprocess.TimeoutExpired):
                    run_worker([sys.executable,'-c','import time; time.sleep(30)'],log,dict(os.environ),timeout=0.05)

    def test_expected_failure_and_unexpected_success_are_never_complete_success(self):
        class Expected(unittest.TestCase):
            @unittest.expectedFailure
            def test_fixture(self):self.fail('fixture expected failure')
        class Unexpected(unittest.TestCase):
            @unittest.expectedFailure
            def test_fixture(self):pass
        for case in (Expected,Unexpected):
            suite=unittest.defaultTestLoader.loadTestsFromTestCase(case);selected=test_ids(suite)
            result=unittest.TextTestRunner(stream=io.StringIO(),resultclass=Results).run(suite)
            self.assertFalse(complete_success(result,selected))


if __name__=='__main__':
    unittest.main()
