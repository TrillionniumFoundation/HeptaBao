"""Observation-admission controls; fixtures are not native qualification runs."""
from copy import deepcopy
from collections import Counter
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from hia.tools.qualify import Results, complete_success, json_executable_profile, test_ids
from hia.tools.qualify_isolated import (MODULE_WORKERS, WorkerCancelled, module_schedule,
                                       run_bounded, run_worker, validate_module)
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

    def test_two_module_lanes_execute_every_item_and_preserve_result_order(self):
        active=0;maximum=0;seen=[]
        lock=threading.Lock();overlap=threading.Barrier(2)
        def work(item,cancelled):
            nonlocal active,maximum
            self.assertFalse(cancelled.is_set())
            with lock:
                active+=1;maximum=max(maximum,active);seen.append(item)
            try:
                overlap.wait(timeout=3)
                time.sleep(0.005)
                return item*item
            finally:
                with lock:active-=1
        items=list(range(8))
        self.assertEqual(run_bounded(items,work),[item*item for item in items])
        self.assertEqual(MODULE_WORKERS,2)
        self.assertEqual(maximum,2)
        self.assertEqual(active,0)
        self.assertEqual(Counter(seen),Counter(items))

    def test_long_module_priority_preserves_the_complete_inventory(self):
        names=['test_z.py','test_journal_load.py','test_a.py',
               'test_journal_checkpoint.py','test_service_handle_cli.py']
        ordered=module_schedule(names)
        self.assertEqual(Counter(ordered),Counter(names))
        self.assertEqual(ordered[:3],['test_journal_checkpoint.py','test_journal_load.py',
                                     'test_service_handle_cli.py'])
        self.assertEqual(ordered[3:],['test_a.py','test_z.py'])

    def test_cancelled_owner_does_not_launch_another_process(self):
        cancelled=threading.Event();cancelled.set()
        with tempfile.TemporaryDirectory(prefix='heptabao-pre-cancel-control-') as directory:
            marker=Path(directory)/'launched'
            with (Path(directory)/'log').open('xb') as log:
                with self.assertRaises(WorkerCancelled):
                    run_worker([sys.executable,'-c',
                                'import pathlib,sys; pathlib.Path(sys.argv[1]).touch()',str(marker)],
                               log,dict(os.environ),cancelled=cancelled)
            self.assertFalse(marker.exists())

    def test_fatal_driver_error_cancels_and_reaps_the_other_live_worker(self):
        queued=[];cancelled_workers=[]
        with tempfile.TemporaryDirectory(prefix='heptabao-pool-cancel-control-') as directory:
            pid_path=Path(directory)/'worker.pid'
            def work(item,cancelled):
                if item=='fatal':
                    deadline=time.monotonic()+3
                    while not pid_path.exists():
                        if time.monotonic()>=deadline:raise AssertionError('Owned worker did not start')
                        time.sleep(0.005)
                    raise ValueError('controlled driver failure')
                if item=='worker':
                    with (Path(directory)/'log').open('xb') as log:
                        try:
                            return run_worker([sys.executable,'-c',
                                'import os,pathlib,sys,time; p=pathlib.Path(sys.argv[1]); t=p.with_suffix(".tmp"); t.write_text(str(os.getpid())); t.replace(p); time.sleep(30)',
                                str(pid_path)],log,dict(os.environ),timeout=5,cancelled=cancelled)
                        except WorkerCancelled:
                            cancelled_workers.append(item)
                            raise
                queued.append(item)
            with self.assertRaisesRegex(ValueError,'controlled driver failure'):
                run_bounded(['fatal','worker',*range(6)],work)
            self.assertEqual(queued,[])
            self.assertEqual(cancelled_workers,['worker'])
            with self.assertRaises(ChildProcessError):
                os.waitpid(int(pid_path.read_text()),os.WNOHANG)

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
