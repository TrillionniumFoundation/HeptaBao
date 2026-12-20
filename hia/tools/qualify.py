"""Run real HIA qualification and bind observations to exact source bytes."""
from __future__ import annotations
import argparse
import ctypes
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import signal
import subprocess
import sys
import time
import unittest
from .native import NativeModule
from . import build_cli as cli_builder
from . import build_json_cli as json_cli_builder
from . import build_service_recovery_cli as recovery_cli_builder
from . import build_service_handle_cli as handle_cli_builder
from hia.journal import build_durable_journal_cli as journal_cli_builder
from .toolchain import HEPTA_COMMIT, REPOSITORY_ROOT, verify_toolchain


def _git(*args):
    return subprocess.check_output(['git',*args],cwd=REPOSITORY_ROOT,text=True).strip()


def _sources():
    root=REPOSITORY_ROOT
    if any(p.suffix in {'.pyc','.pyo'} for p in (root/'hia').rglob('*') if p.is_file()):
        raise ValueError('Qualification refuses preexisting project bytecode; use a clean source checkout')
    paths=[p for p in (root/'hia').rglob('*') if p.is_file() and p.suffix in {'.hepta','.py','.json','.c','.h','.rs','.S'}]
    paths.extend(root/name for name in ('Cargo.toml','Cargo.lock'))
    paths.extend((root/'crates').rglob('*.rs'))
    paths.extend((root/'crates').rglob('Cargo.toml'))
    return {str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(set(paths))}


class Results(unittest.TextTestResult):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs);self.observations=[]
    def addSuccess(self,test):
        super().addSuccess(test);self.observations.append({'test':test.id(),'status':'pass'})
    def addFailure(self,test,err):
        super().addFailure(test,err);self.observations.append({'test':test.id(),'status':'fail'})
    def addError(self,test,err):
        super().addError(test,err);self.observations.append({'test':test.id(),'status':'error'})
    def addSkip(self,test,reason):
        super().addSkip(test,reason);self.observations.append({'test':test.id(),'status':'skip','reason':reason})
    def addSubTest(self,test,subtest,err):
        super().addSubTest(test,subtest,err)
        if err is not None:self.observations.append({'test':subtest.id(),'status':'subtest-fail'})
    def addExpectedFailure(self,test,err):
        super().addExpectedFailure(test,err);self.observations.append({'test':test.id(),'status':'expected-failure'})
    def addUnexpectedSuccess(self,test):
        super().addUnexpectedSuccess(test);self.observations.append({'test':test.id(),'status':'unexpected-success'})


def test_ids(suite):
    result=[]
    for item in suite:
        result.extend(test_ids(item) if isinstance(item,unittest.TestSuite) else [item.id()])
    return result


def complete_success(result,selected):
    return (result.wasSuccessful() and not result.skipped and not result.expectedFailures and
            not result.unexpectedSuccesses and result.testsRun==len(selected) and bool(selected) and
            all(row['status']=='pass' for row in result.observations) and
            Counter(row['test'] for row in result.observations)==Counter(selected))


def json_executable_profile(receipt):
    """Describe the built artifact's admitted duplicate policy, never a default."""
    policy=receipt.get('json_profile',{}).get('duplicate_key_policy')
    profiles={'Reject':'raw-json-reject','LastWins':'raw-json-lastwins'}
    if policy not in profiles:
        raise ValueError('JSON executable receipt has no supported duplicate policy')
    if receipt.get('claims',{}).get('last_wins_implemented') is not (policy=='LastWins'):
        raise ValueError('JSON executable duplicate policy and implementation claim disagree')
    return profiles[policy]


def bind_worker_parent(parent):
    """On driver loss, terminate the worker's own process group."""
    if sys.platform!='linux' or parent<=0 or os.getpgrp()!=os.getpid():
        raise ValueError('Qualification worker requires its own Linux process group')
    def stop_group(signum=None,frame=None):
        os.killpg(os.getpgrp(),signal.SIGKILL)
    signal.signal(signal.SIGTERM,stop_group)
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.prctl(1,signal.SIGTERM,0,0,0)!=0:
        raise OSError(ctypes.get_errno(),'Cannot bind worker parent lifetime')
    if os.getppid()!=parent:stop_group()


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--in-process',action='store_true',help='Diagnostic full suite in one process')
    parser.add_argument('--test-file',help=argparse.SUPPRESS)
    parser.add_argument('--parent-pid',type=int,help=argparse.SUPPRESS)
    args=parser.parse_args(argv)
    if args.test_file and (Path(args.test_file).name!=args.test_file or
                          not args.test_file.startswith('test_') or not args.test_file.endswith('.py') or
                          not (REPOSITORY_ROOT/'hia/tests'/args.test_file).is_file()):
        parser.error('Expected one existing test module filename')
    if args.parent_pid is not None:
        if not args.test_file:parser.error('A parent guard belongs to a selected worker module')
        bind_worker_parent(args.parent_pid)
    if not args.test_file and not args.in_process:
        from .qualify_isolated import run
        return run(args.output)
    verify_toolchain()
    before=_sources();commit=_git('rev-parse','HEAD');tree=_git('rev-parse','HEAD^{tree}')
    dirty=_git('status','--porcelain')
    returned=Counter();failures=Counter();images=[];standalone_images=[]
    original_init=NativeModule.__init__;original_calls=NativeModule.call_many
    original_cli_build=cli_builder.build_cli
    original_json_cli_build=json_cli_builder.build_json_cli
    original_recovery_cli_build=recovery_cli_builder.build_service_recovery_cli
    original_handle_cli_build=handle_cli_builder.build_service_handle_cli
    original_journal_cli_build=journal_cli_builder.build
    def observed_init(self,*a,**kw):
        original_init(self,*a,**kw)
        images.append({'sources':self.sources,'core_sha256':self.program.sha256,
                       'artifact_sha256':self.receipt['artifact_sha256'],
                       'exports':sorted(self.signatures),'build_ns':self.build_ns})
    def observed_calls(self,cases,**kw):
        try:out=original_calls(self,cases,**kw)
        except BaseException as error:
            failures[type(error).__name__]+=1
            raise
        for case,result in zip(cases,out):returned[case['function']]+=1
        return out
    def observe_executable(executable,profile):
        receipt=json.loads((executable.parent/'build.json').read_text())
        observation={key:receipt[key] for key in (
            'application_sources','linked_core_sha256','executable',
            'compiler_sha256','cold_report_sha256','native_compile_receipt')}
        observation['executable_profile']=profile
        standalone_images.append(observation)
        return executable
    def observed_cli_build(*a,**kw):
        return observe_executable(original_cli_build(*a,**kw),'domain-lifecycle-time')
    def observed_json_cli_build(*a,**kw):
        executable=original_json_cli_build(*a,**kw)
        receipt=json.loads((executable.parent/'build.json').read_text())
        return observe_executable(executable,json_executable_profile(receipt))
    def observed_recovery_cli_build(*a,**kw):
        return observe_executable(original_recovery_cli_build(*a,**kw),'service-core-recovery')
    def observed_handle_cli_build(*a,**kw):
        executable=original_handle_cli_build(*a,**kw)
        receipt=json.loads((executable.parent/'build.json').read_text())
        observation={key:receipt[key] for key in (
            'application_sources','full_source_core_sha256','transformed_core_sha256',
            'full_source_graph','transformed_graph','mapping','modules','dependency_order',
            'producer','linker','native_link','executable','compiler_sha256',
            'cold_report_sha256','cold_source_manifest_sha256','transport','claims')}
        observation['executable_profile']='service-core-handle'
        standalone_images.append(observation)
        return executable
    def observed_journal_cli_build(*a,**kw):
        executable=original_journal_cli_build(*a,**kw)
        receipt=json.loads((executable.parent/'build.json').read_text())
        observation={key:receipt[key] for key in (
            'application_inputs','original_core_sha256','policy_core_sha256',
            'transport_core_sha256','original_functions_retained','policy_compile',
            'transport_compile','native_pack','authoring','policy_image_sha256',
            'transport_image_sha256','layout','executable','executable_sha256',
            'compiler_sha256','cold_report_sha256','claims')}
        observation['complete_cold_source_manifest_sha256']=hashlib.sha256(
            json.dumps(receipt['complete_cold_sources'],sort_keys=True,separators=(',',':')).encode()).hexdigest()
        observation['executable_profile']='journal-session'
        standalone_images.append(observation)
        return executable
    NativeModule.__init__=observed_init;NativeModule.call_many=observed_calls
    cli_builder.build_cli=observed_cli_build
    json_cli_builder.build_json_cli=observed_json_cli_build
    recovery_cli_builder.build_service_recovery_cli=observed_recovery_cli_build
    handle_cli_builder.build_service_handle_cli=observed_handle_cli_build
    journal_cli_builder.build=observed_journal_cli_build
    started=datetime.now(timezone.utc).isoformat();clock=time.monotonic()
    try:
        suite=unittest.defaultTestLoader.discover(str(REPOSITORY_ROOT/'hia/tests'),pattern=args.test_file or 'test_*.py')
        selected_ids=test_ids(suite)
        result=unittest.TextTestRunner(verbosity=2,resultclass=Results).run(suite)
    finally:
        NativeModule.__init__=original_init;NativeModule.call_many=original_calls
        cli_builder.build_cli=original_cli_build
        json_cli_builder.build_json_cli=original_json_cli_build
        recovery_cli_builder.build_service_recovery_cli=original_recovery_cli_build
        handle_cli_builder.build_service_handle_cli=original_handle_cli_build
        journal_cli_builder.build=original_journal_cli_build
    standalone_execution=[]
    targets={(REPOSITORY_ROOT/'hia/tests'/name).resolve() for name in (
        'test_service_handle_cli.py','test_durable_journal_cli.py','test_journal_transport.py',
        'test_journal_constructor.py','test_journal_create_new.py','test_journal_initialize_empty.py',
        'test_journal_load.py','test_journal_checkpoint.py','test_journal_restore_profile.py',
        'test_restore_transport.py','test_journal_staged_restore.py',
        'test_journal_staged_restore_policy.py','test_journal_finish_restore.py',
        'test_journal_finish_restore_policy.py')}
    for name in sorted({identity.rsplit('.',2)[0] for identity in selected_ids}):
        module=sys.modules.get(name)
        filename=getattr(module,'__file__',None)
        if filename is not None and Path(filename).resolve() in targets:
            observation=module.qualification_observation()
            observation['selected_test_ids']=[identity for identity in selected_ids
                                              if identity.rsplit('.',2)[0]==name]
            standalone_execution.append(observation)
    unchanged=before==_sources() and commit==_git('rev-parse','HEAD') and tree==_git('rev-parse','HEAD^{tree}')
    dirty=bool(dirty) or bool(_git('status','--porcelain'))
    passed=complete_success(result,selected_ids) and not dirty and unchanged and (bool(args.test_file) or sum(returned.values())>0)
    report={'schema':'heptabao.hia-qualification.v1','result':'PASS' if passed else 'FAIL',
        'source_commit':commit,'source_tree':tree,'source_dirty':bool(dirty),'source_files':before,
        'source_unchanged_during_run':unchanged,'hepta_commit':HEPTA_COMMIT,
        'python':sys.version,'platform':platform.platform(),'machine':platform.machine(),
        'started_utc':started,'finished_utc':datetime.now(timezone.utc).isoformat(),
        'elapsed_seconds':time.monotonic()-clock,'peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'tests_run':result.testsRun,
        'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),
        'expected_failures':len(result.expectedFailures),'unexpected_successes':len(result.unexpectedSuccesses),
        'test_observations':result.observations,'native_calls_returned':dict(sorted(returned.items())),
        'total_native_calls_returned':sum(returned.values()),'native_call_exceptions_including_negative_controls':dict(failures),
        'native_images':images,'standalone_images':standalone_images,
        'standalone_execution_observations':standalone_execution,
        'execution_mode':'isolated-module' if args.test_file else 'in-process',
        'test_file':args.test_file,'selected_test_ids':selected_ids,'complete_suite':not bool(args.test_file),
        'worker_parent_pid':args.parent_pid,'worker_parent_guard':args.parent_pid is not None,
        'production_entrypoint_migrated':False,'whole_rewrite_complete':False,
        'scope':'selected test module only' if args.test_file else 'implemented HIA kernels and execution infrastructure only'}
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'result':report['result'],'tests':result.testsRun,'native_calls_returned':sum(returned.values()),'report':str(args.output.resolve())}))
    return int(not passed)

if __name__=='__main__':raise SystemExit(main())
