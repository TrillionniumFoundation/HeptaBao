"""Run real HIA qualification and bind observations to exact source bytes."""
from __future__ import annotations
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import time
import unittest
from .native import NativeModule
from . import build_cli as cli_builder
from .toolchain import HEPTA_COMMIT, REPOSITORY_ROOT, verify_toolchain


def _git(*args):
    return subprocess.check_output(['git',*args],cwd=REPOSITORY_ROOT,text=True).strip()


def _sources():
    root=REPOSITORY_ROOT
    paths=[p for p in (root/'hia').rglob('*') if p.is_file() and p.suffix in {'.hepta','.py','.json'}]
    project=json.loads((root/'hia/project.json').read_text())
    for crate in {m['legacy_crate'] for m in project['modules'].values()}:
        paths.extend((root/'crates'/crate/'src').rglob('*.rs'))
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


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args(argv)
    verify_toolchain()
    before=_sources();commit=_git('rev-parse','HEAD');tree=_git('rev-parse','HEAD^{tree}')
    dirty=_git('status','--porcelain')
    returned=Counter();failures=Counter();images=[];standalone_images=[]
    original_init=NativeModule.__init__;original_calls=NativeModule.call_many
    original_cli_build=cli_builder.build_cli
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
    def observed_cli_build(*a,**kw):
        executable=original_cli_build(*a,**kw)
        receipt=json.loads((executable.parent/'build.json').read_text())
        standalone_images.append({key:receipt[key] for key in (
            'application_sources','linked_core_sha256','executable',
            'compiler_sha256','cold_report_sha256','native_compile_receipt')})
        return executable
    NativeModule.__init__=observed_init;NativeModule.call_many=observed_calls
    cli_builder.build_cli=observed_cli_build
    started=datetime.now(timezone.utc).isoformat();clock=time.monotonic()
    try:
        suite=unittest.defaultTestLoader.discover(str(REPOSITORY_ROOT/'hia/tests'),pattern='test_*.py')
        result=unittest.TextTestRunner(verbosity=2,resultclass=Results).run(suite)
    finally:
        NativeModule.__init__=original_init;NativeModule.call_many=original_calls
        cli_builder.build_cli=original_cli_build
    unchanged=before==_sources() and commit==_git('rev-parse','HEAD')
    passed=result.wasSuccessful() and not result.skipped and result.testsRun>0 and sum(returned.values())>0 and unchanged
    report={'schema':'heptabao.hia-qualification.v1','result':'PASS' if passed else 'FAIL',
        'source_commit':commit,'source_tree':tree,'source_dirty':bool(dirty),'source_files':before,
        'source_unchanged_during_run':unchanged,'hepta_commit':HEPTA_COMMIT,
        'python':sys.version,'platform':platform.platform(),'machine':platform.machine(),
        'started_utc':started,'finished_utc':datetime.now(timezone.utc).isoformat(),
        'elapsed_seconds':time.monotonic()-clock,'tests_run':result.testsRun,
        'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),
        'test_observations':result.observations,'native_calls_returned':dict(sorted(returned.items())),
        'total_native_calls_returned':sum(returned.values()),'native_call_exceptions_including_negative_controls':dict(failures),
        'native_images':images,'standalone_images':standalone_images,
        'production_entrypoint_migrated':False,'whole_rewrite_complete':False,
        'scope':'implemented HIA kernels and execution infrastructure only'}
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'result':report['result'],'tests':result.testsRun,'native_calls_returned':sum(returned.values()),'report':str(args.output.resolve())}))
    return int(not passed)

if __name__=='__main__':raise SystemExit(main())
