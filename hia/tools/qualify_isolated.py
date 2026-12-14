"""Run every discovered test module in a fresh process and verify full coverage.

Per-module receipts and logs survive later interruption but are not implicitly
reused. A complete PASS requires every discovered test, unchanged source, zero
failures/errors/skips, and observed native execution across the full suite.
"""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import signal
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from .qualify import _git, _sources, test_ids
from .toolchain import HEPTA_COMMIT, REPOSITORY_ROOT, verify_toolchain


def validate_module(report, name, expected, sources, commit, tree, returncode):
    if (report.get('schema')!='heptabao.hia-qualification.v1' or
            report.get('execution_mode')!='isolated-module' or report.get('complete_suite') is not False or
            report.get('test_file')!=name or report.get('source_commit')!=commit or
            report.get('source_tree')!=tree or report.get('source_files')!=sources or
            report.get('source_unchanged_during_run') is not True or
            report.get('worker_parent_guard') is not True or report.get('worker_parent_pid')!=os.getpid() or
            report.get('hepta_commit')!=HEPTA_COMMIT or
            Counter(report.get('selected_test_ids',[]))!=Counter(expected)):
        raise ValueError('Module identity or complete discovered test set differs')
    for key in ('tests_run','failures','errors','skipped','expected_failures','unexpected_successes','total_native_calls_returned'):
        if type(report.get(key)) is not int or report[key]<0:
            raise ValueError('Invalid module observation count')
    calls=report.get('native_calls_returned')
    if not isinstance(calls,dict) or any(type(v) is not int or v<0 for v in calls.values()) or sum(calls.values())!=report['total_native_calls_returned']:
        raise ValueError('Native call counts differ')
    if report.get('result')=='PASS':
        observations=report.get('test_observations',[])
        if (returncode!=0 or report['tests_run']!=len(expected) or not expected or
                any(report[k] for k in ('failures','errors','skipped','expected_failures','unexpected_successes')) or
                any(row.get('status')!='pass' for row in observations) or
                Counter(row.get('test') for row in observations)!=Counter(expected)):
            raise ValueError('Module PASS lacks complete successful execution')
    elif report.get('result')!='FAIL':
        raise ValueError('Unknown module result')


def run_worker(command,log,env,timeout=180):
    """Keep the leader unreaped until its owned group is stopped on every path."""
    process=subprocess.Popen(command,cwd=REPOSITORY_ROOT,env=env,stdout=log,
                             stderr=subprocess.STDOUT,start_new_session=True)
    deadline=time.monotonic()+timeout
    try:
        while os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is None:
            if time.monotonic()>=deadline:raise subprocess.TimeoutExpired(command,timeout)
            time.sleep(0.02)
    finally:
        try:os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        process.wait(timeout=5)
    return process.returncode


def run(output):
    verify_toolchain()
    output=Path(output).resolve()
    if output.exists():raise FileExistsError('Qualification report already exists')
    folder=output.parent/(output.stem+'.modules')
    folder.mkdir(parents=True,mode=0o700,exist_ok=False)
    before=_sources();commit=_git('rev-parse','HEAD');tree=_git('rev-parse','HEAD^{tree}')
    dirty=bool(_git('status','--porcelain'));test_root=REPOSITORY_ROOT/'hia/tests'
    complete=test_ids(unittest.defaultTestLoader.discover(str(test_root),pattern='test_*.py'))
    modules={path.name:test_ids(unittest.defaultTestLoader.discover(str(test_root),pattern=path.name))
             for path in sorted(test_root.glob('test_*.py'))}
    if Counter(test for ids in modules.values() for test in ids)!=Counter(complete):
        raise ValueError('Isolated discovery differs from the full suite')
    started=datetime.now(timezone.utc).isoformat();clock=time.monotonic()
    returned=Counter();exceptions=Counter();observations=[];images=[];standalone=[];standalone_execution=[];runs=[]
    totals=Counter();all_passed=True
    for name,expected in modules.items():
        report_path=folder/(name+'.json');log_path=folder/(name+'.log')
        temporary_root=Path(tempfile.mkdtemp(prefix='heptabao-qualification-module-'))
        cache_root=temporary_root/'pycache';cache_root.mkdir(mode=0o700)
        row={'test_file':name,'expected_tests':len(expected),'report':str(report_path),'log':str(log_path),
             'temporary_directory':str(temporary_root)}
        print(json.dumps({'module':name,'state':'running','expected_tests':len(expected)}),flush=True)
        try:
            with log_path.open('xb') as log:
                returncode=run_worker([sys.executable,'-B','-X','pycache_prefix='+str(cache_root),
                                      '-m','hia.tools.qualify','--test-file',name,
                                      '--parent-pid',str(os.getpid()),'--output',str(report_path)],log,
                                     dict(os.environ,TMPDIR=str(temporary_root)))
            row['returncode']=returncode
            raw=report_path.read_bytes();child=json.loads(raw)
            validate_module(child,name,expected,before,commit,tree,returncode)
            row.update(result=child['result'],report_sha256=hashlib.sha256(raw).hexdigest(),
                       tests_run=child['tests_run'],elapsed_seconds=child['elapsed_seconds'],
                       peak_rss_kib=child['peak_rss_kib'])
            dirty=dirty or child['source_dirty']
            for key in ('tests_run','failures','errors','skipped','expected_failures','unexpected_successes'):totals[key]+=child[key]
            returned.update(child['native_calls_returned'])
            exceptions.update(child['native_call_exceptions_including_negative_controls'])
            observations.extend(child['test_observations']);images.extend(child['native_images'])
            standalone.extend(child['standalone_images'])
            standalone_execution.extend(child['standalone_execution_observations'])
            all_passed=all_passed and returncode==0 and child['result']=='PASS'
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as error:
            all_passed=False;totals['errors']+=1
            row.update(result='WORKER_ERROR',error=str(error))
            observations.append({'test':name,'status':'worker-error','reason':str(error)})
        finally:
            shutil.rmtree(temporary_root)
        row['temporary_directory_removed']=not temporary_root.exists()
        if log_path.exists():row['log_sha256']=hashlib.sha256(log_path.read_bytes()).hexdigest()
        runs.append(row)
        print(json.dumps({'module':name,'result':row['result'],'tests':row.get('tests_run',0)}),flush=True)
    unchanged=before==_sources() and commit==_git('rev-parse','HEAD') and tree==_git('rev-parse','HEAD^{tree}')
    dirty=dirty or bool(_git('status','--porcelain'))
    verify_toolchain()
    passed=(all_passed and unchanged and not dirty and bool(complete) and totals['tests_run']==len(complete) and
            not any(totals[k] for k in ('failures','errors','skipped','expected_failures','unexpected_successes')) and sum(returned.values())>0)
    report={'schema':'heptabao.hia-qualification.v1','result':'PASS' if passed else 'FAIL',
            'execution_mode':'isolated-modules','complete_suite':True,'selected_test_ids':complete,
            'source_commit':commit,'source_tree':tree,'source_dirty':dirty,'source_files':before,
            'source_unchanged_during_run':unchanged,'hepta_commit':HEPTA_COMMIT,
            'python':sys.version,'platform':platform.platform(),'machine':platform.machine(),
            'started_utc':started,'finished_utc':datetime.now(timezone.utc).isoformat(),
            'elapsed_seconds':time.monotonic()-clock,'peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            **{k:totals[k] for k in ('tests_run','failures','errors','skipped','expected_failures','unexpected_successes')},
            'test_observations':observations,'native_calls_returned':dict(sorted(returned.items())),
            'total_native_calls_returned':sum(returned.values()),
            'native_call_exceptions_including_negative_controls':dict(exceptions),
            'native_images':images,'standalone_images':standalone,'module_runs':runs,
            'standalone_execution_observations':standalone_execution,
            'production_entrypoint_migrated':False,'whole_rewrite_complete':False,
            'scope':'complete discovered suite for implemented HIA kernels and infrastructure only'}
    temporary=output.with_name(output.name+'.partial')
    with temporary.open('x') as stream:stream.write(json.dumps(report,sort_keys=True,indent=2)+'\n')
    temporary.rename(output)
    print(json.dumps({'result':report['result'],'tests':report['tests_run'],
                      'native_calls_returned':sum(returned.values()),'report':str(output)}),flush=True)
    return int(not passed)
