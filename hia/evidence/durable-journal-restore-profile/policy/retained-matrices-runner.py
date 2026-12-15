from pathlib import Path
from hashlib import sha256
import gzip,json,os,signal,subprocess,sys,time
root=Path('/home/qq/heptabao-hia-3e83c36015e7-20261214/restore-profile-policy-integration-v1')
repo=root/'HeptaBao';journal=repo/'hia/journal'
toolchain='/home/qq/heptabao-hia-3e83c36015e7-20261214/typed-feature-qualified/Hepta'
build='/home/qq/heptabao-hia-3e83c36015e7-20261214/restore-profile-transport-native-v2-recovery/build'
steps=[('legacy_policy','verify_policy.py',None),('checkpoint','verify_checkpoint_policy.py','baseline-load-policy.hepta'),('load','verify_load_policy.py','baseline-initialize-policy.hepta'),('initialize','verify_initialize_policy.py','baseline-create-new-policy.hepta'),('create','verify_create_policy.py',None)]
results={};pins={p:p.read_bytes() for p in repo.rglob('*') if p.is_file()}
summary_path=root/'retained-matrices-process-v1.json';assert not summary_path.exists()
for label,fixture,baseline in steps:
 report=root/(label+'-native-v1'+('.json' if label in ('legacy_policy','create') else '.json.gz'));assert not report.exists()
 command=['/usr/bin/python3','-B',str(journal/fixture),'--repository',str(repo),'--toolchain',toolchain,'--source',str(journal/'durable_journal_policy.hepta'),'--output',str(report)]
 if label=='legacy_policy':command+=['--build',build]
 else:command+=['--native-build',build]
 if baseline:command+=['--baseline',str(journal/baseline),'--generator',str(journal/'generate_durable_journal.py'),'--reference-fixture',str(journal/'verify_create_policy.py')]
 if label=='create':command+=['--rustc','/home/qq/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/rustc','--original-library-sources','/home/qq/heptabao-hia-3e83c36015e7-20261214/load-policy-integration-v1/HeptaBao/hia/journal/original-library-sources']
 row={'command':command};results[label]=row;started=time.monotonic();process=None;log=root/(label+'-native-v1.log')
 try:
  with log.open('xb') as stream:
   process=subprocess.Popen(command,cwd=repo,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'),stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
   deadline=time.monotonic()+180
   while os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is None:
    if time.monotonic()>=deadline:raise subprocess.TimeoutExpired(command,180)
    time.sleep(0.02)
 except BaseException as error:row['error']=repr(error)
 finally:
  if process is not None:
   try:os.killpg(process.pid,signal.SIGKILL)
   except ProcessLookupError:pass
   row['returncode']=process.wait(timeout=5)
  row['elapsed_seconds']=time.monotonic()-started;raw=log.read_bytes()
  row['log']={'path':str(log),'bytes':len(raw),'sha256':sha256(raw).hexdigest(),'text':raw.decode(errors='replace')}
  if report.exists():
   raw=report.read_bytes();d=json.loads(gzip.decompress(raw) if report.suffix=='.gz' else raw)
   row['report']={'path':str(report),'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
   keys=('status','case_count','candidate_step_calls','direct_helper_calls','native_comparison_count','baseline_core_calls','scenario_count','injected_observation_count','original_path_helper_call_count','original_vector_case_count','elapsed_seconds','error','complete_core_sha256','function_count')
   row['summary']={k:d[k] for k in keys if k in d}
  row['sources_unchanged']=all(p.read_bytes()==raw for p,raw in pins.items());assert row['sources_unchanged']
  summary={'schema':'heptabao.restore-profile-retained-policy-matrices.v1','status':'PASS' if len(results)==5 and all(r.get('returncode')==0 and r.get('summary',{}).get('status')=='PASS' for r in results.values()) else 'INCOMPLETE_OR_FAILED','module_runtime_seconds':180,'worker_reap_seconds':5,'results':results}
  summary_path.write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
  print(json.dumps({'matrix':label,**row.get('summary',{}),'returncode':row.get('returncode')}),flush=True)
  if row.get('returncode')!=0:sys.exit(1)
print(json.dumps({'status':'PASS','results':len(results),'report':str(summary_path)}),flush=True)

