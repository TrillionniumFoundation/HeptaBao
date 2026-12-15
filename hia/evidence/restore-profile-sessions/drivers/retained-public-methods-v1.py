from pathlib import Path
from hashlib import sha256,sha1
import ast,json,os,stat,subprocess,sys,time
payload=json.load(sys.stdin)
base=Path('/home/qq/heptabao-hia-3e83c36015e7-20261214')
work=base/'restore-profile-retained-public-methods-v1';work.mkdir(mode=0o700)
def digest(p):return sha256(p.read_bytes()).hexdigest()
def identity(path):
 p=Path(path);before=p.lstat();assert stat.S_ISREG(before.st_mode)
 h=sha256();count=0
 with p.open('rb') as f:
  while block:=f.read(1<<20):h.update(block);count+=len(block)
 after=p.lstat()
 for key in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode','st_nlink'):
  assert getattr(before,key)==getattr(after,key),str(p)
 return {'path':str(p),'bytes':count,'sha256':h.hexdigest(),'dev':after.st_dev,'inode':after.st_ino,'mtime_ns':after.st_mtime_ns,'ctime_ns':after.st_ctime_ns,'mode':after.st_mode,'nlink':after.st_nlink}
for name,item in payload.items():
 raw=item['source'].encode();assert len(raw)==item['bytes'] and sha256(raw).hexdigest()==item['sha256']
 assert sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==item['git_blob']
 ast.parse(raw);(work/name).write_bytes(raw)
original=base/'restore-profile-original-v5-unbuffered';native=base/'restore-profile-transport-native-v2-recovery/build'
profile=base/'restore-profile-paired-native-v2-unbuffered/complete-paired16-v2/verification.json'
assert digest(profile)=='4d7fd1f73680e8a2212420d9b8bfbf7c69deaf0ffe9b8760e4d9a46b775b52a8'
qualified=json.loads(profile.read_bytes());assert qualified['status']=='PASS' and qualified['tests_run']==16
binding=qualified['binding'];before=binding['original_and_compiled_sources_plus_build_inputs_after']
assert binding['complete_original_source_and_build_input_custody_unchanged']
assert before==binding['original_and_compiled_sources_plus_build_inputs_before']
for name,wanted in before.items():assert identity(name)==wanted,name
assert digest(original/'oracle-identity.json')=='a045894da3f04fc655e8e6e7c2eab4ec6fda9c602958b3c263f08d2cee0f9639'
assert digest(original/'execution-receipt.json')=='b707c7f4c4e256fef98c5057d3e632123d6b683101838564d6c347320c92b017'
assert digest(native/'heptabao-journal')=='5e9dace6e57adf2102371fbb2d0e95b00da864fc96cd32a642d18b78b632ef8f'
assert digest(native/'build.json')=='67fcb337a67cca639359e1d276f59437314816b7bb3974f09b7e9345f4faa222'
producer=json.loads((original/'oracle-identity.json').read_bytes())
component={'schema':'heptabao.restore-profile.fresh-original-retained-components.v1',
 'executable':producer['executable'],'wire':producer['wire_adapter'],
 'rustc_verbose_version':producer['rustc_verbose_version'],'original_backend_sha256':producer['original_backend_sha256'],
 'original_source_file_count':len(producer['original_source_identities']),
 'original_source_unchanged':True,'dependency_identities_unchanged':True,
 'fresh_producer_identity':{'path':str(original/'oracle-identity.json'),'sha256':digest(original/'oracle-identity.json')},
 'strict_profile_verification':{'path':str(profile),'sha256':digest(profile)},
 'actual_retained_input_count':len(before),'actual_complete_inputs_rehashed_before_retained_modules':True,
 'candidate_bound_CI':False,'original_regressions_passed':producer['original_backend_tests_passed']}
component_path=work/'retained-component-identity.json'
component_path.write_text(json.dumps(component,sort_keys=True,indent=2)+'\n')
common=['--native',str(native/'heptabao-journal'),'--rust',str(original/'durable-journal-rust-oracle'),'--strace','/usr/bin/strace']
bound=['--native-build',str(native/'build.json'),'--native-build-sha256',digest(native/'build.json'),
 '--rust-identity',str(component_path),'--rust-identity-sha256',digest(component_path),
 '--rust-wire',str(original/'durable_journal_rust_oracle.rs'),
 '--rustc','/home/qq/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/rustc',
 '--repository',str(base/'journal-qualified-e947/HeptaBao'),'--fixtures',str(work/'verify_journal.py')]
report={'schema':'heptabao.restore-profile.unbuffered-shared-wire-retained-regressions.v1','status':'RUNNING',
 'maximum_oracle_workers':2,'module_deadline_seconds':180,'single_exchange_deadline_seconds':5,
 'native_elf_sha256':digest(native/'heptabao-journal'),'original_elf_sha256':digest(original/'durable-journal-rust-oracle'),
 'sources':{n:{k:d[k] for k in ('bytes','sha256','git_blob')} for n,d in payload.items()},
 'original_compilation_inputs_before':before,'modules':[],'candidate_bound_CI':False}
output=work/'verification.json'
def save():output.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
start=time.monotonic();save()
try:
 for label,name,count in [('journal','verify_journal.py',23),('initialize','verify_initialize_empty.py',17),('load','verify_load.py',17),('checkpoint','verify_checkpoint.py',25)]:
  args=['/usr/bin/python3',str(work/name),*common,'--output',str(work/(label+'-all'))]
  if label!='journal':args+=bound
  if label in ('load','checkpoint'):args+=['--initialize-fixtures',str(work/'verify_initialize_empty.py')]
  item={'module':label,'source':name,'expected_methods':count,'argv':args,'status':'RUNNING'}
  report['modules'].append(item);save();begin=time.monotonic()
  print(json.dumps({'stage':'start-retained-full-module','module':label,'methods':count}),flush=True)
  with (work/(label+'.log')).open('wb') as log:
   result=subprocess.run(args,stdout=log,stderr=subprocess.STDOUT,env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'},timeout=180)
  item.update(returncode=result.returncode,elapsed_seconds=time.monotonic()-begin)
  path=work/(label+'-all')/'verification.json'
  if path.is_file():
   data=json.loads(path.read_bytes());item.update(report={'path':str(path),'bytes':path.stat().st_size,'sha256':digest(path)},
    observed_status=data['status'],tests_run=data['tests_run'],failures=data.get('failures',[]),errors=data.get('errors',[]),skips=data.get('skips',[]),
    comparisons=data.get('paired_observation_count',data.get('complete_response_and_file_byte_comparisons')))
   item['status']='PASS' if result.returncode==0 and data['status']=='PASS' and data['tests_run']==count and not any(data.get(k) for k in ('failures','errors','skips')) else 'FAIL'
  else:item['status']='FAIL'
  save();print(json.dumps({k:item.get(k) for k in ('module','status','tests_run','comparisons','elapsed_seconds')}),flush=True)
 after={name:identity(name) for name in before};assert after==before
 report['original_compilation_inputs_after']=after;report['complete_original_source_and_build_input_custody_unchanged']=True
 for name,item in payload.items():assert digest(work/name)==item['sha256']
 assert digest(native/'heptabao-journal')==report['native_elf_sha256']
 assert digest(original/'durable-journal-rust-oracle')==report['original_elf_sha256']
 report['status']='PASS' if len(report['modules'])==4 and all(x['status']=='PASS' for x in report['modules']) else 'FAIL'
 report['tests_run']=sum(x.get('tests_run',0) for x in report['modules'])
except BaseException as error:report.update(status='FAIL',error=repr(error));raise
finally:
 report['elapsed_seconds']=time.monotonic()-start;save()
 print(json.dumps({k:report.get(k) for k in ('status','tests_run','error','elapsed_seconds')}),flush=True)
raise SystemExit(0 if report['status']=='PASS' else 1)

