from pathlib import Path
import ast,hashlib,json,os,subprocess,sys,time
payload=json.load(sys.stdin)
base=Path('/home/qq/heptabao-hia-3e83c36015e7-20261214')
work=base/'restore-profile-paired-native-v2-unbuffered'
work.mkdir(mode=0o700)
for name,item in payload.items():
 raw=item['source'].encode();assert len(raw)==item['bytes'];assert hashlib.sha256(raw).hexdigest()==item['sha256']
 assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==item['git_blob']
 ast.parse(raw);(work/name).write_bytes(raw)
original=base/'restore-profile-original-v5-unbuffered'
native=base/'restore-profile-transport-native-v2-recovery/build'
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
assert digest(native/'heptabao-journal')=='5e9dace6e57adf2102371fbb2d0e95b00da864fc96cd32a642d18b78b632ef8f'
assert digest(native/'build.json')=='67fcb337a67cca639359e1d276f59437314816b7bb3974f09b7e9345f4faa222'
assert digest(original/'durable-journal-rust-oracle')=='0b27a7d45e3bfa68ffe505b45d8f2f4795ad4ee25db68a2c96e4a8b36f98e2dd'
assert digest(original/'durable_journal_rust_oracle.rs')=='7c15b0e8c75ea6e35d4783c1673ed7c1b646fbc9dc9aaae66edf40b9bebc4e0c'
assert json.loads((original/'execution-receipt.json').read_bytes())['status']=='PASS'
argv=['/usr/bin/python3',str(work/'verify_restore_profile.py'),
 '--rust',str(original/'durable-journal-rust-oracle'),
 '--rust-identity',str(original/'oracle-identity.json'),'--rust-identity-sha256',digest(original/'oracle-identity.json'),
 '--rust-execution',str(original/'execution-receipt.json'),'--rust-execution-sha256',digest(original/'execution-receipt.json'),
 '--rust-wire',str(original/'durable_journal_rust_oracle.rs'),
 '--rustc','/home/qq/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/rustc',
 '--repository',str(base/'journal-qualified-e947/HeptaBao'),
 '--fixtures',str(work/'verify_journal.py'),'--initialize-fixtures',str(work/'verify_initialize_empty.py'),
 '--checkpoint-fixtures',str(work/'verify_checkpoint.py'),
 '--native',str(native/'heptabao-journal'),'--native-build',str(native/'build.json'),'--native-build-sha256',digest(native/'build.json'),
 '--output',str(work/'complete-paired16-v2'),'--strace','/usr/bin/strace']
receipt={'status':'RUNNING','argv':argv,'native_is_recovered_same_compiled_image':True,
 'fixture_sources':{k:{x:v[x] for x in ('bytes','sha256','git_blob')} for k,v in payload.items()},
 'single_whole_exchange_deadline_seconds':5,'module_timeout_seconds':180,'maximum_oracle_workers':2,
 'candidate_bound_CI':False,'fresh_original_reference_compile':True,
 'unbuffered_adapter_only_correction':True,'strict_terminal_output_prefix_comparison':True,
 'retained_failed_v1':str(base/'restore-profile-paired-native-v1/execution-receipt.json')}
rp=work/'execution-receipt.json';rp.write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
print(json.dumps({'stage':'starting-full-paired-profile-matrix','work':str(work)}),flush=True)
begin=time.monotonic()
try:
 with (work/'run.log').open('wb') as log:
  result=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'},timeout=180)
 receipt.update(returncode=result.returncode,status='PASS' if result.returncode==0 else 'FAIL',elapsed_seconds=time.monotonic()-begin)
except BaseException as error:
 receipt.update(status='FAIL',error=repr(error),elapsed_seconds=time.monotonic()-begin);raise
finally:
 report=work/'complete-paired16-v2/verification.json'
 if report.exists():
  data=json.loads(report.read_bytes());receipt['verification']={'path':str(report),'bytes':report.stat().st_size,'sha256':digest(report)}
  receipt['summary']={k:data.get(k) for k in ('status','tests_run','paired_observation_count','method_fence_check_count','error','errors','failures','skips')}
 rp.write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
 print(json.dumps(receipt,sort_keys=True),flush=True)
raise SystemExit(result.returncode)

