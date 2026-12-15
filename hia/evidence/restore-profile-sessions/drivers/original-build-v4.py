from pathlib import Path
import json,hashlib,subprocess,os,sys,time
base=Path('/home/qq/heptabao-hia-3e83c36015e7-20261214');old=base/'restore-profile-original-v2';out=base/'restore-profile-original-v4'
out.mkdir(mode=0o700);tmp=out/'tmp';tmp.mkdir(mode=0o700)
fd=os.open(tmp/'probe',os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
try:
 os.posix_fallocate(fd,0,128<<20);os.fsync(fd);assert os.fstat(fd).st_blocks*512>=128<<20
finally:
 os.close(fd);(tmp/'probe').unlink()
for name,wanted in [('journal_rust_oracle.py','a2e20e6237b4812e8faddfe2a2b5fc173206a8e6'),('durable_journal_rust_oracle.rs','a3a9e16e3cd9ea8247b8044a31d8f57176d038f0')]:
 raw=(old/name).read_bytes();assert hashlib.sha1(('blob '+str(len(raw))+chr(0)).encode()+raw).hexdigest()==wanted
 (out/name).write_bytes(raw)
wire=(out/'durable_journal_rust_oracle.rs').read_text();start=wire.index('        if &header[..4] == b"HJQ1" && op == 8 {');end=wire.index('        let valid = ',start)
baseline=(wire[:start]+wire[end:]).replace('use heptabao_durable_service::RestoreProfile;'+chr(10),'',1)
assert hashlib.sha256(baseline.encode()).hexdigest()=='bc8186e57bd67dc74364e6c4f22a0e0cd37035c48cf709051c2afb5a0202e57b'
compiler=Path('/home/qq/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/rustc');assert hashlib.sha256(compiler.read_bytes()).hexdigest()=='3690cc576ede140504698405d5d8fa3826aaadbe71699c6c4ed0a565d6f493e2'
args=['/usr/bin/python3',str(out/'journal_rust_oracle.py'),'--repo',str(base/'journal-qualified-e947/HeptaBao'),'--rustc',str(compiler),'--registry-cache',str(base/'durable-journal-vendor-proof-v4/registry-archives'),'--label','restore-profile-v4']
environment={**os.environ,'TMPDIR':str(tmp),'CARGO_BUILD_JOBS':'1','RUST_TEST_THREADS':'1','PYTHONDONTWRITEBYTECODE':'1'}
receipt={'status':'RUNNING','argv':args,'TMPDIR':str(tmp),'temporary_storage_actual_reservation_bytes':128<<20,'CARGO_BUILD_JOBS':'1','RUST_TEST_THREADS':'1','fresh_original_reference_producer':True,'candidate_bound_full_CI_producer':False,'old_op1_through7_wire_retained_exact':True,'retained_failed_generation':str(old/'execution-receipt.json'),'retired_unknown_jobs':[{'job_id':'1a278a73fd6-10ced-1cadc','fence_sha256':'fb5942189345e308e6d16a1109ba5b8ee6ebc3db14fdab8de5e2c8609103c698'},{'job_id':'1a278ad9367-10ced-1cb3d','fence_sha256':'022c1a7d9a68166b1b71055fe8e223f7a4c11b2113d2f487b837bd0e3735d71b'}],'historical_unknown_execution_remains_unknown':True}
def save():(out/'execution-receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+chr(10))
save();print(json.dumps({'stage':'starting-private-TMPDIR-producer','output':str(out)}),flush=True)
start=time.monotonic()
with (out/'producer.log').open('xb') as log:result=subprocess.run(args,env=environment,cwd=out,stdout=log,stderr=subprocess.STDOUT,timeout=1200)
receipt.update(status='PASS' if result.returncode==0 else 'FAIL',returncode=result.returncode,elapsed_seconds=time.monotonic()-start)
if result.returncode==0:
 d=json.loads((out/'oracle-identity.json').read_text());assert d['original_backend_tests_passed']==3 and d['original_prefix_exact']
 receipt.update(executable=d['executable'],original_backend_tests_passed=3)
save();print(json.dumps(receipt),flush=True)
if result.returncode:print((out/'producer.log').read_text(errors='replace')[-12000:],flush=True)
raise SystemExit(result.returncode)

