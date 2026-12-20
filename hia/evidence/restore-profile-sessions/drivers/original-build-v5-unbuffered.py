from pathlib import Path
import json,hashlib,subprocess,os,sys,time
item=json.load(sys.stdin)
base=Path('/home/qq/heptabao-hia-3e83c36015e7-20261214');old=base/'restore-profile-original-v4';out=base/'restore-profile-original-v5-unbuffered'
out.mkdir(mode=0o700);tmp=out/'tmp';tmp.mkdir(mode=0o700)
fd=os.open(tmp/'probe',os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
try:
 os.posix_fallocate(fd,0,128<<20);os.fsync(fd);assert os.fstat(fd).st_blocks*512>=128<<20
finally:os.close(fd);(tmp/'probe').unlink()
producer=(old/'journal_rust_oracle.py').read_bytes()
assert hashlib.sha1(b'blob '+str(len(producer)).encode()+b'\0'+producer).hexdigest()=='a2e20e6237b4812e8faddfe2a2b5fc173206a8e6'
(out/'journal_rust_oracle.py').write_bytes(producer)
wire=item['source'].encode();assert len(wire)==item['bytes'] and hashlib.sha256(wire).hexdigest()==item['sha256']
assert hashlib.sha1(b'blob '+str(len(wire)).encode()+b'\0'+wire).hexdigest()==item['git_blob']
(out/'durable_journal_rust_oracle.rs').write_bytes(wire)
previous=(old/'durable_journal_rust_oracle.rs').read_text();assert hashlib.sha256(previous.encode()).hexdigest()=='e97f2c9f5f8eb319225b51c0f38865d6def914a7ac2a712427280e8a789bc67a'
current=wire.decode()
assert previous[previous.index('    let opened = '):]==current[current.index('    let opened = '):]
assert 'io::stdout()' not in current and 'std::fs::File::from_raw_fd(1)' in current
compiler=Path('/home/qq/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/rustc')
assert hashlib.sha256(compiler.read_bytes()).hexdigest()=='3690cc576ede140504698405d5d8fa3826aaadbe71699c6c4ed0a565d6f493e2'
argv=['/usr/bin/python3',str(out/'journal_rust_oracle.py'),'--repo',str(base/'journal-qualified-e947/HeptaBao'),'--rustc',str(compiler),'--registry-cache',str(base/'durable-journal-vendor-proof-v4/registry-archives'),'--label','restore-profile-v5-unbuffered']
env={**os.environ,'TMPDIR':str(tmp),'CARGO_BUILD_JOBS':'1','RUST_TEST_THREADS':'1','PYTHONDONTWRITEBYTECODE':'1'}
receipt={'status':'RUNNING','argv':argv,'TMPDIR':str(tmp),'temporary_storage_actual_reservation_bytes':128<<20,'CARGO_BUILD_JOBS':'1','RUST_TEST_THREADS':'1',
 'fresh_original_reference_producer':True,'candidate_bound_full_CI_producer':False,
 'all_original_method_calls_and_session_control_after_open_byte_identical_to_v4':True,
 'wire_adapter_only_correction':'own unbuffered inherited stdout File; assemble one 16-byte header; no global stdout cleanup retry',
 'backend_source_modification':False,'wire_adapter':{k:item[k] for k in ('bytes','sha256','git_blob')},
 'retained_failed_profile_fixture':str(base/'restore-profile-paired-native-v1/execution-receipt.json'),
 'retained_failed_tmp_quota_build':str(base/'restore-profile-original-v2/execution-receipt.json')}
def save():(out/'execution-receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
save();print(json.dumps({'stage':'starting-fresh-unbuffered-reference-build','output':str(out)}),flush=True)
start=time.monotonic()
try:
 with (out/'producer.log').open('xb') as log:result=subprocess.run(argv,env=env,cwd=out,stdout=log,stderr=subprocess.STDOUT,timeout=1200)
 receipt.update(status='PASS' if result.returncode==0 else 'FAIL',returncode=result.returncode,elapsed_seconds=time.monotonic()-start)
 if result.returncode==0:
  data=json.loads((out/'oracle-identity.json').read_bytes());assert data['original_backend_tests_passed']==3 and data['original_prefix_exact']
  receipt.update(executable=data['executable'],original_backend_tests_passed=3)
except BaseException as error:
 receipt.update(status='FAIL',error=repr(error),elapsed_seconds=time.monotonic()-start);raise
finally:save();print(json.dumps(receipt,sort_keys=True),flush=True)
if result.returncode:print((out/'producer.log').read_text(errors='replace')[-12000:],flush=True)
raise SystemExit(result.returncode)

