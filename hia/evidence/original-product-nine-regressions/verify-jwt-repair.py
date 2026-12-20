import pathlib,json,hashlib,subprocess,difflib
data=json.load(__import__('sys').stdin)
base=pathlib.Path('/home/qq/heptabao-hia-3e83c36015e7-20261214/rust-ci9-jwt-repair-v1')
out=base/'final-v2';out.mkdir(mode=0o700)
rows=[]
for f in data['files']:
 old=f['old_text'].encode();new=f['new_text'].encode()
 assert hashlib.sha1(b'blob '+str(len(old)).encode()+b'\0'+old).hexdigest()==f['base_blob']
 q=out/f['name'];q.write_bytes(new)
 if f['name'].endswith('_tests.rs'):
  assert old[old.index(b'#[test]'):]==new[new.index(b'#[test]'):]
 rows.append({'path':f['repository_path'],'base_blob':f['base_blob'],'before_sha256':hashlib.sha256(old).hexdigest(),'after_sha256':hashlib.sha256(new).hexdigest(),'after_bytes':len(new)})
rustfmt='/home/qq/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/rustfmt'
argv=[rustfmt,'--edition','2024','--check']+[str(out/f['name']) for f in data['files']]
run=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
(out/'rustfmt.stdout').write_bytes(run.stdout);(out/'rustfmt.stderr').write_bytes(run.stderr)
assert run.returncode==0,(run.returncode,run.stdout.decode(),run.stderr.decode())
for f in data['files']: assert (out/f['name']).read_text()==f['new_text']
patch=''.join(''.join(difflib.unified_diff(f['old_text'].splitlines(keepends=True),f['new_text'].splitlines(keepends=True),fromfile='a/'+f['repository_path'],tofile='b/'+f['repository_path'])) for f in data['files'])
(out/'repair.patch').write_text(patch)
receipt={'schema':'heptabao.ci9.jwt-repair.preflight.v2','status':'SOURCE_PREFLIGHT_PASS_ONLY','base_commit':data['base_commit'],'files':rows,'rustfmt_argv':argv,'rustfmt_exit':run.returncode,'rustfmt_stdout_bytes':len(run.stdout),'rustfmt_stderr_bytes':len(run.stderr),'patch_bytes':len(patch.encode()),'patch_sha256':hashlib.sha256(patch.encode()).hexdigest(),'all_original_test_bodies_byte_identical':True,'existing_historical_role_helper_unchanged':True,'production_state_schema_gates_changed':False,'production_public_origin_validation_strengthened':True,'server_compilation_executed':False,'server_tests_executed':False,'v1_preflight_metadata_note':'production_format_gate_changed in v1 referred to State schema gates; v2 uses explicit labels and records public-origin validation strengthening.'}
(out/'preflight.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
print(json.dumps(receipt,sort_keys=True,indent=2))
