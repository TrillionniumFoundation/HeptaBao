from pathlib import Path
from hashlib import sha256
import json,os,shutil,stat,subprocess,tarfile,tempfile,time
BASE=Path('/home/qian-qi/heptabao-load-3e83c36015e7-v1')
ARCHIVE=BASE/'load-inputs.tar.xz'
INPUTS=BASE/'inputs'
OUTPUT=BASE/'session-complete17-v1'
RUSTC=Path('/home/qian-qi/heptabao-initialize-3e83c36015e7/rust198-component-v2/installed/bin/rustc')
def identity(path):
 raw=Path(path).read_bytes();return {'path':str(path),'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
assert identity(ARCHIVE)['sha256']=='5a270ce96510373306d693850657e8619ec5c6273cf594e49281fcee774c59d5'
assert not INPUTS.exists() and not OUTPUT.exists()
with tarfile.open(ARCHIVE,'r:xz') as tar:
 members=tar.getmembers();names=[member.name for member in members];assert len(names)==len(set(names))
 manifest_raw=tar.extractfile('input-manifest.json').read()
 assert sha256(manifest_raw).hexdigest()=='9e8262f4930f5c3a875e223aec5685433d66b2a18e05eb1bac2bd7e6d64f3083'
 manifest=json.loads(manifest_raw);assert set(names)==set(manifest['entries'])|{'input-manifest.json'}
 INPUTS.mkdir(mode=0o700);copied={}
 for member in members:
  name=member.name;relative=Path(name);assert member.isfile() and not relative.is_absolute() and '..' not in relative.parts
  raw=tar.extractfile(member).read();row=manifest['entries'].get(name)
  if row:assert len(raw)==row['bytes'] and sha256(raw).hexdigest()==row['sha256'],name
  else:assert raw==manifest_raw
  path=INPUTS/relative;path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
  with path.open('xb') as stream:stream.write(raw)
  path.chmod(0o700 if row and row['executable'] else 0o600)
  actual=identity(path);assert actual['bytes']==len(raw) and actual['sha256']==sha256(raw).hexdigest()
  copied[name]=actual
receipt=json.loads((INPUTS/'original/component-receipt.json').read_bytes())
assert identity(RUSTC)['sha256']=='3690cc576ede140504698405d5d8fa3826aaadbe71699c6c4ed0a565d6f493e2'
verbose=subprocess.check_output([str(RUSTC),'-vV'],text=True,timeout=5)
assert verbose==receipt['rustc_verbose_version']
required=436207616;free=shutil.disk_usage(BASE).free;assert free>=required
with tempfile.TemporaryFile(prefix='owned-capacity-probe-',dir=BASE) as probe:
 os.posix_fallocate(probe.fileno(),0,required)
 allocated=os.fstat(probe.fileno()).st_blocks*512
 assert allocated>=required,(allocated,required)
mounts=[]
for line in Path('/proc/self/mountinfo').read_text().splitlines():
 fields=line.split()
 if fields[4] in ('/','/home','/home/qian-qi'):
  separator=fields.index('-');mounts.append({'mountpoint':fields[4],'filesystem':fields[separator+1],'device':fields[2]})
command=['/usr/bin/python3',str(INPUTS/'fixtures/verify_load.py'),
 '--rust',str(INPUTS/'original/durable-journal-load-rust-oracle'),
 '--rust-identity',str(INPUTS/'original/component-receipt.json'),
 '--rust-identity-sha256','a40b3fc9e20bdae1ec9a8513082ce31cc2674b56001f16cb98126ddd5e2117b9',
 '--rust-wire',str(INPUTS/'original/journal_load_wire_oracle.rs'),'--rustc',str(RUSTC),
 '--repository',str(INPUTS/'repository'),'--fixtures',str(INPUTS/'fixtures/verify_journal.py'),
 '--initialize-fixtures',str(INPUTS/'fixtures/verify_initialize_empty.py'),
 '--native',str(INPUTS/'native/heptabao-journal'),'--native-build',str(INPUTS/'native/build.json'),
 '--native-build-sha256','be549d4a77da7859e50a2813802d05473486ee61c662f39deac8d9596dca6e35',
 '--output',str(OUTPUT)]
context={'schema':'heptabao.journal.load.desktop-execution-context.v1','archive':identity(ARCHIVE),
 'whole_transfer_and_every_member_verified':True,'members':copied,'compiler':identity(RUSTC),
 'compiler_verbose_version':verbose,'free_bytes_before':free,'physical_capacity_reserved_and_released':allocated,
 'required_capacity_bytes':required,'filesystem_mounts':mounts,'filesystem_device':BASE.stat().st_dev,
 'environment':{'PATH':'/usr/bin:/bin','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'},'command':command,
 'unchanged_exchange_deadline_seconds':5.0,'unchanged_artifact_limit_bytes':67108864,
 'full_original_source_closure_reused_from_ai395':True,'fresh_candidate_full_rust_producer_claimed':False,
 'launcher':identity(__file__)}
with (BASE/'execution-context-before.json').open('x') as stream:json.dump(context,stream,sort_keys=True,indent=2);stream.write('\n')
print(json.dumps({'stage':'INPUTS_VERIFIED_AND_CAPACITY_RESERVED','members':len(copied),'free_bytes':free,
 'capacity_probe_bytes':allocated,'native':identity(INPUTS/'native/heptabao-journal'),
 'original':identity(INPUTS/'original/durable-journal-load-rust-oracle')}),flush=True)
started=time.monotonic();result=subprocess.run(command,env=context['environment'],timeout=180)
context.update(returncode=result.returncode,elapsed_seconds=time.monotonic()-started,
 report=identity(OUTPUT/'verification.json'))
for name,row in copied.items():
 actual=identity(row['path']);assert actual==row,name
assert subprocess.check_output([str(RUSTC),'-vV'],text=True,timeout=5)==verbose
with (BASE/'execution-context-after.json').open('x') as stream:json.dump(context,stream,sort_keys=True,indent=2);stream.write('\n')
print(json.dumps({'stage':'COMPLETE','returncode':result.returncode,'elapsed_seconds':context['elapsed_seconds'],
 'report':context['report'],'context':identity(BASE/'execution-context-after.json'),
 'all_input_bytes_and_compiler_version_rechecked':True}),flush=True)
raise SystemExit(result.returncode)
