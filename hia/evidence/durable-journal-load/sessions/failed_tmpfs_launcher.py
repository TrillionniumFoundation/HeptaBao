from pathlib import Path
from hashlib import sha256
import json,os,shutil,subprocess,sys,time
BASE=Path('/home/qq/heptabao-hia-3e83c36015e7-20261214')
OUTPUT=Path('/tmp/heptabao-load-real-complete17-3e83c36015e7-v1')
DURABLE=BASE/'load-session-paired-complete17-v1'
COMMAND=["/usr/bin/python3","/home/qq/heptabao-hia-3e83c36015e7-20261214/load-session-fixture-dev-v3/verify_load.py","--rust","/home/qq/heptabao-hia-3e83c36015e7-20261214/load-wire-component-v1/result/durable-journal-load-rust-oracle","--rust-identity","/home/qq/heptabao-hia-3e83c36015e7-20261214/load-wire-component-v1/result/component-receipt.json","--rust-identity-sha256","a40b3fc9e20bdae1ec9a8513082ce31cc2674b56001f16cb98126ddd5e2117b9","--rust-wire","/home/qq/heptabao-hia-3e83c36015e7-20261214/load-wire-component-v1/result/journal_load_wire_oracle.rs","--rustc","/home/qq/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/rustc","--repository","/home/qq/heptabao-hia-3e83c36015e7-20261214/journal-qualified-e947/HeptaBao","--fixtures","/home/qq/heptabao-hia-3e83c36015e7-20261214/journal-create-new-sessions-v2/verify_journal.py","--initialize-fixtures","/home/qq/heptabao-hia-3e83c36015e7-20261214/initialize-session-fixture-dev-v1/verify_initialize_empty.py","--output","/tmp/heptabao-load-real-complete17-3e83c36015e7-v1","--native","/home/qq/heptabao-hia-3e83c36015e7-20261214/toolchain-load-transport-v1/native-build-generation2/heptabao-journal","--native-build","/home/qq/heptabao-hia-3e83c36015e7-20261214/toolchain-load-transport-v1/native-build-generation2/build.json","--native-build-sha256","be549d4a77da7859e50a2813802d05473486ee61c662f39deac8d9596dca6e35"]
def identity(path):
    raw=Path(path).read_bytes();return {'path':str(path),'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
assert not OUTPUT.exists() and not DURABLE.exists()
fixture=identity(COMMAND[1])
assert fixture['sha256']=='e365bb1fd9cbe00b1b75ca779d4be634402174fe84a5655102545c2b156e7c1e'
space=shutil.disk_usage(OUTPUT.parent);assert space.free>=436207616
mounts=[]
for line in Path('/proc/self/mountinfo').read_text().splitlines():
    fields=line.split()
    if fields[4] in ('/','/home','/home/qq','/tmp'):
        separator=fields.index('-')
        mounts.append({'mountpoint':fields[4],'device':fields[2],'filesystem':fields[separator+1],
            'mount_options':fields[5]})
context={'schema':'heptabao.journal.load.paired-execution-context.v1',
 'fixture':fixture,'command':COMMAND,'output':str(OUTPUT),'durable_copy':str(DURABLE),
 'filesystem_device':OUTPUT.parent.stat().st_dev,'filesystem_mounts':mounts,
 'free_bytes_before':space.free,'required_complete_maximum_fixture_bytes':436207616,
 'actual_regular_file_reads_and_full_byte_comparisons':True,
 'power_loss_or_persistent_media_durability_claimed':False,
 'runtime_limits_unchanged':True,'timeout_seconds_per_exchange':5.0,
 'parent_environment':{'PYTHONDONTWRITEBYTECODE':'1','LC_ALL':'C','PATH':'/usr/bin:/bin'}}
print(json.dumps({'stage':'START','filesystem_context':context}),flush=True)
started=time.monotonic();result=subprocess.run(COMMAND,env=context['parent_environment'],timeout=180)
context.update(returncode=result.returncode,elapsed_seconds=time.monotonic()-started)
with (OUTPUT/'execution-context.json').open('x') as stream:json.dump(context,stream,sort_keys=True,indent=2);stream.write('\n')
source_files=sorted(path for path in OUTPUT.rglob('*') if path.is_file())
assert all(not path.is_symlink() for path in OUTPUT.rglob('*'))
required=sum(path.stat().st_size for path in source_files)+(1<<20)
assert shutil.disk_usage(BASE).free>=required,('Insufficient space to persist evidence',required)
shutil.copytree(OUTPUT,DURABLE)
copies=[]
for path in source_files:
    relative=path.relative_to(OUTPUT);copied=DURABLE/relative
    a,b=identity(path),identity(copied);assert a['bytes']==b['bytes'] and a['sha256']==b['sha256']
    copies.append({'relative_path':str(relative),'bytes':a['bytes'],'sha256':a['sha256']})
receipt={'schema':'heptabao.journal.load.paired-evidence-copy.v1','status':'PERSISTED',
 'test_returncode':result.returncode,'source':str(OUTPUT),'destination':str(DURABLE),
 'member_count':len(copies),'member_byte_sum':sum(row['bytes'] for row in copies),
 'all_member_bytes_readback_equal':True,'members':copies,'launcher':identity(__file__)}
with (DURABLE/'durable-copy-receipt.json').open('x') as stream:json.dump(receipt,stream,sort_keys=True,indent=2);stream.write('\n')
print(json.dumps({'stage':'PERSISTED','test_returncode':result.returncode,'members':len(copies),
 'member_bytes':receipt['member_byte_sum'],'report':identity(DURABLE/'verification.json'),
 'copy_receipt':identity(DURABLE/'durable-copy-receipt.json')}),flush=True)
raise SystemExit(result.returncode)
