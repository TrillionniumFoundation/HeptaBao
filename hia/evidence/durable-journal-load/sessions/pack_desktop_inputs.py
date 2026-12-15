from pathlib import Path
from hashlib import sha256
import io,json,lzma,shutil,stat,tarfile,time
BASE=Path('/home/qq/heptabao-hia-3e83c36015e7-20261214')
OUT=BASE/'load-desktop-transfer-v1'
def identity(path):
 raw=Path(path).read_bytes();return {'path':str(path),'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
sources={
 'original/durable-journal-load-rust-oracle':BASE/'load-wire-component-v1/result/durable-journal-load-rust-oracle',
 'original/component-receipt.json':BASE/'load-wire-component-v1/result/component-receipt.json',
 'original/journal_load_wire_oracle.rs':BASE/'load-wire-component-v1/result/journal_load_wire_oracle.rs',
 'original/build_load_wire.py':BASE/'load-wire-component-v1/build_load_wire.py',
 'native/heptabao-journal':BASE/'toolchain-load-transport-v1/native-build-generation2/heptabao-journal',
 'native/build.json':BASE/'toolchain-load-transport-v1/native-build-generation2/build.json',
 'fixtures/verify_load.py':BASE/'load-session-fixture-dev-v3/verify_load.py',
 'fixtures/verify_journal.py':BASE/'journal-create-new-sessions-v2/verify_journal.py',
 'fixtures/verify_initialize_empty.py':BASE/'initialize-session-fixture-dev-v1/verify_initialize_empty.py',
 'origin-evidence/original-v3-verification.json':BASE/'load-session-original-complete17-v3/verification.json',
 'origin-evidence/failed-tmpfs-launcher.py':BASE/'load-session-fixture-dev-v3/run_paired_persist.py'}
for relative in ('crates/heptabao-durable-service/src/backend.rs','crates/heptabao-filesystem-guard/src/lib.rs','crates/heptabao-filesystem-guard/src/relative.rs'):
 sources['repository/'+relative]=BASE/'journal-qualified-e947/HeptaBao'/relative
wanted={
 'original/durable-journal-load-rust-oracle':'9c19d0b73565baba26bbc63a0041bd723bedddd125e5b24d57dd8e97d48ba3fb',
 'original/component-receipt.json':'a40b3fc9e20bdae1ec9a8513082ce31cc2674b56001f16cb98126ddd5e2117b9',
 'native/heptabao-journal':'9e6a92c2986b63eea5952512fe76aef4355fe73433d94c2ca06e82781507783e',
 'native/build.json':'be549d4a77da7859e50a2813802d05473486ee61c662f39deac8d9596dca6e35',
 'fixtures/verify_load.py':'e365bb1fd9cbe00b1b75ca779d4be634402174fe84a5655102545c2b156e7c1e'}
failed=Path('/tmp/heptabao-load-real-complete17-3e83c36015e7-v1')
if failed.exists():
 for path in sorted(failed.rglob('*')):
  if path.is_file() and not path.is_symlink():
   sources['origin-evidence/failed-tmpfs-output/'+str(path.relative_to(failed))]=path
jobdir=Path('/home/qq/.local/state/hepta-runtime-mac-worker/jobs/1a2770d8c02-10ced-1ba50')
if jobdir.exists():
 for path in sorted(jobdir.rglob('*')):
  if path.is_file() and not path.is_symlink() and ('stdout' in path.name or 'stderr' in path.name):
   sources['origin-evidence/failed-tmpfs-job-logs/'+str(path.relative_to(jobdir))]=path
OUT.mkdir(mode=0o700)
entries={};contents={}
for name,path in sources.items():
 assert path.is_file() and not path.is_symlink(),str(path)
 raw=path.read_bytes();digest=sha256(raw).hexdigest()
 if name in wanted:assert digest==wanted[name],name
 entries[name]={'source_path':str(path),'bytes':len(raw),'sha256':digest,
    'executable':name.endswith(('/durable-journal-load-rust-oracle','/heptabao-journal'))}
 contents[name]=raw
manifest={'schema':'heptabao.journal.load.desktop-input-transfer.v1',
 'status':'INPUT_PACKAGE_CREATED','native_equivalence_claimed':False,
 'original_qualification_reused_without_source_change':True,
 'source_host':'ai395','destination_host':'desktop',
 'unchanged_timeout_seconds':5.0,'unchanged_each_artifact_limit':67108864,
 'source_qualification_files':1254,'source_qualification_dependencies':156,
 'destination_repository_scope':'Three critical source files pinned by the real-session gate; full original source/dependency closure remains preserved by the component receipt on ai395.',
 'failed_tmpfs_job_id':'1a2770d8c02-10ced-1ba50',
 'failed_tmpfs_request_digest':'8e03ae43dec87881374b37de325299ed01c496cfe25c1972d88e00a29acba500',
 'failed_tmpfs_reason':'Actual EDQUOT despite statvfs free space; no pass claimed; existing quota or access controls unchanged.',
 'entries':entries,'script':identity(__file__)}
manifest_raw=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
(OUT/'input-manifest.json').write_bytes(manifest_raw)
archive=OUT/'load-inputs.tar.xz';started=time.monotonic()
with archive.open('xb') as raw_sink,lzma.LZMAFile(raw_sink,'w',preset=6) as sink,tarfile.open(fileobj=sink,mode='w|') as tar:
 for name,raw in sorted(contents.items()):
  info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o700 if entries[name]['executable'] else 0o600
  tar.addfile(info,io.BytesIO(raw))
 info=tarfile.TarInfo('input-manifest.json');info.size=len(manifest_raw);info.mode=0o600
 tar.addfile(info,io.BytesIO(manifest_raw))
with tarfile.open(archive,'r:xz') as tar:
 for member in tar:
  raw=tar.extractfile(member).read()
  assert raw==(manifest_raw if member.name=='input-manifest.json' else contents[member.name]),member.name
receipt={'schema':'heptabao.journal.load.desktop-input-export.v1','status':'EXPORTED',
 'archive':identity(archive),'manifest':identity(OUT/'input-manifest.json'),
 'members':len(contents)+1,'source_bytes':sum(len(raw) for raw in contents.values()),
 'whole_member_bytes_rechecked':True,'elapsed_seconds':time.monotonic()-started}
with (OUT/'export-receipt.json').open('x') as stream:json.dump(receipt,stream,sort_keys=True,indent=2);stream.write('\n')
print(json.dumps(receipt),flush=True)
