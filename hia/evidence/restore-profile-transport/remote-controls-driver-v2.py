from pathlib import Path
import base64,hashlib,importlib.util,json,shutil,sys,tarfile,time,urllib.request
sys.dont_write_bytecode=True
base=Path('/home/qq/heptabao-hia-3e83c36015e7-20261214')
root=base/'restore-profile-transport-controls-v2'
root.mkdir(mode=0o700)
source=root/'sources';source.mkdir()
specs={
 'journal_transport_native_support.py':'8ad663607818d857ff400ece5405ee06f6f51e3d',
 'journal_transport_observer_child.py':'584ecb1c445c71fe6edb5da318a65c649d4f4251',
 'journal_transport_review.py':'860e4be3b2af702c10e14bd1ab9c56838e1f32ff',
 'durable_journal_transport_program.py':'b22fbc0870669eb7d45d104a2529bc8d3b4f081e',
 'journal_transport_oracle.S':'17429e2665f302596a4975063a374f98425e087a',
}
provided=json.load(sys.stdin)
pins={}
for name,blob in specs.items():
 raw=provided[name].encode()
 assert hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest()==blob
 path=source/name;path.write_bytes(raw);pins[path]=raw
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
native=module('profile_native_controls',source/'journal_transport_native_support.py')
review=module('profile_review',source/'journal_transport_review.py')
build=base/'restore-profile-transport-native-v2-recovery/build'
buildraw=(build/'build.json').read_bytes()
assert hashlib.sha256(buildraw).hexdigest()=='67fcb337a67cca639359e1d276f59437314816b7bb3974f09b7e9345f4faa222'
elf=build/'heptabao-journal';image=elf.read_bytes();policy=(build/'policy.image.bin').read_bytes()
assert hashlib.sha256(image).hexdigest()=='5e9dace6e57adf2102371fbb2d0e95b00da864fc96cd32a642d18b78b632ef8f'
program,values=review.load_program(pins[source/'durable_journal_transport_program.py'])
rows=review.check_program(program,values,pins[source/'journal_transport_oracle.S'])
decoder=Path(shutil.which('objdump')).resolve();decoder_raw=decoder.read_bytes()
started=time.monotonic()
decoded=review.verify_image(elf,image,policy,rows,decoder,require_long_branches=True)
review.build_custody(buildraw,image,policy,'durable_journal_transport_program.py',hashlib.sha256(pins[source/'durable_journal_transport_program.py']).hexdigest())
assert decoded['instruction_count']==941 and len(decoded['labels'])==93 and len(decoded['references'])==286 and len(rows)==1035
(root/'transport-disassembly.json').write_text(json.dumps(decoded,sort_keys=True,indent=2)+'\n')
observations=[]
groups={}
for group in ('rejections','success'):
 groups[group]=native.observe_group(build,root/group,hashlib.sha256(buildraw).hexdigest(),group,observations)
assert len(observations)==23 and all(row['native_call_returned'] for row in observations)
assert groups['rejections']['malformed_refusals']==9 and groups['rejections']['capacity_refusals']==11 and groups['success']['successful_exact_elf_emissions']==3
assert decoder.read_bytes()==decoder_raw and all(path.read_bytes()==raw for path,raw in pins.items())
assert (build/'build.json').read_bytes()==buildraw and elf.read_bytes()==image and (build/'policy.image.bin').read_bytes()==policy
report={'schema':'heptabao.restore-profile-transport-remote-controls.v2','status':'PASS','scope':'Exact imported locally built ELF. Independent decode and all23 original native packer controls, using unchanged helper source and unchanged3s observation limits. This supplements the completed local three-test suite whose full zip remains in the temporarily offline persistent workspace. No fresh compiler or full filesystem method qualification is claimed here.','native_calls':len(observations),'malformed_refusals':9,'capacity_refusals':11,'successful_exact_elf_emissions':3,'instruction_count':941,'labels':93,'references':286,'observations':observations,'group_reports':groups,'source_pins':{str(p):{'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob':specs[p.name]} for p,raw in pins.items()},'build_sha256':hashlib.sha256(buildraw).hexdigest(),'elf_sha256':hashlib.sha256(image).hexdigest(),'decoder_sha256':hashlib.sha256(decoder_raw).hexdigest(),'wall_seconds':time.monotonic()-started,'limits_changed':False,'local_suite_session':76530,'local_suite_exit':0}
result=root/'result.json';result.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
archive=base/'restore-profile-transport-controls-v2.tar.gz'
with tarfile.open(archive,'w:gz') as tar:
 for path in sorted(root.rglob('*')):
  if path.is_file():tar.add(path,arcname=str(path.relative_to(root)))
raw=archive.read_bytes()
print(json.dumps({'status':'PASS','native_calls':23,'wall_seconds':report['wall_seconds'],'result':str(result),'result_bytes':result.stat().st_size,'result_sha256':hashlib.sha256(result.read_bytes()).hexdigest(),'result_git_blob':hashlib.sha1(b'blob '+str(result.stat().st_size).encode()+bytes([0])+result.read_bytes()).hexdigest(),'archive':str(archive),'archive_bytes':len(raw),'archive_sha256':hashlib.sha256(raw).hexdigest(),'archive_git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest()}),flush=True)
