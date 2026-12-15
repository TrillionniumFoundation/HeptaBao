"""Independent native HIAJRM02 packet, layout and host-admission controls.

The second image is the historical checkpoint policy, used as distinct opaque
compiled bytes. This driver never executes the emitted ELF and makes no staged
restore method claim.
"""
from pathlib import Path
from hashlib import sha256
import copy, importlib.util, json, shutil, struct, subprocess, sys, time

BASE=Path('/workspace/scratch/3e83c36015e7')
ENC=Path('/dev/shm/heptabao-3e83c36015e7-restore-layout-encoder-v1')
OUT=Path('/dev/shm/heptabao-3e83c36015e7-root-restore-packer-v1')
PERSIST=BASE/'root_restore_work/evidence'
MAXIMUM=1<<20
MAGIC=int.from_bytes(b'HIAJRM02','little')
INVALID,CAPACITY=0xffffffff,0xfffffffe
def sha(raw):return sha256(raw).hexdigest()
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def packet(a,b):return struct.pack('<QQQ',MAGIC,len(a),len(b))+a+b

def main():
 started=time.monotonic();OUT.mkdir(mode=0o700);PERSIST.mkdir(parents=True,exist_ok=True)
 builder_path=BASE/'root_restore_work/hia/journal/build_durable_restore_cli.py'
 builder=load('checked_two_image_builder',builder_path)
 encoder=(ENC/'transport.image.bin').read_bytes()
 assert sha(encoder)=='f971eacc1f7d2b51dac89599569c4a40a06bd17ffe786b371362853722e2ad33'
 original_result=json.loads((ENC/'result.json').read_bytes())
 assert original_result['native_compile']['status']=='returned'
 assert original_result['native_compile']['core_u32']==len(encoder)
 assert original_result['native_compile']['source_unchanged'] is True
 assert sha((ENC/'transport-input.hepta').read_bytes())==original_result['native_compile']['input_sha256']
 for name,meta in original_result['application_inputs'].items():
  assert sha(Path(name).read_bytes())==meta['sha256'],name
 current=(BASE/'restore_profile_policy_work/native-reference-v1/policy.image.bin').read_bytes()
 previous=(BASE/'load_transport_work/native-build-local-v2/policy.image.bin').read_bytes()
 assert sha(current)=='5c8df0b6403f5badce310704200b150f942fe33db2bc871f2e3754cb4ab66bfb'
 assert sha(previous)=='5bb3bfdb7c01bd13f3dde17d4d673348985462f4a7ccaf6aa979ee78fe5db074'
 authoring_path=BASE/'staged_restore_work/candidate/hia/journal/durable_restore_transport.authoring.json'
 authoring=json.loads(authoring_path.read_bytes());work=authoring['work_bytes']
 child_source=BASE/'restore_profile_work/candidate/hia/tests/journal_transport_observer_child.py'
 pinned={p:p.read_bytes() for p in (builder_path,child_source,Path(__file__).resolve(),authoring_path)}
 for name in ('transport.image.bin','transport-input.hepta','transport.receipt.json','result.json'):
  shutil.copyfile(ENC/name,OUT/name)
 child=OUT/'observer.py'
 old=b'"workspace_header": fields, "native_elapsed_ns": elapsed,'
 new=b'"workspace_prefix_hex": workspace_bytes[:workspace_observe_prefix].hex(), "workspace_header": fields, "native_elapsed_ns": elapsed,'
 assert pinned[child_source].count(old)==1
 child.write_bytes(pinned[child_source].replace(old,new))
 (OUT/'original-observer.py').write_bytes(pinned[child_source])
 (OUT/'policy.image.bin').write_bytes(current);(OUT/'restore-policy.image.bin').write_bytes(previous)
 (OUT/'authoring.json').write_bytes(pinned[authoring_path])
 (OUT/'builder.py').write_bytes(pinned[builder_path]);(OUT/'driver.py').write_bytes(pinned[Path(__file__).resolve()])
 records=[]
 def observe(name,source,out_size,work_size,expected,first=current,second=previous):
  directory=OUT/name;directory.mkdir(mode=0o700)
  initial=(bytes(range(256))*((out_size+255)//256))[:out_size];fill=(53+len(records)*17)&255
  inp,out=directory/'input.bin',directory/'output.bin';inp.write_bytes(source)
  request={'format':'flat-x86-64','image':str(OUT/'transport.image.bin'),'image_sha256':sha(encoder),
    'source':str(inp),'source_sha256':sha(source),'capacity':out_size,'workspace_size':work_size,
    'workspace_fill':fill,'workspace_observe_prefix':work if expected=='success' else 0,
    'output':str(out),'output_initial_hex':initial.hex()}
  req=directory/'request.json';req.write_text(json.dumps(request,sort_keys=True)+'\n')
  process=subprocess.run([sys.executable,'-I','-S','-B',str(child),str(req)],
   capture_output=True,timeout=3,env={'PATH':'','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
  (directory/'stdout.log').write_bytes(process.stdout);(directory/'stderr.log').write_bytes(process.stderr)
  assert process.returncode==0,(name,process.returncode,process.stderr[-2000:])
  receipt=json.loads(process.stdout);observed=out.read_bytes()
  records.append({'name':name,'expected':expected,'receipt':receipt,'returncode':process.returncode,
   'input_bytes':len(source),'input_sha256':sha(source),'output_capacity':out_size,
   'workspace_bytes':work_size,'workspace_before_sha256':sha(bytes([fill])*work_size),
   'output_before_sha256':sha(initial),'output_after_sha256':sha(observed)})
  assert receipt['status']=='returned' and type(receipt['abi_status']) is int and receipt['abi_status']==0,name
  assert receipt['image_sha256']==sha(encoder) and receipt['source_sha256']==sha(source),name
  assert receipt['source_unchanged'] is True and receipt['forbidden_compiler_modules_loaded']==[],name
  assert receipt['workspace_observed_bytes']==work_size and len(observed)==out_size,name
  assert receipt['output_sha256']==sha(observed),name
  if expected=='success':
   count=receipt['core_u32'];assert type(count) is int and 0<count<=out_size,name
   elf=observed[:count];layout=builder.validate_layout(elf,first,second)
   assert observed[count:]==initial[count:] and receipt['workspace_suffix_unchanged'] is True,name
   prefix=bytes.fromhex(receipt['workspace_prefix_hex'])
   assert struct.unpack_from('<Q',prefix,8*authoring['labels']['_policy'])[0]==layout['policy_image_offset'],name
   assert struct.unpack_from('<Q',prefix,8*authoring['labels']['_restore_policy'])[0]==layout['restore_policy_image_offset'],name
   records[-1]['layout']=layout;records[-1]['emitted_sha256']=sha(elf)
   return elf
  assert receipt['core_u32']==expected,(name,receipt['core_u32'],expected)
  assert observed==initial and receipt['output_unchanged'] is True,name
  assert receipt['workspace_unchanged'] is True and receipt['workspace_sha256']==sha(bytes([fill])*work_size),name
 report={'schema':'heptabao.two-image-packer-independent-controls.v1','status':'RUNNING',
  'scope':{'packer_only':True,'second_image':'historical checkpoint policy, used as distinct opaque image',
           'staged_restore_methods_executed':False,'emitted_elf_executed':False},
  'encoder_sha256':sha(encoder),'journal_image_sha256':sha(current),'second_image_sha256':sha(previous),
  'observations':records,'limits':{'parent_call_seconds':3,'module_seconds':180,'input_output_workspace_bytes':MAXIMUM,
    'child_cpu_seconds':10,'child_address_bytes':256<<20,'child_stack_bytes':8<<20,'child_files':32},
  'observer_change':'Add workspace-prefix hex only; original loader, ABI, limits and result behavior unchanged',
  'original_observer_sha256':sha(pinned[child_source]),'observer_sha256':sha(child.read_bytes()),
  'bound_sources':[{'path':str(p),'bytes':len(raw),'sha256':sha(raw)} for p,raw in pinned.items()]}
 try:
  frame=builder.pack_input(current,previous);assert frame==packet(current,previous)
  image=observe('success-reference',frame,MAXIMUM,4096,'success');need=len(image)
  for size in range(24):observe('short-header-'+str(size),frame[:size],need+37,work+31,INVALID)
  invalid=[
   ('wrong-magic',bytes([frame[0]^1])+frame[1:]),('old-single-image-magic',b'HIAJRN01'+frame[8:]),
   ('both-empty',struct.pack('<QQQ',MAGIC,0,0)),
   ('first-empty',struct.pack('<QQQ',MAGIC,0,len(previous))+previous),
   ('second-empty',struct.pack('<QQQ',MAGIC,len(current),0)+current),
   ('first-u64max',struct.pack('<QQQ',MAGIC,(1<<64)-1,1)+b'x'),
   ('second-u64max',struct.pack('<QQQ',MAGIC,1,(1<<64)-1)+b'x'),
   ('both-overflow',struct.pack('<QQQ',MAGIC,(1<<64)-1,(1<<64)-1)+b'x'),
   ('first-over-bound',struct.pack('<QQQ',MAGIC,MAXIMUM+1,1)+b'x'),
   ('second-over-bound',struct.pack('<QQQ',MAGIC,1,MAXIMUM+1)+b'x'),
   ('missing-final-byte',frame[:-1]),('trailing-byte',frame+b'x'),
   ('declared-short',struct.pack('<QQQ',MAGIC,len(current)-1,len(previous))+frame[24:]),
   ('declared-long',struct.pack('<QQQ',MAGIC,len(current)+1,len(previous))+frame[24:])]
  for name,data in invalid:observe(name,data,need+37,work+31,INVALID)
  observe('invalid-before-zero-capacity',b'',0,0,INVALID)
  for name,out_size,work_size in (
   ('output-zero',0,work),('output-one',1,work),('output-header-short',175,work),
   ('output-code-bound',authoring['conservative_code_end_bound'],work),('output-one-short',need-1,work),
   ('work-zero',need,0),('work-one',need,1),('work-one-short',need,work-1),
   ('both-one-short',need-1,work-1),('profile-output-zero-work',MAXIMUM,0)):
   observe(name,frame,out_size,work_size,CAPACITY)
  maximum_packet=packet(b'x',bytes(MAXIMUM-25));assert len(maximum_packet)==MAXIMUM
  observe('maximum-input-cannot-fit-elf',maximum_packet,MAXIMUM,work,CAPACITY)
  assert observe('success-exact-capacity',frame,need,work,'success')==image
  assert observe('success-tail-canaries',frame,need+37,work+31,'success')==image
  observe('success-reversed-distinct-images',packet(previous,current),MAXIMUM,work+31,'success',previous,current)
  for padding in range(1,16):
   first=current+bytes(padding)
   observe('success-alignment-'+str(padding),packet(first,previous),MAXIMUM,work+31,'success',first,previous)
  controls=[]
  actual=dict(records[0]['receipt'],input_sha256=sha(frame),input_bytes=len(frame),
              artifact_sha256=sha(encoder),format='flat-x86-64')
  raw=(OUT/'success-reference/output.bin').read_bytes()
  assert builder.validate_pack_receipt(actual,raw,frame,encoder)==image
  for field,values in {'status':['timeout','child_failed',None],'abi_status':[False,0.0,1,None],
    'core_u32':[True,0,1.0,MAXIMUM+1,None],'source_unchanged':[False,1,'true',None],
    'forbidden_compiler_modules_loaded':[None,{},['compiler']],
    'input_sha256':['0'*64,None],'input_bytes':[True,len(frame)-1,None],
    'artifact_sha256':['0'*64,None],'format':['linked-selfhost',None]}.items():
   for value in values:
    altered=copy.deepcopy(actual);altered[field]=value
    try:builder.validate_pack_receipt(altered,raw,frame,encoder)
    except ValueError:controls.append({'kind':'receipt','field':field,'value':value})
    else:raise AssertionError(('admitted invalid receipt',field,value))
  layout=builder.validate_layout(image,current,previous)
  positions=list(range(16))+[16,18,20,24,32,40,48,52,54,56,58,60,62,64,68,72,80,88,96,104,112,120,124,128,136,144,152,160,168,
    layout['policy_image_offset'],layout['restore_policy_image_offset'],len(image)-1]
  if layout['policy_image_offset']+len(current)<layout['restore_policy_image_offset']:
   positions.append(layout['policy_image_offset']+len(current))
  for position in positions:
   altered=bytearray(image);altered[position]^=1
   try:builder.validate_layout(bytes(altered),current,previous)
   except ValueError:controls.append({'kind':'layout','position':position})
   else:raise AssertionError(('admitted invalid ELF/layout',position))
  report['host_admission_controls']=controls
  assert all(p.read_bytes()==raw for p,raw in pinned.items()),'observer or builder source drift'
  assert time.monotonic()-started<180,'module deadline exceeded'
  report['status']='PASS'
 except BaseException as exc:
  report['status']='FAIL';report['error']=repr(exc);raise
 finally:
  report['elapsed_seconds']=time.monotonic()-started;report['native_calls_observed']=len(records)
  report['counts']={str(kind):sum(row['expected']==kind for row in records) for kind in (INVALID,CAPACITY,'success')}
  data=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode()
  (OUT/'verification.json').write_bytes(data);(PERSIST/'packer-admission-v1.json').write_bytes(data)
 print(json.dumps({'status':report['status'],'calls':len(records),'counts':report['counts'],
    'host_admission_controls':len(report['host_admission_controls']),'elapsed':report['elapsed_seconds']}))

if __name__=='__main__':main()
