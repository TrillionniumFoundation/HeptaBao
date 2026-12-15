"""Exercise the concrete independent-review gaps against captured native evidence."""
from pathlib import Path
from hashlib import sha256
import copy, importlib.util, json, os, py_compile, tempfile, time
BASE=Path('/workspace/scratch/3e83c36015e7')
SOURCE=BASE/'root_restore_work/hia/journal/build_durable_restore_cli.py'
PRIOR=Path('/dev/shm/heptabao-3e83c36015e7-root-restore-packer-v1')
ENC=Path('/dev/shm/heptabao-3e83c36015e7-restore-layout-encoder-v1')
OUT=BASE/'root_restore_work/evidence/builder-admission-v2.json'
def sha(raw):return sha256(raw).hexdigest()
spec=importlib.util.spec_from_file_location('restore_builder_under_review',SOURCE)
builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)
started=time.monotonic();source_raw=SOURCE.read_bytes()
receipt=json.loads((PRIOR/'success-reference/stdout.log').read_text())
frame=(PRIOR/'success-reference/input.bin').read_bytes()
output=(PRIOR/'success-reference/output.bin').read_bytes()
encoder=(PRIOR/'transport.image.bin').read_bytes()
actual=dict(receipt,input_sha256=sha(frame),input_bytes=len(frame),artifact_sha256=sha(encoder),format='flat-x86-64')
image=builder.validate_pack_receipt(actual,output,frame,encoder)
assert image==(PRIOR/'success-reference/output.bin').read_bytes()[:receipt['core_u32']]
controls=[]
for field,values in {
 'output_sha256':['0'*64,None,sha(output[:receipt['core_u32']])],
 'result_u64':[True,float(receipt['core_u32']),receipt['core_u32']+(1<<32),receipt['core_u32']-1,None],
 'image_sha256':['0'*64,None],'source_sha256':['0'*64,None],
 'return_encoding':[None,'packed-ABI-status-and-u32'],
 'abi_status':[False,0.0,1],'core_u32':[True,0,1.0,(1<<20)+1],
 'source_unchanged':[False,1,'true'],'forbidden_compiler_modules_loaded':[None,{},['compiler']],
 'input_bytes':[True,len(frame)-1],'input_sha256':[None,'0'*64],
 'artifact_sha256':[None,'0'*64],'status':['timeout','child_failed'],'format':[None,'linked-selfhost']
}.items():
 for value in values:
  altered=copy.deepcopy(actual);altered[field]=value
  try:builder.validate_pack_receipt(altered,output,frame,encoder)
  except ValueError:controls.append({'kind':'receipt-refusal','field':field,'value':value})
  else:raise AssertionError(('invalid native receipt admitted',field,value))
compiled=json.loads((ENC/'transport.receipt.json').read_text())
pins={};bound=builder.bind_compiled_image(ENC/'transport.image.bin',compiled,pins)
assert bound==encoder and list(pins.values())==[encoder]
with tempfile.TemporaryDirectory(prefix='heptabao-restore-builder-review-') as temporary:
 root=Path(temporary)
 clone=root/'copy.image.bin';clone.write_bytes(encoder)
 clone_receipt=dict(compiled,produced_image=str(clone))
 for field,value in [('produced_bytes',True),('produced_bytes',len(encoder)-1),('produced_sha256','0'*64),
                     ('produced_image',str(root/'different.bin')),('core_u32',True),('abi_status',False),('status','child_failed')]:
  altered=dict(clone_receipt);altered[field]=value
  try:builder.bind_compiled_image(clone,altered,{})
  except ValueError:controls.append({'kind':'produced-image-refusal','field':field,'value':value})
  else:raise AssertionError(('invalid compiled image receipt admitted',field))
 clone.write_bytes(bytes([encoder[0]^1])+encoder[1:])
 try:builder.bind_compiled_image(clone,clone_receipt,{})
 except ValueError:controls.append({'kind':'produced-image-byte-change-refusal'})
 else:raise AssertionError('Changed compiler output accepted')
 helper=root/'cached.py';helper.write_bytes(b'VALUE = 1\n');stat=helper.stat()
 py_compile.compile(str(helper),doraise=True)
 helper.write_bytes(b'VALUE = 2\n');os.utime(helper,ns=(stat.st_atime_ns,stat.st_mtime_ns))
 control_spec=importlib.util.spec_from_file_location('old_loader_control',helper)
 old=importlib.util.module_from_spec(control_spec);control_spec.loader.exec_module(old)
 assert old.VALUE==1,'The stale-cache negative control did not exercise valid cached bytecode'
 captured=helper.read_bytes()
 fresh=builder.source_module('pinned_source_control',helper,captured);assert fresh.VALUE==2
 helper.write_bytes(b'VALUE = 3\n')
 assert builder.source_module('captured_byte_control',helper,captured).VALUE==2
 controls.append({'kind':'valid-stale-bytecode-refused','old_loader_value':1,'captured_source_value':2})
 for label,value in [('repo-a',b'VALUE = 11\n'),('repo-b',b'VALUE = 22\n')]:
  path=root/label/'hia/support/helper.py';path.parent.mkdir(parents=True);path.write_bytes(value)
 declaration=b"AUTHORING_SOURCES = ('hia/support/helper.py',)\n"
 selected=builder.authoring_sources(declaration,root/'repo-b')
 assert selected==[(root/'repo-b/hia/support/helper.py').resolve()] and selected[0].read_bytes()==b'VALUE = 22\n'
 controls.append({'kind':'selected-root-dependency','selected':'repo-b','unselected':'repo-a'})
 for declaration in (b"AUTHORING_SOURCES = ('../repo-a/hia/support/helper.py',)\n",
                     b"AUTHORING_SOURCES = ('hia/support/helper.py','hia/support/helper.py')\n",
                     b"AUTHORING_SOURCES = '/absolute'\n",
                     b"AUTHORING_SOURCES = []\nAUTHORING_SOURCES = []\n"):
  try:builder.authoring_sources(declaration,root/'repo-b')
  except ValueError:controls.append({'kind':'invalid-source-closure-refusal','declaration':declaration.decode()})
  else:raise AssertionError('Invalid source declaration admitted')
assert SOURCE.read_bytes()==source_raw
report={'schema':'heptabao.restore-builder-independent-review-controls.v2','status':'PASS',
 'builder_sha256':sha(source_raw),'source_bytes':len(source_raw),'controls':controls,'control_count':len(controls),
 'actual_prior_native_receipt_sha256':sha((PRIOR/'success-reference/stdout.log').read_bytes()),
 'actual_encoder_sha256':sha(encoder),'prior_native_input_sha256':sha(frame),'prior_native_output_sha256':sha(output),
 'new_native_calls':0,'native_evidence_reused_from':'69-call immutable layout run; ELF never executed',
 'fresh_two-image_product_build_claimed':False,'elapsed_seconds':time.monotonic()-started}
OUT.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps({'status':'PASS','controls':len(controls),'builder_sha256':report['builder_sha256']}))
