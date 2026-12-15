"""Original restore_profile semantics through the checked HIA entry.

Descriptor metadata is injected. Complete Core/native buffers are compared;
independent paired FileBackend sessions provide actual kernel and lock evidence.
"""
from pathlib import Path
from hashlib import sha256
import argparse,gzip,importlib.util,json,os,re,runpy,struct,sys,time,traceback

MASK=(1<<64)-1
MAXIMUM=64<<20
OUT,COMPONENT,REQUEST,REPLY,LEAF,STAT=262208,131072,262144,262176,262192,256
PHASE,OP,EXPECTED,TARGET,LENGTH,OFFSET,NEXT=0,8,16,24,32,40,48
ROOTDEV,ROOTINO,RESULT,REPLYLEN,END,EXIT,MODE,BORROWED=72,80,96,112,120,136,160,544
BASELINE_SHA='ed390deb14372a24b91e5cb916be42475a4a21aaa18e8937aa11b5ab272cc0e1'
LOAD_BASELINE_SHA='25078b74706ca6404a3232229bb6e0f15610c9802a1681ed159101d27092b054'
ENGINE_SHA='5ec8c05ffb59bc8a66963c067314c3d80f337d3127689559f8959c816b1af06d'
EXPECTED_FUNCTION_COUNT=128
EXPECTED_ADDED_FUNCTIONS=('durable_journal_restore_profile',)
ORIGINAL={
 'crates/heptabao-durable-service/src/backend.rs':'5b76115a11625e18142ebbc2a04ca4c21d88f2c73735b354cb8c5e35eda29f87',
 'crates/heptabao-filesystem-guard/src/lib.rs':'7de45d9839a55ba9e1f2fc60535840f241f8366c4b8273a3e90e27a0164864fd',
 'crates/heptabao-durable-service/src/backend/restore.rs':'74c1276b3178143f415d7a6c94e6079c103999f1f8c882c704aad954fb80b29c',
}
def sha(raw):return sha256(raw).hexdigest()
def get(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def clone(values):return bytes(values[0]),bytearray(values[1]),bytearray(values[2])
def root_stat(work,*,result=0,device=None,inode=None,kind=0x4000,links=1):
 put(work,RESULT,result)
 put(work,STAT,get(work,ROOTDEV) if device is None else device)
 put(work,STAT+8,get(work,ROOTINO) if inode is None else inode)
 put(work,STAT+16,links);put(work,STAT+24,kind)
def state(*,phase=10,operation=8,fields=(0,0,0),result=32,magic=b'HJQ1',device=17,inode=19,mode=0):
 root=b'/fixture/descriptor-anchor'
 out,work=bytearray(b'\xa5'*OUT),bytearray(1024)
 out[:len(root)]=root;out[len(root)]=0;out[LEAF:LEAF+12]=b'journal.hbj\0'
 out[REQUEST:REQUEST+32]=magic+struct.pack('<IQQQ',operation,*fields)
 for at,value in ((PHASE,phase),(OP,8),(56,len(root)),(64,1),(ROOTDEV,device),(ROOTINO,inode),(MODE,mode)):
  put(work,at,value)
 root_stat(work,device=device,inode=inode,result=result)
 return root,out,work
def invoke(engine,label,values,action=None,*,category='profile_entry',atomic=False):
 result,after=engine.call(label,'durable_journal_step',values,category)
 if action is not None:assert result==action,(label,result,action)
 if atomic:assert after==[bytes(x) for x in values],(label,'non-atomic refusal')
 return result,clone(after)
def check_reply(before,after,status,body=False):
 assert after[1][REPLY:REPLY+4]==b'HJR1'
 assert struct.unpack_from('<I',after[1],REPLY+4)[0]==status
 assert get(after[1],REPLY+8)==(16 if body else 0)
 assert get(after[2],REPLYLEN)==(32 if body else 16)
 assert get(after[2],PHASE)==9 and get(after[2],OP)==8 and get(after[2],END)==0
 assert before[0]==after[0] and before[1][LEAF:LEAF+16]==after[1][LEAF:LEAF+16]
 expected=bytearray(before[1]);expected[REPLY:REPLY+16]=after[1][REPLY:REPLY+16]
 if body:
  identity=struct.pack('<QQ',get(before[2],ROOTDEV),get(before[2],ROOTINO))
  assert after[1][COMPONENT:COMPONENT+16]==identity
  expected[COMPONENT:COMPONENT+16]=identity
 assert bytes(expected)==bytes(after[1]),'unrelated output bytes changed'

def success_cases(engine):
 values=(0,1,17,0xffffffff,1<<32,1<<63,MASK)
 for mode in (0,1):
  for device in values:
   for inode in values:
    label='identity full u64 '+str((mode,device,inode))
    initial=state(device=device,inode=inode,mode=mode)
    _,ready=invoke(engine,label+' header',initial,4)
    assert get(ready[2],PHASE)==101 and ready[1]==initial[1]
    assert all(get(ready[2],at)==0 for at in (EXPECTED,TARGET,LENGTH,OFFSET,NEXT,END,BORROWED))
    root_stat(ready[2])
    _,after=invoke(engine,label+' metadata',ready,35,category='root_metadata')
    check_reply(ready,after,0,True)
    put(after[2],RESULT,0)
    _,next_request=invoke(engine,label+' emitted',after,9)
    assert get(next_request[2],PHASE)==10
    engine.report.setdefault('scenarios',[]).append({'label':label,'actions':[4,35,9],
     'observations':[32,0,0],'identity_hex':after[1][COMPONENT:COMPONENT+16].hex()})
 for kind in (0x4000,0x41ff,0xffffffff000041ff):
  for links in (0,1,2,MASK):
   current=state(phase=101,result=0);root_stat(current[2],kind=kind,links=links)
   _,after=invoke(engine,'permissions and links ignored '+str((kind,links)),current,35,category='root_metadata')
   check_reply(current,after,0,True)
 for root in (b'',b'x',b'not-the-original-path'):
  current=list(state(phase=101,result=0));current[0]=root
  _,after=invoke(engine,'descriptor identity ignores pathname '+root.hex(),current,35,category='root_metadata')
  check_reply(current,after,0,True)

def observation_failures(engine):
 for result in (-1,-2,-4,-5,-9,-12,-13,1,1<<63):
  for device,inode,kind in ((17,19,0x4000),(18,19,0x4000),(17,20,0x4000),(17,19,0x8000),(0,0,0)):
   current=state(phase=101,result=0);root_stat(current[2],result=result,device=device,inode=inode,kind=kind)
   _,after=invoke(engine,'metadata error precedes identity '+str((result,device,inode,kind)),current,15,category='root_fault')
   check_reply(current,after,5)
 for kind in range(16):
  if kind==4:continue
  current=state(phase=101,result=0);root_stat(current[2],kind=kind<<12)
  _,after=invoke(engine,'non-directory type '+str(kind),current,15,category='root_identity_mismatch')
  check_reply(current,after,1)
 for at in (STAT,STAT+8):
  for bit in range(64):
   current=state(phase=101,result=0);put(current[2],at,get(current[2],at)^(1<<bit))
   _,after=invoke(engine,'identity mismatch all bits '+str((at,bit)),current,15,category='root_identity_mismatch')
   check_reply(current,after,1)

def framing_cases(engine):
 for mode in (0,1):
  for index in range(3):
   for value in (1,63,MAXIMUM,MAXIMUM+1,1<<32,1<<63,MASK):
    fields=[0,0,0];fields[index]=value
    _,after=invoke(engine,'reserved field malformed before verify '+str((mode,index,value)),
     state(fields=fields,mode=mode),17,category='wire_framing')
    assert struct.unpack_from('<I',after[1],REPLY+4)[0]==0x80030001
    assert get(after[2],END)==1 and get(after[2],EXIT)==64
 for magic in (b'\0'*4,b'HJQ2',b'HHQ1'):
  _,after=invoke(engine,'wrong magic '+magic.hex(),state(magic=magic),17,category='wire_framing')
  assert get(after[2],END)==1 and get(after[2],EXIT)==64
 for result in (-5,-4,0,1,2,15,31,33,1<<63,MASK):
  current=state(result=result)
  _,after=invoke(engine,'header result '+str(result),current,16 if result==0 else 17,category='wire_framing',atomic=result==0)
  if result:assert get(after[2],END)==1 and get(after[2],EXIT)==64
 for operation in (0,9,10,0xffffffff):
  _,after=invoke(engine,'unknown operation '+str(operation),state(operation=operation),17,category='wire_framing')
  assert get(after[2],END)==1 and get(after[2],EXIT)==64

def private_cases(engine):
 for at in (EXPECTED,TARGET,LENGTH,OFFSET,NEXT,END,BORROWED):
  for value in (1,MAXIMUM,1<<63,MASK):
   current=state(phase=101,result=0);put(current[2],at,value)
   invoke(engine,'private zero-field guard '+str((at,value)),current,0xffffffff,category='private_restore_profile',atomic=True)
 for operation in (*range(8),9,MASK):
  current=state(phase=101,result=0);put(current[2],OP,operation)
  invoke(engine,'private operation guard '+str(operation),current,0xffffffff,category='private_restore_profile',atomic=True)
 for phase in (12,100,102,1<<32,MASK):
  invoke(engine,'private phase guard '+str(phase),state(phase=phase,result=0),0xffffffff,category='private_restore_profile',atomic=True)
 for mode in (2,3,MASK):
  invoke(engine,'private constructor mode '+str(mode),state(phase=101,result=0,mode=mode),0xffffffff,category='private_restore_profile',atomic=True)
 for which,limit in ((1,OUT),(2,1024)):
  for size in (0,1,limit-1):
   current=list(state(phase=101,result=0));current[which]=bytearray(size)
   invoke(engine,'private short buffer '+str((which,size)),current,0xffffffff,category='private_restore_profile',atomic=True)

def continuation_cases(engine):
 _,success=invoke(engine,'continuation success seed',state(phase=101,result=0),35)
 for result in (-5,-4,1,32,MASK):
  before=clone(success);put(before[2],RESULT,result)
  _,after=invoke(engine,'write error terminates owner '+str(result),before,16,category='emission_continuation')
  assert get(after[2],EXIT)==74
 for error in (-5,0):
  before=state(phase=101,result=0);root_stat(before[2],result=error,device=18 if error==0 else 17)
  _,after=invoke(engine,'reuse after method error '+str(error),before,15)
  put(after[2],RESULT,0);_,after=invoke(engine,'error ack keeps request loop '+str(error),after,9)
  put(after[2],RESULT,32);_,after=invoke(engine,'new profile after error '+str(error),after,4)
  root_stat(after[2]);_,final=invoke(engine,'new identity after error '+str(error),after,35)
  check_reply(after,final,0,True)

def legacy_cases(engine,baseline_engine):
 cases=[]
 for operation in (0,1,2,3,4,5,6,7,9,0xffffffff):
  for fields in ((0,0,0),(MAXIMUM,)*3,(MASK,)*3):cases.append(state(operation=operation,fields=fields))
 for result in (0,1,31,33,1<<63,MASK):cases.append(state(operation=1,result=result))
 for magic in (b'\0'*4,b'HJQ2',b'HHQ1'):cases.append(state(operation=1,magic=magic))
 for end in (0,1):
  for result in (0,-5):
   current=state(phase=9,result=result);put(current[2],END,end);cases.append(current)
 for index,values in enumerate(cases):
  label='unchanged checkpoint baseline '+str(index)
  old=baseline_engine.call(label,'durable_journal_step',values,'legacy_baseline')
  new=engine.call(label,'durable_journal_step',values,'legacy_candidate')
  assert new==old,label
 engine.report['legacy_complete_state_comparisons']=len(cases)

def run_cases(engine,baseline_engine):
 success_cases(engine);observation_failures(engine);framing_cases(engine)
 private_cases(engine);continuation_cases(engine);legacy_cases(engine,baseline_engine)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('repository','toolchain','source','baseline','generator','reference-fixture','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--native-build',type=Path)
    args=parser.parse_args();args.output=args.output.resolve()
    if args.output.exists():raise FileExistsError(args.output)
    repo=args.repository.resolve();source=args.source.resolve()
    os.environ['PYTHONDONTWRITEBYTECODE']='1'
    os.environ['HEPTABAO_HIA_TOOLCHAIN']=str(args.toolchain.resolve());sys.path.insert(0,str(repo))
    from hia.tools.toolchain import load_toolchain,verify_toolchain
    selected=load_toolchain(args.toolchain)
    from hepta.hia_agent_assembly import _parse_assembly_document
    from hepta.hia_program import verify_program
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    paths=[source,args.baseline.resolve(),args.generator.resolve(),args.reference_fixture.resolve(),Path(__file__).resolve()]
    paths += [repo/name for name in ORIGINAL]
    paths += [repo/'hia/journal/baseline-load-policy.hepta']
    pins={p:p.read_bytes() for p in paths}
    report={'schema':'heptabao.restore-profile-injected-phases.v1','status':'RUNNING','cases':[],
      'scope':{'real_filesystem_operations':False,'syscall_results_and_metadata':'injected',
        'real_original_rust_backend_differential':False,'direct_helper_native_execution':False,
        'native_entry':'durable_journal_step only',
        'payloads':'actual16-byte stored device/inode output; descriptor observations injected',
        'generic_fd_owner_proof':False,'whole_durable_backend_replaced':False},
      'budgets':{'core_steps_per_call':8000000,'core_memory_bytes':16*1024*1024,'core_call_depth':256,
                 'module_runtime_seconds':180}}
    started=time.monotonic();baseline_report={'cases':[]}
    try:
        assert sha(pins[args.baseline.resolve()])==BASELINE_SHA
        assert sha(pins[args.reference_fixture.resolve()])==ENGINE_SHA
        for name,expected in ORIGINAL.items():assert sha(pins[repo/name])==expected,name
        generated=runpy.run_path(str(args.generator.resolve()),run_name='restore_profile_source_integrity_only')
        assert '\n'.join(generated['code']).encode()==pins[source]
        document=_parse_assembly_document(pins[source]);core=verify_program(document)
        baseline=_parse_assembly_document(pins[args.baseline.resolve()]);baseline_core=verify_program(baseline)
        original={f['name']:f for f in baseline['functions']};current={f['name']:f for f in document['functions']}
        changed=sorted(n for n,f in original.items() if current.get(n)!=f)
        assert changed==['durable_journal_phase_10','durable_journal_step'],changed
        assert len(current)==EXPECTED_FUNCTION_COUNT and len(original)==127
        assert set(current)-set(original)==set(EXPECTED_ADDED_FUNCTIONS)
        fragments=lambda raw:{m[1].decode():m[0] for m in re.finditer(rb'(?ms)^fn ([^(]+).*?^end(?:\n|$)',raw)}
        oldraw,newraw=fragments(pins[args.baseline.resolve()]),fragments(pins[source])
        assert all(oldraw[n]==newraw[n] for n in original if n not in changed)
        report.update(source_sha256=sha(pins[source]),complete_core_sha256=core.sha256,
            function_count=len(current),baseline_function_count=127,baseline_functions_byte_unchanged=125,
            changed_baseline_functions=changed,added_functions=sorted(set(current)-set(original)),
            baseline_complete_core_sha256=baseline_core.sha256)
        old_load_raw=pins[repo/'hia/journal/baseline-load-policy.hepta']
        assert sha(old_load_raw)==LOAD_BASELINE_SHA
        old_load=_parse_assembly_document(old_load_raw);old_load_core=verify_program(old_load)
        old_load_functions={f['name']:f for f in old_load['functions']}
        old_load_fragments=fragments(old_load_raw)
        assert len(old_load_functions)==117
        assert sorted(n for n,f in old_load_functions.items() if current.get(n)!=f)==changed
        assert all(old_load_fragments[n]==newraw[n] for n in old_load_functions if n not in changed)
        report['load_baseline_functions_byte_unchanged']=115
        report['load_baseline_complete_core_sha256']=old_load_core.sha256
        native=None
        if args.native_build:
            build=args.native_build.resolve()
            for name in ('build.json','policy-input.hepta','policy.image.bin'):
                path=build/name;pins[path]=path.read_bytes()
            receipt=json.loads(pins[build/'build.json'])
            ordered=_parse_assembly_document(pins[build/'policy-input.hepta']);verify_program(ordered)
            assert ordered['functions'][0]['name']=='durable_journal_step'
            assert sorted(document['functions'],key=lambda f:f['name'])==sorted(ordered['functions'],key=lambda f:f['name'])
            assert receipt['original_core_sha256']==core.sha256
            for name in ('policy-input.hepta','policy.image.bin'):
                assert sha(pins[build/name])==receipt['artifacts'][name]['sha256']
            image=pins[build/'policy.image.bin'];native=NativeHiaJsonImage(image,sha(image))
            report['native']={'policy_image_sha256':sha(image),'build_sha256':sha(pins[build/'build.json']),
                'complete_original_functions_verified':len(current),'entry':'durable_journal_step',
                'build_executable_sha256':receipt['executable_sha256']}
        spec=importlib.util.spec_from_file_location('restore_profile_checked_phase_engine',args.reference_fixture)
        reference=importlib.util.module_from_spec(spec);spec.loader.exec_module(reference)
        engine=reference.Engine(core,document,native,report)
        baseline_engine=reference.Engine(baseline_core,baseline,None,baseline_report)
        run_cases(engine,baseline_engine)
        assert time.monotonic()-started<180,'restore_profile injected matrix exceeded the 180-second module budget'
        assert all(path.read_bytes()==raw for path,raw in pins.items()),'source drift during verification'
        report['toolchain']=verify_toolchain(selected);report['status']='PASS'
    except BaseException as exc:
        report.update(status='FAIL',error=repr(exc),traceback=traceback.format_exc());raise
    finally:
        report.update(elapsed_seconds=time.monotonic()-started,case_count=len(report['cases']),
            candidate_step_calls=sum(row['function']=='durable_journal_step' for row in report['cases']),
            root_observation_count=sum(row['category'] in ('root_metadata','root_fault','root_identity_mismatch') for row in report['cases']),
            private_abi_case_count=sum(row['category']=='private_restore_profile' for row in report['cases']),
            native_comparison_count=sum(row['native_compared'] for row in report['cases']),
            baseline_core_calls=len(baseline_report['cases']),baseline_cases=baseline_report['cases'],
            scenario_count=len(report.get('scenarios',[])),
            injected_observation_count=sum(row['category'] in ('root_metadata','root_fault','root_identity_mismatch') for row in report['cases']),
            inputs={str(p):{'bytes':len(raw),'sha256':sha(raw)} for p,raw in pins.items()})
        opened=gzip.open(args.output,'xt',compresslevel=9) if args.output.suffix=='.gz' else args.output.open('x')
        with opened as stream:json.dump(report,stream,sort_keys=True,indent=2);stream.write('\n')
        print(json.dumps({key:report[key] for key in ('status','case_count','candidate_step_calls',
              'root_observation_count','native_comparison_count','baseline_core_calls','scenario_count')}),flush=True)

if __name__=='__main__':main()
