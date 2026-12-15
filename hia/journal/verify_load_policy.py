"""Source-bound injected load phases in full Core and native entry.

Syscall results and metadata below are supplied test observations. This harness
performs no actual backend read, allocation of maximum payloads or filesystem
mutation. The independent original-Rust/native session fixture checks real bytes.
"""
from pathlib import Path
from hashlib import sha256
import argparse, gzip, importlib.util, json, os, re, runpy, struct, sys, time, traceback
MASK=(1<<64)-1
MAXIMUM=64<<20
OUT,COMPONENT,REQUEST,REPLY,LEAF,STAT=262208,131072,262144,262176,262192,256
PHASE,OP,LENGTH,OFFSET,NEXT,RESULT,FLAGS,REPLYLEN,END,IO_LENGTH=0,8,32,40,48,96,104,112,120,128
SNAPSHOT,LEDGER,JOURNAL,INDEX=216,224,232,240
ERROR=440
ACTIVE=(b'state.hbs',b'ledger.hbl',b'journal.hbj')
BASELINE_SHA='c46fc4ca2728573ace6d12b9f8302b8aae53050643d607293fc3e7d56428e6d0'
ENGINE_SHA='5ec8c05ffb59bc8a66963c067314c3d80f337d3127689559f8959c816b1af06d'
EXPECTED_FUNCTION_COUNT=128
EXPECTED_ADDED_FUNCTIONS=tuple(["durable_journal_load_close","durable_journal_load_finish","durable_journal_load_header","durable_journal_load_save_length","durable_journal_load_select","durable_journal_phase_62","durable_journal_phase_63","durable_journal_phase_64","durable_journal_phase_65","durable_journal_phase_66","durable_journal_phase_67","durable_journal_phase_68","durable_journal_phase_69","durable_journal_phase_70","durable_journal_phase_71"])
EXPECTED_ADDED_FUNCTIONS=tuple(sorted(EXPECTED_ADDED_FUNCTIONS + tuple('durable_journal_checkpoint_'+name for name in ('length','equal','borrowed_compare','capture_next','header','load_begin','publish_begin','after_load','after_initialize','step'))))
EXPECTED_ADDED_FUNCTIONS=tuple(sorted((*EXPECTED_ADDED_FUNCTIONS,'durable_journal_restore_profile')))
ORIGINAL={
 'crates/heptabao-durable-service/src/backend.rs':'5b76115a11625e18142ebbc2a04ca4c21d88f2c73735b354cb8c5e35eda29f87',
 'crates/heptabao-filesystem-guard/src/lib.rs':'7de45d9839a55ba9e1f2fc60535840f241f8366c4b8273a3e90e27a0164864fd',
 'crates/heptabao-filesystem-guard/src/relative.rs':'be660bea286be359f4883615c4982f2ebfc4e021b929e13dc133d5cae3017a91',
}
def sha(raw):return sha256(raw).hexdigest()
def get(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def copy_state(values):return bytes(values[0]),bytearray(values[1]),bytearray(values[2])
def name(raw,at):return bytes(raw[at:at+16]).split(b'\0',1)[0]
def status(values):return struct.unpack_from('<I',values[1],REPLY+4)[0]
def root_stat(work,result=0):
    put(work,RESULT,result)
    for at,value in ((0,17),(8,19),(16,1),(24,0x4000),(48,4096)):put(work,STAT+at,value)
def file_stat(work,length,result=0):
    put(work,RESULT,result)
    for at,value in ((0,17),(8,29),(16,1),(24,0x8000),(48,length)):put(work,STAT+at,value)
def header_state(fields=(0,0,0),operation=6,result=32,magic=b'HJQ1',mode=0):
    path=b'/fixture/anchored-root'
    out,work=bytearray(b'\xa5'*OUT),bytearray(1024)
    out[:len(path)]=path;out[len(path)]=0;out[LEAF:LEAF+12]=b'journal.hbj\0'
    out[REQUEST:REQUEST+32]=magic+struct.pack('<IQQQ',operation,*fields)
    for at,value in ((PHASE,10),(56,len(path)),(64,1),(72,17),(80,19),
                     (RESULT,result),(152,36),(160,mode)):put(work,at,value)
    return path,out,work

class Driver:
    def __init__(self,engine):
        self.engine=engine;self.report=engine.report;self.cache={}
    def invoke(self,label,values,expected=None,atomic=False):
        private=label.startswith(('private ','short output ','short work '))
        action,after=self.engine.call(label,'durable_journal_step',values,
                                      'private_load_phase' if private else 'injected_load_phase')
        if expected is not None:assert action==expected,(label,action,expected)
        if atomic:assert [bytes(x) for x in values]==after,(label,'not atomic')
        return action,(after[0],bytearray(after[1]),bytearray(after[2]))
    def observation(self,action,values,lengths):
        work=values[2];index=get(work,INDEX)
        if action==4:root_stat(work)
        elif action==8:file_stat(work,lengths[index])
        elif action==7:put(work,RESULT,3)
        elif action==13:
            remaining=max(0,lengths[index]-get(work,OFFSET))
            put(work,RESULT,min(remaining,get(work,IO_LENGTH)))
        elif action in (29,30):put(work,RESULT,0)
        else:raise AssertionError(('unexpected requested action',action,get(work,PHASE)))
    def descriptor(self,action,values):
        out,work=values[1:]
        return {'action':action,'phase':get(work,PHASE),'index':get(work,INDEX),
                'leaf':name(out,LEAF).decode(errors='backslashreplace'),
                'flags':get(work,FLAGS),'offset':get(work,OFFSET),
                'remaining':get(work,IO_LENGTH),'metadata_length':get(work,NEXT)}
    def walk(self,label,values,action,expected_status,lengths=(3,4,2),patch=None,
             cache=False,max_steps=128):
        trace=[];applied=[]
        for step in range(max_steps):
            if action in (15,31):break
            assert action not in (0xffffffff,16,17,26),(label,'method owner escaped',action)
            values=copy_state(values);row=self.descriptor(action,values)
            assert row['action'] in (4,7,8,13,29,30),(label,'load requested mutation',row)
            if cache:self.cache.setdefault((row['phase'],row['index']),(action,copy_state(values)))
            self.observation(action,values,lengths)
            changed=patch(row,values,applied) if patch is not None else False
            if changed:applied.append({'step':step,'phase':row['phase'],'index':row['index'],
                'result':get(values[2],RESULT),'stat_sha256':sha(values[2][STAT:STAT+144])})
            row['injected_result']=get(values[2],RESULT)
            action,values=self.invoke(label+' step '+str(step),values)
            row['returned_action']=action;trace.append(row)
        else:raise AssertionError((label,'phase loop did not end'))
        assert action==(31 if expected_status==0 else 15),(label,action,expected_status)
        assert values[1][REPLY:REPLY+4]==b'HJR1' and status(values)==expected_status,(label,status(values))
        assert get(values[2],END)==0 and name(values[1],LEAF)==b'journal.hbj',(label,'owner/journal target not retained')
        if expected_status==0:
            assert tuple(get(values[2],at) for at in (SNAPSHOT,LEDGER,JOURNAL))==tuple(lengths),label
            assert get(values[1],REPLY+8)==24+sum(lengths),label
            assert tuple(get(values[1],COMPONENT+8*i) for i in range(3))==tuple(lengths),label
            assert get(values[2],REPLYLEN)==40+sum(lengths),label
        else:
            assert get(values[1],REPLY+8)==0 and get(values[2],REPLYLEN)==16,label
        scenario={'label':label,'status':expected_status,'terminal_action':action,
            'injected_observations':applied,'actions':trace,
            'output_sha256':[sha(bytes(v)) for v in values]}
        self.report.setdefault('scenarios',[]).append(scenario)
        return trace,values
    def success(self,label,lengths,cache=False,patch=None):
        action,values=self.invoke(label+' header',header_state(),4)
        assert get(values[2],PHASE)==62 and get(values[2],INDEX)==0,label
        return self.walk(label,values,action,0,lengths=lengths,patch=patch,cache=cache)
    def fault(self,label,phase,index,expected_status,*,result=-5,stat_at=None,stat_value=0,
              patch=None,lengths=(3,4,2)):
        action,values=self.cache[(phase,index)]
        initial=[False]
        def apply(row,current,applied):
            if not initial[0]:
                initial[0]=True
                assert row['phase']==phase and row['index']==index
                put(current[2],RESULT,result)
                if stat_at is not None:put(current[2],STAT+stat_at,stat_value)
                return True
            return patch(row,current,applied) if patch is not None else False
        trace,after=self.walk(label,values,action,expected_status,lengths=lengths,patch=apply)
        assert initial[0] and trace[0]['phase']==phase
        return trace,after

def no_retry(trace,phase,index):
    assert sum(row['phase']==phase and row['index']==index for row in trace)==1
def no_later_artifact(trace,index):
    assert all(row['index']==index for row in trace)

def success_cases(d):
    cases=(('all empty',(0,0,0)),('three nonempty',(3,4,2)),
           ('page boundaries',(4095,4096,4097)),('maximum first',(MAXIMUM,0,1)),
           ('maximum second',(0,MAXIMUM,1)),('maximum third',(1,0,MAXIMUM)),
           ('all maximum',(MAXIMUM,MAXIMUM,MAXIMUM)))
    for label,lengths in cases:
        trace,after=d.success(label,lengths,cache=label=='three nonempty')
        expected=[]
        for length in lengths:expected += [4,4,7,8,4,8]+([13,13] if length else [13])+[30,29]
        expected += [4]
        assert [row['action'] for row in trace]==expected,(label,trace,expected)
        assert [row['leaf'].encode() for row in trace if row['phase']==64]==list(ACTIVE)
        assert all(row['flags']==0xA0800 for row in trace if row['phase']==64)
        assert [row['index'] for row in trace if row['action']==30]==[0,1,2]
        assert [row['index'] for row in trace if row['action']==29]==[0,1,2]
    for pattern in ('one byte fragments','two fragments','EINTR then progress','repeated EINTR'):
        lengths=(3,4,2);queues={}
        for index,length in enumerate(lengths):
            if pattern=='one byte fragments':parts=[1]*length+[0]
            elif pattern=='two fragments':parts=[1,length-1,0]
            elif pattern=='EINTR then progress':parts=[-4,1,-4,length-1,0]
            else:parts=[-4,-4,length,-4,-4,0]
            queues[index]=parts
        def patch(row,values,applied):
            if row['phase']!=68:return False
            assert queues[row['index']]
            put(values[2],RESULT,queues[row['index']].pop(0));return True
        trace,_=d.success(pattern,lengths,patch=patch)
        assert all(not q for q in queues.values())
        assert all(row['injected_result'] in (0,1,2,3,4,MASK-3) for row in trace if row['phase']==68)

def framing_cases(d):
    for index in range(3):
        for value in (1,MAXIMUM,MAXIMUM+1,1<<63,MASK):
            fields=[0,0,0];fields[index]=value
            action,after=d.invoke('load header nonzero reserved '+str((index,value)),header_state(fields),17)
            assert get(after[2],PHASE)==24 and get(after[2],END)==1 and status(after)==0x80030001
    for operation in (0,9,1<<31,0xffffffff):
        action,after=d.invoke('unknown wire operation '+str(operation),header_state(operation=operation),17)
        assert status(after)==0x80030001 and get(after[2],END)==1
    for result in (1,31,33,1<<63,MASK):
        action,after=d.invoke('load incomplete header '+str(result),header_state(result=result),17)
        assert status(after)==0x80030001 and get(after[2],END)==1
    action,after=d.invoke('load request EOF before header',header_state(result=0),16)
    for magic in (b'\0'*4,b'HJQ2',b'HHQ1'):
        action,after=d.invoke('load invalid magic '+magic.hex(),header_state(magic=magic),17)
        assert status(after)==0x80030001 and get(after[2],END)==1

def root_failure_cases(d):
    for phase in (62,63,66,71):
        indices=(2,) if phase==71 else range(3)
        for index in indices:
            for error in (1,2,4,5,9,75):
                trace,_=d.fault('root metadata errno '+str((phase,index,error)),phase,index,5,result=-error)
                no_retry(trace,phase,index);no_later_artifact(trace,index)
                assert [row['action'] for row in trace]==([4,29] if phase==66 else [4])
            for at,value in ((0,18),(8,20),(24,0x8000),(24,0)):
                code=1 if phase in (62,71) else 5
                trace,_=d.fault('root identity/type '+str((phase,index,at,value)),phase,index,code,
                    result=0,stat_at=at,stat_value=value)
                no_retry(trace,phase,index);no_later_artifact(trace,index)
            trace,_=d.fault('root errno precedes changed identity '+str((phase,index)),phase,index,5,
                result=-5,stat_at=24,stat_value=0x8000)
            no_retry(trace,phase,index);no_later_artifact(trace,index)
            for at,value in ((16,0),(16,2),(16,MASK),(24,0x41ff),(48,MASK)):
                trace,_=d.fault('root nonidentity metadata ignored '+str((phase,index,at,value)),
                    phase,index,0,result=0,stat_at=at,stat_value=value)
                no_retry(trace,phase,index)

def open_and_metadata_cases(d):
    for index in range(3):
        for error in (2,1,4,5,9,13,20,21,40):
            trace,_=d.fault('openat errno '+str((index,error)),64,index,3 if error==2 else 5,result=-error)
            assert len(trace)==1;no_later_artifact(trace,index)
        for phase in (65,67):
            for error in (1,2,4,5,9,75):
                trace,_=d.fault('descriptor metadata errno '+str((phase,index,error)),phase,index,5,result=-error)
                assert [row['phase'] for row in trace]==[phase,70]
                no_later_artifact(trace,index)
            for kind in (0,0x1000,0x2000,0x4000,0x6000,0xa000,0xc000):
                trace,_=d.fault('descriptor nonregular type '+str((phase,index,kind)),phase,index,
                    5 if phase==65 else 4,result=0,stat_at=24,stat_value=kind)
                assert [row['phase'] for row in trace]==[phase,70]
        for links in (0,2,MASK):
            trace,_=d.fault('guard single link required '+str((index,links)),65,index,5,
                result=0,stat_at=16,stat_value=links)
            assert [row['phase'] for row in trace]==[65,70]
        for at,value in ((0,MASK),(8,MASK),(24,0x81ff),(48,MAXIMUM+1),(48,MASK)):
            d.fault('guard ignored metadata '+str((index,at,value)),65,index,0,
                result=0,stat_at=at,stat_value=value)
        for at,value in ((0,MASK),(8,MASK),(16,0),(16,2),(16,MASK),(24,0x81ff)):
            d.fault('outer metadata has no extra predicate '+str((index,at,value)),67,index,0,
                result=0,stat_at=at,stat_value=value)
        action,values=d.cache[(67,index)]
        for result,kind,expected in ((-5,0x4000,5),(0,0x4000,4)):
            current=copy_state(values);file_stat(current[2],MAXIMUM+1,result=result)
            put(current[2],STAT+24,kind)
            returned,after=d.invoke('outer metadata error/type before capacity '+str((index,result,kind)),current,29)
            assert get(after[2],PHASE)==70
            d.walk('finish metadata precedence '+str((index,result,kind)),after,returned,expected)
        for length in (MAXIMUM+1,1<<32,1<<63,MASK):
            trace,_=d.fault('outer metadata exceeds capacity '+str((index,length)),67,index,10,
                result=0,stat_at=48,stat_value=length)
            assert [row['phase'] for row in trace]==[67,70]
        for length in (0,1,MAXIMUM):
            lengths=[3,4,2];lengths[index]=length
            trace,_=d.fault('outer metadata inclusive capacity '+str((index,length)),67,index,0,
                result=0,stat_at=48,stat_value=length,lengths=tuple(lengths))
            assert [row['phase'] for row in trace if row['index']==index].count(68)==(1 if length==0 else 2)

def read_cases(d):
    for index in range(3):
        for error in (1,2,5,9,13,75):
            trace,_=d.fault('initial read errno '+str((index,error)),68,index,5,result=-error)
            assert [row['phase'] for row in trace]==[68,70]
        trace,_=d.fault('premature EOF '+str(index),68,index,4,result=0)
        assert [row['phase'] for row in trace]==[68,70]
        original_length=(3,4,2)[index]
        for first,tail,expected in ((1,0,4),(original_length,0,0),
                                    (original_length+1,0,4),(original_length+1,-5,5),
                                    (original_length-1,-5,5)):
            used=[False]
            def patch(row,values,applied):
                if row['phase']==68 and row['index']==index and not used[0]:
                    used[0]=True;put(values[2],RESULT,tail);return True
                return False
            trace,_=d.fault('read completion precedence '+str((index,first,tail)),68,index,expected,
                           result=first,patch=patch)
            assert used[0]
            reads=[row for row in trace if row['phase']==68 and row['index']==index]
            assert len(reads)==2 and reads[1]['offset']==first
            assert reads[1]['remaining']==MAXIMUM+1-first
        action,values=d.cache[(68,index)]
        current=copy_state(values);put(current[2],RESULT,-4)
        returned,after=d.invoke('read EINTR unchanged '+str(index),current,13,atomic=True)
        assert get(after[2],PHASE)==68
        current=copy_state(values);put(current[2],RESULT,MAXIMUM+1)
        returned,after=d.invoke('Take upper bound stops without extra read '+str(index),current,29)
        assert get(after[2],PHASE)==70
        trace,after=d.walk('Take maximum plus one is corrupt '+str(index),after,returned,4)
        assert [row['phase'] for row in trace]==[70]

def zero_and_limit_read_cases(d):
    for index in range(3):
        for last,expected in ((0,4),(-5,5)):
            queue=[1,last]
            def patch(row,values,applied):
                if row['phase']==68 and row['index']==index:
                    assert queue
                    put(values[2],RESULT,queue.pop(0));return True
                return False
            label='zero metadata extra byte completion '+str((index,last))
            action,values=d.invoke(label+' header',header_state(),4)
            trace,_=d.walk(label,values,action,expected,lengths=(0,0,0),patch=patch)
            assert not queue
            reads=[row for row in trace if row['phase']==68 and row['index']==index]
            assert len(reads)==2 and [row['offset'] for row in reads]==[0,1]
            assert all(row['metadata_length']==0 for row in reads)
        lengths=[1,2,3];lengths[index]=MAXIMUM
        seen=[False]
        def bounded(row,values,applied):
            if row['phase']==68 and row['index']==index:
                assert not seen[0];seen[0]=True
                put(values[2],RESULT,MAXIMUM+1);return True
            return False
        label='metadata MAX Take limit is corrupt '+str(index)
        action,values=d.invoke(label+' header',header_state(),4)
        trace,_=d.walk(label,values,action,4,lengths=tuple(lengths),patch=bounded)
        assert seen[0] and sum(row['phase']==68 and row['index']==index for row in trace)==1

def close_and_output_cases(d):
    for index in range(3):
        for result in (0,-1,-4,-5,-9):
            trace,_=d.fault('successful File Drop ignores close '+str((index,result)),70,index,0,result=result)
            no_retry(trace,70,index)
        for primary,code in ((65,5),(67,5),(68,5)):
            for close_error in (-4,-5,-9):
                seen=[False]
                def patch(row,values,applied):
                    if row['phase']==70 and row['index']==index:
                        seen[0]=True;put(values[2],RESULT,close_error);return True
                    return False
                trace,_=d.fault('primary error survives close '+str((primary,index,close_error)),
                    primary,index,code,patch=patch)
                assert seen[0] and [row['phase'] for row in trace]==[primary,70]
    trace,values=d.success('successful output continuation',(3,4,2))
    for result in (0,-4,-5):
        current=copy_state(values);put(current[2],RESULT,result)
        returned,after=d.invoke('emit bundle continuation '+str(result),current,9 if result==0 else 16)
        if result==0:assert get(after[2],PHASE)==10 and get(after[2],END)==0
        else:assert get(after[2],136)==74

def legacy_phase10_cases(d,baseline_engine):
    cases=[]
    for operation in (0,1,2,3,4,5,9,0xffffffff):
        for fields in ((0,0,0),(MAXIMUM,MAXIMUM,MAXIMUM),(MASK,MASK,MASK)):
            cases.append(header_state(fields,operation=operation))
    for result in (0,1,31,33,1<<63,MASK):
        cases.append(header_state(operation=1,result=result))
    for magic in (b'\0'*4,b'HJQ2',b'HHQ1'):
        cases.append(header_state(operation=1,magic=magic))
    for index,values in enumerate(cases):
        label='unchanged initialize baseline phase10 '+str(index)
        old,old_after=baseline_engine.call(label,'durable_journal_step',values,'legacy_baseline')
        new,new_after=d.engine.call(label,'durable_journal_step',values,'legacy_candidate')
        assert (new,new_after)==(old,old_after),label
    d.report['legacy_phase10_complete_state_comparisons']=len(cases)

def private_shape_cases(d):
    # Work-buffer mutations are outside the original Rust API. These controls
    # check only the explicit private HIA continuation contract.
    for phase in range(62,72):
        index=2 if phase==71 else 0
        action,values=d.cache[(phase,index)]
        for operation in (0,1,2,3,4,5,7,1<<32,MASK):
            current=copy_state(values);put(current[2],OP,operation)
            d.invoke('private load operation refusal '+str((phase,operation)),current,0xffffffff,atomic=True)
        for mode in (2,1<<32,MASK):
            current=copy_state(values);put(current[2],160,mode)
            d.invoke('private constructor mode refusal '+str((phase,mode)),current,0xffffffff,atomic=True)
        for at in (SNAPSHOT,LEDGER,JOURNAL):
            current=copy_state(values);put(current[2],at,MAXIMUM+1)
            d.invoke('private retained length exceeds capacity '+str((phase,at)),current,0xffffffff,atomic=True)
        errors=(1,3,8,11,1<<32,MASK) if phase==70 else (1,4,5,10,MASK)
        for error in errors:
            current=copy_state(values);put(current[2],ERROR,error)
            d.invoke('private pending error refusal '+str((phase,error)),current,0xffffffff,atomic=True)
        for index_value in ((0,1,3,MASK) if phase==71 else (3,MASK)):
            current=copy_state(values);put(current[2],INDEX,index_value)
            d.invoke('private load index refusal '+str((phase,index_value)),current,0xffffffff,atomic=True)
    for phase in (68,69):
        action,values=d.cache[(phase,0)]
        for at,value in ((OFFSET,MAXIMUM+1),(OFFSET,MASK),(IO_LENGTH,0),(IO_LENGTH,MASK),
                         (NEXT,MAXIMUM+1),(LENGTH,MAXIMUM+1),(LENGTH,MASK)):
            current=copy_state(values);put(current[2],at,value)
            d.invoke('private read progress refusal '+str((phase,at,value)),current,0xffffffff,atomic=True)
    action,values=d.cache[(68,0)]
    current=copy_state(values);put(current[2],RESULT,get(current[2],IO_LENGTH)+1)
    d.invoke('private impossible read count above requested span',current,0xffffffff,atomic=True)
    for index in range(3):
        for result in (-4,-5,1,MASK):
            trace,_=d.fault('private retain observation failure '+str((index,result)),69,index,5,result=result)
            assert [row['phase'] for row in trace]==[69,70]
    action,values=d.cache[(62,0)]
    for out_size in (0,1,OUT-1):
        current=(values[0],bytearray(out_size),bytearray(values[2]))
        d.invoke('short output '+str(out_size),current,0xffffffff,atomic=True)
    for work_size in (0,1,1023):
        current=(values[0],bytearray(values[1]),bytearray(work_size))
        d.invoke('short work '+str(work_size),current,0xffffffff,atomic=True)
    for phase in (102,1<<32,MASK):
        current=copy_state(values);put(current[2],PHASE,phase)
        d.invoke('private unknown phase '+str(phase),current,0xffffffff,atomic=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('repository','toolchain','source','baseline','generator','reference-fixture','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--native-build',type=Path)
    args=parser.parse_args()
    args.output=args.output.resolve()
    if args.output.exists():raise FileExistsError(args.output)
    repo=args.repository.resolve();source=args.source.resolve()
    os.environ['PYTHONDONTWRITEBYTECODE']='1'
    os.environ['HEPTABAO_HIA_TOOLCHAIN']=str(args.toolchain.resolve())
    sys.path.insert(0,str(repo))
    from hia.tools.toolchain import load_toolchain,verify_toolchain
    selected=load_toolchain(args.toolchain)
    from hepta.hia_agent_assembly import _parse_assembly_document
    from hepta.hia_program import verify_program
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    paths=[source,args.baseline.resolve(),args.generator.resolve(),args.reference_fixture.resolve(),Path(__file__).resolve()]
    paths += [repo/name for name in ORIGINAL]
    pins={p:p.read_bytes() for p in paths}
    report={'schema':'heptabao.load-injected-phases.v1','status':'RUNNING','cases':[],
        'scope':{'real_filesystem_operations':False,'syscall_results_and_metadata':'injected',
            'real_original_rust_backend_differential':False,
            'direct_helper_native_execution':False,'native_entry':'durable_journal_step only',
            'payloads':'metadata/read length observations only; no actual 192MiB read claim',
            'generic_fd_owner_proof':False,'whole_durable_backend_replaced':False,'baseline_original_rust_commit':'79b533f09156fccae5c84d5880c50c1f55ad1e45'},
        'budgets':{'core_steps_per_call':8000000,'core_memory_bytes':16*1024*1024,'core_call_depth':256}}
    started=time.monotonic();baseline_report={'cases':[]}
    try:
        assert sha(pins[args.baseline.resolve()])==BASELINE_SHA
        assert sha(pins[args.reference_fixture.resolve()])==ENGINE_SHA
        for name,expected in ORIGINAL.items():assert sha(pins[repo/name])==expected,name
        generated=runpy.run_path(str(args.generator.resolve()),run_name='load_source_integrity_only')
        regenerated='\n'.join(generated['code']).encode()
        assert regenerated==pins[source],'source does not exactly reproduce generator'
        document=_parse_assembly_document(pins[source]);core=verify_program(document)
        baseline=_parse_assembly_document(pins[args.baseline.resolve()]);baseline_core=verify_program(baseline)
        original={f['name']:f for f in baseline['functions']};current={f['name']:f for f in document['functions']}
        changed=sorted(n for n,f in original.items() if current.get(n)!=f)
        assert changed==['durable_journal_phase_10','durable_journal_step'],changed
        assert len(current)==EXPECTED_FUNCTION_COUNT and len(original)==102,(len(current),len(original))
        assert tuple(sorted(set(current)-set(original)))==EXPECTED_ADDED_FUNCTIONS
        assert EXPECTED_FUNCTION_COUNT==102+len(EXPECTED_ADDED_FUNCTIONS)
        fragments=lambda raw:{m[1].decode():m[0] for m in re.finditer(rb'(?ms)^fn ([^(]+).*?^end(?:\n|$)',raw)}
        oldraw,newraw=fragments(pins[args.baseline.resolve()]),fragments(pins[source])
        assert all(oldraw[n]==newraw[n] for n in original if n not in changed)
        report.update(source_sha256=sha(pins[source]),complete_core_sha256=core.sha256,
            function_count=len(current),baseline_function_count=102,baseline_functions_byte_unchanged=100,
            changed_baseline_functions=changed,added_functions=sorted(set(current)-set(original)),
            baseline_complete_core_sha256=baseline_core.sha256)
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
        spec=importlib.util.spec_from_file_location('load_checked_phase_engine',args.reference_fixture)
        reference=importlib.util.module_from_spec(spec);spec.loader.exec_module(reference)
        engine=reference.Engine(core,document,native,report)
        baseline_engine=reference.Engine(baseline_core,baseline,None,baseline_report)
        driver=Driver(engine)
        success_cases(driver)
        framing_cases(driver)
        root_failure_cases(driver)
        open_and_metadata_cases(driver)
        read_cases(driver)
        zero_and_limit_read_cases(driver)
        close_and_output_cases(driver)
        private_shape_cases(driver)
        legacy_phase10_cases(driver,baseline_engine)
        assert time.monotonic()-started<180,'load injected matrix exceeded the 180-second module budget'
        assert all(path.read_bytes()==raw for path,raw in pins.items()),'source drift during verification'
        report['toolchain']=verify_toolchain(selected)
        report['status']='PASS'
    except BaseException as exc:
        report.update(status='FAIL',error=repr(exc),traceback=traceback.format_exc())
        raise
    finally:
        report.update(elapsed_seconds=time.monotonic()-started,case_count=len(report['cases']),
            candidate_step_calls=sum(row['function']=='durable_journal_step' for row in report['cases']),
            direct_helper_calls=sum(row['category']=='pure_load_helper' for row in report['cases']),
            private_abi_case_count=sum(row['category']=='private_load_phase' for row in report['cases']),
            native_comparison_count=sum(row['native_compared'] for row in report['cases']),
            baseline_core_calls=len(baseline_report['cases']),
            baseline_cases=baseline_report['cases'],
            scenario_count=len(report.get('scenarios',[])),
            injected_observation_count=sum(len(row['injected_observations']) for row in report.get('scenarios',[])),
            inputs={str(p):{'bytes':len(raw),'sha256':sha(raw)} for p,raw in pins.items()})
        opened=gzip.open(args.output,'xt',compresslevel=9) if args.output.suffix=='.gz' else args.output.open('x')
        with opened as stream:json.dump(report,stream,sort_keys=True,indent=2);stream.write('\n')
        print(json.dumps({key:report[key] for key in ('status','case_count','candidate_step_calls',
              'direct_helper_calls','native_comparison_count','baseline_core_calls','scenario_count')}),flush=True)

if __name__=='__main__':main()
