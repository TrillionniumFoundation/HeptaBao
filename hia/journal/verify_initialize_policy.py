"""Source-bound synthetic initialize_empty phases, full Core and native entry.

This harness does not perform filesystem mutation or impersonate the original
Rust backend. Syscall results/metadata are injected inputs. Real paired sessions
are an independent gate. Length-only MAX cases do not allocate MAX payloads.
"""
from pathlib import Path
from hashlib import sha256
import argparse, gzip, importlib.util, json, os, re, runpy, struct, sys, time, traceback
MASK=(1<<64)-1
MAXIMUM=64<<20
OUT,COMPONENT,REQUEST,REPLY,LEAF,STAT=262208,131072,262144,262176,262192,256
PHASE,OP,LENGTH,OFFSET,NEXT,RESULT,FLAGS,END,IO_LENGTH=0,8,32,40,48,96,104,120,128
SNAPSHOT,LEDGER,JOURNAL,INDEX,PUBLISHED=216,224,232,240,248
ERROR,CLEAN_INDEX,CLEAN_END,CLEAN_NEXT,CLOSE_NEXT=400,408,416,424,432
ACTIVE=(b'state.hbs',b'ledger.hbl',b'journal.hbj')
TEMPS=(b'state.tmp',b'ledger.tmp',b'journal.tmp')
BASELINE_SHA='958ddc9d945fed5591eae90cb86adc39f5393f2aee1a5b09be8677f7c1d2f976'
ENGINE_SHA='48062b00c59b1062ec7fdb79c6798f1a980598dafbdd9368b317415a7e182fd7'
ORIGINAL={
 'crates/heptabao-durable-service/src/backend.rs':'5b76115a11625e18142ebbc2a04ca4c21d88f2c73735b354cb8c5e35eda29f87',
 'crates/heptabao-filesystem-guard/src/lib.rs':'7de45d9839a55ba9e1f2fc60535840f241f8366c4b8273a3e90e27a0164864fd',
 'crates/heptabao-filesystem-guard/src/relative.rs':'be660bea286be359f4883615c4982f2ebfc4e021b929e13dc133d5cae3017a91',
 'crates/heptabao-durable-service/src/backend/restore.rs':'74c1276b3178143f415d7a6c94e6079c103999f1f8c882c704aad954fb80b29c',
}
def sha(raw):return sha256(raw).hexdigest()
def get(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def copy_state(values):return bytes(values[0]),bytearray(values[1]),bytearray(values[2])
def name(raw,at):return bytes(raw[at:at+16]).split(b'\0',1)[0]
def status(values):return struct.unpack_from('<I',values[1],REPLY+4)[0]
def root_stat(work,result=0):
    put(work,RESULT,result)
    for at,value in ((0,17),(8,19),(16,1),(24,0x4000)):put(work,STAT+at,value)
def file_stat(work,result=0):
    put(work,RESULT,result)
    for at,value in ((0,17),(8,29),(16,1),(24,0x8000)):put(work,STAT+at,value)
def header_state(lengths=(3,4,2),operation=5,result=32,magic=b'HJQ1',mode=0):
    path=b'/fixture/anchored-root'
    out,work=bytearray(b'\xa5'*OUT),bytearray(1024)
    out[:len(path)]=path;out[len(path)]=0;out[LEAF:LEAF+12]=b'journal.hbj\0'
    out[REQUEST:REQUEST+32]=magic+struct.pack('<IQQQ',operation,*lengths)
    for at,value in ((PHASE,10),(56,len(path)),(64,1),(72,17),(80,19),
                     (RESULT,result),(152,36),(160,mode)):put(work,at,value)
    return path,out,work

class Driver:
    def __init__(self,engine):
        self.engine=engine;self.report=engine.report;self.cache={}
    def invoke(self,label,values,expected=None,atomic=False):
        action,after=self.engine.call(label,'durable_journal_step',values,'injected_initialize_phase')
        if expected is not None:assert action==expected,(label,action,expected)
        if atomic:assert [bytes(x) for x in values]==after,(label,'not atomic')
        return action,(after[0],bytearray(after[1]),bytearray(after[2]))
    def observation(self,action,values):
        work=values[2]
        if action==4:root_stat(work)
        elif action==8:file_stat(work)
        elif action==10:put(work,RESULT,get(work,LENGTH))
        elif action==11:put(work,RESULT,get(work,IO_LENGTH))
        elif action==27:put(work,RESULT,-2)
        elif action==7:put(work,RESULT,3)
        elif action in (12,19,20,28,29):put(work,RESULT,0)
        else:raise AssertionError(('unexpected requested action',action,get(work,PHASE)))
    def descriptor(self,action,values):
        out,work=values[1:]
        return {'action':action,'phase':get(work,PHASE),'index':get(work,INDEX),
            'published':get(work,PUBLISHED),'clean_index':get(work,CLEAN_INDEX),
            'clean_end':get(work,CLEAN_END),'clean_next':get(work,CLEAN_NEXT),
            'close_next':get(work,CLOSE_NEXT),'leaf':name(out,LEAF).decode(),
            'temporary':name(out,COMPONENT).decode(errors='backslashreplace'),
            'flags':get(work,FLAGS),'offset':get(work,OFFSET),'remaining':get(work,IO_LENGTH)}
    def walk(self,label,values,action,expected_status,patch=None,cache=False,max_steps=128):
        trace=[];applied=[]
        for step in range(max_steps):
            if action==15:break
            assert action not in (0xffffffff,16,17,26),(label,'method owner escaped',action)
            values=copy_state(values);row=self.descriptor(action,values)
            if cache:self.cache.setdefault((row['phase'],row['index']),(action,copy_state(values)))
            self.observation(action,values)
            changed=patch(row,values,applied) if patch is not None else False
            if changed:applied.append({'step':step,'phase':row['phase'],'index':row['index'],
                                      'result':get(values[2],RESULT),'stat_sha256':sha(values[2][STAT:STAT+144])})
            row['injected_result']=get(values[2],RESULT)
            action,values=self.invoke(label+' step '+str(step),values)
            row['returned_action']=action;trace.append(row)
        else:raise AssertionError((label,'phase loop did not end'))
        assert action==15 and values[1][REPLY:REPLY+4]==b'HJR1',(label,action)
        assert status(values)==expected_status,(label,status(values),expected_status)
        assert get(values[2],END)==0 and name(values[1],LEAF)==b'journal.hbj',(label,'method did not retain owner/journal target')
        scenario={'label':label,'status':expected_status,'injected_observations':applied,'actions':trace,
                  'output_sha256':[sha(bytes(v)) for v in values]}
        self.report.setdefault('scenarios',[]).append(scenario)
        return trace,values
    def success(self,label,lengths,cache=False):
        action,values=self.invoke(label+' header',header_state(lengths),10)
        return self.walk(label,values,action,0,cache=cache)
    def fault(self,label,phase,index,expected_status,*,result=-5,stat_at=None,stat_value=0,patch=None):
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
        trace,after=self.walk(label,values,action,expected_status,patch=apply)
        assert initial[0] and trace[0]['phase']==phase
        return trace,after

def cleanup_rows(trace):return [row for row in trace if row['phase']==61]
def cleanup_names(trace):return [row['temporary'].encode() for row in cleanup_rows(trace)]
def no_retry(trace,phase,index):
    assert sum(row['phase']==phase and row['index']==index for row in trace)==1

def success_cases(d):
    for label,lengths in (('three nonempty',(3,4,2)),('all empty',(0,0,0)),
                          ('empty sides',(0,5,0)),('length-only inclusive max',(MAXIMUM,)*3)):
        trace,after=d.success(label,lengths,cache=label=='three nonempty')
        actions=[row['action'] for row in trace]
        expected=[10,10,10,4]+[4,27]*3
        for length in lengths:expected += [4,19,4,7,8,4]+([11] if length else [])+[12,29]
        expected += [4,28,4,20,4]*3
        assert actions==expected,(label,actions,expected)
        assert [row['leaf'].encode() for row in trace if row['phase']==45]==list(ACTIVE)
        assert [row['leaf'].encode() for row in trace if row['phase']==49]==list(TEMPS)
        assert all(row['flags']==0xA88C1 for row in trace if row['phase']==49)
        assert [(row['temporary'].encode(),row['leaf'].encode()) for row in trace if row['phase']==56]==list(zip(TEMPS,ACTIVE))
        assert get(after[2],PUBLISHED)==3
        first_rename=next(i for i,row in enumerate(trace) if row['phase']==55)
        assert sum(row['phase']==54 for row in trace[:first_rename])==3
        assert all(row['phase']!=52 for row in trace if lengths[row['index']]==0)
    e=d.engine
    for lengths in ((0,0,0),(MAXIMUM,)*3):
        actual,_=e.call('capacity helper '+str(lengths),'durable_journal_initialize_capacity',
                        list(lengths),'pure_initialize_helper')
        assert actual==0
    for index in range(3):
        for length in (MAXIMUM+1,1<<32,1<<63,MASK):
            lengths=[0,0,0];lengths[index]=length
            actual,_=e.call('capacity helper rejection '+str(lengths),'durable_journal_initialize_capacity',
                            lengths,'pure_initialize_helper')
            assert actual==10
            action,after=d.invoke('wire oversized '+str(lengths),header_state(tuple(lengths)),17)
            assert get(after[2],0)==24 and status(after)==10 and get(after[2],END)==1
            assert get(after[2],INDEX)==0
    for index in range(3):
        action,values=d.cache[(42,index)]
        for result in (-5,-4,0,1,MAXIMUM+1,MASK):
            if result&MASK==get(values[2],LENGTH):continue
            current=copy_state(values);put(current[2],RESULT,result)
            returned,after=d.invoke('truncated capture '+str((index,result)),current,17)
            assert status(after)==0x80030001 and get(after[2],136)==64 and get(after[2],END)==1

def entry_failure_cases(d):
    for error in (-2,-4,-5,-13):
        trace,_=d.fault('outer verify errno '+str(error),43,0,5,result=error)
        assert len(trace)==1 and not cleanup_rows(trace)
    for at,value in ((0,18),(8,20),(24,0x8000)):
        trace,_=d.fault('outer root identity '+str(at),43,0,1,result=0,stat_at=at,stat_value=value)
        assert len(trace)==1
    for index in range(3):
        for error in (-2,-4,-5,-13):
            trace,_=d.fault('entry preverify errno '+str((index,error)),44,index,5,result=error)
            assert len(trace)==1
            trace,_=d.fault('entry stat errno '+str((index,error)),45,index,5 if error!=-2 else 0,result=error)
            if error!=-2:assert len(trace)==1
        for at,value in ((0,18),(8,20),(24,0x8000)):
            trace,_=d.fault('nested entry identity '+str((index,at)),44,index,5,result=0,stat_at=at,stat_value=value)
            assert len(trace)==1
        for kind in (0,0x1000,0x4000,0x8000,0xa000):
            trace,_=d.fault('existing target of any type '+str((index,kind)),45,index,2,result=0,stat_at=24,stat_value=kind)
            assert len(trace)==1 and not cleanup_rows(trace)

def temporary_failure_cases(d):
    for index in range(3):
        for phase in (46,47,48,49):
            for error in (-4,-5,-13):
                trace,_=d.fault('temp preparation errno '+str((phase,index,error)),phase,index,5,result=error)
                assert cleanup_names(trace)==list(TEMPS[:index])
                assert not any(row['phase']==54 for row in trace)
                no_retry(trace,phase,index)
        for phase in (46,48):
            trace,_=d.fault('temp preverify identity '+str((phase,index)),phase,index,5,result=0,stat_at=8,stat_value=20)
            assert cleanup_names(trace)==list(TEMPS[:index])
        for phase in (50,51):
            for error in (-4,-5):
                trace,_=d.fault('postopen metadata error '+str((phase,index,error)),phase,index,5,result=error)
                assert cleanup_names(trace)==list(TEMPS[:index])
                assert [row['phase'] for row in trace[:2]]==[phase,54]
                no_retry(trace,phase,index)
        for at,value in ((24,0),(24,0x4000),(24,0xa000),(16,0),(16,2),(16,MASK)):
            trace,_=d.fault('opened type/link refusal '+str((index,at,value)),50,index,5,result=0,stat_at=at,stat_value=value)
            assert cleanup_names(trace)==list(TEMPS[:index]) and trace[1]['phase']==54
        trace,_=d.fault('postopen root identity '+str(index),51,index,5,result=0,stat_at=0,stat_value=18)
        assert cleanup_names(trace)==list(TEMPS[:index]) and trace[1]['phase']==54
        for phase in (52,53):
            for error in (-5,-28,*((0,) if phase==52 else ())):
                trace,_=d.fault('write/sync failure '+str((phase,index,error)),phase,index,5,result=error)
                assert cleanup_names(trace)==[TEMPS[index],*TEMPS[:index]]
                current_unlink=next(j for j,row in enumerate(trace) if row['phase']==61)
                close=next(j for j,row in enumerate(trace) if row['phase']==54)
                assert current_unlink<close
                assert all(j>close for j,row in enumerate(trace) if row['phase']==61 and row['clean_index']<index)
        for error in (-4,-5,-9,MASK):
            trace,_=d.fault('Drop close result ignored '+str((index,error)),54,index,0,result=error)
            no_retry(trace,54,index)

def publication_failure_cases(d):
    for index in range(3):
        for phase in (55,56):
            for error in (-4,-5,-13):
                trace,_=d.fault('publication failure '+str((phase,index,error)),phase,index,5 if index==0 else 11,result=error)
                assert cleanup_names(trace)==list(TEMPS[index:])
                assert not any(row['phase'] in (54,57,58,59) for row in trace)
                no_retry(trace,phase,index)
        trace,_=d.fault('rename preverify identity '+str(index),55,index,5 if index==0 else 11,
                         result=0,stat_at=8,stat_value=20)
        assert cleanup_names(trace)==list(TEMPS[index:])
        for phase in (57,58,59):
            for error in (-5,-13,*((-4,) if phase!=58 else ())):
                trace,_=d.fault('postrename unknown '+str((phase,index,error)),phase,index,11,result=error)
                assert len(trace)==1 and not cleanup_rows(trace)
        for phase in (57,59):
            trace,_=d.fault('postrename changed root '+str((phase,index)),phase,index,11,result=0,stat_at=24,stat_value=0x8000)
            assert len(trace)==1 and not cleanup_rows(trace)

def retry_and_cleanup_cases(d):
    for index in range(3):
        for phase,action in ((52,11),(53,12),(58,20)):
            _,cached=d.cache[(phase,index)]
            current=copy_state(cached);d.observation(action,current);put(current[2],RESULT,-4)
            returned,after=d.invoke('EINTR only repeats original action '+str((phase,index)),current,action,atomic=True)
            assert get(after[2],PHASE)==phase
        action,cached=d.cache[(52,index)]
        current=copy_state(cached);d.observation(action,current);put(current[2],RESULT,1)
        returned,after=d.invoke('positive short write '+str(index),current,11)
        assert get(after[2],OFFSET)==1 and get(after[2],IO_LENGTH)==get(current[2],IO_LENGTH)-1
        trace,_=d.walk('finish short write '+str(index),after,returned,0)
        assert trace[0]['phase']==52 and trace[0]['offset']==1
        current=copy_state(cached);d.observation(action,current);put(current[2],RESULT,get(current[2],IO_LENGTH)+1)
        d.invoke('write count exceeds slice '+str(index),current,0xffffffff,atomic=True)
    for primary_phase,primary_index,code,order in ((52,2,5,(2,0,1)),(56,1,11,(1,2))):
        for stage in (60,61):
            for chosen in order:
                for failure in (-4,-5):
                    hit=[False]
                    def patch(row,values,applied):
                        if not hit[0] and row['phase']==stage and row['clean_index']==chosen:
                            hit[0]=True;put(values[2],RESULT,failure);return True
                        return False
                    trace,_=d.fault('ignored cleanup errno '+str((primary_phase,stage,chosen,failure)),
                                    primary_phase,primary_index,code,patch=patch)
                    assert hit[0]
                    expected=[i for i in order if not(stage==60 and i==chosen)]
                    assert cleanup_names(trace)==[TEMPS[i] for i in expected]
                if stage==61:continue
                hit=[False]
                def changed_root(row,values,applied):
                    if not hit[0] and row['phase']==60 and row['clean_index']==chosen:
                        hit[0]=True;put(values[2],STAT+8,20);return True
                    return False
                trace,_=d.fault('ignored cleanup identity '+str((primary_phase,chosen)),primary_phase,primary_index,code,patch=changed_root)
                assert hit[0] and cleanup_names(trace)==[TEMPS[i] for i in order if i!=chosen]
    # Capture real policy-produced cleanup/failed-close continuations for strict
    # private-state checks. These remain injected-phase state, not disk state.
    action,values=d.cache[(52,2)];values=copy_state(values);d.observation(action,values);put(values[2],RESULT,-5)
    action,values=d.invoke('private continuation seed',values,4)
    continuation={}
    for count in range(12):
        phase=get(values[2],PHASE)
        if phase in (60,61,54):continuation.setdefault(phase,(action,copy_state(values)))
        if action==15:break
        current=copy_state(values);d.observation(action,current)
        action,values=d.invoke('private continuation seed '+str(count),current)
    assert set(continuation)=={54,60,61}
    return continuation

def private_shape_cases(d,continuation):
    cached=dict(d.cache)
    for phase,value in continuation.items():cached[(phase,2)]=value
    for phase in range(42,62):
        action,values=cached[(phase,0)] if (phase,0) in cached else cached[(phase,2)]
        changes=[(OP,0),(OP,6),(OP,1<<32),(OP,MASK),(INDEX,3),(INDEX,MASK),
                 (PUBLISHED,3),(PUBLISHED,MASK),(SNAPSHOT,MAXIMUM+1),(LEDGER,1<<63),(JOURNAL,MASK)]
        if phase<55:changes.append((PUBLISHED,1))
        if 55<=phase<=59:changes.append((INDEX,1))
        for at,value in changes:
            current=copy_state(values);put(current[2],at,value)
            d.invoke('private common refusal '+str((phase,at,value)),current,0xffffffff,atomic=True)
    for phase in (42,52,53):
        action,values=d.cache[(phase,0)]
        changes={42:((LENGTH,0),(LENGTH,MASK)),52:((OFFSET,3),(OFFSET,MASK),(IO_LENGTH,0),(IO_LENGTH,MASK),(NEXT,0)),
                 53:((OFFSET,0),(OFFSET,MASK),(IO_LENGTH,1),(IO_LENGTH,MASK),(NEXT,MASK))}[phase]
        for at,value in changes:
            current=copy_state(values);put(current[2],at,value)
            d.invoke('private progress refusal '+str((phase,at,value)),current,0xffffffff,atomic=True)
    for phase,(action,values) in continuation.items():
        changes=[(ERROR,0),(ERROR,1),(ERROR,1<<32),(ERROR,MASK)]
        if phase==54:changes += [(CLOSE_NEXT,2),(CLOSE_NEXT,MASK),(ERROR,11)]
        else:changes += [(CLEAN_INDEX,3),(CLEAN_INDEX,MASK),(CLEAN_END,0),(CLEAN_END,4),
                         (CLEAN_END,MASK),(CLEAN_NEXT,2),(CLEAN_NEXT,MASK),(ERROR,11)]
        for at,value in changes:
            current=copy_state(values);put(current[2],at,value)
            d.invoke('private cleanup refusal '+str((phase,at,value)),current,0xffffffff,atomic=True)
    action,values=d.cache[(43,0)]
    for out_size in (0,1,OUT-1):
        current=(values[0],bytearray(out_size),bytearray(values[2]))
        d.invoke('short output '+str(out_size),current,0xffffffff,atomic=True)
    for work_size in (0,1,1023):
        current=(values[0],bytearray(values[1]),bytearray(work_size))
        d.invoke('short work '+str(work_size),current,0xffffffff,atomic=True)

def helper_cases(d):
    e=d.engine
    for index in range(3):
        for temporary in (False,True):
            out=bytearray(b'\xa5'*OUT)
            result,after=e.call('exact fixed names '+str((index,temporary)),
                'durable_journal_initialize_names',[out,index,temporary],'pure_initialize_helper')
            assert result==0 and name(after[0],COMPONENT)==TEMPS[index]
            assert name(after[0],LEAF)==(TEMPS if temporary else ACTIVE)[index]
            expected=bytearray(out)
            for at,value in ((COMPONENT,TEMPS[index]+b'\0'),(LEAF,(TEMPS if temporary else ACTIVE)[index]+b'\0')):
                expected[at:at+len(value)]=value
            assert after[0]==expected
    for index in (3,1<<32,MASK):
        out=bytearray(b'\xa5'*OUT)
        result,after=e.call('bad name index '+str(index),'durable_journal_initialize_names',
            [out,index,False],'pure_initialize_helper')
        assert result==0xffffffff and after[0]==out
    for size in (0,OUT-1):
        out=bytearray(size)
        result,after=e.call('short name destination '+str(size),'durable_journal_initialize_names',
            [out,0,True],'pure_initialize_helper')
        assert result==0xffffffff and after[0]==out
    # The Rust method accepts a bundle object, independently of the wire header.
    # Exercise its capacity-before-root-verify entry without framing termination.
    for index in range(3):
        _,out,work=header_state()
        put(work,OP,5)
        for at,value in zip((SNAPSHOT,LEDGER,JOURNAL),(0,0,0)):put(work,at,value)
        put(work,(SNAPSHOT,LEDGER,JOURNAL)[index],MAXIMUM+1)
        root_stat(work,-5)
        result,after=e.call('method capacity before filesystem '+str(index),
            'durable_journal_initialize_begin',[out,work],'pure_initialize_helper')
        assert result==15 and struct.unpack_from('<I',after[0],REPLY+4)[0]==10
        assert get(after[1],END)==0 and name(after[0],LEAF)==b'journal.hbj'

def legacy_phase10_cases(d,baseline_engine):
    cases=[]
    for operation in (0,1,2,3,4,7,0xffffffff):
        for lengths in ((0,0,0),(MAXIMUM,MAXIMUM,MAXIMUM),(MASK,MASK,MASK)):
            cases.append(header_state(lengths,operation=operation))
    for result in (0,1,31,33,1<<63,MASK):
        cases.append(header_state(operation=1,result=result))
    for magic in (b'\0'*4,b'HJQ2',b'HHQ1'):
        cases.append(header_state(operation=1,magic=magic))
    for index,values in enumerate(cases):
        label='unchanged legacy phase10 '+str(index)
        old,old_after=baseline_engine.call(label,'durable_journal_step',values,'legacy_baseline')
        new,new_after=d.engine.call(label,'durable_journal_step',values,'legacy_candidate')
        assert (new,new_after)==(old,old_after),label
    d.report['legacy_phase10_complete_state_comparisons']=len(cases)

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
    report={'schema':'heptabao.initialize-empty-injected-phases.v1','status':'RUNNING','cases':[],
        'scope':{'real_filesystem_operations':False,'syscall_results_and_metadata':'injected',
            'real_original_rust_backend_differential':False,
            'direct_helper_native_execution':False,'native_entry':'durable_journal_step only',
            'payloads':'sizes only; no claim of actual sealed bytes or 192MiB capture',
            'generic_fd_owner_proof':False,'baseline_original_rust_commit':'79b533f09156fccae5c84d5880c50c1f55ad1e45'},
        'budgets':{'core_steps_per_call':8000000,'core_memory_bytes':16*1024*1024,'core_call_depth':256}}
    started=time.monotonic();baseline_report={'cases':[]}
    try:
        assert sha(pins[args.baseline.resolve()])==BASELINE_SHA
        assert sha(pins[args.reference_fixture.resolve()])==ENGINE_SHA
        for name,expected in ORIGINAL.items():assert sha(pins[repo/name])==expected,name
        generated=runpy.run_path(str(args.generator.resolve()),run_name='initialize_source_integrity_only')
        regenerated='\n'.join(generated['code']).encode()
        assert regenerated==pins[source],'source does not exactly reproduce generator'
        document=_parse_assembly_document(pins[source]);core=verify_program(document)
        baseline=_parse_assembly_document(pins[args.baseline.resolve()]);baseline_core=verify_program(baseline)
        original={f['name']:f for f in baseline['functions']};current={f['name']:f for f in document['functions']}
        changed=sorted(n for n,f in original.items() if current.get(n)!=f)
        assert changed==['durable_journal_phase_10','durable_journal_step'],changed
        assert len(current)==117 and len(original)==67,(len(current),len(original))
        fragments=lambda raw:{m[1].decode():m[0] for m in re.finditer(rb'(?ms)^fn ([^(]+).*?^end(?:\n|$)',raw)}
        oldraw,newraw=fragments(pins[args.baseline.resolve()]),fragments(pins[source])
        assert all(oldraw[n]==newraw[n] for n in original if n not in changed)
        report.update(source_sha256=sha(pins[source]),complete_core_sha256=core.sha256,
            function_count=len(current),baseline_function_count=67,baseline_functions_byte_unchanged=65,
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
        spec=importlib.util.spec_from_file_location('initialize_checked_phase_engine',args.reference_fixture)
        reference=importlib.util.module_from_spec(spec);spec.loader.exec_module(reference)
        engine=reference.Engine(core,document,native,report)
        baseline_engine=reference.Engine(baseline_core,baseline,None,baseline_report)
        driver=Driver(engine)
        success_cases(driver)
        helper_cases(driver)
        entry_failure_cases(driver)
        temporary_failure_cases(driver)
        publication_failure_cases(driver)
        continuation=retry_and_cleanup_cases(driver)
        private_shape_cases(driver,continuation)
        legacy_phase10_cases(driver,baseline_engine)
        assert all(path.read_bytes()==raw for path,raw in pins.items()),'source drift during verification'
        report['toolchain']=verify_toolchain(selected)
        report['status']='PASS'
    except BaseException as exc:
        report.update(status='FAIL',error=repr(exc),traceback=traceback.format_exc())
        raise
    finally:
        report.update(elapsed_seconds=time.monotonic()-started,case_count=len(report['cases']),
            candidate_step_calls=sum(row['function']=='durable_journal_step' for row in report['cases']),
            direct_helper_calls=sum(row['category']=='pure_initialize_helper' for row in report['cases']),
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
