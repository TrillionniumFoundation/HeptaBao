"""Complete checkpoint policy observations through the checked HIA entry.

Filesystem results and payload lengths are injected. Borrowed equality cases
use actual small byte arrays through that same entry. The independent paired
FileBackend sessions supply real filesystem, maximum-payload and durability
evidence; this matrix makes no such claim.
"""
from pathlib import Path
from hashlib import sha256
import argparse, gzip, importlib.util, json, os, re, runpy, struct, sys, time, traceback

MASK=(1<<64)-1
MAXIMUM=64<<20
OUT,COMPONENT,REQUEST,REPLY,LEAF,STAT=262208,131072,262144,262176,262192,256
PHASE,OP,LENGTH,OFFSET,NEXT,RESULT,FLAGS,END,IO_LENGTH=0,8,32,40,48,96,104,120,128
SNAPSHOT,LEDGER,JOURNAL,INDEX,PUBLISHED=216,224,232,240,248
ERROR,CLEAN_INDEX,CLEAN_END,CLEAN_NEXT,CLOSE_NEXT,LOAD_ERROR=400,408,416,424,432,440
EXPECTED=(448,456,464)
REPLACEMENT=(472,480,488)
GROUP,EQUAL,BORROWED=496,504,544
ACTIVE=(b'state.hbs',b'ledger.hbl',b'journal.hbj')
TEMPS=(b'state.tmp',b'ledger.tmp',b'journal.tmp')
BASELINE_SHA='25078b74706ca6404a3232229bb6e0f15610c9802a1681ed159101d27092b054'
ENGINE_SHA='5ec8c05ffb59bc8a66963c067314c3d80f337d3127689559f8959c816b1af06d'
EXPECTED_FUNCTION_COUNT=128
EXPECTED_ADDED_FUNCTIONS=tuple(sorted(
    ('durable_journal_checkpoint_'+name for name in (
      'length','equal','borrowed_compare','capture_next','header','load_begin',
      'publish_begin','after_load','after_initialize','step'))))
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
    for at,value in ((0,17),(8,19),(16,1),(24,0x4000)):put(work,STAT+at,value)
def file_stat(work,length=0,result=0):
    put(work,RESULT,result)
    for at,value in ((0,17),(8,29),(16,1),(24,0x8000),(48,length)):put(work,STAT+at,value)
def header_state(lengths=(3,4,2),operation=7,result=32,magic=b'HJQ1',mode=0):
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
        self.expected=(3,4,2);self.replacement=(5,0,7);self.current=self.expected
    def invoke(self,label,values,expected=None,atomic=False,category='injected_checkpoint_phase'):
        action,after=self.engine.call(label,'durable_journal_step',values,category)
        if expected is not None:assert action==expected,(label,action,expected)
        if atomic:assert [bytes(x) for x in values]==after,(label,'not atomic')
        return action,(after[0],bytearray(after[1]),bytearray(after[2]))
    def observation(self,action,values):
        out,work=values[1:];index=get(work,INDEX);phase=get(work,PHASE)
        if action==32:out[COMPONENT:COMPONENT+24]=struct.pack('<3Q',*self.replacement);put(work,RESULT,24)
        elif action==33:put(work,RESULT,get(work,LENGTH))
        elif action==4:root_stat(work)
        elif action==8:file_stat(work,self.current[index] if phase in (77,79) else 0)
        elif action==7:put(work,RESULT,3)
        elif action==13:put(work,RESULT,max(0,self.current[index]-get(work,OFFSET)))
        elif action==34:put(work,RESULT,1)
        elif action==11:put(work,RESULT,get(work,IO_LENGTH))
        elif action in (12,19,20,28,29):put(work,RESULT,0)
        else:raise AssertionError(('unexpected action',action,phase))
    def descriptor(self,action,values):
        out,work=values[1:]
        return {'action':action,'phase':get(work,PHASE),'index':get(work,INDEX),
            'group':get(work,GROUP),'equality':get(work,EQUAL),'published':get(work,PUBLISHED),
            'leaf':name(out,LEAF).decode(errors='backslashreplace'),
            'temporary':name(out,COMPONENT).decode(errors='backslashreplace'),
            'flags':get(work,FLAGS),'offset':get(work,OFFSET),'remaining':get(work,IO_LENGTH),
            'cleanup_index':get(work,CLEAN_INDEX),'cleanup_end':get(work,CLEAN_END)}
    def walk(self,label,values,action,expected_status,patch=None,cache=False,max_steps=192):
        trace=[];applied=[]
        for step in range(max_steps):
            if action==15:break
            assert action not in (0xffffffff,16,17,27,30,31),(label,'method/owner escaped',action)
            values=copy_state(values);row=self.descriptor(action,values)
            if cache:self.cache.setdefault((row['phase'],row['index'],row['group']),(action,copy_state(values)))
            self.observation(action,values)
            changed=patch(row,values,applied) if patch is not None else False
            if changed:applied.append({'step':step,'phase':row['phase'],'index':row['index'],
                'result_u64':str(get(values[2],RESULT)),'stat_sha256':sha(values[2][STAT:STAT+144])})
            row['observation_u64']=str(get(values[2],RESULT))
            action,values=self.invoke(label+' step '+str(step),values)
            row['returned_action']=action;trace.append(row)
        else:raise AssertionError((label,'phase loop did not terminate'))
        assert action==15 and values[1][REPLY:REPLY+4]==b'HJR1',(label,action)
        assert status(values)==expected_status,(label,status(values),expected_status)
        assert get(values[1],REPLY+8)==0,(label,'checkpoint ACK carried a load body')
        assert get(values[2],END)==0 and get(values[2],OP)==7 and get(values[2],BORROWED)==0
        assert name(values[1],LEAF)==b'journal.hbj',(label,'journal target not restored')
        self.report.setdefault('scenarios',[]).append({'label':label,'status':expected_status,
            'injected_observations':applied,'actions':trace,'output_sha256':[sha(bytes(v)) for v in values]})
        return trace,values
    def success(self,label,expected=(3,4,2),replacement=(5,0,7),cache=False,patch=None,expected_status=0,current=None):
        self.expected,self.replacement,self.current=expected,replacement,expected if current is None else current
        action,values=self.invoke(label+' header',header_state(expected),32)
        return self.walk(label,values,action,expected_status,cache=cache,patch=patch)
    def fault(self,label,phase,index,expected_status,*,result=-5,stat_at=None,stat_value=0,patch=None,group=1):
        self.expected,self.replacement,self.current=(3,4,2),(5,0,7),(3,4,2)
        action,values=self.cache[(phase,index,group)];initial=[False]
        def apply(row,current,applied):
            if not initial[0]:
                initial[0]=True;assert row['phase']==phase and row['index']==index
                put(current[2],RESULT,result)
                if stat_at is not None:put(current[2],STAT+stat_at,stat_value)
                return True
            return patch(row,current,applied) if patch is not None else False
        trace,after=self.walk(label,values,action,expected_status,patch=apply)
        assert initial[0]
        return trace,after

def mutation_rows(trace):return [r for r in trace if r['action'] in (11,12,19,20,28)]
def assert_load_prefix(trace,lengths):
    expected=[]
    for length in lengths:expected += [4,4,7,8,4,8]+([13,13] if length else [13])+[34,29]
    expected += [4]
    observed=[row['action'] for row in trace if 74<=row['phase']<=83]
    assert observed==expected,(observed,expected)
    assert [r['leaf'].encode() for r in trace if r['phase']==76]==list(ACTIVE)
    assert all(r['flags']==0xA0800 for r in trace if r['phase']==76)

def success_cases(d):
    for label,expected,replacement in (
        ('nonempty expected empty ledger replacement',(3,4,2),(5,0,7)),
        ('all empty',(0,0,0),(0,0,0)),('grow all',(0,0,0),(9,17,33)),
        ('shrink all',(31,17,9),(0,0,0)),
        ('metadata-only inclusive maximum',(MAXIMUM,)*3,(MAXIMUM,)*3)):
        trace,after=d.success(label,expected,replacement,cache=label.startswith('nonempty'))
        assert [row['action'] for row in trace[:7]]==[32]+[33]*6
        captures=[(r['group'],r['index']) for r in trace if r['phase']==73]
        assert captures==[(g,i) for g in range(2) for i in range(3)]
        assert_load_prefix(trace,expected)
        first_mutation=next(i for i,r in enumerate(trace) if r['action']==19)
        assert sum(r['phase']==83 for r in trace[:first_mutation])==1
        assert sum(r['phase']==81 for r in trace[:first_mutation])==3
        assert all(r['action']!=27 for r in trace),'checkpoint must not require active targets absent'
        expected_publication=[4]
        for length in replacement:expected_publication += [4,19,4,7,8,4]+([11] if length else [])+[12,29]
        expected_publication += [4,28,4,20,4]*3
        observed=[r['action'] for r in trace if r['phase']>=84]
        assert observed==expected_publication,(label,observed,expected_publication)
        renames=[r for r in trace if r['phase']==95]
        assert [(r['temporary'].encode(),r['leaf'].encode()) for r in renames]==list(zip(TEMPS,ACTIVE))
        assert all(r['flags']==0xA88C1 for r in trace if r['phase']==88)
        assert get(after[2],PUBLISHED)==3
    d.expected,d.replacement,d.current=(3,4,2),(5,0,7),(3,4,2)

def framing_cases(d):
    for index in range(3):
        for length in (MAXIMUM+1,1<<32,1<<63,MASK):
            lengths=[0,0,0];lengths[index]=length
            action,after=d.invoke('expected capacity before extra table '+str((index,length)),header_state(lengths),17)
            assert status(after)==10 and get(after[2],END)==1 and get(after[2],136)==0
            action,values=d.invoke('replacement capacity header '+str((index,length)),header_state(),32)
            values[1][COMPONENT:COMPONENT+24]=struct.pack('<3Q',*lengths);put(values[2],RESULT,24)
            action,after=d.invoke('replacement capacity before all captures '+str((index,length)),values,17)
            assert status(after)==10 and get(after[2],END)==1 and get(after[2],136)==0
    for result in (-5,-4,0,1,23,25,MASK):
        action,values=d.invoke('partial table header '+str(result),header_state(),32)
        put(values[2],RESULT,result)
        action,after=d.invoke('partial replacement table '+str(result),values,17)
        assert status(after)==0x80030001 and get(after[2],END)==1 and get(after[2],136)==64
    for group in range(2):
        for index in range(3):
            _,values=d.cache[(73,index,group)]
            for result in (-5,-4,0,1,MAXIMUM+1,MASK):
                if result&MASK==get(values[2],LENGTH):continue
                current=copy_state(values);put(current[2],RESULT,result)
                action,after=d.invoke('partial body '+str((group,index,result)),current,17)
                assert status(after)==0x80030001 and get(after[2],136)==64 and get(after[2],END)==1

def load_failure_cases(d):
    for phase in (74,75,78,83):
        for index in ((2,) if phase==83 else range(3)):
            for error in (1,4,5,9,75):
                trace,_=d.fault('root errno '+str((phase,index,error)),phase,index,5,result=-error)
                assert not mutation_rows(trace)
            for at,value in ((0,18),(8,20),(24,0x8000),(24,0x1000)):
                expected=1 if phase in (74,83) else 5
                trace,_=d.fault('root identity '+str((phase,index,at,value)),phase,index,expected,
                               result=0,stat_at=at,stat_value=value)
                assert not mutation_rows(trace)
    for index in range(3):
        for error in (2,1,4,5,9,13,20,21,40):
            trace,_=d.fault('open errno '+str((index,error)),76,index,3 if error==2 else 5,result=-error)
            assert len(trace)==1 and not mutation_rows(trace)
        for phase in (77,79):
            for error in (4,5,9,75):
                trace,_=d.fault('file metadata errno '+str((phase,index,error)),phase,index,5,result=-error)
                assert [r['phase'] for r in trace]==[phase,82]
        for kind in (0,0x1000,0x2000,0x4000,0xA000,0xC000):
            for phase in (77,79):
                trace,_=d.fault('file type '+str((phase,index,kind)),phase,index,5 if phase==77 else 4,
                    result=0,stat_at=24,stat_value=kind)
                assert [r['phase'] for r in trace]==[phase,82]
        for links in (0,2,MASK):
            trace,_=d.fault('guard link count '+str((index,links)),77,index,5,result=0,stat_at=16,stat_value=links)
            assert [r['phase'] for r in trace]==[77,82]
        for length in (MAXIMUM+1,1<<63,MASK):
            trace,_=d.fault('outer metadata capacity '+str((index,length)),79,index,10,result=0,stat_at=48,stat_value=length)
            assert [r['phase'] for r in trace]==[79,82]
        for error in (1,5,9,75):
            trace,_=d.fault('read errno '+str((index,error)),80,index,5,result=-error)
            assert [r['phase'] for r in trace]==[80,82]
        for count in (0,d.current[index]-1,d.current[index]+1):
            def eof_after_prefix(row,values,applied):
                if row['phase']==80 and row['index']==index:put(values[2],RESULT,0);return True
                return False
            trace,_=d.fault('read length discrepancy '+str((index,count)),80,index,4,result=count,
                           patch=eof_after_prefix)
            assert not mutation_rows(trace) and trace[-1]['phase']==82
        trace,_=d.fault('interrupted read retries '+str(index),80,index,0,result=-4)
        assert trace[0]['phase']==trace[1]['phase']==80
        for close_result in (0,-4,-5,-9):
            trace,_=d.fault('successful file close ignored '+str((index,close_result)),82,index,0,result=close_result)
            assert sum(r['phase']==82 and r['index']==index for r in trace)==1
    # Existing Rust checks nlink only inside the guard, before outer metadata.
    for index in range(3):
        trace,_=d.fault('nlink is not checked twice '+str(index),79,index,0,result=0,stat_at=16,stat_value=2)
        assert any(r['phase']==95 for r in trace)

def stale_precedence_cases(d):
    for index in range(3):
        def mismatch(row,values,applied):
            if row['phase']==81 and row['index']==index:put(values[2],RESULT,0);return True
            return False
        trace,_=d.success('byte mismatch only after complete read '+str(index),patch=mismatch,expected_status=9)
        assert_load_prefix(trace,(3,4,2));assert not mutation_rows(trace)
        assert trace[-1]['phase']==83
    for final_phase,final_index,expected_status in ((79,1,5),(80,2,5),(83,2,1)):
        def patch(row,values,applied):
            if row['phase']==81 and row['index']==0:put(values[2],RESULT,0);return True
            if row['phase']==final_phase and row['index']==final_index:
                if final_phase==83:put(values[2],STAT+8,999)
                else:put(values[2],RESULT,-5)
                return True
            return False
        trace,_=d.success('later original read failure wins over stale '+str(final_phase),patch=patch,expected_status=expected_status)
        assert not mutation_rows(trace)
    for mask in range(1,8):
        def mismatch(row,values,applied):
            if row['phase']==81 and mask&(1<<row['index']):put(values[2],RESULT,0);return True
            return False
        trace,after=d.success('cumulative mismatch '+str(mask),patch=mismatch,expected_status=9)
        assert len([r for r in trace if r['phase']==81])==3 and get(after[2],EQUAL)==0

def publication_cases(d):
    for phase in (84,85,87,90):
        for index in ((0,) if phase==84 else range(3)):
            trace,_=d.fault('publication verify error '+str((phase,index)),phase,index,5,result=-5)
            assert all(r['action']!=28 for r in trace)
    for index in range(3):
        for phase in (86,88,89,90):
            trace,_=d.fault('temporary acquisition error '+str((phase,index)),phase,index,5,result=-5)
            assert all(r['action']!=28 for r in trace)
        if index!=1:
            for result in (0,-5):
                trace,_=d.fault('temporary write error '+str((index,result)),91,index,5,result=result)
                assert all(r['action']!=28 for r in trace)
        trace,_=d.fault('temporary fsync error '+str(index),92,index,5,result=-5)
        assert all(r['action']!=28 for r in trace)
        for phase in (94,95):
            trace,_=d.fault('publication rename boundary '+str((phase,index)),phase,index,5 if index==0 else 11,result=-5)
            assert [r['temporary'].encode() for r in trace if r['phase']==100]==list(TEMPS[index:])
        for phase in (96,97,98):
            trace,_=d.fault('post-rename durability boundary '+str((phase,index)),phase,index,11,result=-5)
            assert all(r['phase']!=100 for r in trace)
        for phase in (92,97):
            trace,_=d.fault('fsync EINTR retains operation '+str((phase,index)),phase,index,0,result=-4)
            assert trace[0]['phase']==trace[1]['phase']==phase
        trace,_=d.fault('publication close ignored '+str(index),93,index,0,result=-9)
        assert sum(r['phase']==93 and r['index']==index for r in trace)==1
    # Cleanup errors cannot replace the original classification or halt later cleanup.
    for boundary,index,expected_status in ((95,0,5),(95,1,11),(91,2,5)):
        def cleanup(row,values,applied):
            if row['phase'] in (99,100):put(values[2],RESULT,-5);return True
            return False
        trace,_=d.fault('cleanup keeps prior error '+str((boundary,index)),boundary,index,expected_status,result=-5,patch=cleanup)
        assert trace and trace[-1]['phase'] in (99,100)

def progress_cases(d):
    for index in range(3):
        seen=[0]
        def read_fragment(row,values,applied):
            if row['phase']==80 and row['index']==index and row['offset']<d.current[index]:
                seen[0]+=1;put(values[2],RESULT,1);return True
            return False
        trace,_=d.success('one-byte read progress '+str(index),patch=read_fragment)
        assert seen[0]==(3,4,2)[index]
    for index in (0,2):
        seen=[0]
        def write_fragment(row,values,applied):
            if row['phase']==91 and row['index']==index:
                seen[0]+=1;put(values[2],RESULT,1);return True
            return False
        trace,_=d.success('one-byte replacement write progress '+str(index),patch=write_fragment)
        assert seen[0]==(5,0,7)[index]

def borrowed_equality_cases(d):
    lengths=(0,1,2,15,16,17,31,32,33,63,64,65,255,256,257)
    for index in range(3):
        for length in lengths:
            left=bytes((i*31+17)&255 for i in range(length))
            pairs=[('equal',left),('longer',left+b'!')]
            if length:
                pairs.append(('shorter',left[:-1]))
                for at in sorted({0,length//2,length-1}):
                    changed=bytearray(left);changed[at]^=0xff;pairs.append(('difference '+str(at),bytes(changed)))
            for label,right in pairs:
                work=bytearray(1024)
                for at,value in ((OP,7),(PHASE,81),(INDEX,index),(GROUP,1),(EQUAL,1),(BORROWED,1),
                    (EXPECTED[index],len(left)),((SNAPSHOT,LEDGER,JOURNAL)[index],len(right)),
                    (LENGTH,len(right)),(OFFSET,len(right)),(NEXT,len(right)),(IO_LENGTH,MAXIMUM+1-len(right))):put(work,at,value)
                d.invoke('borrowed bytes '+str((index,length,label)),(left,bytearray(right),work),
                    int(left==right),atomic=True,category='borrowed_checkpoint_equality')
    left,right=b'a',bytearray(b'a');work=bytearray(1024)
    for at,value in ((OP,7),(PHASE,81),(INDEX,0),(GROUP,1),(EQUAL,1),(BORROWED,1),
        (EXPECTED[0],1),(SNAPSHOT,1),(LENGTH,1),(OFFSET,1),(NEXT,1),(IO_LENGTH,MAXIMUM)):put(work,at,value)
    for at,value in ((PHASE,80),(INDEX,3),(GROUP,0),(EQUAL,2),(EXPECTED[0],2),(SNAPSHOT,2),
                     (NEXT,2),(OFFSET,0),(LENGTH,2),(IO_LENGTH,MAXIMUM+1)):
        current=(left,bytearray(right),bytearray(work));put(current[2],at,value)
        d.invoke('borrowed shape refusal '+str((at,value)),current,0xffffffff,atomic=True,
                 category='private_checkpoint_phase')

def private_shape_cases(d):
    for (phase,index,group),(action,values) in sorted(d.cache.items()):
        if phase<72:continue
        for at,value in ((OP,0),(OP,6),(INDEX,3),(GROUP,2),(EQUAL,2),(BORROWED,2),
                         *((at,MAXIMUM+1) for at in EXPECTED+REPLACEMENT)):
            current=copy_state(values);put(current[2],at,value)
            d.invoke('private checkpoint shape '+str((phase,index,group,at,value)),current,
                     0xffffffff,atomic=True,category='private_checkpoint_phase')
    _,values=d.cache[(84,0,1)]
    for at,value in ((INDEX,1),(INDEX,2),(PUBLISHED,1),(PUBLISHED,2)):
        current=copy_state(values);put(current[2],at,value)
        d.invoke('private replacement begins at first artifact '+str((at,value)),current,
                 0xffffffff,atomic=True,category='private_checkpoint_phase')
    for index in range(3):
        _,values=d.cache[(81,index,1)]
        for result in (2,-4,-5,MASK):
            current=copy_state(values);put(current[2],RESULT,result)
            d.invoke('private comparison boolean '+str((index,result)),current,0xffffffff,atomic=True,
                     category='private_checkpoint_phase')
    _,values=d.cache[(74,0,1)]
    for phase in (102,1<<32,MASK):
        current=copy_state(values);put(current[2],PHASE,phase)
        d.invoke('private unknown phase '+str(phase),current,0xffffffff,atomic=True,category='private_checkpoint_phase')
    for which,limit in ((1,OUT),(2,1024)):
        for size in (0,1,limit-1):
            current=list(copy_state(values));current[which]=bytearray(size)
            d.invoke('private short caller buffer '+str((which,size)),current,0xffffffff,atomic=True,
                     category='private_checkpoint_phase')

def legacy_phase10_cases(d,baseline_engine):
    cases=[]
    for operation in (0,1,2,3,4,5,6,9,0xffffffff):
        for lengths in ((0,0,0),(MAXIMUM,)*3,(MASK,)*3):cases.append(header_state(lengths,operation=operation))
    for result in (0,1,31,33,1<<63,MASK):cases.append(header_state(operation=1,result=result))
    for magic in (b'\0'*4,b'HJQ2',b'HHQ1'):cases.append(header_state(operation=1,magic=magic))
    for index,values in enumerate(cases):
        label='unchanged legacy complete state '+str(index)
        old,old_after=baseline_engine.call(label,'durable_journal_step',values,'legacy_baseline')
        new,new_after=d.engine.call(label,'durable_journal_step',values,'legacy_candidate')
        assert (new,new_after)==(old,old_after),label
    d.report['legacy_phase10_complete_state_comparisons']=len(cases)

def run_cases(driver,baseline_engine):
    success_cases(driver)
    framing_cases(driver)
    load_failure_cases(driver)
    stale_precedence_cases(driver)
    publication_cases(driver)
    progress_cases(driver)
    borrowed_equality_cases(driver)
    private_shape_cases(driver)
    legacy_phase10_cases(driver,baseline_engine)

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
    paths += [repo/name for name in ORIGINAL];pins={p:p.read_bytes() for p in paths}
    report={'schema':'heptabao.checkpoint-injected-phases.v1','status':'RUNNING','cases':[],
      'scope':{'real_filesystem_operations':False,'syscall_results_and_metadata':'injected',
        'real_original_rust_backend_differential':False,'direct_helper_native_execution':False,
        'native_entry':'durable_journal_step including guarded borrowed comparison',
        'payloads':'small actual equality arrays; maximum filesystem cases use length observations only',
        'generic_fd_owner_proof':False,'whole_durable_backend_replaced':False},
      'budgets':{'core_steps_per_call':8000000,'core_memory_bytes':16*1024*1024,'core_call_depth':256,
                 'module_runtime_seconds':180}}
    started=time.monotonic();baseline_report={'cases':[]}
    try:
        assert sha(pins[args.baseline.resolve()])==BASELINE_SHA
        assert sha(pins[args.reference_fixture.resolve()])==ENGINE_SHA
        for name,expected in ORIGINAL.items():assert sha(pins[repo/name])==expected,name
        generated=runpy.run_path(str(args.generator.resolve()),run_name='checkpoint_source_integrity_only')
        assert '\n'.join(generated['code']).encode()==pins[source]
        document=_parse_assembly_document(pins[source]);core=verify_program(document)
        baseline=_parse_assembly_document(pins[args.baseline.resolve()]);baseline_core=verify_program(baseline)
        original={f['name']:f for f in baseline['functions']};current={f['name']:f for f in document['functions']}
        changed=sorted(n for n,f in original.items() if current.get(n)!=f)
        assert changed==['durable_journal_phase_10','durable_journal_step'],changed
        assert len(current)==EXPECTED_FUNCTION_COUNT and len(original)==117
        assert set(current)-set(original)==set(EXPECTED_ADDED_FUNCTIONS)
        fragments=lambda raw:{m[1].decode():m[0] for m in re.finditer(rb'(?ms)^fn ([^(]+).*?^end(?:\n|$)',raw)}
        oldraw,newraw=fragments(pins[args.baseline.resolve()]),fragments(pins[source])
        assert all(oldraw[n]==newraw[n] for n in original if n not in changed)
        report.update(source_sha256=sha(pins[source]),complete_core_sha256=core.sha256,
            function_count=len(current),baseline_function_count=117,baseline_functions_byte_unchanged=115,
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
        spec=importlib.util.spec_from_file_location('checkpoint_checked_phase_engine',args.reference_fixture)
        reference=importlib.util.module_from_spec(spec);spec.loader.exec_module(reference)
        engine=reference.Engine(core,document,native,report)
        baseline_engine=reference.Engine(baseline_core,baseline,None,baseline_report)
        run_cases(Driver(engine),baseline_engine)
        assert time.monotonic()-started<180,'checkpoint injected matrix exceeded the 180-second module budget'
        assert all(path.read_bytes()==raw for path,raw in pins.items()),'source drift during verification'
        report['toolchain']=verify_toolchain(selected);report['status']='PASS'
    except BaseException as exc:
        report.update(status='FAIL',error=repr(exc),traceback=traceback.format_exc());raise
    finally:
        report.update(elapsed_seconds=time.monotonic()-started,case_count=len(report['cases']),
            candidate_step_calls=sum(row['function']=='durable_journal_step' for row in report['cases']),
            borrowed_equality_calls=sum(row['category']=='borrowed_checkpoint_equality' for row in report['cases']),
            private_abi_case_count=sum(row['category']=='private_checkpoint_phase' for row in report['cases']),
            native_comparison_count=sum(row['native_compared'] for row in report['cases']),
            baseline_core_calls=len(baseline_report['cases']),baseline_cases=baseline_report['cases'],
            scenario_count=len(report.get('scenarios',[])),
            injected_observation_count=sum(len(row['injected_observations']) for row in report.get('scenarios',[])),
            inputs={str(p):{'bytes':len(raw),'sha256':sha(raw)} for p,raw in pins.items()})
        opened=gzip.open(args.output,'xt',compresslevel=9) if args.output.suffix=='.gz' else args.output.open('x')
        with opened as stream:json.dump(report,stream,sort_keys=True,indent=2);stream.write('\n')
        print(json.dumps({key:report[key] for key in ('status','case_count','candidate_step_calls',
              'borrowed_equality_calls','native_comparison_count','baseline_core_calls','scenario_count')}),flush=True)

if __name__=='__main__':main()
