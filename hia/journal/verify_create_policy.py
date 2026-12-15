"""Synthetic create_new phases in full Core/native plus original Rust Path/Vec.

This file performs no filesystem creation, cleanup or enumeration. Actual
FileBackend sessions are separate. Every supplied errno/dirent is test input.
"""
from pathlib import Path
from hashlib import sha256
import argparse, ctypes, json, os, random, re, struct, subprocess, sys, time, traceback

MASK=(1<<64)-1
OUT,COMPONENT,REPLY,LEAF,STAT=262208,131072,262176,262192,256
MODE,CURSOR,MISSING,CAP,USED,POS,STATUS=160,168,176,184,192,200,208
def sha(raw):return sha256(raw).hexdigest()
def get(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)

def state(path=b'/fixture/parent/child',phase=0,result=0,mode=1,index=36):
    out,work=bytearray(b'\xa5'*OUT),bytearray(1024)
    out[:len(path)]=path;out[len(path)]=0;out[LEAF:LEAF+12]=b'journal.hbj\0'
    for at,value in {0:phase,56:len(path),64:1,72:17,80:19,96:result,152:index,
                     MODE:mode,CURSOR:len(path),MISSING:0,CAP:768}.items():put(work,at,value)
    for at,value in {0:17,8:19,24:0x4000}.items():put(work,STAT+at,value)
    return path,out,work

def record(name,kind=0):
    size=(20+len(name)+7)&~7
    return struct.pack('<QqHB',MASK,-(1<<63),size,kind)+name+b'\0'+bytes(size-20-len(name))

class Engine:
    def __init__(self,core,document,native,report):
        self.core,self.native,self.report=core,native,report
        self.functions={f['name']:f for f in document['functions']}
    def call(self,label,name,args,category):
        from hepta.hia_program_runtime import _Machine,_Owner,_View
        machine=_Machine(self.core,8000000,16*1024*1024,None,256)
        actual,owners,views,before,positions=[],[],[],[],[]
        for i,(formal,value) in enumerate(zip(self.functions[name]['params'],args,strict=True)):
            if formal['type'] in ('readbuf','mutbuf'):
                owner=_Owner(-i-1,bytearray(value));view=_View(owner,formal['type']=='mutbuf')
                positions.append(i);owners.append(owner);views.append(view);before.append(bytes(value));actual.append(view)
            else:actual.append(value)
        returned=machine.invoke(machine.functions[name],actual);after=[bytes(o.data) for o in owners]
        assert len(returned)==1 and not machine.owners and not machine.chains,label
        assert machine.loans_started==machine.loans_ended and all(o.active and v.active for o,v in zip(owners,views)),label
        for i,a,b in zip(positions,before,after):
            if self.functions[name]['params'][i]['type']=='readbuf':assert a==b,label
        compared=self.native is not None and name=='durable_journal_step'
        if compared:
            buffers=[ctypes.create_string_buffer(a,max(1,len(a))) for a in before]
            result=self.native._entry(*[x for b,a in zip(buffers,before) for x in (b,len(a))])
            assert result==returned[0] and [b.raw[:len(a)] for b,a in zip(buffers,before)]==after,label
        resources=machine.report(name,'returned',returned,external_roots=tuple(owners))['resources']
        self.report['cases'].append({'label':label,'category':category,'function':name,'result':returned[0],
            'input_sha256':[sha(a) for a in before],'output_sha256':[sha(a) for a in after],
            'native_compared':compared,'resources':resources})
        return returned[0],after
    def step(self,label,values,action=None,phase=None,status=None,pending=None,atomic=False):
        result,after=self.call(label,'durable_journal_step',values,'injected_phase')
        if action is not None:assert result==action,(label,result,action)
        if phase is not None:assert get(after[2],0)==phase,(label,get(after[2],0),phase)
        if status is not None:assert after[1][REPLY:REPLY+4]==b'HJR1' and struct.unpack_from('<I',after[1],REPLY+4)[0]==status,label
        if pending is not None:assert get(after[2],STATUS)==pending,label
        if atomic:assert [bytes(x) for x in values]==after,label
        return after[0],bytearray(after[1]),bytearray(after[2])

def references(args,paths,vecs):
    requests=['P '+p.hex() for p in paths]+['V '+str(c)+' '+str(n) for c,n in vecs]
    raw=('\n'.join(requests)+'\n').encode()
    result=subprocess.run([str(args.std_oracle)],input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
        timeout=5,env={'PATH':'','LC_ALL':'C'})
    assert result.returncode==0 and not result.stderr,result.stderr
    lines=result.stdout.decode().splitlines();assert len(lines)==len(requests)
    assert all(line.startswith('P ') for line in lines[:len(paths)])
    assert all(line.startswith('V ') for line in lines[len(paths):])
    return [[int(x) for x in line[2:].split(',')] for line in lines[:len(paths)]],\
        [int(line[2:]) for line in lines[len(paths):]],\
        {'request_sha256':sha(raw),'stdout_sha256':sha(result.stdout),'path_cases':len(paths),'vec_cases':len(vecs),
         'runtime_PATH':'','timeout_seconds':5}

def original_standard_cases(engine,args):
    paths=[b'/',b'//',b'/./',b'/a',b'/a/',b'/a/.',b'/a/..',b'/a/./b',
           b'/a//./../b',b'/a//./../b//.',b'/anchor/new/.',b'/a/\xff/b',b'/a/\x00/b']
    rng=random.Random(0x435245415445)
    for _ in range(96):
        parts=[rng.choice((b'a',b'long-name',b'.',b'..',b'',b'\xfe')) for _ in range(rng.randrange(1,9))]
        paths.append(b'/' + b'/'.join(parts) + rng.choice((b'',b'/',b'//',b'/.',b'/..')))
    paths=list(dict.fromkeys(paths))
    vecs=[(0,0),(768,0),(768,24),(768,48),(768,768),(1536,24),(1536,768),
          (1536,1536),(24576,24575),(24576,24576),(49152,24575),(49152,49152)]
    ancestors,capacities,observation=references(args,paths,vecs)
    engine.report['original_standard_reference']=observation
    engine.report['original_standard_reference']['paths']=[]
    for path,ends in zip(paths,ancestors,strict=True):
        assert ends[0]==len(path) and len(ends)>=1,(path,ends)
        value,_=engine.call('Rust Path::parent '+path.hex(),'durable_journal_create_parent_end',
                            [path,len(path)],'rust_path_reference')
        assert value==(ends[1] if len(ends)>1 else 0),(path,value,ends)
        for index in (*range(len(ends)+2),MASK):
            value,_=engine.call('Rust Ancestors '+path.hex()+' #'+str(index),
                'durable_journal_create_ancestor_end',[path,len(path),index],'rust_path_reference')
            assert value==(ends[index] if index<len(ends) else 0),(path,index,value,ends)
        engine.report['original_standard_reference']['paths'].append({'path_hex':path.hex(),'ancestor_ends':ends})
    engine.report['original_standard_reference']['vectors']=[]
    for (capacity,length),expected in zip(vecs,capacities,strict=True):
        _,out,work=state();put(work,CAP,capacity);put(work,USED,length)
        out[COMPONENT:COMPONENT+length]=b'\x55'*length
        value,after=engine.call('Rust Vec::reserve '+str((capacity,length)),
            'durable_journal_enum_more',[out,work],'rust_vec_reference')
        assert value==25 and get(after[1],0)==40 and get(after[1],CAP)==expected
        assert after[0][COMPONENT:COMPONENT+length]==b'\x55'*length
        assert after[0][COMPONENT+length:COMPONENT+expected]==bytes(expected-length)
        assert after[0][:COMPONENT]==out[:COMPONENT] and after[0][COMPONENT+expected:]==out[COMPONENT+expected:]
        engine.report['original_standard_reference']['vectors'].append(
            {'capacity':capacity,'length':length,'actual_rust_capacity':expected})

def constructor_cases(e):
    for mode in (0,1):
        e.step('constructor admission mode '+str(mode),state(mode=mode),action=18,phase=25)
        e.step('exists then symlink_metadata '+str(mode),state(phase=25,mode=mode),action=1,phase=26)
        e.step('directory then independent guard '+str(mode),state(phase=26,mode=mode),action=1,phase=1)
        for error in (2,4,5,13,20,36):
            e.step('exists false '+str((mode,error)),state(phase=25,result=-error,mode=mode),
                action=21 if mode else 17,phase=33 if mode else 24,status=None if mode else 1)
        for error in (2,4,5,13):
            e.step('symlink_metadata failure '+str((mode,error)),state(phase=26,result=-error,mode=mode),action=17,phase=24,status=5)
        for kind in (0,0x8000,0xa000,0x1000):
            data=state(phase=26,mode=mode);put(data[2],STAT+24,kind)
            e.step('symlink_metadata type '+str((mode,kind)),data,action=17,phase=24,status=1)
    for mode in (2,1<<32,MASK):
        e.step('invalid private constructor mode '+str(mode),state(mode=mode),action=0xffffffff,atomic=True)
    e.step('root ancestor has no parent',state(path=b'/',phase=25,result=-2),action=1,phase=1)
    for path in (b'/anchor/a/b',b'/anchor/./a//b',b'/anchor/new/.',b'/anchor/a/../b'):
        data=e.step('begin ascent '+path.hex(),state(path=path,phase=25,result=-2),action=21,phase=33)
        observed=[]
        while get(data[2],CURSOR)>len(b'/anchor'):
            observed.append(bytes(data[1][COMPONENT:]).split(b'\0',1)[0])
            put(data[2],96,-2)
            data=e.step('mkdir ENOENT ascent '+path.hex()+' '+str(len(observed)),data)
            if get(data[2],0)!=33:break
        if get(data[2],0)==33:
            observed.append(bytes(data[1][COMPONENT:]).split(b'\0',1)[0]);put(data[2],96,-17)
            data=e.step('mkdir EEXIST checks is_dir '+path.hex(),data,action=22,phase=34)
            put(data[2],96,0)
            data=e.step('ancestor is_dir '+path.hex(),data)
        descending=[]
        while get(data[2],0)==35:
            candidate=bytes(data[1][COMPONENT:]).split(b'\0',1)[0];descending.append(candidate)
            put(data[2],96,-2 if path.endswith(b'/.') else 0)
            data=e.step('mkdir descent '+path.hex()+' '+str(len(descending)),data)
        assert observed and observed[0]==path
        if path==b'/anchor/new/.':
            assert observed==[path,b'/anchor'] and descending==[path]
            assert get(data[2],0)==24 and struct.unpack_from('<I',data[1],REPLY+4)[0]==5
        else:
            assert descending==list(reversed(observed[:-1])) and get(data[2],0)==1,(path,observed,descending)
        assert data[1][:len(path)]==path and data[1][LEAF:LEAF+12]==b'journal.hbj\0'
        e.report.setdefault('mkdir_candidate_traces',[]).append({'path_hex':path.hex(),
            'ascending_hex':[v.hex() for v in observed],'descending_hex':[v.hex() for v in descending]})
    for phase in (33,35):
        e.step('mkdir success '+str(phase),state(phase=phase),action=1,phase=1)
        e.step('mkdir only EEXIST stats '+str(phase),state(phase=phase,result=-17),action=22,phase=phase+1)
        for error in (1,4,5,13,20,36,*((2,) if phase==35 else ())):
            e.step('mkdir no errno retry '+str((phase,error)),state(phase=phase,result=-error),action=17,phase=24,status=5)
    for phase in (34,36):
        e.step('EEXIST actual directory '+str(phase),state(phase=phase),action=1,phase=1)
        for error in (2,4,5,13,20):
            e.step('EEXIST is_dir error '+str((phase,error)),state(phase=phase,result=-error),action=17,phase=24,status=5)
        for kind in (0,0x1000,0x8000,0xa000):
            data=state(phase=phase);put(data[2],STAT+24,kind)
            e.step('EEXIST non-directory '+str((phase,kind)),data,action=17,phase=24,status=5)
    invalid=[(MODE,0),(56,0),(56,131072),(56,MASK),(CURSOR,0),(CURSOR,MASK),
             (CURSOR,2),(MISSING,1),(MISSING,MASK)]
    for phase in range(33,37):
        for at,value in invalid:
            data=state(phase=phase);put(data[2],at,value)
            e.step('private create shape '+str((phase,at,value)),data,action=0xffffffff,atomic=True)
    for mode in (0,1):
        data=e.step('cleanup complete before entries '+str(mode),state(phase=32,index=35,mode=mode),
            action=4 if mode else 15,phase=37 if mode else 9,status=None if mode else 0)
        assert get(data[2],152)==36
    for phase,index,result,status in ((27,0,-5,5),(27,3,-5,4),(28,0,-5,5),(28,3,-5,11),(30,3,-5,11)):
        e.step('cleanup error before entries '+str((phase,index)),state(phase=phase,index=index,result=result),
            action=17,phase=24,status=status)

def enumeration_cases(e):
    e.step('entries first verify',state(phase=37),action=23,phase=38)
    for error in (4,5,13):
        e.step('entries verify syscall error '+str(error),state(phase=37,result=-error),action=17,phase=24,status=5)
    for offset,value in ((0,18),(8,20),(24,0x8000)):
        data=state(phase=37);put(data[2],STAT+offset,value)
        e.step('entries verify identity '+str(offset),data,action=17,phase=24,status=5)
    for flags in (0,0x10000,0x18000,0x7fffffff):
        data=e.step('F_GETFL preserves flags '+str(flags),state(phase=38,result=flags),action=24,phase=39)
        assert get(data[2],104)==flags
    for phase in (38,39):
        for error in (4,5,9,13,24):
            e.step('enumeration acquisition no retry '+str((phase,error)),state(phase=phase,result=-error),action=17,phase=24,status=5)
    for fd in (0,3,99):
        initial=state(phase=39,result=fd)
        for at in (CAP,USED,POS,STATUS):put(initial[2],at,MASK)
        data=e.step('scanfd independent initial buffer '+str(fd),initial,action=25,phase=40)
        assert get(data[2],CAP)==768 and all(get(data[2],at)==0 for at in (USED,POS,STATUS))
        assert data[1][COMPONENT:COMPONENT+768]==bytes(768)
        assert data[1][COMPONENT+768:]==initial[1][COMPONENT+768:]
    for error in (0,-2):
        data=state(phase=40,result=error);put(data[2],STAT+8,999)
        e.step('enumeration EOF no post verify '+str(error),data,action=26,phase=41,pending=0)
    for cap,used in ((768,0),(1536,48),(49152,24576)):
        data=state(phase=40,result=-4);put(data[2],CAP,cap);put(data[2],USED,used);put(data[2],POS,used)
        e.step('getdents EINTR reuses same buffer '+str((cap,used)),data,action=25,phase=40,atomic=True)
    for error in (1,5,9,13,22):
        e.step('getdents error closes scanfd first '+str(error),state(phase=40,result=-error),action=26,phase=41,pending=5)
    for status in (0,2,5):
        for result in (0,-4,-5,-9):
            data=state(phase=41,result=result);put(data[2],STATUS,status)
            finished=e.step('scanfd close result ignored '+str((status,result)),data,
                action=15 if status==0 else 17,phase=9 if status==0 else 24,status=status)
            assert get(finished[2],120)==(0 if status==0 else 1)
    for name in (b'a',b'...',b'.a',b'..a',b'\xff',b'\x80\xfe',b'non-UTF8-\xff'):
        for kind in (0,1,4,8,10,255):
            raw=record(b'.')+record(b'..')+record(name,kind)
            data=state(phase=40,result=len(raw));data[1][COMPONENT:COMPONENT+len(raw)]=raw
            result=e.step('first byte-name '+name.hex()+' dtype '+str(kind),data,action=26,phase=41,pending=2)
            assert get(result[2],USED)==len(raw) and get(result[2],POS)==len(raw)
    for raw in (record(b'.'),record(b'..'),record(b'.')+record(b'..')):
        data=state(phase=40,result=len(raw));data[1][COMPONENT:COMPONENT+len(raw)]=raw
        result=e.step('only dot names continue '+raw.hex(),data,action=25,phase=40)
        assert get(result[2],CAP)==1536 and get(result[2],USED)==len(raw) and get(result[2],POS)==len(raw)
        assert result[1][COMPONENT:COMPONENT+len(raw)]==raw
        assert result[1][COMPONENT+len(raw):COMPONENT+1536]==bytes(1536-len(raw))
    # Original next() stops immediately after its first non-dot. A later tail
    # is deliberately not admitted/inspected, even in this stricter profile.
    for tail in (b'x',b'\0'*23,struct.pack('<QqHB',1,0,24,0)+b'abcde'):
        raw=record(b'present')+tail;data=state(phase=40,result=len(raw))
        data[1][COMPONENT:COMPONENT+len(raw)]=raw
        result=e.step('first non-dot ignores unvisited tail '+str(len(tail)),data,action=26,phase=41,pending=2)
        assert get(result[2],POS)==len(record(b'present'))
    no_nul_24=struct.pack('<QqHB',1,0,24,0)+b'abcde'
    malformed=[('NUL exists only in following record',no_nul_24+record(b'.')),
               ('no NUL within declared record',no_nul_24),('empty name',record(b''))]
    for size in (0,1,19,20,23,25,65535):
        raw=bytearray(record(b'.'));struct.pack_into('<H',raw,16,size)
        malformed.append(('reclen '+str(size),bytes(raw)))
    for count in range(1,24):malformed.append(('visited partial tail '+str(count),record(b'.')+b'x'*count))
    for label,raw in malformed:
        data=state(phase=40,result=len(raw));data[1][COMPONENT:COMPONENT+len(raw)]=raw
        e.step('private malformed dirent '+label,data,action=0xffffffff,atomic=True)
    for count in (*range(1,24),769,1<<32,(1<<63)-1):
        e.step('private impossible getdents count '+str(count),state(phase=40,result=count),action=0xffffffff,atomic=True)
    for at,value in ((CAP,0),(CAP,131073),(CAP,MASK),(USED,769),(USED,MASK),(POS,1),(POS,MASK)):
        data=state(phase=40);put(data[2],at,value)
        e.step('private enum shape '+str((at,value)),data,action=0xffffffff,atomic=True)
    for phase in range(37,42):
        for at,value in ((MODE,0),(152,35),(152,MASK)):
            data=state(phase=phase);put(data[2],at,value)
            e.step('private enumeration admission '+str((phase,at,value)),data,action=0xffffffff,atomic=True)
    for status in (1,3,4,11,1<<32,MASK):
        data=state(phase=41);put(data[2],STATUS,status)
        e.step('private pending status '+str(status),data,action=0xffffffff,atomic=True)
    for which in (1,2):
        data=list(state());data[which]=data[which][:-1]
        e.step('short extent '+str(which),data,action=0xffffffff,atomic=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('repository','toolchain','source','rustc','original-library-sources','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--native-build',type=Path)
    args=parser.parse_args()
    args.output=args.output.resolve()
    if args.output.exists():raise FileExistsError(args.output)
    args.std_oracle=args.output.with_suffix('.std-oracle')
    if args.std_oracle.exists():raise FileExistsError(args.std_oracle)
    repo,source=args.repository.resolve(),args.source.resolve()
    os.environ['HEPTABAO_HIA_TOOLCHAIN']=str(args.toolchain.resolve())
    sys.path.insert(0,str(repo))
    from hia.tools.toolchain import load_toolchain,verify_toolchain
    selected=load_toolchain(args.toolchain)
    from hepta.hia_agent_assembly import _parse_assembly_document
    from hepta.hia_program import verify_program
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    directory=Path(__file__).resolve().parent
    standard_source=directory/'create_policy_std_oracle.rs'
    paths=[source,Path(__file__).resolve(),standard_source,args.rustc.resolve(),
           directory/'generate_durable_journal.py',directory/'baseline-policy.hepta']
    paths += [args.original_library_sources/name for name in ('rust-1.98-fs.rs','rust-1.98-unix-fs.rs',
        'rust-1.98-path.rs','rustix-1.1.6-linux-dir.rs')]
    paths += [repo/name for name in ('crates/heptabao-durable-service/src/backend.rs',
        'crates/heptabao-filesystem-guard/src/lib.rs','crates/heptabao-filesystem-guard/src/relative.rs')]
    pins={p:p.read_bytes() for p in paths}
    report={'schema':'heptabao.create-new-injected-phases.v1','status':'RUNNING','cases':[],
        'scope':{'real_filesystem_operations':False,'injected_errno_and_dirents':True,
            'original_rust_reference':'Rust 1.98 standard Path::ancestors/parent and Vec reserve/resize only',
            'direct_helper_native_execution':False,'native_entry':'durable_journal_step only',
            'malformed_dirent_refusal':'private profile: visited record contains a nonempty NUL-terminated name within reclen; reached nonzero short tail rejected',
            'generic_fd_owner_proof':False},
        'budgets':{'core_steps_per_call':8000000,'core_memory_bytes':16*1024*1024,
                   'core_call_depth':256,'rust_reference_runtime_seconds':5}}
    started=time.monotonic()
    try:
        document=_parse_assembly_document(pins[source]);core=verify_program(document)
        baseline=_parse_assembly_document(pins[directory/'baseline-policy.hepta']);verify_program(baseline)
        original={f['name']:f for f in baseline['functions']};current={f['name']:f for f in document['functions']}
        changed=sorted(n for n,f in original.items() if current.get(n)!=f)
        assert changed==['durable_journal_cleanup_prepare','durable_journal_phase_10','durable_journal_phase_25','durable_journal_step'],changed
        assert len(current)==117 and len(original)==47
        fragments=lambda raw:{m[1].decode():m[0] for m in re.finditer(rb'(?ms)^fn ([^(]+).*?^end(?:\n|$)',raw)}
        oldraw,newraw=fragments(pins[directory/'baseline-policy.hepta']),fragments(pins[source])
        assert all(oldraw[n]==newraw[n] for n in original if n not in changed)
        report.update(source_sha256=sha(pins[source]),complete_core_sha256=core.sha256,
            function_count=len(current),baseline_functions=47,baseline_functions_byte_unchanged=43,
            changed_baseline_functions=changed,added_functions=sorted(set(current)-set(original)))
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
                'complete_original_functions_verified':117,'entry':'durable_journal_step',
                'build_executable_sha256':receipt['executable_sha256']}
        assert sha(pins[args.rustc.resolve()])=='3690cc576ede140504698405d5d8fa3826aaadbe71699c6c4ed0a565d6f493e2'
        version=subprocess.check_output([str(args.rustc),'--version'],text=True)
        verbose=subprocess.check_output([str(args.rustc),'-vV'],text=True)
        assert version=='rustc 1.98.0 (88d9e12ae 2026-08-18)\n' and 'release: 1.98.0\n' in verbose
        command=[str(args.rustc),'--edition=2024','-C','opt-level=1',str(standard_source),'-o',str(args.std_oracle)]
        begin=time.monotonic();compiled=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
        report['standard_oracle_build']={'command':command,'elapsed_seconds':time.monotonic()-begin,
            'returncode':compiled.returncode,'stdout':compiled.stdout.decode(),'stderr':compiled.stderr.decode(),
            'rustc_version':version,'rustc_verbose_version':verbose}
        assert compiled.returncode==0,compiled.stderr
        pins[args.std_oracle]=args.std_oracle.read_bytes()
        report['standard_oracle_build']['executable_sha256']=sha(pins[args.std_oracle])
        engine=Engine(core,document,native,report)
        original_standard_cases(engine,args)
        constructor_cases(engine)
        enumeration_cases(engine)
        assert all(path.read_bytes()==raw for path,raw in pins.items())
        report['toolchain']=verify_toolchain(selected)
        report['status']='PASS'
    except BaseException as exc:
        report.update(status='FAIL',error=repr(exc),traceback=traceback.format_exc())
        raise
    finally:
        report.update(elapsed_seconds=time.monotonic()-started,case_count=len(report['cases']),
            injected_phase_case_count=sum(row['category']=='injected_phase' for row in report['cases']),
            native_comparison_count=sum(row['native_compared'] for row in report['cases']),
            original_path_helper_call_count=sum(row['category']=='rust_path_reference' for row in report['cases']),
            original_vector_case_count=sum(row['category']=='rust_vec_reference' for row in report['cases']),
            inputs={str(p):{'bytes':len(raw),'sha256':sha(raw)} for p,raw in pins.items()})
        with args.output.open('x') as stream:json.dump(report,stream,sort_keys=True,indent=2);stream.write('\n')
        print(json.dumps({key:report[key] for key in ('status','case_count','injected_phase_case_count',
            'native_comparison_count','original_path_helper_call_count','original_vector_case_count')}),flush=True)

if __name__=='__main__':main()
