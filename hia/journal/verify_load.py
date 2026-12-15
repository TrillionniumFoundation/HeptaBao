"""Actual public load transport and original-Rust comparisons in private trees.

Python prepares fixture files and observes complete replies and syscalls.
The original backend and actual native ELF make all load decisions.
"""
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path
import argparse, ast, errno, importlib.util, json, os, re, select, shutil
import stat, struct, subprocess, sys, tempfile, threading, time, traceback, unittest

MAXIMUM, CHUNK, TIMEOUT = 64 << 20, 64 << 10, 5.0
MALFORMED = 0x80030001
LEAVES = ('state.hbs', 'ledger.hbl', 'journal.hbj')
TEMPS = ('state.tmp', 'ledger.tmp', 'journal.tmp')
CONFIG = FIXTURES = SUPPORT = None
Body = SMALL = None
ROWS, TRACES, SELECTED = [], [], []
PIN_BYTES = {}
BINDING = {'source_and_executables_unchanged':None}
SERIAL = 0

def sha(raw): return sha256(raw).hexdigest()
def identity(path):
    p=Path(path);raw=p.read_bytes()
    return {'path':str(p),'bytes':len(raw),'sha256':sha(raw)}
def configure_support(fixtures,initialize_fixtures):
    global FIXTURES,SUPPORT,Body,SMALL
    for module in (fixtures,initialize_fixtures):
        if module.MAXIMUM!=MAXIMUM or module.TIMEOUT!=TIMEOUT:
            raise ValueError('Shared fixture budgets differ')
    FIXTURES,SUPPORT=fixtures,initialize_fixtures
    Body,SMALL=SUPPORT.Body,SUPPORT.SMALL
def roles():
    return ('original-rust',) if getattr(CONFIG,'original_only',False) else ('original-rust','hia')
def packet(op=6,fields=(0,0,0),magic=b'HJQ1'):
    return struct.pack('<4sIQQQ',magic,op,*fields)
def bundle(*items): return SUPPORT.bundle(*items)
def reply(value):
    return {'status':value[0],'length':value[1],'body_hex':value[2].hex()}
def write_bodies(root,bodies):
    for leaf,body in zip(LEAVES,bodies):
        with (root/leaf).open('wb') as stream:
            for chunk in body.chunks(): stream.write(chunk)
        (root/leaf).chmod(0o600)
@contextmanager
def roots(bodies):
    with tempfile.TemporaryDirectory(prefix='load-',dir=CONFIG.output/'fixtures') as name:
        bases={role:Path(name)/('rust' if role=='original-rust' else 'native') for role in roles()}
        for base in bases.values():
            base.mkdir(mode=0o700);(base/'root').mkdir(mode=0o700)
            if bodies is not None: write_bodies(base/'root',bodies)
        yield bases

class Session:
    def __init__(self,exe,root,role,prefix=()):
        self.inner=FIXTURES.Session(exe,root,role=role,prefix=prefix,preexec=lambda:os.umask(0o077))
        self.proc,self.initial,self.role=self.inner.proc,self.inner.initial,role
    def read_exact(self,length,deadline):
        data=bytearray();fd=self.proc.stdout.fileno()
        while len(data)<length:
            left=deadline-time.monotonic()
            if left<=0 or not select.select([fd],[],[],left)[0]:
                raise TimeoutError(f'{self.role}: op6 whole-response deadline {len(data)}/{length}')
            part=os.read(fd,min(CHUNK,length-len(data)))
            if not part: raise EOFError(f'{self.role}: op6 reply {len(data)}/{length}')
            data.extend(part)
        return bytes(data)
    def response(self,bodies,expected,deadline,request):
        raw=self.read_exact(16,deadline)
        magic,status,length=struct.unpack('<4sIQ',raw)
        assert magic==b'HJR1',raw.hex()
        assert status==expected,(self.role,status,expected)
        assert length<=24+3*MAXIMUM,(self.role,length)
        h=sha256(raw);body_rows=[];lengths=[];compared=0
        if status==0:
            assert bodies is not None and len(bodies)==3
            prefix=self.read_exact(24,deadline);h.update(prefix)
            lengths=list(struct.unpack('<QQQ',prefix))
            assert all(n<=MAXIMUM for n in lengths),lengths
            assert length==24+sum(lengths),(length,lengths)
            assert lengths==[body.length for body in bodies],(lengths,[b.length for b in bodies])
            for body in bodies:
                body_hash=sha256();count=0
                for wanted in body.chunks():
                    actual=self.read_exact(len(wanted),deadline)
                    assert actual==wanted,('op6 body bytes differ',self.role,len(body_rows),count)
                    h.update(actual);body_hash.update(actual);count+=len(actual);compared+=len(actual)
                body_rows.append({'bytes':count,'sha256':body_hash.hexdigest()})
        else: assert length==0,('method or framing error has payload',status,length)
        answer={'status':status,'length':length,'artifact_lengths':lengths,
            'bodies':body_rows,'directly_compared_body_bytes':compared,
            'reply_sha256':h.hexdigest(),'reply_wire_bytes':16+length,
            'all_body_bytes_matched_common_expected_input':status==0}
        FIXTURES.OBSERVATIONS.append({'role':self.role,'operation':6,**answer,
            'request_bytes':len(request),'request_sha256':sha(request),
            'single_whole_response_deadline_seconds':TIMEOUT})
        return answer
    def load(self,bodies=None,expected=0,request=None,truncate_request=False):
        raw=packet() if request is None else request
        deadline=time.monotonic()+TIMEOUT
        self.inner.write(raw)
        if truncate_request:
            self.proc.stdin.close();self.proc.stdin=None
        return self.response(bodies,expected,deadline,raw)
    def initialize(self,bodies):
        def parts():
            yield struct.pack('<4sIQQQ',b'HJQ1',5,*[b.length for b in bodies])
            for body in bodies: yield from body.chunks()
        observation=SUPPORT.write_parts(self,parts())
        value=self.inner.receive(5);FIXTURES.OBSERVATIONS[-1].update(observation)
        return value
    def request(self,*args,**kwargs): return self.inner.request(*args,**kwargs)
    def finish(self,expected=0): return self.inner.finish(expected)
    def __enter__(self): return self
    def __exit__(self,*args): return self.inner.__exit__(*args)

def trace_prefix(label,role,injections):
    path=CONFIG.output/(label+'-'+role+'.strace')
    if path.exists(): raise FileExistsError(path)
    command=[str(CONFIG.strace),'-qq','-yy','-s','160','-o',str(path),'-e',
        'trace=read,write,close,open,openat,fcntl,flock,unlinkat,renameat,renameat2,fsync,fstat,newfstatat,statx,mmap,munmap']
    for injection in injections: command+=['-e','inject='+injection]
    return command,path
def quoted(line):
    return [ast.literal_eval(s) for s in re.findall(r'"(?:[^"\\]|\\.)*"',line)]
def result_value(row):
    match=re.search(r'\)\s+=\s+(-?\d+)',row[2])
    if not match: raise ValueError('Missing syscall result: '+row[2])
    return int(match[1])

def native_read_mapping_closure(path):
    pending={};mappings=[];released=[]
    for number,line in enumerate(Path(path).read_text().splitlines(),1):
        mapped=re.match(r'mmap\(NULL, (\d+),.*\)\s+=\s+(0x[0-9a-f]+)(?:\s|$)',line)
        if mapped and int(mapped[1])==MAXIMUM+1:
            pointer=mapped[2];assert pointer not in pending,('Mapping address reused while owned',line)
            item={'pointer':pointer,'bytes':MAXIMUM+1,'map_line_number':number,'map_line':line}
            pending[pointer]=item;mappings.append(item)
        unmapped=re.match(r'munmap\((0x[0-9a-f]+), (\d+)\)\s+=\s+(-?\d+)',line)
        if unmapped and unmapped[1] in pending:
            item=pending.pop(unmapped[1])
            assert int(unmapped[2])==item['bytes'] and int(unmapped[3])==0,line
            released.append({'pointer':unmapped[1],'bytes':int(unmapped[2]),
                'unmap_line_number':number,'unmap_line':line})
    assert not pending,('Native read mappings were not explicitly unmapped',str(path),pending)
    assert len(mappings)==len(released)
    return {'mapping_count':len(mappings),'unmap_count':len(released),
        'all_read_mappings_explicitly_released':True,'mappings':mappings,'unmaps':released}

class Trace:
    def __init__(self,path):
        self.path=path;self.raw=path.read_bytes();self.lines=self.raw.decode().splitlines()
        self.calls=[(i,s.split('(',1)[0],s) for i,s in enumerate(self.lines) if re.match(r'\w+\(',s)]
        self.acks=[];header=bytearray();header_start=None;payload_left=0
        for i,name,line in self.calls:
            if name!='write' or not re.match(r'write\(1(?:<|,)',line): continue
            count=result_value((i,name,line))
            if count<=0: continue
            strings=re.findall(r'"(?:[^"\\]|\\.)*"',line);assert strings,line
            data=ast.literal_eval('b'+strings[0]);offset=0
            while offset<count:
                if payload_left:
                    amount=min(payload_left,count-offset);payload_left-=amount;offset+=amount
                    continue
                if not header: header_start=i
                amount=min(16-len(header),count-offset)
                assert offset+amount<=len(data),('Header beyond strace captured prefix',line)
                header.extend(data[offset:offset+amount]);offset+=amount
                if len(header)==16:
                    magic,status,length=struct.unpack('<4sIQ',header);assert magic==b'HJR1',header.hex()
                    self.acks.append((header_start,status,length))
                    header.clear();payload_left=length
        assert not header,('Incomplete reply header in syscall log',str(path))
        assert len(self.acks)>=2,('missing load response',str(path),self.acks)
        self.begin,self.end=self.acks[0][0],self.acks[1][0]
        self.window=[row for row in self.calls if self.begin<row[0]<self.end]
        locks=[s for i,n,s in self.calls if n=='flock' and i<self.begin and 'LOCK_EX' in s and s.endswith('= 0')]
        assert len(locks)==1,locks
        match=re.match(r'flock\((\d+)<([^>]+)>',locks[0]);assert match
        self.fd,self.root=match[1],match[2]
    def choose(self,predicate):
        selected=[row for row in self.window if predicate(row)]
        assert len(selected)==1,('absent or ambiguous syscall',str(self.path),selected)
        return selected[0]
    def root_metadata(self,row):
        _,name,line=row
        return name in ('fstat','newfstatat','statx') and line.startswith(name+'('+self.fd+'<') and (name=='fstat' or '""' in line)
    def file_call(self,row,names,index):
        _,name,line=row
        return name in names and '/'+LEAVES[index]+'>' in line
    def opened(self,index):
        return self.choose(lambda row:row[1]=='openat' and LEAVES[index] in quoted(row[2]))
    def metadata(self,index):
        return [row for row in self.window if self.file_call(row,('fstat','newfstatat','statx'),index)]
    def reads(self,index):
        return [row for row in self.window if self.file_call(row,('read',),index)]
    def closes(self,index):
        return [row for row in self.window if self.file_call(row,('close',),index)]
    def stage(self,kind,index=0):
        if kind=='open': return self.opened(index)
        if kind in ('guard_metadata','length_metadata'):
            rows=self.metadata(index);assert len(rows)==2,rows
            return rows[0 if kind=='guard_metadata' else 1]
        if kind in ('outer_verify','pre_open_verify'):
            lower=self.closes(index-1)[-1][0] if index else self.begin
            upper=self.opened(index)[0]
            rows=[row for row in self.window if lower<row[0]<upper and self.root_metadata(row)]
            assert len(rows)==2,rows
            return rows[0 if kind=='outer_verify' else 1]
        if kind=='post_open_verify':
            lower,upper=[row[0] for row in self.metadata(index)]
            return self.choose(lambda row:lower<row[0]<upper and self.root_metadata(row))
        if kind=='final_verify':
            lower=self.closes(2)[-1][0]
            return self.choose(lambda row:lower<row[0] and self.root_metadata(row))
        if kind=='read':
            rows=self.reads(index);assert rows;return rows[0]
        if kind=='eof_read':
            rows=[row for row in self.reads(index) if result_value(row)==0];assert len(rows)==1,rows
            return rows[0]
        if kind=='close':
            rows=self.closes(index);assert len(rows)==1,rows
            return rows[0]
        raise ValueError(kind)
    def inject(self,kind,index,effect):
        row=self.stage(kind,index);number,name,line=row
        ordinal=sum(n==name for i,n,s in self.calls if i<=number)
        spec=name+':'+effect+':when='+str(ordinal)
        return spec,{'stage':kind,'artifact':index,'effect':effect,'syscall':name,
            'ordinal':ordinal,'baseline_trace_sha256':sha(self.raw),
            'baseline_line_number':number+1,'baseline_line':line}
    def keep(self,label,role,injections,selection):
        hits=[row for row in self.calls if '(INJECTED)' in row[2] or '(DELAYED)' in row[2]]
        assert len(hits)==len(injections),(injections,hits)
        for spec in injections:
            name,effect,ordinal=spec.split(':')
            number=int(ordinal.removeprefix('when='))
            selected=[row for row in self.calls if row[1]==name][number-1]
            marker='(DELAYED)' if effect.startswith('delay_') else '(INJECTED)'
            assert marker in selected[2],(spec,selected)
            if effect.startswith('error='):
                assert '= -1 '+effect.removeprefix('error=')+' ' in selected[2],selected
            if effect.startswith('retval='):
                assert result_value(selected)==int(effect.removeprefix('retval=')),selected
        item={**identity(self.path),'label':label,'role':role,
            'injections':injections,'selected_baseline':selection,'observed_faults':[r[2] for r in hits]}
        if role=='hia':
            closure=native_read_mapping_closure(self.path)
            assert closure['mapping_count']==sum(bool(self.reads(i)) for i in range(3)),closure
            item['native_read_mapping_closure']=closure
        TRACES.append(item);return item


class LoadTests(unittest.TestCase):
    def setUp(self):
        SELECTED.append(self._testMethodName);self.baselines={};check_pins()
    def tearDown(self): check_pins()
    def run_case(self,label,bodies=None,expected=0,*,setup=None,inspect=None,
                 followup=None,traced=False,injections=None,mutator=None,
                 empty_root=False,selection=None):
        global SERIAL
        bodies=SMALL if bodies is None else bodies
        SERIAL+=1;label=f'{SERIAL:04d}-{label}'
        row={'label':label,'method':self._testMethodName,'bodies':[b.describe() for b in bodies],
            'expected_status':expected,'responses':{},'complete_response_equal':False,
            'complete_recursive_filesystem_equal':False,'method_keeps_fence':{},
            'trace_files':{},'partial':True,'original_only':len(roles())==1}
        ROWS.append(row);paths={};parsed={}
        try:
            with roots(None if empty_root else bodies) as bases,ExitStack() as stack:
                owners={role:base/'root' for role,base in bases.items()};sessions={}
                for role in roles():
                    prefix=()
                    if traced:
                        prefix,paths[role]=trace_prefix(label,role,(injections or {}).get(role,[]))
                    executable=CONFIG.rust if role=='original-rust' else CONFIG.native
                    session=stack.enter_context(Session(executable,owners[role],role,prefix))
                    sessions[role]=session;self.assertEqual(session.initial,(0,0,b''))
                if setup:
                    changed=setup(sessions,bases,owners,bodies)
                    if changed is not None: owners=changed
                before={role:SUPPORT.snapshot(base) for role,base in bases.items()}
                for role in roles():
                    worker=None;mutation={}
                    if mutator:
                        def mutate(role=role):
                            try: mutation['result']=mutator(role,paths[role],bases[role],owners[role])
                            except BaseException as error: mutation['error']=error
                        worker=threading.Thread(target=mutate,daemon=True);worker.start()
                    try: row['responses'][role]=sessions[role].load(bodies if expected==0 else None,expected)
                    finally:
                        if worker:
                            worker.join(TIMEOUT)
                            if worker.is_alive(): raise TimeoutError('Fixture mutation did not finish')
                            if 'error' in mutation: raise mutation['error']
                            row.setdefault('physical_mutations',{})[role]=mutation.get('result')
                    SUPPORT.fence(owners[role],True);row['method_keeps_fence'][role]=True
                answers=list(row['responses'].values())
                self.assertTrue(all(answer==answers[0] for answer in answers))
                row['complete_response_equal']=len(roles())==2
                row['every_response_matches_exact_expected_bytes']=True
                after={role:SUPPORT.snapshot(base) for role,base in bases.items()}
                if mutator is None: self.assertEqual(before,after)
                row.update(before=before,after=after,load_did_not_mutate_disk=mutator is None)
                if len(roles())==2:
                    tree,count=SUPPORT.compare_trees(bases['original-rust'],bases['hia'])
                    row.update(complete_recursive_filesystem_equal=True,
                        directly_compared_filesystem_bytes=count,filesystem=tree)
                else:
                    row.update(directly_compared_filesystem_bytes=0,filesystem=after['original-rust'])
                if inspect: inspect(sessions,bases,owners,bodies,row)
                if followup: row['followup']=followup(sessions,bases,owners,bodies)
                for role in roles():
                    self.assertEqual(sessions[role].request(4),(0,0,b''))
                    sessions[role].finish();SUPPORT.fence(owners[role],False)
                row.update(explicit_close_releases_fence=True,partial=False)
        finally:
            for role,path in paths.items():
                if not path.exists(): continue
                try:
                    trace=Trace(path);parsed[role]=trace
                    row['trace_files'][role]=trace.keep(label,role,
                        (injections or {}).get(role,[]),(selection or {}).get(role,[]))
                except BaseException as error:
                    raw_record={**identity(path),'label':label,'role':role,
                        'trace_parse_error':repr(error)}
                    TRACES.append(raw_record);row['trace_files'][role]=raw_record
                    if not row['partial']: raise
        return row,parsed
    def baseline(self,label,bodies=None):
        key=label
        if key not in self.baselines:
            self.baselines[key]=self.run_case(label+'-baseline',bodies,traced=True)[1]
        return self.baselines[key]
    def specs(self,traces,kind,index,effect):
        injections,selected={},{}
        for role,trace in traces.items():
            spec,detail=trace.inject(kind,index,effect)
            injections[role]=[spec];selected[role]=[detail]
        return injections,selected
    def fault(self,label,traces,kind,index,effect,expected,bodies=None,inspect=None,mutator=None):
        injections,selected=self.specs(traces,kind,index,effect)
        return self.run_case(label,bodies,expected,traced=True,injections=injections,
            selection=selected,inspect=inspect,mutator=mutator)

    def test_01_empty_small_binary_return_full_bundle(self):
        cases=(bundle(b'',b'',b''),SMALL,
            bundle(bytes(range(256)),b'\0\xff'*4097,b'\x80\x00\xfe'*8193))
        for index,bodies in enumerate(cases):
            with self.subTest(index=index): self.run_case('complete-body-'+str(index),bodies,traced=True)

    def test_02_missing_each_artifact_and_order(self):
        for index,leaf in enumerate(LEAVES):
            def remove(sessions,bases,owners,bodies,leaf=leaf):
                for root in owners.values(): (root/leaf).unlink()
            row,traces=self.run_case('missing-'+str(index),expected=3,setup=remove,traced=True)
            for trace in traces.values():
                opened=[name for _,call,line in trace.window if call=='openat' for name in quoted(line) if name in LEAVES]
                self.assertEqual(opened,list(LEAVES[:index+1]))
                self.assertEqual(result_value(trace.opened(index)),-1)
                self.assertIn('ENOENT',trace.opened(index)[2])

    def test_03_types_symlinks_hardlinks_and_fifos(self):
        for index,leaf in enumerate(LEAVES):
            for kind in ('directory','symlink','dangling-symlink','hardlink','fifo'):
                def setup(sessions,bases,owners,bodies,leaf=leaf,kind=kind,index=index):
                    for role,root in owners.items():
                        target=root/leaf;target.unlink()
                        outside=bases[role]/'outside'
                        if kind in ('symlink','hardlink'):
                            outside.write_bytes(b'outside-data\0\xff');outside.chmod(0o600)
                        if kind=='directory': target.mkdir(mode=0o700)
                        elif kind=='symlink': target.symlink_to(outside)
                        elif kind=='dangling-symlink': target.symlink_to(outside)
                        elif kind=='hardlink': os.link(outside,target)
                        elif kind=='fifo': os.mkfifo(target,0o600)
                with self.subTest(index=index,kind=kind):
                    row,traces=self.run_case('type-'+str(index)+'-'+kind,expected=5,setup=setup,traced=True)
                    for trace in traces.values():
                        self.assertFalse(trace.reads(index))
                        opened=[name for _,call,line in trace.window if call=='openat' for name in quoted(line) if name in LEAVES]
                        self.assertEqual(opened,list(LEAVES[:index+1]))

    def test_04_three_exact_64mib_bodies(self):
        free=shutil.disk_usage(CONFIG.output).free
        required=len(roles())*3*MAXIMUM+(32<<20)
        self.assertGreaterEqual(free,required,'Need physical fixture capacity; maximum case may not be skipped')
        bodies=tuple(Body(MAXIMUM,pattern) for pattern in (b'S\0\xff',b'L\x80\0\xfe',bytes(range(256))))
        row,_=self.run_case('three-exact-64mib',bodies)
        row.update(free_bytes_before=free,required_free_bytes=required)
        for answer in row['responses'].values():
            self.assertEqual(answer['artifact_lengths'],[MAXIMUM]*3)
            self.assertEqual(answer['directly_compared_body_bytes'],3*MAXIMUM)
            self.assertEqual(answer['reply_wire_bytes'],40+3*MAXIMUM)
        if len(roles())==2:
            self.assertEqual(row['directly_compared_filesystem_bytes'],3*MAXIMUM)

    def test_05_each_oversized_metadata_is_capacity(self):
        for index,leaf in enumerate(LEAVES):
            def setup(sessions,bases,owners,bodies,leaf=leaf):
                for root in owners.values():
                    with (root/leaf).open('r+b') as stream: stream.truncate(MAXIMUM+1)
            row,traces=self.run_case('oversized-'+str(index),expected=10,setup=setup,traced=True)
            for trace in traces.values():
                self.assertEqual(len(trace.metadata(index)),2)
                self.assertFalse(trace.reads(index))
                opened=[name for _,call,line in trace.window if call=='openat' for name in quoted(line) if name in LEAVES]
                self.assertEqual(opened,list(LEAVES[:index+1]))

    def test_06_directory_anchor_survives_replacement(self):
        def setup(sessions,bases,owners,bodies):
            result={}
            for role,root in owners.items():
                anchored=bases[role]/'anchored';root.rename(anchored);root.mkdir(mode=0o700)
                write_bodies(root,bundle(b'replacement-state',b'replacement-ledger',b'replacement-journal'))
                result[role]=anchored
            return result
        def inspect(sessions,bases,owners,bodies,row):
            for role,base in bases.items():
                for leaf,body in zip(LEAVES,bodies): SUPPORT.body_equals(owners[role]/leaf,body)
                for leaf,body in zip(LEAVES,bundle(b'replacement-state',b'replacement-ledger',b'replacement-journal')):
                    SUPPORT.body_equals(base/'root'/leaf,body)
        self.run_case('descriptor-anchor',setup=setup,inspect=inspect)

    def test_07_load_after_initialize_append_truncate(self):
        def setup(sessions,bases,owners,bodies):
            for session in sessions.values(): self.assertEqual(session.initialize(bodies),(0,0,b''))
        def followup(sessions,bases,owners,bodies):
            events={};raw=[b''.join(body.chunks()) for body in bodies];suffix=b'\0append\xff'
            appended=bundle(raw[0],raw[1],raw[2]+suffix);short=bundle(raw[0],raw[1],(raw[2]+suffix)[:7])
            for role,session in sessions.items():
                values=[]
                self.assertEqual(session.request(1,len(raw[2]),payload=suffix),(0,len(raw[2])+len(suffix),b''))
                values.append(session.load(appended));SUPPORT.fence(owners[role],True)
                self.assertEqual(session.request(2,len(raw[2])+len(suffix),7),(0,7,b''))
                values.append(session.load(short));SUPPORT.fence(owners[role],True)
                self.assertEqual(session.request(3),(0,7,(raw[2]+suffix)[:7]))
                events[role]=values
            if len(roles())==2:
                self.assertEqual(events['original-rust'],events['hia'])
                SUPPORT.compare_trees(bases['original-rust'],bases['hia'])
            return {'responses':events,'method_fence_check_count':2*len(roles())}
        self.run_case('initialize-load-append-truncate',setup=setup,followup=followup,empty_root=True)

    def test_08_actual_open_verify_metadata_read_close_order(self):
        traces=self.baseline('full-order')
        for trace in traces.values():
            sequence=[]
            for index in range(3):
                sequence.extend(trace.stage(kind,index)[0] for kind in
                    ('outer_verify','pre_open_verify','open','guard_metadata','post_open_verify','length_metadata'))
                reads=trace.reads(index);self.assertGreaterEqual(len(reads),2)
                self.assertEqual(sum(max(result_value(row),0) for row in reads),SMALL[index].length)
                self.assertEqual(result_value(reads[-1]),0)
                sequence.extend(row[0] for row in reads);sequence.append(trace.stage('close',index)[0])
                opened=trace.opened(index)[2]
                for flag in ('O_RDONLY','O_NOFOLLOW','O_CLOEXEC','O_NONBLOCK'): self.assertIn(flag,opened)
            sequence.append(trace.stage('final_verify')[0])
            self.assertEqual(sequence,sorted(sequence));self.assertEqual(len(sequence),len(set(sequence)))
            self.assertFalse([row for row in trace.window if row[1] in ('write','fsync','unlinkat','renameat','renameat2')])


    def test_09_open_and_metadata_failures_preserve_disk_and_fence(self):
        traces=self.baseline('open-metadata-faults')
        for index in range(3):
            for kind in ('outer_verify','pre_open_verify','open','guard_metadata','post_open_verify','length_metadata'):
                for error in ('EIO','EINTR'):
                    with self.subTest(index=index,kind=kind,error=error):
                        self.fault('fault-'+str(index)+'-'+kind+'-'+error,traces,kind,index,'error='+error,5)

    def test_10_read_eintr_retry_and_io_errors(self):
        traces=self.baseline('read-faults')
        for index in range(3):
            for kind in ('read','eof_read'):
                row,actual=self.fault('read-retry-'+str(index)+'-'+kind,traces,kind,index,'error=EINTR',0)
                for trace in actual.values():
                    reads=trace.reads(index)
                    hit=[i for i,r in enumerate(reads) if '(INJECTED)' in r[2]]
                    self.assertEqual(len(hit),1);self.assertLess(hit[0]+1,len(reads))
                    self.assertIn('EINTR',reads[hit[0]][2])
                    self.assertEqual(sum(max(result_value(r),0) for r in reads),SMALL[index].length)
                    self.assertEqual(result_value(reads[-1]),0)
                self.fault('read-io-'+str(index)+'-'+kind,traces,kind,index,'error=EIO',5)

    def test_11_injected_early_eof_is_corrupt(self):
        traces=self.baseline('early-eof')
        for index in range(3):
            row,actual=self.fault('early-eof-'+str(index),traces,'read',index,'retval=0',4)
            for trace in actual.values():
                self.assertEqual(len(trace.reads(index)),1)
                self.assertEqual(result_value(trace.reads(index)[0]),0)
                self.assertEqual(len(trace.closes(index)),1)

    def mutation_after_length(self,index,kind,new_length):
        def mutate(role,path,base,root):
            deadline=time.monotonic()+TIMEOUT;leaf=LEAVES[index];barrier=None
            while time.monotonic()<deadline:
                text=path.read_text() if path.exists() else ''
                lines=text.splitlines();started=False;found=[]
                for number,line in enumerate(lines):
                    if re.match(r'write\(1(?:<|,)',line) and '"HJR1' in line: started=True;continue
                    if not started: continue
                    if re.match(r'(?:fstat|newfstatat|statx)\(',line) and '/'+leaf+'>' in line and re.search(r'\)\s+= 0(?:\s|$)',line):
                        found.append((number+1,line))
                if len(found)>=2: barrier=found[1];break
                time.sleep(0.001)
            if barrier is None: raise TimeoutError('Captured length metadata barrier was not observed')
            target=root/leaf;before=target.stat().st_size
            with target.open('r+b') as stream:
                if kind=='truncate': stream.truncate(new_length)
                elif kind=='grow':
                    stream.seek(0,os.SEEK_END);stream.write(b'\xa7'*(new_length-before));stream.flush()
                else: raise ValueError(kind)
            actual=target.stat().st_size
            assert actual==new_length,(actual,new_length)
            return {'kind':kind,'leaf':leaf,'length_before':before,'length_after':actual,
                'barrier_trace_line_number':barrier[0],'barrier_trace_line':barrier[1],
                'physical_file_mutation':True,'delay_enter_microseconds':250000}
        return mutate

    def test_12_actual_truncation_after_captured_metadata(self):
        traces=self.baseline('physical-truncate')
        for index in range(3):
            row,actual=self.fault('actual-truncate-'+str(index),traces,'read',index,
                'delay_enter=250000us',4,mutator=self.mutation_after_length(index,'truncate',0))
            for trace in actual.values():
                reads=trace.reads(index);self.assertEqual(result_value(reads[0]),0)
                self.assertEqual(len(trace.closes(index)),1)

    def test_13_actual_growth_after_captured_metadata_including_empty(self):
        traces=self.baseline('physical-growth')
        for index in range(3):
            self.fault('actual-growth-'+str(index),traces,'read',index,
                'delay_enter=250000us',4,
                mutator=self.mutation_after_length(index,'grow',SMALL[index].length+5))
        empty=bundle(b'',b'',b'');empty_traces=self.baseline('empty-physical-growth',empty)
        for index in range(3):
            row,actual=self.fault('empty-actual-growth-'+str(index),empty_traces,'read',index,
                'delay_enter=250000us',4,empty,mutator=self.mutation_after_length(index,'grow',1))
            for trace in actual.values():
                self.assertEqual(sum(max(result_value(r),0) for r in trace.reads(index)),1)

    def test_14_final_root_verify_failure_discards_all_payloads(self):
        traces=self.baseline('final-root-fault')
        for error in ('EIO','EINTR'):
            row,actual=self.fault('final-root-'+error,traces,'final_verify',0,'error='+error,5)
            for trace in actual.values():
                for index in range(3):
                    self.assertEqual(sum(max(result_value(r),0) for r in trace.reads(index)),SMALL[index].length)
                    self.assertEqual(len(trace.closes(index)),1)
                self.assertEqual(trace.acks[1][1:],(5,0))

    def test_15_malformed_zero_fields_and_unknown_opcode_exit(self):
        global SERIAL
        cases=[]
        for index in range(3):
            for value in (1,MAXIMUM,(1<<64)-1):
                fields=[0,0,0];fields[index]=value
                cases.append(('nonzero-'+str(index)+'-'+str(value),packet(fields=fields),False))
        cases.extend((('bad-magic',packet(magic=b'BAD!'),False),
                      ('unknown-opcode',packet(op=11),False)))
        cases.extend(('short-'+str(length),packet()[:length],True) for length in (1,4,8,31))
        for label,request,truncated in cases:
            SERIAL+=1;label=f'{SERIAL:04d}-wire-{label}'
            row={'label':label,'method':self._testMethodName,'expected_status':MALFORMED,
                'responses':{},'complete_response_equal':False,'complete_recursive_filesystem_equal':False,
                'method_keeps_fence':{},'partial':True,'original_only':len(roles())==1,
                'request_bytes':len(request),'request_sha256':sha(request)}
            ROWS.append(row)
            with roots(SMALL) as bases,ExitStack() as stack:
                before={role:SUPPORT.snapshot(base) for role,base in bases.items()}
                for role in roles():
                    executable=CONFIG.rust if role=='original-rust' else CONFIG.native
                    session=stack.enter_context(Session(executable,bases[role]/'root',role))
                    self.assertEqual(session.initial,(0,0,b''))
                    row['responses'][role]=session.load(expected=MALFORMED,request=request,truncate_request=truncated)
                    session.finish(64);SUPPORT.fence(bases[role]/'root',False)
                answers=list(row['responses'].values());self.assertTrue(all(a==answers[0] for a in answers))
                self.assertEqual(before,{role:SUPPORT.snapshot(base) for role,base in bases.items()})
                if len(roles())==2:
                    tree,count=SUPPORT.compare_trees(bases['original-rust'],bases['hia'])
                    row.update(complete_recursive_filesystem_equal=True,filesystem=tree,
                        directly_compared_filesystem_bytes=count)
                row.update(partial=False,complete_response_equal=len(roles())==2,
                    every_response_matches_exact_expected_bytes=True,
                    protocol_error_exits_64_and_releases_fence=True,load_did_not_mutate_disk=True)

    def test_16_multiple_load_and_nonmutating_errors_keep_owner(self):
        def followup(sessions,bases,owners,bodies):
            observed={};checks=0
            for role,session in sessions.items():
                values=[]
                for _ in range(3):
                    values.append(session.load(bodies));SUPPORT.fence(owners[role],True);checks+=1
                for index,leaf in enumerate(LEAVES):
                    path=owners[role]/leaf;raw=path.read_bytes();path.unlink()
                    values.append(session.load(expected=3));SUPPORT.fence(owners[role],True);checks+=1
                    path.write_bytes(raw);path.chmod(0o600)
                    values.append(session.load(bodies));SUPPORT.fence(owners[role],True);checks+=1
                observed[role]=values
            if len(roles())==2:
                self.assertEqual(observed['original-rust'],observed['hia'])
                SUPPORT.compare_trees(bases['original-rust'],bases['hia'])
            return {'responses':observed,'method_fence_check_count':checks}
        self.run_case('repeated-success-missing-restore',followup=followup)

    def test_17_file_close_errors_do_not_change_loaded_result(self):
        traces=self.baseline('ignored-close')
        for index in range(3):
            for error in ('EIO','EINTR'):
                row,actual=self.fault('ignored-close-'+str(index)+'-'+error,
                    traces,'close',index,'error='+error,0)
                for trace in actual.values():
                    self.assertEqual(len(trace.closes(index)),1)
                    self.assertIn(error,trace.closes(index)[0][2])
                    self.assertEqual(trace.acks[1][1],0)

        self.output_epipe_case()

    def output_epipe_case(self):
        global SERIAL
        SERIAL+=1;label=f'{SERIAL:04d}-load-output-epipe'
        row={'label':label,'method':self._testMethodName,'expected_status':None,
            'responses':{},'complete_response_equal':False,'complete_recursive_filesystem_equal':False,
            'method_keeps_fence':{},'partial':True,'original_only':len(roles())==1,
            'physical_closed_stdout_epipe':True,'trace_files':{}}
        ROWS.append(row);paths={}
        try:
            with roots(SMALL) as bases,ExitStack() as stack:
                before={role:SUPPORT.snapshot(base) for role,base in bases.items()}
                for role in roles():
                    prefix,paths[role]=trace_prefix(label,role,[])
                    executable=CONFIG.rust if role=='original-rust' else CONFIG.native
                    session=stack.enter_context(Session(executable,bases[role]/'root',role,prefix))
                    self.assertEqual(session.initial,(0,0,b''))
                    session.proc.stdout.close();session.proc.stdout=None
                    session.inner.write(packet())
                    session.proc.stdin.close();session.proc.stdin=None
                    _,stderr=session.proc.communicate(timeout=TIMEOUT);session.inner.closed=True
                    self.assertEqual((session.proc.returncode,stderr),(74,b''))
                    SUPPORT.fence(bases[role]/'root',False)
                    answer={'status':None,'length':0,'exit_code':74,'stderr_hex':stderr.hex(),
                        'stdout_body_bytes_delivered_after_pipe_closed':0}
                    row['responses'][role]=answer
                    FIXTURES.OBSERVATIONS.append({'role':role,'operation':'load-receipt-epipe',**answer})
                answers=list(row['responses'].values());self.assertTrue(all(a==answers[0] for a in answers))
                after={role:SUPPORT.snapshot(base) for role,base in bases.items()}
                self.assertEqual(before,after)
                if len(roles())==2:
                    tree,count=SUPPORT.compare_trees(bases['original-rust'],bases['hia'])
                    row.update(complete_recursive_filesystem_equal=True,
                        directly_compared_filesystem_bytes=count,filesystem=tree)
                row.update(partial=False,complete_response_equal=len(roles())==2,
                    every_response_matches_exact_expected_bytes=True,before=before,after=after,
                    output_error_exits_74_and_releases_fence=True,load_did_not_mutate_disk=True)
        finally:
            for role,path in paths.items():
                if not path.exists():continue
                item={**identity(path),'label':label,'role':role,'physical_closed_stdout_epipe':True}
                lines=path.read_text().splitlines()
                failures=[i for i,line in enumerate(lines) if re.match(r'write\(1(?:<|,)',line) and 'EPIPE' in line]
                self.assertTrue(failures,('Missing real stdout EPIPE',str(path)))
                for index,leaf in enumerate(LEAVES):
                    reads=[(i,'read',line) for i,line in enumerate(lines) if line.startswith('read(') and '/'+leaf+'>' in line]
                    self.assertTrue(reads,leaf)
                    self.assertEqual(sum(max(result_value(r),0) for r in reads),SMALL[index].length)
                    closes=[i for i,line in enumerate(lines) if line.startswith('close(') and '/'+leaf+'>' in line]
                    self.assertTrue(closes,leaf);self.assertLess(closes[-1],failures[0])
                item['all_three_bodies_read_and_closed_before_output_failure']=True
                if role=='hia':
                    closure=native_read_mapping_closure(path);self.assertEqual(closure['mapping_count'],3)
                    item['native_read_mapping_closure']=closure
                TRACES.append(item);row['trace_files'][role]=item


SOURCE_IDENTITIES={
    'crates/heptabao-durable-service/src/backend.rs':
        '5b76115a11625e18142ebbc2a04ca4c21d88f2c73735b354cb8c5e35eda29f87',
    'crates/heptabao-filesystem-guard/src/lib.rs':
        '7de45d9839a55ba9e1f2fc60535840f241f8366c4b8273a3e90e27a0164864fd',
    'crates/heptabao-filesystem-guard/src/relative.rs':
        'be660bea286be359f4883615c4982f2ebfc4e021b929e13dc133d5cae3017a91'}

def unique_object(pairs):
    value={}
    for key,item in pairs:
        if key in value: raise ValueError('Duplicate JSON key: '+key)
        value[key]=item
    return value

def pin(path):
    path=Path(path).absolute();before=path.lstat()
    if not stat.S_ISREG(before.st_mode): raise ValueError('Non-regular input: '+str(path))
    raw=path.read_bytes();after=path.lstat()
    fields=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode')
    if any(getattr(before,key)!=getattr(after,key) for key in fields) or len(raw)!=after.st_size:
        raise ValueError('Input changed while read: '+str(path))
    PIN_BYTES[path]=raw;return raw

def check_pins():
    try: unchanged=all(path.read_bytes()==raw for path,raw in PIN_BYTES.items())
    except BaseException as error:
        BINDING.update(source_and_executables_unchanged=False,source_read_error=repr(error));raise
    BINDING['source_and_executables_unchanged']=unchanged
    if not unchanged: raise RuntimeError('Load fixture source or executable changed')

def admit_inputs(args):
    rust=pin(args.rust);original_raw=pin(args.rust_identity)
    if sha(original_raw)!=args.rust_identity_sha256:
        raise ValueError('External original-Rust receipt digest mismatch')
    original=json.loads(original_raw,object_pairs_hook=unique_object)
    if original['executable']['bytes']!=len(rust) or original['executable']['sha256']!=sha(rust):
        raise ValueError('Original-Rust executable identity mismatch')
    if original['original_backend_sha256']!=SOURCE_IDENTITIES['crates/heptabao-durable-service/src/backend.rs']:
        raise ValueError('Foreign original backend')
    if not original['original_source_unchanged'] or not original['dependency_identities_unchanged']:
        raise ValueError('Original Rust custody not established')
    if original['original_source_file_count']!=1254:
        raise ValueError('Original component source closure is incomplete')
    wire=pin(args.rust_wire)
    if original['wire']['bytes']!=len(wire) or original['wire']['sha256']!=sha(wire):
        raise ValueError('Original-Rust wire source mismatch')
    if b'backend.load()' not in wire or b'BackendBundle' not in wire or b'op == 6' not in wire:
        raise ValueError('Oracle wire does not call public original load')
    rustc=pin(args.rustc)
    if sha(rustc)!='3690cc576ede140504698405d5d8fa3826aaadbe71699c6c4ed0a565d6f493e2':
        raise ValueError('Different original Rust compiler binary')
    verbose=subprocess.check_output([str(args.rustc),'-vV'],text=True,timeout=TIMEOUT)
    if verbose!=original['rustc_verbose_version'] or 'release: 1.98.0\n' not in verbose:
        raise ValueError('Original Rust compiler verbose identity mismatch')
    for relative,digest in SOURCE_IDENTITIES.items():
        if sha(pin(args.repository/relative))!=digest: raise ValueError('Original source drift: '+relative)
    pin(Path(__file__).absolute());pin(args.fixtures);pin(args.initialize_fixtures);pin(args.strace)
    BINDING.update(original_rust_component_identity=original,
        original_rust_receipt_external_sha256=args.rust_identity_sha256,
        actual_rustc_verbose_version=verbose)
    if not args.original_only:
        native=pin(args.native);build_raw=pin(args.native_build)
        if sha(build_raw)!=args.native_build_sha256: raise ValueError('External native-build digest mismatch')
        build=json.loads(build_raw,object_pairs_hook=unique_object)
        if build['status']!='NATIVE_JOURNAL_SESSION_BUILT' or build['executable_sha256']!=sha(native):
            raise ValueError('Native build/executable mismatch')
        if build['executable']['bytes']!=len(native) or build['executable']['sha256']!=sha(native):
            raise ValueError('Native artifact identity mismatch')
        BINDING.update(native_build=build,native_build_external_sha256=args.native_build_sha256)
    check_pins();BINDING['admission_complete']=True

def load_module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    if spec is None or spec.loader is None: raise ImportError(path)
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module
    spec.loader.exec_module(module);return module

def main():
    global CONFIG,SERIAL
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('rust','rust-identity','rust-wire','rustc','repository',
                 'fixtures','initialize-fixtures','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    for name in ('native','native-build'): parser.add_argument('--'+name,type=Path)
    parser.add_argument('--native-build-sha256')
    parser.add_argument('--rust-identity-sha256',required=True)
    parser.add_argument('--strace',type=Path,default=Path('/usr/bin/strace'))
    parser.add_argument('--original-only',action='store_true')
    parser.add_argument('--only',action='append',default=[])
    args=parser.parse_args()
    if not args.original_only and not all((args.native,args.native_build,args.native_build_sha256)):
        parser.error('Paired mode requires native ELF, build receipt and external SHA256')
    for key,value in vars(args).items():
        if isinstance(value,Path): setattr(args,key,value.absolute())
    for digest in (args.rust_identity_sha256,args.native_build_sha256):
        if digest is not None and not re.fullmatch('[0-9a-f]{64}',digest):
            parser.error('External digests must be exact lowercase SHA256')
    CONFIG=args;SERIAL=0
    args.output.mkdir(mode=0o700);(args.output/'fixtures').mkdir(mode=0o700)
    ROWS.clear();TRACES.clear();SELECTED.clear();PIN_BYTES.clear()
    BINDING.clear();BINDING.update(source_and_executables_unchanged=None,admission_complete=False)
    report={'schema':'heptabao.journal.load.actual-sessions.v1','status':'RUNNING',
        'fresh_candidate_original_rust_producer_claimed':False,
        'scope':'Actual public original load component sessions; candidate qualification belongs to the permanent strict producer/consumer gate.',
        'original_only':args.original_only,'native_executed':not args.original_only,
        'runtime_timeout_seconds_per_exchange':TIMEOUT,'runtime_PATH':'',
        'op6_single_whole_response_deadline_seconds':TIMEOUT,
        'per_artifact_limit':MAXIMUM,'maximum_total_body_bytes':3*MAXIMUM,
        'maximum_reply_payload_bytes':24+3*MAXIMUM,'maximum_reply_wire_bytes':40+3*MAXIMUM,
        'all_successful_payload_bytes_compared_directly':True,
        'python_implements_load_or_backend_policy':False,
        'whole_backend_replaced':False,'production_server_activated':False,
        'injected_syscall_failure_is_not_physical_disk_failure':True}
    started=time.monotonic();result=None;error=None
    try:
        admit_inputs(args)
        configure_support(load_module('_heptabao_load_shared_session_fixture',args.fixtures),
                          load_module('_heptabao_load_initialize_support',args.initialize_fixtures))
        FIXTURES.OBSERVATIONS.clear();FIXTURES.TRACES.clear()
        available=unittest.defaultTestLoader.getTestCaseNames(LoadTests);selected=args.only or available
        if len(selected)!=len(set(selected)) or any(name not in available for name in selected):
            raise ValueError('Unknown or duplicate selected method')
        complete=selected==available
        report.update(available_methods=available,requested_methods=selected,complete_method_matrix=complete)
        suite=unittest.TestSuite(LoadTests(name) for name in selected)
        result=unittest.TextTestRunner(verbosity=2).run(suite)
        check_pins()
        success=result.wasSuccessful() and not result.skipped and all(not row['partial'] for row in ROWS)
        if success:
            report['status']=('ORIGINAL_ONLY_' if args.original_only else '')+('PASS' if complete else 'PARTIAL_PASS')
        else: report['status']='FAIL'
    except BaseException as exc:
        error=exc;report.update(status='FAIL',exception=repr(exc),traceback=traceback.format_exc())
    finally:
        try: check_pins()
        except BaseException as exc:
            report.update(status='FAIL',final_binding_error=repr(exc));error=error or exc
        report.update(elapsed_seconds=time.monotonic()-started,
            tests_run=result.testsRun if result else 0,
            failures=[[str(test),detail] for test,detail in result.failures] if result else [],
            errors=[[str(test),detail] for test,detail in result.errors] if result else [],
            skips=[[str(test),detail] for test,detail in result.skipped] if result else [],
            selected_methods=list(SELECTED),paired_observations=ROWS,syscall_evidence=TRACES,
            raw_session_events=list(FIXTURES.OBSERVATIONS) if FIXTURES else [],
            paired_observation_count=sum(row.get('complete_response_equal') is True and
                row.get('complete_recursive_filesystem_equal') is True for row in ROWS),
            method_fence_check_count=sum(sum(row.get('method_keeps_fence',{}).values())+
                row.get('followup',{}).get('method_fence_check_count',0) for row in ROWS),
            binding=BINDING,
            pinned_inputs={str(path):{'bytes':len(raw),'sha256':sha(raw)} for path,raw in PIN_BYTES.items()})
        target=args.output/'verification.json'
        with target.open('x') as stream:
            json.dump(report,stream,sort_keys=True,indent=2);stream.write('\n')
        print(json.dumps({key:report[key] for key in
            ('status','tests_run','paired_observation_count','method_fence_check_count','elapsed_seconds')}),flush=True)
    return 0 if report['status'].endswith('PASS') and error is None else 1

if __name__=='__main__': raise SystemExit(main())
