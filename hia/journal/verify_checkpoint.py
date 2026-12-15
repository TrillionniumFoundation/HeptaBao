"""Actual public publish_checkpoint sessions in isolated filesystem trees.

Python supplies opaque bytes and observes replies, files, descriptors and faults.
All backend decisions come from original Rust or the native HIA image.
"""
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path
import argparse, ast, errno, importlib.util, json, os, re, resource, select, shutil, signal
import stat, struct, subprocess, sys, tempfile, threading, time, traceback, unittest

MAXIMUM, CHUNK, TIMEOUT = 64 << 20, 64 << 10, 5.0
MALFORMED = 0x80030001
LEAVES = ('state.hbs', 'ledger.hbl', 'journal.hbj')
TEMPS = ('state.tmp', 'ledger.tmp', 'journal.tmp')
CONFIG = FIXTURES = SUPPORT = None
Body = SMALL = REPLACEMENT = None
ROWS, TRACES, SELECTED = [], [], []
PIN_BYTES = {}
BINDING = {'source_and_executables_unchanged':None}
SERIAL = 0

def sha(raw): return sha256(raw).hexdigest()
def identity(path):
    p=Path(path);raw=p.read_bytes()
    return {'path':str(p),'bytes':len(raw),'sha256':sha(raw)}
def configure_support(fixtures,initialize_fixtures):
    global FIXTURES,SUPPORT,Body,SMALL,REPLACEMENT
    for module in (fixtures,initialize_fixtures):
        if module.MAXIMUM!=MAXIMUM or module.TIMEOUT!=TIMEOUT:
            raise ValueError('Shared fixture budgets differ')
    FIXTURES,SUPPORT=fixtures,initialize_fixtures
    Body,SMALL=SUPPORT.Body,SUPPORT.SMALL
    REPLACEMENT=tuple(Body(length,pattern) for length,pattern in
        ((31,b'new-state\0\xff'),(37,b'new-ledger\x80\0'),(41,b'new-journal\xfe\0')))
def roles():
    return ('original-rust',) if getattr(CONFIG,'original_only',False) else ('original-rust','hia')
def packet(op=7,fields=(0,0,0),magic=b'HJQ1'):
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
    with tempfile.TemporaryDirectory(prefix='checkpoint-',dir=CONFIG.output/'fixtures') as name:
        bases={role:Path(name)/('rust' if role=='original-rust' else 'native') for role in roles()}
        for base in bases.values():
            base.mkdir(mode=0o700);(base/'root').mkdir(mode=0o700)
            if bodies is not None: write_bodies(base/'root',bodies)
        yield bases

def checkpoint_parts(expected,replacement):
    yield packet(fields=tuple(b.length for b in expected))
    yield struct.pack('<QQQ',*[b.length for b in replacement])
    for body in (*expected,*replacement): yield from body.chunks()


class SingleByteChangedBody:
    """Fixture-only data source that changes one selected byte in an opaque body."""
    def __init__(self,base,offset):
        assert 0<=offset<base.length
        self.base,self.offset,self.length=base,offset,base.length
    def chunks(self):
        position=0;changed=False
        for raw in self.base.chunks():
            if position<=self.offset<position+len(raw):
                value=bytearray(raw);value[self.offset-position]^=0x80
                raw=bytes(value);changed=True
            yield raw;position+=len(raw)
        assert changed and position==self.length
    def describe(self):
        h=sha256()
        for raw in self.chunks(): h.update(raw)
        return {'bytes':self.length,'sha256':h.hexdigest(),'single_changed_offset':self.offset}

class Session:
    def __init__(self,exe,root,role,prefix=(),file_limit=None):
        def limits():
            os.umask(0o077)
            if file_limit is not None:
                signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
                resource.setrlimit(resource.RLIMIT_FSIZE,(file_limit,file_limit))
        self.inner=FIXTURES.Session(exe,root,role=role,prefix=prefix,preexec=limits)
        self.proc,self.initial,self.role=self.inner.proc,self.inner.initial,role
    def read_exact(self,length,deadline):
        data=bytearray();fd=self.proc.stdout.fileno()
        while len(data)<length:
            left=deadline-time.monotonic()
            if left<=0 or not select.select([fd],[],[],left)[0]:
                raise TimeoutError(f'{self.role}: whole-exchange response deadline {len(data)}/{length}')
            part=os.read(fd,min(CHUNK,length-len(data)))
            if not part: raise EOFError(f'{self.role}: response {len(data)}/{length}')
            data.extend(part)
        return bytes(data)
    def write_parts(self,parts,deadline):
        fd=self.proc.stdin.fileno();h=sha256();sent=0
        for part in parts:
            view=memoryview(part)
            while view:
                left=deadline-time.monotonic()
                if left<=0 or not select.select([],[fd],[],left)[1]:
                    raise TimeoutError(f'{self.role}: whole-exchange request deadline')
                try: n=os.write(fd,view[:CHUNK])
                except BlockingIOError: continue
                if n<=0: raise OSError('No request progress')
                if getattr(self,'atomic_frame_bytes',None) is not None:
                    assert n==len(view)==self.atomic_frame_bytes,('Small fixture frame was not one atomic write',n,len(view))
                h.update(view[:n]);sent+=n;view=view[n:]
        return {'request_bytes':sent,'request_sha256':h.hexdigest()}
    def exchange(self,parts,expected,*,truncate=False,operation=7):
        start=time.monotonic();deadline=start+TIMEOUT
        sent=self.write_parts(parts,deadline)
        if truncate:
            self.proc.stdin.close();self.proc.stdin=None
        raw=self.read_exact(16,deadline);magic,status,length=struct.unpack('<4sIQ',raw)
        assert magic==b'HJR1' and status==expected and length==0,(self.role,raw.hex(),expected)
        elapsed=time.monotonic()-start
        assert elapsed<=TIMEOUT,(self.role,'whole exchange exceeded fixed deadline',elapsed)
        answer={'status':status,'length':0,'body_hex':'','reply_sha256':sha(raw),
            'reply_wire_bytes':16,**sent}
        FIXTURES.OBSERVATIONS.append({'role':self.role,'operation':operation,**answer,
            'single_whole_exchange_deadline_seconds':TIMEOUT,'exchange_seconds':elapsed})
        return answer
    def checkpoint(self,expected,replacement,status=0):
        assert len(expected)==len(replacement)==3
        assert all(0<=b.length<=MAXIMUM for b in (*expected,*replacement))
        wanted=56+sum(b.length for b in (*expected,*replacement))
        atomic=wanted<=os.fpathconf(self.proc.stdin.fileno(),'PC_PIPE_BUF')
        parts=[b''.join(checkpoint_parts(expected,replacement))] if atomic else checkpoint_parts(expected,replacement)
        self.atomic_frame_bytes=wanted if atomic else None
        try: answer=self.exchange(parts,status)
        finally: self.atomic_frame_bytes=None
        assert answer['request_bytes']==wanted
        FIXTURES.OBSERVATIONS[-1].update(
            expected_lengths=[b.length for b in expected],replacement_lengths=[b.length for b in replacement],
            complete_input_body_bytes=wanted-56,small_frame_single_atomic_write=atomic)
        return answer
    def load(self,bodies):
        start=time.monotonic();deadline=start+TIMEOUT
        sent=self.write_parts([packet(6)],deadline)
        raw=self.read_exact(16,deadline);magic,status,length=struct.unpack('<4sIQ',raw)
        assert (magic,status)==(b'HJR1',0)
        encoded=self.read_exact(24,deadline);lengths=struct.unpack('<QQQ',encoded)
        assert lengths==tuple(b.length for b in bodies)
        assert length==24+sum(lengths) and all(n<=MAXIMUM for n in lengths)
        h=sha256(raw+encoded);count=0
        for body in bodies:
            for wanted in body.chunks():
                actual=self.read_exact(len(wanted),deadline);assert actual==wanted
                h.update(actual);count+=len(actual)
        elapsed=time.monotonic()-start;assert elapsed<=TIMEOUT
        answer={'status':0,'length':length,'reply_sha256':h.hexdigest(),'directly_compared_body_bytes':count}
        FIXTURES.OBSERVATIONS.append({'role':self.role,'operation':6,**answer,**sent,
            'single_whole_exchange_deadline_seconds':TIMEOUT,'exchange_seconds':elapsed})
        return answer
    def initialize(self,bodies,status=0):
        def parts():
            yield packet(5,tuple(b.length for b in bodies))
            for body in bodies: yield from body.chunks()
        return self.exchange(parts(),status,operation=5)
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

def native_mapping_closure(path,input_lengths=(),complete_capture=False):
    pending={};mappings=[];released=[];started=False
    for number,line in enumerate(Path(path).read_text().splitlines(),1):
        if re.match(r'write\(1(?:<|,)',line) and '"HJR1' in line: started=True
        if not started: continue
        mapped=re.match(r'mmap\(NULL, (\d+),.*MAP_ANONYMOUS.*\)\s+=\s+(0x[0-9a-f]+)(?:\s|$)',line)
        if mapped:
            pointer=mapped[2];assert pointer not in pending,('Mapping still owned',line)
            item={'pointer':pointer,'bytes':int(mapped[1]),'map_line_number':number,'map_line':line}
            pending[pointer]=item;mappings.append(item)
        unmapped=re.match(r'munmap\((0x[0-9a-f]+), (\d+)\)\s+=\s+(-?\d+)',line)
        if unmapped and unmapped[1] in pending:
            item=pending.pop(unmapped[1])
            assert int(unmapped[2])==item['bytes'] and int(unmapped[3])==0,line
            released.append({'pointer':unmapped[1],'bytes':int(unmapped[2]),
                'unmap_line_number':number,'unmap_line':line})
    assert not pending,('Native request mappings not explicitly unmapped',str(path),pending)
    assert len(mappings)==len(released)
    input_sizes=[n for n in input_lengths if n]
    actual_input_sizes=sorted(m['bytes'] for m in mappings if m['bytes'] in input_sizes)
    if complete_capture:
        assert actual_input_sizes==sorted(input_sizes),('Six-body capture owner mismatch',actual_input_sizes,input_sizes)
    return {'mapping_count':len(mappings),'unmap_count':len(released),
        'all_request_mappings_explicitly_released':True,
        'declared_input_lengths':list(input_lengths),'complete_input_capture_required':complete_capture,
        'input_mapping_sizes':actual_input_sizes,'mappings':mappings,'unmaps':released}

class LoadTrace:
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
                    if len(self.acks)==2: break
            if len(self.acks)==2: break
        assert not header,('Incomplete reply header in syscall log',str(path))
        assert len(self.acks)>=2,('missing checkpoint response',str(path),self.acks)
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
class Trace(LoadTrace):
    def stage(self,kind,index=0):
        if kind.startswith('load_'):
            original=kind.removeprefix('load_')
            if original=='final_verify':
                lower=self.closes(2)[-1][0]
                return next(row for row in self.window if row[0]>lower and self.root_metadata(row))
            return super().stage(original,index)
        temp,leaf=TEMPS[index],LEAVES[index]
        if kind=='replace_verify':
            lower=self.stage('load_final_verify')[0]
            return next(row for row in self.window if row[0]>lower and self.root_metadata(row))
        if kind in ('pre_unlink_verify','pre_temp_open_verify'):
            target='unlink' if kind=='pre_unlink_verify' else 'temp_open'
            upper=self.stage(target,index)[0]
            return [row for row in self.window if row[0]<upper and self.root_metadata(row)][-1]
        if kind=='unlink': return self.choose(lambda r:r[1]=='unlinkat' and temp in quoted(r[2]))
        if kind=='temp_open': return self.choose(lambda r:r[1]=='openat' and temp in quoted(r[2]))
        if kind in ('write','file_sync','temp_metadata','temp_close'):
            names={'write':('write',),'file_sync':('fsync',),
                'temp_metadata':('fstat','newfstatat','statx'),'temp_close':('close',)}[kind]
            return self.choose(lambda r:r[1] in names and '/'+temp+'>' in r[2])
        if kind=='post_temp_open_verify':
            lower=self.stage('temp_metadata',index)[0]
            return next(row for row in self.window if row[0]>lower and self.root_metadata(row))
        if kind=='rename':
            return self.choose(lambda r:r[1] in ('renameat','renameat2') and quoted(r[2])==[temp,leaf])
        if kind=='pre_rename_verify':
            upper=self.stage('rename',index)[0]
            return [row for row in self.window if row[0]<upper and self.root_metadata(row)][-1]
        sync=[row for row in self.window if row[1]=='fsync' and row[2].startswith('fsync('+self.fd+'<')]
        if kind=='root_sync': return sync[index]
        if kind=='pre_root_sync_verify':
            lower=self.stage('rename',index)[0];upper=sync[index][0]
            return self.choose(lambda r:lower<r[0]<upper and self.root_metadata(r))
        if kind=='post_root_sync_verify':
            lower=sync[index][0]
            return next(row for row in self.window if row[0]>lower and self.root_metadata(row))
        raise ValueError(kind)
    def inject_row(self,row,effect):
        number,name,line=row;ordinal=sum(n==name for i,n,s in self.calls if i<=number)
        return name+':'+effect+':when='+str(ordinal),{
            'effect':effect,'syscall':name,'ordinal':ordinal,
            'baseline_trace_sha256':sha(self.raw),'baseline_line_number':number+1,'baseline_line':line}
    def keep(self,label,role,injections,selection,input_lengths=(),complete_capture=True):
        hits=[row for row in self.calls if '(INJECTED)' in row[2] or '(DELAYED)' in row[2]]
        assert len(hits)==len(injections),(injections,hits)
        for fault_index,spec in enumerate(injections):
            name,effect,ordinal=spec.split(':');number=int(ordinal.removeprefix('when='))
            selected=[row for row in self.calls if row[1]==name][number-1]
            marker='(DELAYED)' if effect.startswith('delay_') else '(INJECTED)'
            assert marker in selected[2],(spec,selected)
            if effect.startswith('error='): assert '= -1 '+effect.removeprefix('error=')+' ' in selected[2],selected
            if effect.startswith('retval='): assert result_value(selected)==int(effect.removeprefix('retval=')),selected
            if selection:
                detail=selection[fault_index];stage=detail.get('stage','');index=detail.get('artifact',0)
                if stage.startswith('load_') and stage.removeprefix('load_') in (
                    'read','eof_read','close','guard_metadata','length_metadata'):
                    assert self.file_call(selected,(name,),index),('Injection moved away from actual loaded artifact',detail,selected)
                elif stage=='load_open': assert LEAVES[index] in quoted(selected[2]),(detail,selected)
                elif stage=='rename': assert quoted(selected[2])==[TEMPS[index],LEAVES[index]],(detail,selected)
                elif stage in ('unlink','temp_open'): assert TEMPS[index] in quoted(selected[2]),(detail,selected)
                elif stage in ('write','file_sync','temp_metadata','temp_close'):
                    assert '/'+TEMPS[index]+'>' in selected[2],(detail,selected)
                elif 'verify' in stage: assert self.root_metadata(selected),(detail,selected)
                elif stage=='root_sync': assert selected[2].startswith('fsync('+self.fd+'<'),(detail,selected)
        item={**identity(self.path),'label':label,'role':role,'injections':injections,
            'selected_baseline':selection,'observed_faults':[r[2] for r in hits]}
        if role=='hia': item['native_mapping_closure']=native_mapping_closure(
            self.path,input_lengths,complete_capture)
        TRACES.append(item);return item


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        SELECTED.append(self._testMethodName);self.baselines={};check_pins()
    def tearDown(self): check_pins()
    def check_fence(self,row,role,root,held):
        SUPPORT.fence(root,held)
        row.setdefault('fence_observations',[]).append({'role':role,'held':held})
    def state(self,root,old,new,published=0,temps=None,extra=()):
        temps={} if temps is None else temps
        self.assertEqual(set(p.name for p in root.iterdir()),set(LEAVES)|{TEMPS[i] for i in temps}|set(extra))
        count=0
        for i,leaf in enumerate(LEAVES):
            body=new[i] if i<published else old[i]
            SUPPORT.body_equals(root/leaf,body);count+=body.length
            self.assertEqual(stat.S_IMODE((root/leaf).stat().st_mode),0o600)
        for i,body in temps.items():
            if not isinstance(body,Body): body=Body(len(body),body or b'\0')
            SUPPORT.body_equals(root/TEMPS[i],body);count+=body.length
        return count
    def success(self,base,root,old,new):
        return self.state(root,old,new,3)
    def pristine(self,base,root,old,new):
        return self.state(root,old,new)
    def run_case(self,label,old=None,new=None,status=0,*,request_expected=None,
                 setup=None,inspect=None,followup=None,traced=False,injections=None,
                 selection=None,mutator=None,file_limit=None,unchanged=False):
        global SERIAL
        old=SMALL if old is None else old;new=REPLACEMENT if new is None else new
        requested=old if request_expected is None else request_expected
        if status and not (unchanged or inspect): raise ValueError('Every error case needs an exact disk postcondition')
        SERIAL+=1;label=f'{SERIAL:04d}-{label}'
        row={'label':label,'method':self._testMethodName,
            'old':[b.describe() for b in old],'expected':[b.describe() for b in requested],
            'replacement':[b.describe() for b in new],'expected_status':status,
            'responses':{},'complete_response_equal':False,'complete_recursive_filesystem_equal':False,
            'fence_observations':[],'trace_files':{},'partial':True,'original_only':len(roles())==1}
        ROWS.append(row);paths={};parsed={}
        try:
            with roots(old) as bases,ExitStack() as stack:
                owners={role:base/'root' for role,base in bases.items()};sessions={}
                for role in roles():
                    prefix=()
                    if traced: prefix,paths[role]=trace_prefix(label,role,(injections or {}).get(role,[]))
                    exe=CONFIG.rust if role=='original-rust' else CONFIG.native
                    session=stack.enter_context(Session(exe,owners[role],role,prefix,file_limit))
                    sessions[role]=session;self.assertEqual(session.initial,(0,0,b''))
                if setup:
                    changed=setup(sessions,bases,owners,old,new)
                    if changed is not None: owners=changed
                before={role:SUPPORT.snapshot(base) for role,base in bases.items()}
                for role in roles():
                    worker=None;mutation={}
                    if mutator:
                        def mutate(role=role):
                            try: mutation['result']=mutator(role,paths[role],bases[role],owners[role])
                            except BaseException as error: mutation['error']=error
                        worker=threading.Thread(target=mutate,daemon=True);worker.start()
                    try: row['responses'][role]=sessions[role].checkpoint(requested,new,status)
                    finally:
                        if worker:
                            worker.join(TIMEOUT)
                            if worker.is_alive(): raise TimeoutError('Fixture mutation did not finish')
                            if 'error' in mutation: raise mutation['error']
                            row.setdefault('physical_mutations',{})[role]=mutation.get('result')
                    self.check_fence(row,role,owners[role],True)
                answers=list(row['responses'].values());self.assertTrue(all(v==answers[0] for v in answers))
                row['complete_response_equal']=len(roles())==2
                row['every_response_matches_expected_status_and_shape']=True
                after={role:SUPPORT.snapshot(base) for role,base in bases.items()}
                if unchanged: self.assertEqual(before,after)
                row.update(before=before,after=after,unchanged_disk_asserted=unchanged)
                row['directly_compared_expected_filesystem_bytes']={}
                checker=inspect or (self.success if status==0 else None)
                if checker:
                    for role in roles():
                        row['directly_compared_expected_filesystem_bytes'][role]=checker(
                            bases[role],owners[role],old,new) or 0
                if len(roles())==2:
                    tree,count=SUPPORT.compare_trees(bases['original-rust'],bases['hia'])
                    row.update(complete_recursive_filesystem_equal=True,
                        directly_compared_filesystem_bytes=count,filesystem=tree)
                else: row.update(directly_compared_filesystem_bytes=0,filesystem=after['original-rust'])
                if followup:
                    row['followup']=followup(sessions,bases,owners,old,new,row)
                    if len(roles())==2:
                        tree,count=SUPPORT.compare_trees(bases['original-rust'],bases['hia'])
                        row.update(final_filesystem=tree,final_full_filesystem_bytes_compared=count)
                    else: row['final_filesystem']=SUPPORT.snapshot(bases['original-rust'])
                for role in roles():
                    self.assertEqual(sessions[role].request(4),(0,0,b''))
                    sessions[role].finish();self.check_fence(row,role,owners[role],False)
                row.update(explicit_close_releases_fence=True,partial=False)
        except BaseException as error:
            row['exception']=repr(error);raise
        finally:
            pending=sys.exc_info()[0] is not None
            for role,path in paths.items():
                if not path.is_file(): continue
                try:
                    trace=Trace(path);parsed[role]=trace
                    row['trace_files'][role]=trace.keep(label,role,
                        (injections or {}).get(role,[]),(selection or {}).get(role,[]),
                        [b.length for b in (*requested,*new)],True)
                except BaseException as error:
                    item={**identity(path),'label':label,'role':role,'trace_parse_error':repr(error)}
                    TRACES.append(item);row['trace_files'][role]=item
                    if not pending: raise
        return row,parsed
    def baseline(self,label,old=None,new=None):
        if label not in self.baselines:
            self.baselines[label]=self.run_case(label+'-baseline',old,new,traced=True)[1]
        return self.baselines[label]
    def specs(self,traces,kind,index,effect):
        injections,selected={},{}
        for role,trace in traces.items():
            spec,detail=trace.inject(kind,index,effect)
            injections[role]=[spec];selected[role]=[detail]
        return injections,selected
    def fault(self,label,traces,kind,index,effect,status,**kwargs):
        injections,selected=self.specs(traces,kind,index,effect)
        return self.run_case(label,status=status,traced=True,
            injections=injections,selection=selected,**kwargs)
    def changed_expected(self,index,position=0):
        values=[b''.join(body.chunks()) for body in SMALL]
        value=bytearray(values[index]);value[position]^=0x80;values[index]=bytes(value)
        return bundle(*values)
    def assert_no_temporaries_touched(self,traces):
        for trace in traces.values():
            self.assertFalse(any(any(name in quoted(row[2]) for name in TEMPS)
                for row in trace.window if row[1] in ('openat','unlinkat','renameat','renameat2')))


    def test_01_empty_small_binary_and_mixed_bundle_success(self):
        empty=bundle(b'',b'',b'')
        mixed=bundle(b'',b'\0\xff',b'')
        for label,old,new in (('small',SMALL,REPLACEMENT),('empty',empty,empty),
                              ('empty-to-full',empty,REPLACEMENT),
                              ('full-to-empty',SMALL,empty),('mixed',mixed,SMALL)):
            with self.subTest(case=label): self.run_case(label,old,new,traced=True)

    def test_02_six_exact_64mib_inputs_and_complete_final_bytes(self):
        capacity_preflight()
        old=tuple(Body(MAXIMUM,bytes([31+i,0,255,97+i])) for i in range(3))
        new=tuple(Body(MAXIMUM,bytes([181+i,0,255,211+i])) for i in range(3))
        row,_=self.run_case('six-full-64mib',old,new)
        for role in roles():
            self.assertEqual(row['responses'][role]['request_bytes'],56+6*MAXIMUM)
            self.assertEqual(row['directly_compared_expected_filesystem_bytes'][role],3*MAXIMUM)
        row.update(full_size_case=True,complete_input_body_bytes_per_role=6*MAXIMUM,
            complete_final_file_bytes_compared_per_role=3*MAXIMUM,hash_only_comparison=False)

    def test_03_each_expected_component_requires_exact_bytes_and_length(self):
        for index in range(3):
            for position in (0,SMALL[index].length//2,SMALL[index].length-1):
                with self.subTest(index=index,position=position):
                    def setup(sessions,bases,owners,old,new):
                        for root in owners.values():
                            for i,name in enumerate(TEMPS): (root/name).write_bytes(b'untouched-'+bytes([i]))
                    row,traces=self.run_case(f'mismatch-{index}-{position}',status=9,
                        request_expected=self.changed_expected(index,position),setup=setup,
                        unchanged=True,traced=True)
                    self.assert_no_temporaries_touched(traces)
            for delta in (-1,1):
                expected=list(SMALL);expected[index]=Body(SMALL[index].length+delta,SMALL[index].pattern)
                with self.subTest(index=index,length_delta=delta):
                    self.run_case(f'mismatch-length-{index}-{delta}',status=9,
                        request_expected=tuple(expected),unchanged=True,traced=True)

    def test_04_early_mismatch_never_masks_later_read_or_root_error(self):
        baseline=self.baseline('mismatch-priority')
        wrong=self.changed_expected(0)
        for missing in (1,2):
            def setup(sessions,bases,owners,old,new):
                for root in owners.values(): (root/LEAVES[missing]).unlink()
            row,traces=self.run_case('mismatch-then-missing-'+str(missing),status=3,
                request_expected=wrong,setup=setup,unchanged=True,traced=True)
            self.assert_no_temporaries_touched(traces)
        for kind,index,effect,status in (
            ('load_read',1,'error=EIO',5),('load_read',2,'error=EIO',5),
            ('load_read',2,'retval=0',4),('load_length_metadata',2,'error=EIO',5),
            ('load_final_verify',0,'error=EIO',5)):
            row,traces=self.fault('mismatch-'+kind+'-'+str(index),baseline,kind,index,effect,status,
                request_expected=wrong,unchanged=True)
            self.assert_no_temporaries_touched(traces)

    def test_05_missing_types_links_and_oversized_current_metadata(self):
        for index in range(3):
            for kind in ('missing','directory','symlink','hardlink','fifo','oversized'):
                with self.subTest(index=index,kind=kind):
                    def setup(sessions,bases,owners,old,new):
                        for role,root in owners.items():
                            target=root/LEAVES[index];target.unlink()
                            if kind=='missing': continue
                            if kind=='directory': target.mkdir()
                            elif kind in ('symlink','hardlink'):
                                other=bases[role]/'outside';other.write_bytes(b'outside-bytes')
                                if kind=='symlink': target.symlink_to(other)
                                else: os.link(other,target)
                            elif kind=='fifo': os.mkfifo(target)
                            elif kind=='oversized':
                                with target.open('wb') as stream: stream.truncate(MAXIMUM+1)
                            else: raise ValueError(kind)
                    status=3 if kind=='missing' else 10 if kind=='oversized' else 5
                    row,traces=self.run_case(f'current-{index}-{kind}',status=status,
                        setup=setup,unchanged=True,traced=True)
                    self.assert_no_temporaries_touched(traces)

    def test_06_descriptor_anchor_survives_root_name_replacement(self):
        def setup(sessions,bases,owners,old,new):
            moved={}
            for role,root in owners.items():
                anchor=root.with_name('anchored');root.rename(anchor);root.mkdir(mode=0o700)
                (root/'sentinel').write_bytes(b'unrelated-replacement-root')
                moved[role]=anchor
            return moved
        def inspect(base,root,old,new):
            self.assertEqual((base/'root'/'sentinel').read_bytes(),b'unrelated-replacement-root')
            self.assertEqual(set(p.name for p in (base/'root').iterdir()),{'sentinel'})
            return self.success(base,root,old,new)
        self.run_case('held-directory-anchor',setup=setup,inspect=inspect)

    def test_07_complete_read_then_prepare_then_ordered_publish(self):
        row,traces=self.run_case('full-checkpoint-order',traced=True)
        for role,trace in traces.items():
            reads=[trace.reads(i) for i in range(3)]
            closes=[trace.closes(i)[-1][0] for i in range(3)]
            for i in range(3):
                self.assertEqual(sum(max(result_value(r),0) for r in reads[i]),SMALL[i].length)
                self.assertEqual(result_value(reads[i][-1]),0)
                if i<2: self.assertLess(closes[i],trace.opened(i+1)[0])
            final=trace.stage('load_final_verify')[0];replace=trace.stage('replace_verify')[0]
            self.assertLess(closes[2],final);self.assertLess(final,replace)
            self.assertLess(replace,trace.stage('unlink',0)[0])
            opened=[];closed=[];renamed=[];synced=[]
            for i in range(3):
                chain=[trace.stage(k,i)[0] for k in
                    ('unlink','temp_open','temp_metadata','post_temp_open_verify','write','file_sync','temp_close')]
                self.assertEqual(chain,sorted(chain))
                opened.append(trace.stage('temp_open',i)[0]);closed.append(trace.stage('temp_close',i)[0])
                renamed.append(trace.stage('rename',i)[0]);synced.append(trace.stage('root_sync',i)[0])
                if i: self.assertLess(closed[i-1],opened[i])
            self.assertLess(max(closed),min(renamed))
            self.assertEqual([v for i in range(3) for v in (renamed[i],synced[i])],sorted(renamed+synced))
            self.assertLess(trace.stage('post_root_sync_verify',2)[0],trace.end)
            self.assertFalse(any(r[1] in ('newfstatat','statx') and
                any(leaf in quoted(r[2]) for leaf in LEAVES) for r in trace.window))
            row.setdefault('actual_order',{})[role]={'load_closes':closes,'load_final_verify':final,
                'replacement_verify':replace,'temp_open':opened,'temp_close':closed,
                'rename':renamed,'root_sync':synced}

    def test_08_load_open_metadata_and_nested_guard_failures(self):
        baseline=self.baseline('load-open-faults')
        for index in range(3):
            for kind in ('outer_verify','pre_open_verify','open','guard_metadata','post_open_verify','length_metadata'):
                for error in ('EIO','EINTR'):
                    with self.subTest(index=index,kind=kind,error=error):
                        row,traces=self.fault(f'load-{index}-{kind}-{error}',baseline,
                            'load_'+kind,index,'error='+error,5,unchanged=True)
                        self.assert_no_temporaries_touched(traces)


    def test_09_load_read_eintr_io_and_early_eof(self):
        baseline=self.baseline('load-read-faults')
        for index in range(3):
            for kind in ('load_read','load_eof_read'):
                for error in ('EINTR','EIO'):
                    with self.subTest(index=index,kind=kind,error=error):
                        status=0 if error=='EINTR' else 5
                        row,traces=self.fault(f'{kind}-{index}-{error}',baseline,kind,index,
                            'error='+error,status,unchanged=status!=0)
                        if status: self.assert_no_temporaries_touched(traces)
                        else:
                            for trace in traces.values():
                                actual=trace.reads(index)
                                injected=[i for i,r in enumerate(actual) if '(INJECTED)' in r[2]]
                                self.assertEqual(len(injected),1)
                                self.assertLess(injected[0]+1,len(actual))
                                self.assertEqual(sum(max(result_value(r),0) for r in actual),SMALL[index].length)
            row,traces=self.fault('early-eof-'+str(index),baseline,'load_read',index,
                'retval=0',4,unchanged=True)
            self.assert_no_temporaries_touched(traces)
            for trace in traces.values():
                self.assertEqual(len(trace.reads(index)),1)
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

    def test_10_actual_growth_and_truncation_after_length_capture(self):
        for empty in (False,True):
            old=bundle(b'',b'',b'') if empty else SMALL
            baseline=self.baseline('physical-length-'+str(empty),old)
            for index in range(3):
                for kind in (('grow',) if empty else ('truncate','grow')):
                    with self.subTest(empty=empty,index=index,kind=kind):
                        size=0 if kind=='truncate' else old[index].length+5
                        def inspect(base,root,initial,new):
                            actual=list(initial)
                            raw=b''.join(initial[index].chunks())
                            raw=raw[:size] if kind=='truncate' else raw+b'\xa7'*(size-len(raw))
                            actual[index]=Body(len(raw),raw or b'\0')
                            return self.state(root,tuple(actual),new)
                        row,traces=self.fault(f'physical-{empty}-{index}-{kind}',baseline,'load_read',
                            index,'delay_enter=250000us',4,old=old,inspect=inspect,
                            mutator=self.mutation_after_length(index,kind,size))
                        self.assert_no_temporaries_touched(traces)

    def test_11_final_load_and_second_replacement_root_verification(self):
        baseline=self.baseline('final-and-replacement-verify')
        for kind in ('load_final_verify','replace_verify'):
            for error in ('EIO','EINTR'):
                with self.subTest(kind=kind,error=error):
                    row,traces=self.fault(kind+'-'+error,baseline,kind,0,'error='+error,5,unchanged=True)
                    self.assert_no_temporaries_touched(traces)
                    for trace in traces.values():
                        for i in range(3):
                            self.assertEqual(sum(max(result_value(r),0) for r in trace.reads(i)),SMALL[i].length)
                            self.assertEqual(len(trace.closes(i)),1)

    def test_12_stale_temp_leaf_types_are_removed_without_following(self):
        for kind in ('regular','symlink','hardlink','fifo'):
            def setup(sessions,bases,owners,old,new):
                for role,root in owners.items():
                    outside=bases[role]/'outside';outside.write_bytes(b'untouched-outside')
                    for name in TEMPS:
                        target=root/name
                        if kind=='regular': target.write_bytes(b'stale')
                        elif kind=='symlink': target.symlink_to(outside)
                        elif kind=='hardlink': os.link(outside,target)
                        elif kind=='fifo': os.mkfifo(target)
            def inspect(base,root,old,new):
                self.assertEqual((base/'outside').read_bytes(),b'untouched-outside')
                self.assertEqual((base/'outside').stat().st_nlink,1)
                return self.success(base,root,old,new)
            with self.subTest(kind=kind):
                self.run_case('stale-'+kind,setup=setup,inspect=inspect,traced=True)

    def test_13_temp_directory_failure_cleans_only_prepared_prefix(self):
        for index in range(3):
            def setup(sessions,bases,owners,old,new):
                for root in owners.values():
                    for i,name in enumerate(TEMPS):
                        if i==index: (root/name).mkdir()
                        else: (root/name).write_bytes(b'stale-'+bytes([i]))
            def inspect(base,root,old,new):
                self.assertTrue((root/TEMPS[index]).is_dir())
                return self.state(root,old,new,temps={i:b'stale-'+bytes([i]) for i in range(index+1,3)},
                    extra=(TEMPS[index],))
            with self.subTest(index=index):
                self.run_case('temp-directory-'+str(index),status=5,setup=setup,inspect=inspect,traced=True)

    def test_14_temp_open_metadata_and_guard_failure_leftovers(self):
        baseline=self.baseline('temp-open-faults')
        for index in range(3):
            for kind in ('pre_unlink_verify','pre_temp_open_verify','temp_open','temp_metadata','post_temp_open_verify'):
                for error in ('EIO','EINTR'):
                    with self.subTest(index=index,kind=kind,error=error):
                        retained=kind in ('temp_metadata','post_temp_open_verify')
                        def inspect(base,root,old,new):
                            return self.state(root,old,new,temps={index:b''} if retained else {})
                        self.fault(f'{kind}-{index}-{error}',baseline,kind,index,'error='+error,5,inspect=inspect)

    def test_15_temp_write_errors_retries_zero_and_real_short_write(self):
        baseline=self.baseline('temp-write-faults')
        for index in range(3):
            for effect in ('error=EIO','error=EINTR','retval=0'):
                with self.subTest(index=index,effect=effect):
                    status=0 if effect=='error=EINTR' else 5
                    row,traces=self.fault('write-'+str(index)+'-'+effect.replace('=','-'),baseline,
                        'write',index,effect,status,inspect=self.success if status==0 else self.pristine)
                    if status:
                        for trace in traces.values():
                            failed=[r[0] for r in trace.window if '(INJECTED)' in r[2]][0]
                            unlinks=[r[0] for r in trace.window if r[1]=='unlinkat' and
                                TEMPS[index] in quoted(r[2]) and r[0]>failed]
                            closed=[r[0] for r in trace.window if r[1]=='close' and
                                '/'+TEMPS[index] in r[2] and r[0]>failed]
                            self.assertEqual(len(unlinks),1);self.assertEqual(len(closed),1)
                            self.assertLess(unlinks[0],closed[0])
        for index in range(3):
            new=tuple(Body(128 if i==index else 16,bytes([173+i])) for i in range(3))
            row,_=self.run_case('real-file-size-limit-'+str(index),new=new,status=5,
                file_limit=64,inspect=self.pristine)
            row.update(real_child_RLIMIT_FSIZE=64,short_write_syscall_trace_claimed=False)

    def test_16_temp_fsync_failure_cleanup_and_eintr_retry(self):
        baseline=self.baseline('temp-fsync-faults')
        for index in range(3):
            for error in ('EIO','EINTR'):
                status=0 if error=='EINTR' else 5
                row,traces=self.fault(f'file-sync-{index}-{error}',baseline,'file_sync',index,
                    'error='+error,status,inspect=self.success if status==0 else self.pristine)
                if status:
                    for trace in traces.values():
                        failed=[r[0] for r in trace.window if '(INJECTED)' in r[2]][0]
                        unlinks=[r[0] for r in trace.window if r[1]=='unlinkat' and
                            TEMPS[index] in quoted(r[2]) and r[0]>failed]
                        closed=[r[0] for r in trace.window if r[1]=='close' and
                            '/'+TEMPS[index] in r[2] and r[0]>failed]
                        self.assertEqual(len(unlinks),1);self.assertEqual(len(closed),1)
                        self.assertLess(unlinks[0],closed[0])

    def test_17_preparation_unlink_errors_preserve_stale_suffix(self):
        baseline=self.baseline('preparation-unlink')
        for index in range(3):
            for error in ('EIO','EINTR'):
                def setup(sessions,bases,owners,old,new):
                    for root in owners.values():
                        for i,name in enumerate(TEMPS): (root/name).write_bytes(b'stale-'+bytes([i]))
                def inspect(base,root,old,new):
                    return self.state(root,old,new,temps={i:b'stale-'+bytes([i]) for i in range(index,3)})
                row,traces=self.fault(f'pre-unlink-{index}-{error}',baseline,'unlink',index,
                    'error='+error,5,setup=setup,inspect=inspect)
                for trace in traces.values():
                    self.assertEqual(sum(r[1]=='unlinkat' and TEMPS[index] in quoted(r[2])
                        for r in trace.window),1)


    def test_18_rename_errors_preserve_committed_prefix_and_cleanup_suffix(self):
        baseline=self.baseline('rename-faults')
        for kind,errors in (('rename',('EIO','EINTR')),('pre_rename_verify',('EIO','EINTR'))):
            for index in range(3):
                for error in errors:
                    status=5 if index==0 else 11
                    def inspect(base,root,old,new): return self.state(root,old,new,published=index)
                    row,traces=self.fault(f'{kind}-{index}-{error}',baseline,kind,index,
                        'error='+error,status,inspect=inspect)
                    for trace in traces.values():
                        self.assertEqual(sum(r[1] in ('renameat','renameat2') for r in trace.window),
                            index+(kind=='rename'))
                        failed=[r[0] for r in trace.window if '(INJECTED)' in r[2]][0]
                        cleaned=[quoted(r[2])[0] for r in trace.window if r[1]=='unlinkat' and r[0]>failed]
                        self.assertEqual(cleaned,list(TEMPS[index:]))

    def test_19_directory_sync_errors_retain_unpublished_temporaries(self):
        baseline=self.baseline('directory-sync-faults')
        for kind,errors in (('pre_root_sync_verify',('EIO','EINTR')),
                            ('root_sync',('EIO','EINTR')),
                            ('post_root_sync_verify',('EIO','EINTR'))):
            for index in range(3):
                for error in errors:
                    status=0 if kind=='root_sync' and error=='EINTR' else 11
                    def inspect(base,root,old,new):
                        return self.success(base,root,old,new) if status==0 else self.state(
                            root,old,new,published=index+1,temps={i:new[i] for i in range(index+1,3)})
                    row,traces=self.fault(f'{kind}-{index}-{error}',baseline,kind,index,
                        'error='+error,status,inspect=inspect)
                    if status:
                        for trace in traces.values():
                            failed=[r[0] for r in trace.window if '(INJECTED)' in r[2]][0]
                            self.assertFalse(any(r[1]=='unlinkat' and r[0]>failed for r in trace.window))
                            self.assertEqual(sum(r[1] in ('renameat','renameat2') for r in trace.window),index+1)

    def test_20_secondary_cleanup_failure_keeps_primary_result(self):
        baseline=self.baseline('cleanup-primary')
        for kind in ('rename','file_sync'):
            for index in range(3):
                primary,chosen=self.specs(baseline,kind,index,'error=EIO')
                status=5 if kind=='file_sync' or index==0 else 11
                def normal(base,root,old,new):
                    return self.state(root,old,new,published=index if kind=='rename' else 0)
                row,failed=self.run_case(f'cleanup-discover-{kind}-{index}',status=status,
                    traced=True,injections=primary,selection=chosen,inspect=normal)
                remaining=range(index,3) if kind=='rename' else range(index+1)
                for target in remaining:
                    for error in ('EIO','EINTR'):
                        combined={};selected={}
                        for role,trace in failed.items():
                            first=[r[0] for r in trace.window if '(INJECTED)' in r[2]][0]
                            cleanup=trace.choose(lambda r:r[1]=='unlinkat' and r[0]>first and
                                TEMPS[target] in quoted(r[2]))
                            secondary,detail=trace.inject_row(cleanup,'error='+error)
                            combined[role]=primary[role]+[secondary]
                            selected[role]=chosen[role]+[detail]
                        def inspect(base,root,old,new):
                            return self.state(root,old,new,published=index if kind=='rename' else 0,
                                temps={target:new[target]})
                        row,traces=self.run_case(f'cleanup-{kind}-{index}-{target}-{error}',
                            status=status,traced=True,injections=combined,selection=selected,inspect=inspect)
                        row['secondary_selected_from_actual_failed_trace']=True
                        for trace in traces.values():
                            hits=[r for r in trace.window if r[1]=='unlinkat' and '(INJECTED)' in r[2]]
                            self.assertEqual(len(hits),1)
                            self.assertFalse(any(r[1]=='unlinkat' and r[0]>hits[0][0] and
                                TEMPS[target] in quoted(r[2]) for r in trace.window))

    def test_21_file_drop_close_errors_do_not_replace_result(self):
        baseline=self.baseline('file-drop-close')
        for kind in ('load_close','temp_close'):
            for index in range(3):
                for error in ('EIO','EINTR'):
                    row,traces=self.fault(f'{kind}-{index}-{error}',baseline,kind,index,'error='+error,0)
                    for trace in traces.values():
                        name=(LEAVES if kind=='load_close' else TEMPS)[index]
                        hits=[r for r in trace.window if r[1]=='close' and '/'+name in r[2]]
                        self.assertEqual(len(hits),1)


    def framing_case(self,label,raw,status,exit_code):
        global SERIAL
        SERIAL+=1;label=f'{SERIAL:04d}-{label}'
        row={'label':label,'method':self._testMethodName,'responses':{},'partial':True,
            'complete_response_equal':False,'complete_recursive_filesystem_equal':False,
            'fence_observations':[],'trace_files':{},'framing_case':True,
            'expected_status':status,'expected_exit':exit_code,'original_only':len(roles())==1}
        ROWS.append(row);paths={}
        try:
            with roots(SMALL) as bases,ExitStack() as stack:
                sessions={}
                for role in roles():
                    prefix,paths[role]=trace_prefix(label,role,[])
                    exe=CONFIG.rust if role=='original-rust' else CONFIG.native
                    sessions[role]=stack.enter_context(Session(exe,bases[role]/'root',role,prefix))
                    self.assertEqual(sessions[role].initial,(0,0,b''))
                    for i,name in enumerate(TEMPS):
                        (bases[role]/'root'/name).write_bytes(b'must-not-touch-'+bytes([i]))
                before={role:SUPPORT.snapshot(base) for role,base in bases.items()}
                for role in roles():
                    row['responses'][role]=sessions[role].exchange([raw],status,truncate=True)
                    sessions[role].finish(exit_code)
                    self.check_fence(row,role,bases[role]/'root',False)
                after={role:SUPPORT.snapshot(base) for role,base in bases.items()};self.assertEqual(before,after)
                answers=list(row['responses'].values());self.assertTrue(all(v==answers[0] for v in answers))
                row.update(before=before,after=after,method_not_called_files_unchanged=True,
                    complete_response_equal=len(roles())==2)
                if len(roles())==2:
                    tree,count=SUPPORT.compare_trees(bases['original-rust'],bases['hia'])
                    row.update(complete_recursive_filesystem_equal=True,directly_compared_filesystem_bytes=count,
                        filesystem=tree)
                row['partial']=False
        finally:
            pending=sys.exc_info()[0] is not None
            for role,path in paths.items():
                if not path.is_file(): continue
                try:
                    trace=Trace(path)
                    row['trace_files'][role]=trace.keep(label,role,[],[],complete_capture=False)
                    self.assertFalse(any(r[1] in ('openat','unlinkat','renameat','renameat2') and
                        any(name in quoted(r[2]) for name in (*LEAVES,*TEMPS)) for r in trace.window))
                except BaseException as error:
                    record={**identity(path),'trace_parse_error':repr(error),'label':label,'role':role}
                    TRACES.append(record);row['trace_files'][role]=record
                    if not pending: raise
        return row

    def test_22_wire_six_bounds_extra_header_and_body_truncation(self):
        sizes=[b.length for b in (*SMALL,*REPLACEMENT)]
        cases=[]
        for index in range(6):
            for large in (MAXIMUM+1,(1<<64)-1):
                lengths=list(sizes);lengths[index]=large
                raw=packet(fields=lengths[:3])
                if index>=3: raw+=struct.pack('<QQQ',*lengths[3:])
                cases.append((f'capacity-{index}-{large}',raw,10,0))
        valid=packet(fields=sizes[:3])
        for length in (1,7,8,16,31): cases.append(('short-header-'+str(length),valid[:length],MALFORMED,64))
        for length in (0,1,7,8,16,23):
            cases.append(('short-extra-'+str(length),valid+struct.pack('<QQQ',*sizes[3:])[:length],MALFORMED,64))
        prefix=valid+struct.pack('<QQQ',*sizes[3:])
        for index,body in enumerate((*SMALL,*REPLACEMENT)):
            raw=b''.join(body.chunks())
            cases.append(('short-body-'+str(index),prefix+raw[:-1],MALFORMED,64))
            prefix+=raw
        cases.append(('bad-magic',packet(magic=b'BAD1'),MALFORMED,64))
        cases.append(('unknown-op12',packet(12),MALFORMED,64))
        for label,raw,status,exit_code in cases:
            with self.subTest(case=label): self.framing_case(label,raw,status,exit_code)


    def test_23_repeated_checkpoint_load_append_truncate_and_fence(self):
        def followup(sessions,bases,owners,old,new,row):
            result={};third=bundle(b'third-state',b'third-ledger',b'')
            for role,session in sessions.items():
                actual=[session.checkpoint(old,new,9),session.load(new)]
                self.check_fence(row,role,owners[role],True)
                actual.append(reply(session.request(1,new[2].length,payload=b'\0frame')))
                self.assertEqual(actual[-1],reply((0,new[2].length+6,b'')))
                actual.append(reply(session.request(2,new[2].length+6,new[2].length)))
                self.assertEqual(actual[-1],reply((0,new[2].length,b'')))
                actual.append(session.load(new))
                actual.append(session.initialize(new,2))
                actual.append(session.checkpoint(new,third))
                actual.append(session.load(third))
                self.check_fence(row,role,owners[role],True)
                self.state(owners[role],new,third,3)
                result[role]=actual
            values=list(result.values());self.assertTrue(all(v==values[0] for v in values))
            return {'complete_followup_equal':len(roles())==2,'responses':result}
        self.run_case('live-checkpoint-followups',followup=followup)

    def test_24_real_stdout_epipe_keeps_committed_files_and_releases_owners(self):
        global SERIAL
        SERIAL+=1;label=f'{SERIAL:04d}-real-checkpoint-stdout-epipe'
        row={'label':label,'method':self._testMethodName,'responses':{},'partial':True,
            'complete_response_equal':False,'complete_recursive_filesystem_equal':False,
            'fence_observations':[],'trace_files':{},'actual_closed_stdout':True,
            'successful_response_claimed':False,'expected_exit':74,'original_only':len(roles())==1}
        ROWS.append(row);paths={}
        try:
            with roots(SMALL) as bases,ExitStack() as stack:
                sessions={}
                for role in roles():
                    prefix,paths[role]=trace_prefix(label,role,[])
                    exe=CONFIG.rust if role=='original-rust' else CONFIG.native
                    sessions[role]=stack.enter_context(Session(exe,bases[role]/'root',role,prefix))
                    self.assertEqual(sessions[role].initial,(0,0,b''))
                    self.check_fence(row,role,bases[role]/'root',True)
                for role,session in sessions.items():
                    session.proc.stdout.close();session.proc.stdout=None
                    start=time.monotonic();deadline=start+TIMEOUT
                    sent=session.write_parts(checkpoint_parts(SMALL,REPLACEMENT),deadline)
                    session.proc.stdin.close();session.proc.stdin=None
                    _,stderr=session.proc.communicate(timeout=max(0.001,deadline-time.monotonic()))
                    session.inner.closed=True
                    self.assertEqual((session.proc.returncode,stderr),(74,b''))
                    self.assertLessEqual(time.monotonic()-start,TIMEOUT)
                    self.check_fence(row,role,bases[role]/'root',False)
                    compared=self.success(bases[role],bases[role]/'root',SMALL,REPLACEMENT)
                    answer={'exit':74,**sent,'committed_file_bytes_compared':compared,'stderr_hex':stderr.hex()}
                    row['responses'][role]=answer
                    FIXTURES.OBSERVATIONS.append({'role':role,'operation':'checkpoint-receipt-epipe',**answer})
                values=list(row['responses'].values());self.assertTrue(all(v==values[0] for v in values))
                row['complete_terminal_outcome_equal']=len(roles())==2
                if len(roles())==2:
                    tree,count=SUPPORT.compare_trees(bases['original-rust'],bases['hia'])
                    row.update(complete_recursive_filesystem_equal=True,
                        directly_compared_filesystem_bytes=count,filesystem=tree)
                row['partial']=False
        finally:
            pending=sys.exc_info()[0] is not None
            for role,path in paths.items():
                if not path.is_file(): continue
                item={**identity(path),'label':label,'role':role,'actual_stdout_EPIPE':True}
                try:
                    lines=path.read_text().splitlines()
                    failures=[i for i,line in enumerate(lines) if re.match(r'write\(1(?:<|,)',line) and 'EPIPE' in line]
                    self.assertTrue(failures,('Missing actual stdout EPIPE',str(path)))
                    for temp,leaf in zip(TEMPS,LEAVES):
                        renames=[i for i,line in enumerate(lines) if re.match(r'renameat2?\(',line)
                            and quoted(line)==[temp,leaf] and re.search(r'\)\s+= 0(?:\s|$)',line)]
                        self.assertEqual(len(renames),1);self.assertLess(renames[0],failures[0])
                    root_locks=[line for line in lines if line.startswith('flock(') and
                        'LOCK_EX' in line and line.endswith('= 0')]
                    self.assertEqual(len(root_locks),1)
                    root_fd=re.match(r'flock\((\d+)<',root_locks[0])[1]
                    syncs=[i for i,line in enumerate(lines) if line.startswith('fsync('+root_fd+'<')
                        and re.search(r'\)\s+= 0(?:\s|$)',line)]
                    self.assertEqual(len(syncs),3);self.assertLess(syncs[-1],failures[0])
                    item['three_renames_and_directory_syncs_precede_output_failure']=True
                    if role=='hia': item['native_mapping_closure']=native_mapping_closure(
                        path,[b.length for b in (*SMALL,*REPLACEMENT)],True)
                except BaseException as error:
                    item['trace_parse_error']=repr(error)
                    if not pending: raise
                finally:
                    TRACES.append(item);row['trace_files'][role]=item



    def test_25_full_size_last_byte_mismatch_in_each_component(self):
        capacity_preflight()
        old=tuple(Body(MAXIMUM,bytes([51+i,0,255,117+i])) for i in range(3))
        new=tuple(Body(MAXIMUM,bytes([201+i,0,255,231+i])) for i in range(3))
        for index in range(3):
            with self.subTest(component=index,changed_offset=MAXIMUM-1):
                expected=list(old);expected[index]=SingleByteChangedBody(old[index],MAXIMUM-1)
                row,_=self.run_case('full-width-last-byte-'+str(index),old,new,9,
                    request_expected=tuple(expected),unchanged=True,inspect=self.pristine)
                for role in roles():
                    self.assertEqual(row['responses'][role]['request_bytes'],56+6*MAXIMUM)
                    self.assertEqual(row['directly_compared_expected_filesystem_bytes'][role],3*MAXIMUM)
                row.update(full_size_mismatch_case=True,changed_component=index,
                    changed_offset=MAXIMUM-1,complete_input_body_bytes_per_role=6*MAXIMUM,
                    complete_unchanged_file_bytes_compared_per_role=3*MAXIMUM,hash_only_comparison=False)


def capacity_preflight():
    required=768 << 20
    probe=CONFIG.output/'capacity-reservation-probe'
    row={'required_bytes':required,'two_role_filesystem_lower_bound_bytes':576<<20,
        'margin_bytes':192<<20,'path':str(probe),'actual_allocation':False}
    BINDING['capacity_preflight']=row
    BINDING.setdefault('capacity_preflights',[]).append(row)
    row['free_before']=shutil.disk_usage(CONFIG.output).free
    if row['free_before']<required: raise OSError('Insufficient private filesystem capacity')
    fd=os.open(probe,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
    try:
        os.posix_fallocate(fd,0,required);os.fsync(fd);observed=os.fstat(fd)
        if observed.st_size!=required or observed.st_blocks*512<required:
            raise OSError('Physical reservation did not cover the required bytes')
        row.update(actual_allocation=True,actual_bytes=observed.st_size,
            allocated_bytes=observed.st_blocks*512,device=observed.st_dev,inode=observed.st_ino)
    finally:
        os.close(fd)
        probe.unlink()
        row['free_after_release']=shutil.disk_usage(CONFIG.output).free
    row['reservation_released']=True
    return row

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
    if not unchanged: raise RuntimeError('Checkpoint fixture source or executable changed')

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
    if b'backend.publish_checkpoint(&expected_bundle, &replacement_bundle)' not in wire or b'op == 7' not in wire:
        raise ValueError('Oracle wire does not call public original publish_checkpoint')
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
    report={'schema':'heptabao.journal.checkpoint.actual-sessions.v1','status':'RUNNING',
        'fresh_candidate_original_rust_producer_claimed':False,
        'scope':'Actual public original publish_checkpoint component sessions; candidate qualification belongs to the permanent strict producer/consumer gate.',
        'original_only':args.original_only,'native_executed':not args.original_only,
        'runtime_timeout_seconds_per_exchange':TIMEOUT,'runtime_PATH':'',
        'op7_single_whole_exchange_deadline_seconds':TIMEOUT,
        'per_artifact_limit':MAXIMUM,'maximum_total_input_body_bytes':6*MAXIMUM,
        'maximum_reply_payload_bytes':0,'maximum_reply_wire_bytes':16,'maximum_request_wire_bytes':56+6*MAXIMUM,
        'complete_final_files_compared_directly':True,
        'python_implements_checkpoint_or_backend_policy':False,
        'whole_backend_replaced':False,'production_server_activated':False,
        'injected_syscall_failure_is_not_physical_disk_failure':True}
    started=time.monotonic();result=None;error=None
    try:
        admit_inputs(args)
        configure_support(load_module('_heptabao_checkpoint_shared_session_fixture',args.fixtures),
                          load_module('_heptabao_checkpoint_initialize_support',args.initialize_fixtures))
        FIXTURES.OBSERVATIONS.clear();FIXTURES.TRACES.clear()
        available=unittest.defaultTestLoader.getTestCaseNames(CheckpointTests);selected=args.only or available
        if len(selected)!=len(set(selected)) or any(name not in available for name in selected):
            raise ValueError('Unknown or duplicate selected method')
        complete=selected==available
        report.update(available_methods=available,requested_methods=selected,complete_method_matrix=complete)
        suite=unittest.TestSuite(CheckpointTests(name) for name in selected)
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
            paired_observation_count=sum((row.get('complete_response_equal') is True or
                row.get('complete_terminal_outcome_equal') is True) and
                row.get('complete_recursive_filesystem_equal') is True for row in ROWS),
            complete_wire_response_pair_count=sum(row.get('complete_response_equal') is True and
                row.get('complete_recursive_filesystem_equal') is True for row in ROWS),
            complete_terminal_epipe_pair_count=sum(row.get('complete_terminal_outcome_equal') is True and
                row.get('complete_recursive_filesystem_equal') is True for row in ROWS),
            method_fence_check_count=sum(len(row.get('fence_observations',[])) for row in ROWS),
            binding=BINDING,
            pinned_inputs={str(path):{'bytes':len(raw),'sha256':sha(raw)} for path,raw in PIN_BYTES.items()})
        target=args.output/'verification.json'
        with target.open('x') as stream:
            json.dump(report,stream,sort_keys=True,indent=2);stream.write('\n')
        print(json.dumps({key:report[key] for key in
            ('status','tests_run','paired_observation_count','method_fence_check_count','elapsed_seconds')}),flush=True)
    return 0 if report['status'].endswith('PASS') and error is None else 1

if __name__=='__main__': raise SystemExit(main())
