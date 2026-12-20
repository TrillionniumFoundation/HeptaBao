"""Actual initialize_empty transport and original-Rust comparisons in private trees.

Python prepares fixtures and observes bytes/syscalls. Both implementations make
all persistence decisions. This draft is not qualified until actually executed.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import argparse, ast, errno, fcntl, importlib.util, json, os, re
import resource, select, signal, stat, struct, subprocess, sys, tempfile, time, traceback, unittest

MAXIMUM, CHUNK, TIMEOUT = 64 << 20, 64 << 10, 5.0
MALFORMED = 0x80030001
LEAVES = ('state.hbs', 'ledger.hbl', 'journal.hbj')
TEMPS = ('state.tmp', 'ledger.tmp', 'journal.tmp')
CONFIG = FIXTURES = None
ROWS, TRACES = [], []
SERIAL = 0
def sha(raw): return sha256(raw).hexdigest()
def identity(path):
    p=Path(path);raw=p.read_bytes()
    return {'path':str(p),'bytes':len(raw),'sha256':sha(raw)}
def reply(value): return {'status':value[0],'length':value[1],'body_hex':value[2].hex()}

@dataclass(frozen=True)
class Body:
    length:int
    pattern:bytes
    def __post_init__(self):
        if self.length<0 or not self.pattern: raise ValueError('Invalid fixture body')
    def chunks(self):
        unit=(self.pattern*((CHUNK+len(self.pattern)-1)//len(self.pattern)))[:CHUNK]
        remaining=self.length
        while remaining:
            part=unit[:min(remaining,CHUNK)];yield part;remaining-=len(part)
    def describe(self):
        h=sha256()
        for part in self.chunks(): h.update(part)
        return {'bytes':self.length,'sha256':h.hexdigest()}
def bundle(*items):
    assert len(items)==3
    return tuple(x if isinstance(x,Body) else Body(len(x),x or b'\0') for x in items)
SMALL=bundle(b'sealed-state\0\xff',b'sealed-ledger\x80\0',b'sealed-journal\xfe\0')
def header(lengths): return struct.pack('<4sIQQQ',b'HJQ1',5,*lengths)
def write_parts(session,parts):
    deadline=time.monotonic()+TIMEOUT;fd=session.proc.stdin.fileno();h=sha256();sent=0
    for part in parts:
        view=memoryview(part)
        while view:
            left=deadline-time.monotonic()
            if left<=0 or not select.select([],[fd],[],left)[1]: raise TimeoutError('op5 whole-request write deadline')
            n=os.write(fd,view[:CHUNK])
            if n<=0: raise OSError('No wire progress')
            h.update(view[:n]);sent+=n;view=view[n:]
    return {'request_bytes':sent,'request_sha256':h.hexdigest()}
class Session:
    def __init__(self,exe,root,role,prefix=(),create_new=False,file_limit=None):
        def limits():
            os.umask(0o077)
            if file_limit is not None:
                signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
                resource.setrlimit(resource.RLIMIT_FSIZE,(file_limit,file_limit))
        self.inner=FIXTURES.Session(exe,root,role=role,prefix=prefix,preexec=limits,create_new=create_new)
        self.proc,self.initial=self.inner.proc,self.inner.initial
    def initialize(self,bodies):
        assert all(0<=b.length<=MAXIMUM for b in bodies)
        def pieces():
            yield header(tuple(b.length for b in bodies))
            for b in bodies: yield from b.chunks()
        observation=write_parts(self,pieces());answer=self.inner.receive(5)
        FIXTURES.OBSERVATIONS[-1].update(observation,artifact_lengths=[b.length for b in bodies])
        return answer
    def request(self,*args,**kwargs): return self.inner.request(*args,**kwargs)
    def finish(self,expected=0): return self.inner.finish(expected)
    def __enter__(self): return self
    def __exit__(self,*args): return self.inner.__exit__(*args)
def fence(root,held):
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY);acquired=False
    try:
        try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);acquired=True
        except OSError as error:
            if error.errno not in (errno.EAGAIN,errno.EACCES): raise
        if acquired: fcntl.flock(fd,fcntl.LOCK_UN)
        assert acquired!=held,('writer fence',root,held,acquired)
    finally: os.close(fd)


def snapshot(base):
    result={}
    def visit(path):
        before=path.lstat();name=os.fsencode(str(path.relative_to(base))).hex()
        item={'type':stat.S_IFMT(before.st_mode),'mode':stat.S_IMODE(before.st_mode),'links':before.st_nlink}
        if stat.S_ISREG(before.st_mode):
            h=sha256();size=0
            with path.open('rb') as stream:
                while part:=stream.read(CHUNK): h.update(part);size+=len(part)
            after=path.lstat()
            keys=('st_dev','st_ino','st_size','st_mtime_ns')
            assert all(getattr(before,k)==getattr(after,k) for k in keys)
            item.update(bytes=size,sha256=h.hexdigest())
        elif stat.S_ISLNK(before.st_mode):
            item['target_hex']=os.fsencode(os.readlink(path)).replace(os.fsencode(str(base)),b'<BASE>').hex()
        result[name]=item
        if stat.S_ISDIR(before.st_mode):
            for child in sorted(path.iterdir(),key=lambda p:os.fsencode(p.name)): visit(child)
    visit(base);return result
def compare_trees(left,right):
    a,b=snapshot(left),snapshot(right);assert a==b,('filesystem differs',a,b)
    count=0
    for name,row in a.items():
        if row['type']!=stat.S_IFREG: continue
        rel=os.fsdecode(bytes.fromhex(name))
        with (left/rel).open('rb') as x,(right/rel).open('rb') as y:
            while True:
                p,q=x.read(CHUNK),y.read(CHUNK);assert p==q,rel;count+=len(p)
                if not p: break
    return a,count
def body_equals(path,body):
    with path.open('rb') as stream:
        for part in body.chunks(): assert stream.read(len(part))==part,str(path)
        assert not stream.read(1),str(path)
@contextmanager
def roots(create_new=False):
    with tempfile.TemporaryDirectory(prefix='initialize-',dir=CONFIG.output/'fixtures') as name:
        bases={role:Path(name)/short for role,short in (('original-rust','rust'),('hia','native'))}
        for base in bases.values():
            base.mkdir(mode=0o700)
            if not create_new: (base/'root').mkdir(mode=0o700)
        yield bases
def trace_prefix(label,role,injections):
    path=CONFIG.output/(label+'-'+role+'.strace')
    if path.exists(): raise FileExistsError(path)
    command=[str(CONFIG.strace),'-qq','-yy','-s','160','-o',str(path),'-e',
        'trace=read,write,close,open,openat,fcntl,flock,unlinkat,renameat,renameat2,fsync,fstat,newfstatat,statx']
    for injection in injections: command+=['-e','inject='+injection]
    return command,path
def quoted(line):
    return [ast.literal_eval(s) for s in re.findall(r'"(?:[^"\\]|\\.)*"',line)]
class Trace:
    def __init__(self,path):
        self.path=path;self.raw=path.read_bytes();self.lines=self.raw.decode(errors='strict').splitlines()
        self.calls=[(i,s.split('(',1)[0],s) for i,s in enumerate(self.lines) if re.match(r'\w+\(',s)]
        self.acks=[]
        for i,name,s in self.calls:
            if name=='write' and s.startswith('write(1') and 'HJR1' in s:
                m=re.search(r', ("(?:[^"\\]|\\.)*"), 16\)\s+= 16$',s);assert m,s
                raw=ast.literal_eval('b'+m[1]);magic,status,length=struct.unpack('<4sIQ',raw)
                assert magic==b'HJR1';self.acks.append((i,status,length))
        assert len(self.acks)>=2,('missing initialize response',str(path))
        self.begin,self.end=self.acks[0][0],self.acks[1][0]
        self.window=[row for row in self.calls if self.begin<row[0]<self.end]
        locks=[s for i,n,s in self.calls if n=='flock' and i<self.begin and s.endswith('= 0')]
        assert len(locks)==1
        m=re.match(r'flock\((\d+)<([^>]+)>',locks[0]);assert m
        self.fd,self.root=m[1],m[2]
    def choose(self,predicate):
        selected=[row for row in self.window if predicate(row)]
        assert len(selected)==1,('ambiguous or absent syscall',str(self.path),selected)
        return selected[0]
    def root_metadata(self,row):
        _,name,s=row
        return name in ('fstat','newfstatat','statx') and s.startswith(name+'('+self.fd+'<'+self.root+'>') and (name=='fstat' or '""' in s)
    def stage(self,kind,index=0):
        temp,leaf=TEMPS[index],LEAVES[index]
        if kind=='initial_verify': return next(row for row in self.window if self.root_metadata(row))
        if kind in ('pre_entry_verify','pre_unlink_verify','pre_open_verify'):
            target={'pre_entry_verify':'entry_exists','pre_unlink_verify':'unlink','pre_open_verify':'open'}[kind]
            upper=self.stage(target,index)[0]
            return [row for row in self.window if row[0]<upper and self.root_metadata(row)][-1]
        if kind=='entry_exists': return self.choose(lambda r:r[1] in ('statx','newfstatat') and leaf in quoted(r[2]))
        if kind=='unlink': return self.choose(lambda r:r[1]=='unlinkat' and temp in quoted(r[2]))
        if kind=='open': return self.choose(lambda r:r[1]=='openat' and temp in quoted(r[2]))
        if kind in ('write','file_sync','file_metadata','file_close'):
            names={'write':('write',),'file_sync':('fsync',),'file_metadata':('fstat','newfstatat','statx'),'file_close':('close',)}[kind]
            return self.choose(lambda r:r[1] in names and '<'+self.root+'/'+temp+'>' in r[2])
        if kind=='post_open_verify':
            lower=self.stage('file_metadata',index)[0]
            return next(row for row in self.window if row[0]>lower and self.root_metadata(row))
        if kind=='rename': return self.choose(lambda r:r[1] in ('renameat','renameat2') and quoted(r[2])==[temp,leaf])
        if kind=='pre_rename_verify':
            upper=self.stage('rename',index)[0]
            return [row for row in self.window if row[0]<upper and self.root_metadata(row)][-1]
        sync=[row for row in self.window if row[1]=='fsync' and row[2].startswith('fsync('+self.fd+'<'+self.root+'>')]
        if kind=='root_sync': return sync[index]
        if kind=='pre_root_sync_verify':
            lower=self.stage('rename',index)[0];upper=sync[index][0]
            return self.choose(lambda r:lower<r[0]<upper and self.root_metadata(r))
        if kind=='post_root_sync_verify':
            lower=sync[index][0]
            return next(row for row in self.window if row[0]>lower and self.root_metadata(row))
        raise ValueError(kind)
    def inject(self,row,error):
        index,name,line=row;ordinal=sum(n==name for i,n,s in self.calls if i<=index)
        return name+':error='+error+':when='+str(ordinal),{'syscall':name,'ordinal':ordinal,'baseline_line':line}
    def check_injections(self,specs):
        actual=[row for row in self.calls if '(INJECTED)' in row[2]]
        assert len(actual)==len(specs),(specs,actual)
        for spec in specs:
            m=re.fullmatch(r'(\w+):error=(\w+):when=(\d+)',spec);assert m
            hits=[r for r in actual if r[1]==m[1] and '= -1 '+m[2]+' ' in r[2]]
            assert len(hits)==1
            assert sum(n==m[1] for i,n,s in self.calls if i<=hits[0][0])==int(m[3])


class InitializeTests(unittest.TestCase):
    def setUp(self):
        SELECTED.append(self._testMethodName);check_pins()

    def tearDown(self): check_pins()

    def run_case(self,label,bodies=SMALL,expected=0,*,setup=None,inspect=None,
                 followup=None,create_new=False,traced=False,injections=None,
                 file_limit=None):
        global SERIAL
        SERIAL+=1;label=f'{SERIAL:04d}-{label}'
        row={'label':label,'method':self._testMethodName,'bodies':[b.describe() for b in bodies],
             'expected_status':expected,'responses':{},'complete_response_equal':False,
             'complete_recursive_filesystem_equal':False,'method_keeps_fence':{},
             'trace_files':{},'partial':True,'create_new':create_new}
        ROWS.append(row);paths={};parsed={}
        try:
            with roots(create_new) as bases,ExitStack() as stack:
                owner_roots={role:base/'root' for role,base in bases.items()}
                sessions={}
                for role in ('original-rust','hia'):
                    prefix=()
                    if traced:
                        prefix,paths[role]=trace_prefix(label,role,(injections or {}).get(role,[]))
                    exe=CONFIG.rust if role=='original-rust' else CONFIG.native
                    session=stack.enter_context(Session(exe,owner_roots[role],role,prefix,
                                           create_new=create_new,file_limit=file_limit))
                    sessions[role]=session
                    self.assertEqual(session.initial,(0,0,b''))
                if setup:
                    changed=setup(bases,owner_roots)
                    if changed is not None: owner_roots=changed
                for role in ('original-rust','hia'):
                    answer=sessions[role].initialize(bodies)
                    row['responses'][role]=reply(answer)
                    fence(owner_roots[role],True);row['method_keeps_fence'][role]=True
                self.assertEqual(row['responses']['original-rust'],row['responses']['hia'])
                row['complete_response_equal']=True
                for answer in row['responses'].values():
                    self.assertEqual(answer,reply((expected,0,b'')))
                row['filesystem'],row['full_file_bytes_compared']=compare_trees(
                    bases['original-rust'],bases['hia'])
                row['complete_recursive_filesystem_equal']=True
                if inspect:
                    for role in ('original-rust','hia'):
                        inspect(bases[role],owner_roots[role],bodies)
                if followup:
                    row['followup']=followup(sessions,owner_roots)
                    row['final_filesystem'],row['final_file_bytes_compared']=compare_trees(
                        bases['original-rust'],bases['hia'])
                for role in ('original-rust','hia'):
                    self.assertEqual(sessions[role].request(4),(0,0,b''))
                    sessions[role].finish()
                    fence(owner_roots[role],False)
                row['explicit_close_releases_fence']=True
                row['partial']=False
        except BaseException as error:
            row['exception']=repr(error)
            raise
        finally:
            # Evidence capture never replaces the original runtime failure.
            pending=sys.exc_info()[0] is not None
            for role,path in paths.items():
                if not path.is_file(): continue
                evidence={**identity(path),'label':label,'role':role}
                row['trace_files'][role]=evidence;TRACES.append(evidence)
                try:
                    trace=Trace(path);parsed[role]=trace
                    trace.check_injections((injections or {}).get(role,[]))
                    evidence['injections_observed']=True
                except BaseException as error:
                    evidence['trace_parse_error']=repr(error)
                    if not pending: raise
        return row,parsed

    def baseline(self,label='fault-baseline'):
        return self.run_case(label,traced=True)[1]

    def specs(self,baseline,stage,index,error):
        injections={};selection={}
        for role,trace in baseline.items():
            spec,detail=trace.inject(trace.stage(stage,index),error)
            injections[role]=[spec];selection[role]=detail
        return injections,selection

    def success_files(self,base,root,bodies):
        self.assertEqual(set(p.name for p in root.iterdir()),set(LEAVES))
        for leaf,body in zip(LEAVES,bodies):
            body_equals(root/leaf,body)
            self.assertEqual(stat.S_IMODE((root/leaf).stat().st_mode),0o600)

    def test_01_opaque_empty_and_small_binary_bodies(self):
        fixtures=(bundle(b'',b'',b''),bundle(b'\0',b'',b'\xff'),
                  SMALL,bundle(bytes(range(256)),bytes(reversed(range(256))),b'\0\xff'*2048))
        for create_new in (False,True):
            for index,bodies in enumerate(fixtures):
                with self.subTest(create_new=create_new,case=index):
                    self.run_case(f'small-{create_new}-{index}',bodies,
                                  create_new=create_new,inspect=self.success_files)

    def test_02_open_owner_allows_unrelated_entries(self):
        def setup(bases,roots):
            for root in roots.values():
                (root/'unrelated').write_bytes(b'leave me')
                (root/'subdirectory').mkdir(mode=0o700)
        def inspect(base,root,bodies):
            for leaf,body in zip(LEAVES,bodies): body_equals(root/leaf,body)
            self.assertEqual((root/'unrelated').read_bytes(),b'leave me')
            self.assertTrue((root/'subdirectory').is_dir())
            self.assertFalse(any((root/name).exists() for name in TEMPS))
        self.run_case('unrelated',setup=setup,inspect=inspect)

    def test_03_each_existing_active_name_and_type_rejects(self):
        for index,leaf in enumerate(LEAVES):
            for kind in ('regular','directory','symlink','dangling','fifo'):
                with self.subTest(leaf=leaf,kind=kind):
                    before={}
                    def setup(bases,roots):
                        for role,root in roots.items():
                            path=root/leaf
                            if kind=='regular': path.write_bytes(b'existing')
                            elif kind=='directory': path.mkdir(mode=0o700)
                            elif kind=='fifo': os.mkfifo(path,0o600)
                            elif kind=='symlink':
                                (bases[role]/'target').write_bytes(b'target')
                                path.symlink_to(bases[role]/'target')
                            else: path.symlink_to(bases[role]/'missing')
                            before[role]=snapshot(bases[role])
                    def inspect(base,root,bodies):
                        role=next(role for role in before if base.name==('rust' if role=='original-rust' else 'native'))
                        self.assertEqual(snapshot(base),before[role])
                    self.run_case(f'exists-{index}-{kind}',expected=2,setup=setup,inspect=inspect)

    def test_04_stale_regular_symlink_hardlink_and_fifo_temps(self):
        for kind in ('regular','symlink','hardlink','fifo'):
            with self.subTest(kind=kind):
                def setup(bases,roots):
                    for role,root in roots.items():
                        (bases[role]/'target').write_bytes(b'preserved-target')
                        for temp in TEMPS:
                            path=root/temp
                            if kind=='regular': path.write_bytes(b'stale')
                            elif kind=='symlink': path.symlink_to(bases[role]/'target')
                            elif kind=='hardlink': os.link(bases[role]/'target',path)
                            else: os.mkfifo(path,0o600)
                def inspect(base,root,bodies):
                    self.success_files(base,root,bodies)
                    self.assertEqual((base/'target').read_bytes(),b'preserved-target')
                self.run_case('stale-'+kind,setup=setup,inspect=inspect,traced=kind=='hardlink')

    def test_05_temp_directory_errors_clean_only_prepared_prefix(self):
        for index,temp in enumerate(TEMPS):
            with self.subTest(index=index):
                def setup(bases,roots):
                    for root in roots.values():
                        for i,name in enumerate(TEMPS):
                            if i==index: (root/name).mkdir(mode=0o700)
                            else: (root/name).write_bytes(b'stale-'+bytes([i]))
                def inspect(base,root,bodies):
                    self.assertEqual(set(p.name for p in root.iterdir()),set(TEMPS[index:]))
                    self.assertTrue((root/temp).is_dir())
                    for i in range(index+1,3):
                        self.assertEqual((root/TEMPS[i]).read_bytes(),b'stale-'+bytes([i]))
                self.run_case(f'temp-directory-{index}',expected=5,setup=setup,inspect=inspect,traced=True)

    def test_06_second_initialize_and_live_journal_operations(self):
        def followup(sessions,roots):
            answers={}
            for role in ('original-rust','hia'):
                session=sessions[role]
                second=session.initialize(bundle(b'other-state',b'other-ledger',b'other-journal'))
                read=session.request(3)
                self.assertEqual(second,(2,0,b''))
                journal=b''.join(SMALL[2].chunks())
                self.assertEqual(read,(0,len(journal),journal))
                append=session.request(1,expected=len(journal),payload=b'+tail')
                self.assertEqual(append,(0,len(journal)+5,b''))
                truncated=session.request(2,expected=len(journal)+5,target=3)
                self.assertEqual(truncated,(0,3,b''))
                final=session.request(3);self.assertEqual(final,(0,3,journal[:3]))
                answers[role]=[reply(x) for x in (second,read,append,truncated,final)]
                fence(roots[role],True)
            self.assertEqual(answers['original-rust'],answers['hia'])
            return answers
        self.run_case('continued-owner',inspect=self.success_files,followup=followup)

    def test_07_three_exact_64mib_bodies(self):
        space=os.statvfs(CONFIG.output)
        free=space.f_bavail*space.f_frsize
        self.assertGreaterEqual(free,6*MAXIMUM+(32<<20),'Need space for both real three-artifact bundles')
        bodies=(Body(MAXIMUM,b'\x00S\xff1'),Body(MAXIMUM,b'\x80L\x01\xfe'),
                Body(MAXIMUM,b'J\x00\xff\x7f'))
        row,_=self.run_case('three-max',bodies,inspect=self.success_files)
        self.assertEqual(row['full_file_bytes_compared'],3*MAXIMUM)

    def test_08_actual_prepare_publish_and_sync_order(self):
        for create_new in (False,True):
            with self.subTest(create_new=create_new):
                row,traces=self.run_case('order-'+str(create_new),traced=True,
                    create_new=create_new,inspect=self.success_files)
                for role,trace in traces.items():
                    exists=[trace.stage('entry_exists',i)[0] for i in range(3)]
                    opened=[trace.stage('open',i)[0] for i in range(3)]
                    closed=[trace.stage('file_close',i)[0] for i in range(3)]
                    renamed=[trace.stage('rename',i)[0] for i in range(3)]
                    synced=[trace.stage('root_sync',i)[0] for i in range(3)]
                    self.assertEqual(exists,sorted(exists))
                    self.assertLess(max(exists),trace.stage('unlink',0)[0])
                    for i in range(3):
                        chain=[trace.stage(k,i)[0] for k in
                            ('unlink','open','file_metadata','post_open_verify','write','file_sync','file_close')]
                        self.assertEqual(chain,sorted(chain))
                        if i<2: self.assertLess(closed[i],opened[i+1])
                    self.assertLess(max(closed),min(renamed))
                    self.assertEqual([v for i in range(3) for v in (renamed[i],synced[i])],
                                     sorted(renamed+synced))
                    self.assertLess(trace.stage('post_root_sync_verify',2)[0],trace.end)
                    row.setdefault('actual_order',{})[role]={
                        'entry_exists':exists,'open':opened,'close':closed,
                        'rename':renamed,'root_sync':synced}


    def test_09_open_metadata_and_guard_failures_keep_exact_temporaries(self):
        baseline=self.baseline('open-fault-baseline')
        for stage in ('entry_exists','pre_entry_verify','pre_unlink_verify',
                      'pre_open_verify','open','file_metadata','post_open_verify'):
            for index in range(3):
                with self.subTest(stage=stage,index=index):
                    injections,selection=self.specs(baseline,stage,index,'EIO')
                    retained=stage in ('file_metadata','post_open_verify')
                    def inspect(base,root,bodies):
                        expected={TEMPS[index]} if retained else set()
                        self.assertEqual(set(p.name for p in root.iterdir()),expected)
                        if retained: self.assertEqual((root/TEMPS[index]).read_bytes(),b'')
                    row,_=self.run_case(f'{stage}-{index}-EIO',expected=5,traced=True,
                        injections=injections,inspect=inspect)
                    row['actual_baseline_selection']=selection
        injections,selection=self.specs(baseline,'initial_verify',0,'EIO')
        row,_=self.run_case('initial-root-verify-EIO',expected=5,traced=True,
            injections=injections,
            inspect=lambda base,root,bodies:self.assertEqual(list(root.iterdir()),[]))
        row['actual_baseline_selection']=selection

    def test_10_write_errors_eintr_retry_and_real_file_size_limit(self):
        baseline=self.baseline('write-fault-baseline')
        for index in range(3):
            for error in ('EIO','EINTR'):
                with self.subTest(index=index,error=error):
                    injections,selection=self.specs(baseline,'write',index,error)
                    status=5 if error=='EIO' else 0
                    inspect=(lambda base,root,bodies:self.assertEqual(list(root.iterdir()),[])) if status else self.success_files
                    row,traces=self.run_case(f'write-{index}-{error}',expected=status,
                        traced=True,injections=injections,inspect=inspect)
                    row['actual_baseline_selection']=selection
                    if error=='EIO':
                        for role,trace in traces.items():
                            failed=[r for r in trace.window if '(INJECTED)' in r[2]][0][0]
                            cleanup=[r[0] for r in trace.window if r[1]=='unlinkat'
                                     and TEMPS[index] in quoted(r[2]) and r[0]>failed]
                            closed=[r[0] for r in trace.window if r[1]=='close'
                                    and '/'+TEMPS[index] in r[2] and r[0]>failed]
                            self.assertEqual(len(cleanup),1);self.assertEqual(len(closed),1)
                            self.assertLess(cleanup[0],closed[0])
        for index in range(3):
            with self.subTest(real_RLIMIT_FSIZE_index=index):
                bodies=tuple(Body(128 if i==index else 16,bytes([65+i])) for i in range(3))
                row,_=self.run_case(f'real-fsize-{index}',bodies,expected=5,file_limit=64,
                    inspect=lambda base,root,bodies:self.assertEqual(list(root.iterdir()),[]))
                row['real_child_RLIMIT_FSIZE']=64
                row['short_write_syscall_trace_claimed']=False

    def test_11_temporary_fsync_errors_and_eintr_retry(self):
        baseline=self.baseline('temp-fsync-baseline')
        for index in range(3):
            for error in ('EIO','EINTR'):
                with self.subTest(index=index,error=error):
                    injections,selection=self.specs(baseline,'file_sync',index,error)
                    status=5 if error=='EIO' else 0
                    inspect=(lambda base,root,bodies:self.assertEqual(list(root.iterdir()),[])) if status else self.success_files
                    row,traces=self.run_case(f'temp-fsync-{index}-{error}',expected=status,
                        traced=True,injections=injections,inspect=inspect)
                    row['actual_baseline_selection']=selection
                    if error=='EIO':
                        for trace in traces.values():
                            fail=[r[0] for r in trace.window if '(INJECTED)' in r[2]][0]
                            removes=[r[0] for r in trace.window if r[1]=='unlinkat'
                                     and TEMPS[index] in quoted(r[2]) and r[0]>fail]
                            closes=[r[0] for r in trace.window if r[1]=='close'
                                    and '/'+TEMPS[index] in r[2] and r[0]>fail]
                            self.assertEqual(len(removes),1);self.assertEqual(len(closes),1)
                            self.assertLess(removes[0],closes[0])

    def test_12_preparation_unlink_errors_are_not_retried(self):
        baseline=self.baseline('unlink-fault-baseline')
        for index in range(3):
            for error in ('EIO','EINTR'):
                with self.subTest(index=index,error=error):
                    injections,selection=self.specs(baseline,'unlink',index,error)
                    def setup(bases,roots):
                        for root in roots.values():
                            for i,name in enumerate(TEMPS): (root/name).write_bytes(b'stale-'+bytes([i]))
                    def inspect(base,root,bodies):
                        self.assertEqual(set(p.name for p in root.iterdir()),set(TEMPS[index:]))
                        for i in range(index,3):
                            self.assertEqual((root/TEMPS[i]).read_bytes(),b'stale-'+bytes([i]))
                    row,traces=self.run_case(f'pre-unlink-{index}-{error}',expected=5,
                        setup=setup,inspect=inspect,traced=True,injections=injections)
                    row['actual_baseline_selection']=selection
                    for trace in traces.values():
                        hits=[r for r in trace.window if r[1]=='unlinkat' and TEMPS[index] in quoted(r[2])]
                        self.assertEqual(len(hits),1)


    def test_13_rename_and_pre_rename_errors_preserve_published_prefix(self):
        baseline=self.baseline('rename-fault-baseline')
        for stage,errors in (('rename',('EIO','EINTR')),('pre_rename_verify',('EIO',))):
            for index in range(3):
                for error in errors:
                    with self.subTest(stage=stage,index=index,error=error):
                        injections,selection=self.specs(baseline,stage,index,error)
                        def inspect(base,root,bodies):
                            self.assertEqual(set(p.name for p in root.iterdir()),set(LEAVES[:index]))
                            for i in range(index): body_equals(root/LEAVES[i],bodies[i])
                        status=5 if index==0 else 11
                        row,traces=self.run_case(f'{stage}-{index}-{error}',expected=status,
                            traced=True,injections=injections,inspect=inspect)
                        row['actual_baseline_selection']=selection
                        for trace in traces.values():
                            renames=[r for r in trace.window if r[1] in ('renameat','renameat2')]
                            self.assertEqual(len(renames),index+(stage=='rename'))
                            fail=[r[0] for r in trace.window if '(INJECTED)' in r[2]][0]
                            cleaned=[quoted(r[2])[0] for r in trace.window
                                     if r[1]=='unlinkat' and r[0]>fail]
                            self.assertEqual(cleaned,list(TEMPS[index:]))

    def test_14_directory_sync_errors_keep_remaining_prepared_files(self):
        baseline=self.baseline('directory-sync-baseline')
        for stage,errors in (('pre_root_sync_verify',('EIO',)),
                             ('root_sync',('EIO','EINTR')),
                             ('post_root_sync_verify',('EIO',))):
            for index in range(3):
                for error in errors:
                    with self.subTest(stage=stage,index=index,error=error):
                        injections,selection=self.specs(baseline,stage,index,error)
                        status=0 if stage=='root_sync' and error=='EINTR' else 11
                        def inspect(base,root,bodies):
                            if status==0: return self.success_files(base,root,bodies)
                            wanted=set(LEAVES[:index+1])|set(TEMPS[index+1:])
                            self.assertEqual(set(p.name for p in root.iterdir()),wanted)
                            for i,body in enumerate(bodies):
                                body_equals(root/(LEAVES[i] if i<=index else TEMPS[i]),body)
                        row,traces=self.run_case(f'{stage}-{index}-{error}',expected=status,
                            traced=True,injections=injections,inspect=inspect)
                        row['actual_baseline_selection']=selection
                        if status:
                            for trace in traces.values():
                                fail=[r[0] for r in trace.window if '(INJECTED)' in r[2]][0]
                                self.assertFalse(any(r[1]=='unlinkat' and r[0]>fail for r in trace.window))
                                self.assertEqual(sum(r[1] in ('renameat','renameat2') for r in trace.window),index+1)

    def test_15_cleanup_unlink_errors_do_not_replace_original_failure(self):
        baseline=self.baseline('cleanup-original-baseline')
        for stage in ('rename','file_sync'):
            for index in range(3):
                primary,primary_selection=self.specs(baseline,stage,index,'EIO')
                status=5 if stage=='file_sync' or index==0 else 11
                row,failed=self.run_case(f'cleanup-discover-{stage}-{index}',
                    expected=status,traced=True,injections=primary)
                row['actual_baseline_selection']=primary_selection
                remaining=range(index,3) if stage=='rename' else range(index+1)
                for target in remaining:
                    for error in ('EIO','EINTR'):
                        with self.subTest(stage=stage,index=index,target=target,error=error):
                            combined={};selection={}
                            for role,trace in failed.items():
                                fail=[r[0] for r in trace.window if '(INJECTED)' in r[2]][0]
                                cleanup=trace.choose(lambda r:r[1]=='unlinkat' and r[0]>fail
                                    and TEMPS[target] in quoted(r[2]))
                                secondary,detail=trace.inject(cleanup,error)
                                combined[role]=primary[role]+[secondary]
                                selection[role]=detail
                            def inspect(base,root,bodies):
                                active=set(LEAVES[:index]) if stage=='rename' else set()
                                self.assertEqual(set(p.name for p in root.iterdir()),active|{TEMPS[target]})
                                for i in range(index if stage=='rename' else 0):
                                    body_equals(root/LEAVES[i],bodies[i])
                                body_equals(root/TEMPS[target],bodies[target])
                            row,traces=self.run_case(f'cleanup-{stage}-{index}-{target}-{error}',
                                expected=status,traced=True,injections=combined,inspect=inspect)
                            row['primary_selection']=primary_selection
                            row['cleanup_selection_from_actual_failed_trace']=selection
                            for trace in traces.values():
                                injected=[r for r in trace.window if '(INJECTED)' in r[2] and r[1]=='unlinkat']
                                self.assertEqual(len(injected),1)
                                after=[r for r in trace.window if r[1]=='unlinkat'
                                       and TEMPS[target] in quoted(r[2]) and r[0]>injected[0][0]]
                                self.assertFalse(after)


    def test_16_wire_length_admission_and_truncated_bodies_do_not_call_method(self):
        cases=[]
        for index in range(3):
            for too_long in (MAXIMUM+1,(1<<64)-1):
                lengths=[0,0,0];lengths[index]=too_long
                cases.append((f'oversize-{index}-{too_long}',header(lengths),10,0,False))
        complete=header((4,3,2))+b'SSSSLLLJJ'
        for length in (0,3,4,6,7,8):
            cases.append((f'truncated-body-{length}',complete[:32+length],MALFORMED,64,True))
        for length in (4,8,16,24,31):
            cases.append((f'truncated-header-{length}',complete[:length],MALFORMED,64,True))
        for label,raw,status,exit_code,eof in cases:
            with self.subTest(case=label),roots() as bases,ExitStack() as stack:
                row={'label':label,'method':self._testMethodName,'wire_admission':True,
                     'expected_status':status,'expected_exit':exit_code,
                     'responses':{},'partial':True}
                ROWS.append(row);sessions={};before={}
                try:
                    for role in ('original-rust','hia'):
                        exe=CONFIG.rust if role=='original-rust' else CONFIG.native
                        session=stack.enter_context(Session(exe,bases[role]/'root',role))
                        self.assertEqual(session.initial,(0,0,b''));sessions[role]=session
                        if status==10:
                            # A real method call would reject this existing active file with 2.
                            (bases[role]/'root'/LEAVES[0]).write_bytes(b'existing-state')
                        before[role]=snapshot(bases[role])
                    for role in ('original-rust','hia'):
                        session=sessions[role]
                        sent=write_parts(session,(raw,))
                        if eof:
                            session.proc.stdin.close();session.proc.stdin=None
                        answer=session.inner.receive(5);row['responses'][role]=reply(answer)
                        FIXTURES.OBSERVATIONS[-1].update(sent)
                        session.finish(exit_code);fence(bases[role]/'root',False)
                    self.assertEqual(row['responses']['original-rust'],row['responses']['hia'])
                    row['complete_response_equal']=True
                    self.assertEqual(row['responses']['original-rust'],reply((status,0,b'')))
                    for role in ('original-rust','hia'):
                        self.assertEqual(snapshot(bases[role]),before[role])
                    row['filesystem'],row['full_file_bytes_compared']=compare_trees(
                        bases['original-rust'],bases['hia'])
                    row.update(complete_recursive_filesystem_equal=True,
                               transport_exit_releases_fence=True,partial=False)
                except BaseException as error:
                    row['exception']=repr(error);raise

    def test_17_owned_directory_anchor_survives_path_replacement(self):
        def setup(bases,roots):
            anchored={}
            for role,root in roots.items():
                held=bases[role]/'held-root';root.rename(held);root.mkdir(mode=0o700)
                (root/'journal.hbj').write_bytes(b'replacement-journal')
                (root/'keep').write_bytes(b'not-owned')
                anchored[role]=held
            return anchored
        def inspect(base,root,bodies):
            self.success_files(base,root,bodies)
            replacement=base/'root'
            self.assertEqual(set(p.name for p in replacement.iterdir()),{'journal.hbj','keep'})
            self.assertEqual((replacement/'journal.hbj').read_bytes(),b'replacement-journal')
            self.assertEqual((replacement/'keep').read_bytes(),b'not-owned')
        def followup(sessions,roots):
            answers={}
            for role in ('original-rust','hia'):
                value=sessions[role].request(3)
                journal=b''.join(SMALL[2].chunks())
                self.assertEqual(value,(0,len(journal),journal));answers[role]=reply(value)
            return answers
        self.run_case('descriptor-anchor',setup=setup,inspect=inspect,followup=followup)


SOURCE_IDENTITIES={
    'crates/heptabao-durable-service/src/backend.rs':
        '5b76115a11625e18142ebbc2a04ca4c21d88f2c73735b354cb8c5e35eda29f87',
    'crates/heptabao-filesystem-guard/src/lib.rs':
        '7de45d9839a55ba9e1f2fc60535840f241f8366c4b8273a3e90e27a0164864fd',
    'crates/heptabao-filesystem-guard/src/relative.rs':
        'be660bea286be359f4883615c4982f2ebfc4e021b929e13dc133d5cae3017a91'}
PIN_BYTES,SELECTED={},[]
BINDING={'source_and_executables_unchanged':None}

def unique_object(pairs):
    value={}
    for key,item in pairs:
        if key in value: raise ValueError('Duplicate JSON key: '+key)
        value[key]=item
    return value

def pin(path):
    path=Path(path).absolute()
    before=path.lstat()
    if not stat.S_ISREG(before.st_mode): raise ValueError('Non-regular input: '+str(path))
    raw=path.read_bytes();after=path.lstat()
    fields=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode')
    if any(getattr(before,x)!=getattr(after,x) for x in fields) or len(raw)!=after.st_size:
        raise ValueError('Input changed while read: '+str(path))
    PIN_BYTES[path]=raw
    return raw

def check_pins():
    try: unchanged=all(path.read_bytes()==raw for path,raw in PIN_BYTES.items())
    except BaseException as error:
        BINDING.update(source_and_executables_unchanged=False,source_read_error=repr(error));raise
    BINDING['source_and_executables_unchanged']=unchanged
    if not unchanged: raise RuntimeError('Initialize fixture source or executable changed')

def admit_inputs(args):
    native=pin(args.native);rust=pin(args.rust);build_raw=pin(args.native_build)
    oracle_raw=pin(args.rust_identity)
    if sha(build_raw)!=args.native_build_sha256: raise ValueError('External native-build digest mismatch')
    if sha(oracle_raw)!=args.rust_identity_sha256: raise ValueError('External original-Rust receipt digest mismatch')
    build=json.loads(build_raw,object_pairs_hook=unique_object)
    original=json.loads(oracle_raw,object_pairs_hook=unique_object)
    if build['status']!='NATIVE_JOURNAL_SESSION_BUILT' or build['executable_sha256']!=sha(native):
        raise ValueError('Native build/executable mismatch')
    if build['executable']['bytes']!=len(native) or build['executable']['sha256']!=sha(native):
        raise ValueError('Native artifact identity mismatch')
    if original['executable']['bytes']!=len(rust) or original['executable']['sha256']!=sha(rust):
        raise ValueError('Original-Rust executable identity mismatch')
    if original['original_backend_sha256']!=SOURCE_IDENTITIES['crates/heptabao-durable-service/src/backend.rs']:
        raise ValueError('Foreign original backend')
    if not original['original_source_unchanged'] or not original['dependency_identities_unchanged']:
        raise ValueError('Original Rust custody not established')
    if original['original_source_file_count']!=1254:
        raise ValueError('Original source closure is incomplete')
    wire=pin(args.rust_wire)
    if original['wire']['bytes']!=len(wire) or original['wire']['sha256']!=sha(wire):
        raise ValueError('Original-Rust wire source mismatch')
    if b'initialize_empty' not in wire or b'BackendBundle' not in wire:
        raise ValueError('Oracle wire does not call original initialize_empty')
    rustc=pin(args.rustc)
    if sha(rustc)!='3690cc576ede140504698405d5d8fa3826aaadbe71699c6c4ed0a565d6f493e2':
        raise ValueError('Different original Rust compiler binary')
    verbose=subprocess.check_output([str(args.rustc),'-vV'],text=True,timeout=5)
    if verbose!=original['rustc_verbose_version'] or 'release: 1.98.0\n' not in verbose:
        raise ValueError('Original Rust compiler verbose identity mismatch')
    for relative,digest in SOURCE_IDENTITIES.items():
        if sha(pin(args.repository/relative))!=digest:
            raise ValueError('Original source drift: '+relative)
    pin(Path(__file__).absolute());pin(args.fixtures);pin(args.strace)
    BINDING.update(native_build=build,original_rust_component_identity=original,
        native_build_external_sha256=args.native_build_sha256,
        original_rust_receipt_external_sha256=args.rust_identity_sha256,
        actual_rustc_verbose_version=verbose)
    check_pins();BINDING['admission_complete']=True

def main():
    global CONFIG,FIXTURES
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('native','rust','native-build','rust-identity','rust-wire','rustc',
                 'repository','fixtures','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--native-build-sha256',required=True)
    parser.add_argument('--rust-identity-sha256',required=True)
    parser.add_argument('--strace',type=Path,default=Path('/usr/bin/strace'))
    parser.add_argument('--only',action='append',default=[])
    args=parser.parse_args()
    for name in ('native','rust','native_build','rust_identity','rust_wire','rustc',
                 'repository','fixtures','output','strace'):
        setattr(args,name,getattr(args,name).absolute())
    for digest in (args.native_build_sha256,args.rust_identity_sha256):
        if not re.fullmatch('[0-9a-f]{64}',digest): parser.error('External digests must be exact lowercase SHA256')
    CONFIG=args;FIXTURES=None;args.output.mkdir(mode=0o700);(args.output/'fixtures').mkdir(mode=0o700)
    ROWS.clear();TRACES.clear();SELECTED.clear();PIN_BYTES.clear()
    BINDING.clear();BINDING.update(source_and_executables_unchanged=None,admission_complete=False)
    report={'schema':'heptabao.journal.initialize-empty.actual-sessions.v1',
        'status':'RUNNING','fresh_candidate_original_rust_producer_claimed':False,
        'scope':'Component differential of original initialize_empty and actual HIA ELF; permanent candidate admission remains the responsibility of its strict original-Rust producer/consumer gate.',
        'runtime_timeout_seconds_per_exchange':TIMEOUT,'runtime_PATH':'',
        'per_artifact_limit':MAXIMUM,'maximum_total_body_bytes':3*MAXIMUM,
        'python_implements_initialization_or_publication':False,
        'whole_backend_replaced':False,'production_server_activated':False,
        'injected_syscall_failure_is_not_physical_disk_failure':True}
    started=time.monotonic();result=None;error=None
    try:
        admit_inputs(args)
        module_name='_heptabao_initialize_original_session_fixture'
        spec=importlib.util.spec_from_file_location(module_name,args.fixtures)
        if spec is None or spec.loader is None: raise ImportError(args.fixtures)
        FIXTURES=importlib.util.module_from_spec(spec);sys.modules[module_name]=FIXTURES
        spec.loader.exec_module(FIXTURES)
        if FIXTURES.TIMEOUT!=TIMEOUT or FIXTURES.MAXIMUM!=MAXIMUM:
            raise ValueError('Existing transport fixture budgets changed')
        FIXTURES.OBSERVATIONS.clear();FIXTURES.TRACES.clear()
        available=unittest.defaultTestLoader.getTestCaseNames(InitializeTests)
        selected=args.only or available
        if len(selected)!=len(set(selected)) or any(x not in available for x in selected):
            raise ValueError('Unknown or duplicate selected method')
        report.update(available_methods=available,requested_methods=selected,
                      complete_method_matrix=selected==available)
        suite=unittest.TestSuite(InitializeTests(name) for name in selected)
        result=unittest.TextTestRunner(verbosity=2).run(suite)
        check_pins()
        report['status']='PASS' if result.wasSuccessful() and not result.skipped else 'FAIL'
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
            skips=[[str(test),detail] for test,detail in result.skipped] if result else [],selected_methods=list(SELECTED),
            paired_observations=ROWS,syscall_evidence=TRACES,
            raw_session_events=list(FIXTURES.OBSERVATIONS) if FIXTURES else [],
            paired_observation_count=sum(row.get('complete_response_equal') is True
                                         and row.get('complete_recursive_filesystem_equal') is True for row in ROWS),
            method_fence_check_count=sum(sum(row.get('method_keeps_fence',{}).values()) for row in ROWS),
            binding=BINDING,
            pinned_inputs={str(path):{'bytes':len(raw),'sha256':sha(raw)} for path,raw in PIN_BYTES.items()})
        target=args.output/'verification.json'
        with target.open('x') as stream:
            json.dump(report,stream,sort_keys=True,indent=2);stream.write('\n')
        print(json.dumps({key:report[key] for key in
            ('status','tests_run','paired_observation_count','method_fence_check_count','elapsed_seconds')}),flush=True)
    return 0 if report['status']=='PASS' and error is None else 1

if __name__=='__main__': raise SystemExit(main())
