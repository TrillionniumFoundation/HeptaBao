"""4096 deterministic full-state observations against original RequestRegistry.

Production HIA and the unchanged Rust methods receive complete real IDs, paths,
all ServiceOperation variants, binary SecretValue bytes, and full-width options.
Profile parsing is an adapter; transitions and binding equality run in Rust's
original private maps. Original Invariant errors are compared after mutation.
"""
from hashlib import sha256
import random
import struct
import unittest
from hia.tools.native import NativeModule
from hia.tests.service_request_registry_rust_oracle import ServiceRequestRegistryRustOracle
from hia.tests.test_service_request_registry import (
    ROOT,SOURCES,EXPORTS,PREFIX,MAX_U64,MAX_STATE,key_wire,binding_wire,store_wire,unpack_rows)

CORPUS_CASES={'transitions':2048,'trace_steps':1024,'wire_admission':1024}
METHODS=('abort','mark_resolved','mark_unresolved','resolve_unresolved')

def random_binding(rng):
    operation=rng.randrange(4)
    optional=rng.choice((None,0,1,(1<<32)+7,1<<63,MAX_U64)) if operation<2 else None
    value=rng.randbytes(rng.randrange(1,65)) if operation==1 else b''
    return binding_wire(rng.choice(('/', '/a', '/secret/app', '/x_0/y-z', '/config')),operation,optional,value)

def random_command(rng,state):
    rows=unpack_rows(state)
    known=[key for _,key,_ in rows]
    key=rng.choice(known+[(b'p',b'n',f'new{rng.randrange(8)}'.encode())])
    method=rng.choice(('begin',*METHODS,'counts','begin'))
    if method=='counts': return ('counts',state,b'\xa5'*rng.choice((0,39,40,40,40,41)))
    if method=='begin':
        matches=[binding for tag,k,binding in rows if k==key and tag<2]
        binding=rng.choice(matches) if matches and rng.randrange(2) else random_binding(rng)
        return ('begin',key_wire(*key),binding,state)
    return (method,key_wire(*key),state)

class ServiceRequestRegistryRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.oracle=ServiceRequestRegistryRustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.native=NativeModule(SOURCES,exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)

    def compare(self,commands):
        observed=[]
        for offset in range(0,len(commands),32):
            group=commands[offset:offset+32]
            expected=self.oracle.batch(group)
            for j,(command,row) in enumerate(zip(group,expected)):
                method=command[0];args=list(command[1:]);state_index=0 if method=='counts' else len(args)-1
                mutable=1 if method=='counts' else state_index
                before=bytes(args[state_index]);old_output=bytes(args[1]) if method=='counts' else b''
                args[mutable]=bytearray(args[mutable])
                actual=self.native.call(PREFIX+method,args)
                context=(offset+j,method,sha256(before).hexdigest())
                self.assertEqual(actual['abi_status'],0,context)
                code=int(row[0]);after=bytes.fromhex(row[1]);output=bytes.fromhex(row[2])
                self.assertEqual(actual['result'],code,context)
                self.assertTrue(actual['arguments'][state_index]==after,('state',context,code,sha256(after).hexdigest()))
                for i,value in enumerate(args):
                    if i!=mutable: self.assertTrue(actual['arguments'][i]==value,('readonly',context,i))
                if method=='counts': self.assertTrue(actual['arguments'][1]==output,('counts',context,code))
                else: self.assertEqual(output,b'',context)
                if code>=256 or code in (1,2,3,5):
                    self.assertTrue(after==before,('atomic state',context,code))
                    self.assertEqual(output,old_output,('atomic output',context,code))
                observed.append((code,after,output))
        return observed

    def test_complete_original_crates_and_original_service_regressions(self):
        identity=self.oracle.identity
        self.assertFalse(identity['business_functions_modified'])
        self.assertTrue(identity['full_service_core_source'])
        self.assertTrue(identity['full_domain_and_secret_value'])
        self.assertEqual(len(identity['original_sources']),11)
        for source in identity['original_sources']:
            self.assertTrue(source['copied_in_full'])
            self.assertEqual(sha256((ROOT/source['path']).read_bytes()).hexdigest(),source['sha256'])
        output=self.oracle.original_tests()
        self.assertIn('test result: ok.',output)
        self.assertIn('0 failed',output)
        self.assertIn('request_registry',output)

    def test_priority_and_invariant_errors_compare_mutated_original_state(self):
        key=('p','n','r');packet=key_wire(*key)
        first=binding_wire('/one',1,MAX_U64,b'\0\xfffirst')
        old=binding_wire('/old',0,0)
        collision=store_wire([(0,key,first),(1,key,old),(2,key,None)],capacity=1)
        pending=store_wire([(0,key,first),(1,key,old)],capacity=1)
        commands=[('begin',packet,old,collision),('begin',packet,old,pending),('begin',packet,first,pending)]
        commands += [(method,packet,collision) for method in METHODS]
        actual=self.compare(commands)
        self.assertEqual([x[0] for x in actual],[1,2,1,0,4,4,4])
        self.assertTrue(all(x[1]!=collision for x in actual[3:]))
        self.assertEqual(unpack_rows(actual[5][1]),[(1,tuple(x.encode() for x in key),first),(2,tuple(x.encode() for x in key),None)])

    def test_2048_independent_original_map_transitions(self):
        rng=random.Random(0x52454731)
        keys=[(p.encode(),n.encode(),r.encode()) for p,n,r in
              [('p','n',f'r{i:02d}') for i in range(8)]+[('a','zz','r'),('aa','n','r'),('p','a','z'),('p','a','aa')]]
        fixtures=[]
        for _ in range(80):
            rows=[]
            for tag in range(3):
                for key in rng.sample(keys,rng.randrange(len(keys)+1)):
                    rows.append((tag,key,None if tag==2 else random_binding(rng)))
            used=struct.unpack_from('<I',store_wire(rows,storage=8192),16)[0]
            fixtures.append(store_wire(rows,capacity=rng.choice((1,2,4,256,1<<32,1<<63,MAX_U64)),storage=used+rng.choice((0,1,64,1024))))
        commands=[('new',capacity,b'\xa5'*size) for capacity in (0,1,1<<32,1<<63,MAX_U64) for size in (0,31,32,33,256)]
        while len(commands)<CORPUS_CASES['transitions']:
            commands.append(random_command(rng,rng.choice(fixtures)))
        self.assertEqual(len(self.compare(commands)),2048)

    def test_1024_stateful_lifecycles_preserve_full_bindings_and_counts(self):
        rng=random.Random(0x4c494645)
        states=[store_wire(capacity=c,storage=s) for c in (1,2,256,MAX_U64) for s in (0,64,256,4096)]
        key=key_wire('p','n','r');binding=binding_wire('/data',1,MAX_U64,b'\xff\0complete')
        fixed=[('begin',key,binding),('mark_unresolved',key),('begin',key,binding),('resolve_unresolved',key),('begin',key,binding),('counts',)]
        count=0
        for step in range(64):
            commands=[]
            for state in states:
                if step<len(fixed):
                    p=fixed[step]
                    command=(*p,state,b'\xa5'*40) if p[0]=='counts' else (*p,state)
                else: command=random_command(rng,state)
                commands.append(command)
            observed=self.compare(commands)
            states=[row[1] for row in observed];count+=len(observed)
        self.assertEqual(count,1024)

    def test_1024_wire_and_domain_admission_observations(self):
        rng=random.Random(0x41444d49)
        key=key_wire('p','n','r');binding=binding_wire('/a',1,None,b'\0\xffvalue')
        state=store_wire([(0,('p','n','r'),binding),(1,('a','root','r2'),binding_wire('/old',0,MAX_U64)),(2,('a','root','r1'),None)],storage=256)
        commands=[]
        for bad in [key[:i] for i in range(len(key))]+[key+b'\0']:
            commands += [('begin',bad,binding,state),('abort',bad,state)]
        for bad in [binding[:i] for i in range(len(binding))]+[binding+b'\0']:
            commands.append(('begin',key,bad,state))
        for value in (b'',b'a'*65,b'Upper',b'-id',b'id-',b'\xff'):
            for index in range(3):
                fields=[b'p',b'n',b'r'];fields[index]=value;bad=key_wire(*fields)
                commands += [('begin',bad,binding,state),('resolve_unresolved',bad,state)]
        for path in (b'',b'local',b'/..',b'//x',b'/bad/',b'/\xff',b'/'+b'x'*1024):
            commands.append(('begin',key,binding_wire(path,2),state))
        for bad in (binding_wire('/a',1),binding_wire('/a',2,0),binding_wire('/a',3,MAX_U64),binding_wire('/a',0,None,b'x')):
            commands.append(('begin',key,bad,state))
        for i in range(len(state)):
            bad=state[:i]
            commands.append(('counts',bad,b'\xa5'*40))
        malformed=[store_wire([(0,('p','n','r'),binding)]*2),
                   store_wire([(2,('p','n','r'),binding)]),store_wire([(1,('p','n','r'),None)]),
                   store_wire([(2,('p','n','r'),None),(0,('p','n','r'),binding)],canonical=False),
                   store_wire([(0,('z','n','r'),binding),(0,('aa','n','r'),binding)],canonical=False)]
        for bad in malformed:
            commands.extend([('begin',key,binding,bad),('counts',bad,b'\xa5'*40),*((method,key,bad) for method in METHODS)])
        while len(commands)<1024:
            category=rng.randrange(3)
            value=bytearray((key,binding,state)[category])
            for _ in range(rng.randrange(1,4)):
                value[rng.randrange(len(value))]=rng.randrange(256)
            bad=bytes(value)
            if category==0: command=('begin',bad,binding,state)
            elif category==1: command=('begin',key,bad,state)
            else: command=rng.choice([('begin',key,binding,bad),('counts',bad,b'\xa5'*40),*((method,key,bad) for method in METHODS)])
            commands.append(command)
        self.assertEqual(len(self.compare(commands)),1024)

    def test_full_width_and_maximum_profile_exact_state(self):
        key=('a'*64,'b'*64,'c'*64);packet=key_wire(*key)
        value=(bytes(range(256))*4091)[:1047284]
        self.assertEqual(len(value),1047284)
        binding=binding_wire('/'+'x'*1023,1,MAX_U64,value)
        state=store_wire(capacity=MAX_U64,storage=MAX_STATE-32)
        state=self.compare([('begin',packet,binding,state)])[0][1]
        self.assertEqual(struct.unpack_from('<I',state,16)[0],MAX_STATE-32)
        self.compare([('begin',packet,binding,state),('begin',packet,binding[:-1]+bytes([binding[-1]^1]),state)])
        state=self.compare([('mark_unresolved',packet,state)])[0][1]
        state=self.compare([('resolve_unresolved',packet,state)])[0][1]
        self.assertEqual(state,store_wire([(2,key,None)],capacity=MAX_U64,storage=MAX_STATE-32))
        binding=binding_wire('/x',2)
        full=store_wire([(0,('p','n',f'r{i:03d}'),binding) for i in range(512)],capacity=1,storage=65536)
        self.assertEqual([x[0] for x in self.compare([
            ('begin',key_wire('p','n','r000'),binding,full),
            ('begin',key_wire('p','n','r000'),binding_wire('/x',3),full),
            ('begin',key_wire(),binding,full),('counts',full,b'\xa5'*40)])],[1,2,257,0])
        # The admitted native ABI already rejects larger loans before dispatch.
        # Keep this host-boundary check distinct from Rust/HIA observations.
        with self.assertRaisesRegex(ValueError,'bounded bytes'):
            self.native.call(PREFIX+'new',[1,bytearray(b'\xa5'*(MAX_STATE+1))])
        values=[binding_wire('/x',0,v) for v in (None,0,1<<32,1<<63,MAX_U64)]
        states=[store_wire([(0,('p','n','r'),b)],capacity=MAX_U64) for b in values]
        commands=[('begin',key_wire('p','n','r'),b,s) for s in states for b in values]
        self.assertEqual([x[0] for x in self.compare(commands)],[1 if i==j else 2 for i in range(5) for j in range(5)])

if __name__=='__main__': unittest.main()
