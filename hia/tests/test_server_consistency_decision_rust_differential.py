"""Generated full-byte comparisons with unchanged original consistency methods."""
from hashlib import sha256
import base64
import json
import random
import struct
import time
import unittest

from hia.tools.native import NativeModule
from hia.tests.server_consistency_decision_rust_oracle import ServerConsistencyDecisionRustOracle
from hia.tests.test_server_consistency_decision import (
    SOURCES,EXPORTS,PREFIX,U64_MAX,checked,headers,observation,settings,
    decision,response,output,
)


def decision_cases():
    rng=random.Random(0x4842434430303031)
    clusters=[b'',b'c',b'C',b'c\0tail','é'.encode(),'e\u0301'.encode(),'集群'.encode(),b'x'*71]
    numbers=[0,1,4,5,6,2**32,2**63,U64_MAX-1,U64_MAX]
    for i in range(2048):
        cluster=rng.choice(clusters)
        required=rng.choice(numbers+[rng.getrandbits(64)])
        value=rng.choice([PREFIX+str(required).encode(),PREFIX+str(required).encode(),
            b'opaque',PREFIX+b'+1',PREFIX+b'01',PREFIX+b'18446744073709551616',b''])
        index=None if rng.randrange(8)==0 else (cluster if rng.randrange(4) else rng.choice(clusters),value)
        h=headers(index,policy=bool(rng.randrange(2)),waiting=bool(rng.randrange(2)),
                  fallback=rng.randrange(3),padding=rng.randrange(32))
        options=[None,0,required,max(0,required-1),min(U64_MAX,required+1),U64_MAX]
        o=observation(present=rng.randrange(8)!=0,standby=rng.randrange(6)!=0,cluster=cluster,
            committed=rng.choice(options),applied=rng.choice(options),elapsed=bool(rng.randrange(2)))
        s=settings(fallback=rng.randrange(2),missing=bool(rng.randrange(2)),
            seconds=rng.choice([0,1,60,U64_MAX,rng.getrandbits(64)]),
            nanos=rng.randrange(1000000000),padding=rng.randrange(32))
        case=decision(h,o,s,capacity=rng.choice([0,15,16,32,64]))
        if i%23==0:
            slot,offset=rng.choice([(0,8),(0,12),(0,16),(0,20),(1,8),(1,12),(1,44),(1,48),(2,8),(2,24),(2,28)])
            changed=bytearray(case[1][slot]);struct.pack_into('<I',changed,offset,0xffffffff);case[1][slot]=bytes(changed)
        yield case


def settings_cases():
    rng=random.Random(0x4842435130303031)
    units=['ns','us','µs','μs','ms','s','m','h','x','S','']
    wholes=['0','1','24','25','59','60','61','18446744073709551615','18446744073709551616']
    literals=[None,'','0','+0','25ms','.025s','0.999999999999999999999999s',
              '0.999999999999999999999999m','61s0x','60s0x','61s+1s','9'*128,'9'*129,b'\xff']
    fallbacks=[None,'','fail','forward-active-node','FAIL','fail ','await-state','é','\0',b'\xff']
    for i in range(2048):
        if i%3:
            pieces=[]
            for _ in range(rng.randrange(1,4)):
                whole=rng.choice(wholes)
                fraction='.'+''.join(str(rng.randrange(10)) for _ in range(rng.randrange(25))) if rng.randrange(2) else ''
                pieces.append(whole+fraction+rng.choice(units))
            wait=rng.choice(['','+','-','++'])+''.join(pieces)
        else:wait=rng.choice(literals)
        case=checked(wait,rng.choice(fallbacks),missing=bool(rng.randrange(2)),capacity=rng.choice([0,31,32,48,80]))
        if i%29==0:
            q=bytearray(case[1][0]);q[rng.choice([8,9,10,11,15])]=2;case[1][0]=bytes(q)
        yield case


def index_cases():
    rng=random.Random(0x4842495830303031)
    clusters=['','c','C','é','e\u0301','c\0tail','集群','x'*64]
    boundary=[0,1,2**32-1,2**32,2**63-1,2**63,U64_MAX-1,U64_MAX,U64_MAX+1]
    for i in range(2048):
        number=rng.choice(boundary+[rng.getrandbits(64)])
        tail=rng.choice([str(number),str(number),'+'+str(number),'0'+str(number),
                         '-'+str(number),str(number)+' ','',str(number)+'\0','１'])
        value=PREFIX+tail.encode()
        if i%2==0:
            if i%17==0:value=b'\xff'
            elif i%19==0:value=value.upper()
            yield ('raft_index',[value,output(rng.choice([0,23,24,32,64]))])
        else:
            cluster=rng.choice(clusters)
            body=json.dumps({'cluster':cluster,'value':value.decode()},ensure_ascii=bool(rng.randrange(2)),separators=(',',':')).encode()
            if i%11==0:body=b'{"cluster":"c","cluster":null,"value":"heptabao-raft-v1:0"}'
            elif i%13==0:body=b'{"cluster":"c","value":"heptabao-raft-v1:7","other":"\xff"}'
            elif i%17==0:body=rng.choice([b'null',b'{}',b'1.0',b'18446744073709551616',b'[]',b'{"value":1}'])
            encoded=base64.b64encode(body)
            if i%19==0:encoded=encoded.rstrip(b'=')
            elif i%23==0:encoded+=b'\n'
            elif i%29==0:encoded=b'\xff'
            target=cluster if rng.randrange(3) else rng.choice(clusters)
            yield response(encoded=encoded,cluster=target,capacity=rng.choice([0,23,24,32,64]))


class ServerConsistencyDecisionDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source_before={str(p):sha256(p.read_bytes()).hexdigest() for p in SOURCES}
        cls.native=NativeModule(SOURCES,exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)
        cls.rust=ServerConsistencyDecisionRustOracle()
        cls.addClassCleanup(cls.rust.close)
        cls.comparisons=0
        cls.native_batch_durations=[]

    @classmethod
    def tearDownClass(cls):
        if cls.source_before!={str(p):sha256(p.read_bytes()).hexdigest() for p in SOURCES}:
            raise AssertionError('Frozen HIA source changed during differential execution')

    def compare(self,cases):
        cases=list(cases)
        for start in range(0,len(cases),32):
            batch=cases[start:start+32];wanted=self.rust.batch(batch)
            calls=[{'function':'server_consistency_decision_'+operation,'arguments':args} for operation,args in batch]
            began=time.monotonic();actual=self.native.call_many(calls)
            self.native_batch_durations.append(time.monotonic()-began)
            for i,((operation,args),expected,got) in enumerate(zip(batch,wanted,actual),start):
                with self.subTest(index=i,operation=operation):
                    self.assertEqual(got['abi_status'],0)
                    self.assertEqual((got['result'],got['arguments']),expected)
                    self.assertEqual(got['arguments'][:-1],args[:-1])
                    if got['result']:self.assertEqual(got['arguments'],args)
                type(self).comparisons+=1

    def test_2048_original_decision_snapshots(self):
        self.compare(decision_cases())

    def test_2048_original_settings_error_order_and_duration_combinations(self):
        self.compare(settings_cases())

    def test_2048_original_raft_and_response_index_cases(self):
        self.compare(index_cases())


if __name__=='__main__':unittest.main()

