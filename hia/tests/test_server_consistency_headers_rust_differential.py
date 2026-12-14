"""Deterministic full-byte comparison with original RawHeaders/serde/base64."""
import base64
import json
import random
import struct
import time
import unittest

from hia.tools.native import NativeModule
from hia.tests.server_consistency_headers_rust_oracle import ServerConsistencyHeadersRustOracle
from hia.tests.test_server_consistency_headers import SOURCES,EXPORTS,ERROR,state,finish_case


def texts(rng):
    alphabet=['a','z','0',' ','/','\\','"','\0','\n','é','中','𝄞']
    return ''.join(rng.choice(alphabet) for _ in range(rng.randrange(16)))


def ordinary_json(rng,depth=0):
    leaves=[None,True,False,0,-1,2**64,1.5,-0.0,'',texts(rng)]
    if depth==5 or rng.randrange(3)==0:return rng.choice(leaves)
    if rng.randrange(2):return [ordinary_json(rng,depth+1) for _ in range(rng.randrange(4))]
    return {texts(rng):ordinary_json(rng,depth+1) for _ in range(rng.randrange(4))}


def json_cases():
    rng=random.Random(0x4842434830303031)
    policies=['fail','forward-active-node','await-state','','unknown','FAIL',' fail','é','\0']
    roots=[b'null',b'{}',b'0',b'-0',b'1.0',b'-1E+2',b'18446744073709551615',
           b'18446744073709551616',b'-9223372036854775808',b'-9223372036854775809',
           b'1e4000',b'1e-4000',b'true',b'[]',b'"x"']
    boundary=[b'{"value":"\\uD800"}',b'{"other":"\\uD800"}',b'{"value":"\xff"}',
              b'{"other":"\xff"}',b'{"\xff":null}',b'{"other":{"\xff":null}}',
              b'{"value":"\\uD800\\uDC00"}',b'{"value":"\\uD800\\uD800"}',
              b'{"other":[null,true,false,1.2e-9]}',b'{"other":[0,]}',
              b'{"cluster":"first","CLUSTER":null,"cluster":"last"}',
              b'{"cluster":1,"CLUSTER":"later"}']
    for i in range(2048):
        mode=i%6
        if mode in (0,1):
            fields=[]
            for _ in range(rng.randrange(9)):
                key=rng.choice(['cluster','CLUSTER','ClUsTeR','value','VALUE','other','é','cluster\0'])
                value=rng.choice([None,texts(rng),ordinary_json(rng)])
                fields.append(json.dumps(key,ensure_ascii=bool(rng.randrange(2)))+':'+
                              json.dumps(value,ensure_ascii=bool(rng.randrange(2)),separators=(',',':')))
            raw=('{'+','.join(fields)+'}').encode()
        elif mode==2:raw=rng.choice(roots)
        elif mode==3:raw=rng.choice(boundary)
        elif mode==4:
            raw=json.dumps({'other':ordinary_json(rng),'value':texts(rng)},
                           ensure_ascii=bool(rng.randrange(2)),separators=(',',':')).encode()
            if raw:
                at=rng.randrange(len(raw))
                if rng.randrange(2):raw=raw[:at]
                else:raw=raw[:at]+bytes([rng.choice([0,9,34,44,58,91,93,125,255])])+raw[at+1:]
        else:
            depth=rng.randrange(1,40)
            raw=b'{"other":'+b'['*depth+b'{"nested":null}'+b']'*depth+b',"value":"ok"}'
        encoded=base64.b64encode(raw)
        if i%31==0 and encoded:encoded=encoded[:-1]
        elif i%37==0:encoded+=b'\n'
        elif i%41==0 and encoded.endswith(b'='):
            alphabet=b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
            padding=len(encoded)-len(encoded.rstrip(b'='))
            at=len(encoded)-padding-1;low=16 if padding==2 else 4
            changed=bytearray(encoded);changed[at]=alphabet[alphabet.index(encoded[at])//low*low+rng.randrange(low)]
            encoded=bytes(changed)
        selected=[rng.choice(policies) for _ in range(rng.randrange(3))]
        capacity=rng.choice([0,31,32,33,64,256,1024])
        yield finish_case(index=encoded,policies=selected,capacity=capacity)


def push_cases():
    rng=random.Random(0x4842435230303031)
    names=[b'x-vault-index',b'x-vault-inconsistent',b'X-Vault-Index',b'unknown',b'',b'\xff']
    policies=['fail','await-state','forward-active-node','unknown','é','\0']
    for i in range(1024):
        index=rng.choice([None,b'',b'bnVsbA==',b'e30=',b'not encoded'])
        selected=[rng.choice(policies) for _ in range(rng.randrange(3))]
        used=len(state(index,selected,capacity=32+len(index or b'')+sum(len(v.encode()) for v in selected)))
        current=bytearray(state(index,selected,capacity=used+rng.choice([0,1,4,32,128])))
        if i%9==0:
            field=rng.choice([8,12,16,20,24,28]);struct.pack_into('<I',current,field,rng.choice([3,257,1048575,0xffffffff]))
        elif i%19==0 and len(current)>used:current[-1]=1
        value=rng.choice([b'',b'bnVsbA==',b'e30=',texts(rng).encode(),b'\xff',b'x'*160])
        yield ('push',[rng.choice(names),value,bytes(current)])


class ServerConsistencyHeadersDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SOURCES,exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)
        cls.rust=ServerConsistencyHeadersRustOracle()
        cls.addClassCleanup(cls.rust.close)
        cls.comparisons=0
        cls.native_batch_durations=[]

    def compare(self,cases):
        cases=list(cases)
        for offset in range(0,len(cases),32):
            selected=cases[offset:offset+32]
            expected=self.rust.batch(selected)
            requests=[{'function':'server_consistency_headers_'+name,'arguments':args} for name,args in selected]
            started=time.monotonic();actual=self.native.call_many(requests)
            self.native_batch_durations.append(time.monotonic()-started)
            for index,(before,wanted,got) in enumerate(zip(selected,expected,actual),offset):
                with self.subTest(index=index,operation=before[0]):
                    self.assertEqual(got['abi_status'],0)
                    self.assertEqual((got['result'],got['arguments']),wanted)
                    if got['result']&ERROR:self.assertEqual(got['arguments'],[bytes(v) for v in before[1]])
                type(self).comparisons+=1

    def test_2048_original_json_visitor_base64_policy_and_output_cases(self):
        self.compare(json_cases())

    def test_1024_original_push_and_full_snapshot_admission_cases(self):
        self.compare(push_cases())


if __name__=='__main__':unittest.main()
