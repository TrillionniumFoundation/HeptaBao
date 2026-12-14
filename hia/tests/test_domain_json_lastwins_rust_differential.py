"""Actual original LastWins source versus native complete retained arena trees."""
from hashlib import sha256
import random
import unittest

from hia.tests.domain_json_lastwins_rust_oracle import DomainJsonLastWinsRustOracle
from hia.tests.domain_json_lastwins_support import SOURCES,ENTRY
from hia.tests.domain_json_support import (
    ROOT,MAX_INPUT,MAX_NODES,ERRORS,INVALID,BUDGET,INPUT_LARGE,
    capacity_for,initial_output,observe_arena,encode_observation,
)
from hia.tests.test_domain_json_rust_differential import quoted,number,authored_value
from hia.tools.native import NativeModule

CORPUS_CASES={'nested_replacements':3072,'unicode_key_scopes':2048,
              'last_number_tokens':2048,'invalid_discarded_values':1024}


def versions(rng,depth=0):
    if depth>=3 or rng.randrange(4)==0:
        return authored_value(rng,depth+1)
    if rng.randrange(3)==0:
        return b'['+b','.join(versions(rng,depth+1) for _ in range(rng.randrange(4)))+b']'
    keys=rng.sample(['a','b','c','é','😀','\0','','/','e\u0301'],rng.randrange(1,5))
    members=[]
    for _ in range(rng.randrange(1,8)):
        key=rng.choice(keys)
        members.append(quoted(key,bool(rng.getrandbits(1)))+b':'+versions(rng,depth+1))
    return b'{'+b', '.join(members)+b'}'


class DomainJsonLastWinsRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SOURCES,exports=(ENTRY,))
        cls.addClassCleanup(cls.native.close)
        cls.rust=DomainJsonLastWinsRustOracle()
        cls.addClassCleanup(cls.rust.close)

    def compare(self,wires,*,admitted=None):
        start=0
        while start<len(wires):
            stop=start;size=0
            while stop<len(wires) and stop-start<16:
                extra=2*(len(wires[stop])+capacity_for(wires[stop]))+512
                if stop>start and size+extra>8*1024*1024:break
                size+=extra;stop+=1
            batch=wires[start:stop]
            expected=self.rust.batch(batch)
            outputs=[initial_output(capacity_for(wire)) for wire in batch]
            actual=self.native.call_many([{'function':ENTRY,'arguments':[wire,before]}
                                          for wire,before in zip(batch,outputs)])
            for index,(wire,before,want,got) in enumerate(zip(batch,outputs,expected,actual),start):
                context=(index,len(wire),sha256(wire).hexdigest(),wire[:80])
                self.assertEqual((got['status'],got['abi_status']),('returned',0),context)
                self.assertEqual(got['arguments'][0],wire,context)
                if admitted is not None:self.assertEqual(want is not None,admitted,context)
                if want is None:
                    self.assertEqual(got['result'],INVALID,context)
                    self.assertEqual(got['arguments'][1],before,context)
                else:
                    self.assertNotIn(got['result'],ERRORS,context)
                    end=got['result']
                    self.assertEqual(got['arguments'][1][end:],before[end:],context)
                    observed=encode_observation(observe_arena(got['arguments'][1][:end],wire))
                    self.assertEqual(observed,want,context)
            start=stop

    def test_full_unchanged_original_source_and_actual_lastwins_are_the_oracle(self):
        identity=self.rust.identity
        self.assertEqual(identity['original_source_sha256'],sha256((ROOT/'crates/heptabao-domain/src/json.rs').read_bytes()).hexdigest())
        self.assertTrue(identity['original_source_copied_in_full'])
        self.assertFalse(identity['original_business_functions_modified'])
        self.assertEqual(identity['admission_function'],'original::decode_with_policy')
        self.assertEqual(identity['duplicate_policy'],'LastWins')
        self.assertTrue(identity['real_serde_json_value'])
        self.assertFalse(identity['lifecycle_equivalence_claimed'])
        self.assertEqual(identity['json_dependencies']['crates']['serde_json']['features'],['default','std','raw_value','arbitrary_precision'])
        self.assertEqual(identity['zeroize_dependencies']['zeroize']['version'],'1.8.1')

    def test_3072_nested_replacement_trees_match_actual_original_retained_values(self):
        rng=random.Random(0xBA0D6101)
        wires=[rng.choice((b'',b' \r\n'))+versions(rng)+rng.choice((b'',b'\t '))
               for _ in range(CORPUS_CASES['nested_replacements'])]
        self.assertEqual(len(wires),3072)
        self.compare(wires,admitted=True)

    def test_2048_decoded_unicode_keys_and_replacement_scopes_match_original(self):
        rng=random.Random(0xBA0D6102);wires=[]
        for index in range(CORPUS_CASES['unicode_key_scopes']):
            cp=rng.randrange(0x110000)
            while 0xd800<=cp<=0xdfff:cp=rng.randrange(0x110000)
            key=str(index)+chr(cp)
            literal=quoted(key,False);escaped=quoted(key,True)
            old=versions(rng,1);new=versions(rng,1)
            fields=literal+b':'+old+b','+escaped+b':'+new
            if index%4==0:wire=b'{'+fields+b'}'
            elif index%4==1:wire=b'[{'+fields+b'},{'+escaped+b':0}]'
            elif index%4==2:wire=b'{"ancestor":{'+fields+b'},"ancestor":{'+literal+b':-0}}'
            else:wire=b'{'+literal+b':{'+fields+b'},"ordinary":true}'
            wires.append(wire)
        self.assertEqual(len(wires),2048)
        self.compare(wires,admitted=True)

    def test_2048_last_numeric_tokens_keep_arbitrary_precision_and_negative_zero(self):
        rng=random.Random(0xBA0D6103);wires=[]
        for index in range(CORPUS_CASES['last_number_tokens']):
            values=[number(rng) for _ in range(rng.randrange(2,9))]
            if index%4==0:values[-1]=rng.choice((b'-0',b'-0.0',b'-0E+00',b'-0e-9999'))
            fields=b','.join(quoted('n',j%2==0)+b':'+value for j,value in enumerate(values))
            wires.append(b'{'+fields+b'}' if index%2 else b'{"old":{"n":9},"old":{'+fields+b'}}')
        self.assertEqual(len(wires),2048)
        self.compare(wires,admitted=True)

    def test_1024_invalid_discarded_or_replacement_values_still_reject(self):
        rng=random.Random(0xBA0D6104);wires=[]
        bad=[b'NaN',b'Infinity',b'01',b'-00',b'1e+',b'1.',br'"\uD800"',br'"\uDC00"',
             br'"\uD800\u0041"',br'"\q"',b'"\x00"',b'"\xc0\x80"',b'"\xed\xa0\x80"',
             b'"\xf4\x90\x80\x80"',b'[1,]',b'{"a":}',b'true false',b'{"x":1,}']
        for index in range(CORPUS_CASES['invalid_discarded_values']):
            invalid=rng.choice(bad);valid=versions(rng,1)
            pair=(b'"x":'+invalid+b',"x":'+valid) if index%2 else (b'"x":'+valid+b',"x":'+invalid)
            wires.append(b'{'+pair+b'}' if index%3 else b'{"parent":{'+pair+b'},"parent":0}')
        self.assertEqual(len(wires),1024)
        self.compare(wires,admitted=False)

    def test_original_private_names_negative_zero_and_nested_duplicate_regressions(self):
        self.compare([
            br'{"exp":3,"exp":7,"nested":{"key":1,"key":{"$serde_json::private::Number":"9"}}}',
            br'{"x":-0,"x":0}',br'{"x":0,"x":-0}',br'{"x":-0,"x":-0E+000}',
            br'{"nested":{"x":-0,"x":0},"nested":[{"x":1,"x":-0}]}',
            br'{"$serde_json::private::Number":1,"$serde_json::private::Number":{"$serde_json::private::RawValue":"[1]"}}',
            br'{"":0,"\u0000":1,"":2,"\u0000":-0}',
            br'{"a":{"b":{"c":1},"b":{"d":2}},"z":[{"b":3,"b":4}]}',
        ],admitted=True)

    def test_maximum_total_input_profile_and_explicit_larger_original_allowance(self):
        prefix=b'{"x":"';suffix=b'"'+b',"x":0'*(MAX_NODES-2)+b'}'
        combined=prefix+b'v'*(MAX_INPUT-len(prefix)-len(suffix))+suffix
        keys=[b'"'+b'common-prefix-'*3+('%04x'%i).encode()+b'":0' for i in reversed(range(MAX_NODES-1))]
        admitted=[combined,b'{'+b','.join(keys)+b'}',b'{'+b','.join([b'"x":0']*(MAX_NODES-1))+b'}',
                  b'{"x":['+b','.join([b'0']*(MAX_NODES-3))+b'],"x":-0}',
                  b'{"x":'+b'['*31+b'0'+b']'*31+b',"x":1}']
        for wire in admitted:self.compare([wire],admitted=True)
        outside=[(b'{'+b','.join([b'"x":0']*MAX_NODES)+b'}',BUDGET),
                 (b'{"x":['+b','.join([b'0']*(MAX_NODES-2))+b'],"x":0}',BUDGET),
                 (b'{"x":'+b'['*32+b'0'+b']'*32+b',"x":1}',BUDGET),
                 (combined+b' ',INPUT_LARGE)]
        expected=self.rust.batch([wire for wire,_ in outside])
        for (wire,error),want in zip(outside,expected):
            self.assertIsNotNone(want)
            before=initial_output(256)
            got=self.native.call(ENTRY,[wire,before])
            self.assertEqual((got['status'],got['abi_status'],got['result']),('returned',0,error))
            self.assertEqual(got['arguments'],[wire,before])


if __name__=='__main__':unittest.main()
