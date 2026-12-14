"""Full unchanged original Rust decode versus real HIA decoded JSON trees.

Python only authors fixtures and observes the already-decoded arena. It never
parses payload JSON. Rust's actual Reject decode is the admission and value
owner; its official RawValue is used only to observe exact numeric lexemes.
The bounded HIA profile is tested separately from original larger allowances.
"""
from hashlib import sha256
import json
import random
import unittest

from hia.tests.domain_json_rust_oracle import DomainJsonRustOracle
from hia.tests.domain_json_support import (
    ROOT, SOURCES, MAX_INPUT, MAX_NODES, ERRORS, INVALID, DUPLICATE, BUDGET, INPUT_LARGE,
    capacity_for, initial_output, observe_arena, encode_observation,
)
from hia.tools.native import NativeModule

CORPUS_CASES = {'structured_values':3072,'number_lexemes':2048,'unicode_strings_keys':1024,
                'duplicate_scopes':1024,'grammar_rejections':1024}


def quoted(text, ascii_only=False):
    # Fixture serialization is deliberately distinct from payload decoding.
    return json.dumps(text,ensure_ascii=ascii_only,separators=(',',':')).encode('utf-8')


def number(rng):
    if rng.randrange(9) == 0:
        return rng.choice((b'0',b'-0',b'0.0',b'-0.0',b'-0E+000',b'-0e-99999',b'1e309'))
    length = rng.randrange(1,201)
    whole = bytes([rng.randrange(49,58)])+bytes(rng.randrange(48,58) for _ in range(length-1))
    if rng.randrange(2): whole = b'-'+whole
    if rng.randrange(2):
        whole += b'.'+bytes(rng.randrange(48,58) for _ in range(rng.randrange(1,81)))
    if rng.randrange(2):
        exponent = bytes(rng.randrange(48,58) for _ in range(rng.randrange(1,25)))
        whole += rng.choice((b'e',b'E'))+rng.choice((b'',b'+',b'-'))+exponent
    return whole


def authored_value(rng, depth=0):
    tag = rng.randrange(5 if depth >= 4 else 7)
    if tag == 0: return b'null'
    if tag == 1: return rng.choice((b'true',b'false'))
    if tag == 2: return number(rng)
    if tag in (3,4):
        alphabet = ['a','Z','0',' ','"','\\','/','\0','\n','\t','é','中','😀','𝄞','\u2028','\u2029','\uffff']
        return quoted(''.join(rng.choice(alphabet) for _ in range(rng.randrange(25))),bool(rng.getrandbits(1)))
    if tag == 5:
        return b'['+b', '.join(authored_value(rng,depth+1) for _ in range(rng.randrange(5)))+b']'
    rows = []
    for index in range(rng.randrange(5)):
        key = str(index)+rng.choice(('', 'key','é','中','😀','\0','e\u0301'))
        rows.append(quoted(key,bool(rng.getrandbits(1)))+b' : '+authored_value(rng,depth+1))
    rng.shuffle(rows)
    return b'{'+b',\n'.join(rows)+b'}'


class DomainJsonRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES,exports=('domain_json_decode',))
        cls.addClassCleanup(cls.native.close)
        cls.rust = DomainJsonRustOracle()
        cls.addClassCleanup(cls.rust.close)

    def compare(self,wires,*,admitted=None):
        for start in range(0,len(wires),32):
            batch = wires[start:start+32]
            expected = self.rust.batch(batch)
            outputs = [initial_output(capacity_for(wire)) for wire in batch]
            actual = self.native.call_many([{'function':'domain_json_decode','arguments':[wire,before]}
                                            for wire,before in zip(batch,outputs)])
            for index,(wire,before,want,got) in enumerate(zip(batch,outputs,expected,actual),start):
                context = (index,len(wire),sha256(wire).hexdigest(),wire[:80])
                self.assertEqual((got['status'],got['abi_status']),('returned',0),context)
                self.assertEqual(got['arguments'][0],wire,context)
                if admitted is not None:
                    self.assertEqual(want is not None,admitted,context)
                if want is None:
                    self.assertIn(got['result'],(INVALID,DUPLICATE),context)
                    self.assertEqual(got['arguments'][1],before,context)
                else:
                    self.assertNotIn(got['result'],ERRORS,context)
                    end = got['result']
                    self.assertEqual(got['arguments'][1][end:],before[end:],context)
                    observed = encode_observation(observe_arena(got['arguments'][1][:end],wire))
                    self.assertEqual(observed,want,context)

    def test_oracle_compiles_full_unchanged_source_real_value_traits_and_zeroize(self):
        source = (ROOT/'crates/heptabao-domain/src/json.rs').read_bytes()
        identity = self.rust.identity
        self.assertEqual(identity['original_source_sha256'],sha256(source).hexdigest())
        self.assertEqual(identity['original_source_bytes'],len(source))
        self.assertTrue(identity['original_source_copied_in_full'])
        self.assertFalse(identity['original_business_functions_modified'])
        self.assertTrue(identity['real_serde_json_value'])
        self.assertEqual(identity['serde_extern_alias']['real_crate'],'serde_core')
        self.assertFalse(identity['serde_extern_alias']['substitute_traits'])
        self.assertEqual(identity['json_dependencies']['crates']['serde_json']['features'],
                         ['default','std','raw_value','arbitrary_precision'])
        self.assertEqual(identity['zeroize_dependencies']['zeroize']['version'],'1.8.1')
        self.assertEqual(identity['admission_function'],'original::decode')
        self.assertFalse(identity['lifecycle_equivalence_claimed'])

    def test_3072_complete_structured_value_trees_match_original_reject_decode(self):
        rng = random.Random(0xBA0D6001)
        wires = [rng.choice((b'',b' ',b'\n\t'))+authored_value(rng)+rng.choice((b'',b'\r\n'))
                 for _ in range(CORPUS_CASES['structured_values'])]
        self.assertEqual(len(wires),3072)
        self.compare(wires,admitted=True)

    def test_2048_arbitrary_precision_number_tokens_preserve_every_original_lexeme(self):
        rng = random.Random(0xBA0D6002)
        wires = []
        for index in range(CORPUS_CASES['number_lexemes']):
            token = number(rng)
            wires.append((b' \t'+token+b'\r\n') if index%3 == 0 else
                         b'['+token+b']' if index%3 == 1 else b'{"number":'+token+b'}')
        self.assertEqual(len(wires),2048)
        self.compare(wires,admitted=True)

    def test_1024_unicode_strings_and_decoded_keys_match_actual_rust_values(self):
        rng = random.Random(0xBA0D6003)
        points = [0,1,8,9,10,13,31,32,34,47,92,127,128,0x7ff,0x800,0xd7ff,0xe000,0xffff,0x10000,0x10ffff]
        while len(points) < CORPUS_CASES['unicode_strings_keys']:
            cp = rng.randrange(0x110000)
            if not 0xd800 <= cp <= 0xdfff: points.append(cp)
        wires = []
        for index,cp in enumerate(points):
            text = chr(cp)
            if index%3 == 0:
                wires.append(quoted(text,index%2 == 0))
            elif index%3 == 1:
                wires.append(b'{'+quoted(text,index%2 == 0)+b':'+quoted(text,index%2 != 0)+b'}')
            else:
                wires.append(b'['+quoted('prefix'+text+'suffix',False)+b','+quoted(text,True)+b']')
        self.assertEqual(len(wires),1024)
        self.compare(wires,admitted=True)

    def test_1024_decoded_duplicates_and_independent_scopes_match_original(self):
        rng = random.Random(0xBA0D6004)
        wires = []
        for index in range(CORPUS_CASES['duplicate_scopes']):
            key = str(index)+rng.choice(('a','é','中','😀','\0','e\u0301','/','\\','"'))
            first = quoted(key,False)
            second = b'"'+b''.join(('\\u%04x'%ord(c)).encode() if ord(c)<0x10000 else
                                    ('\\u%04x\\u%04x'%(0xd800+((ord(c)-0x10000)>>10),
                                                        0xdc00+((ord(c)-0x10000)&1023))).encode() for c in key)+b'"'
            pair = b'{'+first+b':-0,'+second+b':1E+02}'
            if index%4 == 0: wires.append(pair)
            elif index%4 == 1: wires.append(b'{"inner":'+pair+b'}')
            elif index%4 == 2: wires.append(b'[{'+first+b':-0},{'+second+b':1E+02}]')
            else: wires.append(b'{'+first+b':{'+second+b':0}}')
        self.assertEqual(len(wires),1024)
        self.compare(wires)

    def test_1024_normal_invalid_grammar_examples_match_original_rejection(self):
        rng = random.Random(0xBA0D6005)
        tokens = [b'+1',b'.2',b'2.',b'01',b'-00',b'2e',b'2E+',b'2e-',b'2e1.0',b'NaN',b'Infinity',
                  b'undefined',b'True',b'False',b'Null',b'true false',b'0x1',b'1_000',b'"\\uD800"',
                  b'"\\uDC00"',b'"\\q"',b'"\x00"',b'"\xc0\x80"',b'"\xed\xa0\x80"',
                  b'"\xf4\x90\x80\x80"',b'"\x80"',b'"\xe2\x82"',b'"\\u12zx"']
        wires = []
        for index in range(CORPUS_CASES['grammar_rejections']):
            value = rng.choice(tokens)
            wire = value if index%3 == 0 else b'['+value+b']' if index%3 == 1 else b'{"value":'+value+b'}'
            wires.append(rng.choice((b'',b' \n\r\t'))+wire+rng.choice((b'',b' \t')))
        self.assertEqual(len(wires),1024)
        self.compare(wires,admitted=False)

    def test_original_domain_lexical_private_key_and_negative_zero_regressions(self):
        wires = [
            br'{"big":184467440737095516160001,"decimal":0.12345678901234567890123456789,"exponent":1e309,"fake":{"$serde_json::private::Number":"7"},"raw":{"$serde_json::private::RawValue":"[1]"},"nested":[{"$serde_json::private::Number":"bad"}]}',
            br'{"negative":-0,"decimal":-0.0,"exponent":-0e0,"positive":0,"text":"-0","nested":[-0,{"value":-0}],"tag":{"$serde_json::private::Number":"-0"}}',
            br'{"ordinary":42,"same":1e2,"finite":1.25}',
            br'{"exp":3,"exp":7,"nested":{"key":1,"key":{"$serde_json::private::Number":"9"}}}',
            br'{"x":-0,"x":0}',br'{"nested":{"x":-0,"x":0}}',b'-00',b'-0.',b'-0e',
        ]
        self.compare(wires)

    def test_profile_boundary_equivalence_and_explicit_original_larger_domain(self):
        suffix = b',0'*(MAX_NODES-2)+b']'
        combined = b'["'+b'v'*(MAX_INPUT-len(suffix)-3)+b'"'+suffix
        admitted = [b'"'+b'a'*(MAX_INPUT-2)+b'"',b'null'+b' '*(MAX_INPUT-4),
                    b'['+b','.join([b'0']*(MAX_NODES-1))+b']',b'['*32+b'0'+b']'*32,combined]
        # Large ordinary cases use individual owned transports under the same
        # native five-second limit, not a larger batch deadline.
        for wire in admitted: self.compare([wire],admitted=True)
        outside = [(b'0'+b' '*MAX_INPUT,INPUT_LARGE),
                   (b'['+b','.join([b'0']*MAX_NODES)+b']',BUDGET),
                   (b'['*33+b'0'+b']'*33,BUDGET)]
        originals = self.rust.batch([wire for wire,_ in outside])
        for (wire,error),expected in zip(outside,originals):
            self.assertIsNotNone(expected)
            before = initial_output(128)
            actual = self.native.call('domain_json_decode',[wire,before])
            self.assertEqual((actual['status'],actual['abi_status'],actual['result']),('returned',0,error))
            self.assertEqual(actual['arguments'],[wire,before])


if __name__ == '__main__':
    unittest.main()
