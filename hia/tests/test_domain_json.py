"""Actual native bounded domain JSON grammar/tree/lexeme and ownership tests."""
from hashlib import sha256
import json
import re
import struct
import unittest
from unittest.mock import patch

from hia.tests.domain_json_support import (
    ROOT, SOURCES, MAGIC, NONE, MAX_INPUT, MAX_NODES, MAX_DEPTH, MAX_ARENA,
    INVALID, BUDGET, DUPLICATE, INPUT_LARGE, OUTPUT_SMALL, ERRORS,
    capacity_for, initial_output, observe_arena,
)
from hia.tools.native import NativeModule
# Preserve the original source attribution when the active compiler pin advances.
# The exact source bytes and transformation remain verified below.
UPSTREAM_SOURCE_COMMIT = "dafd797f12c3175241d5977166a243db51b2cea7"


class DomainJsonNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=('domain_json_decode',))
        cls.addClassCleanup(cls.native.close)

    def decode(self, wire, *, error=None, capacity=None):
        before = initial_output(capacity_for(wire) if capacity is None else capacity)
        actual = self.native.call('domain_json_decode',[wire,before])
        self.assertEqual((actual['status'],actual['abi_status']),('returned',0))
        self.assertEqual(actual['arguments'][0],wire)
        if error is not None:
            self.assertEqual(actual['result'],error,wire[:100])
            self.assertEqual(actual['arguments'][1],before)
            return actual
        self.assertNotIn(actual['result'],ERRORS,wire[:100])
        end = actual['result']
        self.assertGreaterEqual(end,120)
        self.assertLessEqual(end,MAX_ARENA)
        self.assertEqual(actual['arguments'][1][end:],before[end:])
        tree = observe_arena(actual['arguments'][1][:end],wire)
        return actual,tree

    def test_exact_pinned_upstream_bytes_name_remapping_and_owner_provenance(self):
        metadata = json.loads((ROOT/'hia/tests/domain_json_provenance.json').read_bytes())
        upstream = (self.native.toolchain/metadata['upstream']['path']).read_bytes()
        self.assertEqual(metadata['upstream']['commit'],UPSTREAM_SOURCE_COMMIT)
        self.assertEqual(metadata['upstream']['sha256'],sha256(upstream).hexdigest())
        self.assertEqual(metadata['upstream']['bytes'],len(upstream))
        text = upstream.decode()
        names = metadata['transformation']['function_names']
        self.assertEqual(names,{f'f{i}':f'domain_json_parser_{i}' for i in range(15)})
        for old,new in names.items():
            text,definitions = re.subn(r'(?m)^fn '+old+r'\(', 'fn '+new+'(', text)
            text,calls = re.subn(r'"function":"'+old+r'"', '"function":"'+new+'"', text)
            self.assertEqual(metadata['transformation']['occurrences'][old],
                             {'definition_occurrences':definitions,'call_occurrences':calls})
            self.assertEqual(definitions,1)
        text = text.replace('hia-asm.v1 hepta.hia.program.v8 agent_data_json\n',
                            'hia-asm.v1 hepta.hia.program.v8 heptabao_domain_json_parser\n',1)
        self.assertEqual(text.encode(),SOURCES[0].read_bytes())
        for field in ('local','wrapper'):
            item = metadata[field]
            data = (ROOT/item['path']).read_bytes()
            self.assertEqual((len(data),sha256(data).hexdigest()),(item['bytes'],item['sha256']))
        self.assertEqual(metadata['owner']['sha256'],sha256((ROOT/metadata['owner']['path']).read_bytes()).hexdigest())
        self.assertEqual(len(self.native.program.as_dict()['functions']),17)
        self.assertEqual(set(self.native.signatures),{'domain_json_decode'})

    def test_all_json_kinds_are_real_decoded_tree_nodes(self):
        wire = b'{"z":[null,false,true,0,-4,1.25e2,"value"],"empty":{},"array":[],"text":""}'
        _,tree = self.decode(wire)
        self.assertEqual(tree,(6,((b'array',(5,())),(b'empty',(6,())),(b'text',(4,b'')),
                                    (b'z',(5,((0,),(1,),(2,),(3,b'0'),(3,b'-4'),(3,b'1.25e2'),(4,b'value')))))))

    def test_decoded_unicode_keys_values_escape_controls_and_surrogate_pairs(self):
        wire = br'{"\u0061":"\"\\\/\b\f\n\r\t\u0000","\uD83D\uDE00":"\u20ac\uD834\uDD1E"}'
        _,tree = self.decode(wire)
        self.assertEqual(tree,(6,((b'a',(4,b'"\\/\b\f\n\r\t\0')),
                                  ('😀'.encode(),(4,'€𝄞'.encode())))))
        self.assertEqual(self.decode('"aé中😀\u2028\u2029"'.encode())[1],(4,'aé中😀\u2028\u2029'.encode()))

    def test_every_number_keeps_exact_lexeme_and_lexical_kind_including_negative_zero(self):
        tokens = [b'0',b'-0',b'-0.0',b'-0e0',b'-0E+000',b'1.00',b'1E+02',b'1e-0002',
                  b'184467440737095516160001',b'0.12345678901234567890123456789',b'1e309',
                  b'1e99999999999999999999999999999',b'-987654321098765432109876543210.0001e-9000']
        wire = b'[ '+b', '.join(tokens)+b' ]'
        actual,tree = self.decode(wire)
        self.assertEqual(tree,(5,tuple((3,token) for token in tokens)))
        arena = actual['arguments'][1][:actual['result']]
        kinds = [struct.unpack_from('<Q',arena,64+56*i)[0] for i in range(1,len(tokens)+1)]
        self.assertEqual(kinds,[7 if any(c in b'.eE' for c in token) else 3 for token in tokens])

    def test_user_transport_like_names_remain_real_objects(self):
        wire = br'{"$serde_json::private::Number":"7","nested":{"$serde_json::private::RawValue":"[1]"}}'
        _,tree = self.decode(wire)
        self.assertEqual(tree,(6,((b'$serde_json::private::Number',(4,b'7')),
                                 (b'nested',(6,((b'$serde_json::private::RawValue',(4,b'[1]')),))))))

    def test_duplicate_keys_compare_decoded_scalars_in_exact_object_scope(self):
        for wire in (b'{"x":1,"x":2}',br'{"x":1,"\u0078":2}',
                     '{"😀":1,"\\ud83d\\ude00":2}'.encode(),br'{"x":{"a":0,"\u0061":1}}',
                     br'{"":0,"\u0000":1,"":2}',br'{"\u0000":1,"\u0000":2}'):
            with self.subTest(wire=wire): self.decode(wire,error=DUPLICATE)
        wire = br'[{"x":0},{"\u0078":1},{"x":{"x":2}},{"\u00e9":1,"e\u0301":2}]'
        _,tree = self.decode(wire)
        self.assertEqual(len(tree[1]),4)
        self.assertEqual(len(tree[1][-1][1]),2)

    def test_strict_number_literal_container_and_whitespace_grammar(self):
        bad = (b'',b' ',b'+1',b'.1',b'1.',b'01',b'-00',b'1e',b'1e+',b'1e-',b'1e1.0',b'NaN',
               b'Infinity',b'-Infinity',b'true false',b'nullx',b'True',b'true\x00',b'\xef\xbb\xbfnull',
               b'\vnull',b'\fnull',b'[] trailing',b'[1,]',b'[,1]',b'[1 2]',b'{"x":1,}',b'{,}',
               b'{x:1}',b'{"x" 1}',b'{"x":}',b'{"x":1 "y":2}',b'"open',b'"\\x41"',b'"a\nb"')
        for wire in bad:
            with self.subTest(wire=wire): self.decode(wire,error=INVALID)
        for wire in (b' \t\r\nnull\t ',b'[ \t0 ,\n1 ]',b'{ "" \r:\n false }'):
            self.decode(wire)

    def test_utf8_and_json_unicode_must_encode_scalar_values(self):
        invalid_strings = (b'\x80',b'\xc0\x80',b'\xc1\xbf',b'\xc2',b'\xe0\x80\x80',
                           b'\xed\xa0\x80',b'\xf0\x80\x80\x80',b'\xf4\x90\x80\x80',
                           b'\xf5\x80\x80\x80',b'\xff',b'\x00',b'\x1f')
        for data in invalid_strings:
            with self.subTest(data=data): self.decode(b'"'+data+b'"',error=INVALID)
        for escaped in (br'\uD800',br'\uDC00',br'\uD800\u0041',br'\uD800\uD800',br'\u12xz',br'\u123'):
            with self.subTest(escaped=escaped): self.decode(b'"'+escaped+b'"',error=INVALID)
        for scalar in (0x7f,0x80,0x7ff,0x800,0xd7ff,0xe000,0xffff,0x10000,0x10ffff):
            wire = b'"'+chr(scalar).encode()+b'"'
            self.assertEqual(self.decode(wire)[1],(4,chr(scalar).encode()))

    def test_every_incomplete_prefix_preserves_output(self):
        wire = br'{"outer":[-12.5e+2,{"x":"\ud83d\ude00"}],"done":true}'
        for size in range(len(wire)):
            with self.subTest(size=size): self.decode(wire[:size],error=INVALID)
        self.decode(wire)

    def test_output_capacity_is_actual_arena_length_and_tail_is_untouched(self):
        wire = br'{"x":["hello",-0]}'
        actual,_ = self.decode(wire)
        required = actual['result']
        for capacity in (0,1,63,119,required-1):
            self.decode(wire,error=OUTPUT_SMALL,capacity=capacity)
        exact,_ = self.decode(wire,capacity=required)
        self.assertEqual(exact['arguments'][1],actual['arguments'][1][:required])
        self.decode(wire,capacity=required+31)

    def test_parse_and_profile_errors_precede_small_output_without_partial_commit(self):
        self.decode(b'',error=INVALID,capacity=0)
        self.decode(br'{"a":1,"\u0061":2}',error=DUPLICATE,capacity=0)
        self.decode(b'['*33+b'0'+b']'*33,error=BUDGET,capacity=0)
        self.decode(b'0'+b' '*MAX_INPUT,error=INPUT_LARGE,capacity=0)

    def test_node_count_boundary_includes_containers_but_not_object_keys(self):
        valid = b'['+b','.join([b'null']*(MAX_NODES-1))+b']'
        actual,tree = self.decode(valid)
        self.assertEqual(struct.unpack_from('<Q',actual['arguments'][1],8)[0],MAX_NODES)
        self.assertEqual(len(tree[1]),MAX_NODES-1)
        invalid = b'['+b','.join([b'null']*MAX_NODES)+b']'
        self.decode(invalid,error=BUDGET)
        object_wire = b'{'+b','.join(b'"k%d":0'%i for i in range(MAX_NODES-1))+b'}'
        actual,tree = self.decode(object_wire)
        self.assertEqual(struct.unpack_from('<Q',actual['arguments'][1],8)[0],MAX_NODES)
        self.assertEqual(len(tree[1]),MAX_NODES-1)

    def test_depth_is_value_depth_with_root_zero_including_empty_container_boundary(self):
        self.decode(b'['*MAX_DEPTH+b'0'+b']'*MAX_DEPTH)
        self.decode(b'['*(MAX_DEPTH+1)+b'0'+b']'*(MAX_DEPTH+1),error=BUDGET)
        self.decode(b'['*(MAX_DEPTH+1)+b']'*(MAX_DEPTH+1))
        self.decode(b'['*(MAX_DEPTH+2)+b']'*(MAX_DEPTH+2),error=BUDGET)
        self.decode(b'{"x":'*MAX_DEPTH+b'null'+b'}'*MAX_DEPTH)
        self.decode(b'{"x":'*(MAX_DEPTH+1)+b'null'+b'}'*(MAX_DEPTH+1),error=BUDGET)

    def test_input_byte_boundary_decodes_long_owned_string_and_retains_readonly_input(self):
        wire = b'"'+b'a'*(MAX_INPUT-2)+b'"'
        _,tree = self.decode(wire)
        self.assertEqual(tree,(4,b'a'*(MAX_INPUT-2)))
        self.decode(wire+b' ',error=INPUT_LARGE)
        self.assertEqual(self.decode(b'null'+b' '*(MAX_INPUT-4))[1],(0,))

    def test_simultaneous_maximum_input_and_node_profile_has_bounded_real_arena(self):
        suffix = b',0'*(MAX_NODES-2)+b']'
        count = MAX_INPUT-len(suffix)-3
        wire = b'["'+b'v'*count+b'"'+suffix
        self.assertEqual(len(wire),MAX_INPUT)
        actual,tree = self.decode(wire)
        self.assertEqual(struct.unpack_from('<Q',actual['arguments'][1],8)[0],MAX_NODES)
        self.assertLessEqual(actual['result'],MAX_ARENA)
        self.assertEqual(tree[1][0],(4,b'v'*count))
        self.assertEqual(tree[1][1:],((3,b'0'),)*(MAX_NODES-2))

    def test_complete_core_vm_native_arena_and_owner_cleanup_match_on_all_return_classes(self):
        cases = [(b'null',256),(br'{"x":[-0,"\u263a",{}]}',1024),(b'[1.00E+02,false]',512),
                 (br'{"x":1,"\u0078":2}',512),(b'"\xed\xa0\x80"',512),
                 (b'['*33+b'0'+b']'*33,512),(b'{}',0)]
        for wire,capacity in cases:
            args = [wire,initial_output(capacity)]
            with self.subTest(wire=wire[:80],capacity=capacity):
                native = self.native.call('domain_json_decode',args)
                reference = self.native.reference('domain_json_decode',args,max_steps=3000000)
                self.assertEqual(native['result'],reference['result'])
                self.assertEqual(native['arguments'],reference['arguments'])
                resources = reference['observation']['resources']
                self.assertEqual((resources['allocations'],resources['frees']),(2,2))
                self.assertEqual((resources['live_owners'],resources['live_bytes'],resources['live_local_loans']),(0,0,0))
                self.assertLessEqual(resources['peak_bytes'],MAX_ARENA+131072)

    def test_payload_decoder_never_calls_python_json_decoder(self):
        # Transport uses json.loads to carry buffers, so guard only payload-like
        # loads while still admitting the explicit native call protocol.
        original = json.loads
        def transport_only(data,*args,**kwargs):
            value = original(data,*args,**kwargs)
            if type(value) is not dict or 'schema' not in value:
                raise AssertionError('Python decoded a payload JSON value')
            return value
        with patch('json.loads',side_effect=transport_only):
            self.assertEqual(self.decode(br'{"x":[-0,"\u263a"]}')[1],
                             (6,((b'x',(5,((3,b'-0'),(4,'☺'.encode())))),)))


if __name__ == '__main__':
    unittest.main()
