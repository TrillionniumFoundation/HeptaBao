"""Native LastWins full-input admission, exact retained tree and private cleanup."""
from hashlib import sha256
import json
import re
import struct
import unittest
from unittest.mock import patch

from hia.tests.domain_json_support import (
    ROOT,MAX_INPUT,MAX_NODES,MAX_ARENA,INVALID,BUDGET,DUPLICATE,INPUT_LARGE,OUTPUT_SMALL,
    ERRORS,capacity_for,initial_output,observe_arena,
)
from hia.tests.domain_json_lastwins_support import SOURCES,ENTRY
from hia.tools.native import NativeModule


class DomainJsonLastWinsNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SOURCES,exports=(ENTRY,'domain_json_decode'))
        cls.addClassCleanup(cls.native.close)

    def decode(self,wire,*,error=None,capacity=None):
        before=initial_output(capacity_for(wire) if capacity is None else capacity)
        got=self.native.call(ENTRY,[wire,before])
        self.assertEqual((got['status'],got['abi_status']),('returned',0))
        self.assertEqual(got['arguments'][0],wire)
        if error is not None:
            self.assertEqual(got['result'],error,wire[:100])
            self.assertEqual(got['arguments'][1],before)
            return got
        self.assertNotIn(got['result'],ERRORS,wire[:100])
        end=got['result']
        self.assertLessEqual(end,MAX_ARENA)
        self.assertEqual(got['arguments'][1][end:],before[end:])
        return got,observe_arena(got['arguments'][1][:end],wire)

    def test_exact_cloned_functions_only_redirect_recorded_calls_and_preserve_reject(self):
        meta=json.loads((ROOT/'hia/tests/domain_json_lastwins_provenance.json').read_bytes())
        base=(ROOT/meta['base_parser']['path']).read_bytes()
        self.assertEqual(sha256(base).hexdigest(),meta['base_parser']['sha256'])
        local=(ROOT/'hia/src/domain_json_lastwins_parser.hepta').read_text()
        self.assertEqual(len(meta['clones']),2)
        for item in meta['clones']:
            original=re.search(r'(?m)^fn '+item['source_function']+r'\(.*?\nend\n',base.decode(),re.S).group()
            self.assertEqual(sha256(original.encode()).hexdigest(),item['original_sha256'])
            renamed=original.replace('fn '+item['source_function']+'(','fn '+item['new_function']+'(',1)
            for old,new in item['call_redirect'].items():
                token='"function":"'+old+'"'
                self.assertEqual(renamed.count(token),item['call_occurrences'])
                renamed=renamed.replace(token,'"function":"'+new+'"',1)
            self.assertIn(renamed,local)
            self.assertEqual(sha256(renamed.encode()).hexdigest(),item['new_sha256'])
        for item in meta['sources']:
            data=(ROOT/item['path']).read_bytes()
            self.assertEqual((len(data),sha256(data).hexdigest()),(item['bytes'],item['sha256']))
        frozen=json.loads((ROOT/'hia/tests/domain_json_provenance.json').read_bytes())
        for name in ('local','wrapper'):
            item=frozen[name]
            self.assertEqual(sha256((ROOT/item['path']).read_bytes()).hexdigest(),item['sha256'])
        self.assertEqual(meta['profile']['max_input_value_nodes'],8192)
        self.assertEqual(meta['exports'],[ENTRY])
        self.assertEqual(len(self.native.program.as_dict()['functions']),34)

    def test_last_value_wins_across_all_value_kinds(self):
        values=[b'null',b'false',b'true',b'-0',b'1E+02',b'"text"',b'[]',b'{}',b'["child"]',b'{"child":0}']
        for index,last in enumerate(values):
            wire=b'{'+b','.join(b'"key":'+value for value in values[:index+1])+b'}'
            got,tree=self.decode(wire)
            final,expected=self.decode(b'{"key":'+last+b'}')
            self.assertEqual(tree,expected)
            self.assertEqual(struct.unpack_from('<Q',got['arguments'][1],8)[0],
                             struct.unpack_from('<Q',final['arguments'][1],8)[0])

    def test_removed_ancestor_removes_every_old_descendant_and_rebuilds_links(self):
        wire=br'{"a":{"hidden":["old",{"drop":"old child"}]},"b":[1,{"n":2}],"a":{"x":[3,4],"x":{"z":-0}},"c":true}'
        got,tree=self.decode(wire)
        self.assertEqual(tree,(6,((b'a',(6,((b'x',(6,((b'z',(3,b'-0')),))),))),
                                (b'b',(5,((3,b'1'),(6,((b'n',(3,b'2')),))))),(b'c',(2,)))))
        arena=got['arguments'][1][:got['result']]
        self.assertNotIn(b'old child',arena)
        self.assertNotIn(b'hidden',arena)
        self.assertEqual(struct.unpack_from('<Q',arena,8)[0],9)

    def test_decoded_unicode_duplicate_identity_and_exact_object_scope(self):
        wire='[{"é":1,"\\u00e9":2},{"😀":0,"\\ud83d\\ude00":-0},{"":1,"":2},{"\\u0000":0,"\\u0000":3}]'.encode()
        _,tree=self.decode(wire)
        self.assertEqual(tree,(5,((6,(('é'.encode(),(3,b'2')),)),(6,(('😀'.encode(),(3,b'-0')),)),
                                  (6,((b'',(3,b'2')),)),(6,((b'\0',(3,b'3')),)))))
        _,tree=self.decode(br'{"x":{"x":0,"x":1},"y":{"x":2},"\u00e9":3,"e\u0301":4}')
        self.assertEqual(len(tree[1]),4)

    def test_arrays_never_deduplicate_identical_values_or_empty_keys_in_other_objects(self):
        _,tree=self.decode(br'[0,0,"","",{},[],{"":1},{"":2},{"x":1,"x":2}]')
        self.assertEqual(len(tree[1]),9)
        self.assertEqual(tree[1][:6],((3,b'0'),(3,b'0'),(4,b''),(4,b''),(6,()),(5,())))

    def test_last_occurrence_source_order_and_exact_numeric_offsets_are_retained(self):
        wire=br'{"a":-0,"b":1E+02,"a":-0.000E-9999}'
        got,tree=self.decode(wire)
        self.assertEqual(tree,(6,((b'a',(3,b'-0.000E-9999')),(b'b',(3,b'1E+02')))))
        arena=got['arguments'][1][:got['result']]
        keys=[]
        for i in (1,2):
            _,_,_,start,length,key,kl=struct.unpack_from('<7Q',arena,64+56*i)
            keys.append(arena[key:key+kl])
            self.assertEqual(wire[start:start+length],(b'1E+02',b'-0.000E-9999')[i-1])
        self.assertEqual(keys,[b'b',b'a'])

    def test_invalid_early_and_late_replacements_are_always_rejected(self):
        for token in (b'NaN',b'01',b'1e+',br'"\uD800"',b'"\xc0\x80"',b'[1,]',b'{"x":}'):
            for wire in (b'{"x":'+token+b',"x":0}',b'{"x":0,"x":'+token+b'}'):
                with self.subTest(wire=wire):self.decode(wire,error=INVALID)
        self.decode(br'{"x":{"a":1,"a":2},"x":0}')

    def test_every_duplicate_value_counts_towards_input_node_budget(self):
        valid=b'{'+b','.join(b'"x":'+str(i).encode() for i in range(MAX_NODES-1))+b'}'
        got,tree=self.decode(valid,capacity=256)
        self.assertEqual(tree,(6,((b'x',(3,str(MAX_NODES-2).encode())),)))
        self.assertEqual(struct.unpack_from('<Q',got['arguments'][1],8)[0],2)
        invalid=b'{'+b','.join(b'"x":0' for _ in range(MAX_NODES))+b'}'
        self.decode(invalid,error=BUDGET,capacity=256)

    def test_overwritten_descendants_count_and_depth_is_not_laundered_by_replacement(self):
        valid=b'{"x":['+b','.join([b'0']*(MAX_NODES-3))+b'],"x":-0}'
        self.assertEqual(self.decode(valid,capacity=256)[1],(6,((b'x',(3,b'-0')),)))
        invalid=b'{"x":['+b','.join([b'0']*(MAX_NODES-2))+b'],"x":-0}'
        self.decode(invalid,error=BUDGET,capacity=256)
        self.decode(b'{"x":'+b'['*31+b'0'+b']'*31+b',"x":1}')
        self.decode(b'{"x":'+b'['*32+b'0'+b']'*32+b',"x":1}',error=BUDGET)

    def test_output_capacity_depends_only_on_compact_retained_tree(self):
        prefix=b'{"x":"';suffix=b'","x":-0}'
        wire=prefix+b'A'*(MAX_INPUT-len(prefix)-len(suffix))+suffix
        got,tree=self.decode(wire,capacity=177)
        self.assertEqual(got['result'],177)
        self.assertEqual(tree,(6,((b'x',(3,b'-0')),)))
        self.decode(wire,error=OUTPUT_SMALL,capacity=176)
        self.decode(wire+b' ',error=INPUT_LARGE,capacity=177)

    def test_combined_maximum_input_and_all_duplicate_input_nodes_compact_under_original_deadline(self):
        prefix=b'{"x":"';suffix=b'"'+b',"x":0'*(MAX_NODES-2)+b'}'
        wire=prefix+b'v'*(MAX_INPUT-len(prefix)-len(suffix))+suffix
        self.assertEqual(len(wire),MAX_INPUT)
        got,tree=self.decode(wire,capacity=256)
        self.assertEqual((got['result'],tree),(177,(6,((b'x',(3,b'0')),))))

    def test_maximum_unique_long_common_prefix_keys_and_empty_array_values_keep_all_nodes(self):
        fields=[b'"'+b'common-prefix-'*3+('%04x'%i).encode()+b'":0' for i in reversed(range(MAX_NODES-1))]
        wire=b'{'+b','.join(fields)+b'}'
        self.assertLessEqual(len(wire),MAX_INPUT)
        got,tree=self.decode(wire)
        self.assertEqual(struct.unpack_from('<Q',got['arguments'][1],8)[0],MAX_NODES)
        self.assertEqual(len(tree[1]),MAX_NODES-1)
        array=b'['+b','.join([b'""']*(MAX_NODES-1))+b']'
        self.assertEqual(len(self.decode(array)[1][1]),MAX_NODES-1)

    def test_reject_is_unchanged_and_no_duplicate_arenas_match_byte_for_byte(self):
        for wire in (b'null',b'-0',br'{"x":["\ud83d\ude00",1E+02],"y":{}}',br'[{},[],"",false]',br'{"":0,"\u0000":1}'):
            args=[wire,initial_output(capacity_for(wire))]
            reject=self.native.call('domain_json_decode',args)
            last=self.native.call(ENTRY,args)
            self.assertEqual(last['result'],reject['result'])
            self.assertEqual(last['arguments'],reject['arguments'])
        args=[br'{"x":0,"\u0078":1}',initial_output(512)]
        reject=self.native.call('domain_json_decode',args)
        self.assertEqual(reject['result'],DUPLICATE)
        self.assertEqual(reject['arguments'][1],args[1])
        self.assertNotIn(self.native.call(ENTRY,args)['result'],ERRORS)

    def test_normal_failure_paths_preserve_output_and_classification(self):
        for wire,error in ((b'',INVALID),(b'{"x":0,"x":}',INVALID),
                           (b'['*33+b'0'+b']'*33,BUDGET),(b'0'+b' '*MAX_INPUT,INPUT_LARGE)):
            self.decode(wire,error=error,capacity=0)
        self.decode(b'{"x":0,"x":1}',error=OUTPUT_SMALL,capacity=0)

    def test_complete_core_native_outputs_and_full_private_zeroing_before_each_actual_drop(self):
        from hepta.hia_program_runtime import _Machine,_underlying
        real_drop=_Machine.drop
        cases=[(br'{"x":{"old":["discard",0]},"x":{"y":-0}}',1024),
               (br'[{"x":1,"x":2},{"x":3}]',512),(b'{"x":NaN,"x":0}',256),
               (b'['*33+b'0'+b']'*33,256),(b'{"x":0,"x":1}',0)]
        for wire,capacity in cases:
            args=[wire,initial_output(capacity)];captured=[]
            def observe_drop(machine,owner):
                captured.append(bytes(_underlying(owner).data))
                return real_drop(machine,owner)
            actual=self.native.call(ENTRY,args)
            with patch.object(_Machine,'drop',observe_drop):
                reference=self.native.reference(ENTRY,args,max_steps=4000000)
            self.assertEqual(actual['result'],reference['result'])
            self.assertEqual(actual['arguments'],reference['arguments'])
            self.assertEqual(len(captured),2)
            self.assertEqual(len(captured[1]),131072)
            self.assertTrue(all(not any(data) for data in captured),'private HIA bytes were not zero before actual Core drop')
            resources=reference['observation']['resources']
            self.assertEqual((resources['allocations'],resources['frees']),(2,2))
            self.assertEqual((resources['live_owners'],resources['live_bytes'],resources['live_local_loans']),(0,0,0))


if __name__=='__main__':unittest.main()
