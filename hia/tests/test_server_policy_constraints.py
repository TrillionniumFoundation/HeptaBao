"""Real HIA primary-server parameter and wrapping decision surface.

The original call graph is authorize_request_parameters_observed ->
wrapping_policy_allows -> Decision::consider_wrapping/Bounds, then (for GET,
HEAD, POST, PUT, PATCH) Decision::consider_parameters/parameters_allowed.
Rule selection uses existing server_acl.hepta path matching and all five
priority rules. Only identical selected patterns merge. This is a constraint
check on already live/rendered policy rules, not capability or token admission.

Typed value wire: each preorder node has <BBHIII> tag, depth, UTF-8 key length,
data length, complete subtree byte size, direct child count, then key/data,
then children. Tags 0/1/2 null/false/true; 3 finite little-endian binary64;
4 UTF-8 string; 5 array; 6 object. Object keys are unique and UTF-8 byte sorted.
Root/array-child keys are empty. Max depth is 32, nodes 4096, total 1 MiB.
Numbers retain their actual binary64 bytes and never compare equal, including
nested numbers, exactly as the production parameter equality boundary requires.
This does not reproduce JSON numeric spelling or JSON parsing/serialization.

Table <8sII>: HBPSC001, count<=4096, zero. Row <IHHIIIIQQ>: row size, path length,
zero, allowed/denied/required tree sizes, zero, min/max wrapping TTL. Following
bytes are actual rendered path and three independently rooted typed trees.
Allowed/denied are objects of arrays, <=128 normalized ASCII keys and <=128
candidates per key. Required is a sorted unique array of <=128 normalized names.
Names are 1..128 printable ASCII bytes, already lowercase. Candidate subtree
wire size <=16384 is a new wire capacity bound; the original policy parser's
serialized-JSON size admission remains upstream and is not claimed migrated.

Exports validate_value, validate_table, deep_equal, value_matches, parameters,
wrapping and evaluate carry the server_constraints_ prefix. Parameters takes
(table,path,body); wrapping (table,path,present:u32,ttl:u64); evaluate adds method
and body before the last two scalars. Result 0 passes, 3 denies; 1 invalid path,
256 table/flag, 257 path encoding, 258 typed value. Value comparison functions
return 0 false/1 true or 258. Typed-wire admission is first; business evaluation
checks request path, wrapping, method applicability, then parameter constraints.
All buffers are read-only and unchanged on every result.

Not included: JSON/HCL parser, default/identity policy resolution, time validity,
principal/root/wrapping-token exemptions, capabilities, control groups, durable
state, provider/crypto or live server dispatch. Exact original Rust functions
run against the real Cargo.lock-pinned serde_json::Value, never a substitute.
"""
from hashlib import sha256
from itertools import permutations
import math
import random
import struct
import unittest

from hia.tests.server_policy_constraints_oracle import ROOT, ServerPolicyConstraintsOracle
from hia.tools.native import NativeModule

SOURCES = (ROOT/"hia/src/server_policy_constraints.hepta", ROOT/"hia/src/server_acl.hepta")
EXPORTS = tuple("server_constraints_"+name for name in (
    "validate_value", "validate_table", "deep_equal", "value_matches", "parameters", "wrapping", "evaluate"))
LIMIT, MAX, MAX_TTL = 1 << 20, (1 << 64)-1, 9_223_372_036
CORPUS_CASES = {"deep":4096,"matches":4096,"rules":4096,"wrapping":2048,"mutations":1024}


def value(item, *, key=b"", depth=0):
    key = key.encode() if isinstance(key,str) else key
    children, data = b"", b""
    if item is None:
        tag, count = 0, 0
    elif item is False:
        tag, count = 1, 0
    elif item is True:
        tag, count = 2, 0
    elif isinstance(item,(int,float)):
        tag, count, data = 3, 0, struct.pack("<d",item)
    elif isinstance(item,str):
        tag, count, data = 4, 0, item.encode()
    elif isinstance(item,list):
        tag, count = 5, len(item)
        children = b"".join(value(child,depth=depth+1) for child in item)
    elif isinstance(item,dict):
        tag, count = 6, len(item)
        children = b"".join(value(item[name],key=name,depth=depth+1) for name in sorted(item,key=lambda x:x.encode()))
    else:
        raise TypeError("typed test value")
    size = 16+len(key)+len(data)+len(children)
    return struct.pack("<BBHIII",tag,depth,len(key),len(data),size,count)+key+data+children


def rule(path=b"secret/item", *, allowed=None, denied=None, required=(), minimum=0, maximum=0):
    path = path.encode() if isinstance(path,str) else path
    a = value({} if allowed is None else allowed)
    d = value({} if denied is None else denied)
    r = value(list(required))
    size = 40+len(path)+len(a)+len(d)+len(r)
    return struct.pack("<IHHIIIIQQ",size,len(path),0,len(a),len(d),len(r),0,minimum,maximum)+path+a+d+r


def table(rows=()):
    rows = list(rows)
    return struct.pack("<8sII",b"HBPSC001",len(rows),0)+b"".join(rows)


class ServerPolicyConstraintsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES,exports=EXPORTS,maximum_bytes=LIMIT,timeout=20)
        cls.addClassCleanup(cls.native.close)
        cls.rust = ServerPolicyConstraintsOracle()
        cls.addClassCleanup(cls.rust.close)

    def invoke(self,name,args,expected=None):
        before = [bytes(arg) if isinstance(arg,(bytes,bytearray)) else arg for arg in args]
        result = self.native.call("server_constraints_"+name,args)
        self.assertEqual(("returned",0),(result["status"],result["abi_status"]))
        self.assertEqual(before,result["arguments"])
        self.assertEqual(before,args)
        if expected is not None:
            self.assertEqual(expected,result["result"],(name,args))
        return result["result"]

    def parameters(self,rows,body,expected,path=b"secret/item"):
        return self.invoke("parameters",[table(rows),path,value(body)],expected)

    def differential(self,cases):
        for start in range(0,len(cases),128):
            batch=cases[start:start+128]
            expected=self.rust.batch(batch)
            actual=self.native.call_many([{"function":name,"arguments":args} for name,args in batch])
            for index,((name,args),want,got) in enumerate(zip(batch,expected,actual)):
                with self.subTest(case=start+index,function=name):
                    self.assertEqual(("returned",0),(got["status"],got["abi_status"]))
                    self.assertEqual(want,got["result"],(name,args))
                    self.assertEqual(args,got["arguments"])

    def test_original_rust_source_and_real_dependency_identity(self):
        identity=self.rust.identity
        for field,filename in (("auth_source_sha256","auth.rs"),("acl_source_sha256","auth_acl.rs"),
                               ("wrapping_source_sha256","auth_acl_wrapping.rs")):
            self.assertEqual(sha256((ROOT/"crates/heptabao-server/src"/filename).read_bytes()).hexdigest(),identity[field])
        self.assertFalse(identity["original_business_functions_modified"])
        self.assertTrue(identity["real_serde_json_value"])
        self.assertFalse(identity["policy_parser_included"])
        self.assertFalse(identity["time_validity_included"])
        serde=identity["dependencies"]["crates"]["serde_json"]
        self.assertEqual("1.0.151",serde["version"])
        self.assertIn("arbitrary_precision",serde["features"])
        self.assertIn("raw_value",serde["features"])

    def test_all_value_kinds_and_numeric_never_equal(self):
        ordinary=[None,False,True,"","用户\x00é",[],{},[False,"x"],{"map":{"x":[True,None,"a*"]}}]
        for item in ordinary:
            self.invoke("validate_value",[value(item)],0)
            self.invoke("deep_equal",[value(item),value(item)],1)
        for item in (0,-0.0,1,1.25,math.nextafter(0.0,1.0),1.7976931348623157e308,
                     [1],{"n":1},{"x":[False,{"n":-1.0}]}):
            self.invoke("validate_value",[value(item)],0)
            self.invoke("deep_equal",[value(item),value(item)],0)
            self.invoke("value_matches",[value(item),value(item)],0)
        self.invoke("deep_equal",[value(False),value(True)],0)
        self.invoke("deep_equal",[value([False,True]),value([True,False])],0)
        self.invoke("deep_equal",[value({"A":False}),value({"a":False})],0)
        base=ordinary+[1,[1],{"n":1}]
        self.differential([("server_constraints_deep_equal",[value(a),value(b)]) for a in base for b in base])

    def test_globbing_is_top_level_only_and_lone_star_is_literal(self):
        cases=[("*","anything",0),("*","*",1),("**","",1),("**","用户",1),
               ("good*","good-value",1),("*good","verygood",1),("*good*","a-good-z",1),
               ("g*od","good",0),("g*od","g*od",1),("***","abc",0),("***","a*b",1),
               ("*é*","用户é/abc",1),("a","a",1),("","",1),("","x",0),
               (["good*"],["good-value"],0),({"x":"**"},{"x":"anything"},0),
               (["good*"],["good*"],1)]
        for pattern,actual,expected in cases:
            self.invoke("value_matches",[value(pattern),value(actual)],expected)
        self.differential([("server_constraints_value_matches",[value(a),value(b)]) for a,b,_ in cases])

    def test_original_server_parameter_regression(self):
        rows=[rule(allowed={"foo":["good*"],"bar":[1,2],"flag":[False],"map":[{"good":"one"}]},
                   denied={"blocked":[]},required=["foo"])]
        for body in ({"foo":"good-value"},{"foo":"good","flag":False,"map":{"good":"one"}}):
            self.parameters(rows,body,0)
        for body in ({"foo":"good","bar":1},{"bar":1},{"foo":"bad"},{"foo":"good","unknown":1},
                     {"foo":"good","blocked":None},{"foo":"good","bar":3},{"foo":"good","flag":True}):
            self.parameters(rows,body,3)
        rows.append(rule(allowed={"extra":[]},required=["extra"]))
        self.parameters(rows,{"foo":"good","extra":"anything"},0)
        self.parameters(rows,{"foo":"good"},3)

    def test_required_case_sensitivity_and_allowed_denied_ascii_fold(self):
        rows=[rule(allowed={"foo":[True]},required=["foo"])]
        self.parameters(rows,{"foo":True},0)
        self.parameters(rows,{"FOO":True},3)
        self.parameters([rule(allowed={"foo":[True]})],{"FOO":True},0)
        self.parameters([rule(denied={"foo":[True]})],{"FoO":True},3)
        self.parameters([rule(denied={"foo":[True]})],{"FoO":False},0)
        self.parameters([rule(allowed={"foo":[]})],{"fóo":True},3)
        self.parameters([rule(allowed={"*":[]})],{"用户":True,"\x00":None},0)
        self.parameters([rule(allowed={"a b":[]})],{"A B":None},0)

    def test_empty_and_nonobject_body_required_before_empty_shortcut(self):
        for body in ({},None,False,True,1,"value",[False]):
            self.parameters([rule(denied={"*":[]})],body,0)
            self.parameters([rule(required=["foo"])],body,3)
        self.parameters([], {"anything":True}, 0)
        self.parameters([rule(path=b"unrelated",required=["foo"],denied={"*":[]})],{"anything":True},0)

    def test_wildcard_map_precedence_and_actual_star_key(self):
        rows=[rule(allowed={"*":[False]})]
        for body in ({"anything":True},{"*":True},{"number":1},{"obj":{}}):
            self.parameters(rows,body,0)
        rows=[rule(allowed={"*":[False],"bar":[False]})]
        self.parameters(rows,{"anything":True,"bar":False},0)
        self.parameters(rows,{"anything":True,"bar":True},3)
        self.parameters(rows,{"*":True},3)
        self.parameters(rows,{"*":False},0)
        self.parameters([rule(denied={"*":[False]})],{"anything":True},3)

    def test_same_pattern_value_union_empty_absorption_and_required_union(self):
        for rows in permutations([rule(allowed={"x":[False]},required=["x"]),
                                  rule(allowed={"x":[True],"y":[]},required=["y"])]):
            self.parameters(rows,{"x":False,"y":[]},0)
            self.parameters(rows,{"x":True,"y":{}},0)
            self.parameters(rows,{"x":True},3)
            self.parameters(rows,{"x":None,"y":None},3)
        for rows in permutations([rule(allowed={"x":[False]}),rule(allowed={"x":[]})]):
            self.parameters(rows,{"x":123},0)
        for rows in permutations([rule(denied={"x":[False]}),rule(denied={"x":[]})]):
            self.parameters(rows,{"x":123},3)
            self.parameters(rows,{"other":True},0)

    def test_specificity_discards_broad_parameter_and_wrapping_constraints(self):
        rows=[rule(path=b"*",denied={"*":[]},minimum=60),
              rule(path=b"secret/*",required=["missing"],minimum=90),
              rule(path=b"secret/item",allowed={"foo":[]},minimum=10,maximum=30)]
        for ordered in permutations(rows):
            raw=table(ordered)
            self.invoke("evaluate",[raw,b"secret/item",b"POST",value({"foo":True}),1,20],0)
            self.invoke("evaluate",[raw,b"secret/item",b"POST",value({"other":True}),1,20],3)
            self.invoke("wrapping",[raw,b"secret/item",1,40],3)
        self.parameters([rule(path=b"secret/+",denied={"*":[]}),rule(path=b"secret/item")],{"foo":True},0)

    def test_original_wrapping_union_and_explicit_zero_semantics(self):
        for bounds in (((10,30),(40,50)),((40,50),(10,30))):
            raw=table([rule(minimum=lo,maximum=hi) for lo,hi in bounds])
            for present,ttl,code in ((0,0,3),(1,0,3),(1,9,3),(1,10,0),(1,20,0),(1,30,0),(1,31,3)):
                self.invoke("wrapping",[raw,b"secret/item",present,ttl],code)
        raw=table([rule(maximum=30)])
        self.invoke("wrapping",[raw,b"secret/item",0,0],3)
        self.invoke("wrapping",[raw,b"secret/item",1,0],0)
        self.invoke("wrapping",[table([rule()]),b"secret/item",0,MAX],0)
        conflict=table([rule(minimum=40),rule(maximum=30)])
        self.invoke("validate_table",[conflict],0)
        for ttl in (0,30,40,MAX):
            self.invoke("wrapping",[conflict,b"secret/item",1,ttl],3)

    def test_wrapping_bound_ranges_and_all_unsigned_ttl_bits(self):
        self.invoke("validate_table",[table([rule(minimum=MAX_TTL,maximum=MAX_TTL)])],0)
        for minimum,maximum in ((MAX_TTL+1,0),(0,MAX_TTL+1),(MAX,MAX),(31,30)):
            self.invoke("validate_table",[table([rule(minimum=minimum,maximum=maximum)])],256)
        self.invoke("wrapping",[table([rule(minimum=1)]),b"secret/item",1,MAX],0)
        self.invoke("wrapping",[table([rule(maximum=MAX_TTL)]),b"secret/item",1,MAX],3)
        self.invoke("wrapping",[table(),b"secret/item",0,0],0)
        self.invoke("wrapping",[table(),b"secret/item",2,0],256)

    def test_wrapping_precedes_method_and_parameter_applicability(self):
        constrained=table([rule(denied={"*":[]})])
        for method in (b"GET",b"HEAD",b"POST",b"PUT",b"PATCH"):
            self.invoke("evaluate",[constrained,b"secret/item",method,value({"x":True}),0,0],3)
        for method in (b"DELETE",b"LIST",b"SCAN",b"RENEW",b"REVOKE",b"ROLLBACK",b"get",b"",b"\xff"):
            self.invoke("evaluate",[constrained,b"secret/item",method,value({"x":True}),0,0],0)
            self.invoke("evaluate",[table([rule(minimum=1)]),b"secret/item",method,value({}),0,0],3)

    def test_wire_admission_precedes_path_and_business_with_no_mutation(self):
        raw=table([rule()])
        self.invoke("evaluate",[raw,b"/bad",b"POST",value({}),0,0],1)
        self.invoke("evaluate",[raw,b"\xff",b"POST",value({}),0,0],257)
        self.invoke("evaluate",[raw,b"/bad",b"POST",b"bad",0,0],258)
        self.invoke("evaluate",[b"bad",b"/bad",b"POST",b"bad",0,0],256)
        self.invoke("evaluate",[raw,b"/bad",b"POST",b"bad",2,0],256)
        self.invoke("parameters",[bytearray(raw),bytearray(b"secret/item"),bytearray(value({}))],0)

    def test_full_typed_value_admission_and_utf8(self):
        invalid=[b"",value(None)+b"x",value(float('nan')),value(float('inf')),value(float('-inf')),
                 value("x",key=b"root"),value("x",depth=1)]
        base=value({"a":["用户",True,None]})
        for offset,new in ((0,7),(1,33),(8,0),(12,0),(17,0),(18,255)):
            raw=bytearray(base);raw[offset]=new;invalid.append(bytes(raw))
        bad_utf=bytearray(value("x"));bad_utf[-1]=255;invalid.append(bytes(bad_utf))
        unordered=struct.pack("<BBHIII",6,0,0,0,50,2)+value(None,key=b"b",depth=1)+value(None,key=b"a",depth=1)
        duplicate=struct.pack("<BBHIII",6,0,0,0,50,2)+value(None,key=b"a",depth=1)*2
        array_key=struct.pack("<BBHIII",5,0,0,0,33,1)+value(None,key=b"a",depth=1)
        invalid.extend([unordered,duplicate,array_key])
        for raw in invalid:
            self.invoke("validate_value",[raw],258)
        self.differential([("server_constraints_validate_value",[raw]) for raw in invalid])

    def test_depth_node_count_and_one_megabyte_value_boundaries(self):
        obj=None
        for _ in range(32):obj=[obj]
        self.invoke("validate_value",[value(obj)],0)
        self.invoke("validate_value",[value([obj])],258)
        self.invoke("validate_value",[value([None]*4095)],0)
        self.invoke("validate_value",[value([None]*4096)],258)
        raw=value("a"*(LIMIT-16))
        self.assertEqual(LIMIT,len(raw))
        self.invoke("validate_value",[raw],0)
        with self.assertRaises(ValueError):self.native.call("server_constraints_validate_value",[raw+b"x"])

    def test_policy_maps_required_names_and_table_capacity_boundaries(self):
        good=[rule(allowed={"x"*128:[]}),rule(allowed={f"k{i:03}":[] for i in range(128)}),
              rule(allowed={"x":[None]*128}),rule(required=[f"k{i:03}" for i in range(128)]),
              rule(allowed={"x":["a"*(16384-16)]})]
        for row in good:self.invoke("validate_table",[table([row])],0)
        bad=[rule(allowed={"":[]}),rule(allowed={"Foo":[]}),rule(allowed={"用户":[]}),rule(allowed={"x\x7f":[]}),
             rule(allowed={"x"*129:[]}),rule(allowed={"x":True}),rule(allowed={"x":[None]*129}),
             rule(allowed={f"k{i:03}":[] for i in range(129)}),rule(required=["a","a"]),rule(required=["b","a"]),
             rule(required=["A"]),rule(required=[1]),rule(allowed={"x":["a"*(16385-16)]})]
        for row in bad:self.invoke("validate_table",[table([row])],256)
        self.invoke("validate_table",[table([rule(path=b"a")]*4096)],0)
        self.invoke("validate_table",[table([rule(path=b"a")]*4097)],256)
        raw=table([rule()])
        malformed=[raw[:-1],raw+b"x",b"BAD!"+raw[4:]]
        for offset in (12,22,36):
            damaged=bytearray(raw);damaged[offset]^=1;malformed.append(bytes(damaged))
        for packet in malformed:self.invoke("validate_table",[packet],256)
        self.differential([("server_constraints_validate_table",[table([row])]) for row in good+bad])

    @staticmethod
    def random_value(rng,depth=0):
        atoms=[None,False,True,0,1,-1,1.5,-0.0,"","*","**","good*","*x*","用户","é","A\x00B"]
        choice=rng.randrange(6 if depth<2 else 4)
        if choice<4:return rng.choice(atoms)
        if choice==4:return [ServerPolicyConstraintsTests.random_value(rng,depth+1) for _ in range(rng.randrange(4))]
        keys=rng.sample(["a","b","x","User","用户",""],rng.randrange(4))
        return {key:ServerPolicyConstraintsTests.random_value(rng,depth+1) for key in keys}

    def test_original_rust_value_differentials(self):
        rng=random.Random(0xC01101)
        for category,name in (("deep","deep_equal"),("matches","value_matches")):
            cases=[]
            for i in range(CORPUS_CASES[category]):
                a=self.random_value(rng);b=a if i%3==0 else self.random_value(rng)
                cases.append(("server_constraints_"+name,[value(a),value(b)]))
            self.differential(cases)

    def test_original_rust_complete_parameter_and_method_differentials(self):
        rng=random.Random(0xC01102);cases=[]
        patterns=[b"*",b"secret/*",b"secret/+",b"secret/item",b"secret/other",b"secret/i*",b"missing"]
        keys=["*","foo","bar","x","a b"]
        for i in range(CORPUS_CASES["rules"]):
            rows=[]
            for _ in range(rng.randrange(1,7)):
                maps=[]
                for _ in range(2):
                    names=rng.sample(keys,rng.randrange(4))
                    maps.append({key:[self.random_value(rng) for _ in range(rng.randrange(3))] for key in names})
                required=sorted(rng.sample(["foo","bar","x"],rng.randrange(3)))
                lo=rng.choice([0,0,1,10]);hi=rng.choice([0,30,50])
                rows.append(rule(rng.choice(patterns),allowed=maps[0],denied=maps[1],required=required,minimum=lo,maximum=hi))
            names=rng.sample(["foo","FOO","bar","x","*","other","用户"],rng.randrange(5))
            body={key:self.random_value(rng) for key in names} if i%7 else self.random_value(rng)
            path=rng.choice([b"secret/item",b"secret/other",b"secret/dir/a",b"secret//bad"])
            if i%2:cases.append(("server_constraints_parameters",[table(rows),path,value(body)]))
            else:cases.append(("server_constraints_evaluate",[table(rows),path,rng.choice([b"GET",b"POST",b"DELETE",b"LIST",b"PATCH"]),value(body),rng.randrange(2),rng.choice([0,1,9,10,30,31,MAX])]))
        self.differential(cases)

    def test_original_rust_wrapping_differentials(self):
        rng=random.Random(0xC01103);cases=[]
        for _ in range(CORPUS_CASES["wrapping"]):
            rows=[]
            for _ in range(rng.randrange(8)):
                lo=rng.choice([0,1,10,40,MAX_TTL]);hi=rng.choice([0,1,30,50,MAX_TTL])
                if hi and lo>hi:lo,hi=hi,lo
                rows.append(rule(rng.choice([b"*",b"secret/*",b"secret/item",b"secret/other"]),minimum=lo,maximum=hi))
            cases.append(("server_constraints_wrapping",[table(rows),b"secret/item",rng.randrange(2),rng.choice([0,1,9,10,30,40,50,MAX_TTL,MAX])]))
        self.differential(cases)

    def test_original_rust_malformed_value_and_table_differentials(self):
        rng=random.Random(0xC01104);cases=[]
        bases=[("server_constraints_validate_value",value({"a":[None,True,"用户"],"b":1.5})),
               ("server_constraints_validate_table",table([rule(allowed={"foo":[True,{"a":"b"}]},required=["foo"],maximum=30)]))]
        for i in range(CORPUS_CASES["mutations"]):
            name,base=bases[i%2];raw=bytearray(base)
            if i%3==0:raw[rng.randrange(len(raw))]^=1<<rng.randrange(8)
            elif i%3==1:del raw[rng.randrange(len(raw)):]
            else:raw.extend(bytes([rng.randrange(256)]))
            cases.append((name,[bytes(raw)]))
        self.differential(cases)

    def test_core_vm_and_native_complete_readonly_observations(self):
        raw=table([rule(path=b"*",denied={"*":[]}),rule(allowed={"foo":["good*"]},required=["foo"],minimum=1,maximum=30)])
        cases=[("server_constraints_validate_value",[value({"用户":[None,False,"x"]})]),
               ("server_constraints_validate_table",[raw]),
               ("server_constraints_deep_equal",[value({"x":[False]}),value({"x":[False]})]),
               ("server_constraints_deep_equal",[value({"x":1}),value({"x":1})]),
               ("server_constraints_value_matches",[value("*用户*"),value("a用户z")]),
               ("server_constraints_parameters",[raw,b"secret/item",value({"foo":"good"})]),
               ("server_constraints_parameters",[raw,b"secret/item",value({"FOO":"good"})]),
               ("server_constraints_wrapping",[raw,b"secret/item",0,0]),
               ("server_constraints_wrapping",[raw,b"secret/item",1,30]),
               ("server_constraints_evaluate",[raw,b"secret/item",b"DELETE",value({"x":True}),1,20])]
        for name,args in cases:
            actual=self.native.call(name,args);reference=self.native.reference(name,args,max_steps=2_000_000)
            self.assertEqual((actual["status"],actual["result"],actual["arguments"]),
                             (reference["status"],reference["result"],reference["arguments"]))
        self.differential(cases)


if __name__=="__main__":unittest.main()
