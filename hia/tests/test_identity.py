"""Actual native HIA bounded IdentityStore, with real IDs in every relation.

Wire profile (new bounds/representation, not additional Rust IdentityError):
state is HBI1, capacity u16 LE (1..128), count u16 LE, eight reserved zeros,
then capacity fixed 132-byte rows. Row header is (tag, flags, a_len, b_len),
followed by zero-padded a[64], b[64]. Rows sort strictly by (tag, a, b).
Tags: 1 entity(a, empty, disabled flag); 2 group(a, empty); 3 alias(a, entity);
4 direct policy(entity, policy); 5 group policy(group, policy);
6 membership(entity, group); 7 reverse membership(group, entity).
All other flags/padding/unused rows are zero; aliases are globally unique;
all owners exist; each membership must have its reverse. Identity/policy IDs
are actual canonical domain bytes, never hashes or slot-index identities.

Request: op, flag, a_len, b_len, policy_count u16 LE, two zero bytes, a[64],
b[64], then policy_count records of length u8 + padded ID[64]. Policies are
strictly sorted and unique (the input Rust type is a BTreeSet). Ops 1..9:
create_entity, create_group, add_alias, attach_policy, add_entity_to_group,
set_disabled, resolve_alias, entity, effective_policy_ids. A is the primary
ID, B is alias/policy/group only for ops 3/4/5; flag is Boolean only for op 6.
Only op 2 has policy records. Fields unused by the operation must be zero.

Output is exactly 8400 bytes. HIO1, kind u8 at 4 (unit=0, entity=1, policies=2),
disabled u8 at 5, alias/direct-policy/group counts u16 at 6/8/10, ID length
u8 at 12, three reserved zeros, ID[64] at 16, then records (length u8, ID[64])
at 80. Entity lists are aliases, direct policies, groups, each sorted; policies
output uses the policy count and sorted, deduplicated effective policy IDs.
Every successful output is zero padded. Every failure preserves state/output.

Errors 1..7 are exactly original IdentityError declaration order. Profile errors:
8 InvalidWire, 9 Capacity, 10 OutputSize. Request validation, full state admission,
then output size checks precede original methods. Original method errors precede
capacity; idempotent operations succeed at capacity. Admission intentionally
rejects forged inconsistent stores rather than attempting recovery.
"""
from __future__ import annotations
from pathlib import Path
import random
import struct
import unittest
from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
SOURCES = [ROOT / 'hia/src/domain.hepta', ROOT / 'hia/src/identity.hepta']
MAX_CAPACITY, SLOT_SIZE, OUTPUT_SIZE = 128, 132, 8400
SENTINEL = b'\xA5' * OUTPUT_SIZE


def raw(value):
    return value.encode() if isinstance(value, str) else bytes(value)


def request(op, a=b'', b=b'', policies=(), disabled=False, canonical=True):
    a, b = raw(a), raw(b)
    policies = [raw(p) for p in policies]
    if canonical:
        policies = sorted(set(policies))
    if max([len(a), len(b), *(len(p) for p in policies)]) > 64:
        raise ValueError('ID exceeds its fixed field')
    out = bytearray(136 + len(policies) * 65)
    struct.pack_into('<BBBBH', out, 0, op, int(disabled), len(a), len(b), len(policies))
    out[8:8+len(a)], out[72:72+len(b)] = a, b
    for i, p in enumerate(policies):
        offset = 136 + 65 * i
        out[offset] = len(p)
        out[offset+1:offset+1+len(p)] = p
    return bytes(out)


def row(tag, a, b=b'', flag=0):
    a, b = raw(a), raw(b)
    if max(len(a), len(b)) > 64:
        raise ValueError('ID exceeds its fixed field')
    out = bytearray(SLOT_SIZE)
    out[:4] = bytes((tag, flag, len(a), len(b)))
    out[4:4+len(a)], out[68:68+len(b)] = a, b
    return bytes(out)


def state_wire(rows=(), capacity=16, canonical=True):
    rows = list(rows)
    if canonical:
        rows.sort(key=lambda r: (r[0], r[4:4+r[2]], r[68:68+r[3]]))
    if len(rows) > capacity:
        raise ValueError('More records than capacity')
    out = bytearray(16 + capacity * SLOT_SIZE)
    out[:4] = b'HBI1'
    struct.pack_into('<HH', out, 4, capacity, len(rows))
    for i, r in enumerate(rows):
        out[16+i*SLOT_SIZE:16+(i+1)*SLOT_SIZE] = r
    return bytes(out)


def unpack_state(state):
    count = struct.unpack_from('<H', state, 6)[0]
    result = []
    for i in range(count):
        r = state[16+i*SLOT_SIZE:16+(i+1)*SLOT_SIZE]
        result.append((r[0], r[4:4+r[2]], r[68:68+r[3]], r[1]))
    return result


def unpack_output(output):
    if output[:4] != b'HIO1':
        raise ValueError('Invalid output header')
    ac, pc, gc = struct.unpack_from('<HHH', output, 6)
    values = [output[81+i*65:81+i*65+output[80+i*65]] for i in range(ac+pc+gc)]
    return {'kind': output[4], 'disabled': bool(output[5]), 'id': output[16:16+output[12]],
            'aliases': values[:ac], 'policies': values[ac:ac+pc], 'groups': values[ac+pc:]}


class IdentityNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=('identity_validate', 'identity_transition'),
                                  maximum_bytes=65536)
        cls.addClassCleanup(cls.native.close)

    def call(self, query, state, output=SENTINEL, expected=0):
        r = self.native.call('identity_transition', [query, bytearray(state), bytearray(output)])
        self.assertEqual(0, r['abi_status'])
        self.assertEqual(expected, r['result'])
        self.assertEqual(query, r['arguments'][0])
        if expected:
            self.assertEqual(state, r['arguments'][1])
            self.assertEqual(output, r['arguments'][2])
        else:
            self.assertEqual(0, self.native.call('identity_validate', [r['arguments'][1]])['result'])
        return r['arguments'][1], r['arguments'][2]

    def apply(self, state, op, a, b=b'', policies=(), disabled=False, expected=0):
        after, output = self.call(request(op, a, b, policies, disabled), state, expected=expected)
        return after, unpack_output(output) if not expected else output

    def test_all_original_operations_and_entity_accessors(self):
        s = state_wire()
        for op, a, b, policies in [(1,'alice','',()), (3,'alice','oidc_alice',()),
                                  (4,'alice','self_service',()),
                                  (2,'engineering','',('engineering_read',)),
                                  (5,'alice','engineering',())]:
            s, out = self.apply(s, op, a, b, policies)
            self.assertEqual(0, out['kind'])
        expected = {'kind':1, 'disabled':False, 'id':b'alice', 'aliases':[b'oidc_alice'],
                    'policies':[b'self_service'], 'groups':[b'engineering']}
        for op, identifier in [(7,'oidc_alice'),(8,'alice')]:
            after, out = self.apply(s, op, identifier)
            self.assertEqual(s, after)
            self.assertEqual(expected, out)
        after, out = self.apply(s, 9, 'alice')
        self.assertEqual(s, after)
        self.assertEqual([b'engineering_read', b'self_service'], out['policies'])
        self.assertIn((6,b'alice',b'engineering',0), unpack_state(s))
        self.assertIn((7,b'engineering',b'alice',0), unpack_state(s))

    def test_all_original_error_priorities_and_alias_global_uniqueness(self):
        s = state_wire([row(1,'alice'),row(2,'team'),row(3,'login','alice')])
        for op,a,b,error in [(1,'alice','',1),(2,'team','',3),(3,'absent','login',2),
                              (3,'alice','login',2),(3,'absent','newlogin',4),
                              (4,'absent','p',4),(5,'absent','absent',4),
                              (5,'alice','absent',6),(6,'absent','',4),
                              (7,'absent','',5),(8,'absent','',4),(9,'absent','',4)]:
            with self.subTest(op=op,a=a,b=b):
                self.apply(s,op,a,b,expected=error)

    def test_disabled_entity_reads_and_mutations_remain_allowed(self):
        s = state_wire([row(1,'alice'),row(2,'team')])
        s,_ = self.apply(s,6,'alice',disabled=True)
        self.apply(s,9,'alice',expected=7)
        for op,a,b in [(3,'alice','login'),(4,'alice','policy'),(5,'alice','team')]:
            s,_ = self.apply(s,op,a,b)
        for op,a in [(7,'login'),(8,'alice')]:
            _,out = self.apply(s,op,a)
            self.assertTrue(out['disabled'])
        self.apply(s,9,'alice',expected=7)
        s,_ = self.apply(s,6,'alice',disabled=False)
        _,out = self.apply(s,9,'alice')
        self.assertEqual([b'policy'],out['policies'])

    def test_sorted_union_dedup_and_no_transitive_membership(self):
        s = state_wire(capacity=64)
        for identifier in ('alice','other'):
            s,_=self.apply(s,1,identifier)
        for group,policies in [('zgroup',('z','same','b')),('agroup',('a','same','b')),('unused',('forbidden',))]:
            s,_=self.apply(s,2,group,policies=policies)
        for policy in ('same','zz','a','same'):
            s,_=self.apply(s,4,'alice',policy)
        for group in ('zgroup','agroup','zgroup'):
            s,_=self.apply(s,5,'alice',group)
        s,_=self.apply(s,5,'other','unused')
        for alias in ('zlogin','alogin','middle'):
            s,_=self.apply(s,3,'alice',alias)
        _,entity=self.apply(s,8,'alice')
        self.assertEqual([b'agroup',b'zgroup'],entity['groups'])
        self.assertEqual([b'alogin',b'middle',b'zlogin'],entity['aliases'])
        self.assertEqual([b'a',b'same',b'zz'],entity['policies'])
        _,policies=self.apply(s,9,'alice')
        self.assertEqual([b'a',b'b',b'same',b'z',b'zz'],policies['policies'])

    def test_full_capacity_preserves_original_errors_and_idempotent_success(self):
        s = state_wire([row(1,'alice'),row(2,'team'),row(3,'login','alice'),
                        row(4,'alice','policy'),row(6,'alice','team'),row(7,'team','alice')],capacity=6)
        for op,a,b,e in [(1,'alice','',1),(1,'new','',9),(2,'team','',3),(2,'new','',9),
                          (3,'absent','login',2),(3,'alice','new',9),(4,'alice','new',9),
                          (4,'absent','new',4),(5,'absent','new',4),(5,'alice','new',6)]:
            self.apply(s,op,a,b,expected=e)
        for op,a,b in [(4,'alice','policy'),(5,'alice','team')]:
            after,_=self.apply(s,op,a,b)
            self.assertEqual(s,after)
        s,_=self.apply(s,6,'alice',disabled=True)
        self.apply(s,9,'alice',expected=7)

    def test_multirow_capacity_failures_are_atomic(self):
        s=state_wire([row(1,'alice'),row(2,'team')],capacity=3)
        self.apply(s,5,'alice','team',expected=9)
        s=state_wire([row(1,'alice')],capacity=4)
        self.apply(s,2,'team',policies=('a','b','c'),expected=9)
        s,_=self.apply(s,2,'team',policies=('a','b'))
        self.assertEqual(4,len(unpack_state(s)))
        self.apply(s,2,'team',policies=tuple(f'p{i}' for i in range(128)),expected=3)
        self.apply(state_wire(capacity=128),2,'team',policies=tuple(f'p{i}' for i in range(128)),expected=9)

    def test_full_id_lengths_aliases_and_policy_output(self):
        name=b'e'*64
        policies=[f'p{i:03}'.encode()+b'z'*60 for i in range(127)]
        s=state_wire([row(1,name),*(row(4,name,p) for p in policies)],capacity=128)
        _,out=self.apply(s,9,name)
        self.assertEqual(policies,out['policies'])
        s=state_wire([row(1,name),*(row(3,p,name) for p in policies)],capacity=128)
        _,out=self.apply(s,8,name)
        self.assertEqual(policies,out['aliases'])
        self.apply(s,3,name,b'x'*64,expected=9)
        _,out=self.apply(s,7,policies[-1])
        self.assertEqual(name,out['id'])

    def test_full_snapshot_admission_rejects_dangling_and_asymmetric_relations(self):
        invalid=[ [row(3,'alias','absent')], [row(4,'absent','p')], [row(5,'absent','p')],
                  [row(1,'e'),row(2,'g'),row(6,'e','g')],
                  [row(1,'e'),row(2,'g'),row(7,'g','e')],
                  [row(1,'e'),row(6,'e','g'),row(7,'g','e')],
                  [row(2,'g'),row(6,'e','g'),row(7,'g','e')],
                  [row(1,'a'),row(1,'b'),row(3,'same','a'),row(3,'same','b')],
                  [row(1,'e'),row(1,'e')], [row(2,'g'),row(2,'g')],
                  [row(1,'e'),row(4,'e','p'),row(4,'e','p')],
                  [row(1,'e'),row(2,'g',flag=1)], [row(1,'e',flag=2)],
                  [row(1,'e','illegal')], [row(1,'e'),row(4,'e')], [row(8,'e')],
                  [row(1,'Upper')], [row(1,'with.dot')], [row(1,'')]]
        for rows in invalid:
            with self.subTest(rows=rows):
                s=state_wire(rows)
                self.assertEqual(8,self.native.call('identity_validate',[s])['result'])
                self.call(request(8,'e'),s,expected=8)
        valid=state_wire([row(1,'a'),row(1,'z')])
        bad=bytearray(valid);bad[16:16+132],bad[148:280]=bad[148:280],bad[16:148]
        self.call(request(8,'a'),bad,expected=8)

    def test_request_shape_padding_and_wire_precedence(self):
        valid=request(1,'alice')
        invalid=[valid[:i] for i in range(len(valid))]
        invalid += [valid+b'\0',request(0,'alice'),request(10,'alice'),request(1,'Upper'),
                    request(1,'alice','unused'),request(1,'alice',policies=('p',)),
                    request(1,'alice',disabled=True),request(6,'alice',disabled=2),
                    request(2,'team',policies=('z','a'),canonical=False),
                    request(2,'team',policies=('a','a'),canonical=False),request(3,'alice')]
        for offset in (6,7,13,71,72,135):
            q=bytearray(valid);q[offset]=1;invalid.append(q)
        for offset in (2,3):
            for length in (65,255):
                q=bytearray(valid);q[offset]=length;invalid.append(q)
        for q in invalid:
            self.call(q,state_wire(),expected=8)
        self.call(request(8,'absent'),b'invalid',output=b'',expected=8)
        self.call(request(8,'absent'),state_wire(),output=b'',expected=10)
        self.call(request(8,'absent'),state_wire(),output=SENTINEL+b'x',expected=10)

    def test_state_header_reserved_unused_and_truncated_bytes_fail_closed(self):
        s=state_wire([row(1,'alice')],capacity=2)
        variants=[s[:n] for n in (0,1,4,8,15,16,147,148,len(s)-1)]
        variants += [s+b'\0',state_wire(capacity=0),state_wire(capacity=129)]
        for offset in (0,4,6,8,15,16+9,16+67,16+68,16+131,16+132,len(s)-1):
            v=bytearray(s);v[offset]^=255;variants.append(v)
        for v in variants:
            self.call(request(8,'alice'),v,expected=8)

    def test_shared_identifiers_across_entity_group_alias_and_policy_namespaces(self):
        s=state_wire(capacity=8)
        s,_=self.apply(s,1,'same')
        s,_=self.apply(s,2,'same',policies=('same',))
        s,_=self.apply(s,3,'same','same')
        s,_=self.apply(s,4,'same','same')
        s,_=self.apply(s,5,'same','same')
        _,out=self.apply(s,9,'same')
        self.assertEqual([b'same'],out['policies'])
        _,out=self.apply(s,7,'same')
        self.assertEqual([b'same'],out['groups'])

    def test_random_insertion_orders_produce_identical_canonical_store(self):
        rng=random.Random(0x1DE0717)
        expected=state_wire([*(row(1,f'e{i}') for i in range(8)),
                             *(row(2,f'g{i}') for i in range(8))],capacity=32)
        for _ in range(8):
            operations=[(1,f'e{i}') for i in range(8)]+[(2,f'g{i}') for i in range(8)]
            rng.shuffle(operations)
            s=state_wire(capacity=32)
            for op,identifier in operations:
                s,_=self.apply(s,op,identifier)
            self.assertEqual(expected,s)


if __name__=='__main__':
    unittest.main()
