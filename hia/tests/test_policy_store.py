"""Native bounded PolicyStore and complete returned values.

Store: HPS1, body_capacity:u32, used:u32, policy_count:u32, then capacity bytes.
Used bytes are the original HBP1 table, with ascending ID groups; each group's
original Vec rule order and duplicate rules are retained. Unused tail is zero.
Limits: 512 policies, 4096 total rules, 256 assigned IDs, 1 MiB state incl header.
insert takes one complete nonempty HBP1 policy whose rows all share the same ID.
get/remove return HPO1, payload_len:u32, reserved-zero:u64, the complete HBP1
policy, then zero padding. Short output fails before any state/output change.

Mutation/get statuses: 0 success; 1 EmptyCapabilities, 2 EmptyRules,
3 DuplicatePolicy, 4 MissingPolicy; profile 5 InvalidWire, 6 Capacity;
domain 4096 | original DomainError index+1. Duplicate/missing precede capacity.
All failed operations preserve state/output; removal zeroes released bytes.

Authorize validates state first, then calls published policy_authorize:
0 deny, 1 allow, 2 invalid path, 3 invalid capability, 4 invalid store,
5 invalid assignments. Only 1 grants. Assignment duplicates have set semantics.
This is a shared-library store; persistent/production server integration remains.
"""
from pathlib import Path
import random
import struct
import unittest
from hia.tests.test_policy import table_wire, assignments_wire, _bytes
from hia.tools.native import NativeModule
ROOT = Path(__file__).resolve().parents[2]
SOURCES = [ROOT / 'hia/src' / name for name in ('domain.hepta', 'policy.hepta', 'policy_store.hepta')]
EXPORTS = ('policy_store_insert', 'policy_store_get', 'policy_store_remove', 'policy_store_authorize')
MAX_CAPACITY = 1048560
SENTINEL = b'\xa5' * 8192

def policy_wire(identifier, rules):
    return table_wire([(identifier, mask, path) for mask, path in rules])

def store_wire(policies=(), capacity=4096, *, canonical=True):
    values = [(_bytes(i), [(m, _bytes(p)) for m, p in r]) for i, r in policies]
    if canonical:
        values.sort(key=lambda x: x[0])
    body = table_wire([(i, m, p) for i, r in values for m, p in r])
    if len(body) > capacity:
        raise ValueError('Policy state exceeds capacity')
    return b'HPS1' + struct.pack('<III', capacity, len(body), len(values)) + body + bytes(capacity-len(body))

def table_bytes(state):
    return state[16:16 + struct.unpack_from('<I', state, 8)[0]]

def table_rows(table):
    pos, result = 8, []
    for _ in range(struct.unpack_from('<I', table, 4)[0]):
        il, mask, pl = struct.unpack_from('<BBH', table, pos)
        pos += 4
        result.append((table[pos:pos+il], mask, table[pos+il:pos+il+pl]))
        pos += il + pl
    if pos != len(table):
        raise ValueError('Trailing policy bytes')
    return result

def unpack_store(state):
    result = []
    for i, m, p in table_rows(table_bytes(state)):
        if not result or result[-1][0] != i:
            result.append((i, []))
        result[-1][1].append((m, p))
    return result

def output_wire(policy, capacity=8192):
    if len(policy)+16 > capacity:
        raise ValueError('Short policy output')
    return b'HPO1' + struct.pack('<I', len(policy)) + bytes(8) + policy + bytes(capacity-16-len(policy))

def maximal_policies():
    values = [(b'p'*60 + f'{i:04d}'.encode(), [(2, b'/' + b'x'*187)]*8) for i in range(512)]
    values[0][1][0] = (2, b'/' + b'x'*163)
    return values

class PolicyStoreNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCES, exports=(*EXPORTS, 'policy_authorize'))
        cls.addClassCleanup(cls.native.close)

    def insert(self, packet, before, expected=0):
        v = self.native.call('policy_store_insert', [packet, bytearray(before)])
        self.assertEqual(v['abi_status'], 0)
        self.assertEqual(v['result'], expected)
        self.assertEqual(v['arguments'][0], packet)
        after = v['arguments'][1]
        if expected:
            self.assertEqual(after, before)
        else:
            self.assert_zero_tail(after)
        return after

    def assert_zero_tail(self, state):
        used = struct.unpack_from('<I', state, 8)[0]
        self.assertEqual(state[16+used:], bytes(len(state)-16-used))

    def get(self, identifier, before, expected=0, output=SENTINEL, remove=False):
        identifier = _bytes(identifier)
        v = self.native.call('policy_store_remove' if remove else 'policy_store_get',
                             [identifier, bytearray(before), bytearray(output)])
        self.assertEqual(v['abi_status'], 0)
        self.assertEqual(v['result'], expected)
        self.assertEqual(v['arguments'][0], identifier)
        after, answer = v['arguments'][1:]
        if expected or not remove:
            self.assertEqual(after, before)
        if expected:
            self.assertEqual(answer, output)
        else:
            length = struct.unpack_from('<I', answer, 4)[0]
            self.assertEqual(answer, output_wire(answer[16:16+length], len(output)))
            self.assert_zero_tail(after)
        return after, answer

    def authorize(self, state, ids=(), path=b'/', capability=1, expected=0):
        args = [state, assignments_wire(ids), _bytes(path), capability]
        v = self.native.call('policy_store_authorize', args)
        self.assertEqual(v['abi_status'], 0)
        self.assertEqual(v['result'], expected)
        self.assertEqual(v['arguments'], args)

    def test_insert_get_id_order_preserves_rule_vec_order_and_duplicates(self):
        values, state = [], store_wire()
        for i in ('z', 'aa', 'a', 'a0', 'a-0', 'zz'):
            rules = [(2, '/secret/app'), (32, '/private'), (2, '/secret/app'), (1, '/')]
            state = self.insert(policy_wire(i, rules), state)
            values.append((i, rules))
            self.assertEqual(state, store_wire(values))
            self.assertEqual(self.get(i, state)[1], output_wire(policy_wire(i, rules)))
        self.get('missing', state, expected=4)

    def test_live_authorization_default_deny_segments_sudo_and_removal(self):
        state = self.insert(policy_wire('reader', [(2, '/secret/app')]), store_wire())
        for ids in (['reader'], ['missing', 'reader', 'reader']):
            self.authorize(state, ids, '/secret/app/config', 1, expected=1)
            self.authorize(state, ids, '/secret/application', 1)
            self.authorize(state, ids, '/secret/app/config', 2)
        self.authorize(state, [], '/secret/app')
        self.authorize(state, ['missing'], '/secret/app')
        state = self.insert(policy_wire('operator', [(32, '/private')]), state)
        for cap in range(6):
            self.authorize(state, ['operator'], '/private/key', cap, expected=1)
            self.authorize(state, ['operator'], '/privately', cap)
        state, _ = self.get('reader', state, remove=True)
        self.authorize(state, ['reader'], '/secret/app')
        state = self.insert(policy_wire('reader', [(4, '/new')]), state)
        self.authorize(state, ['reader'], '/new/child', 2, expected=1)
        self.authorize(state, ['reader'], '/secret/app')

    def test_duplicate_precedes_capacity_and_preserves_existing_policy(self):
        packet = policy_wire('p', [(2, '/secret')])
        state = self.insert(packet, store_wire(capacity=len(packet)))
        self.insert(policy_wire('p', [(32, '/')]), state, expected=3)
        self.insert(policy_wire('new', [(32, '/')]), state, expected=6)
        self.assertEqual(self.get('p', state)[1], output_wire(packet))
        self.authorize(state, ['p'], '/else')
        self.authorize(state, ['p'], '/secret', 2)

    def test_remove_first_middle_last_compacts_and_erases_released_bytes(self):
        values = [('a', [(1, '/'), (2, '/a')]), ('b', [(32, '/secret')]),
                  ('c', [(4, '/x'), (8, '/x'), (16, '/x')]), ('z', [(63, '/last')])]
        state = store_wire(values)
        for i in ('b', 'a', 'z', 'c'):
            rules = next(r for name, r in values if name == i)
            state, answer = self.get(i, state, remove=True)
            self.assertEqual(answer, output_wire(policy_wire(i, rules)))
            values = [(name, r) for name, r in values if name != i]
            self.assertEqual(state, store_wire(values))
        self.get('missing', state, expected=4, remove=True)

    def test_short_output_is_atomic_and_exact_fit_succeeds(self):
        packet = policy_wire('a'*64, [(63, '/'+'z'*1023), (2, '/other')])
        state = self.insert(packet, store_wire())
        for remove in (False, True):
            for n in (0, 1, 15, 16, 23, len(packet)+15):
                self.get('a'*64, state, expected=6, output=b'\xa5'*n, remove=remove)
            n = len(packet)+16
            after, answer = self.get('a'*64, state, output=b'\xa5'*n, remove=remove)
            self.assertEqual(answer, output_wire(packet, n))
            self.assertEqual(after, store_wire() if remove else state)
            self.get('missing', state, expected=4, output=b'', remove=remove)

    def test_constructor_and_domain_errors_are_atomic(self):
        state = store_wire()
        self.insert(policy_wire('p', []), state, 2)
        self.insert(policy_wire('p', [(0, '/')]), state, 1)
        for identifier, code in ((b'', 1), (b'a'*65, 2), (b'Upper', 3), (b'-id', 4),
                                 (b'id_', 4), (b'i\x00d', 3), (b'\xff', 3)):
            self.insert(policy_wire(identifier, [(1, '/')]), state, 4096 | code)
            for remove in (False, True):
                self.get(identifier, state, 4096 | code, remove=remove)
        for path, code in ((b'', 5), (b'/' + b'a'*1024, 6), (b'relative', 7),
                           (b'/a/..', 8), (b'/a/', 8), (b'/x\xff', 9)):
            self.insert(policy_wire('p', [(2, path)]), state, 4096 | code)

    def test_packet_header_extent_and_invalid_suffix_are_rejected(self):
        state = store_wire()
        packet = policy_wire('p', [(32, '/'), (2, '/private')])
        bad = [packet[:i] for i in range(len(packet))]
        bad += [packet+b'\0', b'HBP2'+packet[4:],
                b'HBP1'+struct.pack('<I', 0)+packet[8:],
                b'HBP1'+struct.pack('<I', 3)+packet[8:],
                b'HBP1'+struct.pack('<I', 4097), b'HBP1'+struct.pack('<I', 0xffffffff),
                table_wire([('p', 32, '/'), ('q', 2, '/')])]
        bad += [policy_wire('p', [(32, '/'), (caps, '/')]) for caps in (64, 128, 255)]
        for value in bad:
            self.insert(value, state, 5)
        self.insert(policy_wire('p', [(32, '/'), (0, '/private')]), state, 1)
        self.insert(policy_wire('p', [(32, '/'), (1, '/bad/..')]), state, 4104)

    def test_full_state_validation_checks_order_counts_fields_and_unused_tail(self):
        state = store_wire([('a', [(32, '/')]), ('b', [(2, '/private')])], 128)
        bad = [state[:i] for i in range(len(state))] + [state+b'\0', b'HPS2'+state[4:]]
        bad += [state[:4]+struct.pack('<I', cap)+state[8:] for cap in (7, MAX_CAPACITY+1, 0xffffffff)]
        bad += [state[:8]+struct.pack('<I', used)+state[12:] for used in (0, 7, 129, 0xffffffff)]
        bad += [state[:12]+struct.pack('<I', count)+state[16:] for count in (0, 1, 3, 513, 0xffffffff)]
        bad += [state[:16]+b'HBP2'+state[20:], state[:-1]+b'\1',
                store_wire([('b', [(2, '/')]), ('a', [(2, '/')])], canonical=False),
                store_wire([('a', [(2, '/')]), ('b', [(2, '/')]), ('a', [(4, '/')])], canonical=False),
                store_wire([('a', [(2, '/')]), ('a', [(2, '/')])], canonical=False),
                store_wire([('a', [(0, '/')])]), store_wire([('a', [(64, '/')])]),
                store_wire([('a', [(2, '/bad/..')])]), store_wire([('Upper', [(2, '/')])])]
        for value in bad:
            self.insert(policy_wire('fresh', [(32, '/')]), value, 5)
            self.get('a', value, 5)
            self.get('a', value, 5, remove=True)
            self.authorize(value, ['a'], expected=4)

    def test_authorization_wire_errors_and_assignment_set_limits(self):
        state = store_wire([('p', [(32, '/')])])
        for path in ('', '/bad/..'):
            self.authorize(state, ['p'], path, expected=2)
        for cap in (6, 7, 128, 255):
            self.authorize(state, ['p'], '/', cap, expected=3)
        self.authorize(state, ['p']*256, expected=1)
        for ids in (['p']*257, ['p', 'Upper'], ['p', '']):
            self.authorize(state, ids, expected=5)
        for packet in (b'', b'HBA1', assignments_wire(['p'])+b'\0'):
            args = [state, packet, b'/', 1]
            result = self.native.call('policy_store_authorize', args)
            self.assertEqual(result['abi_status'], 0)
            self.assertEqual(result['result'], 5)
            self.assertEqual(result['arguments'], args)
        result = self.native.call('policy_store_authorize', [b'', b'', b'', 255])
        self.assertEqual(result['abi_status'], 0)
        self.assertEqual(result['result'], 4)

    def test_count_capacity_byte_capacity_and_reuse(self):
        state = store_wire([(f'p{i:03d}', [(2, '/')]) for i in range(512)], 65536)
        self.insert(policy_wire('new', [(1, '/')]), state, 6)
        self.insert(policy_wire('p000', [(1, '/')]), state, 3)
        state, _ = self.get('p255', state, remove=True)
        state = self.insert(policy_wire('new', [(1, '/')]), state)
        self.assertEqual(struct.unpack_from('<I', state, 12)[0], 512)
        rules = [(2, '/')]*4096
        packet = policy_wire('p', rules)
        state = store_wire([('p', rules)], 65536)
        self.insert(policy_wire('q', [(2, '/')]), state, 6)
        self.insert(policy_wire('p', [(2, '/')]), state, 3)
        state, answer = self.get('p', state, output=b'\xa5'*(len(packet)+16), remove=True)
        self.assertEqual(answer, output_wire(packet, len(answer)))
        state = self.insert(policy_wire('q', [(2, '/')]), state)
        self.assertEqual(unpack_store(state), [(b'q', [(2, b'/')])])
        for cap in (8, 9, 13):
            self.insert(policy_wire('p', [(2, '/')]), store_wire(capacity=cap), 6)
        state = self.insert(policy_wire('p', [(2, '/')]), store_wire(capacity=14))
        self.assertEqual(table_bytes(state), policy_wire('p', [(2, '/')]))

    def test_maximum_profile_retains_original_five_second_budget(self):
        values = maximal_policies()
        state = store_wire(values, MAX_CAPACITY)
        self.assertEqual(len(state), 1048576)
        self.assertEqual(struct.unpack_from('<III', state, 4), (MAX_CAPACITY, MAX_CAPACITY, 512))
        self.assertEqual(self.native.timeout, 5.0)
        self.authorize(state, [values[-1][0]], values[-1][1][0][1], expected=1)
        self.authorize(state, [i for i, _ in values[256:]], values[-1][1][0][1], expected=1)
        self.insert(policy_wire('q', [(2, '/')]), state, 6)
        self.insert(policy_wire(values[-1][0], [(32, '/')]), state, 3)
        state, answer = self.get(values[255][0], state, remove=True)
        self.assertEqual(answer, output_wire(policy_wire(*values[255])))
        state = self.insert(policy_wire(*values[255]), state)
        self.assertEqual(state, store_wire(values, MAX_CAPACITY))

    def test_live_queries_match_the_published_authorization_kernel(self):
        rng = random.Random(0xBA0B011C)
        paths = (b'/', b'/secret', b'/secret/app', b'/secret/application', b'/else', b'/A_1:2/a.b')
        for _ in range(128):
            values = [(f'policy{i}', [(rng.randrange(1, 64), rng.choice(paths))
                                      for _ in range(rng.randrange(1, 8))]) for i in range(rng.randrange(12))]
            state = store_wire(values)
            ids = assignments_wire([f'policy{rng.randrange(14)}' for _ in range(rng.randrange(15))])
            path, cap = rng.choice(paths), rng.randrange(6)
            actual = self.native.call('policy_store_authorize', [state, ids, path, cap])
            baseline = self.native.call('policy_authorize', [table_bytes(state), ids, path, cap])
            self.assertEqual(actual['abi_status'], 0)
            self.assertEqual(baseline['abi_status'], 0)
            self.assertEqual(actual['result'], baseline['result'])
        callers = {f['name'] for f in self.native.program.as_dict()['functions']
                   if f['name'].startswith('policy_store_') for b in f['blocks'] for op in b['ops']
                   if op['op'] == 'call' and op['attrs']['function'] == 'policy_authorize'}
        self.assertEqual(callers, {'policy_store_table_validate', 'policy_store_authorize'})

if __name__ == '__main__':
    unittest.main()
