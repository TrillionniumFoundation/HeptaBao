"""Test-only observation of the HIA decoded arena; no JSON payload decoder.

Public HIA entry domain_json_decode(input:readbuf, output:mutbuf)->u32 takes
raw JSON UTF-8 bytes. It admits at most 524288 bytes, 8192 value nodes and value
depth 32 (root depth zero). It parses in private HIA buffers and publishes only
on success. The return is the exact used arena length, at least 120. Output tail
is untouched. Every normal error leaves all output bytes untouched.

Error values: ffffffff syntax/Unicode, fffffffe node/depth profile, fffffffd
internal scratch/profile refusal, fffffffc decoded duplicate key, fffffffb
input byte profile, fffffffa output too small. The original JsonError collapses
all grammar/duplicate failures; the new reasons are diagnostic ABI detail.

Arena header <8Q>: HIADATA1 magic, node count, pool base, pool end, used length,
input length, version1, zero. Pool base=64+56*count. Every <7Q> node is kind,
parent, next sibling, start, length, key start, key length. Kinds 0 null,1 false,
2 true,3 integer lexeme,4 decoded string,5 array,6 object,7 fraction/exponent
lexeme. Container start/length are first child index (u64::MAX if empty) and
child count; scalar start/length reference the original input for literals and
numbers, and the arena UTF-8 pool for strings. Object-child keys reference the
pool. Thus the input must stay available for numeric/literal ranges. Nodes and
sibling chains retain source order; object ordering in comparison is normalized
only by this test observer. No numeric conversion is part of the HIA decoder.

Original 16/32 MiB profiles, higher budgets, LastWins, serde deserialization,
HA response helpers, requires_lossless_format, Rust Number conversion, foreign
Value materialization/Drop and server wiring are outside this selected surface.
"""
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[2]
SOURCES = (ROOT/'hia/src/domain_json_parser.hepta', ROOT/'hia/src/domain_json.hepta')
MAGIC = int.from_bytes(b'HIADATA1', 'little')
NONE = (1<<64)-1
MAX_INPUT = 524288
MAX_NODES = 8192
MAX_DEPTH = 32
MAX_ARENA = 983104
INVALID = 0xFFFFFFFF
BUDGET = 0xFFFFFFFE
INTERNAL = 0xFFFFFFFD
DUPLICATE = 0xFFFFFFFC
INPUT_LARGE = 0xFFFFFFFB
OUTPUT_SMALL = 0xFFFFFFFA
ERRORS = {INVALID, BUDGET, INTERNAL, DUPLICATE, INPUT_LARGE, OUTPUT_SMALL}


def capacity_for(wire):
    bound = min(MAX_NODES, (len(wire)+1)//2+1)
    return min(MAX_ARENA, max(128, 64+56*bound+len(wire)))+17


def initial_output(capacity):
    return bytes([0xA5])*capacity


def observe_arena(arena, wire):
    """Validate and observe already-decoded HIA data, preserving number tokens."""
    if type(arena) is not bytes or len(arena) < 64 or type(wire) is not bytes:
        raise ValueError('arena/wire byte contract')
    magic, count, base, end, used, input_size, version, reserved = struct.unpack_from('<8Q', arena)
    if (magic != MAGIC or not 1 <= count <= MAX_NODES or base != 64+56*count
            or not base <= end == used == len(arena) or input_size != len(wire)
            or version != 1 or reserved):
        raise ValueError('arena header contract')
    rows = [struct.unpack_from('<7Q', arena, 64+56*i) for i in range(count)]
    visited = set()
    pool_ranges = []

    def pool(start, length):
        if start < base or start > end or length > end-start:
            raise ValueError('arena pool range')
        value = arena[start:start+length]
        value.decode('utf-8')
        pool_ranges.append((start, start+length))
        return value

    def visit(index, parent, depth):
        if index in visited or not 0 <= index < count or depth > MAX_DEPTH:
            raise ValueError('arena hierarchy extent')
        visited.add(index)
        kind, actual_parent, sibling, start, length, key, key_size = rows[index]
        if actual_parent != parent or kind > 7:
            raise ValueError('arena kind/parent')
        if sibling != NONE and not index < sibling < count:
            raise ValueError('arena sibling order')
        if parent == NONE:
            if index != 0 or sibling != NONE or key or key_size:
                raise ValueError('arena root')
            name = None
        elif rows[parent][0] == 6:
            name = pool(key, key_size)
        else:
            if key or key_size:
                raise ValueError('nonobject key')
            name = None
        if kind in (5,6):
            if length > count-1 or (length == 0) != (start == NONE):
                raise ValueError('arena container size')
            children = []
            child = start
            for _ in range(length):
                if not index < child < count:
                    raise ValueError('arena child range')
                child_name, value = visit(child, index, depth+1)
                children.append((child_name, value))
                child = rows[child][2]
            if child != NONE:
                raise ValueError('arena chain length')
            if kind == 6:
                keys = [item[0] for item in children]
                if len(set(keys)) != len(keys):
                    raise ValueError('decoded duplicate object key')
                value = (6, tuple(sorted(children)))
            else:
                value = (5, tuple(value for _,value in children))
        elif kind == 4:
            value = (4, pool(start,length))
        else:
            if start > len(wire) or not 1 <= length <= len(wire)-start:
                raise ValueError('arena original-input range')
            lexeme = wire[start:start+length]
            if kind <= 2:
                if lexeme != (b'null',b'false',b'true')[kind]:
                    raise ValueError('arena literal token')
                value = (kind,)
            else:
                lexeme.decode('ascii')
                if any(c in b'.eE' for c in lexeme) != (kind == 7):
                    raise ValueError('arena number lexical kind')
                value = (3, lexeme)
        return name, value

    _, result = visit(0,NONE,0)
    if len(visited) != count:
        raise ValueError('arena orphan node')
    cursor = base
    for start, stop in sorted(pool_ranges):
        if start != cursor:
            raise ValueError('arena pool hole or reused range')
        cursor = stop
    if cursor != end:
        raise ValueError('arena unowned pool bytes')
    return result


def encode_observation(value):
    """Independent binary test transport, not JSON serialization."""
    tag = value[0]
    head = bytes([tag])
    if tag <= 2:
        return head
    if tag in (3,4):
        return head+struct.pack('<I',len(value[1]))+value[1]
    if tag == 5:
        return head+struct.pack('<I',len(value[1]))+b''.join(map(encode_observation,value[1]))
    if tag == 6:
        return head+struct.pack('<I',len(value[1]))+b''.join(struct.pack('<I',len(key))+key+encode_observation(child)
                                                        for key,child in value[1])
    raise ValueError('observation tag')
