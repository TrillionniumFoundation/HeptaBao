"""Complete bounded primary RateLimiter::new/allow_at state in native HIA.

Source is http.rs TOKEN_SCALE/RATE_BUCKET_IDLE_NANOS, RateBucket and RateLimiter.
The original constructor domain is retained: rate 1..100000, burst 1..1000000,
max_entries 64..65536, including the real defaults 200/400/4096. Four mutable
pages cover all 65,536 entries without increasing the bridge's 1 MiB per-buffer
bound. All limiter state transitions below execute in HIA; Python only encodes
fixtures and compares full observations with the unchanged original Rust.

Entry server_rate_limit_apply(request,header,page0,page1,page2,page3,output).
Request64 HBRQ0001: op byte8 (1 new,2 allow_at), IP family byte9, zero u16 at10,
rate u32 at12, burst u32 at16, physical capacity u32 at20, max_entries u64 at24,
16 network-order peer bytes at32, complete little-endian u128 now at48. New
requires absent peer/time fields; allow requires zero construction fields.
V4 uses its four octets followed by twelve zeros; V6 retains all sixteen bytes.
V4 and IPv4-mapped V6 remain distinct IpAddr variants, in Rust's V4-before-V6
and network-byte ordering. No text normalization changes a peer's identity.

Header64 HBRL0001: capacity/max_entries/count u32 at8/12/16, zero u32 at20,
actual u128 rate at24 and scaled burst_tokens at40, zero u64 at56. Page i is
exactly min(max(capacity-i*16384,0),16384)*64 bytes. Capacity is 64..65536 and
at least max_entries. Each packed sorted slot64 has family byte0, zero bytes
1..7, network-order address bytes8..23, complete u128 tokens at24, complete
u128 last_nanos at40, zero bytes56..63. All unused slots are zero. Admission
checks every page, all rows and the full unused tail before allow_at.

The header is a constructor-valid policy; bucket fields retain their full u128
typed range. count may exceed max_entries within physical capacity, so the
original retain-then-still-full false result and its partial mutation can be
represented and tested. This is an explicit typed state projection; the
original in-memory limiter has no persistence API. started: Instant is excluded
because allow_at never reads it, and no Instant sample is fabricated in HIA.

Result status0 writes exactly <8sII> HBRR0001, operation, original allow bool
(new uses false). Output tail remains unchanged. A false allow may update
tokens/last or compact the map exactly as Rust; false is not an atomic failure.
Original invalid constructor parameters give status1. New-wire/state errors
give256 and capacity/output errors260; all errors preserve every mutable byte.
Request admission precedes operation; new validates original parameters before
capacity/output, while allow validates the complete state before output size.

Refill implements full u128 saturating subtraction, multiplication and addition
using paired u64/32-bit limbs before the original burst clamp and token debit.
Backward now still replaces last_nanos; insufficient-token denial still commits
refill/last. Idle collection occurs only for an absent peer at/over max_entries,
uses the strict original elapsed<60s retain condition, and preserves real state
changes when the collected map is still full. Cross-page insertion and stable
compaction use checked distinct-owner copy and same-owner move operations.

No Instant/elapsed sampling, Mutex synchronization, listener, HTTP response or
production network integration is claimed. Native calls keep the five-second
bound; complete test-module qualification remains within 180 seconds.
"""
from hashlib import sha256
import ipaddress
import struct
import time
import unittest

from hia.tools.native import NativeModule
from hia.tests.server_rate_limit_rust_oracle import ROOT,ServerRateLimitRustOracle

SOURCE=ROOT/'hia/src/server_rate_limit.hepta'
SCALE=1000000000
IDLE=60*SCALE
U128=(1<<128)-1
PAGE=1048576


def ip(peer):
    if isinstance(peer,tuple):return peer
    value=ipaddress.ip_address(peer)
    return value.version,value.packed+(bytes(12) if value.version==4 else b'')


def page_lengths(capacity):
    return [min(max(capacity-i*16384,0),16384)*64 for i in range(4)]


def new_request(rate=200,burst=400,max_entries=4096,capacity=None):
    capacity=max_entries if capacity is None else capacity
    q=bytearray(64);q[:8]=b'HBRQ0001';q[8]=1
    struct.pack_into('<IIIQ',q,12,rate,burst,capacity,max_entries)
    return bytes(q)


def allow_request(peer='192.0.2.1',now=0):
    family,address=ip(peer)
    q=bytearray(64);q[:8]=b'HBRQ0001';q[8]=2;q[9]=family;q[32:48]=address
    q[48:64]=now.to_bytes(16,'little')
    return bytes(q)


def state(records=(),*,rate=200,burst=400,max_entries=4096,capacity=None,sort=True):
    capacity=max_entries if capacity is None else capacity
    records=[(ip(peer),tokens,last) for peer,tokens,last in records]
    if sort:records.sort(key=lambda row:row[0])
    h=bytearray(64);h[:8]=b'HBRL0001';struct.pack_into('<III',h,8,capacity,max_entries,len(records))
    h[24:40]=rate.to_bytes(16,'little');h[40:56]=(burst*SCALE).to_bytes(16,'little')
    raw=b''.join(bytes([family])+bytes(7)+address+tokens.to_bytes(16,'little')+
                 last.to_bytes(16,'little')+bytes(8) for (family,address),tokens,last in records)
    raw+=bytes(capacity*64-len(raw))
    pages=[raw[i*PAGE:i*PAGE+n] for i,n in enumerate(page_lengths(capacity))]
    return [bytes(h),*pages]


def construction(rate=200,burst=400,max_entries=4096,capacity=None,output_size=32):
    capacity=max_entries if capacity is None else capacity
    return [new_request(rate,burst,max_entries,capacity),bytes([0xa5])*64,
            *(bytes([0xa5])*n for n in page_lengths(capacity)),bytes([0xa5])*output_size]


def observation(args):
    count=struct.unpack_from('<I',args[1],16)[0]
    rows=[]
    for i in range(count):
        at=i*64;row=args[2+at//PAGE][at%PAGE:at%PAGE+64]
        rows.append((row[0],row[8:24],int.from_bytes(row[24:40],'little'),int.from_bytes(row[40:56],'little')))
    return rows


def ipv4(index):
    return (4,(0x7f000000+index).to_bytes(4,'big')+bytes(12))


class ServerRateLimitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SOURCE,exports=('server_rate_limit_apply',))
        cls.addClassCleanup(cls.native.close)
        cls.rust=ServerRateLimitRustOracle()
        cls.addClassCleanup(cls.rust.close)
        cls.native_durations=[]

    def invoke(self,args,*,status=0,allowed=None):
        before=[bytes(v) for v in args]
        wanted=self.rust.batch([before])[0]
        started=time.monotonic();got=self.native.call('server_rate_limit_apply',args)
        self.native_durations.append(time.monotonic()-started)
        self.assertEqual(got['abi_status'],0)
        self.assertEqual((got['result'],got['arguments']),wanted)
        self.assertEqual(got['result'],status)
        self.assertEqual([bytes(v) for v in args],before)
        self.assertEqual(got['arguments'][0],before[0])
        if status:self.assertEqual(got['arguments'],before)
        else:
            self.assertEqual(got['arguments'][6][16:],before[6][16:])
            if allowed is not None:
                self.assertEqual(got['arguments'][6][:16],struct.pack('<8sII',b'HBRR0001',args[0][8],int(allowed)))
        return got['arguments']

    def step(self,previous,peer='192.0.2.1',now=0,*,allowed=None):
        return self.invoke([allow_request(peer,now),*previous[1:6],bytes([0xa5])*32],allowed=allowed)

    def test_original_constructor_defaults_and_complete_domain(self):
        self.assertEqual(self.rust.defaults(),(200,400,4096))
        self.assertTrue(self.rust.identity['real_std_btreemap_ipaddr_u128'])
        self.assertFalse(self.rust.identity['original_business_methods_modified'])
        self.assertFalse(self.rust.identity['instant_sampling_included'])
        for rate,burst,maximum in ((1,1,64),(100000,1000000,64),(200,400,4096),(1,1,65536)):
            after=self.invoke(construction(rate,burst,maximum),allowed=False)
            self.assertEqual(after[1:6],state(rate=rate,burst=burst,max_entries=maximum))

    def test_original_constructor_errors_and_capacity_atomicity(self):
        for rate,burst,maximum in ((0,1,64),(100001,1,64),(1,0,64),(1,1000001,64),(1,1,63),(1,1,65537),(1,1,(1<<64)-1)):
            args=construction(1,1,64);args[0]=new_request(rate,burst,maximum,64)
            self.invoke(args,status=1)
        for capacity in (0,63,64,65537):
            args=construction(1,1,64);args[0]=new_request(1,1,128,capacity)
            self.invoke(args,status=260)
        for output_size in (0,15):self.invoke(construction(1,1,64,output_size=output_size),status=260)
        args=construction(0,1,64,output_size=0)
        self.invoke(args,status=1)

    def test_burst_refill_and_denial_state_matches_original_example(self):
        previous=self.invoke(construction(2,3,64),allowed=False)
        for allowed in (True,True,True,False):previous=self.step(previous,allowed=allowed)
        previous=self.step(previous,now=SCALE//4,allowed=False)
        self.assertEqual(observation(previous)[0][2:],(SCALE//2,SCALE//4))
        previous=self.step(previous,now=SCALE//2,allowed=True)
        self.assertEqual(observation(previous)[0][2:],(0,SCALE//2))

    def test_backwards_clock_replaces_last_even_on_denial(self):
        args=[allow_request(now=1),*state([('192.0.2.1',SCALE-1,U128)],rate=1,burst=1,max_entries=64),bytes([0xa5])*32]
        after=self.invoke(args,allowed=False)
        self.assertEqual(observation(after)[0][2:],(SCALE-1,1))
        after=self.step(after,now=2,allowed=True)
        self.assertEqual(observation(after)[0][2:],(0,2))

    def test_full_u128_saturation_and_limb_carries(self):
        cases=[(U128,0,1,1),(0,0,1<<127,2),(0,0,U128,100000),
               (SCALE-1,(1<<64)-1,1<<64,1),(SCALE-1,U128,0,1),
               (U128-1,0,2,1),(U128,1,U128,100000),
               (0,(1<<96)-1,(1<<96)+SCALE,1)]
        for tokens,last,now,rate in cases:
            with self.subTest(tokens=tokens,last=last,now=now,rate=rate):
                args=[allow_request(now=now),*state([('192.0.2.1',tokens,last)],rate=rate,burst=1000000,max_entries=64),bytes([0xa5])*32]
                after=self.invoke(args)
                row=observation(after)[0]
                self.assertEqual(row[3],now)
                self.assertLessEqual(row[2],1000000*SCALE)

    def test_real_ipaddr_sorting_and_v4_mapped_v6_identity(self):
        peers=('::','::ffff:192.0.2.1','192.0.2.1','255.255.255.255','0.0.0.0','2001:db8::1','ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
        previous=self.invoke(construction(1,2,64))
        for peer in peers:previous=self.step(previous,peer,1,allowed=True)
        self.assertEqual(len(observation(previous)),len(peers))
        self.assertEqual([(r[0],r[1]) for r in observation(previous)],sorted(map(ip,peers)))
        previous=self.step(previous,'192.0.2.1',1,allowed=True)
        mapped={tuple(r[:2]):r[2:] for r in observation(previous)}
        self.assertEqual(mapped[ip('192.0.2.1')],(0,1))
        self.assertEqual(mapped[ip('::ffff:192.0.2.1')],(SCALE,1))

    def test_idle_collection_only_absent_at_full_and_exact_threshold(self):
        full=state([(ipv4(i),SCALE,0) for i in range(64)],rate=1,burst=1,max_entries=64)
        before=[allow_request(ipv4(99),IDLE-1),*full,bytes([0xa5])*32]
        denied=self.invoke(before,allowed=False)
        self.assertEqual(denied[1:6],full)
        existing=self.invoke([allow_request(ipv4(0),IDLE),*full,bytes([0xa5])*32],allowed=True)
        self.assertEqual(len(observation(existing)),64)
        removed=self.invoke([allow_request(ipv4(99),IDLE),*full,bytes([0xa5])*32],allowed=True)
        self.assertEqual(len(observation(removed)),1)
        not_full=state([(ipv4(i),SCALE,0) for i in range(63)],rate=1,burst=1,max_entries=64)
        retained=self.invoke([allow_request(ipv4(99),IDLE*100),*not_full,bytes([0xa5])*32],allowed=True)
        self.assertEqual(len(observation(retained)),64)

    def test_partial_collection_still_full_commits_real_mutation(self):
        records=[(ipv4(i),i+1,0 if i in (1,65) else IDLE) for i in range(70)]
        full=state(records,rate=1,burst=1,max_entries=64,capacity=128)
        after=self.invoke([allow_request(ipv4(999),IDLE),*full,bytes([0xa5])*32],allowed=False)
        self.assertEqual(len(observation(after)),68)
        self.assertNotEqual(after[1:6],full)
        self.assertEqual([r[2] for r in observation(after)],[i+1 for i in range(70) if i not in (1,65)])

    def test_default_4096_complete_table_insertion_and_existing_update(self):
        full=state([(ipv4(i+1),i,0) for i in range(4095)])
        after=self.invoke([allow_request(ipv4(0),1),*full,bytes([0xa5])*32],allowed=True)
        self.assertEqual(len(observation(after)),4096)
        self.assertEqual(after[3:6],[b'',b'',b''])
        self.step(after,ipv4(4095),IDLE,allowed=True)

    def test_full_65536_constructor_and_insertion_across_every_page(self):
        full=state([(ipv4(i+1),i,(1<<64)+i) for i in range(65535)],rate=1,burst=1,max_entries=65536)
        after=self.invoke([allow_request(ipv4(0),1),*full,bytes([0xa5])*32],allowed=True)
        rows=observation(after)
        self.assertEqual(len(rows),65536)
        for index in (16383,16384,32767,32768,49151,49152,65535):
            row=rows[index]
            self.assertEqual((row[0],row[1]),ipv4(index))
            self.assertEqual(row[2:],(index-1,(1<<64)+index-1))

    def test_full_table_stable_gc_across_pages_and_still_full_denial(self):
        records=[(ipv4(i),U128-i,0 if i in (0,16384) else IDLE) for i in range(65536)]
        full=state(records,rate=1,burst=1,max_entries=4096,capacity=65536)
        after=self.invoke([allow_request('2001:db8::1',IDLE),*full,bytes([0xa5])*32],allowed=False)
        rows=observation(after)
        self.assertEqual(len(rows),65534)
        self.assertEqual(rows[-1][2],U128-65535)
        self.assertEqual(after[5][-128:],bytes(128))
        self.assertEqual([r[1] for r in rows],[(ipv4(i))[1] for i in range(65536) if i not in (0,16384)])

    def test_full_tail_and_cross_page_sorted_admission_before_mutation(self):
        full=state([(ipv4(i),SCALE,0) for i in range(16385)],rate=1,burst=1,max_entries=65536)
        malformed=list(full);page=bytearray(malformed[4]);page[-1]=1;malformed[4]=bytes(page)
        self.invoke([allow_request(ipv4(0),0),*malformed,bytes([0xa5])*32],status=256)
        malformed=list(full);page=bytearray(malformed[2]);page[8:24]=ipv4(16383)[1];malformed[2]=bytes(page)
        self.invoke([allow_request(ipv4(0),0),*malformed,bytes([0xa5])*32],status=256)
        small=state([(ipv4(0),SCALE,0)],rate=1,burst=1,max_entries=64)
        for output_size in (0,15):self.invoke([allow_request(ipv4(0),0),*small,bytes(output_size)],status=260)

    def test_wire_reserved_policy_peer_and_output_admission(self):
        base=[allow_request(),*state(max_entries=64),bytes([0xa5])*32]
        for field,at in ((0,10),(0,12),(1,20),(1,56),(2,64)):
            args=list(base);part=bytearray(args[field]);part[at]=1;args[field]=bytes(part)
            self.invoke(args,status=256)
        for family in (0,1,5,255):
            args=list(base);q=bytearray(args[0]);q[9]=family;args[0]=bytes(q);self.invoke(args,status=256)
        args=list(base);q=bytearray(args[0]);q[36]=1;args[0]=bytes(q);self.invoke(args,status=256)
        args=list(base);h=bytearray(args[1]);h[32]=1;args[1]=bytes(h);self.invoke(args,status=256)

    def test_core_vm_full_output_and_state_and_resource_accounting(self):
        cases=[construction(2,3,64),
            [allow_request(),*state(max_entries=64),bytes([0xa5])*32],
            [allow_request(now=1),*state([('192.0.2.1',SCALE-1,U128)],rate=1,burst=1,max_entries=64),bytes([0xa5])*32],
            [allow_request(ipv4(99),IDLE),*state([(ipv4(i),i,0 if i<2 else IDLE) for i in range(70)],max_entries=64,capacity=128),bytes([0xa5])*32]]
        for args in cases:
            reference=self.native.reference('server_rate_limit_apply',args,max_steps=1000000)
            actual=self.native.call('server_rate_limit_apply',args)
            self.assertEqual((reference['result'],reference['arguments']),(actual['result'],actual['arguments']))
            resources=reference['observation']['resources']
            self.assertEqual((resources['allocations'],resources['frees'],resources['live_owners'],resources['live_local_loans']),(0,0,0,0))


if __name__=='__main__':unittest.main()
