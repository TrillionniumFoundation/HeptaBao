"""Seeded full-state comparisons with original RateLimiter and std u128/IpAddr.

Fixtures cover constructor admission, both 64-bit limbs, refill/denial updates,
backward observations, collection only on absent/full maps, partial retention,
canonical representation and output atomicity. There is no Python limiter.
"""
from collections import Counter
import random
import time
import unittest

from hia.tests.test_server_rate_limit import (
    SOURCE,SCALE,IDLE,U128,construction,new_request,allow_request,state,ipv4,
    ServerRateLimitRustOracle,NativeModule,
)

CORPUS_CASES={'constructor':1024,'u128_refill':2048,'collection':2048,'admission':1024}


class ServerRateLimitRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SOURCE,exports=('server_rate_limit_apply',))
        cls.addClassCleanup(cls.native.close)
        cls.rust=ServerRateLimitRustOracle()
        cls.addClassCleanup(cls.rust.close)
        cls.batch_durations=[]

    def differential(self,cases):
        counts=Counter()
        for start in range(0,len(cases),32):
            batch=cases[start:start+32];expected=self.rust.batch(batch)
            started=time.monotonic()
            actual=self.native.call_many([{'function':'server_rate_limit_apply','arguments':args} for args in batch])
            self.batch_durations.append(time.monotonic()-started)
            for index,(args,want,got) in enumerate(zip(batch,expected,actual),start):
                with self.subTest(case=index):
                    self.assertEqual(got['abi_status'],0)
                    self.assertEqual((got['result'],got['arguments']),want)
                    self.assertEqual(got['arguments'][0],args[0])
                    if got['result']:self.assertEqual(got['arguments'],list(args))
                    else:self.assertEqual(got['arguments'][6][16:],args[6][16:])
                    counts[got['result']]+=1
                    if got['result']==0:
                        counts['allowed' if int.from_bytes(got['arguments'][6][12:16],'little') else 'false']+=1
        return counts

    def test_seeded_original_constructor_domain_and_capacity(self):
        rng=random.Random(0xA7E1001);cases=[]
        for index in range(CORPUS_CASES['constructor']):
            rate=rng.choice((0,1,2,200,100000,100001,(1<<32)-1))
            burst=rng.choice((0,1,3,400,1000000,1000001,(1<<32)-1))
            maximum=rng.choice((0,63,64,65,128,4096,65536,65537,(1<<64)-1))
            physical=rng.choice((64,128,256));declared=rng.choice((0,63,physical,65537)) if index%5==0 else physical
            args=construction(1,1,physical,output_size=rng.choice((0,15,16,32)))
            args[0]=new_request(rate,burst,maximum,declared)
            cases.append(args)
        result=self.differential(cases)
        self.assertGreater(result[1],500)
        self.assertGreater(result[260],50)
        self.assertGreater(result[0],5)

    def test_seeded_full_u128_refill_and_last_updates(self):
        rng=random.Random(0xA7E1002);cases=[]
        wide=(0,1,SCALE-1,SCALE,IDLE-1,IDLE,(1<<32)-1,1<<32,(1<<64)-1,1<<64,
              (1<<64)+1,(1<<96)-1,1<<96,(1<<127)-1,1<<127,U128-1,U128)
        for index in range(CORPUS_CASES['u128_refill']):
            rate=rng.choice((1,2,200,99999,100000));burst=rng.choice((1,3,400,1000000))
            now=rng.choice(wide) if index%3 else rng.getrandbits(128)
            last=rng.choice(wide) if index%4 else rng.getrandbits(128)
            tokens=rng.choice((0,1,SCALE-1,SCALE,SCALE+1,burst*SCALE,(1<<64)-1,1<<127,U128))
            if index%11==0:
                now,last,tokens,rate=(1<<64),(1<<64)-1,SCALE-1,1
            if index%13==0:
                now,last,tokens,rate=1,0,U128,1
            if index%17==0:
                now,last,tokens,rate=(1<<127),0,0,2
            peer=ipv4(17) if index%2 else (6,(0x20010db8000000000000000000000011).to_bytes(16,'big'))
            records=[(ipv4(i),rng.choice(wide),rng.choice(wide)) for i in range(rng.randrange(17))]
            records.append((peer,tokens,last))
            args=[allow_request(peer,now),*state(records,rate=rate,burst=burst,max_entries=64),bytes([index%256])*rng.choice((16,24,32))]
            cases.append(args)
        result=self.differential(cases)
        self.assertEqual(result[0],CORPUS_CASES['u128_refill'])
        self.assertGreater(result['allowed'],1000)
        self.assertGreater(result['false'],50)

    def test_seeded_collection_and_overfull_typed_snapshots(self):
        rng=random.Random(0xA7E1003);cases=[]
        for index in range(CORPUS_CASES['collection']):
            count=rng.choice((0,1,63,64,65,70,96,128))
            now=rng.choice((0,IDLE-1,IDLE,IDLE+1,(1<<64)+IDLE,U128))
            stamps=(0,now,max(0,now-IDLE),max(0,now-IDLE+1),min(U128,now+1),U128)
            records=[(ipv4(i),rng.randrange(10*SCALE) if i%3 else rng.getrandbits(128),rng.choice(stamps)) for i in range(count)]
            peer=ipv4(rng.randrange(count)) if index%4==0 and count else (6,(0x20010db8000000000000000000000001+index).to_bytes(16,'big'))
            args=[allow_request(peer,now),*state(records,rate=rng.choice((1,2,100000)),burst=rng.choice((1,3,400)),max_entries=64,capacity=128),bytes([0xa5])*32]
            cases.append(args)
        result=self.differential(cases)
        self.assertEqual(result[0],CORPUS_CASES['collection'])
        self.assertGreater(result['allowed'],500)
        self.assertGreater(result['false'],100)

    def test_seeded_canonical_admission_mutations(self):
        rng=random.Random(0xA7E1004)
        base=[allow_request(ipv4(0),IDLE),*state([(ipv4(i),i*SCALE,IDLE) for i in range(64)],max_entries=64,capacity=128),bytes([0xa5])*32]
        cases=[]
        for index in range(CORPUS_CASES['admission']):
            args=list(base);field=rng.choice((0,1,2,6));data=bytearray(args[field])
            if index%5==0:data=data[:rng.randrange(len(data)+1)]
            elif index%5==1:data.extend(bytes([rng.randrange(256)]))
            else:
                at=rng.randrange(len(data));data[at]^=1<<rng.randrange(8)
            args[field]=bytes(data);cases.append(args)
        result=self.differential(cases)
        self.assertGreater(result[256],300)
        self.assertGreater(result[0],50)


if __name__=='__main__':unittest.main()
