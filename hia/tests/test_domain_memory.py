"""Native memory effects and complete unsigned Tick arithmetic contracts."""
from pathlib import Path
import random
import unittest
from hia.tools.native import NativeModule

SRC=Path(__file__).resolve().parents[1]/'src/domain.hepta'
MAX=(1<<64)-1

class DomainMemoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SRC,exports=['tick_checked_add','secret_zeroize','secret_equal'])
        cls.addClassCleanup(cls.native.close)

    def test_checked_tick_add_full_unsigned_boundaries_and_atomic_errors(self):
        edges=[0,1,2,7,1<<31,(1<<32)-1,1<<32,(1<<63)-1,1<<63,MAX-1,MAX]
        rng=random.Random(0xBA0ADD)
        pairs=[(a,b) for a in edges for b in edges]+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(2048)]
        for now,delta in pairs:
            initial=b'\xa5'*8
            out=self.native.call('tick_checked_add',[now,delta,bytearray(initial)])
            self.assertEqual(0,out['abi_status'])
            total=now+delta
            self.assertEqual(12 if total>MAX else 0,out['result'])
            self.assertEqual(initial if total>MAX else total.to_bytes(8,'little'),out['arguments'][2])
        for n in (0,1,7,9,16):
            before=b'X'*n
            out=self.native.call('tick_checked_add',[0,0,bytearray(before)])
            self.assertEqual(256,out['result']);self.assertEqual(before,out['arguments'][2])

    def test_zeroize_clears_exact_view_including_maximum_secret(self):
        for n in (0,1,7,8,15,16,31,32,1024,1048576):
            original=bytearray([0xa7])*n
            out=self.native.call('secret_zeroize',[original])
            self.assertEqual(0,out['abi_status']);self.assertEqual(0,out['result'])
            self.assertEqual(bytes(n),out['arguments'][0])
            self.assertEqual(bytearray([0xa7])*n,original,'test bridge owns its snapshot; no host alias mutation')

    def test_equality_observes_every_byte_and_never_mutates_inputs(self):
        for length in (0,1,2,8,31,256,2048):
            left=bytes((i*71)&255 for i in range(length))
            cases=[left,left+b'x',left[:-1]]
            for index in {0,length//2,max(0,length-1)}:
                if length:
                    value=bytearray(left);value[index]^=1;cases.append(bytes(value))
            for right in cases:
                out=self.native.call('secret_equal',[left,right])
                self.assertEqual(int(left==right),out['result']);self.assertEqual(0,out['abi_status'])
                self.assertEqual([left,right],out['arguments'])

    def test_vm_and_machine_agree_on_memory_effects(self):
        for name,args in [('tick_checked_add',[MAX-5,5,bytearray(8)]),('tick_checked_add',[MAX,1,bytearray(b'X'*8)]),
                          ('secret_zeroize',[bytearray(b'synthetic-secret')]),('secret_equal',[b'abc',b'abx'])]:
            native=self.native.call(name,args);reference=self.native.reference(name,args)
            self.assertEqual((native['result'],native['arguments']),(reference['result'],reference['arguments']))

if __name__=='__main__':unittest.main()
