"""Evidence controls for the direct-machine execution bridge, not business mocks."""
from pathlib import Path
import tempfile
import unittest
from hia.tools.native import NativeModule, NativeExecutionError

SOURCE='''hia-asm.v1 hepta.hia.program.v8 bridge_controls
fn write_first(input:readbuf,output:mutbuf) -> (u32) effects(read,write,trap) entry(entry)
block entry(input:readbuf,output:mutbuf)
 zero:usize = const() {"value":0}
 value:u8 = buffer.load(input,zero)
 _ = buffer.store(output,zero,value)
 result:u32 = int.cast(value) {"mode":"wrap"}
 ret(result)
end
fn forever(input:readbuf) -> (u32) effects() entry(entry)
block entry(input:readbuf)
 jump loop()
block loop()
 jump loop()
end
'''

class NativeBridgeTests(unittest.TestCase):
    def source(self):
        directory=tempfile.TemporaryDirectory(prefix='heptabao-native-control-')
        self.addCleanup(directory.cleanup)
        path=Path(directory.name)/'controls.hepta'
        path.write_text(SOURCE)
        return path

    def test_direct_machine_receipt_and_independent_vm_agree(self):
        with NativeModule(self.source(),exports=['write_first']) as native:
            before=bytearray(b'??')
            actual=native.call('write_first',[b'A',before])
            reference=native.reference('write_first',[b'A',before])
            self.assertEqual((actual['result'],actual['arguments']),(reference['result'],reference['arguments']))
            self.assertEqual(65,actual['result'])
            self.assertEqual(b'A?',actual['arguments'][1])
            self.assertEqual(b'??',before)
            self.assertEqual(0,actual['abi_status'])
            self.assertTrue(native.artifact.read_bytes().startswith(b'\x7fELF'))
            self.assertEqual(64,len(native.receipt['artifact_sha256']))
            self.assertEqual(['write_first'],list(native.signatures))
            with self.assertRaises(ValueError):native.call('forever',[b''])

    def test_independent_batch_snapshots_do_not_alias(self):
        with NativeModule(self.source(),exports=['write_first']) as native:
            calls=[{'function':'write_first','arguments':[bytes([n]),bytearray(2)]} for n in range(256)]
            out=native.call_many(calls)
            self.assertEqual(list(range(256)),[x['result'] for x in out])
            for n,result in enumerate(out):self.assertEqual(bytes([n,0]),result['arguments'][1])

    def test_native_bounds_trap_terminates_and_poisoned_child_is_not_retried(self):
        with NativeModule(self.source(),exports=['write_first']) as native:
            with self.assertRaises(NativeExecutionError) as failed:
                native.call('write_first',[b'',bytearray(1)])
            self.assertEqual('trapped',failed.exception.status)
            self.assertIsNotNone(native._process.poll())
            with self.assertRaises(NativeExecutionError):native.call('write_first',[b'A',bytearray(1)])

    def test_native_nontermination_hits_deadline_and_child_is_reaped(self):
        with NativeModule(self.source(),exports=['forever']) as native:
            with self.assertRaises(NativeExecutionError) as failed:
                native.call('forever',[b''],timeout=0.1)
            self.assertEqual('budget_exceeded',failed.exception.status)
            self.assertIsNotNone(native._process.poll())
            with self.assertRaises(NativeExecutionError):native.call('forever',[b''])

    def test_bad_argument_does_not_start_or_poison_a_valid_call(self):
        with NativeModule(self.source(),exports=['write_first'],maximum_bytes=8) as native:
            for args in ([b'A'],[b'A'*9,bytearray(1)],['A',bytearray(1)]):
                with self.assertRaises(ValueError):native.call('write_first',args)
            self.assertEqual(65,native.call('write_first',[b'A',bytearray(1)])['result'])

if __name__=='__main__':unittest.main()
