"""Reproduce the pinned independent-ELF owned-buffer delivery boundary.

This is a capability probe, not a policy application or substitute runtime.
Its complete evidence directory records a real admitted compiler, successful
borrowed ELF execution, valid Core/native owned-buffer reference observations,
and the actual compiler refusals or successes. Existing project/upstream files
are read only. No foreign allocator implementation is supplied by this probe.
"""
from pathlib import Path
from hashlib import sha256
import argparse,json,os,subprocess,sys

BORROWED = '''hia-asm.v1 hepta.hia.program.v8 selfhost_exec
fn command(input:readbuf,output:mutbuf,work:mutbuf) -> (u32) effects(read,write,trap) entry(entry)
block entry(input:readbuf,output:mutbuf,work:mutbuf)
  zero:usize = const() {"value":0}
  value:u8 = buffer.load(input,zero)
  _ = buffer.store(output,zero,value)
  result:u32 = const() {"value":1}
  ret(result)
end
'''
OWNED = '''hia-asm.v1 hepta.hia.program.v8 selfhost_exec
fn command(input:readbuf,output:mutbuf,work:mutbuf) -> (u32) effects(alloc,read,write,trap) entry(entry)
block entry(input:readbuf,output:mutbuf,work:mutbuf)
  zero:usize = const() {"value":0}
  size:usize = const() {"value":8}
  owner:buffer = buffer.new(size)
  loan:mutbuf = borrow.mut(owner)
  value:u8 = buffer.load(input,zero)
  _ = buffer.store(loan,zero,value)
  copied:u8 = buffer.load(loan,zero)
  _ = buffer.store(output,zero,copied)
  clear:u8 = const() {"value":0}
  _ = buffer.fill(loan,clear)
  _ = loan.end(loan)
  _ = owner.drop(owner)
  result:u32 = const() {"value":1}
  ret(result)
end
'''
POLICY_LINK = '''hia-asm.v1 hepta.hia.program.v8 policy_cli_compile_probe
fn command(input:readbuf,output:mutbuf,work:mutbuf) -> (u32) effects(alloc,read,write,trap) entry(entry)
block entry(input:readbuf,output:mutbuf,work:mutbuf)
  result:u32 = call(input,input,input,output) {"function":"server_policy_evaluation_apply"}
  ret(result)
end
'''

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repository',required=True,type=Path)
    p.add_argument('--toolchain',required=True,type=Path)
    p.add_argument('--compiler',required=True,type=Path)
    p.add_argument('--cold-report',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    args=p.parse_args()
    root=args.repository.resolve();sys.path.insert(0,str(root))
    from hia.tools.toolchain import load_toolchain,verify_toolchain,HEPTA_COMMIT
    from hia.tools.native import NativeModule,_load_sources
    tc=load_toolchain(args.toolchain)
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    from hepta.hia_program import verify_program
    from tools.build_hia_json_preflight import admit_cold_build,current_sources
    from tools.qualify_hia_selfhost import compile_stage,invoke,CAPACITY
    from tools.qualify_hia_selfhost_cli import inspect_executable
    compiler=args.compiler.resolve();cold=args.cold_report.resolve()
    compiler_bytes=compiler.read_bytes();cold_bytes=cold.read_bytes()
    manifest=admit_cold_build(compiler_bytes,cold_bytes)
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report={'schema':'heptabao.policy-cli-allocation-capability.v1','toolchain_commit':HEPTA_COMMIT,
            'compiler_sha256':sha256(compiler_bytes).hexdigest(),'cold_report_sha256':sha256(cold_bytes).hexdigest(),
            'cold_admission_passed':True,'runtime_deadline_seconds':5,'new_foreign_allocator':False,
            'probe_is_policy_application':False}
    originals={tc/'tools/generate_hia_selfhost.py':sha256((tc/'tools/generate_hia_selfhost.py').read_bytes()).hexdigest(),
               tc/'tools/hia_selfhost_owned_elf.py':sha256((tc/'tools/hia_selfhost_owned_elf.py').read_bytes()).hexdigest()}
    for name,source in [('borrowed',BORROWED),('owned',OWNED)]:
        (out/(name+'.hepta')).write_text(source)
        checked=assemble_program(source)
        report[name]={'source_sha256':sha256(source.encode()).hexdigest(),'core_sha256':checked.sha256}
    # The same owned source is valid in Core and the established shared-module
    # bridge. These references do not assert an independent-ELF implementation.
    from unittest.mock import patch
    from hepta.hia_program_runtime import _Machine,_underlying
    original_drop=_Machine.drop
    observations=[]
    with NativeModule((out/'owned.hepta',),toolchain=tc,exports=('command',)) as native:
        for value in (0,73,255):
            captured=[]
            def observe_drop(machine,owner):
                captured.append(bytes(_underlying(owner).data));return original_drop(machine,owner)
            arguments=[bytes([value]),bytes([165]),bytes(8)]
            actual=native.call('command',arguments)
            with patch.object(_Machine,'drop',observe_drop):reference=native.reference('command',arguments)
            assert actual['result']==reference['result']==1
            assert actual['arguments']==reference['arguments']==[bytes([value]),bytes([value]),bytes(8)]
            assert captured==[bytes(8)]
            observations.append({'input':value,'returned':1,'output':value,'drop_bytes_hex':[x.hex() for x in captured],
                                 'resources':reference['observation']['resources']})
    report['owned']['core_and_existing_shared_native']=observations
    baseline,receipt=compile_stage(out,'borrowed-elf',compiler,render_assembly(assemble_program(BORROWED)).encode(),output_extension='.elf')
    baseline.chmod(0o500);raw=baseline.read_bytes();report['borrowed']['elf']=inspect_executable(raw)
    report['borrowed']['native_compile_receipt']=receipt
    executions=[]
    for value in (0,73,255):
        completed=subprocess.run([str(baseline)],input=bytes([value]),capture_output=True,env={'PATH':''},timeout=5)
        assert (completed.returncode,completed.stdout,completed.stderr)==(0,bytes([value]),b'')
        executions.append({'input':value,'returncode':completed.returncode,'stdout_hex':completed.stdout.hex(),'stderr_hex':completed.stderr.hex()})
    report['borrowed']['independent_elf_executions']=executions
    owned_assembly=render_assembly(assemble_program(OWNED)).encode()
    result,output=invoke(out,'owned-exec-attempt',compiler,owned_assembly,output_initial=bytes([165])*CAPACITY)
    report['owned']['independent_exec_compile_receipt']=result
    report['owned']['compiler_output_unchanged']=output==bytes([165])*CAPACITY
    report['owned']['independent_exec_supported']=bool(result.get('status')=='returned' and result.get('abi_status')==0 and 0<result.get('core_u32',0)<CAPACITY)
    if report['owned']['independent_exec_supported']:
        raw=output[:result['core_u32']];report['owned']['elf']=inspect_executable(raw)
        path=out/'owned.elf';path.write_bytes(raw);path.chmod(0o500)
        completed=subprocess.run([str(path)],input=b'I',capture_output=True,env={'PATH':''},timeout=5)
        assert (completed.returncode,completed.stdout,completed.stderr)==(0,b'I',b'')
        report['owned']['exec_returncode']=completed.returncode
    else:
        assert result.get('status')=='returned' and result.get('abi_status')==0 and result.get('core_u32')==0xffffffff
        assert result.get('workspace_header',{}).get('40')==64
        assert report['owned']['compiler_output_unchanged']
        try:compile_stage(out,'owned-publication-check',compiler,owned_assembly,output_extension='.elf')
        except AssertionError:report['owned']['compile_stage_publication_refused']=True
        else:raise AssertionError('Compiler publication gate accepted an owned executable refusal')
        assert not (out/'owned-publication-check.elf').exists()
    # Native compilation can emit the original allocator-bound object format;
    # an ET_REL object is not an independently executable policy application.
    object_source=owned_assembly.replace(b'v8 selfhost_exec\n',b'v8 selfhost_elf\n',1)
    obj,object_receipt=compile_stage(out,'owned-object-control',compiler,object_source,output_extension='.o')
    report['owned']['allocator_object_compile_receipt']=object_receipt
    report['owned']['object_elf_type']=int.from_bytes(obj.read_bytes()[16:18],'little')
    assert report['owned']['object_elf_type']==1
    # Complete unchanged policy kernels are checked/linked for capability
    # only. This intentionally unframed command is never executed as business.
    linker=out/'policy-link-probe.hepta';linker.write_text(POLICY_LINK)
    selected=[root/'hia/src'/f'{name}.hepta' for name in ('server_acl','server_policy_constraints','server_policy_time','server_policy_template','server_policy_evaluation')]
    originals.update({p:sha256(p.read_bytes()).hexdigest() for p in selected})
    checked,identities=_load_sources([linker,*selected]);document=checked.as_dict();document['module']='selfhost_exec';linked=verify_program(document)
    assembly=render_assembly(linked).encode();(out/'policy-linked.hepta').write_bytes(assembly)
    result,output=invoke(out,'policy-exec-attempt',compiler,assembly,output_initial=bytes([165])*CAPACITY)
    report['policy']={'application_sources':identities,'linked_core_sha256':linked.sha256,
                      'linked_assembly_sha256':sha256(assembly).hexdigest(),'linked_assembly_bytes':len(assembly),
                      'native_compile_receipt':result,'compiler_output_unchanged':output==bytes([165])*CAPACITY,
                      'framing_or_business_execution_claimed':False}
    assert compiler.read_bytes()==compiler_bytes and cold.read_bytes()==cold_bytes
    assert current_sources()==manifest
    assert all(sha256(p.read_bytes()).hexdigest()==h for p,h in originals.items())
    verify_toolchain(tc)
    report['source_hashes_unchanged']={str(p):h for p,h in originals.items()}
    (out/'probe.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'evidence':str(out/'probe.json'),'owned_exec_supported':report['owned']['independent_exec_supported'],
                      'owned_diagnostic':report['owned']['independent_exec_compile_receipt'].get('workspace_header',{}).get('40'),
                      'policy_diagnostic':report['policy']['native_compile_receipt'].get('workspace_header',{}).get('40'),
                      'borrowed_elf_executions':len(executions)}),flush=True)

if __name__=='__main__':main()
