"""Author symbolic scalar SHA instructions and a separate textual review oracle.

No assembler is run or read. Production HIA independently emits every opcode,
ModRM/SIB field, displacement and typed round constant from these instructions.
The diagnostic oracle is parsed as assembly text only.
"""
from pathlib import Path
from hashlib import sha256
import ast
import json
import pprint

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'generation2'
TARGET = ROOT / 'scalar_generation1'
program_path = Path('hia/journal/durable_restore_transport_program.py')
oracle_path = Path('hia/tests/fixtures/restore_transport_oracle.S')
values = {node.targets[0].id: ast.literal_eval(node.value)
          for node in ast.parse((SOURCE / program_path).read_bytes()).body
          if isinstance(node, ast.Assign)}
old = values['PROGRAM']
W, STATE, BLOCK = 266240, 197632, 197696
action = []


def a(*row):
    action.append(tuple(row))


a('label', 'sha_compress_batch')
for offset, value in ((8, 10), (0, 114), (640, 827544136)):
    a('cmp_mem_imm', 64, 'rbp', None, W + offset, value)
    a('jcc', 'ne', 'internal_error')
a('cmp_mem_imm', 64, 'rbp', None, W + 240, 6)
a('jcc', 'ae', 'internal_error')
a('cmp_mem_imm', 64, 'rbp', None, STATE + 48, 1)
a('jcc', 'ne', 'internal_error')
for owner in ('r14', 'r15'):
    a('rr', 'test', 64, owner, owner)
    a('jcc', 's', 'internal_error')
a('load', 64, 'rsi', 'rbp', None, W + 664)
a('rr', 'test', 64, 'rsi', 'rsi')
a('jcc', 'e', 'internal_error')
a('alu_imm', 'cmp', 64, 'rsi', 1024)
a('jcc', 'a', 'internal_error')
a('load', 64, 'rax', 'rbp', None, W + 648)
a('rr', 'test', 64, 'rax', 'rax')
a('jcc', 'e', 'sha_batch_component')
a('alu_imm', 'cmp', 64, 'rax', 1)
a('jcc', 'ne', 'internal_error')
a('cmp_mem_imm', 64, 'rbp', None, W + 656, 0)
a('jcc', 'ne', 'internal_error')
a('alu_imm', 'cmp', 64, 'rsi', 1)
a('jcc', 'ne', 'internal_error')
a('lea', 64, 'rdi', 'rbp', None, BLOCK)
a('mov_imm', 32, 'rsi', 64)
a('jmp', 'sha_batch_ready')
a('label', 'sha_batch_component')
a('load', 64, 'rax', 'rbp', None, W + 656)
a('alu_imm', 'cmp', 64, 'rax', 65536)
a('jcc', 'a', 'internal_error')
a('mov_imm', 32, 'rdx', 65536)
a('rr', 'sub', 64, 'rdx', 'rax')
a('shift_imm', 'shl', 64, 'rsi', 6)
a('rr', 'cmp', 64, 'rsi', 'rdx')
a('jcc', 'a', 'internal_error')
a('lea', 64, 'rdi', 'rbp', 'rax', 131072)
a('label', 'sha_batch_ready')
a('lea', 64, 'rdx', 'rbp', None, STATE)
a('mov_imm', 32, 'rcx', 32)
a('call', 'sha256_compress_blocks')
a('rr', 'test', 32, 'rax', 'rax')
a('jcc', 'ne', 'internal_error')
a('jmp', 'observe')

kernel = []


def k(*row):
    kernel.append(tuple(row))


k('label', 'sha256_compress_blocks')
k('rr', 'test', 64, 'rsi', 'rsi')
k('jcc', 'e', 'sha256_invalid')
k('alu_imm', 'cmp', 64, 'rsi', 65536)
k('jcc', 'a', 'sha256_invalid')
k('alu_imm', 'cmp', 64, 'rcx', 32)
k('jcc', 'b', 'sha256_invalid')
k('rr', 'mov', 64, 'rax', 'rsi')
k('alu_imm', 'and', 64, 'rax', 63)
k('jcc', 'ne', 'sha256_invalid')
for reg in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15'):
    k('push', reg)
k('alu_imm', 'sub', 64, 'rsp', 288)
k('store', 64, 'rdi', 'rsp', None, 256)
k('shift_imm', 'shr', 64, 'rsi', 6)
k('store', 64, 'rsi', 'rsp', None, 264)
k('store', 64, 'rdx', 'rsp', None, 272)
k('label', 'sha256_block')
k('load', 64, 'rdi', 'rsp', None, 256)
k('rr', 'xor', 32, 'rsi', 'rsi')
k('label', 'sha256_initial_words')
k('load', 32, 'rax', 'rdi', 'rsi', 0)
k('bswap', 32, 'rax')
k('store', 32, 'rax', 'rsp', 'rsi', 0)
k('alu_imm', 'add', 64, 'rsi', 4)
k('alu_imm', 'cmp', 64, 'rsi', 64)
k('jcc', 'b', 'sha256_initial_words')
k('label', 'sha256_schedule')
k('load', 32, 'rax', 'rsp', 'rsi', -60)
k('rr', 'mov', 32, 'rbx', 'rax')
k('rr', 'mov', 32, 'rcx', 'rax')
k('shift_imm', 'ror', 32, 'rax', 7)
k('shift_imm', 'ror', 32, 'rbx', 18)
k('shift_imm', 'shr', 32, 'rcx', 3)
k('rr', 'xor', 32, 'rax', 'rbx')
k('rr', 'xor', 32, 'rax', 'rcx')
k('load', 32, 'rdx', 'rsp', 'rsi', -8)
k('rr', 'mov', 32, 'rbx', 'rdx')
k('rr', 'mov', 32, 'rcx', 'rdx')
k('shift_imm', 'ror', 32, 'rdx', 17)
k('shift_imm', 'ror', 32, 'rbx', 19)
k('shift_imm', 'shr', 32, 'rcx', 10)
k('rr', 'xor', 32, 'rdx', 'rbx')
k('rr', 'xor', 32, 'rdx', 'rcx')
k('rr', 'add', 32, 'rax', 'rdx')
for offset in (-28, -64):
    k('load', 32, 'rdx', 'rsp', 'rsi', offset)
    k('rr', 'add', 32, 'rax', 'rdx')
k('store', 32, 'rax', 'rsp', 'rsi', 0)
k('alu_imm', 'add', 64, 'rsi', 4)
k('alu_imm', 'cmp', 64, 'rsi', 256)
k('jcc', 'b', 'sha256_schedule')
state = ['rax', 'rbx', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11']
k('load', 64, 'rsi', 'rsp', None, 272)
for i, reg in enumerate(state):
    k('load', 32, reg, 'rsi', None, 4 * i)
k('lea_label', 'rdi', 'sha256_constants')
k('rr', 'xor', 32, 'rbp', 'rbp')
k('label', 'sha256_rounds')
for i in range(8):
    av, bv, cv, dv, ev, fv, gv, hv = state
    k('rr', 'mov', 32, 'r12', ev)
    k('shift_imm', 'ror', 32, 'r12', 6)
    for amount in (11, 25):
        k('rr', 'mov', 32, 'r13', ev)
        k('shift_imm', 'ror', 32, 'r13', amount)
        k('rr', 'xor', 32, 'r12', 'r13')
    k('rr', 'mov', 32, 'r13', fv)
    k('rr', 'xor', 32, 'r13', gv)
    k('rr', 'and', 32, 'r13', ev)
    k('rr', 'xor', 32, 'r13', gv)
    k('rr', 'add', 32, 'r12', 'r13')
    k('rr', 'add', 32, 'r12', hv)
    for base in ('rdi', 'rsp'):
        k('load', 32, 'r13', base, 'rbp', i * 4)
        k('rr', 'add', 32, 'r12', 'r13')
    k('rr', 'mov', 32, 'r13', av)
    k('shift_imm', 'ror', 32, 'r13', 2)
    for amount in (13, 22):
        k('rr', 'mov', 32, 'r14', av)
        k('shift_imm', 'ror', 32, 'r14', amount)
        k('rr', 'xor', 32, 'r13', 'r14')
    k('rr', 'mov', 32, 'r14', av)
    k('rr', 'and', 32, 'r14', bv)
    k('rr', 'mov', 32, 'r15', av)
    k('rr', 'or', 32, 'r15', bv)
    k('rr', 'and', 32, 'r15', cv)
    k('rr', 'or', 32, 'r14', 'r15')
    k('rr', 'add', 32, 'r13', 'r14')
    k('rr', 'add', 32, dv, 'r12')
    k('rr', 'mov', 32, hv, 'r12')
    k('rr', 'add', 32, hv, 'r13')
    state = [hv, av, bv, cv, dv, ev, fv, gv]
assert state == ['rax', 'rbx', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11']
k('alu_imm', 'add', 64, 'rbp', 32)
k('alu_imm', 'cmp', 64, 'rbp', 256)
k('jcc', 'b', 'sha256_rounds')
k('load', 64, 'rsi', 'rsp', None, 272)
for i, reg in enumerate(state):
    k('load', 32, 'r12', 'rsi', None, 4 * i)
    k('rr', 'add', 32, reg, 'r12')
    k('store', 32, reg, 'rsi', None, 4 * i)
k('load', 64, 'rdi', 'rsp', None, 256)
k('alu_imm', 'add', 64, 'rdi', 64)
k('store', 64, 'rdi', 'rsp', None, 256)
k('load', 64, 'rsi', 'rsp', None, 264)
k('alu_imm', 'sub', 64, 'rsi', 1)
k('store', 64, 'rsi', 'rsp', None, 264)
k('jcc', 'ne', 'sha256_block')
k('alu_imm', 'add', 64, 'rsp', 288)
for reg in ('r15', 'r14', 'r13', 'r12', 'rbp', 'rbx'):
    k('pop', reg)
k('rr', 'xor', 32, 'rax', 'rax')
k('ret')
k('label', 'sha256_invalid')
k('mov_imm', 32, 'rax', 0xffffffff)
k('ret')
k('label', 'sha256_constants')
constants = (
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2)
for i in range(0, 64, 8):
    k('data32', *constants[i:i + 8])

# This text is a diagnostic algorithm transcription, not source for the encoder.
oracle_action = '''sha_compress_batch:
 cmp QWORD PTR [rbp+WORK+8],10
 jne internal_error
 cmp QWORD PTR [rbp+WORK],114
 jne internal_error
 cmp QWORD PTR [rbp+WORK+RESTORE_COOKIE],RESTORE_ACTIVE
 jne internal_error
 cmp QWORD PTR [rbp+WORK+BUNDLE_INDEX],6
 jae internal_error
 cmp QWORD PTR [rbp+RESTORE_SHA_STATE+48],1
 jne internal_error
 test r14,r14
 js internal_error
 test r15,r15
 js internal_error
 mov rsi,QWORD PTR [rbp+WORK+SHA_BATCH_BLOCKS]
 test rsi,rsi
 je internal_error
 cmp rsi,1024
 ja internal_error
 mov rax,QWORD PTR [rbp+WORK+SHA_BATCH_SOURCE]
 test rax,rax
 je sha_batch_component
 cmp rax,1
 jne internal_error
 cmp QWORD PTR [rbp+WORK+SHA_BATCH_OFFSET],0
 jne internal_error
 cmp rsi,1
 jne internal_error
 lea rdi,[rbp+RESTORE_SHA_BLOCK]
 mov esi,64
 jmp sha_batch_ready
sha_batch_component:
 mov rax,QWORD PTR [rbp+WORK+SHA_BATCH_OFFSET]
 cmp rax,65536
 ja internal_error
 mov edx,65536
 sub rdx,rax
 shl rsi,6
 cmp rsi,rdx
 ja internal_error
 lea rdi,[rbp+rax+COMPONENT]
sha_batch_ready:
 lea rdx,[rbp+RESTORE_SHA_STATE]
 mov ecx,32
 call sha256_compress_blocks
 test eax,eax
 jne internal_error
 jmp observe
'''
oracle_kernel = '''sha256_compress_blocks:
 test rsi,rsi
 je sha256_invalid
 cmp rsi,65536
 ja sha256_invalid
 cmp rcx,32
 jb sha256_invalid
 mov rax,rsi
 and rax,63
 jne sha256_invalid
 push rbx
 push rbp
 push r12
 push r13
 push r14
 push r15
 sub rsp,288
 mov QWORD PTR [rsp+256],rdi
 shr rsi,6
 mov QWORD PTR [rsp+264],rsi
 mov QWORD PTR [rsp+272],rdx
sha256_block:
 mov rdi,QWORD PTR [rsp+256]
 xor esi,esi
sha256_initial_words:
 mov eax,DWORD PTR [rdi+rsi]
 bswap eax
 mov DWORD PTR [rsp+rsi],eax
 add rsi,4
 cmp rsi,64
 jb sha256_initial_words
sha256_schedule:
 mov eax,DWORD PTR [rsp+rsi-60]
 mov ebx,eax
 mov ecx,eax
 ror eax,7
 ror ebx,18
 shr ecx,3
 xor eax,ebx
 xor eax,ecx
 mov edx,DWORD PTR [rsp+rsi-8]
 mov ebx,edx
 mov ecx,edx
 ror edx,17
 ror ebx,19
 shr ecx,10
 xor edx,ebx
 xor edx,ecx
 add eax,edx
 mov edx,DWORD PTR [rsp+rsi-28]
 add eax,edx
 mov edx,DWORD PTR [rsp+rsi-64]
 add eax,edx
 mov DWORD PTR [rsp+rsi],eax
 add rsi,4
 cmp rsi,256
 jb sha256_schedule
 mov rsi,QWORD PTR [rsp+272]
 mov eax,DWORD PTR [rsi]
 mov ebx,DWORD PTR [rsi+4]
 mov ecx,DWORD PTR [rsi+8]
 mov edx,DWORD PTR [rsi+12]
 mov r8d,DWORD PTR [rsi+16]
 mov r9d,DWORD PTR [rsi+20]
 mov r10d,DWORD PTR [rsi+24]
 mov r11d,DWORD PTR [rsi+28]
 lea rdi,[rip+sha256_constants]
 xor ebp,ebp
sha256_rounds:
'''
register_rounds = (
    ('eax','ebx','ecx','edx','r8d','r9d','r10d','r11d'),
    ('r11d','eax','ebx','ecx','edx','r8d','r9d','r10d'),
    ('r10d','r11d','eax','ebx','ecx','edx','r8d','r9d'),
    ('r9d','r10d','r11d','eax','ebx','ecx','edx','r8d'),
    ('r8d','r9d','r10d','r11d','eax','ebx','ecx','edx'),
    ('edx','r8d','r9d','r10d','r11d','eax','ebx','ecx'),
    ('ecx','edx','r8d','r9d','r10d','r11d','eax','ebx'),
    ('ebx','ecx','edx','r8d','r9d','r10d','r11d','eax'))
for i, (av,bv,cv,dv,ev,fv,gv,hv) in enumerate(register_rounds):
    oracle_kernel += f''' mov r12d,{ev}
 ror r12d,6
 mov r13d,{ev}
 ror r13d,11
 xor r12d,r13d
 mov r13d,{ev}
 ror r13d,25
 xor r12d,r13d
 mov r13d,{fv}
 xor r13d,{gv}
 and r13d,{ev}
 xor r13d,{gv}
 add r12d,r13d
 add r12d,{hv}
 mov r13d,DWORD PTR [rdi+rbp+{i*4}]
 add r12d,r13d
 mov r13d,DWORD PTR [rsp+rbp+{i*4}]
 add r12d,r13d
 mov r13d,{av}
 ror r13d,2
 mov r14d,{av}
 ror r14d,13
 xor r13d,r14d
 mov r14d,{av}
 ror r14d,22
 xor r13d,r14d
 mov r14d,{av}
 and r14d,{bv}
 mov r15d,{av}
 or r15d,{bv}
 and r15d,{cv}
 or r14d,r15d
 add r13d,r14d
 add {dv},r12d
 mov {hv},r12d
 add {hv},r13d
'''
oracle_kernel += ''' add rbp,32
 cmp rbp,256
 jb sha256_rounds
 mov rsi,QWORD PTR [rsp+272]
'''
for i, reg in enumerate(('eax','ebx','ecx','edx','r8d','r9d','r10d','r11d')):
    oracle_kernel += f' mov r12d,DWORD PTR [rsi+{i*4}]\n add {reg},r12d\n mov DWORD PTR [rsi+{i*4}],{reg}\n'
oracle_kernel += ''' mov rdi,QWORD PTR [rsp+256]
 add rdi,64
 mov QWORD PTR [rsp+256],rdi
 mov rsi,QWORD PTR [rsp+264]
 sub rsi,1
 mov QWORD PTR [rsp+264],rsi
 jne sha256_block
 add rsp,288
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbp
 pop rbx
 xor eax,eax
 ret
sha256_invalid:
 mov eax,4294967295
 ret
sha256_constants:
'''
for i in range(0, 64, 8):
    oracle_kernel += '.long ' + ','.join(hex(value) for value in constants[i:i+8]) + '\n'
new_constants = {'SHA_BATCH_SOURCE':648,'SHA_BATCH_OFFSET':656,'SHA_BATCH_BLOCKS':664,
                 'RESTORE_SHA_BLOCK':BLOCK}
oracle = (SOURCE / oracle_path).read_text()
oracle = oracle.replace('_start:\n', ''.join(f'.equ {name},{value}\n' for name,value in new_constants.items()) + '_start:\n', 1)
needle = ' cmp eax,39\n je emit_restore_commitments\n'
assert oracle.count(needle) == 1
oracle = oracle.replace(needle, needle + ' cmp eax,40\n je sha_compress_batch\n')
assert oracle.count('\nread_exact:\n') == 1
oracle = oracle.replace('\nread_exact:\n', '\n' + oracle_action + oracle_kernel + 'read_exact:\n')
(TARGET / oracle_path).write_text(oracle)
program = list(old)
at = program.index(('jcc','e','emit_restore_commitments')) + 1
program[at:at] = [('alu_imm','cmp',32,'rax',40),('jcc','e','sha_compress_batch')]
at = program.index(('label','read_exact'))
program[at:at] = action + kernel
doc = ast.get_docstring(ast.parse((SOURCE/program_path).read_bytes()))
doc = doc.replace('Native code performs no hashing. The new',
                  'HIA requests a bounded scalar compression primitive; HIA owns domain, padding, digest framing and error decisions. The new')
doc += '\n\nAction40 compresses one bounded batch using fixed GPR allocation. Its symbolic instructions and typed round constants are emitted by HIA. The kernel preserves callee/owner registers, validates byte extent/state capacity before mutation and updates only eight chaining words. No host digest, allocation, syscall or instruction template participates.'
values['ABI_CONSTANTS'].update(new_constants)
text = repr(doc) + '\n\nASSEMBLY_ORACLE_SHA256 = ' + repr(sha256(oracle.encode()).hexdigest())
text += '\n\nABI_CONSTANTS = ' + repr(values['ABI_CONSTANTS']) + '\n\nPROGRAM = [\n'
text += ''.join('    ' + repr(row) + ',\n' for row in program) + ']\n'
(TARGET / program_path).write_text(text)
print(json.dumps({'rows':len(program),'action_rows':len(action),'kernel_rows':len(kernel),
                  'oracle_sha256':sha256(oracle.encode()).hexdigest(),
                  'program_sha256':sha256(text.encode()).hexdigest()},sort_keys=True))
