"""Fixed Linux x86-64 journal transport semantic instruction program.

Register and memory operands are encoded by HIA at build time. The temporary
assembly is only an independent review oracle; this module contains no
preassembled machine-code template and the native builder does not read it.
"""

ASSEMBLY_ORACLE_SHA256 = 'ac19ee6e1f45c5e1e8f1a0e18ebfd6ae1485bcd1cb1a7a378a203b00b5557e5d'

ABI_CONSTANTS = {'COMPONENT': 131072, 'REQUEST': 262144, 'REPLY': 262176, 'LEAF': 262192, 'OUTPUT_BYTES': 262208, 'WORK': 266240, 'CFG': 267264, 'MAPSIZE': 270336, 'RESULT': 96, 'FLAGS': 104, 'REPLYLEN': 112, 'IO_LENGTH': 128, 'EXIT_STATUS': 136, 'STAT': 256}

PROGRAM = [
    ('label', '_start'),  # _start:
    ('rr', 'mov', 64, 'rbx', 'rsp'),  # mov rbx,rsp
    ('cmp_mem_imm', 64, 'rbx', None, 0, 2),  # cmp QWORD PTR [rbx],2
    ('jcc', 'ne', 'usage'),  # jne usage
    ('load', 64, 'rsi', 'rbx', None, 16),  # mov rsi,[rbx+16]
    ('rr', 'xor', 32, 'rcx', 'rcx'),  # xor ecx,ecx
    ('label', 'root_length'),  # root_length:
    ('alu_imm', 'cmp', 64, 'rcx', 131072),  # cmp rcx,131072
    ('jcc', 'e', 'usage'),  # je usage
    ('cmp_mem_imm', 8, 'rsi', 'rcx', 0, 0),  # cmp BYTE PTR [rsi+rcx],0
    ('jcc', 'e', 'root_length_done'),  # je root_length_done
    ('inc', 64, 'rcx'),  # inc rcx
    ('jmp', 'root_length'),  # jmp root_length
    ('label', 'root_length_done'),  # root_length_done:
    ('rr', 'mov', 64, 'r8', 'rcx'),  # mov r8,rcx
    ('rr', 'mov', 64, 'r9', 'rsi'),  # mov r9,rsi
    ('rr', 'xor', 32, 'rdi', 'rdi'),  # xor edi,edi
    ('mov_imm', 32, 'rsi', 270336),  # mov esi,MAPSIZE
    ('mov_imm', 32, 'rdx', 3),  # mov edx,3
    ('mov_imm', 32, 'r10', 34),  # mov r10d,0x22
    ('push', 'r8'),  # push r8
    ('push', 'r9'),  # push r9
    ('mov_imm', 64, 'r8', -1),  # mov r8,-1
    ('rr', 'xor', 32, 'r9', 'r9'),  # xor r9d,r9d
    ('mov_imm', 32, 'rax', 9),  # mov eax,9
    ('syscall',),  # syscall
    ('pop', 'r9'),  # pop r9
    ('pop', 'r8'),  # pop r8
    ('alu_imm', 'cmp', 64, 'rax', -4095),  # cmp rax,-4095
    ('jcc', 'ae', 'transport_exit'),  # jae transport_exit
    ('rr', 'mov', 64, 'rbp', 'rax'),  # mov rbp,rax
    ('store', 64, 'r9', 'rbp', None, 267264),  # mov [rbp+CFG],r9
    ('store', 64, 'r8', 'rbp', None, 267272),  # mov [rbp+CFG+8],r8
    ('mov_imm', 64, 'r14', -1),  # mov r14,-1
    ('mov_imm', 64, 'r15', -1),  # mov r15,-1
    ('rr', 'xor', 32, 'r12', 'r12'),  # xor r12d,r12d
    ('rr', 'xor', 32, 'r13', 'r13'),  # xor r13d,r13d
    ('store_imm', 64, 'rbp', None, 266800, 1),  # mov QWORD PTR [rbp+WORK+560],1
    ('mov_imm', 32, 'rdi', 13),  # mov edi,13
    ('lea', 64, 'rsi', 'rbp', None, 266800),  # lea rsi,[rbp+WORK+560]
    ('rr', 'xor', 32, 'rdx', 'rdx'),  # xor edx,edx
    ('mov_imm', 32, 'r10', 8),  # mov r10d,8
    ('mov_imm', 32, 'rax', 13),  # mov eax,13
    ('syscall',),  # syscall
    ('rr', 'test', 64, 'rax', 'rax'),  # test rax,rax
    ('jcc', 's', 'fatal_transport'),  # js fatal_transport
    ('label', 'dispatch'),  # dispatch:
    ('load', 64, 'rdi', 'rbp', None, 267264),  # mov rdi,[rbp+CFG]
    ('load', 64, 'rsi', 'rbp', None, 267272),  # mov rsi,[rbp+CFG+8]
    ('rr', 'mov', 64, 'rdx', 'rbp'),  # mov rdx,rbp
    ('mov_imm', 32, 'rcx', 262208),  # mov ecx,OUTPUT_BYTES
    ('lea', 64, 'r8', 'rbp', None, 266240),  # lea r8,[rbp+WORK]
    ('mov_imm', 32, 'r9', 1024),  # mov r9d,1024
    ('call', '_policy'),  # call the actual compiled HIA policy entry
    ('alu_imm', 'cmp', 32, 'rax', 1),  # cmp eax,1
    ('jcc', 'e', 'lstat_root'),  # je lstat_root
    ('alu_imm', 'cmp', 32, 'rax', 2),  # cmp eax,2
    ('jcc', 'e', 'open_slash'),  # je open_slash
    ('alu_imm', 'cmp', 32, 'rax', 3),  # cmp eax,3
    ('jcc', 'e', 'open_component'),  # je open_component
    ('alu_imm', 'cmp', 32, 'rax', 4),  # cmp eax,4
    ('jcc', 'e', 'fstat_root'),  # je fstat_root
    ('alu_imm', 'cmp', 32, 'rax', 5),  # cmp eax,5
    ('jcc', 'e', 'lock_root'),  # je lock_root
    ('alu_imm', 'cmp', 32, 'rax', 6),  # cmp eax,6
    ('jcc', 'e', 'sleep_retry'),  # je sleep_retry
    ('alu_imm', 'cmp', 32, 'rax', 7),  # cmp eax,7
    ('jcc', 'e', 'open_journal'),  # je open_journal
    ('alu_imm', 'cmp', 32, 'rax', 8),  # cmp eax,8
    ('jcc', 'e', 'fstat_journal'),  # je fstat_journal
    ('alu_imm', 'cmp', 32, 'rax', 9),  # cmp eax,9
    ('jcc', 'e', 'read_request'),  # je read_request
    ('alu_imm', 'cmp', 32, 'rax', 10),  # cmp eax,10
    ('jcc', 'e', 'read_payload'),  # je read_payload
    ('alu_imm', 'cmp', 32, 'rax', 11),  # cmp eax,11
    ('jcc', 'e', 'write_journal'),  # je write_journal
    ('alu_imm', 'cmp', 32, 'rax', 12),  # cmp eax,12
    ('jcc', 'e', 'sync_journal'),  # je sync_journal
    ('alu_imm', 'cmp', 32, 'rax', 13),  # cmp eax,13
    ('jcc', 'e', 'read_journal'),  # je read_journal
    ('alu_imm', 'cmp', 32, 'rax', 14),  # cmp eax,14
    ('jcc', 'e', 'truncate_journal'),  # je truncate_journal
    ('alu_imm', 'cmp', 32, 'rax', 15),  # cmp eax,15
    ('jcc', 'e', 'emit_response'),  # je emit_response
    ('alu_imm', 'cmp', 32, 'rax', 16),  # cmp eax,16
    ('jcc', 'e', 'finish'),  # je finish
    ('alu_imm', 'cmp', 32, 'rax', 17),  # cmp eax,17
    ('jcc', 'e', 'release_root'),  # je release_root
    ('alu_imm', 'cmp', 32, 'rax', 18),  # cmp eax,18
    ('jcc', 'e', 'stat_root'),  # je stat_root
    ('alu_imm', 'cmp', 32, 'rax', 19),  # cmp eax,19
    ('jcc', 'e', 'unlink_temp'),  # je unlink_temp
    ('alu_imm', 'cmp', 32, 'rax', 20),  # cmp eax,20
    ('jcc', 'e', 'sync_root'),  # je sync_root
    ('jmp', 'internal_error'),  # jmp internal_error
    ('label', 'observe'),  # observe:
    ('store', 64, 'rax', 'rbp', None, 266336),  # mov [rbp+WORK+RESULT],rax
    ('jmp', 'dispatch'),  # jmp dispatch
    ('label', 'lstat_root'),  # lstat_root:
    ('mov_imm', 64, 'rdi', -100),  # mov rdi,-100
    ('rr', 'mov', 64, 'rsi', 'rbp'),  # mov rsi,rbp
    ('lea', 64, 'rdx', 'rbp', None, 266496),  # lea rdx,[rbp+WORK+STAT]
    ('mov_imm', 32, 'r10', 256),  # mov r10d,256
    ('mov_imm', 32, 'rax', 262),  # mov eax,262
    ('syscall',),  # syscall
    ('jmp', 'observe'),  # jmp observe
    ('label', 'stat_root'),  # stat_root:
    ('mov_imm', 64, 'rdi', -100),  # mov rdi,-100
    ('rr', 'mov', 64, 'rsi', 'rbp'),  # mov rsi,rbp
    ('lea', 64, 'rdx', 'rbp', None, 266496),  # lea rdx,[rbp+WORK+STAT]
    ('rr', 'xor', 32, 'r10', 'r10'),  # xor r10d,r10d
    ('mov_imm', 32, 'rax', 262),  # mov eax,262
    ('syscall',),  # syscall
    ('jmp', 'observe'),  # jmp observe
    ('label', 'open_slash'),  # open_slash:
    ('mov_imm', 64, 'rdi', -100),  # mov rdi,-100
    ('lea_label', 'rsi', 'slash'),  # lea rsi,[rip+slash]
    ('mov_imm', 32, 'rdx', 720896),  # mov edx,0xb0000
    ('rr', 'xor', 32, 'r10', 'r10'),  # xor r10d,r10d
    ('mov_imm', 32, 'rax', 257),  # mov eax,257
    ('syscall',),  # syscall
    ('rr', 'test', 64, 'rax', 'rax'),  # test rax,rax
    ('jcc', 's', 'observe'),  # js observe
    ('rr', 'mov', 64, 'r14', 'rax'),  # mov r14,rax
    ('jmp', 'observe'),  # jmp observe
    ('label', 'open_component'),  # open_component:
    ('rr', 'mov', 64, 'rdi', 'r14'),  # mov rdi,r14
    ('lea', 64, 'rsi', 'rbp', None, 131072),  # lea rsi,[rbp+COMPONENT]
    ('mov_imm', 32, 'rdx', 720896),  # mov edx,0xb0000
    ('rr', 'xor', 32, 'r10', 'r10'),  # xor r10d,r10d
    ('mov_imm', 32, 'rax', 257),  # mov eax,257
    ('syscall',),  # syscall
    ('rr', 'test', 64, 'rax', 'rax'),  # test rax,rax
    ('jcc', 's', 'observe'),  # js observe
    ('store', 64, 'rax', 'rbp', None, 267280),  # mov [rbp+CFG+16],rax
    ('rr', 'mov', 64, 'rdi', 'r14'),  # mov rdi,r14
    ('mov_imm', 32, 'rax', 3),  # mov eax,3
    ('syscall',),  # syscall
    ('load', 64, 'r14', 'rbp', None, 267280),  # mov r14,[rbp+CFG+16]
    ('rr', 'mov', 64, 'rax', 'r14'),  # mov rax,r14
    ('jmp', 'observe'),  # jmp observe
    ('label', 'fstat_root'),  # fstat_root:
    ('rr', 'mov', 64, 'rdi', 'r14'),  # mov rdi,r14
    ('lea', 64, 'rsi', 'rbp', None, 266496),  # lea rsi,[rbp+WORK+STAT]
    ('mov_imm', 32, 'rax', 5),  # mov eax,5
    ('syscall',),  # syscall
    ('jmp', 'observe'),  # jmp observe
    ('label', 'lock_root'),  # lock_root:
    ('rr', 'mov', 64, 'rdi', 'r14'),  # mov rdi,r14
    ('mov_imm', 32, 'rsi', 6),  # mov esi,6
    ('mov_imm', 32, 'rax', 73),  # mov eax,73
    ('syscall',),  # syscall
    ('jmp', 'observe'),  # jmp observe
    ('label', 'sleep_retry'),  # sleep_retry:
    ('store_imm', 64, 'rbp', None, 266752, 0),  # mov QWORD PTR [rbp+WORK+512],0
    ('store_imm', 64, 'rbp', None, 266760, 2000000),  # mov QWORD PTR [rbp+WORK+520],2000000
    ('label', 'sleep_next'),  # sleep_next:
    ('lea', 64, 'rdi', 'rbp', None, 266752),  # lea rdi,[rbp+WORK+512]
    ('lea', 64, 'rsi', 'rbp', None, 266768),  # lea rsi,[rbp+WORK+528]
    ('mov_imm', 32, 'rax', 35),  # mov eax,35
    ('syscall',),  # syscall
    ('alu_imm', 'cmp', 64, 'rax', -4),  # cmp rax,-4
    ('jcc', 'ne', 'observe'),  # jne observe
    ('load', 64, 'rax', 'rbp', None, 266768),  # mov rax,[rbp+WORK+528]
    ('store', 64, 'rax', 'rbp', None, 266752),  # mov [rbp+WORK+512],rax
    ('load', 64, 'rax', 'rbp', None, 266776),  # mov rax,[rbp+WORK+536]
    ('store', 64, 'rax', 'rbp', None, 266760),  # mov [rbp+WORK+520],rax
    ('jmp', 'sleep_next'),  # jmp sleep_next
    ('label', 'unlink_temp'),  # unlink_temp:
    ('rr', 'mov', 64, 'rdi', 'r14'),  # mov rdi,r14
    ('lea', 64, 'rsi', 'rbp', None, 131072),  # lea rsi,[rbp+COMPONENT]
    ('rr', 'xor', 32, 'rdx', 'rdx'),  # xor edx,edx
    ('mov_imm', 32, 'rax', 263),  # mov eax,263
    ('syscall',),  # syscall
    ('jmp', 'observe'),  # jmp observe
    ('label', 'sync_root'),  # sync_root:
    ('rr', 'mov', 64, 'rdi', 'r14'),  # mov rdi,r14
    ('mov_imm', 32, 'rax', 74),  # mov eax,74
    ('syscall',),  # syscall
    ('jmp', 'observe'),  # jmp observe
    ('label', 'open_journal'),  # open_journal:
    ('rr', 'mov', 64, 'rdi', 'r14'),  # mov rdi,r14
    ('lea', 64, 'rsi', 'rbp', None, 262192),  # lea rsi,[rbp+LEAF]
    ('load', 64, 'rdx', 'rbp', None, 266344),  # mov rdx,[rbp+WORK+FLAGS]
    ('mov_imm', 32, 'r10', 384),  # mov r10d,384
    ('mov_imm', 32, 'rax', 257),  # mov eax,257
    ('syscall',),  # syscall
    ('rr', 'test', 64, 'rax', 'rax'),  # test rax,rax
    ('jcc', 's', 'observe'),  # js observe
    ('rr', 'mov', 64, 'r15', 'rax'),  # mov r15,rax
    ('jmp', 'observe'),  # jmp observe
    ('label', 'fstat_journal'),  # fstat_journal:
    ('rr', 'mov', 64, 'rdi', 'r15'),  # mov rdi,r15
    ('lea', 64, 'rsi', 'rbp', None, 266496),  # lea rsi,[rbp+WORK+STAT]
    ('mov_imm', 32, 'rax', 5),  # mov eax,5
    ('syscall',),  # syscall
    ('jmp', 'observe'),  # jmp observe
    ('label', 'read_request'),  # read_request:
    ('rr', 'xor', 32, 'rdi', 'rdi'),  # xor edi,edi
    ('lea', 64, 'rsi', 'rbp', None, 262144),  # lea rsi,[rbp+REQUEST]
    ('mov_imm', 32, 'rdx', 32),  # mov edx,32
    ('call', 'read_exact'),  # call read_exact
    ('rr', 'test', 64, 'rax', 'rax'),  # test rax,rax
    ('jcc', 'ns', 'observe'),  # jns observe
    ('rr', 'test', 64, 'r8', 'r8'),  # test r8,r8
    ('jcc', 'z', 'fatal_transport'),  # jz fatal_transport
    ('jmp', 'observe'),  # jmp observe
    ('label', 'read_payload'),  # read_payload:
    ('load', 64, 'rsi', 'rbp', None, 266272),  # mov rsi,[rbp+WORK+32]
    ('call', 'ensure_payload'),  # call ensure_payload
    ('rr', 'test', 64, 'rax', 'rax'),  # test rax,rax
    ('jcc', 's', 'fatal_transport'),  # js fatal_transport
    ('rr', 'xor', 32, 'rdi', 'rdi'),  # xor edi,edi
    ('rr', 'mov', 64, 'rsi', 'r12'),  # mov rsi,r12
    ('load', 64, 'rdx', 'rbp', None, 266272),  # mov rdx,[rbp+WORK+32]
    ('call', 'read_exact'),  # call read_exact
    ('jmp', 'observe'),  # jmp observe
    ('label', 'write_journal'),  # write_journal:
    ('load', 64, 'rax', 'rbp', None, 266280),  # mov rax,[rbp+WORK+40]
    ('rr', 'cmp', 64, 'rax', 'r13'),  # cmp rax,r13
    ('jcc', 'a', 'internal_error'),  # ja internal_error
    ('load', 64, 'rdx', 'rbp', None, 266368),  # mov rdx,[rbp+WORK+IO_LENGTH]
    ('rr', 'mov', 64, 'rsi', 'r13'),  # mov rsi,r13
    ('rr', 'sub', 64, 'rsi', 'rax'),  # sub rsi,rax
    ('rr', 'cmp', 64, 'rdx', 'rsi'),  # cmp rdx,rsi
    ('jcc', 'a', 'internal_error'),  # ja internal_error
    ('lea', 64, 'rsi', 'r12', 'rax', 0),  # lea rsi,[r12+rax]
    ('rr', 'mov', 64, 'rdi', 'r15'),  # mov rdi,r15
    ('mov_imm', 32, 'rax', 1),  # mov eax,1
    ('syscall',),  # syscall
    ('jmp', 'observe'),  # jmp observe
    ('label', 'sync_journal'),  # sync_journal:
    ('rr', 'mov', 64, 'rdi', 'r15'),  # mov rdi,r15
    ('mov_imm', 32, 'rax', 74),  # mov eax,74
    ('syscall',),  # syscall
    ('jmp', 'observe'),  # jmp observe
    ('label', 'read_journal'),  # read_journal:
    ('mov_imm', 32, 'rsi', 67108865),  # mov esi,67108865
    ('call', 'ensure_payload'),  # call ensure_payload
    ('rr', 'test', 64, 'rax', 'rax'),  # test rax,rax
    ('jcc', 's', 'fatal_transport'),  # js fatal_transport
    ('load', 64, 'rax', 'rbp', None, 266280),  # mov rax,[rbp+WORK+40]
    ('rr', 'cmp', 64, 'rax', 'r13'),  # cmp rax,r13
    ('jcc', 'a', 'internal_error'),  # ja internal_error
    ('load', 64, 'rdx', 'rbp', None, 266368),  # mov rdx,[rbp+WORK+IO_LENGTH]
    ('rr', 'mov', 64, 'rsi', 'r13'),  # mov rsi,r13
    ('rr', 'sub', 64, 'rsi', 'rax'),  # sub rsi,rax
    ('rr', 'cmp', 64, 'rdx', 'rsi'),  # cmp rdx,rsi
    ('jcc', 'a', 'internal_error'),  # ja internal_error
    ('lea', 64, 'rsi', 'r12', 'rax', 0),  # lea rsi,[r12+rax]
    ('rr', 'mov', 64, 'rdi', 'r15'),  # mov rdi,r15
    ('rr', 'xor', 32, 'rax', 'rax'),  # xor eax,eax
    ('syscall',),  # syscall
    ('jmp', 'observe'),  # jmp observe
    ('label', 'truncate_journal'),  # truncate_journal:
    ('rr', 'mov', 64, 'rdi', 'r15'),  # mov rdi,r15
    ('load', 64, 'rsi', 'rbp', None, 266288),  # mov rsi,[rbp+WORK+48]
    ('mov_imm', 32, 'rax', 77),  # mov eax,77
    ('syscall',),  # syscall
    ('jmp', 'observe'),  # jmp observe
    ('label', 'release_root'),  # release_root:
    ('rr', 'xor', 32, 'rax', 'rax'),  # xor eax,eax
    ('rr', 'test', 64, 'r14', 'r14'),  # test r14,r14
    ('jcc', 's', 'observe'),  # js observe
    ('rr', 'mov', 64, 'rdi', 'r14'),  # mov rdi,r14
    ('mov_imm', 32, 'rax', 3),  # mov eax,3
    ('syscall',),  # syscall
    ('mov_imm', 64, 'r14', -1),  # mov r14,-1
    ('jmp', 'observe'),  # jmp observe
    ('label', 'emit_response'),  # emit_response:
    ('rr', 'test', 64, 'r15', 'r15'),  # test r15,r15
    ('jcc', 's', 'emit_header'),  # js emit_header
    ('rr', 'mov', 64, 'rdi', 'r15'),  # mov rdi,r15
    ('mov_imm', 32, 'rax', 3),  # mov eax,3
    ('syscall',),  # syscall
    ('mov_imm', 64, 'r15', -1),  # mov r15,-1
    ('label', 'emit_header'),  # emit_header:
    ('cmp_mem_imm', 64, 'rbp', None, 266352, 16),  # cmp QWORD PTR [rbp+WORK+REPLYLEN],16
    ('jcc', 'b', 'internal_error'),  # jb internal_error
    ('lea', 64, 'rsi', 'rbp', None, 262176),  # lea rsi,[rbp+REPLY]
    ('mov_imm', 32, 'rdx', 16),  # mov edx,16
    ('call', 'write_stdout'),  # call write_stdout
    ('rr', 'test', 64, 'rax', 'rax'),  # test rax,rax
    ('jcc', 's', 'observe'),  # js observe
    ('load', 64, 'rdx', 'rbp', None, 266352),  # mov rdx,[rbp+WORK+REPLYLEN]
    ('alu_imm', 'sub', 64, 'rdx', 16),  # sub rdx,16
    ('rr', 'cmp', 64, 'rdx', 'r13'),  # cmp rdx,r13
    ('jcc', 'a', 'internal_error'),  # ja internal_error
    ('rr', 'test', 64, 'rdx', 'rdx'),  # test rdx,rdx
    ('jcc', 'z', 'observe'),  # jz observe
    ('rr', 'mov', 64, 'rsi', 'r12'),  # mov rsi,r12
    ('call', 'write_stdout'),  # call write_stdout
    ('jmp', 'observe'),  # jmp observe
    ('label', 'read_exact'),  # read_exact:
    ('rr', 'xor', 32, 'r8', 'r8'),  # xor r8d,r8d
    ('label', 'read_exact_next'),  # read_exact_next:
    ('rr', 'test', 64, 'rdx', 'rdx'),  # test rdx,rdx
    ('jcc', 'z', 'read_exact_done'),  # jz read_exact_done
    ('rr', 'xor', 32, 'rax', 'rax'),  # xor eax,eax
    ('syscall',),  # syscall
    ('alu_imm', 'cmp', 64, 'rax', -4),  # cmp rax,-4
    ('jcc', 'e', 'read_exact_next'),  # je read_exact_next
    ('rr', 'test', 64, 'rax', 'rax'),  # test rax,rax
    ('jcc', 's', 'read_exact_return'),  # js read_exact_return
    ('jcc', 'z', 'read_exact_done'),  # jz read_exact_done
    ('rr', 'add', 64, 'r8', 'rax'),  # add r8,rax
    ('rr', 'add', 64, 'rsi', 'rax'),  # add rsi,rax
    ('rr', 'sub', 64, 'rdx', 'rax'),  # sub rdx,rax
    ('jmp', 'read_exact_next'),  # jmp read_exact_next
    ('label', 'read_exact_done'),  # read_exact_done:
    ('rr', 'mov', 64, 'rax', 'r8'),  # mov rax,r8
    ('label', 'read_exact_return'),  # read_exact_return:
    ('ret',),  # ret
    ('label', 'write_stdout'),  # write_stdout:
    ('mov_imm', 32, 'rdi', 1),  # mov edi,1
    ('label', 'write_stdout_next'),  # write_stdout_next:
    ('rr', 'test', 64, 'rdx', 'rdx'),  # test rdx,rdx
    ('jcc', 'z', 'write_stdout_done'),  # jz write_stdout_done
    ('mov_imm', 32, 'rax', 1),  # mov eax,1
    ('syscall',),  # syscall
    ('alu_imm', 'cmp', 64, 'rax', -4),  # cmp rax,-4
    ('jcc', 'e', 'write_stdout_next'),  # je write_stdout_next
    ('rr', 'test', 64, 'rax', 'rax'),  # test rax,rax
    ('jcc', 's', 'write_stdout_return'),  # js write_stdout_return
    ('jcc', 'z', 'write_stdout_zero'),  # jz write_stdout_zero
    ('rr', 'add', 64, 'rsi', 'rax'),  # add rsi,rax
    ('rr', 'sub', 64, 'rdx', 'rax'),  # sub rdx,rax
    ('jmp', 'write_stdout_next'),  # jmp write_stdout_next
    ('label', 'write_stdout_done'),  # write_stdout_done:
    ('rr', 'xor', 32, 'rax', 'rax'),  # xor eax,eax
    ('label', 'write_stdout_return'),  # write_stdout_return:
    ('ret',),  # ret
    ('label', 'write_stdout_zero'),  # write_stdout_zero:
    ('mov_imm', 64, 'rax', -5),  # mov rax,-5
    ('ret',),  # ret
    ('label', 'ensure_payload'),  # ensure_payload:
    ('rr', 'cmp', 64, 'rsi', 'r13'),  # cmp rsi,r13
    ('jcc', 'be', 'payload_ready'),  # jbe payload_ready
    ('store', 64, 'rsi', 'rbp', None, 267288),  # mov [rbp+CFG+24],rsi
    ('rr', 'xor', 32, 'rdi', 'rdi'),  # xor edi,edi
    ('mov_imm', 32, 'rdx', 3),  # mov edx,3
    ('mov_imm', 32, 'r10', 34),  # mov r10d,0x22
    ('mov_imm', 64, 'r8', -1),  # mov r8,-1
    ('rr', 'xor', 32, 'r9', 'r9'),  # xor r9d,r9d
    ('mov_imm', 32, 'rax', 9),  # mov eax,9
    ('syscall',),  # syscall
    ('alu_imm', 'cmp', 64, 'rax', -4095),  # cmp rax,-4095
    ('jcc', 'ae', 'payload_return'),  # jae payload_return
    ('store', 64, 'rax', 'rbp', None, 267296),  # mov [rbp+CFG+32],rax
    ('rr', 'test', 64, 'r12', 'r12'),  # test r12,r12
    ('jcc', 'z', 'payload_replace'),  # jz payload_replace
    ('rr', 'mov', 64, 'rdi', 'r12'),  # mov rdi,r12
    ('rr', 'mov', 64, 'rsi', 'r13'),  # mov rsi,r13
    ('mov_imm', 32, 'rax', 11),  # mov eax,11
    ('syscall',),  # syscall
    ('label', 'payload_replace'),  # payload_replace:
    ('load', 64, 'r12', 'rbp', None, 267296),  # mov r12,[rbp+CFG+32]
    ('load', 64, 'r13', 'rbp', None, 267288),  # mov r13,[rbp+CFG+24]
    ('label', 'payload_ready'),  # payload_ready:
    ('rr', 'xor', 32, 'rax', 'rax'),  # xor eax,eax
    ('label', 'payload_return'),  # payload_return:
    ('ret',),  # ret
    ('label', 'internal_error'),  # internal_error:
    ('store_imm', 64, 'rbp', None, 266376, 70),  # mov QWORD PTR [rbp+WORK+EXIT_STATUS],70
    ('jmp', 'finish'),  # jmp finish
    ('label', 'fatal_transport'),  # fatal_transport:
    ('store_imm', 64, 'rbp', None, 266376, 74),  # mov QWORD PTR [rbp+WORK+EXIT_STATUS],74
    ('label', 'finish'),  # finish:
    ('rr', 'test', 64, 'r15', 'r15'),  # test r15,r15
    ('jcc', 's', 'finish_root'),  # js finish_root
    ('rr', 'mov', 64, 'rdi', 'r15'),  # mov rdi,r15
    ('mov_imm', 32, 'rax', 3),  # mov eax,3
    ('syscall',),  # syscall
    ('label', 'finish_root'),  # finish_root:
    ('rr', 'test', 64, 'r14', 'r14'),  # test r14,r14
    ('jcc', 's', 'finish_capture'),  # js finish_capture
    ('rr', 'mov', 64, 'rdi', 'r14'),  # mov rdi,r14
    ('mov_imm', 32, 'rax', 3),  # mov eax,3
    ('syscall',),  # syscall
    ('label', 'finish_capture'),  # finish_capture:
    ('rr', 'test', 64, 'r12', 'r12'),  # test r12,r12
    ('jcc', 'z', 'finish_mapping'),  # jz finish_mapping
    ('rr', 'mov', 64, 'rdi', 'r12'),  # mov rdi,r12
    ('rr', 'mov', 64, 'rsi', 'r13'),  # mov rsi,r13
    ('mov_imm', 32, 'rax', 11),  # mov eax,11
    ('syscall',),  # syscall
    ('label', 'finish_mapping'),  # finish_mapping:
    ('load', 64, 'rbx', 'rbp', None, 266376),  # mov rbx,[rbp+WORK+EXIT_STATUS]
    ('rr', 'mov', 64, 'rdi', 'rbp'),  # mov rdi,rbp
    ('mov_imm', 32, 'rsi', 270336),  # mov esi,MAPSIZE
    ('mov_imm', 32, 'rax', 11),  # mov eax,11
    ('syscall',),  # syscall
    ('rr', 'mov', 64, 'rdi', 'rbx'),  # mov rdi,rbx
    ('mov_imm', 32, 'rax', 60),  # mov eax,60
    ('syscall',),  # syscall
    ('label', 'usage'),  # usage:
    ('mov_imm', 32, 'rdi', 64),  # mov edi,64
    ('mov_imm', 32, 'rax', 60),  # mov eax,60
    ('syscall',),  # syscall
    ('label', 'transport_exit'),  # transport_exit:
    ('mov_imm', 32, 'rdi', 74),  # mov edi,74
    ('mov_imm', 32, 'rax', 60),  # mov eax,60
    ('syscall',),  # syscall
    ('label', 'slash'),  # slash:
    ('data', 47, 0),  # .byte 47,0
]
