/* Reconstructed from the retained v2 ELF and exact 79b533f baseline.
 * This file is an independent review/behavior oracle, never production input.
 * Text provenance is new; no claim of recovering the lost original text hash.
 */
.intel_syntax noprefix
.global _start
.text
.equ COMPONENT,131072
.equ REQUEST,262144
.equ REPLY,262176
.equ LEAF,262192
.equ OUTPUT_BYTES,262208
.equ WORK,266240
.equ CFG,267264
.equ MAPSIZE,270336
.equ RESULT,96
.equ FLAGS,104
.equ REPLYLEN,112
.equ IO_LENGTH,128
.equ EXIT_STATUS,136
.equ STAT,256
.equ MODE,160
.equ CREATE_CURSOR,168
.equ CREATE_MISSING,176
.equ ENUM_REQUEST,184
.equ ENUM_LEN,192
.equ ENUM_POS,200
.equ ENUM_STATUS,208

_start:
 mov rbx,rsp
 xor r12d,r12d
 cmp QWORD PTR [rbx],2
 je root_argument
 cmp QWORD PTR [rbx],3
 jne usage
 mov rdx,[rbx+24]
 cmp BYTE PTR [rdx],45
 jne usage
 cmp BYTE PTR [rdx+1],45
 jne usage
 cmp BYTE PTR [rdx+2],99
 jne usage
 cmp BYTE PTR [rdx+3],114
 jne usage
 cmp BYTE PTR [rdx+4],101
 jne usage
 cmp BYTE PTR [rdx+5],97
 jne usage
 cmp BYTE PTR [rdx+6],116
 jne usage
 cmp BYTE PTR [rdx+7],101
 jne usage
 cmp BYTE PTR [rdx+8],45
 jne usage
 cmp BYTE PTR [rdx+9],110
 jne usage
 cmp BYTE PTR [rdx+10],101
 jne usage
 cmp BYTE PTR [rdx+11],119
 jne usage
 cmp BYTE PTR [rdx+12],0
 jne usage
 mov r12d,1
root_argument:
 mov rsi,[rbx+16]
 xor ecx,ecx
root_length:
 cmp rcx,131072
 je usage
 cmp BYTE PTR [rsi+rcx],0
 je root_length_done
 inc rcx
 jmp root_length
root_length_done:
 mov r8,rcx
 mov r9,rsi
 xor edi,edi
 mov esi,270336
 mov edx,3
 mov r10d,34
 push r8
 push r9
 push r12
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 pop r12
 pop r9
 pop r8
 cmp rax,-4095
 jae transport_exit
 mov rbp,rax
 mov [rbp+267264],r9
 mov [rbp+267272],r8
 mov [rbp+266400],r12
 mov QWORD PTR [rbp+267304],-1
 mov r14,-1
 mov r15,-1
 xor r12d,r12d
 xor r13d,r13d
 mov QWORD PTR [rbp+266800],1
 mov edi,13
 lea rsi,[rbp+266800]
 xor edx,edx
 mov r10d,8
 mov eax,13
 syscall
 test rax,rax
 js fatal_transport
dispatch:
 mov rdi,[rbp+267264]
 mov rsi,[rbp+267272]
 mov rdx,rbp
 mov ecx,262208
 lea r8,[rbp+266240]
 mov r9d,1024
 .byte 0xe8
policy_hole: .long 0
 cmp eax,1
 je lstat_root
 cmp eax,2
 je open_slash
 cmp eax,3
 je open_component
 cmp eax,4
 je fstat_root
 cmp eax,5
 je lock_root
 cmp eax,6
 je sleep_retry
 cmp eax,7
 je open_journal
 cmp eax,8
 je fstat_journal
 cmp eax,9
 je read_request
 cmp eax,10
 je read_payload
 cmp eax,11
 je write_journal
 cmp eax,12
 je sync_journal
 cmp eax,13
 je read_journal
 cmp eax,14
 je truncate_journal
 cmp eax,15
 je emit_response
 cmp eax,16
 je finish
 cmp eax,17
 je release_root
 cmp eax,18
 je stat_root
 cmp eax,19
 je unlink_temp
 cmp eax,20
 je sync_root
 cmp eax,21
 je mkdir_candidate
 cmp eax,22
 je stat_candidate
 cmp eax,23
 je enum_flags
 cmp eax,24
 je open_enum
 cmp eax,25
 je read_enum
 cmp eax,26
 je close_enum
 jmp internal_error
observe:
 mov [rbp+266336],rax
 jmp dispatch
lstat_root:
 mov rdi,-100
 mov rsi,rbp
 lea rdx,[rbp+266496]
 mov r10d,256
 mov eax,262
 syscall
 jmp observe
stat_root:
 mov rdi,-100
 mov rsi,rbp
 lea rdx,[rbp+266496]
 xor r10d,r10d
 mov eax,262
 syscall
 jmp observe
open_slash:
 mov rdi,-100
 lea rsi,[rip+slash]
 mov edx,720896
 xor r10d,r10d
 mov eax,257
 syscall
 test rax,rax
 js observe
 mov r14,rax
 jmp observe
open_component:
 mov rdi,r14
 lea rsi,[rbp+131072]
 mov edx,720896
 xor r10d,r10d
 mov eax,257
 syscall
 test rax,rax
 js observe
 mov [rbp+267280],rax
 mov rdi,r14
 mov eax,3
 syscall
 mov r14,[rbp+267280]
 mov rax,r14
 jmp observe
fstat_root:
 mov rdi,r14
 lea rsi,[rbp+266496]
 mov eax,5
 syscall
 jmp observe
lock_root:
 mov rdi,r14
 mov esi,6
 mov eax,73
 syscall
 jmp observe
sleep_retry:
 mov QWORD PTR [rbp+266752],0
 mov QWORD PTR [rbp+266760],2000000
sleep_next:
 lea rdi,[rbp+266752]
 lea rsi,[rbp+266768]
 mov eax,35
 syscall
 cmp rax,-4
 jne observe
 mov rax,[rbp+266768]
 mov [rbp+266752],rax
 mov rax,[rbp+266776]
 mov [rbp+266760],rax
 jmp sleep_next
mkdir_candidate:
 lea rdi,[rbp+131072]
 mov esi,511
 mov eax,83
 syscall
 jmp observe
stat_candidate:
 mov rdi,-100
 lea rsi,[rbp+131072]
 lea rdx,[rbp+266496]
 xor r10d,r10d
 mov eax,262
 syscall
 jmp observe
enum_flags:
 mov rdi,r14
 mov esi,3
 xor edx,edx
 mov eax,72
 syscall
 jmp observe
open_enum:
 cmp QWORD PTR [rbp+267304],-1
 jne internal_error
 mov rdi,r14
 lea rsi,[rip+dot]
 mov rdx,[rbp+266344]
 or rdx,524288
 xor r10d,r10d
 mov eax,257
 syscall
 test rax,rax
 js observe
 mov [rbp+267304],rax
 jmp observe
read_enum:
 mov rdx,[rbp+266424]
 cmp rdx,131072
 ja internal_error
 mov rdi,[rbp+267304]
 lea rsi,[rbp+131072]
 mov eax,217
 syscall
 jmp observe
close_enum:
 mov rdi,[rbp+267304]
 mov QWORD PTR [rbp+267304],-1
 mov eax,3
 syscall
 jmp observe
unlink_temp:
 mov rdi,r14
 lea rsi,[rbp+131072]
 xor edx,edx
 mov eax,263
 syscall
 jmp observe
sync_root:
 mov rdi,r14
 mov eax,74
 syscall
 jmp observe
open_journal:
 mov rdi,r14
 lea rsi,[rbp+262192]
 mov rdx,[rbp+266344]
 mov r10d,384
 mov eax,257
 syscall
 test rax,rax
 js observe
 mov r15,rax
 jmp observe
fstat_journal:
 mov rdi,r15
 lea rsi,[rbp+266496]
 mov eax,5
 syscall
 jmp observe
read_request:
 xor edi,edi
 lea rsi,[rbp+262144]
 mov edx,32
 call read_exact
 test rax,rax
 jns observe
 test r8,r8
 je fatal_transport
 jmp observe
read_payload:
 mov rsi,[rbp+266272]
 call ensure_payload
 test rax,rax
 js fatal_transport
 xor edi,edi
 mov rsi,r12
 mov rdx,[rbp+266272]
 call read_exact
 jmp observe
write_journal:
 mov rax,[rbp+266280]
 cmp rax,r13
 ja internal_error
 mov rdx,[rbp+266368]
 mov rsi,r13
 sub rsi,rax
 cmp rdx,rsi
 ja internal_error
 lea rsi,[r12+rax]
 mov rdi,r15
 mov eax,1
 syscall
 jmp observe
sync_journal:
 mov rdi,r15
 mov eax,74
 syscall
 jmp observe
read_journal:
 mov esi,67108865
 call ensure_payload
 test rax,rax
 js fatal_transport
 mov rax,[rbp+266280]
 cmp rax,r13
 ja internal_error
 mov rdx,[rbp+266368]
 mov rsi,r13
 sub rsi,rax
 cmp rdx,rsi
 ja internal_error
 lea rsi,[r12+rax]
 mov rdi,r15
 xor eax,eax
 syscall
 jmp observe
truncate_journal:
 mov rdi,r15
 mov rsi,[rbp+266288]
 mov eax,77
 syscall
 jmp observe
release_root:
 mov rdi,[rbp+267304]
 test rdi,rdi
 js release_root_only
 mov QWORD PTR [rbp+267304],-1
 mov eax,3
 syscall
release_root_only:
 xor eax,eax
 test r14,r14
 js observe
 mov rdi,r14
 mov eax,3
 syscall
 mov r14,-1
 jmp observe
emit_response:
 test r15,r15
 js emit_header
 mov rdi,r15
 mov eax,3
 syscall
 mov r15,-1
emit_header:
 cmp QWORD PTR [rbp+266352],16
 jb internal_error
 lea rsi,[rbp+262176]
 mov edx,16
 call write_stdout
 test rax,rax
 js observe
 mov rdx,[rbp+266352]
 sub rdx,16
 cmp rdx,r13
 ja internal_error
 test rdx,rdx
 je observe
 mov rsi,r12
 call write_stdout
 jmp observe
read_exact:
 xor r8d,r8d
read_exact_next:
 test rdx,rdx
 je read_exact_done
 xor eax,eax
 syscall
 cmp rax,-4
 je read_exact_next
 test rax,rax
 js read_exact_return
 je read_exact_done
 add r8,rax
 add rsi,rax
 sub rdx,rax
 jmp read_exact_next
read_exact_done:
 mov rax,r8
read_exact_return:
 ret
write_stdout:
 mov edi,1
write_stdout_next:
 test rdx,rdx
 je write_stdout_done
 mov eax,1
 syscall
 cmp rax,-4
 je write_stdout_next
 test rax,rax
 js write_stdout_return
 je write_stdout_zero
 add rsi,rax
 sub rdx,rax
 jmp write_stdout_next
write_stdout_done:
 xor eax,eax
write_stdout_return:
 ret
write_stdout_zero:
 mov rax,-5
 ret
ensure_payload:
 cmp rsi,r13
 jbe payload_ready
 mov [rbp+267288],rsi
 xor edi,edi
 mov edx,3
 mov r10d,34
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 cmp rax,-4095
 jae payload_return
 mov [rbp+267296],rax
 test r12,r12
 je payload_replace
 mov rdi,r12
 mov rsi,r13
 mov eax,11
 syscall
payload_replace:
 mov r12,[rbp+267296]
 mov r13,[rbp+267288]
payload_ready:
 xor eax,eax
payload_return:
 ret
internal_error:
 mov QWORD PTR [rbp+266376],70
 jmp finish
fatal_transport:
 mov QWORD PTR [rbp+266376],74
finish:
 mov rdi,[rbp+267304]
 test rdi,rdi
 js finish_file
 mov QWORD PTR [rbp+267304],-1
 mov eax,3
 syscall
finish_file:
 test r15,r15
 js finish_root
 mov rdi,r15
 mov eax,3
 syscall
finish_root:
 test r14,r14
 js finish_capture
 mov rdi,r14
 mov eax,3
 syscall
finish_capture:
 test r12,r12
 je finish_mapping
 mov rdi,r12
 mov rsi,r13
 mov eax,11
 syscall
finish_mapping:
 mov rbx,[rbp+266376]
 mov rdi,rbp
 mov esi,270336
 mov eax,11
 syscall
 mov rdi,rbx
 mov eax,60
 syscall
usage:
 mov edi,64
 mov eax,60
 syscall
transport_exit:
 mov edi,74
 mov eax,60
 syscall
slash:
 .byte 47,0
dot:
 .byte 46,0
