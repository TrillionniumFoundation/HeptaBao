/* TEMPORARY PLATFORM TRANSPORT PROTOTYPE, not a qualified HIA FD backend.
 * HIA owns phases, guard decisions, method admission and error conversion.
 * This adapter owns actual descriptors for the whole session and reports
 * raw Linux results. No libc, dynamic loader, Python, or child process.
 */
.intel_syntax noprefix
.text
.global _start, policy_hole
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
_start:
 mov rbx,rsp
 cmp QWORD PTR [rbx],2
 jne usage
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
 mov esi,MAPSIZE
 mov edx,3
 mov r10d,0x22
 push r8
 push r9
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 pop r9
 pop r8
 cmp rax,-4095
 jae transport_exit
 mov rbp,rax
 mov [rbp+CFG],r9
 mov [rbp+CFG+8],r8
 mov r14,-1
 mov r15,-1
 xor r12d,r12d
 xor r13d,r13d
 /* Receipt EPIPE is an I/O exit, never permission to replay a write. */
 mov QWORD PTR [rbp+WORK+560],1
 mov edi,13
 lea rsi,[rbp+WORK+560]
 xor edx,edx
 mov r10d,8
 mov eax,13
 syscall
 test rax,rax
 js fatal_transport
dispatch:
 mov rdi,[rbp+CFG]
 mov rsi,[rbp+CFG+8]
 mov rdx,rbp
 mov ecx,OUTPUT_BYTES
 lea r8,[rbp+WORK]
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
 jmp internal_error
observe:
 mov [rbp+WORK+RESULT],rax
 jmp dispatch
lstat_root:
 mov rdi,-100
 mov rsi,rbp
 lea rdx,[rbp+WORK+STAT]
 mov r10d,256
 mov eax,262
 syscall
 jmp observe
stat_root:
 mov rdi,-100
 mov rsi,rbp
 lea rdx,[rbp+WORK+STAT]
 xor r10d,r10d
 mov eax,262
 syscall
 jmp observe
open_slash:
 mov rdi,-100
 lea rsi,[rip+slash]
 mov edx,0xb0000
 xor r10d,r10d
 mov eax,257
 syscall
 test rax,rax
 js observe
 mov r14,rax
 jmp observe
open_component:
 mov rdi,r14
 lea rsi,[rbp+COMPONENT]
 mov edx,0xb0000
 xor r10d,r10d
 mov eax,257
 syscall
 test rax,rax
 js observe
 mov [rbp+CFG+16],rax
 mov rdi,r14
 mov eax,3
 syscall
 /* Original File Drop ignores close errors; retain the successful open. */
 mov r14,[rbp+CFG+16]
 mov rax,r14
 jmp observe
fstat_root:
 mov rdi,r14
 lea rsi,[rbp+WORK+STAT]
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
 mov QWORD PTR [rbp+WORK+512],0
 mov QWORD PTR [rbp+WORK+520],2000000
sleep_next:
 lea rdi,[rbp+WORK+512]
 lea rsi,[rbp+WORK+528]
 mov eax,35
 syscall
 cmp rax,-4
 jne observe
 mov rax,[rbp+WORK+528]
 mov [rbp+WORK+512],rax
 mov rax,[rbp+WORK+536]
 mov [rbp+WORK+520],rax
 jmp sleep_next
/* Report unlinkat and fsync exactly once; HIA owns their error/retry policy. */
unlink_temp:
 mov rdi,r14
 lea rsi,[rbp+COMPONENT]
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
 lea rsi,[rbp+LEAF]
 mov rdx,[rbp+WORK+FLAGS]
 mov r10d,384
 mov eax,257
 syscall
 test rax,rax
 js observe
 mov r15,rax
 jmp observe
fstat_journal:
 mov rdi,r15
 lea rsi,[rbp+WORK+STAT]
 mov eax,5
 syscall
 jmp observe
read_request:
 xor edi,edi
 lea rsi,[rbp+REQUEST]
 mov edx,32
 call read_exact
 test rax,rax
 jns observe
 test r8,r8
 jz fatal_transport
 jmp observe
read_payload:
 mov rsi,[rbp+WORK+32]
 call ensure_payload
 test rax,rax
 js fatal_transport
 xor edi,edi
 mov rsi,r12
 mov rdx,[rbp+WORK+32]
 call read_exact
 jmp observe
write_journal:
 mov rax,[rbp+WORK+40]
 cmp rax,r13
 ja internal_error
 mov rdx,[rbp+WORK+IO_LENGTH]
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
 mov rax,[rbp+WORK+40]
 cmp rax,r13
 ja internal_error
 mov rdx,[rbp+WORK+IO_LENGTH]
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
 mov rsi,[rbp+WORK+48]
 mov eax,77
 syscall
 jmp observe
release_root:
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
 cmp QWORD PTR [rbp+WORK+REPLYLEN],16
 jb internal_error
 lea rsi,[rbp+REPLY]
 mov edx,16
 call write_stdout
 test rax,rax
 js observe
 mov rdx,[rbp+WORK+REPLYLEN]
 sub rdx,16
 cmp rdx,r13
 ja internal_error
 test rdx,rdx
 jz observe
 mov rsi,r12
 call write_stdout
 jmp observe
/* Complete request capture precedes every possible journal mutation. */
read_exact:
 xor r8d,r8d
read_exact_next:
 test rdx,rdx
 jz read_exact_done
 xor eax,eax
 syscall
 cmp rax,-4
 je read_exact_next
 test rax,rax
 js read_exact_return
 jz read_exact_done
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
 jz write_stdout_done
 mov eax,1
 syscall
 cmp rax,-4
 je write_stdout_next
 test rax,rax
 js write_stdout_return
 jz write_stdout_zero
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
/* Adapter-owned anonymous transport storage is not a HIA FD capability. */
ensure_payload:
 cmp rsi,r13
 jbe payload_ready
 mov [rbp+CFG+24],rsi
 xor edi,edi
 mov edx,3
 mov r10d,0x22
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 cmp rax,-4095
 jae payload_return
 mov [rbp+CFG+32],rax
 test r12,r12
 jz payload_replace
 mov rdi,r12
 mov rsi,r13
 mov eax,11
 syscall
payload_replace:
 mov r12,[rbp+CFG+32]
 mov r13,[rbp+CFG+24]
payload_ready:
 xor eax,eax
payload_return:
 ret
internal_error:
 mov QWORD PTR [rbp+WORK+EXIT_STATUS],70
 jmp finish
fatal_transport:
 mov QWORD PTR [rbp+WORK+EXIT_STATUS],74
finish:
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
 jz finish_mapping
 mov rdi,r12
 mov rsi,r13
 mov eax,11
 syscall
finish_mapping:
 mov rbx,[rbp+WORK+EXIT_STATUS]
 mov rdi,rbp
 mov esi,MAPSIZE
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
