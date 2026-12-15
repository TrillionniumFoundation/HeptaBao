/* Two-policy restore transport review oracle, extending restore_profile op8.
 * Explicit syscall and owner-lifetime counterpart; production uses only the
 * HIA instruction encoder. No assembler bytes are embedded in product sources.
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
.equ INIT_SNAPSHOT,216
.equ INIT_LEDGER,224
.equ INIT_JOURNAL,232
.equ BUNDLE_INDEX,240
.equ PUBLISHED,248
.equ INIT_ERROR,400
.equ INIT_CLEAN_INDEX,408
.equ INIT_CLEAN_END,416
.equ INIT_CLEAN_NEXT,424
.equ INIT_CLOSE_NEXT,432
.equ CAPTURE_SNAPSHOT_PTR,48
.equ CAPTURE_SNAPSHOT_LEN,56
.equ CAPTURE_LEDGER_PTR,64
.equ CAPTURE_LEDGER_LEN,72
.equ CAPTURE_JOURNAL_PTR,80
.equ CAPTURE_JOURNAL_LEN,88
.equ CAPTURE_COUNT,96
.equ CHECKPOINT_EXPECTED_SNAPSHOT,448
.equ CHECKPOINT_EXPECTED_LEDGER,456
.equ CHECKPOINT_EXPECTED_JOURNAL,464
.equ CHECKPOINT_REPLACEMENT_SNAPSHOT,472
.equ CHECKPOINT_REPLACEMENT_LEDGER,480
.equ CHECKPOINT_REPLACEMENT_JOURNAL,488
.equ CHECKPOINT_CAPTURE_GROUP,496
.equ CHECKPOINT_EQUAL,504
.equ CHECKPOINT_BORROWED_CALL,544
.equ EXPECTED_SNAPSHOT_PTR,104
.equ EXPECTED_SNAPSHOT_LEN,112
.equ EXPECTED_LEDGER_PTR,120
.equ EXPECTED_LEDGER_LEN,128
.equ EXPECTED_JOURNAL_PTR,136
.equ EXPECTED_JOURNAL_LEN,144
.equ EXPECTED_COUNT,152
.equ RESTORE_COOKIE,640
.equ RESTORE_ACTIVE,827544136
.equ RESTORE_CHUNK_BYTES,65536
.equ RESTORE_COMMITMENTS,196608
.equ RESTORE_SHA_STATE,197632
.equ RESTORE_SHA_BYTES,1024
_start:
 mov rbx,rsp
 xor r12d,r12d
 cmp QWORD PTR [rbx],2
 je root_argument
 cmp QWORD PTR [rbx],3
 jne usage
 mov rdx,QWORD PTR [rbx+24]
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
 mov rsi,QWORD PTR [rbx+16]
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
 mov QWORD PTR [rbp+267264],r9
 mov QWORD PTR [rbp+267272],r8
 mov QWORD PTR [rbp+266400],r12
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
 mov rdi,QWORD PTR [rbp+267264]
 mov rsi,QWORD PTR [rbp+267272]
 mov rdx,rbp
 mov ecx,262208
 lea r8,[rbp+266240]
 mov r9d,1024
 call _restore_policy
 cmp eax,36
 jne dispatch_action
 mov rdi,QWORD PTR [rbp+267264]
 mov rsi,QWORD PTR [rbp+267272]
 mov rdx,rbp
 mov ecx,262208
 lea r8,[rbp+266240]
 mov r9d,1024
 call _policy
dispatch_action:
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
 cmp eax,27
 je stat_leaf_nofollow
 cmp eax,28
 je rename_temporary
 cmp eax,29
 je close_file
 cmp eax,30
 je retain_loaded_body
 cmp eax,31
 je emit_loaded_bundle
 cmp eax,32
 je read_checkpoint_lengths
 cmp eax,33
 je read_checkpoint_payload
 cmp eax,34
 je compare_checkpoint_body
 cmp eax,35
 je emit_restore_profile
 cmp eax,37
 je open_restore_leaf
 cmp eax,38
 je read_restore_chunk
 cmp eax,39
 je emit_restore_commitments
 jmp internal_error
observe:
 mov QWORD PTR [rbp+266336],rax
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
 mov QWORD PTR [rbp+267280],rax
 mov rdi,r14
 mov eax,3
 syscall
 mov r14,QWORD PTR [rbp+267280]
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
 mov rax,QWORD PTR [rbp+266768]
 mov QWORD PTR [rbp+266752],rax
 mov rax,QWORD PTR [rbp+266776]
 mov QWORD PTR [rbp+266760],rax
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
 mov rdx,QWORD PTR [rbp+266344]
 or rdx,524288
 xor r10d,r10d
 mov eax,257
 syscall
 test rax,rax
 js observe
 mov QWORD PTR [rbp+267304],rax
 jmp observe
read_enum:
 mov rdx,QWORD PTR [rbp+266424]
 cmp rdx,131072
 ja internal_error
 mov rdi,QWORD PTR [rbp+267304]
 lea rsi,[rbp+131072]
 mov eax,217
 syscall
 jmp observe
close_enum:
 mov rdi,QWORD PTR [rbp+267304]
 mov QWORD PTR [rbp+267304],-1
 mov eax,3
 syscall
 jmp observe
stat_leaf_nofollow:
 mov rdi,r14
 lea rsi,[rbp+262192]
 lea rdx,[rbp+266496]
 mov r10d,256
 mov eax,262
 syscall
 jmp observe
rename_temporary:
 mov rdi,r14
 lea rsi,[rbp+131072]
 mov rdx,r14
 lea r10,[rbp+262192]
 mov eax,264
 syscall
 jmp observe
close_file:
 mov rdi,r15
 mov r15,-1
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
 mov rdx,QWORD PTR [rbp+266344]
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
 call release_bundle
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
 cmp QWORD PTR [rbp+266248],5
 je read_bundle_payload
 mov rsi,QWORD PTR [rbp+266272]
 call ensure_payload
 test rax,rax
 js fatal_transport
 xor edi,edi
 mov rsi,r12
 mov rdx,QWORD PTR [rbp+266272]
 call read_exact
 jmp observe
read_bundle_payload:
 cmp QWORD PTR [rbp+266456],67108864
 ja internal_error
 cmp QWORD PTR [rbp+266464],67108864
 ja internal_error
 cmp QWORD PTR [rbp+266472],67108864
 ja internal_error
 mov rax,QWORD PTR [rbp+266480]
 mov rdx,QWORD PTR [rbp+267360]
 cmp rax,rdx
 jne internal_error
 call capture_slot
 mov rsi,QWORD PTR [rbp+266272]
 cmp rsi,rdx
 jne internal_error
 cmp QWORD PTR [rbx],0
 jne internal_error
 cmp QWORD PTR [rbx+8],0
 jne internal_error
 cmp QWORD PTR [rbp+266480],0
 jne bundle_allocate
 call release_payload
bundle_allocate:
 mov rsi,QWORD PTR [rbp+266272]
 test rsi,rsi
 je bundle_read
 xor edi,edi
 mov edx,3
 mov r10d,34
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 cmp rax,-4095
 jae fatal_transport
 mov QWORD PTR [rbx],rax
 mov rsi,QWORD PTR [rbp+266272]
 mov QWORD PTR [rbx+8],rsi
bundle_read:
 mov rax,QWORD PTR [rbp+267360]
 inc rax
 mov QWORD PTR [rbp+267360],rax
 xor edi,edi
 mov rsi,QWORD PTR [rbx]
 mov rdx,QWORD PTR [rbx+8]
 call read_exact
 jmp observe
write_journal:
 cmp QWORD PTR [rbp+266248],7
 je write_bundle
 cmp QWORD PTR [rbp+266248],5
 je write_bundle
 mov r8,r12
 mov r9,r13
 jmp write_capture
write_bundle:
 cmp QWORD PTR [rbp+267360],3
 jne internal_error
 call capture_slot
 mov r8,QWORD PTR [rbx]
 mov r9,QWORD PTR [rbx+8]
 cmp r9,rdx
 jne internal_error
write_capture:
 mov rax,QWORD PTR [rbp+266280]
 cmp rax,r9
 ja internal_error
 mov rdx,QWORD PTR [rbp+266368]
 mov rsi,r9
 sub rsi,rax
 cmp rdx,rsi
 ja internal_error
 lea rsi,[r8+rax]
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
 mov rax,QWORD PTR [rbp+266280]
 cmp rax,r13
 ja internal_error
 mov rdx,QWORD PTR [rbp+266368]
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
 mov rsi,QWORD PTR [rbp+266288]
 mov eax,77
 syscall
 jmp observe
release_root:
 call release_bundle
 mov rdi,QWORD PTR [rbp+267304]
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
 cmp QWORD PTR [rbp+WORK+8],10
 je emit_read_owner
 cmp QWORD PTR [rbp+WORK+8],9
 je emit_read_owner
 cmp QWORD PTR [rbp+266248],8
 je emit_read_owner
 cmp QWORD PTR [rbp+266248],7
 je emit_read_owner
 cmp QWORD PTR [rbp+266248],6
 jne emit_payload_ready
emit_read_owner:
 call release_payload
emit_payload_ready:
 call release_bundle
 cmp QWORD PTR [rbp+266352],16
 jb internal_error
 lea rsi,[rbp+262176]
 mov edx,16
 call write_stdout
 test rax,rax
 js observe
 mov rdx,QWORD PTR [rbp+266352]
 sub rdx,16
 cmp rdx,r13
 ja internal_error
 test rdx,rdx
 je observe
 mov rsi,r12
 call write_stdout
 jmp observe
emit_restore_profile:
 cmp QWORD PTR [rbp+266248],8
 jne internal_error
 cmp QWORD PTR [rbp+266240],9
 jne internal_error
 cmp QWORD PTR [rbp+266352],32
 jne internal_error
 cmp QWORD PTR [rbp+266360],0
 jne internal_error
 cmp DWORD PTR [rbp+262176],827476552
 jne internal_error
 cmp DWORD PTR [rbp+262180],0
 jne internal_error
 cmp QWORD PTR [rbp+262184],16
 jne internal_error
 test r14,r14
 js internal_error
 test r15,r15
 jns internal_error
 call release_payload
 call release_bundle
 lea rsi,[rbp+262176]
 mov edx,16
 call write_stdout
 test rax,rax
 js observe
 lea rsi,[rbp+131072]
 mov edx,16
 call write_stdout
 jmp observe
retain_loaded_body:
 cmp QWORD PTR [rbp+WORK+8],9
 jne retain_journal_load
 cmp QWORD PTR [rbp+WORK],109
 jne internal_error
 cmp QWORD PTR [rbp+WORK+RESTORE_COOKIE],RESTORE_ACTIVE
 jne internal_error
 test r14,r14
 js internal_error
 test r15,r15
 js internal_error
 jmp retain_load_ready
retain_journal_load:
 cmp QWORD PTR [rbp+266248],6
 jne internal_error
retain_load_ready:
 mov rax,QWORD PTR [rbp+266480]
 mov rdx,QWORD PTR [rbp+267360]
 cmp rax,rdx
 jne internal_error
 call capture_slot
 cmp rdx,67108864
 ja internal_error
 mov rax,QWORD PTR [rbp+266280]
 cmp rax,rdx
 jne internal_error
 mov rax,QWORD PTR [rbp+266288]
 cmp rax,rdx
 jne internal_error
 cmp r13,67108865
 jne internal_error
 test r12,r12
 je internal_error
 cmp QWORD PTR [rbx],0
 jne internal_error
 cmp QWORD PTR [rbx+8],0
 jne internal_error
 mov QWORD PTR [rbx],r12
 mov QWORD PTR [rbx+8],r13
 xor r12d,r12d
 xor r13d,r13d
 mov rax,QWORD PTR [rbp+267360]
 inc rax
 mov QWORD PTR [rbp+267360],rax
 xor eax,eax
 jmp observe
emit_loaded_bundle:
 cmp QWORD PTR [rbp+WORK+8],9
 jne emit_journal_load
 cmp QWORD PTR [rbp+WORK],9
 jne internal_error
 cmp QWORD PTR [rbp+WORK+RESTORE_COOKIE],0
 jne internal_error
 cmp QWORD PTR [rbp+WORK+BUNDLE_INDEX],2
 jne internal_error
 test r14,r14
 js internal_error
 jmp emit_load_ready
emit_journal_load:
 cmp QWORD PTR [rbp+266248],6
 jne internal_error
emit_load_ready:
 cmp QWORD PTR [rbp+267360],3
 jne internal_error
 test r15,r15
 jns internal_error
 test r12,r12
 jne internal_error
 test r13,r13
 jne internal_error
 xor r8d,r8d
 mov rdx,QWORD PTR [rbp+266456]
 cmp rdx,67108864
 ja internal_error
 cmp QWORD PTR [rbp+267312],0
 je internal_error
 mov r9,QWORD PTR [rbp+267320]
 cmp r9,67108865
 jne internal_error
 cmp rdx,r9
 ja internal_error
 mov rax,QWORD PTR [rbp+131072]
 cmp rdx,rax
 jne internal_error
 add r8,rdx
 mov rdx,QWORD PTR [rbp+266464]
 cmp rdx,67108864
 ja internal_error
 cmp QWORD PTR [rbp+267328],0
 je internal_error
 mov r9,QWORD PTR [rbp+267336]
 cmp r9,67108865
 jne internal_error
 cmp rdx,r9
 ja internal_error
 mov rax,QWORD PTR [rbp+131080]
 cmp rdx,rax
 jne internal_error
 add r8,rdx
 mov rdx,QWORD PTR [rbp+266472]
 cmp rdx,67108864
 ja internal_error
 cmp QWORD PTR [rbp+267344],0
 je internal_error
 mov r9,QWORD PTR [rbp+267352]
 cmp r9,67108865
 jne internal_error
 cmp rdx,r9
 ja internal_error
 mov rax,QWORD PTR [rbp+131088]
 cmp rdx,rax
 jne internal_error
 add r8,rdx
 cmp DWORD PTR [rbp+262176],827476552
 jne internal_error
 cmp DWORD PTR [rbp+262180],0
 jne internal_error
 mov r9,r8
 add r9,24
 mov rax,QWORD PTR [rbp+262184]
 cmp rax,r9
 jne internal_error
 mov r9,r8
 add r9,40
 mov rax,QWORD PTR [rbp+266352]
 cmp rax,r9
 jne internal_error
 lea rsi,[rbp+262176]
 mov edx,16
 call write_stdout
 test rax,rax
 js emit_bundle_done
 lea rsi,[rbp+131072]
 mov edx,24
 call write_stdout
 test rax,rax
 js emit_bundle_done
 mov rsi,QWORD PTR [rbp+267312]
 mov rdx,QWORD PTR [rbp+266456]
 call write_stdout
 test rax,rax
 js emit_bundle_done
 mov rsi,QWORD PTR [rbp+267328]
 mov rdx,QWORD PTR [rbp+266464]
 call write_stdout
 test rax,rax
 js emit_bundle_done
 mov rsi,QWORD PTR [rbp+267344]
 mov rdx,QWORD PTR [rbp+266472]
 call write_stdout
 test rax,rax
 js emit_bundle_done
emit_bundle_done:
 mov rbx,rax
 call release_bundle
 mov rax,rbx
 jmp observe
read_checkpoint_lengths:
 cmp QWORD PTR [rbp+266248],7
 jne internal_error
 cmp QWORD PTR [rbp+267360],0
 jne internal_error
 cmp QWORD PTR [rbp+267416],0
 jne internal_error
 cmp QWORD PTR [rbp+266784],0
 jne internal_error
 xor edi,edi
 lea rsi,[rbp+131072]
 mov edx,24
 call read_exact
 jmp observe
read_checkpoint_payload:
 cmp QWORD PTR [rbp+266248],7
 jne internal_error
 cmp QWORD PTR [rbp+266784],0
 jne internal_error
 cmp QWORD PTR [rbp+266688],67108864
 ja internal_error
 cmp QWORD PTR [rbp+266696],67108864
 ja internal_error
 cmp QWORD PTR [rbp+266704],67108864
 ja internal_error
 cmp QWORD PTR [rbp+266712],67108864
 ja internal_error
 cmp QWORD PTR [rbp+266720],67108864
 ja internal_error
 cmp QWORD PTR [rbp+266728],67108864
 ja internal_error
 mov r10,QWORD PTR [rbp+266736]
 call checkpoint_owner_slot
 mov rax,QWORD PTR [r10]
 mov r8,QWORD PTR [rbp+266480]
 cmp rax,r8
 jne internal_error
 mov rsi,QWORD PTR [rbp+266272]
 cmp rsi,rdx
 jne internal_error
 cmp QWORD PTR [rbx],0
 jne internal_error
 cmp QWORD PTR [rbx+8],0
 jne internal_error
 cmp QWORD PTR [rbp+266736],0
 jne checkpoint_allocate
 cmp QWORD PTR [rbp+266480],0
 jne checkpoint_allocate
 call release_payload
checkpoint_allocate:
 mov rsi,QWORD PTR [rbp+266272]
 test rsi,rsi
 je checkpoint_capture_read
 xor edi,edi
 mov edx,3
 mov r10d,34
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 cmp rax,-4095
 jae fatal_transport
 mov QWORD PTR [rbx],rax
 mov rsi,QWORD PTR [rbp+266272]
 mov QWORD PTR [rbx+8],rsi
checkpoint_capture_read:
 mov r10,QWORD PTR [rbp+266736]
 call checkpoint_owner_slot
 mov rax,QWORD PTR [r10]
 inc rax
 mov QWORD PTR [r10],rax
 xor edi,edi
 mov rsi,QWORD PTR [rbx]
 mov rdx,QWORD PTR [rbx+8]
 call read_exact
 jmp observe
compare_checkpoint_body:
 cmp QWORD PTR [rbp+266248],7
 jne internal_error
 cmp QWORD PTR [rbp+266240],81
 jne internal_error
 cmp QWORD PTR [rbp+266736],1
 jne internal_error
 cmp QWORD PTR [rbp+266784],0
 jne internal_error
 cmp QWORD PTR [rbp+267360],3
 jne internal_error
 cmp QWORD PTR [rbp+267416],3
 jne internal_error
 test r15,r15
 js internal_error
 xor r10d,r10d
 call checkpoint_owner_slot
 cmp rdx,67108864
 ja internal_error
 mov rsi,QWORD PTR [rbx+8]
 cmp rsi,rdx
 jne internal_error
 mov rdi,QWORD PTR [rbx]
 test rdx,rdx
 je checkpoint_empty_expected
 test rdi,rdi
 je internal_error
 jmp checkpoint_current_owner
checkpoint_empty_expected:
 test rdi,rdi
 jne internal_error
checkpoint_current_owner:
 mov rcx,QWORD PTR [rbp+266288]
 cmp rcx,67108864
 ja internal_error
 mov rax,QWORD PTR [rbp+266280]
 cmp rax,rcx
 jne internal_error
 cmp r13,67108865
 jne internal_error
 test r12,r12
 je internal_error
 mov rdx,r12
 lea r8,[rbp+266240]
 mov r9d,1024
 mov QWORD PTR [rbp+266784],1
 call _policy
 mov QWORD PTR [rbp+266784],0
 cmp rax,1
 ja internal_error
 mov rbx,rax
 call release_payload
 mov rax,rbx
 jmp observe
checkpoint_owner_slot:
 mov rcx,QWORD PTR [rbp+266480]
 cmp rcx,3
 jae internal_error
 mov rax,rcx
 add rax,rax
 add rax,rax
 add rax,rax
 mov rbx,rax
 add rbx,rbx
 test r10,r10
 je checkpoint_expected_slot
 cmp r10,1
 jne internal_error
 mov rdx,QWORD PTR [rbp+rax+266712]
 lea rbx,[rbp+rbx+267312]
 lea r10,[rbp+267360]
 ret
checkpoint_expected_slot:
 mov rdx,QWORD PTR [rbp+rax+266688]
 lea rbx,[rbp+rbx+267368]
 lea r10,[rbp+267416]
 ret
open_restore_leaf:
 cmp QWORD PTR [rbp+WORK],104
 jne internal_error
 cmp QWORD PTR [rbp+WORK+RESTORE_COOKIE],RESTORE_ACTIVE
 jne internal_error
 cmp QWORD PTR [rbp+WORK+FLAGS],0xA0800
 jne internal_error
 test r14,r14
 js internal_error
 test r15,r15
 jns internal_error
 cmp QWORD PTR [rbp+WORK+8],9
 jne open_restore_commitment
 cmp QWORD PTR [rbp+WORK+BUNDLE_INDEX],3
 jae internal_error
 jmp open_restore_ready
open_restore_commitment:
 cmp QWORD PTR [rbp+WORK+8],10
 jne internal_error
 cmp QWORD PTR [rbp+WORK+BUNDLE_INDEX],6
 jae internal_error
open_restore_ready:
 mov rdi,r14
 lea rsi,[rbp+COMPONENT]
 mov rdx,QWORD PTR [rbp+WORK+FLAGS]
 mov r10d,384
 mov eax,257
 syscall
 test rax,rax
 js observe
 mov r15,rax
 jmp observe
read_restore_chunk:
 cmp QWORD PTR [rbp+WORK+8],10
 jne internal_error
 cmp QWORD PTR [rbp+WORK],111
 jne internal_error
 cmp QWORD PTR [rbp+WORK+RESTORE_COOKIE],RESTORE_ACTIVE
 jne internal_error
 cmp QWORD PTR [rbp+WORK+BUNDLE_INDEX],6
 jae internal_error
 cmp QWORD PTR [rbp+WORK+IO_LENGTH],RESTORE_CHUNK_BYTES
 jne internal_error
 test r14,r14
 js internal_error
 test r15,r15
 js internal_error
 mov rax,QWORD PTR [rbp+WORK+32]
 cmp rax,67108864
 ja internal_error
 mov rdx,QWORD PTR [rbp+WORK+48]
 cmp rax,rdx
 jne internal_error
 mov rdx,QWORD PTR [rbp+WORK+40]
 cmp rdx,rax
 ja internal_error
 mov rdi,r15
 lea rsi,[rbp+COMPONENT]
 mov edx,RESTORE_CHUNK_BYTES
 xor eax,eax
 syscall
 jmp observe
emit_restore_commitments:
 cmp QWORD PTR [rbp+WORK+8],10
 jne internal_error
 cmp QWORD PTR [rbp+WORK],9
 jne internal_error
 cmp QWORD PTR [rbp+WORK+RESTORE_COOKIE],0
 jne internal_error
 cmp QWORD PTR [rbp+WORK+BUNDLE_INDEX],5
 jne internal_error
 cmp QWORD PTR [rbp+WORK+REPLYLEN],256
 jne internal_error
 cmp QWORD PTR [rbp+WORK+120],0
 jne internal_error
 cmp DWORD PTR [rbp+REPLY],827476552
 jne internal_error
 cmp DWORD PTR [rbp+REPLY+4],0
 jne internal_error
 cmp QWORD PTR [rbp+REPLY+8],240
 jne internal_error
 test r14,r14
 js internal_error
 test r15,r15
 jns internal_error
 call release_payload
 call release_bundle
 lea rsi,[rbp+REPLY]
 mov edx,16
 call write_stdout
 test rax,rax
 js observe
 lea rsi,[rbp+RESTORE_COMMITMENTS]
 mov edx,240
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
capture_slot:
 mov rcx,QWORD PTR [rbp+266480]
 cmp rcx,3
 jae internal_error
 mov rax,rcx
 add rax,rax
 add rax,rax
 add rax,rax
 mov rdx,QWORD PTR [rbp+rax+266456]
 mov rbx,rcx
 add rbx,rbx
 add rbx,rbx
 add rbx,rbx
 add rbx,rbx
 lea rbx,[rbp+rbx+267312]
 ret
release_payload:
 mov rdi,r12
 mov rsi,r13
 xor r12d,r12d
 xor r13d,r13d
 test rsi,rsi
 je release_payload_done
 mov eax,11
 syscall
release_payload_done:
 ret
release_bundle:
 call release_checkpoint_expected
 mov QWORD PTR [rbp+267360],0
 mov rdi,QWORD PTR [rbp+267312]
 mov rsi,QWORD PTR [rbp+267320]
 mov QWORD PTR [rbp+267312],0
 mov QWORD PTR [rbp+267320],0
 test rsi,rsi
 je release_bundle_next_0
 mov eax,11
 syscall
release_bundle_next_0:
 mov rdi,QWORD PTR [rbp+267328]
 mov rsi,QWORD PTR [rbp+267336]
 mov QWORD PTR [rbp+267328],0
 mov QWORD PTR [rbp+267336],0
 test rsi,rsi
 je release_bundle_next_1
 mov eax,11
 syscall
release_bundle_next_1:
 mov rdi,QWORD PTR [rbp+267344]
 mov rsi,QWORD PTR [rbp+267352]
 mov QWORD PTR [rbp+267344],0
 mov QWORD PTR [rbp+267352],0
 test rsi,rsi
 je release_bundle_next_2
 mov eax,11
 syscall
release_bundle_next_2:
 ret
release_checkpoint_expected:
 mov QWORD PTR [rbp+267416],0
 mov QWORD PTR [rbp+266784],0
 mov rdi,QWORD PTR [rbp+267368]
 mov rsi,QWORD PTR [rbp+267376]
 mov QWORD PTR [rbp+267368],0
 mov QWORD PTR [rbp+267376],0
 test rsi,rsi
 je release_expected_next_0
 mov eax,11
 syscall
release_expected_next_0:
 mov rdi,QWORD PTR [rbp+267384]
 mov rsi,QWORD PTR [rbp+267392]
 mov QWORD PTR [rbp+267384],0
 mov QWORD PTR [rbp+267392],0
 test rsi,rsi
 je release_expected_next_1
 mov eax,11
 syscall
release_expected_next_1:
 mov rdi,QWORD PTR [rbp+267400]
 mov rsi,QWORD PTR [rbp+267408]
 mov QWORD PTR [rbp+267400],0
 mov QWORD PTR [rbp+267408],0
 test rsi,rsi
 je release_expected_next_2
 mov eax,11
 syscall
release_expected_next_2:
 ret
ensure_payload:
 cmp rsi,r13
 jbe payload_ready
 mov QWORD PTR [rbp+267288],rsi
 xor edi,edi
 mov edx,3
 mov r10d,34
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 cmp rax,-4095
 jae payload_return
 mov QWORD PTR [rbp+267296],rax
 test r12,r12
 je payload_replace
 mov rdi,r12
 mov rsi,r13
 mov eax,11
 syscall
payload_replace:
 mov r12,QWORD PTR [rbp+267296]
 mov r13,QWORD PTR [rbp+267288]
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
 mov rdi,QWORD PTR [rbp+267304]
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
 call release_payload
 call release_bundle
finish_mapping:
 mov rbx,QWORD PTR [rbp+266376]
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
