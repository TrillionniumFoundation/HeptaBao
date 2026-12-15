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
.equ SHA_BATCH_SOURCE,648
.equ SHA_BATCH_OFFSET,656
.equ SHA_BATCH_BLOCKS,664
.equ RESTORE_SHA_BLOCK,197696
.equ FINISH_INTENT_LENGTH,704
.equ FINISH_CAPTURE_INDEX,712
.equ FINISH_COOKIE,720
.equ FINISH_ACTIVE,826692168
.equ FINISH_BORROWED_CALL,728
.equ FINISH_SAVED_ERROR,736
.equ FINISH_CLOSE_CONT,744
.equ FINISH_CLEAN_INDEX,752
.equ FINISH_INTENT_PREFIX,204800
.equ FINISH_MAX_INTENT_BYTES,8192
.equ FINISH_INTENT_PTR,160
.equ FINISH_INTENT_LEN,168
.equ FINISH_CAPTURE_COUNT,176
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
 cmp eax,40
 je sha_compress_batch
 cmp eax,41
 je read_finish_intent_length
 cmp eax,42
 je capture_finish_body
 cmp eax,43
 je compare_finish_snapshot
 cmp eax,44
 je write_finish_replacement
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
 cmp QWORD PTR [rbp+WORK+8],11
 je emit_read_owner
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
/* Four sealed captures precede the first finish method filesystem action.
 * Only complete intent input exposes its bounded prefix to HIA. */
read_finish_intent_length:
 cmp QWORD PTR [rbp+WORK+8],11
 jne internal_error
 cmp QWORD PTR [rbp+WORK],120
 jne internal_error
 cmp QWORD PTR [rbp+WORK+FINISH_COOKIE],FINISH_ACTIVE
 jne internal_error
 cmp QWORD PTR [rbp+WORK+FINISH_BORROWED_CALL],0
 jne internal_error
 test r14,r14
 js internal_error
 test r15,r15
 jns internal_error
 cmp QWORD PTR [rbp+CFG+EXPECTED_COUNT],0
 jne internal_error
 cmp QWORD PTR [rbp+CFG+FINISH_CAPTURE_COUNT],0
 jne internal_error
 cmp QWORD PTR [rbp+CFG+CAPTURE_COUNT],0
 jne internal_error
 cmp QWORD PTR [rbp+CFG+FINISH_INTENT_PTR],0
 jne internal_error
 cmp QWORD PTR [rbp+CFG+FINISH_INTENT_LEN],0
 jne internal_error
 cmp QWORD PTR [rbp+WORK+INIT_SNAPSHOT],67108864
 ja internal_error
 cmp QWORD PTR [rbp+WORK+INIT_LEDGER],67108864
 ja internal_error
 cmp QWORD PTR [rbp+WORK+INIT_JOURNAL],67108864
 ja internal_error
 xor edi,edi
 lea rsi,[rbp+COMPONENT]
 mov edx,8
 call read_exact
 jmp observe
capture_finish_body:
 cmp QWORD PTR [rbp+WORK+8],11
 jne internal_error
 cmp QWORD PTR [rbp+WORK],121
 jne internal_error
 cmp QWORD PTR [rbp+WORK+FINISH_COOKIE],FINISH_ACTIVE
 jne internal_error
 cmp QWORD PTR [rbp+WORK+FINISH_BORROWED_CALL],0
 jne internal_error
 test r14,r14
 js internal_error
 test r15,r15
 jns internal_error
 cmp QWORD PTR [rbp+CFG+EXPECTED_COUNT],0
 jne internal_error
 cmp QWORD PTR [rbp+WORK+FINISH_INTENT_LENGTH],67108864
 ja internal_error
 cmp QWORD PTR [rbp+WORK+INIT_SNAPSHOT],67108864
 ja internal_error
 cmp QWORD PTR [rbp+WORK+INIT_LEDGER],67108864
 ja internal_error
 cmp QWORD PTR [rbp+WORK+INIT_JOURNAL],67108864
 ja internal_error
 mov rax,QWORD PTR [rbp+WORK+FINISH_CAPTURE_INDEX]
 cmp rax,4
 jae internal_error
 mov rcx,QWORD PTR [rbp+CFG+FINISH_CAPTURE_COUNT]
 cmp rax,rcx
 jne internal_error
 test rax,rax
 je finish_select_intent
 sub rax,1
 mov rcx,QWORD PTR [rbp+CFG+CAPTURE_COUNT]
 cmp rax,rcx
 jne internal_error
 mov rbx,rax
 shl rax,3
 mov rdx,QWORD PTR [rbp+rax+WORK+INIT_SNAPSHOT]
 shl rbx,4
 lea rbx,[rbp+rbx+CFG+CAPTURE_SNAPSHOT_PTR]
 jmp finish_capture_shape
finish_select_intent:
 cmp QWORD PTR [rbp+CFG+CAPTURE_COUNT],0
 jne internal_error
 mov rdx,QWORD PTR [rbp+WORK+FINISH_INTENT_LENGTH]
 lea rbx,[rbp+CFG+FINISH_INTENT_PTR]
finish_capture_shape:
 mov rsi,QWORD PTR [rbp+WORK+32]
 cmp rsi,rdx
 jne internal_error
 cmp QWORD PTR [rbx],0
 jne internal_error
 cmp QWORD PTR [rbx+8],0
 jne internal_error
 cmp QWORD PTR [rbp+WORK+FINISH_CAPTURE_INDEX],0
 jne finish_capture_allocate
 call release_payload
finish_capture_allocate:
 mov rsi,QWORD PTR [rbp+WORK+32]
 test rsi,rsi
 je finish_capture_read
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
 mov rsi,QWORD PTR [rbp+WORK+32]
 mov QWORD PTR [rbx+8],rsi
finish_capture_read:
 mov rax,QWORD PTR [rbp+CFG+FINISH_CAPTURE_COUNT]
 inc rax
 mov QWORD PTR [rbp+CFG+FINISH_CAPTURE_COUNT],rax
 cmp QWORD PTR [rbp+WORK+FINISH_CAPTURE_INDEX],0
 je finish_capture_counted
 mov rax,QWORD PTR [rbp+CFG+CAPTURE_COUNT]
 inc rax
 mov QWORD PTR [rbp+CFG+CAPTURE_COUNT],rax
finish_capture_counted:
 xor edi,edi
 mov rsi,QWORD PTR [rbx]
 mov rdx,QWORD PTR [rbx+8]
 call read_exact
 cmp QWORD PTR [rbp+WORK+FINISH_CAPTURE_INDEX],0
 jne observe
 mov rcx,QWORD PTR [rbp+WORK+FINISH_INTENT_LENGTH]
 cmp rax,rcx
 jne observe
 mov r9,rax
 cmp rcx,8192
 jbe finish_prefix_ready
 mov ecx,8192
finish_prefix_ready:
 mov rsi,QWORD PTR [rbp+CFG+FINISH_INTENT_PTR]
 lea rdi,[rbp+FINISH_INTENT_PREFIX]
 cld
 rep movsb
 mov rax,r9
 jmp observe
/* The snapshot descriptor is already closed. The borrowed comparison is
 * performed by the actual HIA entry; native code supplies only its buffers. */
compare_finish_snapshot:
 cmp QWORD PTR [rbp+WORK+8],11
 jne internal_error
 cmp QWORD PTR [rbp+WORK],130
 jne internal_error
 cmp QWORD PTR [rbp+WORK+FINISH_COOKIE],FINISH_ACTIVE
 jne internal_error
 cmp QWORD PTR [rbp+WORK+FINISH_BORROWED_CALL],0
 jne internal_error
 test r14,r14
 js internal_error
 test r15,r15
 jns internal_error
 cmp QWORD PTR [rbp+CFG+EXPECTED_COUNT],0
 jne internal_error
 cmp QWORD PTR [rbp+CFG+FINISH_CAPTURE_COUNT],4
 jne internal_error
 cmp QWORD PTR [rbp+CFG+CAPTURE_COUNT],3
 jne internal_error
 cmp QWORD PTR [rbp+WORK+FINISH_CAPTURE_INDEX],4
 jne internal_error
 cmp QWORD PTR [rbp+WORK+FINISH_INTENT_LENGTH],8192
 ja internal_error
 cmp QWORD PTR [rbp+WORK+FINISH_INTENT_LENGTH],4
 jb internal_error
 mov rax,QWORD PTR [rbp+CFG+FINISH_INTENT_LEN]
 mov rdx,QWORD PTR [rbp+WORK+FINISH_INTENT_LENGTH]
 cmp rax,rdx
 jne internal_error
 cmp QWORD PTR [rbp+CFG+FINISH_INTENT_PTR],0
 je internal_error
 cmp r13,67108865
 jne internal_error
 test r12,r12
 je internal_error
 mov rsi,QWORD PTR [rbp+WORK+40]
 cmp rsi,67108864
 ja internal_error
 mov rdi,r12
 mov rdx,rbp
 mov ecx,262208
 lea r8,[rbp+WORK]
 mov r9d,1024
 mov QWORD PTR [rbp+WORK+FINISH_BORROWED_CALL],1
 call _restore_policy
 mov QWORD PTR [rbp+WORK+FINISH_BORROWED_CALL],0
 cmp rax,1
 ja internal_error
 mov rbx,rax
 call release_payload
 mov rax,rbx
 jmp observe
write_finish_replacement:
 cmp QWORD PTR [rbp+WORK+8],11
 jne internal_error
 cmp QWORD PTR [rbp+WORK],139
 jne internal_error
 cmp QWORD PTR [rbp+WORK+FINISH_COOKIE],FINISH_ACTIVE
 jne internal_error
 cmp QWORD PTR [rbp+WORK+FINISH_BORROWED_CALL],0
 jne internal_error
 test r14,r14
 js internal_error
 test r15,r15
 js internal_error
 cmp QWORD PTR [rbp+CFG+EXPECTED_COUNT],0
 jne internal_error
 cmp QWORD PTR [rbp+CFG+FINISH_CAPTURE_COUNT],4
 jne internal_error
 cmp QWORD PTR [rbp+CFG+CAPTURE_COUNT],3
 jne internal_error
 cmp QWORD PTR [rbp+WORK+FINISH_CAPTURE_INDEX],4
 jne internal_error
 test r12,r12
 jne internal_error
 test r13,r13
 jne internal_error
 call capture_slot
 cmp rdx,67108864
 ja internal_error
 mov rax,QWORD PTR [rbp+WORK+32]
 cmp rax,rdx
 jne internal_error
 mov r9,QWORD PTR [rbx+8]
 cmp r9,rdx
 jne internal_error
 mov r8,QWORD PTR [rbx]
 test r9,r9
 je finish_write_empty
 test r8,r8
 je internal_error
 jmp write_capture
finish_write_empty:
 test r8,r8
 jne internal_error
 jmp write_capture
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
sha_compress_batch:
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
sha256_compress_blocks:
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
 mov r12d,r8d
 ror r12d,6
 mov r13d,r8d
 ror r13d,11
 xor r12d,r13d
 mov r13d,r8d
 ror r13d,25
 xor r12d,r13d
 mov r13d,r9d
 xor r13d,r10d
 and r13d,r8d
 xor r13d,r10d
 add r12d,r13d
 add r12d,r11d
 mov r13d,DWORD PTR [rdi+rbp+0]
 add r12d,r13d
 mov r13d,DWORD PTR [rsp+rbp+0]
 add r12d,r13d
 mov r13d,eax
 ror r13d,2
 mov r14d,eax
 ror r14d,13
 xor r13d,r14d
 mov r14d,eax
 ror r14d,22
 xor r13d,r14d
 mov r14d,eax
 and r14d,ebx
 mov r15d,eax
 or r15d,ebx
 and r15d,ecx
 or r14d,r15d
 add r13d,r14d
 add edx,r12d
 mov r11d,r12d
 add r11d,r13d
 mov r12d,edx
 ror r12d,6
 mov r13d,edx
 ror r13d,11
 xor r12d,r13d
 mov r13d,edx
 ror r13d,25
 xor r12d,r13d
 mov r13d,r8d
 xor r13d,r9d
 and r13d,edx
 xor r13d,r9d
 add r12d,r13d
 add r12d,r10d
 mov r13d,DWORD PTR [rdi+rbp+4]
 add r12d,r13d
 mov r13d,DWORD PTR [rsp+rbp+4]
 add r12d,r13d
 mov r13d,r11d
 ror r13d,2
 mov r14d,r11d
 ror r14d,13
 xor r13d,r14d
 mov r14d,r11d
 ror r14d,22
 xor r13d,r14d
 mov r14d,r11d
 and r14d,eax
 mov r15d,r11d
 or r15d,eax
 and r15d,ebx
 or r14d,r15d
 add r13d,r14d
 add ecx,r12d
 mov r10d,r12d
 add r10d,r13d
 mov r12d,ecx
 ror r12d,6
 mov r13d,ecx
 ror r13d,11
 xor r12d,r13d
 mov r13d,ecx
 ror r13d,25
 xor r12d,r13d
 mov r13d,edx
 xor r13d,r8d
 and r13d,ecx
 xor r13d,r8d
 add r12d,r13d
 add r12d,r9d
 mov r13d,DWORD PTR [rdi+rbp+8]
 add r12d,r13d
 mov r13d,DWORD PTR [rsp+rbp+8]
 add r12d,r13d
 mov r13d,r10d
 ror r13d,2
 mov r14d,r10d
 ror r14d,13
 xor r13d,r14d
 mov r14d,r10d
 ror r14d,22
 xor r13d,r14d
 mov r14d,r10d
 and r14d,r11d
 mov r15d,r10d
 or r15d,r11d
 and r15d,eax
 or r14d,r15d
 add r13d,r14d
 add ebx,r12d
 mov r9d,r12d
 add r9d,r13d
 mov r12d,ebx
 ror r12d,6
 mov r13d,ebx
 ror r13d,11
 xor r12d,r13d
 mov r13d,ebx
 ror r13d,25
 xor r12d,r13d
 mov r13d,ecx
 xor r13d,edx
 and r13d,ebx
 xor r13d,edx
 add r12d,r13d
 add r12d,r8d
 mov r13d,DWORD PTR [rdi+rbp+12]
 add r12d,r13d
 mov r13d,DWORD PTR [rsp+rbp+12]
 add r12d,r13d
 mov r13d,r9d
 ror r13d,2
 mov r14d,r9d
 ror r14d,13
 xor r13d,r14d
 mov r14d,r9d
 ror r14d,22
 xor r13d,r14d
 mov r14d,r9d
 and r14d,r10d
 mov r15d,r9d
 or r15d,r10d
 and r15d,r11d
 or r14d,r15d
 add r13d,r14d
 add eax,r12d
 mov r8d,r12d
 add r8d,r13d
 mov r12d,eax
 ror r12d,6
 mov r13d,eax
 ror r13d,11
 xor r12d,r13d
 mov r13d,eax
 ror r13d,25
 xor r12d,r13d
 mov r13d,ebx
 xor r13d,ecx
 and r13d,eax
 xor r13d,ecx
 add r12d,r13d
 add r12d,edx
 mov r13d,DWORD PTR [rdi+rbp+16]
 add r12d,r13d
 mov r13d,DWORD PTR [rsp+rbp+16]
 add r12d,r13d
 mov r13d,r8d
 ror r13d,2
 mov r14d,r8d
 ror r14d,13
 xor r13d,r14d
 mov r14d,r8d
 ror r14d,22
 xor r13d,r14d
 mov r14d,r8d
 and r14d,r9d
 mov r15d,r8d
 or r15d,r9d
 and r15d,r10d
 or r14d,r15d
 add r13d,r14d
 add r11d,r12d
 mov edx,r12d
 add edx,r13d
 mov r12d,r11d
 ror r12d,6
 mov r13d,r11d
 ror r13d,11
 xor r12d,r13d
 mov r13d,r11d
 ror r13d,25
 xor r12d,r13d
 mov r13d,eax
 xor r13d,ebx
 and r13d,r11d
 xor r13d,ebx
 add r12d,r13d
 add r12d,ecx
 mov r13d,DWORD PTR [rdi+rbp+20]
 add r12d,r13d
 mov r13d,DWORD PTR [rsp+rbp+20]
 add r12d,r13d
 mov r13d,edx
 ror r13d,2
 mov r14d,edx
 ror r14d,13
 xor r13d,r14d
 mov r14d,edx
 ror r14d,22
 xor r13d,r14d
 mov r14d,edx
 and r14d,r8d
 mov r15d,edx
 or r15d,r8d
 and r15d,r9d
 or r14d,r15d
 add r13d,r14d
 add r10d,r12d
 mov ecx,r12d
 add ecx,r13d
 mov r12d,r10d
 ror r12d,6
 mov r13d,r10d
 ror r13d,11
 xor r12d,r13d
 mov r13d,r10d
 ror r13d,25
 xor r12d,r13d
 mov r13d,r11d
 xor r13d,eax
 and r13d,r10d
 xor r13d,eax
 add r12d,r13d
 add r12d,ebx
 mov r13d,DWORD PTR [rdi+rbp+24]
 add r12d,r13d
 mov r13d,DWORD PTR [rsp+rbp+24]
 add r12d,r13d
 mov r13d,ecx
 ror r13d,2
 mov r14d,ecx
 ror r14d,13
 xor r13d,r14d
 mov r14d,ecx
 ror r14d,22
 xor r13d,r14d
 mov r14d,ecx
 and r14d,edx
 mov r15d,ecx
 or r15d,edx
 and r15d,r8d
 or r14d,r15d
 add r13d,r14d
 add r9d,r12d
 mov ebx,r12d
 add ebx,r13d
 mov r12d,r9d
 ror r12d,6
 mov r13d,r9d
 ror r13d,11
 xor r12d,r13d
 mov r13d,r9d
 ror r13d,25
 xor r12d,r13d
 mov r13d,r10d
 xor r13d,r11d
 and r13d,r9d
 xor r13d,r11d
 add r12d,r13d
 add r12d,eax
 mov r13d,DWORD PTR [rdi+rbp+28]
 add r12d,r13d
 mov r13d,DWORD PTR [rsp+rbp+28]
 add r12d,r13d
 mov r13d,ebx
 ror r13d,2
 mov r14d,ebx
 ror r14d,13
 xor r13d,r14d
 mov r14d,ebx
 ror r14d,22
 xor r13d,r14d
 mov r14d,ebx
 and r14d,ecx
 mov r15d,ebx
 or r15d,ecx
 and r15d,edx
 or r14d,r15d
 add r13d,r14d
 add r8d,r12d
 mov eax,r12d
 add eax,r13d
 add rbp,32
 cmp rbp,256
 jb sha256_rounds
 mov rsi,QWORD PTR [rsp+272]
 mov r12d,DWORD PTR [rsi+0]
 add eax,r12d
 mov DWORD PTR [rsi+0],eax
 mov r12d,DWORD PTR [rsi+4]
 add ebx,r12d
 mov DWORD PTR [rsi+4],ebx
 mov r12d,DWORD PTR [rsi+8]
 add ecx,r12d
 mov DWORD PTR [rsi+8],ecx
 mov r12d,DWORD PTR [rsi+12]
 add edx,r12d
 mov DWORD PTR [rsi+12],edx
 mov r12d,DWORD PTR [rsi+16]
 add r8d,r12d
 mov DWORD PTR [rsi+16],r8d
 mov r12d,DWORD PTR [rsi+20]
 add r9d,r12d
 mov DWORD PTR [rsi+20],r9d
 mov r12d,DWORD PTR [rsi+24]
 add r10d,r12d
 mov DWORD PTR [rsi+24],r10d
 mov r12d,DWORD PTR [rsi+28]
 add r11d,r12d
 mov DWORD PTR [rsi+28],r11d
 mov rdi,QWORD PTR [rsp+256]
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
.long 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5
.long 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174
.long 0xe49b69c1,0xefbe4786,0xfc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da
.long 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x6ca6351,0x14292967
.long 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85
.long 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070
.long 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3
.long 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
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
 call release_finish_intent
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
release_finish_intent:
 mov QWORD PTR [rbp+CFG+FINISH_CAPTURE_COUNT],0
 mov QWORD PTR [rbp+WORK+FINISH_BORROWED_CALL],0
 mov rdi,QWORD PTR [rbp+CFG+FINISH_INTENT_PTR]
 mov rsi,QWORD PTR [rbp+CFG+FINISH_INTENT_LEN]
 mov QWORD PTR [rbp+CFG+FINISH_INTENT_PTR],0
 mov QWORD PTR [rbp+CFG+FINISH_INTENT_LEN],0
 test rsi,rsi
 je release_finish_done
 mov eax,11
 syscall
release_finish_done:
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
