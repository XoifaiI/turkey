/*
 * aegis128_vaes256.S - AEGIS-128L, AEGIS-128X2 and AEGIS-128X4 (RFC 10032) with 256-bit VAES and
 * AVX2, for CPUs without AVX-512 (MIT OR Apache-2.0).
 *
 *   - AEGIS-128L: 4 YMM (ymm0..5 only, so no Win64 xmm6..15 saves); absorb and the MAC above
 *     512 B use 8 XMM.
 *   - AEGIS-128X2: 8 YMM with a period-2 register rotation.
 *   - AEGIS-128X4: two 128X2-style pairs. Streaming runs them in 8 KiB (64-block) tiles so both
 *     passes hit L1D. Oneshot calls up to 8 KiB run pair 0 and then pair 1 without a state on
 *     the stack.
 *
 * State layouts (64-byte aligned):
 *   aegis128l_state_t  : s[0..7][16]  (128 B, stride 16)
 *   aegis128x2_state_t : s[0..7][32]  (256 B, stride 32)
 *   aegis128x4_state_t : s[0..7][64]  (512 B, stride 64: pairA=+0, pairB=+32)
 */

#include "x86_asm_abi.inc"

RODATA_SECTION
.p2align 5
.L_c0:
    .byte 0x00,0x01,0x01,0x02,0x03,0x05,0x08,0x0d,0x15,0x22,0x37,0x59,0x90,0xe9,0x79,0x62
    .byte 0x00,0x01,0x01,0x02,0x03,0x05,0x08,0x0d,0x15,0x22,0x37,0x59,0x90,0xe9,0x79,0x62
.p2align 5
.L_c1:
    .byte 0xdb,0x3d,0x18,0x55,0x6d,0xc2,0x2f,0xf1,0x20,0x11,0x31,0x42,0x73,0xb5,0x28,0xdd
    .byte 0xdb,0x3d,0x18,0x55,0x6d,0xc2,0x2f,0xf1,0x20,0x11,0x31,0x42,0x73,0xb5,0x28,0xdd
.p2align 5
.L_ctx_x2:
    .long 0x00000100,0,0,0, 0x00000101,0,0,0
.p2align 5
.L_ctx_x4a:
    .long 0x00000300,0,0,0, 0x00000301,0,0,0
.p2align 5
.L_ctx_x4b:
    .long 0x00000302,0,0,0, 0x00000303,0,0,0
/* 128 x 0xff followed by 128 x 0x00: at (.L_mask + 128 - len), bytes [0..len-1]=0xff. */
.p2align 5
.L_mask:
    .fill 128, 1, 0xff
    .fill 128, 1, 0x00

/* Wipes, frame helpers and public-length byte copies */
.macro WIPE_Y0_5
    .irp r,0,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
    vzeroupper
.endm

.macro ENTER_VEX pad_bytes
#if ABI_WIN64
    subq       $(\pad_bytes + 168), %rsp
    SAVE_XMMS_WIN64 \pad_bytes
#else
.if \pad_bytes > 0
    subq       $(\pad_bytes + 8), %rsp
.endif
#endif
.endm

.macro WIPE_PAD pad_bytes
    vpxor      %xmm0, %xmm0, %xmm0
.if \pad_bytes >= 32
    vmovdqu    %ymm0,   0(%rsp)
.endif
.if \pad_bytes >= 64
    vmovdqu    %ymm0,  32(%rsp)
.endif
.if \pad_bytes >= 96
    vmovdqu    %ymm0,  64(%rsp)
.endif
.if \pad_bytes >= 128
    vmovdqu    %ymm0,  96(%rsp)
.endif
.if \pad_bytes >= 256
    vmovdqu    %ymm0, 128(%rsp)
    vmovdqu    %ymm0, 160(%rsp)
    vmovdqu    %ymm0, 192(%rsp)
    vmovdqu    %ymm0, 224(%rsp)
.endif
.if \pad_bytes >= 320
    vmovdqu    %ymm0, 256(%rsp)
    vmovdqu    %ymm0, 288(%rsp)
.endif
.endm

.macro LEAVE_VEX pad_bytes
    WIPE_PAD \pad_bytes
    .irp r,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 \pad_bytes
    addq       $(\pad_bytes + 168), %rsp
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
.if \pad_bytes > 0
    addq       $(\pad_bytes + 8), %rsp
.endif
#endif
    vzeroupper
    ret
.endm

/* Oneshot prologue without xmm6..15 saves, for 128L code that uses only ymm0..5. */
.macro ONESHOT_ENTER_Y0_5 pad_bytes
    pushq      %rbp
    movq       %rsp, %rbp
    pushq      %rbx
    pushq      %r12
    pushq      %r13
    pushq      %r14
#if ABI_WIN64
    pushq      %rdi
    pushq      %rsi
    subq       $(\pad_bytes + 8), %rsp
    movq       %rcx, %rdi
    movq       %rdx, %rsi
    movq       %r8,  %r11
    movq       %r9,  %rcx
    movq       48(%rbp), %r8
    movq       56(%rbp), %r9
    movq       64(%rbp), %r12
    movq       72(%rbp), %rdx
    movq       80(%rbp), %r13
#else
    subq       $(\pad_bytes + 8), %rsp
    movq       %rdx, %r11
    movq       16(%rbp), %r12
    movq       24(%rbp), %rdx
    movq       32(%rbp), %r13
#endif
.endm

.macro ONESHOT_LEAVE_Y0_5 pad_bytes
    WIPE_PAD \pad_bytes
    WIPE_Y0_5
    addq       $(\pad_bytes + 8), %rsp
#if ABI_WIN64
    popq       %rsi
    popq       %rdi
#endif
    popq       %r14
    popq       %r13
    popq       %r12
    popq       %rbx
    popq       %rbp
    ret
.endm

.macro ONESHOT_ENTER_VEX pad_bytes
    pushq      %rbp
    movq       %rsp, %rbp
    pushq      %rbx
    pushq      %r12
    pushq      %r13
    pushq      %r14
    pushq      %r15
#if ABI_WIN64
    pushq      %rdi
    pushq      %rsi
    subq       $(\pad_bytes + 168), %rsp
    SAVE_XMMS_WIN64 \pad_bytes
    movq       %rcx, %rdi
    movq       %rdx, %rsi
    movq       %r8,  %r11
    movq       %r9,  %rcx
    movq       48(%rbp), %r8
    movq       56(%rbp), %r9
    movq       64(%rbp), %r12
    movq       72(%rbp), %rdx
    movq       80(%rbp), %r13
#else
    subq       $(\pad_bytes + 8), %rsp
    movq       %rdx, %r11
    movq       16(%rbp), %r12
    movq       24(%rbp), %rdx
    movq       32(%rbp), %r13
#endif
.endm

.macro ONESHOT_LEAVE_VEX pad_bytes
    WIPE_PAD \pad_bytes
    ONESHOT_LEAVE_VEX_NOWIPE \pad_bytes
.endm

.macro ONESHOT_LEAVE_VEX_NOWIPE pad_bytes
    .irp r,0,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 \pad_bytes
    addq       $(\pad_bytes + 168), %rsp
    popq       %rsi
    popq       %rdi
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
    addq       $(\pad_bytes + 8), %rsp
#endif
    popq       %r15
    popq       %r14
    popq       %r13
    popq       %r12
    popq       %rbx
    popq       %rbp
    vzeroupper
    ret
.endm

/* Public-length byte copies (clobbers dst, src, rax, r14). */
.macro COPY_BYTES_31 dst, src, len, pfx
    testq      $16, \len
    jz         \pfx\()_8
    movq       0(\src), %rax
    movq       8(\src), %r14
    movq       %rax, 0(\dst)
    movq       %r14, 8(\dst)
    addq       $16, \src
    addq       $16, \dst
\pfx\()_8:
    testq      $8, \len
    jz         \pfx\()_4
    movq       0(\src), %rax
    movq       %rax, 0(\dst)
    addq       $8, \src
    addq       $8, \dst
\pfx\()_4:
    testq      $4, \len
    jz         \pfx\()_2
    movl       0(\src), %eax
    movl       %eax, 0(\dst)
    addq       $4, \src
    addq       $4, \dst
\pfx\()_2:
    testq      $2, \len
    jz         \pfx\()_1
    movzwl     0(\src), %eax
    movw       %ax, 0(\dst)
    addq       $2, \src
    addq       $2, \dst
\pfx\()_1:
    testq      $1, \len
    jz         \pfx\()_d
    movzbl     0(\src), %eax
    movb       %al, 0(\dst)
\pfx\()_d:
.endm

.macro COPY_BYTES_63 dst, src, len, pfx
    testq      $32, \len
    jz         \pfx\()_16
    movq        0(\src), %rax
    movq        8(\src), %r14
    movq       %rax,  0(\dst)
    movq       %r14,  8(\dst)
    movq       16(\src), %rax
    movq       24(\src), %r14
    movq       %rax, 16(\dst)
    movq       %r14, 24(\dst)
    addq       $32, \src
    addq       $32, \dst
\pfx\()_16:
    COPY_BYTES_31 \dst, \src, \len, \pfx
.endm

.macro COPY_BYTES_127 dst, src, len, pfx
    testq      $64, \len
    jz         \pfx\()_32
    movq        0(\src), %rax
    movq        8(\src), %r14
    movq       %rax,  0(\dst)
    movq       %r14,  8(\dst)
    movq       16(\src), %rax
    movq       24(\src), %r14
    movq       %rax, 16(\dst)
    movq       %r14, 24(\dst)
    movq       32(\src), %rax
    movq       40(\src), %r14
    movq       %rax, 32(\dst)
    movq       %r14, 40(\dst)
    movq       48(\src), %rax
    movq       56(\src), %r14
    movq       %rax, 48(\dst)
    movq       %r14, 56(\dst)
    addq       $64, \src
    addq       $64, \dst
\pfx\()_32:
    COPY_BYTES_63 \dst, \src, \len, \pfx
.endm

/* AEGIS-128L (4 YMM, 8 XMM for absorb) */
.macro L128_Y4_LOAD base
    vmovdqu      0(\base), %xmm0
    vinserti128 $1,  64(\base), %ymm0, %ymm0
    vmovdqu     16(\base), %xmm1
    vinserti128 $1,  80(\base), %ymm1, %ymm1
    vmovdqu     32(\base), %xmm2
    vinserti128 $1,  96(\base), %ymm2, %ymm2
    vmovdqu     48(\base), %xmm3
    vinserti128 $1, 112(\base), %ymm3, %ymm3
.endm

.macro L128_Y4_STORE base
    vmovdqu    %xmm0,   0(\base)
    vextracti128 $1, %ymm0,  64(\base)
    vmovdqu    %xmm1,  16(\base)
    vextracti128 $1, %ymm1,  80(\base)
    vmovdqu    %xmm2,  32(\base)
    vextracti128 $1, %ymm2,  96(\base)
    vmovdqu    %xmm3,  48(\base)
    vextracti128 $1, %ymm3, 112(\base)
.endm

.macro L128_Y4_UPD mreg
    vperm2i128 $0x01, %ymm3, %ymm3, %ymm5
    vaesenc    %ymm\mreg, %ymm5, %ymm5
    vaesenc    %ymm3, %ymm2, %ymm3
    vaesenc    %ymm2, %ymm1, %ymm2
    vaesenc    %ymm1, %ymm0, %ymm1
    vpxor      %ymm5, %ymm0, %ymm0
.endm

.macro L128_Y4_ENC_STEP outp, inp, off
    vperm2i128 $0x01, %ymm2, %ymm2, %ymm4
    vpand      %ymm2, %ymm3, %ymm5
    vpxor      %ymm1, %ymm4, %ymm4
    vpxor      %ymm5, %ymm4, %ymm4
    vmovdqu    (\off)(\inp), %ymm5
    vpxor      %ymm5, %ymm4, %ymm4
    vmovdqu    %ymm4, (\off)(\outp)
    vperm2i128 $0x01, %ymm3, %ymm3, %ymm4
    vaesenc    %ymm5, %ymm4, %ymm4
    vaesenc    %ymm3, %ymm2, %ymm3
    vaesenc    %ymm2, %ymm1, %ymm2
    vaesenc    %ymm1, %ymm0, %ymm1
    vpxor      %ymm4, %ymm0, %ymm0
.endm

.macro L128_Y4_DEC_STEP outp, inp, off
    vmovdqu    (\off)(\inp), %ymm5
    vperm2i128 $0x01, %ymm2, %ymm2, %ymm4
    vpxor      %ymm5, %ymm4, %ymm4
    vpand      %ymm2, %ymm3, %ymm5
    vpxor      %ymm1, %ymm5, %ymm5
    vpxor      %ymm4, %ymm5, %ymm5
    vmovdqu    %ymm5, (\off)(\outp)
    vperm2i128 $0x01, %ymm3, %ymm3, %ymm4
    vaesenc    %ymm0, %ymm4, %ymm4
    vaesenc    %ymm3, %ymm2, %ymm3
    vaesenc    %ymm2, %ymm1, %ymm2
    vaesenc    %ymm1, %ymm0, %ymm1
    vpxor      %ymm5, %ymm4, %ymm0
.endm

/* Build 128L state in ymm0..3 using only ymm0..5. */
.macro L128_Y4_INIT key_reg, nonce_reg
    vmovdqu    (\key_reg), %xmm4
    vmovdqu    (\nonce_reg), %xmm5
    vpxor      %xmm5, %xmm4, %xmm0
    vinserti128 $1, %xmm0, %ymm0, %ymm0
    vmovdqa    .L_c1(%rip), %xmm1
    vpxor      .L_c0(%rip), %xmm4, %xmm3
    vinserti128 $1, %xmm3, %ymm1, %ymm1
    vmovdqa    %ymm1, %ymm3
    vinserti128 $1, %xmm4, %ymm5, %ymm5
    vpxor      .L_c1(%rip), %xmm4, %xmm4
    vmovdqa    .L_c0(%rip), %xmm2
    vinserti128 $1, %xmm4, %ymm2, %ymm2
    vmovdqa    %ymm5, %ymm4
    .rept 10
    L128_Y4_UPD 4
    .endr
.endm

.macro L128_Y4_FIN tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    vmovq      \ad_bits, %xmm4
    vpinsrq    $1, \msg_bits, %xmm4, %xmm4
    vpxor      %xmm2, %xmm4, %xmm4
    vinserti128 $1, %xmm4, %ymm4, %ymm4
    .rept 7
    L128_Y4_UPD 4
    .endr
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxor      %ymm0, %ymm1, %ymm4
    vpxor      %ymm2, %ymm4, %ymm4
    vextracti128 $1, %ymm4, %xmm5
    vpxor      %xmm5, %xmm4, %xmm4
    vpxor      %xmm3, %xmm4, %xmm4
    vmovdqu    %xmm4, (\tag_reg)
    jmp        \lbl_done
\lbl_32:
    vpxor      %ymm0, %ymm1, %ymm4
    vpxor      %ymm2, %ymm3, %ymm5
    vpxor      %ymm5, %ymm4, %ymm4
    vmovdqu    %ymm4, (\tag_reg)
\lbl_done:
.endm

/* 8-XMM absorb step (state xmm0..7, scratch xmm8..9). */
.macro L128_X8_ABS_STEP src_reg, off
    vmovdqu    (\off)(\src_reg), %xmm8
    vmovdqu    (\off+16)(\src_reg), %xmm9
    vaesenc    %xmm8, %xmm7, %xmm8
    vaesenc    %xmm9, %xmm3, %xmm9
    vaesenc    %xmm7, %xmm6, %xmm7
    vaesenc    %xmm3, %xmm2, %xmm3
    vaesenc    %xmm6, %xmm5, %xmm6
    vaesenc    %xmm2, %xmm1, %xmm2
    vaesenc    %xmm5, %xmm4, %xmm5
    vaesenc    %xmm1, %xmm0, %xmm1
    vpxor      %xmm8, %xmm0, %xmm0
    vpxor      %xmm9, %xmm4, %xmm4
.endm

FUNC_BEGIN(turkey_aegis128l_init_vaes256)
    L128_Y4_INIT ARG2, ARG3
    L128_Y4_STORE ARG1
    WIPE_Y0_5
    ret
FUNC_END(turkey_aegis128l_init_vaes256)

FUNC_BEGIN(turkey_aegis128l_absorb_vaes256)
    testq      ARG3, ARG3
    jz         .L_128la_ret
#if ABI_WIN64
    subq       $72, %rsp
    vmovdqu    %xmm6,  0(%rsp)
    vmovdqu    %xmm7, 16(%rsp)
    vmovdqu    %xmm8, 32(%rsp)
    vmovdqu    %xmm9, 48(%rsp)
#endif
    vmovdqu      0(ARG1), %xmm0
    vmovdqu     16(ARG1), %xmm1
    vmovdqu     32(ARG1), %xmm2
    vmovdqu     48(ARG1), %xmm3
    vmovdqu     64(ARG1), %xmm4
    vmovdqu     80(ARG1), %xmm5
    vmovdqu     96(ARG1), %xmm6
    vmovdqu    112(ARG1), %xmm7
    cmpq       $4, ARG3
    jb         .L_128la_1
.p2align 5
.L_128la_4:
    L128_X8_ABS_STEP ARG2,  0
    L128_X8_ABS_STEP ARG2, 32
    L128_X8_ABS_STEP ARG2, 64
    L128_X8_ABS_STEP ARG2, 96
    addq       $128, ARG2
    subq       $4, ARG3
    cmpq       $4, ARG3
    jae        .L_128la_4
.L_128la_1:
    testq      ARG3, ARG3
    jz         .L_128la_done
.L_128la_1l:
    L128_X8_ABS_STEP ARG2, 0
    addq       $32, ARG2
    subq       $1, ARG3
    jnz        .L_128la_1l
.L_128la_done:
    vmovdqu    %xmm0,   0(ARG1)
    vmovdqu    %xmm1,  16(ARG1)
    vmovdqu    %xmm2,  32(ARG1)
    vmovdqu    %xmm3,  48(ARG1)
    vmovdqu    %xmm4,  64(ARG1)
    vmovdqu    %xmm5,  80(ARG1)
    vmovdqu    %xmm6,  96(ARG1)
    vmovdqu    %xmm7, 112(ARG1)
    .irp r,0,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    vmovdqu     0(%rsp), %xmm6
    vmovdqu    16(%rsp), %xmm7
    vmovdqu    32(%rsp), %xmm8
    vmovdqu    48(%rsp), %xmm9
    addq       $72, %rsp
#else
    .irp r,6,7,8,9
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#endif
.L_128la_ret:
    ret
FUNC_END(turkey_aegis128l_absorb_vaes256)

FUNC_BEGIN(turkey_aegis128l_enc_vaes256)
    testq      ARG4, ARG4
    jz         .L_128le_ret
    L128_Y4_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_128le_1
.p2align 5
.L_128le_4:
    L128_Y4_ENC_STEP ARG2, ARG3,  0
    L128_Y4_ENC_STEP ARG2, ARG3, 32
    L128_Y4_ENC_STEP ARG2, ARG3, 64
    L128_Y4_ENC_STEP ARG2, ARG3, 96
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_128le_4
.L_128le_1:
    testq      ARG4, ARG4
    jz         .L_128le_done
.L_128le_1l:
    L128_Y4_ENC_STEP ARG2, ARG3, 0
    addq       $32, ARG2
    addq       $32, ARG3
    subq       $1, ARG4
    jnz        .L_128le_1l
.L_128le_done:
    L128_Y4_STORE ARG1
    WIPE_Y0_5
.L_128le_ret:
    ret
FUNC_END(turkey_aegis128l_enc_vaes256)

FUNC_BEGIN(turkey_aegis128l_dec_vaes256)
    testq      ARG4, ARG4
    jz         .L_128ld_ret
    L128_Y4_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_128ld_1
.p2align 5
.L_128ld_4:
    L128_Y4_DEC_STEP ARG2, ARG3,  0
    L128_Y4_DEC_STEP ARG2, ARG3, 32
    L128_Y4_DEC_STEP ARG2, ARG3, 64
    L128_Y4_DEC_STEP ARG2, ARG3, 96
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_128ld_4
.L_128ld_1:
    testq      ARG4, ARG4
    jz         .L_128ld_done
.L_128ld_1l:
    L128_Y4_DEC_STEP ARG2, ARG3, 0
    addq       $32, ARG2
    addq       $32, ARG3
    subq       $1, ARG4
    jnz        .L_128ld_1l
.L_128ld_done:
    L128_Y4_STORE ARG1
    WIPE_Y0_5
.L_128ld_ret:
    ret
FUNC_END(turkey_aegis128l_dec_vaes256)

FUNC_BEGIN(turkey_aegis128l_dec_partial_vaes256)
    pushq      %r14
    subq       $40, %rsp
    L128_Y4_LOAD ARG1
    vpxor      %xmm4, %xmm4, %xmm4
    vmovdqu    %ymm4, 0(%rsp)
    movq       %rsp, %r10
    movq       ARG3, %r11
    COPY_BYTES_31 %r10, %r11, ARG4, .L_128ldp_in
    vperm2i128 $0x01, %ymm2, %ymm2, %ymm4
    vpand      %ymm2, %ymm3, %ymm5
    vpxor      %ymm1, %ymm4, %ymm4
    vpxor      %ymm5, %ymm4, %ymm4
    vpxor      0(%rsp), %ymm4, %ymm4
    leaq       (.L_mask + 128)(%rip), %rax
    subq       ARG4, %rax
    vpand      0(%rax), %ymm4, %ymm4
    vmovdqu    %ymm4, 0(%rsp)
    movq       ARG2, %r10
    movq       %rsp, %r11
    COPY_BYTES_31 %r10, %r11, ARG4, .L_128ldp_out
    L128_Y4_UPD 4
    L128_Y4_STORE ARG1
    vpxor      %xmm0, %xmm0, %xmm0
    vmovdqu    %ymm0, 0(%rsp)
    WIPE_Y0_5
    addq       $40, %rsp
    popq       %r14
    ret
FUNC_END(turkey_aegis128l_dec_partial_vaes256)

FUNC_BEGIN(turkey_aegis128l_finalize_vaes256)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    L128_Y4_LOAD ARG1
    L128_Y4_FIN ARG2, ARG3, ARG4, %r10, .L_128lf_32, .L_128lf_d
    L128_Y4_STORE ARG1
    WIPE_Y0_5
    ret
FUNC_END(turkey_aegis128l_finalize_vaes256)

FUNC_BEGIN(turkey_aegis128l_finalize_mac_vaes256)
    leaq       0(, ARG3, 8), %r10
    L128_Y4_LOAD ARG1
    L128_Y4_FIN ARG2, ARG3, ARG4, %r10, .L_128lfm_32, .L_128lfm_d
    L128_Y4_STORE ARG1
    WIPE_Y0_5
    ret
FUNC_END(turkey_aegis128l_finalize_mac_vaes256)

FUNC_BEGIN(turkey_aegis128l_seal_oneshot_vaes256)
    ONESHOT_ENTER_Y0_5 32
    L128_Y4_INIT %rcx, %r8

    movq       %r12, %r10
    shrq       $5, %r10
    jz         .L_128ls_ar
.p2align 5
.L_128ls_al:
    vmovdqu    (%r9), %ymm4
    L128_Y4_UPD 4
    addq       $32, %r9
    subq       $1, %r10
    jnz        .L_128ls_al
.L_128ls_ar:
    movq       %r12, %r10
    andq       $31, %r10
    jz         .L_128ls_pt
    vpxor      %xmm4, %xmm4, %xmm4
    vmovdqu    %ymm4, 0(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_31 %rbx, %r9, %r10, .L_128ls_ac
    vmovdqu    0(%rsp), %ymm4
    L128_Y4_UPD 4

.L_128ls_pt:
    movq       %r13, %r10
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_128ls_p1
.p2align 5
.L_128ls_p4:
    L128_Y4_ENC_STEP %rdi, %rdx,  0
    L128_Y4_ENC_STEP %rdi, %rdx, 32
    L128_Y4_ENC_STEP %rdi, %rdx, 64
    L128_Y4_ENC_STEP %rdi, %rdx, 96
    addq       $128, %rdi
    addq       $128, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_128ls_p4
.L_128ls_p1:
    testq      %r10, %r10
    jz         .L_128ls_pr
.L_128ls_p1l:
    L128_Y4_ENC_STEP %rdi, %rdx, 0
    addq       $32, %rdi
    addq       $32, %rdx
    subq       $1, %r10
    jnz        .L_128ls_p1l
.L_128ls_pr:
    movq       %r13, %r10
    andq       $31, %r10
    jz         .L_128ls_fin
    vpxor      %xmm4, %xmm4, %xmm4
    vmovdqu    %ymm4, 0(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_31 %rbx, %rdx, %r10, .L_128ls_pi
    L128_Y4_ENC_STEP %rsp, %rsp, 0
    movq       %rsp, %rbx
    COPY_BYTES_31 %rdi, %rbx, %r10, .L_128ls_po

.L_128ls_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    L128_Y4_FIN %rsi, %r11, %r12, %r13, .L_128ls_f32, .L_128ls_fd
    ONESHOT_LEAVE_Y0_5 32
FUNC_END(turkey_aegis128l_seal_oneshot_vaes256)

FUNC_BEGIN(turkey_aegis128l_open_oneshot_vaes256)
    ONESHOT_ENTER_Y0_5 32
    L128_Y4_INIT %rcx, %r8

    movq       %r12, %r10
    shrq       $5, %r10
    jz         .L_128lo_ar
.p2align 5
.L_128lo_al:
    vmovdqu    (%r9), %ymm4
    L128_Y4_UPD 4
    addq       $32, %r9
    subq       $1, %r10
    jnz        .L_128lo_al
.L_128lo_ar:
    movq       %r12, %r10
    andq       $31, %r10
    jz         .L_128lo_ct
    vpxor      %xmm4, %xmm4, %xmm4
    vmovdqu    %ymm4, 0(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_31 %rbx, %r9, %r10, .L_128lo_ac
    vmovdqu    0(%rsp), %ymm4
    L128_Y4_UPD 4

.L_128lo_ct:
    movq       %r13, %r10
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_128lo_p1
.p2align 5
.L_128lo_p4:
    L128_Y4_DEC_STEP %rdi, %rdx,  0
    L128_Y4_DEC_STEP %rdi, %rdx, 32
    L128_Y4_DEC_STEP %rdi, %rdx, 64
    L128_Y4_DEC_STEP %rdi, %rdx, 96
    addq       $128, %rdi
    addq       $128, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_128lo_p4
.L_128lo_p1:
    testq      %r10, %r10
    jz         .L_128lo_pr
.L_128lo_p1l:
    L128_Y4_DEC_STEP %rdi, %rdx, 0
    addq       $32, %rdi
    addq       $32, %rdx
    subq       $1, %r10
    jnz        .L_128lo_p1l
.L_128lo_pr:
    movq       %r13, %r10
    andq       $31, %r10
    jz         .L_128lo_fin
    vpxor      %xmm4, %xmm4, %xmm4
    vmovdqu    %ymm4, 0(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_31 %rbx, %rdx, %r10, .L_128lo_ci
    vperm2i128 $0x01, %ymm2, %ymm2, %ymm4
    vpand      %ymm2, %ymm3, %ymm5
    vpxor      %ymm1, %ymm4, %ymm4
    vpxor      %ymm5, %ymm4, %ymm4
    vpxor      0(%rsp), %ymm4, %ymm4
    leaq       (.L_mask + 128)(%rip), %rax
    subq       %r10, %rax
    vpand      0(%rax), %ymm4, %ymm4
    vmovdqu    %ymm4, 0(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_31 %rdi, %rbx, %r10, .L_128lo_co
    L128_Y4_UPD 4

.L_128lo_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    L128_Y4_FIN %rsi, %r11, %r12, %r13, .L_128lo_f32, .L_128lo_fd
    ONESHOT_LEAVE_Y0_5 32
FUNC_END(turkey_aegis128l_open_oneshot_vaes256)

FUNC_BEGIN(turkey_aegis128l_mac_oneshot_vaes256)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    movq       %r10, %r11
    cmpq       $512, %r10
    ja         .L_128lm_big

    /* Up to 512 B: ymm0..5 only, no Win64 saves, no stack when the length is a whole block. */
    L128_Y4_LOAD ARG1
    shrq       $5, %r10
    jz         .L_128lm_sr
.p2align 5
.L_128lm_sl:
    vmovdqu    (ARG4), %ymm4
    L128_Y4_UPD 4
    addq       $32, ARG4
    subq       $1, %r10
    jnz        .L_128lm_sl
.L_128lm_sr:
    movq       %r11, %r10
    andq       $31, %r10
    jz         .L_128lm_sf
    pushq      %r14
    subq       $32, %rsp
    vpxor      %xmm4, %xmm4, %xmm4
    vmovdqu    %ymm4, 0(%rsp)
    movq       %rsp, ARG1
    COPY_BYTES_31 ARG1, ARG4, %r10, .L_128lm_scp
    vmovdqu    0(%rsp), %ymm4
    vpxor      %xmm5, %xmm5, %xmm5
    vmovdqu    %ymm5, 0(%rsp)
    addq       $32, %rsp
    popq       %r14
    L128_Y4_UPD 4
.L_128lm_sf:
    shlq       $3, %r11
    leaq       0(, ARG3, 8), %r10
    L128_Y4_FIN ARG2, ARG3, %r11, %r10, .L_128lm_sf32, .L_128lm_sfd
    WIPE_Y0_5
    ret

.p2align 5
.L_128lm_big:
    /* Above 512 B: 8-XMM absorb, then the 4-YMM finalize. */
    pushq      %r14
#if ABI_WIN64
    subq       $104, %rsp
    vmovdqu    %xmm6, 32(%rsp)
    vmovdqu    %xmm7, 48(%rsp)
    vmovdqu    %xmm8, 64(%rsp)
    vmovdqu    %xmm9, 80(%rsp)
#else
    subq       $40, %rsp
#endif
    vmovdqu      0(ARG1), %xmm0
    vmovdqu     16(ARG1), %xmm1
    vmovdqu     32(ARG1), %xmm2
    vmovdqu     48(ARG1), %xmm3
    vmovdqu     64(ARG1), %xmm4
    vmovdqu     80(ARG1), %xmm5
    vmovdqu     96(ARG1), %xmm6
    vmovdqu    112(ARG1), %xmm7
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_128lm_b1
.p2align 5
.L_128lm_b4:
    L128_X8_ABS_STEP ARG4,  0
    L128_X8_ABS_STEP ARG4, 32
    L128_X8_ABS_STEP ARG4, 64
    L128_X8_ABS_STEP ARG4, 96
    addq       $128, ARG4
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_128lm_b4
.L_128lm_b1:
    testq      %r10, %r10
    jz         .L_128lm_br
.L_128lm_b1l:
    L128_X8_ABS_STEP ARG4, 0
    addq       $32, ARG4
    subq       $1, %r10
    jnz        .L_128lm_b1l
.L_128lm_br:
    movq       %r11, %r10
    andq       $31, %r10
    jz         .L_128lm_bf
    vpxor      %xmm8, %xmm8, %xmm8
    vmovdqu    %xmm8,  0(%rsp)
    vmovdqu    %xmm8, 16(%rsp)
    movq       %rsp, ARG1
    COPY_BYTES_31 ARG1, ARG4, %r10, .L_128lm_bcp
    L128_X8_ABS_STEP %rsp, 0
.L_128lm_bf:
    vinserti128 $1, %xmm4, %ymm0, %ymm0
    vinserti128 $1, %xmm5, %ymm1, %ymm1
    vinserti128 $1, %xmm6, %ymm2, %ymm2
    vinserti128 $1, %xmm7, %ymm3, %ymm3
    shlq       $3, %r11
    leaq       0(, ARG3, 8), %r10
    L128_Y4_FIN ARG2, ARG3, %r11, %r10, .L_128lm_bf32, .L_128lm_bfd
    vpxor      %xmm0, %xmm0, %xmm0
    vmovdqu    %ymm0, 0(%rsp)
    .irp r,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    vmovdqu    32(%rsp), %xmm6
    vmovdqu    48(%rsp), %xmm7
    vmovdqu    64(%rsp), %xmm8
    vmovdqu    80(%rsp), %xmm9
    addq       $104, %rsp
#else
    .irp r,6,7,8,9
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
    addq       $40, %rsp
#endif
    popq       %r14
    vzeroupper
    ret
FUNC_END(turkey_aegis128l_mac_oneshot_vaes256)

/*
 * AEGIS-128X2 (8 YMM, period-2 register rotation).
 * Also used for the AEGIS-128X4 pairs, with stride 64 and offset 64.
 */
.macro X2_LOAD_STRIDED base, stride
    vmovdqu    (0 * \stride)(\base), %ymm0
    vmovdqu    (1 * \stride)(\base), %ymm1
    vmovdqu    (2 * \stride)(\base), %ymm2
    vmovdqu    (3 * \stride)(\base), %ymm3
    vmovdqu    (4 * \stride)(\base), %ymm4
    vmovdqu    (5 * \stride)(\base), %ymm5
    vmovdqu    (6 * \stride)(\base), %ymm6
    vmovdqu    (7 * \stride)(\base), %ymm7
.endm

.macro X2_STORE_STRIDED base, stride
    vmovdqu    %ymm0, (0 * \stride)(\base)
    vmovdqu    %ymm1, (1 * \stride)(\base)
    vmovdqu    %ymm2, (2 * \stride)(\base)
    vmovdqu    %ymm3, (3 * \stride)(\base)
    vmovdqu    %ymm4, (4 * \stride)(\base)
    vmovdqu    %ymm5, (5 * \stride)(\base)
    vmovdqu    %ymm6, (6 * \stride)(\base)
    vmovdqu    %ymm7, (7 * \stride)(\base)
.endm

.macro X2_UPD_REG m0, m1
    vaesenc    %ymm\m0, %ymm7, %ymm8
    vaesenc    %ymm\m1, %ymm3, %ymm9
    vaesenc    %ymm7, %ymm6, %ymm7
    vaesenc    %ymm3, %ymm2, %ymm3
    vaesenc    %ymm6, %ymm5, %ymm6
    vaesenc    %ymm2, %ymm1, %ymm2
    vaesenc    %ymm5, %ymm4, %ymm5
    vaesenc    %ymm1, %ymm0, %ymm1
    vpxor      %ymm8, %ymm0, %ymm0
    vpxor      %ymm9, %ymm4, %ymm4
.endm

.macro X2_ABS_STEP src_reg, off0, off1
    vmovdqu    (\off0)(\src_reg), %ymm8
    vmovdqu    (\off1)(\src_reg), %ymm9
    vaesenc    %ymm8, %ymm7, %ymm8
    vaesenc    %ymm9, %ymm3, %ymm9
    vaesenc    %ymm7, %ymm6, %ymm7
    vaesenc    %ymm3, %ymm2, %ymm3
    vaesenc    %ymm6, %ymm5, %ymm6
    vaesenc    %ymm2, %ymm1, %ymm2
    vaesenc    %ymm5, %ymm4, %ymm5
    vaesenc    %ymm1, %ymm0, %ymm1
    vpxor      %ymm8, %ymm0, %ymm0
    vpxor      %ymm9, %ymm4, %ymm4
.endm

/* One 8-YMM encrypt/decrypt step (uses ymm0..15). */
.macro X2_ENC_ROT s0,s1,s2,s3,s4,s5,s6,s7, n5,n6,n7, m0,m1, outp, inp, off0, off1
    vmovdqu    (\off0)(\inp), %ymm\m0
    vmovdqu    (\off1)(\inp), %ymm\m1
    vpand      %ymm\s2, %ymm\s3, %ymm14
    vpand      %ymm\s6, %ymm\s7, %ymm15
    vaesenc    %ymm\s7, %ymm\s6, %ymm\n7
    vaesenc    %ymm\s6, %ymm\s5, %ymm\n6
    vaesenc    %ymm\s5, %ymm\s4, %ymm\n5
    vpxor      %ymm\s1, %ymm\s6, %ymm\s6
    vpxor      %ymm\s2, %ymm\s5, %ymm\s5
    vpxor      %ymm\m0, %ymm14,  %ymm14
    vpxor      %ymm\m1, %ymm15,  %ymm15
    vpxor      %ymm14,  %ymm\s6, %ymm\s6
    vpxor      %ymm15,  %ymm\s5, %ymm\s5
    vmovdqu    %ymm\s6, (\off0)(\outp)
    vmovdqu    %ymm\s5, (\off1)(\outp)
    vaesenc    %ymm\m0, %ymm\s7, %ymm\m0
    vaesenc    %ymm\m1, %ymm\s3, %ymm\m1
    vpxor      %ymm\s0, %ymm\m0, %ymm\m0
    vpxor      %ymm\s4, %ymm\m1, %ymm\m1
    vaesenc    %ymm\s3, %ymm\s2, %ymm\s3
    vaesenc    %ymm\s2, %ymm\s1, %ymm\s2
    vaesenc    %ymm\s1, %ymm\s0, %ymm\s1
.endm

.macro X2_DEC_ROT s0,s1,s2,s3,s4,s5,s6,s7, n5,n6,n7, n0,n4, outp, inp, off0, off1
    vmovdqu    (\off0)(\inp), %ymm13
    vaesenc    %ymm\s0, %ymm\s7, %ymm\n0
    vaesenc    %ymm\s4, %ymm\s3, %ymm\n4
    vaesenc    %ymm\s7, %ymm\s6, %ymm\n7
    vaesenc    %ymm\s6, %ymm\s5, %ymm\n6
    vaesenc    %ymm\s5, %ymm\s4, %ymm\n5
    vpand      %ymm\s2, %ymm\s3, %ymm14
    vpand      %ymm\s6, %ymm\s7, %ymm15
    vpxor      %ymm\s1, %ymm\s6, %ymm\s6
    vpxor      %ymm13,  %ymm14,  %ymm14
    vpxor      %ymm14,  %ymm\s6, %ymm\s6
    vmovdqu    %ymm\s6, (\off0)(\outp)
    vmovdqu    (\off1)(\inp), %ymm13
    vpxor      %ymm\s2, %ymm\s5, %ymm\s5
    vpxor      %ymm13,  %ymm15,  %ymm15
    vpxor      %ymm15,  %ymm\s5, %ymm\s5
    vmovdqu    %ymm\s5, (\off1)(\outp)
    vpxor      %ymm\s6, %ymm\n0, %ymm\n0
    vpxor      %ymm\s5, %ymm\n4, %ymm\n4
    vaesenc    %ymm\s3, %ymm\s2, %ymm\s3
    vaesenc    %ymm\s2, %ymm\s1, %ymm\s2
    vaesenc    %ymm\s1, %ymm\s0, %ymm\s1
.endm

.macro X2_ENC_ONE outp, inp, off0, off1
    vmovdqu    (\off0)(\inp), %ymm10
    vmovdqu    (\off1)(\inp), %ymm11
    vpand      %ymm2, %ymm3, %ymm12
    vpand      %ymm6, %ymm7, %ymm13
    vpxor      %ymm1, %ymm6, %ymm14
    vpxor      %ymm2, %ymm5, %ymm15
    vpxor      %ymm12, %ymm14, %ymm14
    vpxor      %ymm13, %ymm15, %ymm15
    vpxor      %ymm10, %ymm14, %ymm14
    vpxor      %ymm11, %ymm15, %ymm15
    vmovdqu    %ymm14, (\off0)(\outp)
    vmovdqu    %ymm15, (\off1)(\outp)
    X2_UPD_REG 10, 11
.endm

.macro X2_DEC_ONE outp, inp, off0, off1
    vpand      %ymm2, %ymm3, %ymm12
    vpand      %ymm6, %ymm7, %ymm13
    vpxor      %ymm1, %ymm6, %ymm14
    vpxor      %ymm2, %ymm5, %ymm15
    vpxor      %ymm12, %ymm14, %ymm14
    vpxor      %ymm13, %ymm15, %ymm15
    vpxor      (\off0)(\inp), %ymm14, %ymm14
    vpxor      (\off1)(\inp), %ymm15, %ymm15
    vmovdqu    %ymm14, (\off0)(\outp)
    vmovdqu    %ymm15, (\off1)(\outp)
    X2_UPD_REG 14, 15
.endm

.macro X2_INIT_REGS key_reg, nonce_reg, ctx_mem
    vbroadcasti128 (\key_reg), %ymm10
    vbroadcasti128 (\nonce_reg), %ymm11
    vmovdqa    .L_c0(%rip), %ymm2
    vmovdqa    .L_c1(%rip), %ymm1
    vmovdqa    \ctx_mem, %ymm12
    vpxor      %ymm11, %ymm10, %ymm0
    vmovdqa    %ymm1, %ymm3
    vmovdqa    %ymm0, %ymm4
    vpxor      %ymm2, %ymm10, %ymm5
    vpxor      %ymm1, %ymm10, %ymm6
    vmovdqa    %ymm5, %ymm7
    .rept 10
    vpxor      %ymm12, %ymm3, %ymm3
    vpxor      %ymm12, %ymm7, %ymm7
    X2_UPD_REG 11, 10
    .endr
.endm

.macro X2_FIN_AEAD tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    vmovq      \ad_bits, %xmm10
    vpinsrq    $1, \msg_bits, %xmm10, %xmm10
    vinserti128 $1, %xmm10, %ymm10, %ymm10
    vpxor      %ymm2, %ymm10, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxor      %ymm0, %ymm1, %ymm8
    vpxor      %ymm2, %ymm3, %ymm9
    vpxor      %ymm4, %ymm5, %ymm10
    vpxor      %ymm9, %ymm8, %ymm8
    vpxor      %ymm6, %ymm10, %ymm10
    vpxor      %ymm10, %ymm8, %ymm8
    vextracti128 $1, %ymm8, %xmm9
    vpxor      %xmm9, %xmm8, %xmm8
    vmovdqu    %xmm8, (\tag_reg)
    jmp        \lbl_done
\lbl_32:
    vpxor      %ymm0, %ymm1, %ymm8
    vpxor      %ymm2, %ymm3, %ymm9
    vpxor      %ymm9, %ymm8, %ymm8
    vpxor      %ymm4, %ymm5, %ymm10
    vpxor      %ymm6, %ymm7, %ymm11
    vpxor      %ymm11, %ymm10, %ymm10
    vextracti128 $1, %ymm8, %xmm9
    vpxor      %xmm9, %xmm8, %xmm8
    vextracti128 $1, %ymm10, %xmm11
    vpxor      %xmm11, %xmm10, %xmm10
    vmovdqu    %xmm8,   0(\tag_reg)
    vmovdqu    %xmm10, 16(\tag_reg)
\lbl_done:
.endm

/* 128X2 MAC finalize in registers. */
.macro X2_FIN_MAC tag_reg, taglen_reg, data_bits, lbl_32, lbl_f32, lbl_done
    leaq       0(, \taglen_reg, 8), %rax
    vmovq      \data_bits, %xmm10
    vpinsrq    $1, %rax, %xmm10, %xmm10
    vinserti128 $1, %xmm10, %ymm10, %ymm10
    vpxor      %ymm2, %ymm10, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxor      %ymm0, %ymm1, %ymm8
    vpxor      %ymm2, %ymm3, %ymm9
    vpxor      %ymm4, %ymm5, %ymm10
    vpxor      %ymm9, %ymm8, %ymm8
    vpxor      %ymm6, %ymm10, %ymm10
    vpxor      %ymm10, %ymm8, %ymm8
    vinserti128 $1, %xmm4, %ymm0, %ymm0
    vinserti128 $1, %xmm5, %ymm1, %ymm1
    vinserti128 $1, %xmm6, %ymm2, %ymm2
    vinserti128 $1, %xmm7, %ymm3, %ymm3
    L128_Y4_UPD 8
    jmp        \lbl_done\()_fin
\lbl_32:
    vpxor      %ymm0, %ymm1, %ymm8
    vpxor      %ymm2, %ymm3, %ymm9
    vpxor      %ymm9, %ymm8, %ymm8
    vpxor      %ymm4, %ymm5, %ymm10
    vpxor      %ymm6, %ymm7, %ymm11
    vpxor      %ymm11, %ymm10, %ymm10
    vextracti128 $1, %ymm8,  %xmm8
    vextracti128 $1, %ymm10, %xmm10
    vinserti128 $1, %xmm10, %ymm8, %ymm8
    vinserti128 $1, %xmm4, %ymm0, %ymm0
    vinserti128 $1, %xmm5, %ymm1, %ymm1
    vinserti128 $1, %xmm6, %ymm2, %ymm2
    vinserti128 $1, %xmm7, %ymm3, %ymm3
    L128_Y4_UPD 8
\lbl_done\()_fin:
    movl       $2, %r10d
    L128_Y4_FIN \tag_reg, \taglen_reg, %r10, %rax, \lbl_f32, \lbl_done
.endm

FUNC_BEGIN(turkey_aegis128x2_init_vaes256)
    ENTER_VEX 0
    X2_INIT_REGS ARG2, ARG3, .L_ctx_x2(%rip)
    X2_STORE_STRIDED ARG1, 32
    LEAVE_VEX 0
FUNC_END(turkey_aegis128x2_init_vaes256)

FUNC_BEGIN(turkey_aegis128x2_absorb_vaes256)
    testq      ARG3, ARG3
    jz         .L_x2a_ret
    ENTER_VEX 0
    X2_LOAD_STRIDED ARG1, 32
    cmpq       $4, ARG3
    jb         .L_x2a_1
.p2align 5
.L_x2a_4:
    X2_ABS_STEP ARG2,   0,  32
    X2_ABS_STEP ARG2,  64,  96
    X2_ABS_STEP ARG2, 128, 160
    X2_ABS_STEP ARG2, 192, 224
    addq       $256, ARG2
    subq       $4, ARG3
    cmpq       $4, ARG3
    jae        .L_x2a_4
.L_x2a_1:
    testq      ARG3, ARG3
    jz         .L_x2a_done
.L_x2a_1l:
    X2_ABS_STEP ARG2, 0, 32
    addq       $64, ARG2
    subq       $1, ARG3
    jnz        .L_x2a_1l
.L_x2a_done:
    X2_STORE_STRIDED ARG1, 32
    LEAVE_VEX 0
.L_x2a_ret:
    ret
FUNC_END(turkey_aegis128x2_absorb_vaes256)

FUNC_BEGIN(turkey_aegis128x2_enc_vaes256)
    testq      ARG4, ARG4
    jz         .L_x2e_ret
    ENTER_VEX 0
    X2_LOAD_STRIDED ARG1, 32
    cmpq       $4, ARG4
    jb         .L_x2e_1
.p2align 5
.L_x2e_4:
    X2_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, ARG2, ARG3,   0,  32
    X2_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, ARG2, ARG3,  64,  96
    X2_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, ARG2, ARG3, 128, 160
    X2_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, ARG2, ARG3, 192, 224
    addq       $256, ARG2
    addq       $256, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_x2e_4
.L_x2e_1:
    testq      ARG4, ARG4
    jz         .L_x2e_done
.L_x2e_1l:
    X2_ENC_ONE ARG2, ARG3, 0, 32
    addq       $64, ARG2
    addq       $64, ARG3
    subq       $1, ARG4
    jnz        .L_x2e_1l
.L_x2e_done:
    X2_STORE_STRIDED ARG1, 32
    LEAVE_VEX 0
.L_x2e_ret:
    ret
FUNC_END(turkey_aegis128x2_enc_vaes256)

FUNC_BEGIN(turkey_aegis128x2_dec_vaes256)
    testq      ARG4, ARG4
    jz         .L_x2d_ret
    ENTER_VEX 0
    X2_LOAD_STRIDED ARG1, 32
    cmpq       $4, ARG4
    jb         .L_x2d_1
.p2align 5
.L_x2d_4:
    X2_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, ARG2, ARG3,   0,  32
    X2_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, ARG2, ARG3,  64,  96
    X2_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, ARG2, ARG3, 128, 160
    X2_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, ARG2, ARG3, 192, 224
    addq       $256, ARG2
    addq       $256, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_x2d_4
.L_x2d_1:
    testq      ARG4, ARG4
    jz         .L_x2d_done
.L_x2d_1l:
    X2_DEC_ONE ARG2, ARG3, 0, 32
    addq       $64, ARG2
    addq       $64, ARG3
    subq       $1, ARG4
    jnz        .L_x2d_1l
.L_x2d_done:
    X2_STORE_STRIDED ARG1, 32
    LEAVE_VEX 0
.L_x2d_ret:
    ret
FUNC_END(turkey_aegis128x2_dec_vaes256)

FUNC_BEGIN(turkey_aegis128x2_dec_partial_vaes256)
    pushq      %r14
    ENTER_VEX 64
    X2_LOAD_STRIDED ARG1, 32
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %ymm10,  0(%rsp)
    vmovdqu    %ymm10, 32(%rsp)
    movq       %rsp, %r10
    movq       ARG3, %r11
    COPY_BYTES_63 %r10, %r11, ARG4, .L_x2dp_in
    vpand      %ymm2, %ymm3, %ymm12
    vpand      %ymm6, %ymm7, %ymm13
    vpxor      %ymm1, %ymm6, %ymm14
    vpxor      %ymm2, %ymm5, %ymm15
    vpxor      %ymm12, %ymm14, %ymm14
    vpxor      %ymm13, %ymm15, %ymm15
    vpxor       0(%rsp), %ymm14, %ymm14
    vpxor      32(%rsp), %ymm15, %ymm15
    leaq       (.L_mask + 128)(%rip), %rax
    subq       ARG4, %rax
    vpand       0(%rax), %ymm14, %ymm14
    vpand      32(%rax), %ymm15, %ymm15
    vmovdqu    %ymm14,  0(%rsp)
    vmovdqu    %ymm15, 32(%rsp)
    movq       ARG2, %r10
    movq       %rsp, %r11
    COPY_BYTES_63 %r10, %r11, ARG4, .L_x2dp_out
    X2_UPD_REG 14, 15
    X2_STORE_STRIDED ARG1, 32
    WIPE_PAD 64
    .irp r,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 64
    addq       $(64 + 168), %rsp
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
    addq       $(64 + 8), %rsp
#endif
    popq       %r14
    vzeroupper
    ret
FUNC_END(turkey_aegis128x2_dec_partial_vaes256)

FUNC_BEGIN(turkey_aegis128x2_finalize_vaes256)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    ENTER_VEX 0
    X2_LOAD_STRIDED ARG1, 32
    X2_FIN_AEAD ARG2, ARG3, ARG4, %r10, .L_x2f_32, .L_x2f_d
    X2_STORE_STRIDED ARG1, 32
    LEAVE_VEX 0
FUNC_END(turkey_aegis128x2_finalize_vaes256)

FUNC_BEGIN(turkey_aegis128x2_finalize_mac_vaes256)
    ENTER_VEX 0
    X2_LOAD_STRIDED ARG1, 32
    X2_FIN_MAC ARG2, ARG3, ARG4, .L_x2fm_32, .L_x2fm_f32, .L_x2fm_d
    LEAVE_VEX 0
FUNC_END(turkey_aegis128x2_finalize_mac_vaes256)

FUNC_BEGIN(turkey_aegis128x2_seal_oneshot_vaes256)
    ONESHOT_ENTER_VEX 64
    X2_INIT_REGS %rcx, %r8, .L_ctx_x2(%rip)

    movq       %r12, %r10
    shrq       $6, %r10
    jz         .L_x2s_ar
.p2align 5
.L_x2s_al:
    X2_ABS_STEP %r9, 0, 32
    addq       $64, %r9
    subq       $1, %r10
    jnz        .L_x2s_al
.L_x2s_ar:
    movq       %r12, %r10
    andq       $63, %r10
    jz         .L_x2s_pt
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %ymm10,  0(%rsp)
    vmovdqu    %ymm10, 32(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_63 %rbx, %r9, %r10, .L_x2s_ac
    X2_ABS_STEP %rsp, 0, 32

.L_x2s_pt:
    movq       %r13, %r10
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_x2s_p1
.p2align 5
.L_x2s_p4:
    X2_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rdi, %rdx,   0,  32
    X2_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rdi, %rdx,  64,  96
    X2_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rdi, %rdx, 128, 160
    X2_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rdi, %rdx, 192, 224
    addq       $256, %rdi
    addq       $256, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_x2s_p4
.L_x2s_p1:
    testq      %r10, %r10
    jz         .L_x2s_pr
.L_x2s_p1l:
    X2_ENC_ONE %rdi, %rdx, 0, 32
    addq       $64, %rdi
    addq       $64, %rdx
    subq       $1, %r10
    jnz        .L_x2s_p1l
.L_x2s_pr:
    movq       %r13, %r10
    andq       $63, %r10
    jz         .L_x2s_fin
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %ymm10,  0(%rsp)
    vmovdqu    %ymm10, 32(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_63 %rbx, %rdx, %r10, .L_x2s_pi
    X2_ENC_ONE %rsp, %rsp, 0, 32
    movq       %rsp, %rbx
    COPY_BYTES_63 %rdi, %rbx, %r10, .L_x2s_po

.L_x2s_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X2_FIN_AEAD %rsi, %r11, %r12, %r13, .L_x2s_f32, .L_x2s_fd
    ONESHOT_LEAVE_VEX 64
FUNC_END(turkey_aegis128x2_seal_oneshot_vaes256)

FUNC_BEGIN(turkey_aegis128x2_open_oneshot_vaes256)
    ONESHOT_ENTER_VEX 64
    X2_INIT_REGS %rcx, %r8, .L_ctx_x2(%rip)

    movq       %r12, %r10
    shrq       $6, %r10
    jz         .L_x2o_ar
.p2align 5
.L_x2o_al:
    X2_ABS_STEP %r9, 0, 32
    addq       $64, %r9
    subq       $1, %r10
    jnz        .L_x2o_al
.L_x2o_ar:
    movq       %r12, %r10
    andq       $63, %r10
    jz         .L_x2o_ct
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %ymm10,  0(%rsp)
    vmovdqu    %ymm10, 32(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_63 %rbx, %r9, %r10, .L_x2o_ac
    X2_ABS_STEP %rsp, 0, 32

.L_x2o_ct:
    movq       %r13, %r10
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_x2o_p1
.p2align 5
.L_x2o_p4:
    X2_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rdi, %rdx,   0,  32
    X2_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rdi, %rdx,  64,  96
    X2_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rdi, %rdx, 128, 160
    X2_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rdi, %rdx, 192, 224
    addq       $256, %rdi
    addq       $256, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_x2o_p4
.L_x2o_p1:
    testq      %r10, %r10
    jz         .L_x2o_pr
.L_x2o_p1l:
    X2_DEC_ONE %rdi, %rdx, 0, 32
    addq       $64, %rdi
    addq       $64, %rdx
    subq       $1, %r10
    jnz        .L_x2o_p1l
.L_x2o_pr:
    movq       %r13, %r10
    andq       $63, %r10
    jz         .L_x2o_fin
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %ymm10,  0(%rsp)
    vmovdqu    %ymm10, 32(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_63 %rbx, %rdx, %r10, .L_x2o_ci
    vpand      %ymm2, %ymm3, %ymm12
    vpand      %ymm6, %ymm7, %ymm13
    vpxor      %ymm1, %ymm6, %ymm14
    vpxor      %ymm2, %ymm5, %ymm15
    vpxor      %ymm12, %ymm14, %ymm14
    vpxor      %ymm13, %ymm15, %ymm15
    vpxor       0(%rsp), %ymm14, %ymm14
    vpxor      32(%rsp), %ymm15, %ymm15
    leaq       (.L_mask + 128)(%rip), %rax
    subq       %r10, %rax
    vpand       0(%rax), %ymm14, %ymm14
    vpand      32(%rax), %ymm15, %ymm15
    vmovdqu    %ymm14,  0(%rsp)
    vmovdqu    %ymm15, 32(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_63 %rdi, %rbx, %r10, .L_x2o_co
    X2_UPD_REG 14, 15

.L_x2o_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X2_FIN_AEAD %rsi, %r11, %r12, %r13, .L_x2o_f32, .L_x2o_fd
    ONESHOT_LEAVE_VEX 64
FUNC_END(turkey_aegis128x2_open_oneshot_vaes256)

FUNC_BEGIN(turkey_aegis128x2_mac_oneshot_vaes256)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    pushq      %r14
    ENTER_VEX 64
    movq       %r10, %r11
    X2_LOAD_STRIDED ARG1, 32
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_x2m_1
.p2align 5
.L_x2m_4:
    X2_ABS_STEP ARG4,   0,  32
    X2_ABS_STEP ARG4,  64,  96
    X2_ABS_STEP ARG4, 128, 160
    X2_ABS_STEP ARG4, 192, 224
    addq       $256, ARG4
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_x2m_4
.L_x2m_1:
    testq      %r10, %r10
    jz         .L_x2m_rem
.L_x2m_1l:
    X2_ABS_STEP ARG4, 0, 32
    addq       $64, ARG4
    subq       $1, %r10
    jnz        .L_x2m_1l
.L_x2m_rem:
    movq       %r11, %r10
    andq       $63, %r10
    jz         .L_x2m_fin
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %ymm10,  0(%rsp)
    vmovdqu    %ymm10, 32(%rsp)
    movq       %rsp, ARG1
    COPY_BYTES_63 ARG1, ARG4, %r10, .L_x2m_cp
    X2_ABS_STEP %rsp, 0, 32
.L_x2m_fin:
    shlq       $3, %r11
    X2_FIN_MAC ARG2, ARG3, %r11, .L_x2m_32, .L_x2m_f32, .L_x2m_d
    WIPE_PAD 64
    .irp r,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 64
    addq       $(64 + 168), %rsp
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
    addq       $(64 + 8), %rsp
#endif
    popq       %r14
    vzeroupper
    ret
FUNC_END(turkey_aegis128x2_mac_oneshot_vaes256)

/* AEGIS-128X4 (two 8-YMM pairs in 8 KiB tiles, and oneshot) */
FUNC_BEGIN(turkey_aegis128x4_init_vaes256)
    ENTER_VEX 0
    X2_INIT_REGS ARG2, ARG3, .L_ctx_x4a(%rip)
    X2_STORE_STRIDED ARG1, 64
    X2_INIT_REGS ARG2, ARG3, .L_ctx_x4b(%rip)
    leaq       32(ARG1), %rax
    X2_STORE_STRIDED %rax, 64
    LEAVE_VEX 0
FUNC_END(turkey_aegis128x4_init_vaes256)

/* Absorb in tiles of 64 blocks (8 KiB): pair 0 (+0/+64), then pair 1 (+32/+96). */
FUNC_BEGIN(turkey_aegis128x4_absorb_vaes256)
    testq      ARG3, ARG3
    jz         .L_x4a_ret
    ENTER_VEX 0
.p2align 5
.L_x4a_tile:
    movq       ARG3, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    /* Pair 0 */
    X2_LOAD_STRIDED ARG1, 64
    movq       ARG2, %r11
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_x4a_p0_1
.p2align 5
.L_x4a_p0_4:
    X2_ABS_STEP %r11,   0,  64
    X2_ABS_STEP %r11, 128, 192
    X2_ABS_STEP %r11, 256, 320
    X2_ABS_STEP %r11, 384, 448
    addq       $512, %r11
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_x4a_p0_4
.L_x4a_p0_1:
    testq      %rax, %rax
    jz         .L_x4a_p0_d
.L_x4a_p0_1l:
    X2_ABS_STEP %r11, 0, 64
    addq       $128, %r11
    subq       $1, %rax
    jnz        .L_x4a_p0_1l
.L_x4a_p0_d:
    X2_STORE_STRIDED ARG1, 64

    /* Pair 1 */
    leaq       32(ARG1), %r11
    X2_LOAD_STRIDED %r11, 64
    leaq       32(ARG2), %r11
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_x4a_p1_1
.p2align 5
.L_x4a_p1_4:
    X2_ABS_STEP %r11,   0,  64
    X2_ABS_STEP %r11, 128, 192
    X2_ABS_STEP %r11, 256, 320
    X2_ABS_STEP %r11, 384, 448
    addq       $512, %r11
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_x4a_p1_4
.L_x4a_p1_1:
    testq      %rax, %rax
    jz         .L_x4a_p1_d
.L_x4a_p1_1l:
    X2_ABS_STEP %r11, 0, 64
    addq       $128, %r11
    subq       $1, %rax
    jnz        .L_x4a_p1_1l
.L_x4a_p1_d:
    leaq       32(ARG1), %r11
    X2_STORE_STRIDED %r11, 64

    movq       %r10, %rax
    shlq       $7, %rax
    addq       %rax, ARG2
    subq       %r10, ARG3
    jnz        .L_x4a_tile
    LEAVE_VEX 0
.L_x4a_ret:
    ret
FUNC_END(turkey_aegis128x4_absorb_vaes256)

FUNC_BEGIN(turkey_aegis128x4_enc_vaes256)
    testq      ARG4, ARG4
    jz         .L_x4e_ret
    pushq      %r12
    ENTER_VEX 0
.p2align 5
.L_x4e_tile:
    movq       ARG4, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    /* Pair 0 */
    X2_LOAD_STRIDED ARG1, 64
    movq       ARG2, %r11
    movq       ARG3, %r12
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_x4e_p0_1
.p2align 5
.L_x4e_p0_4:
    X2_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %r11, %r12,   0,  64
    X2_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %r11, %r12, 128, 192
    X2_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %r11, %r12, 256, 320
    X2_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %r11, %r12, 384, 448
    addq       $512, %r11
    addq       $512, %r12
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_x4e_p0_4
.L_x4e_p0_1:
    testq      %rax, %rax
    jz         .L_x4e_p0_d
.L_x4e_p0_1l:
    X2_ENC_ONE %r11, %r12, 0, 64
    addq       $128, %r11
    addq       $128, %r12
    subq       $1, %rax
    jnz        .L_x4e_p0_1l
.L_x4e_p0_d:
    X2_STORE_STRIDED ARG1, 64

    /* Pair 1 */
    leaq       32(ARG1), %r11
    X2_LOAD_STRIDED %r11, 64
    leaq       32(ARG2), %r11
    leaq       32(ARG3), %r12
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_x4e_p1_1
.p2align 5
.L_x4e_p1_4:
    X2_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %r11, %r12,   0,  64
    X2_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %r11, %r12, 128, 192
    X2_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %r11, %r12, 256, 320
    X2_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %r11, %r12, 384, 448
    addq       $512, %r11
    addq       $512, %r12
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_x4e_p1_4
.L_x4e_p1_1:
    testq      %rax, %rax
    jz         .L_x4e_p1_d
.L_x4e_p1_1l:
    X2_ENC_ONE %r11, %r12, 0, 64
    addq       $128, %r11
    addq       $128, %r12
    subq       $1, %rax
    jnz        .L_x4e_p1_1l
.L_x4e_p1_d:
    leaq       32(ARG1), %r11
    X2_STORE_STRIDED %r11, 64

    movq       %r10, %rax
    shlq       $7, %rax
    addq       %rax, ARG2
    addq       %rax, ARG3
    subq       %r10, ARG4
    jnz        .L_x4e_tile
    .irp r,0,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    addq       $168, %rsp
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#endif
    popq       %r12
    vzeroupper
.L_x4e_ret:
    ret
FUNC_END(turkey_aegis128x4_enc_vaes256)

FUNC_BEGIN(turkey_aegis128x4_dec_vaes256)
    testq      ARG4, ARG4
    jz         .L_x4d_ret
    pushq      %r12
    ENTER_VEX 0
.p2align 5
.L_x4d_tile:
    movq       ARG4, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    /* Pair 0 */
    X2_LOAD_STRIDED ARG1, 64
    movq       ARG2, %r11
    movq       ARG3, %r12
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_x4d_p0_1
.p2align 5
.L_x4d_p0_4:
    X2_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %r11, %r12,   0,  64
    X2_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %r11, %r12, 128, 192
    X2_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %r11, %r12, 256, 320
    X2_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %r11, %r12, 384, 448
    addq       $512, %r11
    addq       $512, %r12
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_x4d_p0_4
.L_x4d_p0_1:
    testq      %rax, %rax
    jz         .L_x4d_p0_d
.L_x4d_p0_1l:
    X2_DEC_ONE %r11, %r12, 0, 64
    addq       $128, %r11
    addq       $128, %r12
    subq       $1, %rax
    jnz        .L_x4d_p0_1l
.L_x4d_p0_d:
    X2_STORE_STRIDED ARG1, 64

    /* Pair 1 */
    leaq       32(ARG1), %r11
    X2_LOAD_STRIDED %r11, 64
    leaq       32(ARG2), %r11
    leaq       32(ARG3), %r12
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_x4d_p1_1
.p2align 5
.L_x4d_p1_4:
    X2_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %r11, %r12,   0,  64
    X2_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %r11, %r12, 128, 192
    X2_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %r11, %r12, 256, 320
    X2_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %r11, %r12, 384, 448
    addq       $512, %r11
    addq       $512, %r12
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_x4d_p1_4
.L_x4d_p1_1:
    testq      %rax, %rax
    jz         .L_x4d_p1_d
.L_x4d_p1_1l:
    X2_DEC_ONE %r11, %r12, 0, 64
    addq       $128, %r11
    addq       $128, %r12
    subq       $1, %rax
    jnz        .L_x4d_p1_1l
.L_x4d_p1_d:
    leaq       32(ARG1), %r11
    X2_STORE_STRIDED %r11, 64

    movq       %r10, %rax
    shlq       $7, %rax
    addq       %rax, ARG2
    addq       %rax, ARG3
    subq       %r10, ARG4
    jnz        .L_x4d_tile
    .irp r,0,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    addq       $168, %rsp
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#endif
    popq       %r12
    vzeroupper
.L_x4d_ret:
    ret
FUNC_END(turkey_aegis128x4_dec_vaes256)

FUNC_BEGIN(turkey_aegis128x4_dec_partial_vaes256)
    pushq      %r14
    ENTER_VEX 128
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %ymm10,  0(%rsp)
    vmovdqu    %ymm10, 32(%rsp)
    vmovdqu    %ymm10, 64(%rsp)
    vmovdqu    %ymm10, 96(%rsp)
    movq       %rsp, %r10
    movq       ARG3, %r11
    COPY_BYTES_127 %r10, %r11, ARG4, .L_x4dp_in
    leaq       (.L_mask + 128)(%rip), %r10
    subq       ARG4, %r10

    /* Pair 0 (+0, +64) */
    X2_LOAD_STRIDED ARG1, 64
    vpand      %ymm2, %ymm3, %ymm12
    vpand      %ymm6, %ymm7, %ymm13
    vpxor      %ymm1, %ymm6, %ymm14
    vpxor      %ymm2, %ymm5, %ymm15
    vpxor      %ymm12, %ymm14, %ymm14
    vpxor      %ymm13, %ymm15, %ymm15
    vpxor       0(%rsp), %ymm14, %ymm14
    vpxor      64(%rsp), %ymm15, %ymm15
    vpand       0(%r10), %ymm14, %ymm14
    vpand      64(%r10), %ymm15, %ymm15
    vmovdqu    %ymm14,  0(%rsp)
    vmovdqu    %ymm15, 64(%rsp)
    X2_UPD_REG 14, 15
    X2_STORE_STRIDED ARG1, 64

    /* Pair 1 (+32, +96) */
    leaq       32(ARG1), %r11
    X2_LOAD_STRIDED %r11, 64
    vpand      %ymm2, %ymm3, %ymm12
    vpand      %ymm6, %ymm7, %ymm13
    vpxor      %ymm1, %ymm6, %ymm14
    vpxor      %ymm2, %ymm5, %ymm15
    vpxor      %ymm12, %ymm14, %ymm14
    vpxor      %ymm13, %ymm15, %ymm15
    vpxor      32(%rsp), %ymm14, %ymm14
    vpxor      96(%rsp), %ymm15, %ymm15
    vpand      32(%r10), %ymm14, %ymm14
    vpand      96(%r10), %ymm15, %ymm15
    vmovdqu    %ymm14, 32(%rsp)
    vmovdqu    %ymm15, 96(%rsp)
    X2_UPD_REG 14, 15
    leaq       32(ARG1), %r11
    X2_STORE_STRIDED %r11, 64

    movq       ARG2, %r10
    movq       %rsp, %r11
    COPY_BYTES_127 %r10, %r11, ARG4, .L_x4dp_out
    WIPE_PAD 128
    .irp r,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 128
    addq       $(128 + 168), %rsp
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
    addq       $(128 + 8), %rsp
#endif
    popq       %r14
    vzeroupper
    ret
FUNC_END(turkey_aegis128x4_dec_partial_vaes256)

FUNC_BEGIN(turkey_aegis128x4_finalize_vaes256)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    ENTER_VEX 0
    vmovq      ARG4, %xmm14
    vpinsrq    $1, %r10, %xmm14, %xmm14
    vinserti128 $1, %xmm14, %ymm14, %ymm14

    /* Pair 0 -> keep xa0 in ymm12, xa1 in ymm13 */
    X2_LOAD_STRIDED ARG1, 64
    vpxor      %ymm2, %ymm14, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    X2_STORE_STRIDED ARG1, 64
    vpxor      %ymm0, %ymm1, %ymm12
    vpxor      %ymm2, %ymm3, %ymm8
    vpxor      %ymm8, %ymm12, %ymm12
    vpxor      %ymm4, %ymm5, %ymm13
    vpxor      %ymm6, %ymm7, %ymm9
    vpxor      %ymm9, %ymm13, %ymm13
    cmpq       $16, ARG3
    jne        .L_x4f_p1_32
    vpxor      %ymm7, %ymm13, %ymm13
    vpxor      %ymm13, %ymm12, %ymm12

    /* Pair 1 (16B) */
    leaq       32(ARG1), %r11
    X2_LOAD_STRIDED %r11, 64
    vpxor      %ymm2, %ymm14, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    leaq       32(ARG1), %r11
    X2_STORE_STRIDED %r11, 64
    vpxor      %ymm0, %ymm1, %ymm8
    vpxor      %ymm2, %ymm3, %ymm9
    vpxor      %ymm4, %ymm5, %ymm10
    vpxor      %ymm9, %ymm8, %ymm8
    vpxor      %ymm6, %ymm10, %ymm10
    vpxor      %ymm10, %ymm8, %ymm8
    vpxor      %ymm12, %ymm8, %ymm8
    vextracti128 $1, %ymm8, %xmm9
    vpxor      %xmm9, %xmm8, %xmm8
    vmovdqu    %xmm8, (ARG2)
    LEAVE_VEX 0

.L_x4f_p1_32:
    leaq       32(ARG1), %r11
    X2_LOAD_STRIDED %r11, 64
    vpxor      %ymm2, %ymm14, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    leaq       32(ARG1), %r11
    X2_STORE_STRIDED %r11, 64
    vpxor      %ymm0, %ymm1, %ymm8
    vpxor      %ymm2, %ymm3, %ymm9
    vpxor      %ymm9, %ymm8, %ymm8
    vpxor      %ymm4, %ymm5, %ymm10
    vpxor      %ymm6, %ymm7, %ymm11
    vpxor      %ymm11, %ymm10, %ymm10
    vpxor      %ymm12, %ymm8,  %ymm8
    vpxor      %ymm13, %ymm10, %ymm10
    vextracti128 $1, %ymm8,  %xmm9
    vpxor      %xmm9,  %xmm8,  %xmm8
    vextracti128 $1, %ymm10, %xmm11
    vpxor      %xmm11, %xmm10, %xmm10
    vmovdqu    %xmm8,   0(ARG2)
    vmovdqu    %xmm10, 16(ARG2)
    LEAVE_VEX 0
FUNC_END(turkey_aegis128x4_finalize_vaes256)

/* 128X4 MAC finalize (128 B of stack for st0, wiped). */
FUNC_BEGIN(turkey_aegis128x4_finalize_mac_vaes256)
    ENTER_VEX 128
    leaq       0(, ARG3, 8), %rax
    vmovq      ARG4, %xmm14
    vpinsrq    $1, %rax, %xmm14, %xmm14
    vinserti128 $1, %xmm14, %ymm14, %ymm14

    /* Pair 0 -> 7 rounds; save lane 0 st0 as 4-YMM [S0,S4]..[S3,S7] at 0..127(%rsp) */
    X2_LOAD_STRIDED ARG1, 64
    vpxor      %ymm2, %ymm14, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    vinserti128 $1, %xmm4, %ymm0, %ymm8
    vinserti128 $1, %xmm5, %ymm1, %ymm9
    vinserti128 $1, %xmm6, %ymm2, %ymm10
    vinserti128 $1, %xmm7, %ymm3, %ymm11
    vmovdqu    %ymm8,   0(%rsp)
    vmovdqu    %ymm9,  32(%rsp)
    vmovdqu    %ymm10, 64(%rsp)
    vmovdqu    %ymm11, 96(%rsp)

    /* Pair 0 tag parts -> ymm12 (x0) and ymm13 (x1) */
    vpxor      %ymm0, %ymm1, %ymm12
    vpxor      %ymm2, %ymm3, %ymm8
    vpxor      %ymm8, %ymm12, %ymm12
    vpxor      %ymm4, %ymm5, %ymm13
    vpxor      %ymm6, %ymm7, %ymm9
    vpxor      %ymm9, %ymm13, %ymm13
    cmpq       $16, ARG3
    jne        .L_x4fm_32
    vpxor      %ymm7, %ymm13, %ymm13
    vpxor      %ymm13, %ymm12, %ymm12

    /* Pair 1 (16B): ymm12 = [t0, t1], compute ymm13 = [t2, t3] */
    leaq       32(ARG1), %r11
    X2_LOAD_STRIDED %r11, 64
    vpxor      %ymm2, %ymm14, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    vpxor      %ymm0, %ymm1, %ymm13
    vpxor      %ymm2, %ymm3, %ymm8
    vpxor      %ymm4, %ymm5, %ymm9
    vpxor      %ymm8, %ymm13, %ymm13
    vpxor      %ymm6, %ymm9, %ymm9
    vpxor      %ymm9, %ymm13, %ymm13
    vmovdqu     0(%rsp), %ymm0
    vmovdqu    32(%rsp), %ymm1
    vmovdqu    64(%rsp), %ymm2
    vmovdqu    96(%rsp), %ymm3
    L128_Y4_UPD 12
    L128_Y4_UPD 13
    jmp        .L_x4fm_tail

.L_x4fm_32:
    /* Pair 0 32B: ymm12 = [x0[1], x1[1]] */
    vextracti128 $1, %ymm12, %xmm12
    vextracti128 $1, %ymm13, %xmm13
    vinserti128 $1, %xmm13, %ymm12, %ymm12

    /* Pair 1 (32B): compute [x0[2],x1[2]] in ymm13, [x0[3],x1[3]] in ymm15 */
    leaq       32(ARG1), %r11
    X2_LOAD_STRIDED %r11, 64
    vpxor      %ymm2, %ymm14, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    vpxor      %ymm0, %ymm1, %ymm8
    vpxor      %ymm2, %ymm3, %ymm9
    vpxor      %ymm9, %ymm8, %ymm8
    vpxor      %ymm4, %ymm5, %ymm10
    vpxor      %ymm6, %ymm7, %ymm11
    vpxor      %ymm11, %ymm10, %ymm10
    vinserti128 $1, %xmm10, %ymm8, %ymm13
    vextracti128 $1, %ymm8,  %xmm15
    vextracti128 $1, %ymm10, %xmm11
    vinserti128 $1, %xmm11, %ymm15, %ymm15
    vmovdqu     0(%rsp), %ymm0
    vmovdqu    32(%rsp), %ymm1
    vmovdqu    64(%rsp), %ymm2
    vmovdqu    96(%rsp), %ymm3
    L128_Y4_UPD 12
    L128_Y4_UPD 13
    L128_Y4_UPD 15

.L_x4fm_tail:
    movl       $4, %r10d
    L128_Y4_FIN ARG2, ARG3, %r10, %rax, .L_x4fm_f32, .L_x4fm_d
    LEAVE_VEX 128
FUNC_END(turkey_aegis128x4_finalize_mac_vaes256)

/*
 * AEGIS-128X4 seal_oneshot / open_oneshot:
 *   - Stack layout (320 B local, wiped before return):
 *       0..127(%rsp)  : partial tail of the payload, copied in once
 *     128..255(%rsp)  : partial tail of the AAD, copied in once
 *     256..319(%rsp)  : pair 0 partial tags (xa0, xa1)
 *   - aad_len and len both <= 8192: pair 0, then pair 1, state in registers.
 *   - Above 8 KiB: a 512 B state is allocated on the stack, both pairs run in 64-block tiles,
 *     and the state is wiped before the frame is released.
 */
.macro X4_ONESHOT_BODY is_dec, pfx
    movq       %r12, %rax
    orq        %r13, %rax
    cmpq       $8192, %rax
    ja         \pfx\()_big

    /* Up to 8 KiB: copy the AAD and payload tails first. */
    movq       %r12, %r10
    andq       $127, %r10
    jz         \pfx\()_stage_pt
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %ymm10, 128(%rsp)
    vmovdqu    %ymm10, 160(%rsp)
    vmovdqu    %ymm10, 192(%rsp)
    vmovdqu    %ymm10, 224(%rsp)
    movq       %r12, %rbx
    andq       $-128, %rbx
    addq       %r9, %rbx
    leaq       128(%rsp), %r15
    COPY_BYTES_127 %r15, %rbx, %r10, \pfx\()_ac

\pfx\()_stage_pt:
    movq       %r13, %r10
    andq       $127, %r10
    jz         \pfx\()_pair0_start
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %ymm10,  0(%rsp)
    vmovdqu    %ymm10, 32(%rsp)
    vmovdqu    %ymm10, 64(%rsp)
    vmovdqu    %ymm10, 96(%rsp)
    movq       %r13, %rbx
    andq       $-128, %rbx
    addq       %rdx, %rbx
    movq       %rsp, %r15
    COPY_BYTES_127 %r15, %rbx, %r10, \pfx\()_pi

\pfx\()_pair0_start:
    xorl       %r15d, %r15d
    X2_INIT_REGS %rcx, %r8, .L_ctx_x4a(%rip)
    jmp        \pfx\()_pair_run
.p2align 5
\pfx\()_pair1_start:
    movl       $32, %r15d
    X2_INIT_REGS %rcx, %r8, .L_ctx_x4b(%rip)

\pfx\()_pair_run:
    /* Absorb AAD for pair %r15 */
    movq       %r9, %rbx
    addq       %r15, %rbx
    movq       %r12, %r10
    shrq       $7, %r10
    jz         \pfx\()_ar
.p2align 5
\pfx\()_al:
    X2_ABS_STEP %rbx, 0, 64
    addq       $128, %rbx
    subq       $1, %r10
    jnz        \pfx\()_al
\pfx\()_ar:
    testq      $127, %r12
    jz         \pfx\()_pt
    leaq       128(%rsp, %r15), %rbx
    X2_ABS_STEP %rbx, 0, 64

\pfx\()_pt:
    movq       %rdi, %rbx
    addq       %r15, %rbx
    movq       %rdx, %rax
    addq       %r15, %rax
    movq       %r13, %r10
    shrq       $7, %r10
    cmpq       $4, %r10
    jb         \pfx\()_p1
.p2align 5
\pfx\()_p4:
.if \is_dec == 0
    X2_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx, %rax,   0,  64
    X2_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx, %rax, 128, 192
    X2_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx, %rax, 256, 320
    X2_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx, %rax, 384, 448
.else
    X2_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx, %rax,   0,  64
    X2_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx, %rax, 128, 192
    X2_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx, %rax, 256, 320
    X2_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx, %rax, 384, 448
.endif
    addq       $512, %rbx
    addq       $512, %rax
    subq       $4, %r10
    cmpq       $4, %r10
    jae        \pfx\()_p4
\pfx\()_p1:
    testq      %r10, %r10
    jz         \pfx\()_pr
\pfx\()_p1l:
.if \is_dec == 0
    X2_ENC_ONE %rbx, %rax, 0, 64
.else
    X2_DEC_ONE %rbx, %rax, 0, 64
.endif
    addq       $128, %rbx
    addq       $128, %rax
    subq       $1, %r10
    jnz        \pfx\()_p1l
\pfx\()_pr:
    movq       %r13, %r10
    andq       $127, %r10
    jz         \pfx\()_fin7
    leaq       (%rsp, %r15), %rbx
.if \is_dec == 0
    X2_ENC_ONE %rbx, %rbx, 0, 64
.else
    vpand      %ymm2, %ymm3, %ymm12
    vpand      %ymm6, %ymm7, %ymm13
    vpxor      %ymm1, %ymm6, %ymm14
    vpxor      %ymm2, %ymm5, %ymm15
    vpxor      %ymm12, %ymm14, %ymm14
    vpxor      %ymm13, %ymm15, %ymm15
    vpxor       0(%rbx), %ymm14, %ymm14
    vpxor      64(%rbx), %ymm15, %ymm15
    leaq       (.L_mask + 128)(%rip), %rax
    subq       %r10, %rax
    addq       %r15, %rax
    vpand       0(%rax), %ymm14, %ymm14
    vpand      64(%rax), %ymm15, %ymm15
    vmovdqu    %ymm14,  0(%rbx)
    vmovdqu    %ymm15, 64(%rbx)
    X2_UPD_REG 14, 15
.endif
    testq      %r15, %r15
    jz         \pfx\()_fin7
    /* Pair 1 done: copy 0..r10-1(%rsp) to out_tail. */
    movq       %r13, %rbx
    andq       $-128, %rbx
    addq       %rdi, %rbx
    movq       %rsp, %r9
    COPY_BYTES_127 %rbx, %r9, %r10, \pfx\()_po

\pfx\()_fin7:
    leaq       0(, %r12, 8), %rax
    leaq       0(, %r13, 8), %r10
    vmovq      %rax, %xmm10
    vpinsrq    $1, %r10, %xmm10, %xmm10
    vinserti128 $1, %xmm10, %ymm10, %ymm10
    vpxor      %ymm2, %ymm10, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    vpxor      %ymm0, %ymm1, %ymm8
    vpxor      %ymm2, %ymm3, %ymm9
    vpxor      %ymm9, %ymm8, %ymm8
    vpxor      %ymm4, %ymm5, %ymm10
    vpxor      %ymm6, %ymm7, %ymm11
    vpxor      %ymm11, %ymm10, %ymm10
    testq      %r15, %r15
    jnz        \pfx\()_tag_done
    cmpq       $16, %r11
    jne        \pfx\()_p0_t32
    vpxor      %ymm7, %ymm10, %ymm10
    vpxor      %ymm10, %ymm8, %ymm8
    vmovdqu    %ymm8, 256(%rsp)
    jmp        \pfx\()_pair1_start
\pfx\()_p0_t32:
    vmovdqu    %ymm8,  256(%rsp)
    vmovdqu    %ymm10, 288(%rsp)
    jmp        \pfx\()_pair1_start

\pfx\()_tag_done:
    cmpq       $16, %r11
    jne        \pfx\()_t32
    vpxor      %ymm7,  %ymm10, %ymm10
    vpxor      %ymm10, %ymm8,  %ymm8
    vpxor      256(%rsp), %ymm8, %ymm8
    vextracti128 $1, %ymm8, %xmm9
    vpxor      %xmm9, %xmm8, %xmm8
    vmovdqu    %xmm8, (%rsi)
    jmp        \pfx\()_fast_exit
\pfx\()_t32:
    vpxor      256(%rsp), %ymm8,  %ymm8
    vpxor      288(%rsp), %ymm10, %ymm10
    vextracti128 $1, %ymm8,  %xmm9
    vpxor      %xmm9,  %xmm8,  %xmm8
    vextracti128 $1, %ymm10, %xmm11
    vpxor      %xmm11, %xmm10, %xmm10
    vmovdqu    %xmm8,   0(%rsi)
    vmovdqu    %xmm10, 16(%rsi)
\pfx\()_fast_exit:
    vpxor      %xmm0, %xmm0, %xmm0
    vmovdqu    %ymm0, 256(%rsp)
    vmovdqu    %ymm0, 288(%rsp)
    testq      $127, %r13
    jz         \pfx\()_w_aad
    vmovdqu    %ymm0,   0(%rsp)
    vmovdqu    %ymm0,  32(%rsp)
    vmovdqu    %ymm0,  64(%rsp)
    vmovdqu    %ymm0,  96(%rsp)
\pfx\()_w_aad:
    testq      $127, %r12
    jz         \pfx\()_w_done
    vmovdqu    %ymm0, 128(%rsp)
    vmovdqu    %ymm0, 160(%rsp)
    vmovdqu    %ymm0, 192(%rsp)
    vmovdqu    %ymm0, 224(%rsp)
\pfx\()_w_done:
    ONESHOT_LEAVE_VEX_NOWIPE 320

    /* Above 8 KiB: 512 B state on the stack, tiled. */
.p2align 5
\pfx\()_big:
    subq       $512, %rsp
    /* State at 0..511(%rsp), pad at 512..639(%rsp). */
    X2_INIT_REGS %rcx, %r8, .L_ctx_x4a(%rip)
    X2_STORE_STRIDED %rsp, 64
    X2_INIT_REGS %rcx, %r8, .L_ctx_x4b(%rip)
    leaq       32(%rsp), %rax
    X2_STORE_STRIDED %rax, 64

    /* Absorb AAD (tiled 64 blocks) */
    movq       %r12, %r15
    shrq       $7, %r15
    jz         \pfx\()_b_ar
.p2align 5
\pfx\()_b_at:
    movq       %r15, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    /* Pair 0 */
    X2_LOAD_STRIDED %rsp, 64
    movq       %r9, %rbx
    movq       %r10, %rax
\pfx\()_b_a0:
    X2_ABS_STEP %rbx, 0, 64
    addq       $128, %rbx
    subq       $1, %rax
    jnz        \pfx\()_b_a0
    X2_STORE_STRIDED %rsp, 64
    /* Pair 1 */
    leaq       32(%rsp), %rbx
    X2_LOAD_STRIDED %rbx, 64
    leaq       32(%r9), %rbx
    movq       %r10, %rax
\pfx\()_b_a1:
    X2_ABS_STEP %rbx, 0, 64
    addq       $128, %rbx
    subq       $1, %rax
    jnz        \pfx\()_b_a1
    leaq       32(%rsp), %rbx
    X2_STORE_STRIDED %rbx, 64
    movq       %r10, %rax
    shlq       $7, %rax
    addq       %rax, %r9
    subq       %r10, %r15
    jnz        \pfx\()_b_at
\pfx\()_b_ar:
    movq       %r12, %r10
    andq       $127, %r10
    jz         \pfx\()_b_pt
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %ymm10, 512(%rsp)
    vmovdqu    %ymm10, 544(%rsp)
    vmovdqu    %ymm10, 576(%rsp)
    vmovdqu    %ymm10, 608(%rsp)
    leaq       512(%rsp), %rbx
    COPY_BYTES_127 %rbx, %r9, %r10, \pfx\()_bac
    X2_LOAD_STRIDED %rsp, 64
    X2_ABS_STEP %rsp, 512, 576
    X2_STORE_STRIDED %rsp, 64
    leaq       32(%rsp), %rbx
    X2_LOAD_STRIDED %rbx, 64
    X2_ABS_STEP %rsp, 544, 608
    leaq       32(%rsp), %rbx
    X2_STORE_STRIDED %rbx, 64

\pfx\()_b_pt:
    movq       %r13, %r15
    shrq       $7, %r15
    jz         \pfx\()_b_pr
.p2align 5
\pfx\()_b_pt_t:
    movq       %r15, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    /* Pair 0 */
    X2_LOAD_STRIDED %rsp, 64
    movq       %rdi, %rbx
    movq       %rdx, %r8
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         \pfx\()_b_p0_1
.p2align 5
\pfx\()_b_p0_4:
.if \is_dec == 0
    X2_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx, %r8,   0,  64
    X2_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx, %r8, 128, 192
    X2_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx, %r8, 256, 320
    X2_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx, %r8, 384, 448
.else
    X2_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx, %r8,   0,  64
    X2_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx, %r8, 128, 192
    X2_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx, %r8, 256, 320
    X2_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx, %r8, 384, 448
.endif
    addq       $512, %rbx
    addq       $512, %r8
    subq       $4, %rax
    cmpq       $4, %rax
    jae        \pfx\()_b_p0_4
\pfx\()_b_p0_1:
    testq      %rax, %rax
    jz         \pfx\()_b_p0_d
\pfx\()_b_p0_1l:
.if \is_dec == 0
    X2_ENC_ONE %rbx, %r8, 0, 64
.else
    X2_DEC_ONE %rbx, %r8, 0, 64
.endif
    addq       $128, %rbx
    addq       $128, %r8
    subq       $1, %rax
    jnz        \pfx\()_b_p0_1l
\pfx\()_b_p0_d:
    X2_STORE_STRIDED %rsp, 64

    /* Pair 1 */
    leaq       32(%rsp), %rbx
    X2_LOAD_STRIDED %rbx, 64
    leaq       32(%rdi), %rbx
    leaq       32(%rdx), %r8
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         \pfx\()_b_p1_1
.p2align 5
\pfx\()_b_p1_4:
.if \is_dec == 0
    X2_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx, %r8,   0,  64
    X2_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx, %r8, 128, 192
    X2_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx, %r8, 256, 320
    X2_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx, %r8, 384, 448
.else
    X2_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx, %r8,   0,  64
    X2_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx, %r8, 128, 192
    X2_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx, %r8, 256, 320
    X2_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx, %r8, 384, 448
.endif
    addq       $512, %rbx
    addq       $512, %r8
    subq       $4, %rax
    cmpq       $4, %rax
    jae        \pfx\()_b_p1_4
\pfx\()_b_p1_1:
    testq      %rax, %rax
    jz         \pfx\()_b_p1_d
\pfx\()_b_p1_1l:
.if \is_dec == 0
    X2_ENC_ONE %rbx, %r8, 0, 64
.else
    X2_DEC_ONE %rbx, %r8, 0, 64
.endif
    addq       $128, %rbx
    addq       $128, %r8
    subq       $1, %rax
    jnz        \pfx\()_b_p1_1l
\pfx\()_b_p1_d:
    leaq       32(%rsp), %rbx
    X2_STORE_STRIDED %rbx, 64

    movq       %r10, %rax
    shlq       $7, %rax
    addq       %rax, %rdi
    addq       %rax, %rdx
    subq       %r10, %r15
    jnz        \pfx\()_b_pt_t

\pfx\()_b_pr:
    movq       %r13, %r10
    andq       $127, %r10
    jz         \pfx\()_b_fin
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %ymm10, 512(%rsp)
    vmovdqu    %ymm10, 544(%rsp)
    vmovdqu    %ymm10, 576(%rsp)
    vmovdqu    %ymm10, 608(%rsp)
    leaq       512(%rsp), %rbx
    COPY_BYTES_127 %rbx, %rdx, %r10, \pfx\()_bpi
    /* Pair 0 */
    X2_LOAD_STRIDED %rsp, 64
.if \is_dec == 0
    X2_ENC_ONE %rsp, %rsp, 512, 576
.else
    vpand      %ymm2, %ymm3, %ymm12
    vpand      %ymm6, %ymm7, %ymm13
    vpxor      %ymm1, %ymm6, %ymm14
    vpxor      %ymm2, %ymm5, %ymm15
    vpxor      %ymm12, %ymm14, %ymm14
    vpxor      %ymm13, %ymm15, %ymm15
    vpxor      512(%rsp), %ymm14, %ymm14
    vpxor      576(%rsp), %ymm15, %ymm15
    leaq       (.L_mask + 128)(%rip), %rax
    subq       %r10, %rax
    vpand       0(%rax), %ymm14, %ymm14
    vpand      64(%rax), %ymm15, %ymm15
    vmovdqu    %ymm14, 512(%rsp)
    vmovdqu    %ymm15, 576(%rsp)
    X2_UPD_REG 14, 15
.endif
    X2_STORE_STRIDED %rsp, 64
    /* Pair 1 */
    leaq       32(%rsp), %rbx
    X2_LOAD_STRIDED %rbx, 64
.if \is_dec == 0
    X2_ENC_ONE %rsp, %rsp, 544, 608
.else
    vpand      %ymm2, %ymm3, %ymm12
    vpand      %ymm6, %ymm7, %ymm13
    vpxor      %ymm1, %ymm6, %ymm14
    vpxor      %ymm2, %ymm5, %ymm15
    vpxor      %ymm12, %ymm14, %ymm14
    vpxor      %ymm13, %ymm15, %ymm15
    vpxor      544(%rsp), %ymm14, %ymm14
    vpxor      608(%rsp), %ymm15, %ymm15
    leaq       (.L_mask + 128)(%rip), %rax
    subq       %r10, %rax
    vpand      32(%rax), %ymm14, %ymm14
    vpand      96(%rax), %ymm15, %ymm15
    vmovdqu    %ymm14, 544(%rsp)
    vmovdqu    %ymm15, 608(%rsp)
    X2_UPD_REG 14, 15
.endif
    leaq       32(%rsp), %rbx
    X2_STORE_STRIDED %rbx, 64
    leaq       512(%rsp), %rbx
    COPY_BYTES_127 %rdi, %rbx, %r10, \pfx\()_bpo

\pfx\()_b_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    vmovq      %r12, %xmm14
    vpinsrq    $1, %r13, %xmm14, %xmm14
    vinserti128 $1, %xmm14, %ymm14, %ymm14
    /* Pair 0 finalize */
    X2_LOAD_STRIDED %rsp, 64
    vpxor      %ymm2, %ymm14, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    vpxor      %ymm0, %ymm1, %ymm12
    vpxor      %ymm2, %ymm3, %ymm8
    vpxor      %ymm8, %ymm12, %ymm12
    vpxor      %ymm4, %ymm5, %ymm13
    vpxor      %ymm6, %ymm7, %ymm9
    vpxor      %ymm9, %ymm13, %ymm13
    cmpq       $16, %r11
    jne        \pfx\()_bf32
    vpxor      %ymm7, %ymm13, %ymm13
    vpxor      %ymm13, %ymm12, %ymm12
    /* Pair 1 finalize (16B) */
    leaq       32(%rsp), %rbx
    X2_LOAD_STRIDED %rbx, 64
    vpxor      %ymm2, %ymm14, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    vpxor      %ymm0, %ymm1, %ymm8
    vpxor      %ymm2, %ymm3, %ymm9
    vpxor      %ymm4, %ymm5, %ymm10
    vpxor      %ymm9, %ymm8, %ymm8
    vpxor      %ymm6, %ymm10, %ymm10
    vpxor      %ymm10, %ymm8, %ymm8
    vpxor      %ymm12, %ymm8, %ymm8
    vextracti128 $1, %ymm8, %xmm9
    vpxor      %xmm9, %xmm8, %xmm8
    vmovdqu    %xmm8, (%rsi)
    jmp        \pfx\()_b_wipe
\pfx\()_bf32:
    leaq       32(%rsp), %rbx
    X2_LOAD_STRIDED %rbx, 64
    vpxor      %ymm2, %ymm14, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    vpxor      %ymm0, %ymm1, %ymm8
    vpxor      %ymm2, %ymm3, %ymm9
    vpxor      %ymm9, %ymm8, %ymm8
    vpxor      %ymm4, %ymm5, %ymm10
    vpxor      %ymm6, %ymm7, %ymm11
    vpxor      %ymm11, %ymm10, %ymm10
    vpxor      %ymm12, %ymm8,  %ymm8
    vpxor      %ymm13, %ymm10, %ymm10
    vextracti128 $1, %ymm8,  %xmm9
    vpxor      %xmm9,  %xmm8,  %xmm8
    vextracti128 $1, %ymm10, %xmm11
    vpxor      %xmm11, %xmm10, %xmm10
    vmovdqu    %xmm8,   0(%rsi)
    vmovdqu    %xmm10, 16(%rsi)

\pfx\()_b_wipe:
    /* Wipe the 512 B state and the 128 B pad. */
    vpxor      %xmm0, %xmm0, %xmm0
    .irp off,0,32,64,96,128,160,192,224,256,288,320,352,384,416,448,480
    vmovdqu    %ymm0, \off(%rsp)
    .endr
    addq       $512, %rsp
    ONESHOT_LEAVE_VEX 320
.endm

FUNC_BEGIN(turkey_aegis128x4_seal_oneshot_vaes256)
    ONESHOT_ENTER_VEX 320
    X4_ONESHOT_BODY 0, .L_x4s
FUNC_END(turkey_aegis128x4_seal_oneshot_vaes256)

FUNC_BEGIN(turkey_aegis128x4_open_oneshot_vaes256)
    ONESHOT_ENTER_VEX 320
    X4_ONESHOT_BODY 1, .L_x4o
FUNC_END(turkey_aegis128x4_open_oneshot_vaes256)

/*
 * 128X4 mac_oneshot: pair 0 (from init_st) to its tags, saving st0; then pair 1; then all lane
 * tags are absorbed into st0.
 * Above 8 KiB the pairs run in 64-block tiles on a 512 B stack state, wiped afterwards.
 */
FUNC_BEGIN(turkey_aegis128x4_mac_oneshot_vaes256)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    pushq      %rbp
    movq       %rsp, %rbp
    pushq      %rbx
    pushq      %r12
    pushq      %r13
    pushq      %r14
    pushq      %r15
#if ABI_WIN64
    pushq      %rdi
    pushq      %rsi
    subq       $(256 + 160), %rsp
    SAVE_XMMS_WIN64 256
    movq       %rcx, %rdi
    movq       %rdx, %rsi
    movq       %r8,  %r11
    movq       %r9,  %rdx
#else
    subq       $256, %rsp
    movq       %rdx, %r11
    movq       %rcx, %rdx
#endif
    /* Normalized: rdi=init_st, rsi=tag, r11=tag_len, rdx=data, r10=data_len */
    /* Local 256 B: 0..127(%rsp)=pad, 128..255(%rsp)=st0 (4-YMM) */
    movq       %r10, %r12
    cmpq       $8192, %r10
    ja         .L_x4m_big

    /* Up to 8 KiB: pair 0, then pair 1 */
    movq       %r12, %r10
    andq       $127, %r10
    jz         .L_x4m_p0
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %ymm10,  0(%rsp)
    vmovdqu    %ymm10, 32(%rsp)
    vmovdqu    %ymm10, 64(%rsp)
    vmovdqu    %ymm10, 96(%rsp)
    movq       %r12, %rbx
    andq       $-128, %rbx
    addq       %rdx, %rbx
    movq       %rsp, %r13
    COPY_BYTES_127 %r13, %rbx, %r10, .L_x4m_ft

.L_x4m_p0:
    X2_LOAD_STRIDED %rdi, 64
    movq       %rdx, %rbx
    movq       %r12, %r10
    shrq       $7, %r10
    cmpq       $4, %r10
    jb         .L_x4m_p0_1
.p2align 5
.L_x4m_p0_4:
    X2_ABS_STEP %rbx,   0,  64
    X2_ABS_STEP %rbx, 128, 192
    X2_ABS_STEP %rbx, 256, 320
    X2_ABS_STEP %rbx, 384, 448
    addq       $512, %rbx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_x4m_p0_4
.L_x4m_p0_1:
    testq      %r10, %r10
    jz         .L_x4m_p0_t
.L_x4m_p0_1l:
    X2_ABS_STEP %rbx, 0, 64
    addq       $128, %rbx
    subq       $1, %r10
    jnz        .L_x4m_p0_1l
.L_x4m_p0_t:
    testq      $127, %r12
    jz         .L_x4m_p0_f
    X2_ABS_STEP %rsp, 0, 64
.L_x4m_p0_f:
    leaq       0(, %r12, 8), %r13
    leaq       0(, %r11, 8), %r15
    vmovq      %r13, %xmm14
    vpinsrq    $1, %r15, %xmm14, %xmm14
    vinserti128 $1, %xmm14, %ymm14, %ymm14
    vpxor      %ymm2, %ymm14, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    /* Save lane 0 st0 (4-YMM) at 128..255(%rsp) */
    vinserti128 $1, %xmm4, %ymm0, %ymm8
    vinserti128 $1, %xmm5, %ymm1, %ymm9
    vinserti128 $1, %xmm6, %ymm2, %ymm10
    vinserti128 $1, %xmm7, %ymm3, %ymm11
    vmovdqu    %ymm8,  128(%rsp)
    vmovdqu    %ymm9,  160(%rsp)
    vmovdqu    %ymm10, 192(%rsp)
    vmovdqu    %ymm11, 224(%rsp)
    /* Keep pair 0 tag part in ymm12 (16B: [t0,t1]; 32B: [x0[1],x1[1]]) */
    vpxor      %ymm0, %ymm1, %ymm12
    vpxor      %ymm2, %ymm3, %ymm8
    vpxor      %ymm8, %ymm12, %ymm12
    vpxor      %ymm4, %ymm5, %ymm13
    vpxor      %ymm6, %ymm7, %ymm9
    vpxor      %ymm9, %ymm13, %ymm13
    cmpq       $16, %r11
    jne        .L_x4m_p0_32
    vpxor      %ymm7, %ymm13, %ymm13
    vpxor      %ymm13, %ymm12, %ymm12
    jmp        .L_x4m_p1
.L_x4m_p0_32:
    vextracti128 $1, %ymm12, %xmm12
    vextracti128 $1, %ymm13, %xmm13
    vinserti128 $1, %xmm13, %ymm12, %ymm12

.L_x4m_p1:
    leaq       32(%rdi), %rbx
    X2_LOAD_STRIDED %rbx, 64
    leaq       32(%rdx), %rbx
    movq       %r12, %r10
    shrq       $7, %r10
    cmpq       $4, %r10
    jb         .L_x4m_p1_1
.p2align 5
.L_x4m_p1_4:
    X2_ABS_STEP %rbx,   0,  64
    X2_ABS_STEP %rbx, 128, 192
    X2_ABS_STEP %rbx, 256, 320
    X2_ABS_STEP %rbx, 384, 448
    addq       $512, %rbx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_x4m_p1_4
.L_x4m_p1_1:
    testq      %r10, %r10
    jz         .L_x4m_p1_t
.L_x4m_p1_1l:
    X2_ABS_STEP %rbx, 0, 64
    addq       $128, %rbx
    subq       $1, %r10
    jnz        .L_x4m_p1_1l
.L_x4m_p1_t:
    testq      $127, %r12
    jz         .L_x4m_p1_f
    X2_ABS_STEP %rsp, 32, 96
.L_x4m_p1_f:
    vpxor      %ymm2, %ymm14, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    cmpq       $16, %r11
    jne        .L_x4m_p1_32
    vpxor      %ymm0, %ymm1, %ymm13
    vpxor      %ymm2, %ymm3, %ymm8
    vpxor      %ymm4, %ymm5, %ymm9
    vpxor      %ymm8, %ymm13, %ymm13
    vpxor      %ymm6, %ymm9, %ymm9
    vpxor      %ymm9, %ymm13, %ymm13
    vmovdqu    128(%rsp), %ymm0
    vmovdqu    160(%rsp), %ymm1
    vmovdqu    192(%rsp), %ymm2
    vmovdqu    224(%rsp), %ymm3
    L128_Y4_UPD 12
    L128_Y4_UPD 13
    jmp        .L_x4m_end
.L_x4m_p1_32:
    vpxor      %ymm0, %ymm1, %ymm8
    vpxor      %ymm2, %ymm3, %ymm9
    vpxor      %ymm9, %ymm8, %ymm8
    vpxor      %ymm4, %ymm5, %ymm10
    vpxor      %ymm6, %ymm7, %ymm11
    vpxor      %ymm11, %ymm10, %ymm10
    vinserti128 $1, %xmm10, %ymm8, %ymm13
    vextracti128 $1, %ymm8,  %xmm15
    vextracti128 $1, %ymm10, %xmm11
    vinserti128 $1, %xmm11, %ymm15, %ymm15
    vmovdqu    128(%rsp), %ymm0
    vmovdqu    160(%rsp), %ymm1
    vmovdqu    192(%rsp), %ymm2
    vmovdqu    224(%rsp), %ymm3
    L128_Y4_UPD 12
    L128_Y4_UPD 13
    L128_Y4_UPD 15
.L_x4m_end:
    movl       $4, %r10d
    L128_Y4_FIN %rsi, %r11, %r10, %r15, .L_x4m_f32, .L_x4m_fd
    vpxor      %xmm0, %xmm0, %xmm0
    .irp off,0,32,64,96,128,160,192,224
    vmovdqu    %ymm0, \off(%rsp)
    .endr
    .irp r,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 256
    addq       $(256 + 160), %rsp
    popq       %rsi
    popq       %rdi
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
    addq       $256, %rsp
#endif
    popq       %r15
    popq       %r14
    popq       %r13
    popq       %r12
    popq       %rbx
    popq       %rbp
    vzeroupper
    ret

.p2align 5
.L_x4m_big:
    /* Above 8 KiB: copy init_st (512 B) to the stack, run 64-block tiles, finalize. */
    subq       $512, %rsp
    .irp off,0,32,64,96,128,160,192,224,256,288,320,352,384,416,448,480
    vmovdqu    \off(%rdi), %ymm0
    vmovdqu    %ymm0, \off(%rsp)
    .endr
    movq       %r12, %r15
    shrq       $7, %r15
.p2align 5
.L_x4m_bt:
    movq       %r15, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    /* Pair 0 */
    X2_LOAD_STRIDED %rsp, 64
    movq       %rdx, %rbx
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_x4m_b0_1
.p2align 5
.L_x4m_b0_4:
    X2_ABS_STEP %rbx,   0,  64
    X2_ABS_STEP %rbx, 128, 192
    X2_ABS_STEP %rbx, 256, 320
    X2_ABS_STEP %rbx, 384, 448
    addq       $512, %rbx
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_x4m_b0_4
.L_x4m_b0_1:
    testq      %rax, %rax
    jz         .L_x4m_b0_d
.L_x4m_b0_1l:
    X2_ABS_STEP %rbx, 0, 64
    addq       $128, %rbx
    subq       $1, %rax
    jnz        .L_x4m_b0_1l
.L_x4m_b0_d:
    X2_STORE_STRIDED %rsp, 64

    /* Pair 1 */
    leaq       32(%rsp), %rbx
    X2_LOAD_STRIDED %rbx, 64
    leaq       32(%rdx), %rbx
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_x4m_b1_1
.p2align 5
.L_x4m_b1_4:
    X2_ABS_STEP %rbx,   0,  64
    X2_ABS_STEP %rbx, 128, 192
    X2_ABS_STEP %rbx, 256, 320
    X2_ABS_STEP %rbx, 384, 448
    addq       $512, %rbx
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_x4m_b1_4
.L_x4m_b1_1:
    testq      %rax, %rax
    jz         .L_x4m_b1_d
.L_x4m_b1_1l:
    X2_ABS_STEP %rbx, 0, 64
    addq       $128, %rbx
    subq       $1, %rax
    jnz        .L_x4m_b1_1l
.L_x4m_b1_d:
    leaq       32(%rsp), %rbx
    X2_STORE_STRIDED %rbx, 64

    movq       %r10, %rax
    shlq       $7, %rax
    addq       %rax, %rdx
    subq       %r10, %r15
    jnz        .L_x4m_bt

    /* Tail block (if any) */
    movq       %r12, %r10
    andq       $127, %r10
    jz         .L_x4m_bf
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %ymm10, 512(%rsp)
    vmovdqu    %ymm10, 544(%rsp)
    vmovdqu    %ymm10, 576(%rsp)
    vmovdqu    %ymm10, 608(%rsp)
    leaq       512(%rsp), %rbx
    COPY_BYTES_127 %rbx, %rdx, %r10, .L_x4m_bcp
    X2_LOAD_STRIDED %rsp, 64
    X2_ABS_STEP %rsp, 512, 576
    X2_STORE_STRIDED %rsp, 64
    leaq       32(%rsp), %rbx
    X2_LOAD_STRIDED %rbx, 64
    X2_ABS_STEP %rsp, 544, 608
    leaq       32(%rsp), %rbx
    X2_STORE_STRIDED %rbx, 64

.L_x4m_bf:
    /* Finalize MAC from stack state at 0..511(%rsp), st0 at 640..767(%rsp) */
    leaq       0(, %r12, 8), %r13
    leaq       0(, %r11, 8), %r15
    vmovq      %r13, %xmm14
    vpinsrq    $1, %r15, %xmm14, %xmm14
    vinserti128 $1, %xmm14, %ymm14, %ymm14
    X2_LOAD_STRIDED %rsp, 64
    vpxor      %ymm2, %ymm14, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    vinserti128 $1, %xmm4, %ymm0, %ymm8
    vinserti128 $1, %xmm5, %ymm1, %ymm9
    vinserti128 $1, %xmm6, %ymm2, %ymm10
    vinserti128 $1, %xmm7, %ymm3, %ymm11
    vmovdqu    %ymm8,  640(%rsp)
    vmovdqu    %ymm9,  672(%rsp)
    vmovdqu    %ymm10, 704(%rsp)
    vmovdqu    %ymm11, 736(%rsp)
    vpxor      %ymm0, %ymm1, %ymm12
    vpxor      %ymm2, %ymm3, %ymm8
    vpxor      %ymm8, %ymm12, %ymm12
    vpxor      %ymm4, %ymm5, %ymm13
    vpxor      %ymm6, %ymm7, %ymm9
    vpxor      %ymm9, %ymm13, %ymm13
    cmpq       $16, %r11
    jne        .L_x4m_bf32
    vpxor      %ymm7, %ymm13, %ymm13
    vpxor      %ymm13, %ymm12, %ymm12
    leaq       32(%rsp), %rbx
    X2_LOAD_STRIDED %rbx, 64
    vpxor      %ymm2, %ymm14, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    vpxor      %ymm0, %ymm1, %ymm13
    vpxor      %ymm2, %ymm3, %ymm8
    vpxor      %ymm4, %ymm5, %ymm9
    vpxor      %ymm8, %ymm13, %ymm13
    vpxor      %ymm6, %ymm9, %ymm9
    vpxor      %ymm9, %ymm13, %ymm13
    vmovdqu    640(%rsp), %ymm0
    vmovdqu    672(%rsp), %ymm1
    vmovdqu    704(%rsp), %ymm2
    vmovdqu    736(%rsp), %ymm3
    L128_Y4_UPD 12
    L128_Y4_UPD 13
    jmp        .L_x4m_bwipe
.L_x4m_bf32:
    vextracti128 $1, %ymm12, %xmm12
    vextracti128 $1, %ymm13, %xmm13
    vinserti128 $1, %xmm13, %ymm12, %ymm12
    leaq       32(%rsp), %rbx
    X2_LOAD_STRIDED %rbx, 64
    vpxor      %ymm2, %ymm14, %ymm10
    .rept 7
    X2_UPD_REG 10, 10
    .endr
    vpxor      %ymm0, %ymm1, %ymm8
    vpxor      %ymm2, %ymm3, %ymm9
    vpxor      %ymm9, %ymm8, %ymm8
    vpxor      %ymm4, %ymm5, %ymm10
    vpxor      %ymm6, %ymm7, %ymm11
    vpxor      %ymm11, %ymm10, %ymm10
    vinserti128 $1, %xmm10, %ymm8, %ymm13
    vextracti128 $1, %ymm8,  %xmm15
    vextracti128 $1, %ymm10, %xmm11
    vinserti128 $1, %xmm11, %ymm15, %ymm15
    vmovdqu    640(%rsp), %ymm0
    vmovdqu    672(%rsp), %ymm1
    vmovdqu    704(%rsp), %ymm2
    vmovdqu    736(%rsp), %ymm3
    L128_Y4_UPD 12
    L128_Y4_UPD 13
    L128_Y4_UPD 15
.L_x4m_bwipe:
    /* Finalize uses ymm0..3, so it must come before the wipe of the 512 B state. */
    movl       $4, %r10d
    L128_Y4_FIN %rsi, %r11, %r10, %r15, .L_x4m_bf_32, .L_x4m_bf_d
    vpxor      %xmm0, %xmm0, %xmm0
    .irp off,0,32,64,96,128,160,192,224,256,288,320,352,384,416,448,480
    vmovdqu    %ymm0, \off(%rsp)
    .endr
    addq       $512, %rsp
    .irp off,0,32,64,96,128,160,192,224
    vmovdqu    %ymm0, \off(%rsp)
    .endr
    .irp r,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 256
    addq       $(256 + 160), %rsp
    popq       %rsi
    popq       %rdi
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
    addq       $256, %rsp
#endif
    popq       %r15
    popq       %r14
    popq       %r13
    popq       %r12
    popq       %rbx
    popq       %rbp
    vzeroupper
    ret
FUNC_END(turkey_aegis128x4_mac_oneshot_vaes256)

NOTE_GNU_STACK
