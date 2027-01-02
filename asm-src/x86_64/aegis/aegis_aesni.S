/*
 * aegis_aesni.S - AES-NI baseline for the six RFC 10032 AEGIS variants: 128L, 128X2, 128X4, 256,
 * 256X2 and 256X4 (MIT OR Apache-2.0).
 *
 * 128-bit VEX code only, so no vzeroupper is needed.
 *   - 128L, 128X2, 128X4: 8 XMM with a period-2 register rotation, one lane at a time; the
 *     multi-lane variants run in 64-block tiles to stay in L1D.
 *   - 256: 6 XMM with a period-2 register rotation.
 *   - 256X2, 256X4: two interleaved lanes (xmm0..5 lane A, xmm6..11 lane B, xmm12..15 scratch).
 *     Six AES rounds per step do not fill two AES units with a 4-cycle latency; twelve do.
 *
 * State layouts (64-byte aligned):
 *   aegis128l  : s[0..7][16] (128 B)   aegis256   : s[0..5][16] (96 B)
 *   aegis128x2 : s[0..7][32] (256 B)   aegis256x2 : s[0..5][32] (192 B)
 *   aegis128x4 : s[0..7][64] (512 B)   aegis256x4 : s[0..5][64] (384 B)
 */

#include "x86_asm_abi.inc"

RODATA_SECTION
.p2align 4
.L_c0:
    .byte 0x00,0x01,0x01,0x02,0x03,0x05,0x08,0x0d,0x15,0x22,0x37,0x59,0x90,0xe9,0x79,0x62
.p2align 4
.L_c1:
    .byte 0xdb,0x3d,0x18,0x55,0x6d,0xc2,0x2f,0xf1,0x20,0x11,0x31,0x42,0x73,0xb5,0x28,0xdd
.p2align 4
.L_ctx_x2:
    .long 0x00000100,0,0,0
    .long 0x00000101,0,0,0
.p2align 4
.L_ctx_x4:
    .long 0x00000300,0,0,0
    .long 0x00000301,0,0,0
    .long 0x00000302,0,0,0
    .long 0x00000303,0,0,0
.p2align 4
.L_mask:
    .fill 128, 1, 0xff
    .fill 128, 1, 0x00

/* Frame helpers, wipes and byte copies */
.macro WIPE_LOCAL nbytes
    vpxor      %xmm0, %xmm0, %xmm0
.if \nbytes >= 16
    vmovdqu    %xmm0,   0(%rsp)
.endif
.if \nbytes >= 32
    vmovdqu    %xmm0,  16(%rsp)
.endif
.if \nbytes >= 48
    vmovdqu    %xmm0,  32(%rsp)
.endif
.if \nbytes >= 64
    vmovdqu    %xmm0,  48(%rsp)
.endif
.if \nbytes >= 96
    vmovdqu    %xmm0,  64(%rsp)
    vmovdqu    %xmm0,  80(%rsp)
.endif
.if \nbytes >= 128
    vmovdqu    %xmm0,  96(%rsp)
    vmovdqu    %xmm0, 112(%rsp)
.endif
.if \nbytes >= 160
    vmovdqu    %xmm0, 128(%rsp)
    vmovdqu    %xmm0, 144(%rsp)
.endif
.if \nbytes >= 192
    vmovdqu    %xmm0, 160(%rsp)
    vmovdqu    %xmm0, 176(%rsp)
.endif
.if \nbytes >= 256
    vmovdqu    %xmm0, 192(%rsp)
    vmovdqu    %xmm0, 208(%rsp)
    vmovdqu    %xmm0, 224(%rsp)
    vmovdqu    %xmm0, 240(%rsp)
.endif
.if \nbytes >= 320
    vmovdqu    %xmm0, 256(%rsp)
    vmovdqu    %xmm0, 272(%rsp)
    vmovdqu    %xmm0, 288(%rsp)
    vmovdqu    %xmm0, 304(%rsp)
.endif
.endm

.macro ENTER_XMM local_b
#if ABI_WIN64
    subq       $(\local_b + 168), %rsp
    SAVE_XMMS_WIN64 \local_b
#else
.if \local_b > 0
    subq       $(\local_b + 8), %rsp
.endif
#endif
.endm

.macro LEAVE_XMM local_b
    WIPE_LOCAL \local_b
    .irp r,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 \local_b
    addq       $(\local_b + 168), %rsp
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
.if \local_b > 0
    addq       $(\local_b + 8), %rsp
.endif
#endif
    ret
.endm

.macro ONESHOT_ENTER_XMM local_b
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
    subq       $(\local_b + 168), %rsp
    SAVE_XMMS_WIN64 \local_b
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
    subq       $(\local_b + 8), %rsp
    movq       %rdx, %r11
    movq       16(%rbp), %r12
    movq       24(%rbp), %rdx
    movq       32(%rbp), %r13
#endif
.endm

.macro ONESHOT_LEAVE_XMM local_b
    WIPE_LOCAL \local_b
    ONESHOT_LEAVE_XMM_NOWIPE \local_b
.endm

.macro ONESHOT_LEAVE_XMM_NOWIPE local_b
    .irp r,0,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 \local_b
    addq       $(\local_b + 168), %rsp
    popq       %rsi
    popq       %rdi
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
    addq       $(\local_b + 8), %rsp
#endif
    popq       %r15
    popq       %r14
    popq       %r13
    popq       %r12
    popq       %rbx
    popq       %rbp
    ret
.endm

.macro MAC_ENTER_XMM local_b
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
    subq       $(\local_b + 168), %rsp
    SAVE_XMMS_WIN64 \local_b
    movq       %rcx, %rdi
    movq       %rdx, %rsi
    movq       %r8,  %r11
    movq       %r9,  %rdx
#else
    subq       $(\local_b + 8), %rsp
    movq       %rdx, %r11
    movq       %rcx, %rdx
#endif
    movq       %r10, %r12
.endm

.macro COPY_15 dst, src, len, pfx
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

.macro COPY_31 dst, src, len, pfx
    testq      $16, \len
    jz         \pfx\()_8
    movq       0(\src), %rax
    movq       8(\src), %r14
    movq       %rax, 0(\dst)
    movq       %r14, 8(\dst)
    addq       $16, \src
    addq       $16, \dst
\pfx\()_8:
    COPY_15 \dst, \src, \len, \pfx
.endm

.macro COPY_63 dst, src, len, pfx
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
    COPY_31 \dst, \src, \len, \pfx
.endm

.macro COPY_127 dst, src, len, pfx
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
    COPY_63 \dst, \src, \len, \pfx
.endm

/* 8-XMM AEGIS-128 macros (shared by 128L, 128X2 and 128X4) */
.macro A128_LOAD base, stride
    vmovdqu    (0 * \stride)(\base), %xmm0
    vmovdqu    (1 * \stride)(\base), %xmm1
    vmovdqu    (2 * \stride)(\base), %xmm2
    vmovdqu    (3 * \stride)(\base), %xmm3
    vmovdqu    (4 * \stride)(\base), %xmm4
    vmovdqu    (5 * \stride)(\base), %xmm5
    vmovdqu    (6 * \stride)(\base), %xmm6
    vmovdqu    (7 * \stride)(\base), %xmm7
.endm

.macro A128_STORE base, stride
    vmovdqu    %xmm0, (0 * \stride)(\base)
    vmovdqu    %xmm1, (1 * \stride)(\base)
    vmovdqu    %xmm2, (2 * \stride)(\base)
    vmovdqu    %xmm3, (3 * \stride)(\base)
    vmovdqu    %xmm4, (4 * \stride)(\base)
    vmovdqu    %xmm5, (5 * \stride)(\base)
    vmovdqu    %xmm6, (6 * \stride)(\base)
    vmovdqu    %xmm7, (7 * \stride)(\base)
.endm

.macro A128_UPD_REG m0, m1
    vaesenc    %xmm\m0, %xmm7, %xmm8
    vaesenc    %xmm\m1, %xmm3, %xmm9
    vaesenc    %xmm7, %xmm6, %xmm7
    vaesenc    %xmm3, %xmm2, %xmm3
    vaesenc    %xmm6, %xmm5, %xmm6
    vaesenc    %xmm2, %xmm1, %xmm2
    vaesenc    %xmm5, %xmm4, %xmm5
    vaesenc    %xmm1, %xmm0, %xmm1
    vpxor      %xmm8, %xmm0, %xmm0
    vpxor      %xmm9, %xmm4, %xmm4
.endm

.macro A128_ABS_STEP src_reg, off0, off1
    vmovdqu    (\off0)(\src_reg), %xmm8
    vmovdqu    (\off1)(\src_reg), %xmm9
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

.macro A128_ENC_ROT s0,s1,s2,s3,s4,s5,s6,s7, n5,n6,n7, m0,m1, outp, inp, off0, off1
    vmovdqu    (\off0)(\inp), %xmm\m0
    vmovdqu    (\off1)(\inp), %xmm\m1
    vpand      %xmm\s2, %xmm\s3, %xmm14
    vpand      %xmm\s6, %xmm\s7, %xmm15
    vaesenc    %xmm\s7, %xmm\s6, %xmm\n7
    vaesenc    %xmm\s6, %xmm\s5, %xmm\n6
    vaesenc    %xmm\s5, %xmm\s4, %xmm\n5
    vpxor      %xmm\s1, %xmm\s6, %xmm\s6
    vpxor      %xmm\s2, %xmm\s5, %xmm\s5
    vpxor      %xmm\m0, %xmm14,  %xmm14
    vpxor      %xmm\m1, %xmm15,  %xmm15
    vpxor      %xmm14,  %xmm\s6, %xmm\s6
    vpxor      %xmm15,  %xmm\s5, %xmm\s5
    vmovdqu    %xmm\s6, (\off0)(\outp)
    vmovdqu    %xmm\s5, (\off1)(\outp)
    vaesenc    %xmm\m0, %xmm\s7, %xmm\m0
    vaesenc    %xmm\m1, %xmm\s3, %xmm\m1
    vpxor      %xmm\s0, %xmm\m0, %xmm\m0
    vpxor      %xmm\s4, %xmm\m1, %xmm\m1
    vaesenc    %xmm\s3, %xmm\s2, %xmm\s3
    vaesenc    %xmm\s2, %xmm\s1, %xmm\s2
    vaesenc    %xmm\s1, %xmm\s0, %xmm\s1
.endm

.macro A128_DEC_ROT s0,s1,s2,s3,s4,s5,s6,s7, n5,n6,n7, n0,n4, outp, inp, off0, off1
    vmovdqu    (\off0)(\inp), %xmm13
    vaesenc    %xmm\s0, %xmm\s7, %xmm\n0
    vaesenc    %xmm\s4, %xmm\s3, %xmm\n4
    vaesenc    %xmm\s7, %xmm\s6, %xmm\n7
    vaesenc    %xmm\s6, %xmm\s5, %xmm\n6
    vaesenc    %xmm\s5, %xmm\s4, %xmm\n5
    vpand      %xmm\s2, %xmm\s3, %xmm14
    vpand      %xmm\s6, %xmm\s7, %xmm15
    vpxor      %xmm\s1, %xmm\s6, %xmm\s6
    vpxor      %xmm13,  %xmm14,  %xmm14
    vpxor      %xmm14,  %xmm\s6, %xmm\s6
    vmovdqu    %xmm\s6, (\off0)(\outp)
    vmovdqu    (\off1)(\inp), %xmm13
    vpxor      %xmm\s2, %xmm\s5, %xmm\s5
    vpxor      %xmm13,  %xmm15,  %xmm15
    vpxor      %xmm15,  %xmm\s5, %xmm\s5
    vmovdqu    %xmm\s5, (\off1)(\outp)
    vpxor      %xmm\s6, %xmm\n0, %xmm\n0
    vpxor      %xmm\s5, %xmm\n4, %xmm\n4
    vaesenc    %xmm\s3, %xmm\s2, %xmm\s3
    vaesenc    %xmm\s2, %xmm\s1, %xmm\s2
    vaesenc    %xmm\s1, %xmm\s0, %xmm\s1
.endm

.macro A128_ENC_ONE outp, inp, off0, off1
    vmovdqu    (\off0)(\inp), %xmm10
    vmovdqu    (\off1)(\inp), %xmm11
    vpand      %xmm2, %xmm3, %xmm12
    vpand      %xmm6, %xmm7, %xmm13
    vpxor      %xmm1, %xmm6, %xmm14
    vpxor      %xmm2, %xmm5, %xmm15
    vpxor      %xmm12, %xmm14, %xmm14
    vpxor      %xmm13, %xmm15, %xmm15
    vpxor      %xmm10, %xmm14, %xmm14
    vpxor      %xmm11, %xmm15, %xmm15
    vmovdqu    %xmm14, (\off0)(\outp)
    vmovdqu    %xmm15, (\off1)(\outp)
    A128_UPD_REG 10, 11
.endm

.macro A128_DEC_ONE outp, inp, off0, off1
    vpand      %xmm2, %xmm3, %xmm12
    vpand      %xmm6, %xmm7, %xmm13
    vpxor      %xmm1, %xmm6, %xmm14
    vpxor      %xmm2, %xmm5, %xmm15
    vpxor      %xmm12, %xmm14, %xmm14
    vpxor      %xmm13, %xmm15, %xmm15
    vpxor      (\off0)(\inp), %xmm14, %xmm14
    vpxor      (\off1)(\inp), %xmm15, %xmm15
    vmovdqu    %xmm14, (\off0)(\outp)
    vmovdqu    %xmm15, (\off1)(\outp)
    A128_UPD_REG 14, 15
.endm

/* Build single-lane 128 state in xmm0..7. If use_ctx != 0, xmm12 holds ctx. */
.macro A128_INIT_LANE key_reg, nonce_reg, use_ctx
    vmovdqu    (\key_reg), %xmm10
    vmovdqu    (\nonce_reg), %xmm11
    vmovdqa    .L_c0(%rip), %xmm2
    vmovdqa    .L_c1(%rip), %xmm1
    vpxor      %xmm11, %xmm10, %xmm0
    vmovdqa    %xmm1, %xmm3
    vmovdqa    %xmm0, %xmm4
    vpxor      %xmm2, %xmm10, %xmm5
    vpxor      %xmm1, %xmm10, %xmm6
    vmovdqa    %xmm5, %xmm7
    .rept 10
.if \use_ctx != 0
    vpxor      %xmm12, %xmm3, %xmm3
    vpxor      %xmm12, %xmm7, %xmm7
.endif
    A128_UPD_REG 11, 10
    .endr
.endm

/* Finalize single-lane 128 -> store tag (16 or 32 B) to (tag_reg). */
.macro A128_FIN_TAG tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    vmovq      \ad_bits, %xmm10
    vpinsrq    $1, \msg_bits, %xmm10, %xmm10
    vpxor      %xmm2, %xmm10, %xmm10
    .rept 7
    A128_UPD_REG 10, 10
    .endr
    vpxor      %xmm0, %xmm1, %xmm8
    vpxor      %xmm2, %xmm3, %xmm9
    vpxor      %xmm9, %xmm8, %xmm8
    vpxor      %xmm4, %xmm5, %xmm10
    vpxor      %xmm6, %xmm10, %xmm10
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxor      %xmm10, %xmm8, %xmm8
    vmovdqu    %xmm8, (\tag_reg)
    jmp        \lbl_done
\lbl_32:
    vpxor      %xmm7, %xmm10, %xmm10
    vmovdqu    %xmm8,   0(\tag_reg)
    vmovdqu    %xmm10, 16(\tag_reg)
\lbl_done:
.endm

/* AEGIS-128L */
FUNC_BEGIN(turkey_aegis128l_init_aesni)
    ENTER_XMM 0
    A128_INIT_LANE ARG2, ARG3, 0
    A128_STORE ARG1, 16
    LEAVE_XMM 0
FUNC_END(turkey_aegis128l_init_aesni)

FUNC_BEGIN(turkey_aegis128l_absorb_aesni)
    testq      ARG3, ARG3
    jz         .L_128la_ret
    ENTER_XMM 0
    A128_LOAD ARG1, 16
    cmpq       $4, ARG3
    jb         .L_128la_1
.p2align 5
.L_128la_4:
    A128_ABS_STEP ARG2,   0,  16
    A128_ABS_STEP ARG2,  32,  48
    A128_ABS_STEP ARG2,  64,  80
    A128_ABS_STEP ARG2,  96, 112
    addq       $128, ARG2
    subq       $4, ARG3
    cmpq       $4, ARG3
    jae        .L_128la_4
.L_128la_1:
    testq      ARG3, ARG3
    jz         .L_128la_done
.L_128la_1l:
    A128_ABS_STEP ARG2, 0, 16
    addq       $32, ARG2
    subq       $1, ARG3
    jnz        .L_128la_1l
.L_128la_done:
    A128_STORE ARG1, 16
    LEAVE_XMM 0
.L_128la_ret:
    ret
FUNC_END(turkey_aegis128l_absorb_aesni)

FUNC_BEGIN(turkey_aegis128l_enc_aesni)
    testq      ARG4, ARG4
    jz         .L_128le_ret
    ENTER_XMM 0
    A128_LOAD ARG1, 16
    cmpq       $4, ARG4
    jb         .L_128le_1
.p2align 5
.L_128le_4:
    A128_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, ARG2, ARG3,   0,  16
    A128_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, ARG2, ARG3,  32,  48
    A128_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, ARG2, ARG3,  64,  80
    A128_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, ARG2, ARG3,  96, 112
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_128le_4
.L_128le_1:
    testq      ARG4, ARG4
    jz         .L_128le_done
.L_128le_1l:
    A128_ENC_ONE ARG2, ARG3, 0, 16
    addq       $32, ARG2
    addq       $32, ARG3
    subq       $1, ARG4
    jnz        .L_128le_1l
.L_128le_done:
    A128_STORE ARG1, 16
    LEAVE_XMM 0
.L_128le_ret:
    ret
FUNC_END(turkey_aegis128l_enc_aesni)

FUNC_BEGIN(turkey_aegis128l_dec_aesni)
    testq      ARG4, ARG4
    jz         .L_128ld_ret
    ENTER_XMM 0
    A128_LOAD ARG1, 16
    cmpq       $4, ARG4
    jb         .L_128ld_1
.p2align 5
.L_128ld_4:
    A128_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, ARG2, ARG3,   0,  16
    A128_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, ARG2, ARG3,  32,  48
    A128_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, ARG2, ARG3,  64,  80
    A128_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, ARG2, ARG3,  96, 112
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_128ld_4
.L_128ld_1:
    testq      ARG4, ARG4
    jz         .L_128ld_done
.L_128ld_1l:
    A128_DEC_ONE ARG2, ARG3, 0, 16
    addq       $32, ARG2
    addq       $32, ARG3
    subq       $1, ARG4
    jnz        .L_128ld_1l
.L_128ld_done:
    A128_STORE ARG1, 16
    LEAVE_XMM 0
.L_128ld_ret:
    ret
FUNC_END(turkey_aegis128l_dec_aesni)

FUNC_BEGIN(turkey_aegis128l_dec_partial_aesni)
    pushq      %r14
    ENTER_XMM 32
    A128_LOAD ARG1, 16
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %xmm10,  0(%rsp)
    vmovdqu    %xmm10, 16(%rsp)
    movq       %rsp, %r10
    movq       ARG3, %r11
    COPY_31 %r10, %r11, ARG4, .L_128ldp_in
    vpand      %xmm2, %xmm3, %xmm12
    vpand      %xmm6, %xmm7, %xmm13
    vpxor      %xmm1, %xmm6, %xmm14
    vpxor      %xmm2, %xmm5, %xmm15
    vpxor      %xmm12, %xmm14, %xmm14
    vpxor      %xmm13, %xmm15, %xmm15
    vpxor       0(%rsp), %xmm14, %xmm14
    vpxor      16(%rsp), %xmm15, %xmm15
    leaq       (.L_mask + 128)(%rip), %rax
    subq       ARG4, %rax
    vpand       0(%rax), %xmm14, %xmm14
    vpand      16(%rax), %xmm15, %xmm15
    vmovdqu    %xmm14,  0(%rsp)
    vmovdqu    %xmm15, 16(%rsp)
    movq       ARG2, %r10
    movq       %rsp, %r11
    COPY_31 %r10, %r11, ARG4, .L_128ldp_out
    A128_UPD_REG 14, 15
    A128_STORE ARG1, 16
    WIPE_LOCAL 32
    .irp r,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 32
    addq       $(32 + 168), %rsp
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
    addq       $(32 + 8), %rsp
#endif
    popq       %r14
    ret
FUNC_END(turkey_aegis128l_dec_partial_aesni)

FUNC_BEGIN(turkey_aegis128l_finalize_aesni)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    ENTER_XMM 0
    A128_LOAD ARG1, 16
    A128_FIN_TAG ARG2, ARG3, ARG4, %r10, .L_128lf_32, .L_128lf_d
    A128_STORE ARG1, 16
    LEAVE_XMM 0
FUNC_END(turkey_aegis128l_finalize_aesni)

FUNC_BEGIN(turkey_aegis128l_finalize_mac_aesni)
    leaq       0(, ARG3, 8), %r10
    ENTER_XMM 0
    A128_LOAD ARG1, 16
    A128_FIN_TAG ARG2, ARG3, ARG4, %r10, .L_128lfm_32, .L_128lfm_d
    A128_STORE ARG1, 16
    LEAVE_XMM 0
FUNC_END(turkey_aegis128l_finalize_mac_aesni)

FUNC_BEGIN(turkey_aegis128l_seal_oneshot_aesni)
    ONESHOT_ENTER_XMM 32
    A128_INIT_LANE %rcx, %r8, 0
    movq       %r12, %r10
    shrq       $5, %r10
    jz         .L_128ls_ar
.p2align 5
.L_128ls_al:
    A128_ABS_STEP %r9, 0, 16
    addq       $32, %r9
    subq       $1, %r10
    jnz        .L_128ls_al
.L_128ls_ar:
    movq       %r12, %r10
    andq       $31, %r10
    jz         .L_128ls_pt
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %xmm10,  0(%rsp)
    vmovdqu    %xmm10, 16(%rsp)
    movq       %rsp, %rbx
    COPY_31 %rbx, %r9, %r10, .L_128ls_ac
    A128_ABS_STEP %rsp, 0, 16
.L_128ls_pt:
    movq       %r13, %r10
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_128ls_p1
.p2align 5
.L_128ls_p4:
    A128_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rdi, %rdx,   0,  16
    A128_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rdi, %rdx,  32,  48
    A128_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rdi, %rdx,  64,  80
    A128_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rdi, %rdx,  96, 112
    addq       $128, %rdi
    addq       $128, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_128ls_p4
.L_128ls_p1:
    testq      %r10, %r10
    jz         .L_128ls_pr
.L_128ls_p1l:
    A128_ENC_ONE %rdi, %rdx, 0, 16
    addq       $32, %rdi
    addq       $32, %rdx
    subq       $1, %r10
    jnz        .L_128ls_p1l
.L_128ls_pr:
    movq       %r13, %r10
    andq       $31, %r10
    jz         .L_128ls_fin
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %xmm10,  0(%rsp)
    vmovdqu    %xmm10, 16(%rsp)
    movq       %rsp, %rbx
    COPY_31 %rbx, %rdx, %r10, .L_128ls_pi
    A128_ENC_ONE %rsp, %rsp, 0, 16
    movq       %rsp, %rbx
    COPY_31 %rdi, %rbx, %r10, .L_128ls_po
.L_128ls_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    A128_FIN_TAG %rsi, %r11, %r12, %r13, .L_128ls_f32, .L_128ls_fd
    ONESHOT_LEAVE_XMM 32
FUNC_END(turkey_aegis128l_seal_oneshot_aesni)

FUNC_BEGIN(turkey_aegis128l_open_oneshot_aesni)
    ONESHOT_ENTER_XMM 32
    A128_INIT_LANE %rcx, %r8, 0
    movq       %r12, %r10
    shrq       $5, %r10
    jz         .L_128lo_ar
.p2align 5
.L_128lo_al:
    A128_ABS_STEP %r9, 0, 16
    addq       $32, %r9
    subq       $1, %r10
    jnz        .L_128lo_al
.L_128lo_ar:
    movq       %r12, %r10
    andq       $31, %r10
    jz         .L_128lo_ct
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %xmm10,  0(%rsp)
    vmovdqu    %xmm10, 16(%rsp)
    movq       %rsp, %rbx
    COPY_31 %rbx, %r9, %r10, .L_128lo_ac
    A128_ABS_STEP %rsp, 0, 16
.L_128lo_ct:
    movq       %r13, %r10
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_128lo_p1
.p2align 5
.L_128lo_p4:
    A128_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rdi, %rdx,   0,  16
    A128_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rdi, %rdx,  32,  48
    A128_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rdi, %rdx,  64,  80
    A128_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rdi, %rdx,  96, 112
    addq       $128, %rdi
    addq       $128, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_128lo_p4
.L_128lo_p1:
    testq      %r10, %r10
    jz         .L_128lo_pr
.L_128lo_p1l:
    A128_DEC_ONE %rdi, %rdx, 0, 16
    addq       $32, %rdi
    addq       $32, %rdx
    subq       $1, %r10
    jnz        .L_128lo_p1l
.L_128lo_pr:
    movq       %r13, %r10
    andq       $31, %r10
    jz         .L_128lo_fin
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %xmm10,  0(%rsp)
    vmovdqu    %xmm10, 16(%rsp)
    movq       %rsp, %rbx
    COPY_31 %rbx, %rdx, %r10, .L_128lo_ci
    vpand      %xmm2, %xmm3, %xmm12
    vpand      %xmm6, %xmm7, %xmm13
    vpxor      %xmm1, %xmm6, %xmm14
    vpxor      %xmm2, %xmm5, %xmm15
    vpxor      %xmm12, %xmm14, %xmm14
    vpxor      %xmm13, %xmm15, %xmm15
    vpxor       0(%rsp), %xmm14, %xmm14
    vpxor      16(%rsp), %xmm15, %xmm15
    leaq       (.L_mask + 128)(%rip), %rax
    subq       %r10, %rax
    vpand       0(%rax), %xmm14, %xmm14
    vpand      16(%rax), %xmm15, %xmm15
    vmovdqu    %xmm14,  0(%rsp)
    vmovdqu    %xmm15, 16(%rsp)
    movq       %rsp, %rbx
    COPY_31 %rdi, %rbx, %r10, .L_128lo_co
    A128_UPD_REG 14, 15
.L_128lo_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    A128_FIN_TAG %rsi, %r11, %r12, %r13, .L_128lo_f32, .L_128lo_fd
    ONESHOT_LEAVE_XMM 32
FUNC_END(turkey_aegis128l_open_oneshot_aesni)

FUNC_BEGIN(turkey_aegis128l_mac_oneshot_aesni)
    MAC_ENTER_XMM 32
    A128_LOAD %rdi, 16
    movq       %r12, %r10
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_128lm_1
.p2align 5
.L_128lm_4:
    A128_ABS_STEP %rdx,   0,  16
    A128_ABS_STEP %rdx,  32,  48
    A128_ABS_STEP %rdx,  64,  80
    A128_ABS_STEP %rdx,  96, 112
    addq       $128, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_128lm_4
.L_128lm_1:
    testq      %r10, %r10
    jz         .L_128lm_rem
.L_128lm_1l:
    A128_ABS_STEP %rdx, 0, 16
    addq       $32, %rdx
    subq       $1, %r10
    jnz        .L_128lm_1l
.L_128lm_rem:
    movq       %r12, %r10
    andq       $31, %r10
    jz         .L_128lm_fin
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %xmm10,  0(%rsp)
    vmovdqu    %xmm10, 16(%rsp)
    movq       %rsp, %rbx
    COPY_31 %rbx, %rdx, %r10, .L_128lm_cp
    A128_ABS_STEP %rsp, 0, 16
.L_128lm_fin:
    shlq       $3, %r12
    leaq       0(, %r11, 8), %r10
    A128_FIN_TAG %rsi, %r11, %r12, %r10, .L_128lm_f32, .L_128lm_fd
    ONESHOT_LEAVE_XMM 32
FUNC_END(turkey_aegis128l_mac_oneshot_aesni)

/*
 * AEGIS-128X2 and AEGIS-128X4 (tiled 8 XMM, and oneshot).
 * Parameterized by D (2 or 4), stride (32 or 64), rate (64 or 128), shift.
 */

/* Oneshot: up to 8 KiB lane after lane, above that in tiles on a stack state. */
.macro A128X_ONESHOT D, stride, rate, rshift, ctx_sym, copy_m, is_dec, opfx
    ONESHOT_ENTER_XMM 320
    /* Local 320 B: 0..127=pt_tail, 128..255=aad_tail, 256..287=tag_acc0/1 */
    movq       %r12, %rax
    orq        %r13, %rax
    cmpq       $8192, %rax
    ja         \opfx\()_big

    /* Copy the AAD tail and payload tail in once */
    movq       %r12, %r10
    andq       $(\rate - 1), %r10
    jz         \opfx\()_spt
    vpxor      %xmm10, %xmm10, %xmm10
    .irp off,128,144,160,176,192,208,224,240
    vmovdqu    %xmm10, \off(%rsp)
    .endr
    movq       %r12, %rbx
    andq       $(-\rate), %rbx
    addq       %r9, %rbx
    leaq       128(%rsp), %r15
    \copy_m %r15, %rbx, %r10, \opfx\()_ac
\opfx\()_spt:
    movq       %r13, %r10
    andq       $(\rate - 1), %r10
    jz         \opfx\()_lstart
    vpxor      %xmm10, %xmm10, %xmm10
    .irp off,0,16,32,48,64,80,96,112
    vmovdqu    %xmm10, \off(%rsp)
    .endr
    movq       %r13, %rbx
    andq       $(-\rate), %rbx
    addq       %rdx, %rbx
    movq       %rsp, %r15
    \copy_m %r15, %rbx, %r10, \opfx\()_pi
\opfx\()_lstart:
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %xmm10, 256(%rsp)
    vmovdqu    %xmm10, 272(%rsp)
    xorl       %r15d, %r15d
.p2align 5
\opfx\()_lane:
    leaq       \ctx_sym(%rip), %rax
    vmovdqa    (%rax, %r15, 1), %xmm12
    A128_INIT_LANE %rcx, %r8, 1
    leaq       (%r9, %r15, 1), %rbx
    movq       %r12, %r10
    shrq       $\rshift, %r10
    jz         \opfx\()_ar
.p2align 5
\opfx\()_al:
    A128_ABS_STEP %rbx, 0, \stride
    addq       $\rate, %rbx
    subq       $1, %r10
    jnz        \opfx\()_al
\opfx\()_ar:
    testq      $(\rate - 1), %r12
    jz         \opfx\()_pt
    leaq       128(%rsp, %r15, 1), %rbx
    A128_ABS_STEP %rbx, 0, \stride
\opfx\()_pt:
    leaq       (%rdi, %r15, 1), %rbx
    leaq       (%rdx, %r15, 1), %rax
    movq       %r13, %r10
    shrq       $\rshift, %r10
    cmpq       $4, %r10
    jb         \opfx\()_p1
.p2align 5
\opfx\()_p4:
.if \is_dec == 0
    A128_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx,%rax, (0*\rate), (0*\rate+\stride)
    A128_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx,%rax, (1*\rate), (1*\rate+\stride)
    A128_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx,%rax, (2*\rate), (2*\rate+\stride)
    A128_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx,%rax, (3*\rate), (3*\rate+\stride)
.else
    A128_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx,%rax, (0*\rate), (0*\rate+\stride)
    A128_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx,%rax, (1*\rate), (1*\rate+\stride)
    A128_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx,%rax, (2*\rate), (2*\rate+\stride)
    A128_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx,%rax, (3*\rate), (3*\rate+\stride)
.endif
    addq       $(4 * \rate), %rbx
    addq       $(4 * \rate), %rax
    subq       $4, %r10
    cmpq       $4, %r10
    jae        \opfx\()_p4
\opfx\()_p1:
    testq      %r10, %r10
    jz         \opfx\()_pr
\opfx\()_p1l:
.if \is_dec == 0
    A128_ENC_ONE %rbx, %rax, 0, \stride
.else
    A128_DEC_ONE %rbx, %rax, 0, \stride
.endif
    addq       $\rate, %rbx
    addq       $\rate, %rax
    subq       $1, %r10
    jnz        \opfx\()_p1l
\opfx\()_pr:
    movq       %r13, %r10
    andq       $(\rate - 1), %r10
    jz         \opfx\()_lfin
    leaq       (%rsp, %r15, 1), %rbx
.if \is_dec == 0
    A128_ENC_ONE %rbx, %rbx, 0, \stride
.else
    vpand      %xmm2, %xmm3, %xmm12
    vpand      %xmm6, %xmm7, %xmm13
    vpxor      %xmm1, %xmm6, %xmm14
    vpxor      %xmm2, %xmm5, %xmm15
    vpxor      %xmm12, %xmm14, %xmm14
    vpxor      %xmm13, %xmm15, %xmm15
    vpxor      0(%rbx), %xmm14, %xmm14
    vpxor      \stride(%rbx), %xmm15, %xmm15
    leaq       (.L_mask + 128)(%rip), %rax
    subq       %r10, %rax
    addq       %r15, %rax
    vpand      0(%rax), %xmm14, %xmm14
    vpand      \stride(%rax), %xmm15, %xmm15
    vmovdqu    %xmm14, 0(%rbx)
    vmovdqu    %xmm15, \stride(%rbx)
    A128_UPD_REG 14, 15
.endif
\opfx\()_lfin:
    leaq       0(, %r12, 8), %rax
    leaq       0(, %r13, 8), %r10
    vmovq      %rax, %xmm10
    vpinsrq    $1, %r10, %xmm10, %xmm10
    vpxor      %xmm2, %xmm10, %xmm10
    .rept 7
    A128_UPD_REG 10, 10
    .endr
    vpxor      %xmm0, %xmm1, %xmm8
    vpxor      %xmm2, %xmm3, %xmm9
    vpxor      %xmm9, %xmm8, %xmm8
    vpxor      256(%rsp), %xmm8, %xmm8
    vmovdqu    %xmm8, 256(%rsp)
    vpxor      %xmm4, %xmm5, %xmm10
    vpxor      %xmm6, %xmm10, %xmm10
    cmpq       $16, %r11
    je         \opfx\()_lf16
    vpxor      %xmm7, %xmm10, %xmm10
\opfx\()_lf16:
    vpxor      272(%rsp), %xmm10, %xmm10
    vmovdqu    %xmm10, 272(%rsp)
    addq       $16, %r15
    cmpq       $(\D * 16), %r15
    jb         \opfx\()_lane
    /* Copy completed partial tail out if any */
    movq       %r13, %r10
    andq       $(\rate - 1), %r10
    jz         \opfx\()_wtag
    movq       %r13, %rbx
    andq       $(-\rate), %rbx
    addq       %rdi, %rbx
    movq       %rsp, %r9
    \copy_m %rbx, %r9, %r10, \opfx\()_po
\opfx\()_wtag:
    vmovdqu    256(%rsp), %xmm8
    vmovdqu    272(%rsp), %xmm10
    cmpq       $16, %r11
    jne        \opfx\()_wt32
    vpxor      %xmm10, %xmm8, %xmm8
    vmovdqu    %xmm8, (%rsi)
    jmp        \opfx\()_fexit
\opfx\()_wt32:
    vmovdqu    %xmm8,   0(%rsi)
    vmovdqu    %xmm10, 16(%rsi)
\opfx\()_fexit:
    vpxor      %xmm0, %xmm0, %xmm0
    vmovdqu    %xmm0, 256(%rsp)
    vmovdqu    %xmm0, 272(%rsp)
    testq      $(\rate - 1), %r13
    jz         \opfx\()_w_aad
    .irp off,0,16,32,48,64,80,96,112
    vmovdqu    %xmm0, \off(%rsp)
    .endr
\opfx\()_w_aad:
    testq      $(\rate - 1), %r12
    jz         \opfx\()_w_done
    .irp off,128,144,160,176,192,208,224,240
    vmovdqu    %xmm0, \off(%rsp)
    .endr
\opfx\()_w_done:
    ONESHOT_LEAVE_XMM_NOWIPE 320

    /* Above 8 KiB: state on the stack, tiled */
.p2align 5
\opfx\()_big:
    subq       $(8 * \stride), %rsp
    /* Init all D lanes into 0..(8*stride-1)(%rsp); pad at (8*stride)(%rsp) */
    xorl       %r15d, %r15d
\opfx\()_bil:
    leaq       \ctx_sym(%rip), %rax
    vmovdqa    (%rax, %r15, 1), %xmm12
    A128_INIT_LANE %rcx, %r8, 1
    leaq       (%rsp, %r15, 1), %rbx
    A128_STORE %rbx, \stride
    addq       $16, %r15
    cmpq       $(\D * 16), %r15
    jb         \opfx\()_bil

    /* Tiled AAD */
    movq       %r12, %rcx
    shrq       $\rshift, %rcx
    jz         \opfx\()_bar
\opfx\()_bat:
    movq       %rcx, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    xorl       %r15d, %r15d
\opfx\()_bal:
    leaq       (%rsp, %r15, 1), %rbx
    A128_LOAD %rbx, \stride
    leaq       (%r9, %r15, 1), %rbx
    movq       %r10, %rax
\opfx\()_ba1:
    A128_ABS_STEP %rbx, 0, \stride
    addq       $\rate, %rbx
    subq       $1, %rax
    jnz        \opfx\()_ba1
    leaq       (%rsp, %r15, 1), %rbx
    A128_STORE %rbx, \stride
    addq       $16, %r15
    cmpq       $(\D * 16), %r15
    jb         \opfx\()_bal
    movq       %r10, %rax
    shlq       $\rshift, %rax
    addq       %rax, %r9
    subq       %r10, %rcx
    jnz        \opfx\()_bat
\opfx\()_bar:
    movq       %r12, %r10
    andq       $(\rate - 1), %r10
    jz         \opfx\()_bpt
    vpxor      %xmm10, %xmm10, %xmm10
    .irp off,0,16,32,48,64,80,96,112
    vmovdqu    %xmm10, (8 * \stride + \off)(%rsp)
    .endr
    leaq       (8 * \stride)(%rsp), %rbx
    \copy_m %rbx, %r9, %r10, \opfx\()_bac
    xorl       %r15d, %r15d
\opfx\()_barl:
    leaq       (%rsp, %r15, 1), %rbx
    A128_LOAD %rbx, \stride
    leaq       (8 * \stride)(%rsp, %r15, 1), %rbx
    A128_ABS_STEP %rbx, 0, \stride
    leaq       (%rsp, %r15, 1), %rbx
    A128_STORE %rbx, \stride
    addq       $16, %r15
    cmpq       $(\D * 16), %r15
    jb         \opfx\()_barl

\opfx\()_bpt:
    movq       %r13, %rcx
    shrq       $\rshift, %rcx
    jz         \opfx\()_bpr
.p2align 5
\opfx\()_bpt_t:
    movq       %rcx, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    xorl       %r15d, %r15d
\opfx\()_bpl:
    leaq       (%rsp, %r15, 1), %rbx
    A128_LOAD %rbx, \stride
    leaq       (%rdi, %r15, 1), %rbx
    leaq       (%rdx, %r15, 1), %r8
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         \opfx\()_bp1
.p2align 5
\opfx\()_bp4:
.if \is_dec == 0
    A128_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx,%r8, (0*\rate), (0*\rate+\stride)
    A128_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx,%r8, (1*\rate), (1*\rate+\stride)
    A128_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx,%r8, (2*\rate), (2*\rate+\stride)
    A128_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx,%r8, (3*\rate), (3*\rate+\stride)
.else
    A128_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx,%r8, (0*\rate), (0*\rate+\stride)
    A128_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx,%r8, (1*\rate), (1*\rate+\stride)
    A128_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %rbx,%r8, (2*\rate), (2*\rate+\stride)
    A128_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %rbx,%r8, (3*\rate), (3*\rate+\stride)
.endif
    addq       $(4 * \rate), %rbx
    addq       $(4 * \rate), %r8
    subq       $4, %rax
    cmpq       $4, %rax
    jae        \opfx\()_bp4
\opfx\()_bp1:
    testq      %rax, %rax
    jz         \opfx\()_bpd
\opfx\()_bp1l:
.if \is_dec == 0
    A128_ENC_ONE %rbx, %r8, 0, \stride
.else
    A128_DEC_ONE %rbx, %r8, 0, \stride
.endif
    addq       $\rate, %rbx
    addq       $\rate, %r8
    subq       $1, %rax
    jnz        \opfx\()_bp1l
\opfx\()_bpd:
    leaq       (%rsp, %r15, 1), %rbx
    A128_STORE %rbx, \stride
    addq       $16, %r15
    cmpq       $(\D * 16), %r15
    jb         \opfx\()_bpl
    movq       %r10, %rax
    shlq       $\rshift, %rax
    addq       %rax, %rdi
    addq       %rax, %rdx
    subq       %r10, %rcx
    jnz        \opfx\()_bpt_t

\opfx\()_bpr:
    movq       %r13, %r10
    andq       $(\rate - 1), %r10
    jz         \opfx\()_bfin
    vpxor      %xmm10, %xmm10, %xmm10
    .irp off,0,16,32,48,64,80,96,112
    vmovdqu    %xmm10, (8 * \stride + \off)(%rsp)
    .endr
    leaq       (8 * \stride)(%rsp), %rbx
    \copy_m %rbx, %rdx, %r10, \opfx\()_bpi
    xorl       %r15d, %r15d
\opfx\()_bprl:
    leaq       (%rsp, %r15, 1), %rbx
    A128_LOAD %rbx, \stride
    leaq       (8 * \stride)(%rsp, %r15, 1), %rbx
.if \is_dec == 0
    A128_ENC_ONE %rbx, %rbx, 0, \stride
.else
    vpand      %xmm2, %xmm3, %xmm12
    vpand      %xmm6, %xmm7, %xmm13
    vpxor      %xmm1, %xmm6, %xmm14
    vpxor      %xmm2, %xmm5, %xmm15
    vpxor      %xmm12, %xmm14, %xmm14
    vpxor      %xmm13, %xmm15, %xmm15
    vpxor      0(%rbx), %xmm14, %xmm14
    vpxor      \stride(%rbx), %xmm15, %xmm15
    leaq       (.L_mask + 128)(%rip), %rax
    subq       %r10, %rax
    addq       %r15, %rax
    vpand      0(%rax), %xmm14, %xmm14
    vpand      \stride(%rax), %xmm15, %xmm15
    vmovdqu    %xmm14, 0(%rbx)
    vmovdqu    %xmm15, \stride(%rbx)
    A128_UPD_REG 14, 15
.endif
    leaq       (%rsp, %r15, 1), %rbx
    A128_STORE %rbx, \stride
    addq       $16, %r15
    cmpq       $(\D * 16), %r15
    jb         \opfx\()_bprl
    leaq       (8 * \stride)(%rsp), %rbx
    \copy_m %rdi, %rbx, %r10, \opfx\()_bpo

\opfx\()_bfin:
    shlq       $3, %r12
    shlq       $3, %r13
    vmovq      %r12, %xmm14
    vpinsrq    $1, %r13, %xmm14, %xmm14
    vpxor      %xmm12, %xmm12, %xmm12
    vpxor      %xmm13, %xmm13, %xmm13
    xorl       %r15d, %r15d
\opfx\()_bfl:
    leaq       (%rsp, %r15, 1), %rbx
    A128_LOAD %rbx, \stride
    vpxor      %xmm2, %xmm14, %xmm10
    .rept 7
    A128_UPD_REG 10, 10
    .endr
    vpxor      %xmm0, %xmm1, %xmm8
    vpxor      %xmm2, %xmm3, %xmm9
    vpxor      %xmm9, %xmm8, %xmm8
    vpxor      %xmm8, %xmm12, %xmm12
    vpxor      %xmm4, %xmm5, %xmm10
    vpxor      %xmm6, %xmm10, %xmm10
    cmpq       $16, %r11
    je         \opfx\()_bfl16
    vpxor      %xmm7, %xmm10, %xmm10
\opfx\()_bfl16:
    vpxor      %xmm10, %xmm13, %xmm13
    addq       $16, %r15
    cmpq       $(\D * 16), %r15
    jb         \opfx\()_bfl
    cmpq       $16, %r11
    jne        \opfx\()_bf32
    vpxor      %xmm13, %xmm12, %xmm12
    vmovdqu    %xmm12, (%rsi)
    jmp        \opfx\()_bwipe
\opfx\()_bf32:
    vmovdqu    %xmm12,  0(%rsi)
    vmovdqu    %xmm13, 16(%rsi)
\opfx\()_bwipe:
    vpxor      %xmm0, %xmm0, %xmm0
    xorl       %eax, %eax
\opfx\()_bwl:
    vmovdqu    %xmm0, (%rsp, %rax, 1)
    addq       $16, %rax
    cmpq       $(8 * \stride), %rax
    jb         \opfx\()_bwl
    addq       $(8 * \stride), %rsp
    ONESHOT_LEAVE_XMM 320
.endm

.macro DEF_128X_AESNI name, D, stride, rate, rshift, ctx_sym, copy_m, pfx
FUNC_BEGIN(turkey_\name\()_init_aesni)
    pushq      %r12
    ENTER_XMM 0
    leaq       \ctx_sym(%rip), %r12
    xorl       %r10d, %r10d
\pfx\()_il:
    vmovdqa    (%r12, %r10, 1), %xmm12
    A128_INIT_LANE ARG2, ARG3, 1
    leaq       (ARG1, %r10, 1), %r11
    A128_STORE %r11, \stride
    addq       $16, %r10
    cmpq       $(\D * 16), %r10
    jb         \pfx\()_il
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
    ret
FUNC_END(turkey_\name\()_init_aesni)

FUNC_BEGIN(turkey_\name\()_absorb_aesni)
    testq      ARG3, ARG3
    jz         \pfx\()_aret
    pushq      %r12
    ENTER_XMM 0
.p2align 5
\pfx\()_at:
    movq       ARG3, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    xorl       %r12d, %r12d
\pfx\()_al:
    leaq       (ARG1, %r12, 1), %r11
    A128_LOAD %r11, \stride
    leaq       (ARG2, %r12, 1), %r11
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         \pfx\()_a1
.p2align 5
\pfx\()_a4:
    A128_ABS_STEP %r11, (0*\rate), (0*\rate+\stride)
    A128_ABS_STEP %r11, (1*\rate), (1*\rate+\stride)
    A128_ABS_STEP %r11, (2*\rate), (2*\rate+\stride)
    A128_ABS_STEP %r11, (3*\rate), (3*\rate+\stride)
    addq       $(4 * \rate), %r11
    subq       $4, %rax
    cmpq       $4, %rax
    jae        \pfx\()_a4
\pfx\()_a1:
    testq      %rax, %rax
    jz         \pfx\()_ad
\pfx\()_a1l:
    A128_ABS_STEP %r11, 0, \stride
    addq       $\rate, %r11
    subq       $1, %rax
    jnz        \pfx\()_a1l
\pfx\()_ad:
    leaq       (ARG1, %r12, 1), %r11
    A128_STORE %r11, \stride
    addq       $16, %r12
    cmpq       $(\D * 16), %r12
    jb         \pfx\()_al
    movq       %r10, %rax
    shlq       $\rshift, %rax
    addq       %rax, ARG2
    subq       %r10, ARG3
    jnz        \pfx\()_at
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
\pfx\()_aret:
    ret
FUNC_END(turkey_\name\()_absorb_aesni)

FUNC_BEGIN(turkey_\name\()_enc_aesni)
    testq      ARG4, ARG4
    jz         \pfx\()_eret
    pushq      %r12
    pushq      %r13
    ENTER_XMM 0
.p2align 5
\pfx\()_et:
    movq       ARG4, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    xorl       %r12d, %r12d
\pfx\()_el:
    leaq       (ARG1, %r12, 1), %r11
    A128_LOAD %r11, \stride
    leaq       (ARG2, %r12, 1), %r11
    leaq       (ARG3, %r12, 1), %r13
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         \pfx\()_e1
.p2align 5
\pfx\()_e4:
    A128_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %r11,%r13, (0*\rate), (0*\rate+\stride)
    A128_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %r11,%r13, (1*\rate), (1*\rate+\stride)
    A128_ENC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %r11,%r13, (2*\rate), (2*\rate+\stride)
    A128_ENC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %r11,%r13, (3*\rate), (3*\rate+\stride)
    addq       $(4 * \rate), %r11
    addq       $(4 * \rate), %r13
    subq       $4, %rax
    cmpq       $4, %rax
    jae        \pfx\()_e4
\pfx\()_e1:
    testq      %rax, %rax
    jz         \pfx\()_ed
\pfx\()_e1l:
    A128_ENC_ONE %r11, %r13, 0, \stride
    addq       $\rate, %r11
    addq       $\rate, %r13
    subq       $1, %rax
    jnz        \pfx\()_e1l
\pfx\()_ed:
    leaq       (ARG1, %r12, 1), %r11
    A128_STORE %r11, \stride
    addq       $16, %r12
    cmpq       $(\D * 16), %r12
    jb         \pfx\()_el
    movq       %r10, %rax
    shlq       $\rshift, %rax
    addq       %rax, ARG2
    addq       %rax, ARG3
    subq       %r10, ARG4
    jnz        \pfx\()_et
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
    popq       %r13
    popq       %r12
\pfx\()_eret:
    ret
FUNC_END(turkey_\name\()_enc_aesni)

FUNC_BEGIN(turkey_\name\()_dec_aesni)
    testq      ARG4, ARG4
    jz         \pfx\()_dret
    pushq      %r12
    pushq      %r13
    ENTER_XMM 0
.p2align 5
\pfx\()_dt:
    movq       ARG4, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    xorl       %r12d, %r12d
\pfx\()_dl:
    leaq       (ARG1, %r12, 1), %r11
    A128_LOAD %r11, \stride
    leaq       (ARG2, %r12, 1), %r11
    leaq       (ARG3, %r12, 1), %r13
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         \pfx\()_d1
.p2align 5
\pfx\()_d4:
    A128_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %r11,%r13, (0*\rate), (0*\rate+\stride)
    A128_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %r11,%r13, (1*\rate), (1*\rate+\stride)
    A128_DEC_ROT  0,1,2,3, 4,  5, 6, 7,  8, 9,10, 11,12, %r11,%r13, (2*\rate), (2*\rate+\stride)
    A128_DEC_ROT 11,1,2,3,12,  8, 9,10,  5, 6, 7,  0, 4, %r11,%r13, (3*\rate), (3*\rate+\stride)
    addq       $(4 * \rate), %r11
    addq       $(4 * \rate), %r13
    subq       $4, %rax
    cmpq       $4, %rax
    jae        \pfx\()_d4
\pfx\()_d1:
    testq      %rax, %rax
    jz         \pfx\()_dd
\pfx\()_d1l:
    A128_DEC_ONE %r11, %r13, 0, \stride
    addq       $\rate, %r11
    addq       $\rate, %r13
    subq       $1, %rax
    jnz        \pfx\()_d1l
\pfx\()_dd:
    leaq       (ARG1, %r12, 1), %r11
    A128_STORE %r11, \stride
    addq       $16, %r12
    cmpq       $(\D * 16), %r12
    jb         \pfx\()_dl
    movq       %r10, %rax
    shlq       $\rshift, %rax
    addq       %rax, ARG2
    addq       %rax, ARG3
    subq       %r10, ARG4
    jnz        \pfx\()_dt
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
    popq       %r13
    popq       %r12
\pfx\()_dret:
    ret
FUNC_END(turkey_\name\()_dec_aesni)

FUNC_BEGIN(turkey_\name\()_dec_partial_aesni)
    pushq      %r12
    pushq      %r14
    ENTER_XMM \rate
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqu    %xmm10,  0(%rsp)
    vmovdqu    %xmm10, 16(%rsp)
    vmovdqu    %xmm10, 32(%rsp)
    vmovdqu    %xmm10, 48(%rsp)
.if \rate >= 128
    vmovdqu    %xmm10, 64(%rsp)
    vmovdqu    %xmm10, 80(%rsp)
    vmovdqu    %xmm10, 96(%rsp)
    vmovdqu    %xmm10, 112(%rsp)
.endif
    movq       %rsp, %r10
    movq       ARG3, %r11
    \copy_m %r10, %r11, ARG4, \pfx\()_dpi
    leaq       (.L_mask + 128)(%rip), %r10
    subq       ARG4, %r10
    xorl       %r12d, %r12d
\pfx\()_dpl:
    leaq       (ARG1, %r12, 1), %r11
    A128_LOAD %r11, \stride
    vpand      %xmm2, %xmm3, %xmm12
    vpand      %xmm6, %xmm7, %xmm13
    vpxor      %xmm1, %xmm6, %xmm14
    vpxor      %xmm2, %xmm5, %xmm15
    vpxor      %xmm12, %xmm14, %xmm14
    vpxor      %xmm13, %xmm15, %xmm15
    vpxor      0(%rsp, %r12, 1), %xmm14, %xmm14
    vpxor      \stride(%rsp, %r12, 1), %xmm15, %xmm15
    vpand      0(%r10, %r12, 1), %xmm14, %xmm14
    vpand      \stride(%r10, %r12, 1), %xmm15, %xmm15
    vmovdqu    %xmm14, 0(%rsp, %r12, 1)
    vmovdqu    %xmm15, \stride(%rsp, %r12, 1)
    A128_UPD_REG 14, 15
    leaq       (ARG1, %r12, 1), %r11
    A128_STORE %r11, \stride
    addq       $16, %r12
    cmpq       $(\D * 16), %r12
    jb         \pfx\()_dpl
    movq       ARG2, %r10
    movq       %rsp, %r11
    \copy_m %r10, %r11, ARG4, \pfx\()_dpo
    WIPE_LOCAL \rate
    .irp r,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 \rate
    addq       $(\rate + 168), %rsp
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
    addq       $(\rate + 8), %rsp
#endif
    popq       %r14
    popq       %r12
    ret
FUNC_END(turkey_\name\()_dec_partial_aesni)

FUNC_BEGIN(turkey_\name\()_finalize_aesni)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    pushq      %r12
    ENTER_XMM 0
    vmovq      ARG4, %xmm14
    vpinsrq    $1, %r10, %xmm14, %xmm14
    vpxor      %xmm12, %xmm12, %xmm12
    vpxor      %xmm13, %xmm13, %xmm13
    xorl       %r12d, %r12d
\pfx\()_fl:
    leaq       (ARG1, %r12, 1), %r11
    A128_LOAD %r11, \stride
    vpxor      %xmm2, %xmm14, %xmm10
    .rept 7
    A128_UPD_REG 10, 10
    .endr
    leaq       (ARG1, %r12, 1), %r11
    A128_STORE %r11, \stride
    vpxor      %xmm0, %xmm1, %xmm8
    vpxor      %xmm2, %xmm3, %xmm9
    vpxor      %xmm9, %xmm8, %xmm8
    vpxor      %xmm8, %xmm12, %xmm12
    vpxor      %xmm4, %xmm5, %xmm10
    vpxor      %xmm6, %xmm10, %xmm10
    cmpq       $16, ARG3
    je         \pfx\()_fl16
    vpxor      %xmm7, %xmm10, %xmm10
\pfx\()_fl16:
    vpxor      %xmm10, %xmm13, %xmm13
    addq       $16, %r12
    cmpq       $(\D * 16), %r12
    jb         \pfx\()_fl
    cmpq       $16, ARG3
    jne        \pfx\()_f32
    vpxor      %xmm13, %xmm12, %xmm12
    vmovdqu    %xmm12, (ARG2)
    jmp        \pfx\()_fd
\pfx\()_f32:
    vmovdqu    %xmm12,  0(ARG2)
    vmovdqu    %xmm13, 16(ARG2)
\pfx\()_fd:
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
    ret
FUNC_END(turkey_\name\()_finalize_aesni)

/* Local 256 B: 0..127(%rsp) = st0, 128..223(%rsp) = lane tag blocks (up to 96 B). */
FUNC_BEGIN(turkey_\name\()_finalize_mac_aesni)
    pushq      %r12
    ENTER_XMM 256
    leaq       0(, ARG3, 8), %r10
    vmovq      ARG4, %xmm14
    vpinsrq    $1, %r10, %xmm14, %xmm14
    xorl       %r12d, %r12d
\pfx\()_fml:
    leaq       (ARG1, %r12, 1), %r11
    A128_LOAD %r11, \stride
    vpxor      %xmm2, %xmm14, %xmm10
    .rept 7
    A128_UPD_REG 10, 10
    .endr
    testq      %r12, %r12
    jnz        \pfx\()_fmn0
    A128_STORE %rsp, 16
\pfx\()_fmn0:
    vpxor      %xmm0, %xmm1, %xmm8
    vpxor      %xmm2, %xmm3, %xmm9
    vpxor      %xmm9, %xmm8, %xmm8
    vpxor      %xmm4, %xmm5, %xmm10
    vpxor      %xmm6, %xmm10, %xmm10
    cmpq       $16, ARG3
    jne        \pfx\()_fm32
    vpxor      %xmm10, %xmm8, %xmm8
    vmovdqu    %xmm8, 128(%rsp, %r12, 1)
    jmp        \pfx\()_fmnext
\pfx\()_fm32:
    testq      %r12, %r12
    jz         \pfx\()_fmnext
    vpxor      %xmm7, %xmm10, %xmm10
    leaq       -16(%r12), %rax
    shlq       $1, %rax
    vmovdqu    %xmm8,  128(%rsp, %rax, 1)
    vmovdqu    %xmm10, 144(%rsp, %rax, 1)
\pfx\()_fmnext:
    addq       $16, %r12
    cmpq       $(\D * 16), %r12
    jb         \pfx\()_fml
    A128_LOAD %rsp, 16
    cmpq       $16, ARG3
    jne        \pfx\()_fma32
    A128_ABS_STEP %rsp, 128, 144
.if \D == 4
    A128_ABS_STEP %rsp, 160, 176
.endif
    jmp        \pfx\()_fmtail
\pfx\()_fma32:
    A128_ABS_STEP %rsp, 128, 144
.if \D == 4
    A128_ABS_STEP %rsp, 160, 176
    A128_ABS_STEP %rsp, 192, 208
.endif
\pfx\()_fmtail:
    movl       $\D, %eax
    A128_FIN_TAG ARG2, ARG3, %rax, %r10, \pfx\()_fmf32, \pfx\()_fmfd
    WIPE_LOCAL 256
    .irp r,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 256
    addq       $(256 + 168), %rsp
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
    addq       $(256 + 8), %rsp
#endif
    popq       %r12
    ret
FUNC_END(turkey_\name\()_finalize_mac_aesni)

FUNC_BEGIN(turkey_\name\()_seal_oneshot_aesni)
    A128X_ONESHOT \D, \stride, \rate, \rshift, \ctx_sym, \copy_m, 0, \pfx\()_s
FUNC_END(turkey_\name\()_seal_oneshot_aesni)

FUNC_BEGIN(turkey_\name\()_open_oneshot_aesni)
    A128X_ONESHOT \D, \stride, \rate, \rshift, \ctx_sym, \copy_m, 1, \pfx\()_o
FUNC_END(turkey_\name\()_open_oneshot_aesni)

FUNC_BEGIN(turkey_\name\()_mac_oneshot_aesni)
    MAC_ENTER_XMM 320
    /*
     * Lanes 1..D-1 still need the pad after lane 0 has saved st0, so the pad gets its own 128 B
     * below the 320 B frame: 0..127=pad, 128..255=st0, 256..351=tags (96 B), 448 B in total.
     */
    subq       $128, %rsp
    cmpq       $8192, %r12
    ja         \pfx\()_mbig

    movq       %r12, %r10
    andq       $(\rate - 1), %r10
    jz         \pfx\()_ml0
    vpxor      %xmm10, %xmm10, %xmm10
    .irp off,0,16,32,48,64,80,96,112
    vmovdqu    %xmm10, \off(%rsp)
    .endr
    movq       %r12, %rbx
    andq       $(-\rate), %rbx
    addq       %rdx, %rbx
    movq       %rsp, %r15
    \copy_m %r15, %rbx, %r10, \pfx\()_mcp
\pfx\()_ml0:
    leaq       0(, %r12, 8), %rax
    leaq       0(, %r11, 8), %r13
    vmovq      %rax, %xmm14
    vpinsrq    $1, %r13, %xmm14, %xmm14
    xorl       %r15d, %r15d
.p2align 5
\pfx\()_ml:
    leaq       (%rdi, %r15, 1), %rbx
    A128_LOAD %rbx, \stride
    leaq       (%rdx, %r15, 1), %rbx
    movq       %r12, %r10
    shrq       $\rshift, %r10
    cmpq       $4, %r10
    jb         \pfx\()_m1
.p2align 5
\pfx\()_m4:
    A128_ABS_STEP %rbx, (0*\rate), (0*\rate+\stride)
    A128_ABS_STEP %rbx, (1*\rate), (1*\rate+\stride)
    A128_ABS_STEP %rbx, (2*\rate), (2*\rate+\stride)
    A128_ABS_STEP %rbx, (3*\rate), (3*\rate+\stride)
    addq       $(4 * \rate), %rbx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        \pfx\()_m4
\pfx\()_m1:
    testq      %r10, %r10
    jz         \pfx\()_mr
\pfx\()_m1l:
    A128_ABS_STEP %rbx, 0, \stride
    addq       $\rate, %rbx
    subq       $1, %r10
    jnz        \pfx\()_m1l
\pfx\()_mr:
    testq      $(\rate - 1), %r12
    jz         \pfx\()_mf
    leaq       (%rsp, %r15, 1), %rbx
    A128_ABS_STEP %rbx, 0, \stride
\pfx\()_mf:
    vpxor      %xmm2, %xmm14, %xmm10
    .rept 7
    A128_UPD_REG 10, 10
    .endr
    testq      %r15, %r15
    jnz        \pfx\()_mn0
    leaq       128(%rsp), %rbx
    A128_STORE %rbx, 16
\pfx\()_mn0:
    vpxor      %xmm0, %xmm1, %xmm8
    vpxor      %xmm2, %xmm3, %xmm9
    vpxor      %xmm9, %xmm8, %xmm8
    vpxor      %xmm4, %xmm5, %xmm10
    vpxor      %xmm6, %xmm10, %xmm10
    cmpq       $16, %r11
    jne        \pfx\()_m32
    vpxor      %xmm10, %xmm8, %xmm8
    vmovdqu    %xmm8, 256(%rsp, %r15, 1)
    jmp        \pfx\()_mnext
\pfx\()_m32:
    testq      %r15, %r15
    jz         \pfx\()_mnext
    vpxor      %xmm7, %xmm10, %xmm10
    leaq       -16(%r15), %rax
    shlq       $1, %rax
    vmovdqu    %xmm8,  256(%rsp, %rax, 1)
    vmovdqu    %xmm10, 272(%rsp, %rax, 1)
\pfx\()_mnext:
    addq       $16, %r15
    cmpq       $(\D * 16), %r15
    jb         \pfx\()_ml

\pfx\()_mtail:
    leaq       128(%rsp), %rbx
    A128_LOAD %rbx, 16
    cmpq       $16, %r11
    jne        \pfx\()_ma32
    A128_ABS_STEP %rsp, 256, 272
.if \D == 4
    A128_ABS_STEP %rsp, 288, 304
.endif
    jmp        \pfx\()_mfin
\pfx\()_ma32:
    A128_ABS_STEP %rsp, 256, 272
.if \D == 4
    A128_ABS_STEP %rsp, 288, 304
    A128_ABS_STEP %rsp, 320, 336
.endif
\pfx\()_mfin:
    movl       $\D, %eax
    A128_FIN_TAG %rsi, %r11, %rax, %r13, \pfx\()_mf32, \pfx\()_mfd
    vpxor      %xmm0, %xmm0, %xmm0
    xorl       %eax, %eax
\pfx\()_mw:
    vmovdqu    %xmm0, (%rsp, %rax, 1)
    addq       $16, %rax
    cmpq       $352, %rax
    jb         \pfx\()_mw
    addq       $128, %rsp
    ONESHOT_LEAVE_XMM 320

.p2align 5
\pfx\()_mbig:
    /* Above 8 KiB: copy init_st to the stack, run 64-block tiles, finalize. */
    subq       $(8 * \stride), %rsp
    xorl       %eax, %eax
\pfx\()_mbcp:
    vmovdqu    (%rdi, %rax, 1), %xmm0
    vmovdqu    %xmm0, (%rsp, %rax, 1)
    addq       $16, %rax
    cmpq       $(8 * \stride), %rax
    jb         \pfx\()_mbcp
    movq       %r12, %rcx
    shrq       $\rshift, %rcx
.p2align 5
\pfx\()_mbt:
    movq       %rcx, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    xorl       %r15d, %r15d
\pfx\()_mbl:
    leaq       (%rsp, %r15, 1), %rbx
    A128_LOAD %rbx, \stride
    leaq       (%rdx, %r15, 1), %rbx
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         \pfx\()_mb1
.p2align 5
\pfx\()_mb4:
    A128_ABS_STEP %rbx, (0*\rate), (0*\rate+\stride)
    A128_ABS_STEP %rbx, (1*\rate), (1*\rate+\stride)
    A128_ABS_STEP %rbx, (2*\rate), (2*\rate+\stride)
    A128_ABS_STEP %rbx, (3*\rate), (3*\rate+\stride)
    addq       $(4 * \rate), %rbx
    subq       $4, %rax
    cmpq       $4, %rax
    jae        \pfx\()_mb4
\pfx\()_mb1:
    testq      %rax, %rax
    jz         \pfx\()_mbd
\pfx\()_mb1l:
    A128_ABS_STEP %rbx, 0, \stride
    addq       $\rate, %rbx
    subq       $1, %rax
    jnz        \pfx\()_mb1l
\pfx\()_mbd:
    leaq       (%rsp, %r15, 1), %rbx
    A128_STORE %rbx, \stride
    addq       $16, %r15
    cmpq       $(\D * 16), %r15
    jb         \pfx\()_mbl
    movq       %r10, %rax
    shlq       $\rshift, %rax
    addq       %rax, %rdx
    subq       %r10, %rcx
    jnz        \pfx\()_mbt
    movq       %r12, %r10
    andq       $(\rate - 1), %r10
    jz         \pfx\()_mbf
    vpxor      %xmm10, %xmm10, %xmm10
    .irp off,0,16,32,48,64,80,96,112
    vmovdqu    %xmm10, (8 * \stride + \off)(%rsp)
    .endr
    leaq       (8 * \stride)(%rsp), %rbx
    \copy_m %rbx, %rdx, %r10, \pfx\()_mbrem
    xorl       %r15d, %r15d
\pfx\()_mbrl:
    leaq       (%rsp, %r15, 1), %rbx
    A128_LOAD %rbx, \stride
    leaq       (8 * \stride)(%rsp, %r15, 1), %rbx
    A128_ABS_STEP %rbx, 0, \stride
    leaq       (%rsp, %r15, 1), %rbx
    A128_STORE %rbx, \stride
    addq       $16, %r15
    cmpq       $(\D * 16), %r15
    jb         \pfx\()_mbrl
\pfx\()_mbf:
    leaq       0(, %r12, 8), %rax
    leaq       0(, %r11, 8), %r13
    vmovq      %rax, %xmm14
    vpinsrq    $1, %r13, %xmm14, %xmm14
    xorl       %r15d, %r15d
\pfx\()_mbfl:
    leaq       (%rsp, %r15, 1), %rbx
    A128_LOAD %rbx, \stride
    vpxor      %xmm2, %xmm14, %xmm10
    .rept 7
    A128_UPD_REG 10, 10
    .endr
    testq      %r15, %r15
    jnz        \pfx\()_mbn0
    leaq       (8 * \stride + 128)(%rsp), %rbx
    A128_STORE %rbx, 16
\pfx\()_mbn0:
    vpxor      %xmm0, %xmm1, %xmm8
    vpxor      %xmm2, %xmm3, %xmm9
    vpxor      %xmm9, %xmm8, %xmm8
    vpxor      %xmm4, %xmm5, %xmm10
    vpxor      %xmm6, %xmm10, %xmm10
    cmpq       $16, %r11
    jne        \pfx\()_mb32
    vpxor      %xmm10, %xmm8, %xmm8
    vmovdqu    %xmm8, (8 * \stride + 256)(%rsp, %r15, 1)
    jmp        \pfx\()_mbnext
\pfx\()_mb32:
    testq      %r15, %r15
    jz         \pfx\()_mbnext
    vpxor      %xmm7, %xmm10, %xmm10
    leaq       -16(%r15), %rax
    shlq       $1, %rax
    vmovdqu    %xmm8,  (8 * \stride + 256)(%rsp, %rax, 1)
    vmovdqu    %xmm10, (8 * \stride + 272)(%rsp, %rax, 1)
\pfx\()_mbnext:
    addq       $16, %r15
    cmpq       $(\D * 16), %r15
    jb         \pfx\()_mbfl
    vpxor      %xmm0, %xmm0, %xmm0
    xorl       %eax, %eax
\pfx\()_mbw:
    vmovdqu    %xmm0, (%rsp, %rax, 1)
    addq       $16, %rax
    cmpq       $(8 * \stride), %rax
    jb         \pfx\()_mbw
    addq       $(8 * \stride), %rsp
    jmp        \pfx\()_mtail
FUNC_END(turkey_\name\()_mac_oneshot_aesni)
.endm

DEF_128X_AESNI aegis128x2, 2, 32,  64, 6, .L_ctx_x2, COPY_63,  .L_x2
DEF_128X_AESNI aegis128x4, 4, 64, 128, 7, .L_ctx_x4, COPY_127, .L_x4

/* AEGIS-256 (6 XMM, period-2 register rotation) */
.macro A256_LOAD base
    vmovdqu     0(\base), %xmm0
    vmovdqu    16(\base), %xmm1
    vmovdqu    32(\base), %xmm2
    vmovdqu    48(\base), %xmm3
    vmovdqu    64(\base), %xmm4
    vmovdqu    80(\base), %xmm5
.endm

.macro A256_STORE base
    vmovdqu    %xmm0,  0(\base)
    vmovdqu    %xmm1, 16(\base)
    vmovdqu    %xmm2, 32(\base)
    vmovdqu    %xmm3, 48(\base)
    vmovdqu    %xmm4, 64(\base)
    vmovdqu    %xmm5, 80(\base)
.endm

.macro A256_UPD_REG mreg
    vaesenc    %xmm\mreg, %xmm5, %xmm12
    vaesenc    %xmm5, %xmm4, %xmm5
    vaesenc    %xmm4, %xmm3, %xmm4
    vaesenc    %xmm3, %xmm2, %xmm3
    vaesenc    %xmm2, %xmm1, %xmm2
    vaesenc    %xmm1, %xmm0, %xmm1
    vpxor      %xmm12, %xmm0, %xmm0
.endm

.macro A256_ABS_STEP src_reg, off
    vmovdqu    (\off)(\src_reg), %xmm12
    vaesenc    %xmm12, %xmm5, %xmm12
    vaesenc    %xmm5, %xmm4, %xmm5
    vaesenc    %xmm4, %xmm3, %xmm4
    vaesenc    %xmm3, %xmm2, %xmm3
    vaesenc    %xmm2, %xmm1, %xmm2
    vaesenc    %xmm1, %xmm0, %xmm1
    vpxor      %xmm12, %xmm0, %xmm0
.endm

.macro A256_ENC_ROT s0,s1,s2,s3,s4,s5, n4,n5, m0, outp, inp, off
    vmovdqu    (\off)(\inp), %xmm11
    vaesenc    %xmm11, %xmm\s5, %xmm\m0
    vaesenc    %xmm\s5, %xmm\s4, %xmm\n5
    vaesenc    %xmm\s4, %xmm\s3, %xmm\n4
    vpand      %xmm\s2, %xmm\s3, %xmm10
    vpxor      %xmm\s1, %xmm\s4, %xmm\s4
    vpxor      %xmm11,  %xmm10,  %xmm10
    vpxor      %xmm\s5, %xmm\s4, %xmm\s4
    vpxor      %xmm10,  %xmm\s4, %xmm\s4
    vmovdqu    %xmm\s4, (\off)(\outp)
    vpxor      %xmm\s0, %xmm\m0, %xmm\m0
    vaesenc    %xmm\s3, %xmm\s2, %xmm\s3
    vaesenc    %xmm\s2, %xmm\s1, %xmm\s2
    vaesenc    %xmm\s1, %xmm\s0, %xmm\s1
.endm

.macro A256_DEC_ROT s0,s1,s2,s3,s4,s5, n4,n5, n0, outp, inp, off
    vpand      %xmm\s2, %xmm\s3, %xmm10
    vpxor      (\off)(\inp), %xmm10, %xmm10
    vpxor      %xmm\s4, %xmm\s5, %xmm11
    vpxor      %xmm11,  %xmm10,  %xmm10
    vpxor      %xmm\s1, %xmm10,  %xmm10
    vaesenc    %xmm\s0, %xmm\s5, %xmm\n0
    vmovdqu    %xmm10,  (\off)(\outp)
    vpxor      %xmm10,  %xmm\n0, %xmm\n0
    vaesenc    %xmm\s5, %xmm\s4, %xmm\n5
    vaesenc    %xmm\s4, %xmm\s3, %xmm\n4
    vaesenc    %xmm\s3, %xmm\s2, %xmm\s3
    vaesenc    %xmm\s2, %xmm\s1, %xmm\s2
    vaesenc    %xmm\s1, %xmm\s0, %xmm\s1
.endm

.macro A256_ENC_ONE outp, inp, off
    vmovdqu    (\off)(\inp), %xmm7
    vpand      %xmm2, %xmm3, %xmm8
    vpxor      %xmm1, %xmm4, %xmm9
    vpxor      %xmm5, %xmm8, %xmm8
    vpxor      %xmm8, %xmm9, %xmm9
    vpxor      %xmm7, %xmm9, %xmm9
    vmovdqu    %xmm9, (\off)(\outp)
    A256_UPD_REG 7
.endm

.macro A256_DEC_ONE outp, inp, off
    vpand      %xmm2, %xmm3, %xmm8
    vpxor      %xmm1, %xmm4, %xmm9
    vpxor      %xmm5, %xmm8, %xmm8
    vpxor      %xmm8, %xmm9, %xmm9
    vpxor      (\off)(\inp), %xmm9, %xmm9
    vmovdqu    %xmm9, (\off)(\outp)
    A256_UPD_REG 9
.endm

.macro A256_INIT key_reg, nonce_reg
    vmovdqu     0(\key_reg), %xmm8
    vmovdqu    16(\key_reg), %xmm9
    vmovdqu     0(\nonce_reg), %xmm10
    vmovdqu    16(\nonce_reg), %xmm11
    vmovdqa    .L_c0(%rip), %xmm3
    vmovdqa    .L_c1(%rip), %xmm2
    vpxor      %xmm10, %xmm8, %xmm10
    vpxor      %xmm11, %xmm9, %xmm11
    vmovdqa    %xmm10, %xmm0
    vmovdqa    %xmm11, %xmm1
    vpxor      %xmm3,  %xmm8, %xmm4
    vpxor      %xmm2,  %xmm9, %xmm5
    .rept 4
    A256_UPD_REG 8
    A256_UPD_REG 9
    A256_UPD_REG 10
    A256_UPD_REG 11
    .endr
.endm

.macro A256_FIN_TAG tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    vmovq      \ad_bits, %xmm13
    vpinsrq    $1, \msg_bits, %xmm13, %xmm13
    vpxor      %xmm3, %xmm13, %xmm13
    .rept 7
    A256_UPD_REG 13
    .endr
    vpxor      %xmm0, %xmm1, %xmm12
    vpxor      %xmm2, %xmm12, %xmm12
    vpxor      %xmm3, %xmm4, %xmm13
    vpxor      %xmm5, %xmm13, %xmm13
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxor      %xmm13, %xmm12, %xmm12
    vmovdqu    %xmm12, (\tag_reg)
    jmp        \lbl_done
\lbl_32:
    vmovdqu    %xmm12,  0(\tag_reg)
    vmovdqu    %xmm13, 16(\tag_reg)
\lbl_done:
.endm

FUNC_BEGIN(turkey_aegis256_init_aesni)
    ENTER_XMM 0
    A256_INIT ARG2, ARG3
    A256_STORE ARG1
    LEAVE_XMM 0
FUNC_END(turkey_aegis256_init_aesni)

FUNC_BEGIN(turkey_aegis256_absorb_aesni)
    testq      ARG3, ARG3
    jz         .L_256a_ret
    ENTER_XMM 0
    A256_LOAD ARG1
    cmpq       $6, ARG3
    jb         .L_256a_1
.p2align 5
.L_256a_6:
    A256_ABS_STEP ARG2,  0
    A256_ABS_STEP ARG2, 16
    A256_ABS_STEP ARG2, 32
    A256_ABS_STEP ARG2, 48
    A256_ABS_STEP ARG2, 64
    A256_ABS_STEP ARG2, 80
    addq       $96, ARG2
    subq       $6, ARG3
    cmpq       $6, ARG3
    jae        .L_256a_6
.L_256a_1:
    testq      ARG3, ARG3
    jz         .L_256a_done
.L_256a_1l:
    A256_ABS_STEP ARG2, 0
    addq       $16, ARG2
    subq       $1, ARG3
    jnz        .L_256a_1l
.L_256a_done:
    A256_STORE ARG1
    LEAVE_XMM 0
.L_256a_ret:
    ret
FUNC_END(turkey_aegis256_absorb_aesni)

FUNC_BEGIN(turkey_aegis256_enc_aesni)
    testq      ARG4, ARG4
    jz         .L_256e_ret
    ENTER_XMM 0
    A256_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_256e_1
.p2align 5
.L_256e_4:
    A256_ENC_ROT 0,1,2,3, 4,5, 6,7, 8, ARG2, ARG3,  0
    A256_ENC_ROT 8,1,2,3, 6,7, 4,5, 0, ARG2, ARG3, 16
    A256_ENC_ROT 0,1,2,3, 4,5, 6,7, 8, ARG2, ARG3, 32
    A256_ENC_ROT 8,1,2,3, 6,7, 4,5, 0, ARG2, ARG3, 48
    addq       $64, ARG2
    addq       $64, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256e_4
.L_256e_1:
    testq      ARG4, ARG4
    jz         .L_256e_done
.L_256e_1l:
    A256_ENC_ONE ARG2, ARG3, 0
    addq       $16, ARG2
    addq       $16, ARG3
    subq       $1, ARG4
    jnz        .L_256e_1l
.L_256e_done:
    A256_STORE ARG1
    LEAVE_XMM 0
.L_256e_ret:
    ret
FUNC_END(turkey_aegis256_enc_aesni)

FUNC_BEGIN(turkey_aegis256_dec_aesni)
    testq      ARG4, ARG4
    jz         .L_256d_ret
    ENTER_XMM 0
    A256_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_256d_1
.p2align 5
.L_256d_4:
    A256_DEC_ROT 0,1,2,3, 4,5, 6,7, 8, ARG2, ARG3,  0
    A256_DEC_ROT 8,1,2,3, 6,7, 4,5, 0, ARG2, ARG3, 16
    A256_DEC_ROT 0,1,2,3, 4,5, 6,7, 8, ARG2, ARG3, 32
    A256_DEC_ROT 8,1,2,3, 6,7, 4,5, 0, ARG2, ARG3, 48
    addq       $64, ARG2
    addq       $64, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256d_4
.L_256d_1:
    testq      ARG4, ARG4
    jz         .L_256d_done
.L_256d_1l:
    A256_DEC_ONE ARG2, ARG3, 0
    addq       $16, ARG2
    addq       $16, ARG3
    subq       $1, ARG4
    jnz        .L_256d_1l
.L_256d_done:
    A256_STORE ARG1
    LEAVE_XMM 0
.L_256d_ret:
    ret
FUNC_END(turkey_aegis256_dec_aesni)

FUNC_BEGIN(turkey_aegis256_dec_partial_aesni)
    ENTER_XMM 16
    A256_LOAD ARG1
    vpxor      %xmm7, %xmm7, %xmm7
    vmovdqu    %xmm7, 0(%rsp)
    movq       %rsp, %r10
    movq       ARG3, %r11
    COPY_15 %r10, %r11, ARG4, .L_256dp_in
    vpand      %xmm2, %xmm3, %xmm8
    vpxor      %xmm1, %xmm4, %xmm9
    vpxor      %xmm5, %xmm8, %xmm8
    vpxor      %xmm8, %xmm9, %xmm9
    vpxor      0(%rsp), %xmm9, %xmm9
    leaq       (.L_mask + 128)(%rip), %rax
    subq       ARG4, %rax
    vpand      0(%rax), %xmm9, %xmm9
    vmovdqu    %xmm9, 0(%rsp)
    movq       ARG2, %r10
    movq       %rsp, %r11
    COPY_15 %r10, %r11, ARG4, .L_256dp_out
    A256_UPD_REG 9
    A256_STORE ARG1
    LEAVE_XMM 16
FUNC_END(turkey_aegis256_dec_partial_aesni)

FUNC_BEGIN(turkey_aegis256_finalize_aesni)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    ENTER_XMM 0
    A256_LOAD ARG1
    A256_FIN_TAG ARG2, ARG3, ARG4, %r10, .L_256f_32, .L_256f_d
    A256_STORE ARG1
    LEAVE_XMM 0
FUNC_END(turkey_aegis256_finalize_aesni)

FUNC_BEGIN(turkey_aegis256_finalize_mac_aesni)
    leaq       0(, ARG3, 8), %r10
    ENTER_XMM 0
    A256_LOAD ARG1
    A256_FIN_TAG ARG2, ARG3, ARG4, %r10, .L_256fm_32, .L_256fm_d
    A256_STORE ARG1
    LEAVE_XMM 0
FUNC_END(turkey_aegis256_finalize_mac_aesni)

FUNC_BEGIN(turkey_aegis256_seal_oneshot_aesni)
    ONESHOT_ENTER_XMM 16
    A256_INIT %rcx, %r8
    movq       %r12, %r10
    shrq       $4, %r10
    jz         .L_256s_ar
.p2align 5
.L_256s_al:
    A256_ABS_STEP %r9, 0
    addq       $16, %r9
    subq       $1, %r10
    jnz        .L_256s_al
.L_256s_ar:
    movq       %r12, %r10
    andq       $15, %r10
    jz         .L_256s_pt
    vpxor      %xmm7, %xmm7, %xmm7
    vmovdqu    %xmm7, 0(%rsp)
    movq       %rsp, %rbx
    COPY_15 %rbx, %r9, %r10, .L_256s_ac
    A256_ABS_STEP %rsp, 0
.L_256s_pt:
    movq       %r13, %r10
    shrq       $4, %r10
    cmpq       $4, %r10
    jb         .L_256s_p1
.p2align 5
.L_256s_p4:
    A256_ENC_ROT 0,1,2,3, 4,5, 6,7, 8, %rdi, %rdx,  0
    A256_ENC_ROT 8,1,2,3, 6,7, 4,5, 0, %rdi, %rdx, 16
    A256_ENC_ROT 0,1,2,3, 4,5, 6,7, 8, %rdi, %rdx, 32
    A256_ENC_ROT 8,1,2,3, 6,7, 4,5, 0, %rdi, %rdx, 48
    addq       $64, %rdi
    addq       $64, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256s_p4
.L_256s_p1:
    testq      %r10, %r10
    jz         .L_256s_pr
.L_256s_p1l:
    A256_ENC_ONE %rdi, %rdx, 0
    addq       $16, %rdi
    addq       $16, %rdx
    subq       $1, %r10
    jnz        .L_256s_p1l
.L_256s_pr:
    movq       %r13, %r10
    andq       $15, %r10
    jz         .L_256s_fin
    vpxor      %xmm7, %xmm7, %xmm7
    vmovdqu    %xmm7, 0(%rsp)
    movq       %rsp, %rbx
    COPY_15 %rbx, %rdx, %r10, .L_256s_pi
    A256_ENC_ONE %rsp, %rsp, 0
    movq       %rsp, %rbx
    COPY_15 %rdi, %rbx, %r10, .L_256s_po
.L_256s_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    A256_FIN_TAG %rsi, %r11, %r12, %r13, .L_256s_f32, .L_256s_fd
    ONESHOT_LEAVE_XMM 16
FUNC_END(turkey_aegis256_seal_oneshot_aesni)

FUNC_BEGIN(turkey_aegis256_open_oneshot_aesni)
    ONESHOT_ENTER_XMM 16
    A256_INIT %rcx, %r8
    movq       %r12, %r10
    shrq       $4, %r10
    jz         .L_256o_ar
.p2align 5
.L_256o_al:
    A256_ABS_STEP %r9, 0
    addq       $16, %r9
    subq       $1, %r10
    jnz        .L_256o_al
.L_256o_ar:
    movq       %r12, %r10
    andq       $15, %r10
    jz         .L_256o_ct
    vpxor      %xmm7, %xmm7, %xmm7
    vmovdqu    %xmm7, 0(%rsp)
    movq       %rsp, %rbx
    COPY_15 %rbx, %r9, %r10, .L_256o_ac
    A256_ABS_STEP %rsp, 0
.L_256o_ct:
    movq       %r13, %r10
    shrq       $4, %r10
    cmpq       $4, %r10
    jb         .L_256o_p1
.p2align 5
.L_256o_p4:
    A256_DEC_ROT 0,1,2,3, 4,5, 6,7, 8, %rdi, %rdx,  0
    A256_DEC_ROT 8,1,2,3, 6,7, 4,5, 0, %rdi, %rdx, 16
    A256_DEC_ROT 0,1,2,3, 4,5, 6,7, 8, %rdi, %rdx, 32
    A256_DEC_ROT 8,1,2,3, 6,7, 4,5, 0, %rdi, %rdx, 48
    addq       $64, %rdi
    addq       $64, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256o_p4
.L_256o_p1:
    testq      %r10, %r10
    jz         .L_256o_pr
.L_256o_p1l:
    A256_DEC_ONE %rdi, %rdx, 0
    addq       $16, %rdi
    addq       $16, %rdx
    subq       $1, %r10
    jnz        .L_256o_p1l
.L_256o_pr:
    movq       %r13, %r10
    andq       $15, %r10
    jz         .L_256o_fin
    vpxor      %xmm7, %xmm7, %xmm7
    vmovdqu    %xmm7, 0(%rsp)
    movq       %rsp, %rbx
    COPY_15 %rbx, %rdx, %r10, .L_256o_ci
    vpand      %xmm2, %xmm3, %xmm8
    vpxor      %xmm1, %xmm4, %xmm9
    vpxor      %xmm5, %xmm8, %xmm8
    vpxor      %xmm8, %xmm9, %xmm9
    vpxor      0(%rsp), %xmm9, %xmm9
    leaq       (.L_mask + 128)(%rip), %rax
    subq       %r10, %rax
    vpand      0(%rax), %xmm9, %xmm9
    vmovdqu    %xmm9, 0(%rsp)
    movq       %rsp, %rbx
    COPY_15 %rdi, %rbx, %r10, .L_256o_co
    A256_UPD_REG 9
.L_256o_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    A256_FIN_TAG %rsi, %r11, %r12, %r13, .L_256o_f32, .L_256o_fd
    ONESHOT_LEAVE_XMM 16
FUNC_END(turkey_aegis256_open_oneshot_aesni)

FUNC_BEGIN(turkey_aegis256_mac_oneshot_aesni)
    MAC_ENTER_XMM 16
    A256_LOAD %rdi
    movq       %r12, %r10
    shrq       $4, %r10
    cmpq       $6, %r10
    jb         .L_256m_1
.p2align 5
.L_256m_6:
    A256_ABS_STEP %rdx,  0
    A256_ABS_STEP %rdx, 16
    A256_ABS_STEP %rdx, 32
    A256_ABS_STEP %rdx, 48
    A256_ABS_STEP %rdx, 64
    A256_ABS_STEP %rdx, 80
    addq       $96, %rdx
    subq       $6, %r10
    cmpq       $6, %r10
    jae        .L_256m_6
.L_256m_1:
    testq      %r10, %r10
    jz         .L_256m_rem
.L_256m_1l:
    A256_ABS_STEP %rdx, 0
    addq       $16, %rdx
    subq       $1, %r10
    jnz        .L_256m_1l
.L_256m_rem:
    movq       %r12, %r10
    andq       $15, %r10
    jz         .L_256m_fin
    vpxor      %xmm7, %xmm7, %xmm7
    vmovdqu    %xmm7, 0(%rsp)
    movq       %rsp, %rbx
    COPY_15 %rbx, %rdx, %r10, .L_256m_cp
    A256_ABS_STEP %rsp, 0
.L_256m_fin:
    shlq       $3, %r12
    leaq       0(, %r11, 8), %r10
    A256_FIN_TAG %rsi, %r11, %r12, %r10, .L_256m_f32, .L_256m_fd
    ONESHOT_LEAVE_XMM 16
FUNC_END(turkey_aegis256_mac_oneshot_aesni)

/*
 * AEGIS-256X2 and AEGIS-256X4 (12 XMM, two interleaved lanes)
 * lane A = xmm0..5 (+0), lane B = xmm6..11 (+16), scratch = xmm12..15.
 */
.macro DUAL256_LOAD base, stride
    vmovdqu    (0 * \stride +  0)(\base), %xmm0
    vmovdqu    (0 * \stride + 16)(\base), %xmm6
    vmovdqu    (1 * \stride +  0)(\base), %xmm1
    vmovdqu    (1 * \stride + 16)(\base), %xmm7
    vmovdqu    (2 * \stride +  0)(\base), %xmm2
    vmovdqu    (2 * \stride + 16)(\base), %xmm8
    vmovdqu    (3 * \stride +  0)(\base), %xmm3
    vmovdqu    (3 * \stride + 16)(\base), %xmm9
    vmovdqu    (4 * \stride +  0)(\base), %xmm4
    vmovdqu    (4 * \stride + 16)(\base), %xmm10
    vmovdqu    (5 * \stride +  0)(\base), %xmm5
    vmovdqu    (5 * \stride + 16)(\base), %xmm11
.endm

.macro DUAL256_STORE base, stride
    vmovdqu    %xmm0,  (0 * \stride +  0)(\base)
    vmovdqu    %xmm6,  (0 * \stride + 16)(\base)
    vmovdqu    %xmm1,  (1 * \stride +  0)(\base)
    vmovdqu    %xmm7,  (1 * \stride + 16)(\base)
    vmovdqu    %xmm2,  (2 * \stride +  0)(\base)
    vmovdqu    %xmm8,  (2 * \stride + 16)(\base)
    vmovdqu    %xmm3,  (3 * \stride +  0)(\base)
    vmovdqu    %xmm9,  (3 * \stride + 16)(\base)
    vmovdqu    %xmm4,  (4 * \stride +  0)(\base)
    vmovdqu    %xmm10, (4 * \stride + 16)(\base)
    vmovdqu    %xmm5,  (5 * \stride +  0)(\base)
    vmovdqu    %xmm11, (5 * \stride + 16)(\base)
.endm

.macro DUAL256_UPD_REGS ma, mb
    vaesenc    %xmm\ma, %xmm5,  %xmm14
    vaesenc    %xmm\mb, %xmm11, %xmm15
    vaesenc    %xmm5,  %xmm4,  %xmm5
    vaesenc    %xmm11, %xmm10, %xmm11
    vaesenc    %xmm4,  %xmm3,  %xmm4
    vaesenc    %xmm10, %xmm9,  %xmm10
    vaesenc    %xmm3,  %xmm2,  %xmm3
    vaesenc    %xmm9,  %xmm8,  %xmm9
    vaesenc    %xmm2,  %xmm1,  %xmm2
    vaesenc    %xmm8,  %xmm7,  %xmm8
    vaesenc    %xmm1,  %xmm0,  %xmm1
    vaesenc    %xmm7,  %xmm6,  %xmm7
    vpxor      %xmm14, %xmm0,  %xmm0
    vpxor      %xmm15, %xmm6,  %xmm6
.endm

.macro DUAL256_ABS_STEP src_reg, off
    vmovdqu    (\off+ 0)(\src_reg), %xmm14
    vmovdqu    (\off+16)(\src_reg), %xmm15
    vaesenc    %xmm14, %xmm5,  %xmm14
    vaesenc    %xmm15, %xmm11, %xmm15
    vaesenc    %xmm5,  %xmm4,  %xmm5
    vaesenc    %xmm11, %xmm10, %xmm11
    vaesenc    %xmm4,  %xmm3,  %xmm4
    vaesenc    %xmm10, %xmm9,  %xmm10
    vaesenc    %xmm3,  %xmm2,  %xmm3
    vaesenc    %xmm9,  %xmm8,  %xmm9
    vaesenc    %xmm2,  %xmm1,  %xmm2
    vaesenc    %xmm8,  %xmm7,  %xmm8
    vaesenc    %xmm1,  %xmm0,  %xmm1
    vaesenc    %xmm7,  %xmm6,  %xmm7
    vpxor      %xmm14, %xmm0,  %xmm0
    vpxor      %xmm15, %xmm6,  %xmm6
.endm

.macro DUAL256_ENC_STEP outp, inp, off
    vmovdqu    (\off+ 0)(\inp), %xmm12
    vmovdqu    (\off+16)(\inp), %xmm13
    vpand      %xmm2,  %xmm3,  %xmm14
    vpand      %xmm8,  %xmm9,  %xmm15
    vpxor      %xmm12, %xmm14, %xmm14
    vpxor      %xmm13, %xmm15, %xmm15
    vpxor      %xmm1,  %xmm14, %xmm14
    vpxor      %xmm7,  %xmm15, %xmm15
    vpxor      %xmm4,  %xmm14, %xmm14
    vpxor      %xmm10, %xmm15, %xmm15
    vpxor      %xmm5,  %xmm14, %xmm14
    vpxor      %xmm11, %xmm15, %xmm15
    vmovdqu    %xmm14, (\off+ 0)(\outp)
    vmovdqu    %xmm15, (\off+16)(\outp)
    vaesenc    %xmm12, %xmm5,  %xmm14
    vaesenc    %xmm13, %xmm11, %xmm15
    vaesenc    %xmm5,  %xmm4,  %xmm5
    vaesenc    %xmm11, %xmm10, %xmm11
    vaesenc    %xmm4,  %xmm3,  %xmm4
    vaesenc    %xmm10, %xmm9,  %xmm10
    vaesenc    %xmm3,  %xmm2,  %xmm3
    vaesenc    %xmm9,  %xmm8,  %xmm9
    vaesenc    %xmm2,  %xmm1,  %xmm2
    vaesenc    %xmm8,  %xmm7,  %xmm8
    vaesenc    %xmm1,  %xmm0,  %xmm1
    vaesenc    %xmm7,  %xmm6,  %xmm7
    vpxor      %xmm14, %xmm0,  %xmm0
    vpxor      %xmm15, %xmm6,  %xmm6
.endm

.macro DUAL256_DEC_STEP outp, inp, off
    vmovdqu    (\off+ 0)(\inp), %xmm12
    vmovdqu    (\off+16)(\inp), %xmm13
    vpand      %xmm2,  %xmm3,  %xmm14
    vpand      %xmm8,  %xmm9,  %xmm15
    vpxor      %xmm12, %xmm14, %xmm14
    vpxor      %xmm13, %xmm15, %xmm15
    vaesenc    %xmm0,  %xmm5,  %xmm12
    vaesenc    %xmm6,  %xmm11, %xmm13
    vpxor      %xmm1,  %xmm14, %xmm14
    vpxor      %xmm7,  %xmm15, %xmm15
    vpxor      %xmm4,  %xmm14, %xmm14
    vpxor      %xmm10, %xmm15, %xmm15
    vpxor      %xmm5,  %xmm14, %xmm14
    vpxor      %xmm11, %xmm15, %xmm15
    vmovdqu    %xmm14, (\off+ 0)(\outp)
    vmovdqu    %xmm15, (\off+16)(\outp)
    vaesenc    %xmm5,  %xmm4,  %xmm5
    vaesenc    %xmm11, %xmm10, %xmm11
    vaesenc    %xmm4,  %xmm3,  %xmm4
    vaesenc    %xmm10, %xmm9,  %xmm10
    vaesenc    %xmm3,  %xmm2,  %xmm3
    vaesenc    %xmm9,  %xmm8,  %xmm9
    vaesenc    %xmm2,  %xmm1,  %xmm2
    vaesenc    %xmm8,  %xmm7,  %xmm8
    vaesenc    %xmm1,  %xmm0,  %xmm1
    vaesenc    %xmm7,  %xmm6,  %xmm7
    vpxor      %xmm14, %xmm12, %xmm0
    vpxor      %xmm15, %xmm13, %xmm6
.endm

/* Init of two lanes in 12 XMM (ctx_a at 0(ctx_ptr), ctx_b at 16(ctx_ptr)). */
.macro DUAL256_INIT key_reg, nonce_reg, ctx_ptr
    vmovdqu     0(\key_reg), %xmm14
    vmovdqu    16(\key_reg), %xmm15
    vmovdqu     0(\nonce_reg), %xmm12
    vmovdqu    16(\nonce_reg), %xmm13
    vmovdqa    .L_c0(%rip), %xmm3
    vmovdqa    .L_c1(%rip), %xmm2
    vpxor      %xmm14, %xmm12, %xmm12
    vpxor      %xmm15, %xmm13, %xmm13
    vmovdqa    %xmm12, %xmm0
    vmovdqa    %xmm13, %xmm1
    vpxor      %xmm3,  %xmm14, %xmm4
    vpxor      %xmm2,  %xmm15, %xmm5
    vmovdqa    %xmm0,  %xmm6
    vmovdqa    %xmm1,  %xmm7
    vmovdqa    %xmm2,  %xmm8
    vmovdqa    %xmm3,  %xmm9
    vmovdqa    %xmm4,  %xmm10
    vmovdqa    %xmm5,  %xmm11
    .rept 4
    vmovdqu     0(\key_reg), %xmm14
    vpxor       0(\ctx_ptr), %xmm3,  %xmm3
    vpxor       0(\ctx_ptr), %xmm5,  %xmm5
    vpxor      16(\ctx_ptr), %xmm9,  %xmm9
    vpxor      16(\ctx_ptr), %xmm11, %xmm11
    vaesenc    %xmm14, %xmm5,  %xmm15
    vaesenc    %xmm14, %xmm11, %xmm14
    vaesenc    %xmm5,  %xmm4,  %xmm5
    vaesenc    %xmm11, %xmm10, %xmm11
    vaesenc    %xmm4,  %xmm3,  %xmm4
    vaesenc    %xmm10, %xmm9,  %xmm10
    vaesenc    %xmm3,  %xmm2,  %xmm3
    vaesenc    %xmm9,  %xmm8,  %xmm9
    vaesenc    %xmm2,  %xmm1,  %xmm2
    vaesenc    %xmm8,  %xmm7,  %xmm8
    vaesenc    %xmm1,  %xmm0,  %xmm1
    vaesenc    %xmm7,  %xmm6,  %xmm7
    vpxor      %xmm15, %xmm0,  %xmm0
    vpxor      %xmm14, %xmm6,  %xmm6

    vmovdqu    16(\key_reg), %xmm14
    vpxor       0(\ctx_ptr), %xmm3,  %xmm3
    vpxor       0(\ctx_ptr), %xmm5,  %xmm5
    vpxor      16(\ctx_ptr), %xmm9,  %xmm9
    vpxor      16(\ctx_ptr), %xmm11, %xmm11
    vaesenc    %xmm14, %xmm5,  %xmm15
    vaesenc    %xmm14, %xmm11, %xmm14
    vaesenc    %xmm5,  %xmm4,  %xmm5
    vaesenc    %xmm11, %xmm10, %xmm11
    vaesenc    %xmm4,  %xmm3,  %xmm4
    vaesenc    %xmm10, %xmm9,  %xmm10
    vaesenc    %xmm3,  %xmm2,  %xmm3
    vaesenc    %xmm9,  %xmm8,  %xmm9
    vaesenc    %xmm2,  %xmm1,  %xmm2
    vaesenc    %xmm8,  %xmm7,  %xmm8
    vaesenc    %xmm1,  %xmm0,  %xmm1
    vaesenc    %xmm7,  %xmm6,  %xmm7
    vpxor      %xmm15, %xmm0,  %xmm0
    vpxor      %xmm14, %xmm6,  %xmm6

    vpxor       0(\ctx_ptr), %xmm3,  %xmm3
    vpxor       0(\ctx_ptr), %xmm5,  %xmm5
    vpxor      16(\ctx_ptr), %xmm9,  %xmm9
    vpxor      16(\ctx_ptr), %xmm11, %xmm11
    DUAL256_UPD_REGS 12, 12

    vpxor       0(\ctx_ptr), %xmm3,  %xmm3
    vpxor       0(\ctx_ptr), %xmm5,  %xmm5
    vpxor      16(\ctx_ptr), %xmm9,  %xmm9
    vpxor      16(\ctx_ptr), %xmm11, %xmm11
    DUAL256_UPD_REGS 13, 13
    .endr
.endm

/* AEGIS-256X2 (one pass over both lanes) */
FUNC_BEGIN(turkey_aegis256x2_init_aesni)
    ENTER_XMM 0
    leaq       .L_ctx_x2(%rip), %rax
    DUAL256_INIT ARG2, ARG3, %rax
    DUAL256_STORE ARG1, 32
    LEAVE_XMM 0
FUNC_END(turkey_aegis256x2_init_aesni)

FUNC_BEGIN(turkey_aegis256x2_absorb_aesni)
    testq      ARG3, ARG3
    jz         .L_256x2a_ret
    ENTER_XMM 0
    DUAL256_LOAD ARG1, 32
    cmpq       $4, ARG3
    jb         .L_256x2a_1
.p2align 5
.L_256x2a_4:
    DUAL256_ABS_STEP ARG2,  0
    DUAL256_ABS_STEP ARG2, 32
    DUAL256_ABS_STEP ARG2, 64
    DUAL256_ABS_STEP ARG2, 96
    addq       $128, ARG2
    subq       $4, ARG3
    cmpq       $4, ARG3
    jae        .L_256x2a_4
.L_256x2a_1:
    testq      ARG3, ARG3
    jz         .L_256x2a_done
.L_256x2a_1l:
    DUAL256_ABS_STEP ARG2, 0
    addq       $32, ARG2
    subq       $1, ARG3
    jnz        .L_256x2a_1l
.L_256x2a_done:
    DUAL256_STORE ARG1, 32
    LEAVE_XMM 0
.L_256x2a_ret:
    ret
FUNC_END(turkey_aegis256x2_absorb_aesni)

FUNC_BEGIN(turkey_aegis256x2_enc_aesni)
    testq      ARG4, ARG4
    jz         .L_256x2e_ret
    ENTER_XMM 0
    DUAL256_LOAD ARG1, 32
    cmpq       $4, ARG4
    jb         .L_256x2e_1
.p2align 5
.L_256x2e_4:
    DUAL256_ENC_STEP ARG2, ARG3,  0
    DUAL256_ENC_STEP ARG2, ARG3, 32
    DUAL256_ENC_STEP ARG2, ARG3, 64
    DUAL256_ENC_STEP ARG2, ARG3, 96
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256x2e_4
.L_256x2e_1:
    testq      ARG4, ARG4
    jz         .L_256x2e_done
.L_256x2e_1l:
    DUAL256_ENC_STEP ARG2, ARG3, 0
    addq       $32, ARG2
    addq       $32, ARG3
    subq       $1, ARG4
    jnz        .L_256x2e_1l
.L_256x2e_done:
    DUAL256_STORE ARG1, 32
    LEAVE_XMM 0
.L_256x2e_ret:
    ret
FUNC_END(turkey_aegis256x2_enc_aesni)

FUNC_BEGIN(turkey_aegis256x2_dec_aesni)
    testq      ARG4, ARG4
    jz         .L_256x2d_ret
    ENTER_XMM 0
    DUAL256_LOAD ARG1, 32
    cmpq       $4, ARG4
    jb         .L_256x2d_1
.p2align 5
.L_256x2d_4:
    DUAL256_DEC_STEP ARG2, ARG3,  0
    DUAL256_DEC_STEP ARG2, ARG3, 32
    DUAL256_DEC_STEP ARG2, ARG3, 64
    DUAL256_DEC_STEP ARG2, ARG3, 96
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256x2d_4
.L_256x2d_1:
    testq      ARG4, ARG4
    jz         .L_256x2d_done
.L_256x2d_1l:
    DUAL256_DEC_STEP ARG2, ARG3, 0
    addq       $32, ARG2
    addq       $32, ARG3
    subq       $1, ARG4
    jnz        .L_256x2d_1l
.L_256x2d_done:
    DUAL256_STORE ARG1, 32
    LEAVE_XMM 0
.L_256x2d_ret:
    ret
FUNC_END(turkey_aegis256x2_dec_aesni)

FUNC_BEGIN(turkey_aegis256x2_dec_partial_aesni)
    pushq      %r14
    ENTER_XMM 32
    DUAL256_LOAD ARG1, 32
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %xmm12,  0(%rsp)
    vmovdqu    %xmm12, 16(%rsp)
    movq       %rsp, %r10
    movq       ARG3, %r11
    COPY_31 %r10, %r11, ARG4, .L_256x2dp_i
    vpand      %xmm2,  %xmm3,  %xmm12
    vpand      %xmm8,  %xmm9,  %xmm13
    vpxor      %xmm1,  %xmm12, %xmm12
    vpxor      %xmm7,  %xmm13, %xmm13
    vpxor      %xmm4,  %xmm12, %xmm12
    vpxor      %xmm10, %xmm13, %xmm13
    vpxor      %xmm5,  %xmm12, %xmm12
    vpxor      %xmm11, %xmm13, %xmm13
    vpxor       0(%rsp), %xmm12, %xmm12
    vpxor      16(%rsp), %xmm13, %xmm13
    leaq       (.L_mask + 128)(%rip), %rax
    subq       ARG4, %rax
    vpand       0(%rax), %xmm12, %xmm12
    vpand      16(%rax), %xmm13, %xmm13
    vmovdqu    %xmm12,  0(%rsp)
    vmovdqu    %xmm13, 16(%rsp)
    movq       ARG2, %r10
    movq       %rsp, %r11
    COPY_31 %r10, %r11, ARG4, .L_256x2dp_o
    DUAL256_UPD_REGS 12, 13
    DUAL256_STORE ARG1, 32
    WIPE_LOCAL 32
    .irp r,1,2,3,4,5
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 32
    addq       $(32 + 168), %rsp
#else
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
    addq       $(32 + 8), %rsp
#endif
    popq       %r14
    ret
FUNC_END(turkey_aegis256x2_dec_partial_aesni)

.macro DUAL256_FIN7 ad_bits, msg_bits
    vmovq      \ad_bits, %xmm14
    vpinsrq    $1, \msg_bits, %xmm14, %xmm14
    vpxor      %xmm3, %xmm14, %xmm12
    vpxor      %xmm9, %xmm14, %xmm13
    .rept 7
    DUAL256_UPD_REGS 12, 13
    .endr
.endm

.macro X2_256_FIN_AEAD tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_d
    DUAL256_FIN7 \ad_bits, \msg_bits
    vpxor      %xmm0,  %xmm1,  %xmm12
    vpxor      %xmm2,  %xmm12, %xmm12
    vpxor      %xmm3,  %xmm4,  %xmm13
    vpxor      %xmm5,  %xmm13, %xmm13
    vpxor      %xmm6,  %xmm7,  %xmm14
    vpxor      %xmm8,  %xmm14, %xmm14
    vpxor      %xmm9,  %xmm10, %xmm15
    vpxor      %xmm11, %xmm15, %xmm15
    vpxor      %xmm14, %xmm12, %xmm12
    vpxor      %xmm15, %xmm13, %xmm13
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxor      %xmm13, %xmm12, %xmm12
    vmovdqu    %xmm12, (\tag_reg)
    jmp        \lbl_d
\lbl_32:
    vmovdqu    %xmm12,  0(\tag_reg)
    vmovdqu    %xmm13, 16(\tag_reg)
\lbl_d:
.endm

/* 256X2 MAC finalize in registers; lane 0 is already xmm0..5. */
.macro X2_256_FIN_MAC tag_reg, taglen_reg, data_bits, lbl_32, lbl_f32, lbl_d
    leaq       0(, \taglen_reg, 8), %rax
    DUAL256_FIN7 \data_bits, %rax
    vpxor      %xmm6,  %xmm7,  %xmm14
    vpxor      %xmm8,  %xmm14, %xmm14
    vpxor      %xmm9,  %xmm10, %xmm15
    vpxor      %xmm11, %xmm15, %xmm15
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxor      %xmm15, %xmm14, %xmm14
    A256_UPD_REG 14
    jmp        \lbl_d\()_f
\lbl_32:
    A256_UPD_REG 14
    A256_UPD_REG 15
\lbl_d\()_f:
    movl       $2, %r10d
    A256_FIN_TAG \tag_reg, \taglen_reg, %r10, %rax, \lbl_f32, \lbl_d
.endm

FUNC_BEGIN(turkey_aegis256x2_finalize_aesni)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    ENTER_XMM 0
    DUAL256_LOAD ARG1, 32
    X2_256_FIN_AEAD ARG2, ARG3, ARG4, %r10, .L_256x2f_32, .L_256x2f_d
    DUAL256_STORE ARG1, 32
    LEAVE_XMM 0
FUNC_END(turkey_aegis256x2_finalize_aesni)

FUNC_BEGIN(turkey_aegis256x2_finalize_mac_aesni)
    ENTER_XMM 0
    DUAL256_LOAD ARG1, 32
    X2_256_FIN_MAC ARG2, ARG3, ARG4, .L_256x2fm_32, .L_256x2fm_f32, .L_256x2fm_d
    LEAVE_XMM 0
FUNC_END(turkey_aegis256x2_finalize_mac_aesni)

FUNC_BEGIN(turkey_aegis256x2_seal_oneshot_aesni)
    ONESHOT_ENTER_XMM 32
    leaq       .L_ctx_x2(%rip), %rax
    DUAL256_INIT %rcx, %r8, %rax
    movq       %r12, %r10
    shrq       $5, %r10
    jz         .L_256x2s_ar
.p2align 5
.L_256x2s_al:
    DUAL256_ABS_STEP %r9, 0
    addq       $32, %r9
    subq       $1, %r10
    jnz        .L_256x2s_al
.L_256x2s_ar:
    movq       %r12, %r10
    andq       $31, %r10
    jz         .L_256x2s_pt
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %xmm12,  0(%rsp)
    vmovdqu    %xmm12, 16(%rsp)
    movq       %rsp, %rbx
    COPY_31 %rbx, %r9, %r10, .L_256x2s_ac
    DUAL256_ABS_STEP %rsp, 0
.L_256x2s_pt:
    movq       %r13, %r10
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_256x2s_p1
.p2align 5
.L_256x2s_p4:
    DUAL256_ENC_STEP %rdi, %rdx,  0
    DUAL256_ENC_STEP %rdi, %rdx, 32
    DUAL256_ENC_STEP %rdi, %rdx, 64
    DUAL256_ENC_STEP %rdi, %rdx, 96
    addq       $128, %rdi
    addq       $128, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x2s_p4
.L_256x2s_p1:
    testq      %r10, %r10
    jz         .L_256x2s_pr
.L_256x2s_p1l:
    DUAL256_ENC_STEP %rdi, %rdx, 0
    addq       $32, %rdi
    addq       $32, %rdx
    subq       $1, %r10
    jnz        .L_256x2s_p1l
.L_256x2s_pr:
    movq       %r13, %r10
    andq       $31, %r10
    jz         .L_256x2s_fin
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %xmm12,  0(%rsp)
    vmovdqu    %xmm12, 16(%rsp)
    movq       %rsp, %rbx
    COPY_31 %rbx, %rdx, %r10, .L_256x2s_pi
    DUAL256_ENC_STEP %rsp, %rsp, 0
    movq       %rsp, %rbx
    COPY_31 %rdi, %rbx, %r10, .L_256x2s_po
.L_256x2s_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X2_256_FIN_AEAD %rsi, %r11, %r12, %r13, .L_256x2s_f32, .L_256x2s_fd
    ONESHOT_LEAVE_XMM 32
FUNC_END(turkey_aegis256x2_seal_oneshot_aesni)

FUNC_BEGIN(turkey_aegis256x2_open_oneshot_aesni)
    ONESHOT_ENTER_XMM 32
    leaq       .L_ctx_x2(%rip), %rax
    DUAL256_INIT %rcx, %r8, %rax
    movq       %r12, %r10
    shrq       $5, %r10
    jz         .L_256x2o_ar
.p2align 5
.L_256x2o_al:
    DUAL256_ABS_STEP %r9, 0
    addq       $32, %r9
    subq       $1, %r10
    jnz        .L_256x2o_al
.L_256x2o_ar:
    movq       %r12, %r10
    andq       $31, %r10
    jz         .L_256x2o_ct
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %xmm12,  0(%rsp)
    vmovdqu    %xmm12, 16(%rsp)
    movq       %rsp, %rbx
    COPY_31 %rbx, %r9, %r10, .L_256x2o_ac
    DUAL256_ABS_STEP %rsp, 0
.L_256x2o_ct:
    movq       %r13, %r10
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_256x2o_p1
.p2align 5
.L_256x2o_p4:
    DUAL256_DEC_STEP %rdi, %rdx,  0
    DUAL256_DEC_STEP %rdi, %rdx, 32
    DUAL256_DEC_STEP %rdi, %rdx, 64
    DUAL256_DEC_STEP %rdi, %rdx, 96
    addq       $128, %rdi
    addq       $128, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x2o_p4
.L_256x2o_p1:
    testq      %r10, %r10
    jz         .L_256x2o_pr
.L_256x2o_p1l:
    DUAL256_DEC_STEP %rdi, %rdx, 0
    addq       $32, %rdi
    addq       $32, %rdx
    subq       $1, %r10
    jnz        .L_256x2o_p1l
.L_256x2o_pr:
    movq       %r13, %r10
    andq       $31, %r10
    jz         .L_256x2o_fin
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %xmm12,  0(%rsp)
    vmovdqu    %xmm12, 16(%rsp)
    movq       %rsp, %rbx
    COPY_31 %rbx, %rdx, %r10, .L_256x2o_ci
    vpand      %xmm2,  %xmm3,  %xmm12
    vpand      %xmm8,  %xmm9,  %xmm13
    vpxor      %xmm1,  %xmm12, %xmm12
    vpxor      %xmm7,  %xmm13, %xmm13
    vpxor      %xmm4,  %xmm12, %xmm12
    vpxor      %xmm10, %xmm13, %xmm13
    vpxor      %xmm5,  %xmm12, %xmm12
    vpxor      %xmm11, %xmm13, %xmm13
    vpxor       0(%rsp), %xmm12, %xmm12
    vpxor      16(%rsp), %xmm13, %xmm13
    leaq       (.L_mask + 128)(%rip), %rax
    subq       %r10, %rax
    vpand       0(%rax), %xmm12, %xmm12
    vpand      16(%rax), %xmm13, %xmm13
    vmovdqu    %xmm12,  0(%rsp)
    vmovdqu    %xmm13, 16(%rsp)
    movq       %rsp, %rbx
    COPY_31 %rdi, %rbx, %r10, .L_256x2o_co
    DUAL256_UPD_REGS 12, 13
.L_256x2o_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X2_256_FIN_AEAD %rsi, %r11, %r12, %r13, .L_256x2o_f32, .L_256x2o_fd
    ONESHOT_LEAVE_XMM 32
FUNC_END(turkey_aegis256x2_open_oneshot_aesni)

FUNC_BEGIN(turkey_aegis256x2_mac_oneshot_aesni)
    MAC_ENTER_XMM 32
    DUAL256_LOAD %rdi, 32
    movq       %r12, %r10
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_256x2m_1
.p2align 5
.L_256x2m_4:
    DUAL256_ABS_STEP %rdx,  0
    DUAL256_ABS_STEP %rdx, 32
    DUAL256_ABS_STEP %rdx, 64
    DUAL256_ABS_STEP %rdx, 96
    addq       $128, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x2m_4
.L_256x2m_1:
    testq      %r10, %r10
    jz         .L_256x2m_rem
.L_256x2m_1l:
    DUAL256_ABS_STEP %rdx, 0
    addq       $32, %rdx
    subq       $1, %r10
    jnz        .L_256x2m_1l
.L_256x2m_rem:
    movq       %r12, %r10
    andq       $31, %r10
    jz         .L_256x2m_fin
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %xmm12,  0(%rsp)
    vmovdqu    %xmm12, 16(%rsp)
    movq       %rsp, %rbx
    COPY_31 %rbx, %rdx, %r10, .L_256x2m_cp
    DUAL256_ABS_STEP %rsp, 0
.L_256x2m_fin:
    shlq       $3, %r12
    X2_256_FIN_MAC %rsi, %r11, %r12, .L_256x2m_32, .L_256x2m_f32, .L_256x2m_d
    ONESHOT_LEAVE_XMM 32
FUNC_END(turkey_aegis256x2_mac_oneshot_aesni)

/* AEGIS-256X4 (two pairs of interleaved lanes, tiled) */
FUNC_BEGIN(turkey_aegis256x4_init_aesni)
    ENTER_XMM 0
    leaq       .L_ctx_x4(%rip), %rax
    DUAL256_INIT ARG2, ARG3, %rax
    DUAL256_STORE ARG1, 64
    leaq       (.L_ctx_x4 + 32)(%rip), %rax
    DUAL256_INIT ARG2, ARG3, %rax
    leaq       32(ARG1), %rax
    DUAL256_STORE %rax, 64
    LEAVE_XMM 0
FUNC_END(turkey_aegis256x4_init_aesni)

FUNC_BEGIN(turkey_aegis256x4_absorb_aesni)
    testq      ARG3, ARG3
    jz         .L_256x4a_ret
    ENTER_XMM 0
.p2align 5
.L_256x4a_tile:
    movq       ARG3, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    /* Pair 0 (+0/+16) */
    DUAL256_LOAD ARG1, 64
    movq       ARG2, %r11
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_256x4a_p0_1
.p2align 5
.L_256x4a_p0_4:
    DUAL256_ABS_STEP %r11,   0
    DUAL256_ABS_STEP %r11,  64
    DUAL256_ABS_STEP %r11, 128
    DUAL256_ABS_STEP %r11, 192
    addq       $256, %r11
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_256x4a_p0_4
.L_256x4a_p0_1:
    testq      %rax, %rax
    jz         .L_256x4a_p0_d
.L_256x4a_p0_1l:
    DUAL256_ABS_STEP %r11, 0
    addq       $64, %r11
    subq       $1, %rax
    jnz        .L_256x4a_p0_1l
.L_256x4a_p0_d:
    DUAL256_STORE ARG1, 64

    /* Pair 1 (+32/+48) */
    leaq       32(ARG1), %r11
    DUAL256_LOAD %r11, 64
    leaq       32(ARG2), %r11
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_256x4a_p1_1
.p2align 5
.L_256x4a_p1_4:
    DUAL256_ABS_STEP %r11,   0
    DUAL256_ABS_STEP %r11,  64
    DUAL256_ABS_STEP %r11, 128
    DUAL256_ABS_STEP %r11, 192
    addq       $256, %r11
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_256x4a_p1_4
.L_256x4a_p1_1:
    testq      %rax, %rax
    jz         .L_256x4a_p1_d
.L_256x4a_p1_1l:
    DUAL256_ABS_STEP %r11, 0
    addq       $64, %r11
    subq       $1, %rax
    jnz        .L_256x4a_p1_1l
.L_256x4a_p1_d:
    leaq       32(ARG1), %r11
    DUAL256_STORE %r11, 64

    movq       %r10, %rax
    shlq       $6, %rax
    addq       %rax, ARG2
    subq       %r10, ARG3
    jnz        .L_256x4a_tile
    LEAVE_XMM 0
.L_256x4a_ret:
    ret
FUNC_END(turkey_aegis256x4_absorb_aesni)

FUNC_BEGIN(turkey_aegis256x4_enc_aesni)
    testq      ARG4, ARG4
    jz         .L_256x4e_ret
    pushq      %r12
    ENTER_XMM 0
.p2align 5
.L_256x4e_tile:
    movq       ARG4, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    DUAL256_LOAD ARG1, 64
    movq       ARG2, %r11
    movq       ARG3, %r12
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_256x4e_p0_1
.p2align 5
.L_256x4e_p0_4:
    DUAL256_ENC_STEP %r11, %r12,   0
    DUAL256_ENC_STEP %r11, %r12,  64
    DUAL256_ENC_STEP %r11, %r12, 128
    DUAL256_ENC_STEP %r11, %r12, 192
    addq       $256, %r11
    addq       $256, %r12
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_256x4e_p0_4
.L_256x4e_p0_1:
    testq      %rax, %rax
    jz         .L_256x4e_p0_d
.L_256x4e_p0_1l:
    DUAL256_ENC_STEP %r11, %r12, 0
    addq       $64, %r11
    addq       $64, %r12
    subq       $1, %rax
    jnz        .L_256x4e_p0_1l
.L_256x4e_p0_d:
    DUAL256_STORE ARG1, 64

    leaq       32(ARG1), %r11
    DUAL256_LOAD %r11, 64
    leaq       32(ARG2), %r11
    leaq       32(ARG3), %r12
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_256x4e_p1_1
.p2align 5
.L_256x4e_p1_4:
    DUAL256_ENC_STEP %r11, %r12,   0
    DUAL256_ENC_STEP %r11, %r12,  64
    DUAL256_ENC_STEP %r11, %r12, 128
    DUAL256_ENC_STEP %r11, %r12, 192
    addq       $256, %r11
    addq       $256, %r12
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_256x4e_p1_4
.L_256x4e_p1_1:
    testq      %rax, %rax
    jz         .L_256x4e_p1_d
.L_256x4e_p1_1l:
    DUAL256_ENC_STEP %r11, %r12, 0
    addq       $64, %r11
    addq       $64, %r12
    subq       $1, %rax
    jnz        .L_256x4e_p1_1l
.L_256x4e_p1_d:
    leaq       32(ARG1), %r11
    DUAL256_STORE %r11, 64

    movq       %r10, %rax
    shlq       $6, %rax
    addq       %rax, ARG2
    addq       %rax, ARG3
    subq       %r10, ARG4
    jnz        .L_256x4e_tile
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
.L_256x4e_ret:
    ret
FUNC_END(turkey_aegis256x4_enc_aesni)

FUNC_BEGIN(turkey_aegis256x4_dec_aesni)
    testq      ARG4, ARG4
    jz         .L_256x4d_ret
    pushq      %r12
    ENTER_XMM 0
.p2align 5
.L_256x4d_tile:
    movq       ARG4, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    DUAL256_LOAD ARG1, 64
    movq       ARG2, %r11
    movq       ARG3, %r12
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_256x4d_p0_1
.p2align 5
.L_256x4d_p0_4:
    DUAL256_DEC_STEP %r11, %r12,   0
    DUAL256_DEC_STEP %r11, %r12,  64
    DUAL256_DEC_STEP %r11, %r12, 128
    DUAL256_DEC_STEP %r11, %r12, 192
    addq       $256, %r11
    addq       $256, %r12
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_256x4d_p0_4
.L_256x4d_p0_1:
    testq      %rax, %rax
    jz         .L_256x4d_p0_d
.L_256x4d_p0_1l:
    DUAL256_DEC_STEP %r11, %r12, 0
    addq       $64, %r11
    addq       $64, %r12
    subq       $1, %rax
    jnz        .L_256x4d_p0_1l
.L_256x4d_p0_d:
    DUAL256_STORE ARG1, 64

    leaq       32(ARG1), %r11
    DUAL256_LOAD %r11, 64
    leaq       32(ARG2), %r11
    leaq       32(ARG3), %r12
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_256x4d_p1_1
.p2align 5
.L_256x4d_p1_4:
    DUAL256_DEC_STEP %r11, %r12,   0
    DUAL256_DEC_STEP %r11, %r12,  64
    DUAL256_DEC_STEP %r11, %r12, 128
    DUAL256_DEC_STEP %r11, %r12, 192
    addq       $256, %r11
    addq       $256, %r12
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_256x4d_p1_4
.L_256x4d_p1_1:
    testq      %rax, %rax
    jz         .L_256x4d_p1_d
.L_256x4d_p1_1l:
    DUAL256_DEC_STEP %r11, %r12, 0
    addq       $64, %r11
    addq       $64, %r12
    subq       $1, %rax
    jnz        .L_256x4d_p1_1l
.L_256x4d_p1_d:
    leaq       32(ARG1), %r11
    DUAL256_STORE %r11, 64

    movq       %r10, %rax
    shlq       $6, %rax
    addq       %rax, ARG2
    addq       %rax, ARG3
    subq       %r10, ARG4
    jnz        .L_256x4d_tile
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
.L_256x4d_ret:
    ret
FUNC_END(turkey_aegis256x4_dec_aesni)

FUNC_BEGIN(turkey_aegis256x4_dec_partial_aesni)
    pushq      %r14
    ENTER_XMM 64
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %xmm12,  0(%rsp)
    vmovdqu    %xmm12, 16(%rsp)
    vmovdqu    %xmm12, 32(%rsp)
    vmovdqu    %xmm12, 48(%rsp)
    movq       %rsp, %r10
    movq       ARG3, %r11
    COPY_63 %r10, %r11, ARG4, .L_256x4dp_i
    leaq       (.L_mask + 128)(%rip), %r10
    subq       ARG4, %r10

    /* Pair 0 (+0, +16) */
    DUAL256_LOAD ARG1, 64
    vpand      %xmm2,  %xmm3,  %xmm12
    vpand      %xmm8,  %xmm9,  %xmm13
    vpxor      %xmm1,  %xmm12, %xmm12
    vpxor      %xmm7,  %xmm13, %xmm13
    vpxor      %xmm4,  %xmm12, %xmm12
    vpxor      %xmm10, %xmm13, %xmm13
    vpxor      %xmm5,  %xmm12, %xmm12
    vpxor      %xmm11, %xmm13, %xmm13
    vpxor       0(%rsp), %xmm12, %xmm12
    vpxor      16(%rsp), %xmm13, %xmm13
    vpand       0(%r10), %xmm12, %xmm12
    vpand      16(%r10), %xmm13, %xmm13
    vmovdqu    %xmm12,  0(%rsp)
    vmovdqu    %xmm13, 16(%rsp)
    DUAL256_UPD_REGS 12, 13
    DUAL256_STORE ARG1, 64

    /* Pair 1 (+32, +48) */
    leaq       32(ARG1), %r11
    DUAL256_LOAD %r11, 64
    vpand      %xmm2,  %xmm3,  %xmm12
    vpand      %xmm8,  %xmm9,  %xmm13
    vpxor      %xmm1,  %xmm12, %xmm12
    vpxor      %xmm7,  %xmm13, %xmm13
    vpxor      %xmm4,  %xmm12, %xmm12
    vpxor      %xmm10, %xmm13, %xmm13
    vpxor      %xmm5,  %xmm12, %xmm12
    vpxor      %xmm11, %xmm13, %xmm13
    vpxor      32(%rsp), %xmm12, %xmm12
    vpxor      48(%rsp), %xmm13, %xmm13
    vpand      32(%r10), %xmm12, %xmm12
    vpand      48(%r10), %xmm13, %xmm13
    vmovdqu    %xmm12, 32(%rsp)
    vmovdqu    %xmm13, 48(%rsp)
    DUAL256_UPD_REGS 12, 13
    leaq       32(ARG1), %r11
    DUAL256_STORE %r11, 64

    movq       ARG2, %r10
    movq       %rsp, %r11
    COPY_63 %r10, %r11, ARG4, .L_256x4dp_o
    WIPE_LOCAL 64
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
    ret
FUNC_END(turkey_aegis256x4_dec_partial_aesni)

FUNC_BEGIN(turkey_aegis256x4_finalize_aesni)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    ENTER_XMM 32
    /* Pair 0 -> accumulate x0 in 0(%rsp), x1 in 16(%rsp) */
    DUAL256_LOAD ARG1, 64
    DUAL256_FIN7 ARG4, %r10
    DUAL256_STORE ARG1, 64
    vpxor      %xmm0,  %xmm1,  %xmm12
    vpxor      %xmm2,  %xmm12, %xmm12
    vpxor      %xmm6,  %xmm7,  %xmm14
    vpxor      %xmm8,  %xmm14, %xmm14
    vpxor      %xmm14, %xmm12, %xmm12
    vmovdqu    %xmm12, 0(%rsp)
    vpxor      %xmm3,  %xmm4,  %xmm13
    vpxor      %xmm5,  %xmm13, %xmm13
    vpxor      %xmm9,  %xmm10, %xmm15
    vpxor      %xmm11, %xmm15, %xmm15
    vpxor      %xmm15, %xmm13, %xmm13
    vmovdqu    %xmm13, 16(%rsp)

    /* Pair 1 */
    leaq       32(ARG1), %r11
    DUAL256_LOAD %r11, 64
    DUAL256_FIN7 ARG4, %r10
    leaq       32(ARG1), %r11
    DUAL256_STORE %r11, 64
    vpxor      %xmm0,  %xmm1,  %xmm12
    vpxor      %xmm2,  %xmm12, %xmm12
    vpxor      %xmm6,  %xmm7,  %xmm14
    vpxor      %xmm8,  %xmm14, %xmm14
    vpxor      %xmm14, %xmm12, %xmm12
    vpxor       0(%rsp), %xmm12, %xmm12
    vpxor      %xmm3,  %xmm4,  %xmm13
    vpxor      %xmm5,  %xmm13, %xmm13
    vpxor      %xmm9,  %xmm10, %xmm15
    vpxor      %xmm11, %xmm15, %xmm15
    vpxor      %xmm15, %xmm13, %xmm13
    vpxor      16(%rsp), %xmm13, %xmm13
    cmpq       $16, ARG3
    jne        .L_256x4f_32
    vpxor      %xmm13, %xmm12, %xmm12
    vmovdqu    %xmm12, (ARG2)
    LEAVE_XMM 32
.L_256x4f_32:
    vmovdqu    %xmm12,  0(ARG2)
    vmovdqu    %xmm13, 16(ARG2)
    LEAVE_XMM 32
FUNC_END(turkey_aegis256x4_finalize_aesni)

/* Local 192 B: 0..95 = st0 (6 xmms), 96..191 = lane tags (up to 96 B). */
FUNC_BEGIN(turkey_aegis256x4_finalize_mac_aesni)
    ENTER_XMM 192
    leaq       0(, ARG3, 8), %r10
    /* Pair 0 */
    DUAL256_LOAD ARG1, 64
    DUAL256_FIN7 ARG4, %r10
    A256_STORE %rsp
    vpxor      %xmm6,  %xmm7,  %xmm12
    vpxor      %xmm8,  %xmm12, %xmm12
    vpxor      %xmm9,  %xmm10, %xmm13
    vpxor      %xmm11, %xmm13, %xmm13
    cmpq       $16, ARG3
    jne        .L_256x4fm_p0_32
    vpxor      %xmm13, %xmm12, %xmm12
    vmovdqu    %xmm12,  96(%rsp)
    jmp        .L_256x4fm_p1
.L_256x4fm_p0_32:
    vmovdqu    %xmm12,  96(%rsp)
    vmovdqu    %xmm13, 112(%rsp)
.L_256x4fm_p1:
    leaq       32(ARG1), %r11
    DUAL256_LOAD %r11, 64
    DUAL256_FIN7 ARG4, %r10
    vpxor      %xmm0,  %xmm1,  %xmm12
    vpxor      %xmm2,  %xmm12, %xmm12
    vpxor      %xmm3,  %xmm4,  %xmm13
    vpxor      %xmm5,  %xmm13, %xmm13
    vpxor      %xmm6,  %xmm7,  %xmm14
    vpxor      %xmm8,  %xmm14, %xmm14
    vpxor      %xmm9,  %xmm10, %xmm15
    vpxor      %xmm11, %xmm15, %xmm15
    cmpq       $16, ARG3
    jne        .L_256x4fm_p1_32
    vpxor      %xmm13, %xmm12, %xmm12
    vpxor      %xmm15, %xmm14, %xmm14
    vmovdqu    %xmm12, 112(%rsp)
    vmovdqu    %xmm14, 128(%rsp)
    A256_LOAD %rsp
    A256_ABS_STEP %rsp,  96
    A256_ABS_STEP %rsp, 112
    A256_ABS_STEP %rsp, 128
    jmp        .L_256x4fm_tail
.L_256x4fm_p1_32:
    vmovdqu    %xmm12, 128(%rsp)
    vmovdqu    %xmm13, 144(%rsp)
    vmovdqu    %xmm14, 160(%rsp)
    vmovdqu    %xmm15, 176(%rsp)
    A256_LOAD %rsp
    A256_ABS_STEP %rsp,  96
    A256_ABS_STEP %rsp, 112
    A256_ABS_STEP %rsp, 128
    A256_ABS_STEP %rsp, 144
    A256_ABS_STEP %rsp, 160
    A256_ABS_STEP %rsp, 176
.L_256x4fm_tail:
    movl       $4, %eax
    A256_FIN_TAG ARG2, ARG3, %rax, %r10, .L_256x4fm_f32, .L_256x4fm_fd
    LEAVE_XMM 192
FUNC_END(turkey_aegis256x4_finalize_mac_aesni)

/* 256X4 oneshot: up to 8 KiB pair 0 then pair 1, above that tiled. */
.macro X4_256_ONESHOT is_dec, pfx
    ONESHOT_ENTER_XMM 160
    /* Local 160 B: 0..63=pt_tail, 64..127=aad_tail, 128..159=pair0 x0,x1 */
    movq       %r12, %rax
    orq        %r13, %rax
    cmpq       $8192, %rax
    ja         \pfx\()_big

    movq       %r12, %r10
    andq       $63, %r10
    jz         \pfx\()_spt
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %xmm12,  64(%rsp)
    vmovdqu    %xmm12,  80(%rsp)
    vmovdqu    %xmm12,  96(%rsp)
    vmovdqu    %xmm12, 112(%rsp)
    movq       %r12, %rbx
    andq       $-64, %rbx
    addq       %r9, %rbx
    leaq       64(%rsp), %r15
    COPY_63 %r15, %rbx, %r10, \pfx\()_ac
\pfx\()_spt:
    movq       %r13, %r10
    andq       $63, %r10
    jz         \pfx\()_p0
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %xmm12,  0(%rsp)
    vmovdqu    %xmm12, 16(%rsp)
    vmovdqu    %xmm12, 32(%rsp)
    vmovdqu    %xmm12, 48(%rsp)
    movq       %r13, %rbx
    andq       $-64, %rbx
    addq       %rdx, %rbx
    movq       %rsp, %r15
    COPY_63 %r15, %rbx, %r10, \pfx\()_pi

\pfx\()_p0:
    xorl       %r15d, %r15d
    leaq       .L_ctx_x4(%rip), %rax
    DUAL256_INIT %rcx, %r8, %rax
    jmp        \pfx\()_run
.p2align 5
\pfx\()_p1:
    movl       $32, %r15d
    leaq       (.L_ctx_x4 + 32)(%rip), %rax
    DUAL256_INIT %rcx, %r8, %rax

\pfx\()_run:
    leaq       (%r9, %r15, 1), %rbx
    movq       %r12, %r10
    shrq       $6, %r10
    jz         \pfx\()_ar
.p2align 5
\pfx\()_al:
    DUAL256_ABS_STEP %rbx, 0
    addq       $64, %rbx
    subq       $1, %r10
    jnz        \pfx\()_al
\pfx\()_ar:
    testq      $63, %r12
    jz         \pfx\()_pt
    leaq       64(%rsp, %r15, 1), %rbx
    DUAL256_ABS_STEP %rbx, 0

\pfx\()_pt:
    leaq       (%rdi, %r15, 1), %rbx
    leaq       (%rdx, %r15, 1), %rax
    movq       %r13, %r10
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         \pfx\()_pt1
.p2align 5
\pfx\()_pt4:
.if \is_dec == 0
    DUAL256_ENC_STEP %rbx, %rax,   0
    DUAL256_ENC_STEP %rbx, %rax,  64
    DUAL256_ENC_STEP %rbx, %rax, 128
    DUAL256_ENC_STEP %rbx, %rax, 192
.else
    DUAL256_DEC_STEP %rbx, %rax,   0
    DUAL256_DEC_STEP %rbx, %rax,  64
    DUAL256_DEC_STEP %rbx, %rax, 128
    DUAL256_DEC_STEP %rbx, %rax, 192
.endif
    addq       $256, %rbx
    addq       $256, %rax
    subq       $4, %r10
    cmpq       $4, %r10
    jae        \pfx\()_pt4
\pfx\()_pt1:
    testq      %r10, %r10
    jz         \pfx\()_pr
\pfx\()_pt1l:
.if \is_dec == 0
    DUAL256_ENC_STEP %rbx, %rax, 0
.else
    DUAL256_DEC_STEP %rbx, %rax, 0
.endif
    addq       $64, %rbx
    addq       $64, %rax
    subq       $1, %r10
    jnz        \pfx\()_pt1l
\pfx\()_pr:
    movq       %r13, %r10
    andq       $63, %r10
    jz         \pfx\()_fin
    leaq       (%rsp, %r15, 1), %rbx
.if \is_dec == 0
    DUAL256_ENC_STEP %rbx, %rbx, 0
.else
    vpand      %xmm2,  %xmm3,  %xmm12
    vpand      %xmm8,  %xmm9,  %xmm13
    vpxor      %xmm1,  %xmm12, %xmm12
    vpxor      %xmm7,  %xmm13, %xmm13
    vpxor      %xmm4,  %xmm12, %xmm12
    vpxor      %xmm10, %xmm13, %xmm13
    vpxor      %xmm5,  %xmm12, %xmm12
    vpxor      %xmm11, %xmm13, %xmm13
    vpxor       0(%rbx), %xmm12, %xmm12
    vpxor      16(%rbx), %xmm13, %xmm13
    leaq       (.L_mask + 128)(%rip), %rax
    subq       %r10, %rax
    addq       %r15, %rax
    vpand       0(%rax), %xmm12, %xmm12
    vpand      16(%rax), %xmm13, %xmm13
    vmovdqu    %xmm12,  0(%rbx)
    vmovdqu    %xmm13, 16(%rbx)
    DUAL256_UPD_REGS 12, 13
.endif
    testq      %r15, %r15
    jz         \pfx\()_fin
    movq       %r13, %rbx
    andq       $-64, %rbx
    addq       %rdi, %rbx
    movq       %rsp, %r9
    COPY_63 %rbx, %r9, %r10, \pfx\()_po

\pfx\()_fin:
    leaq       0(, %r12, 8), %rax
    leaq       0(, %r13, 8), %r10
    DUAL256_FIN7 %rax, %r10
    vpxor      %xmm0,  %xmm1,  %xmm12
    vpxor      %xmm2,  %xmm12, %xmm12
    vpxor      %xmm6,  %xmm7,  %xmm14
    vpxor      %xmm8,  %xmm14, %xmm14
    vpxor      %xmm14, %xmm12, %xmm12
    vpxor      %xmm3,  %xmm4,  %xmm13
    vpxor      %xmm5,  %xmm13, %xmm13
    vpxor      %xmm9,  %xmm10, %xmm15
    vpxor      %xmm11, %xmm15, %xmm15
    vpxor      %xmm15, %xmm13, %xmm13
    testq      %r15, %r15
    jnz        \pfx\()_done
    vmovdqu    %xmm12, 128(%rsp)
    vmovdqu    %xmm13, 144(%rsp)
    jmp        \pfx\()_p1
\pfx\()_done:
    vpxor      128(%rsp), %xmm12, %xmm12
    vpxor      144(%rsp), %xmm13, %xmm13
    cmpq       $16, %r11
    jne        \pfx\()_t32
    vpxor      %xmm13, %xmm12, %xmm12
    vmovdqu    %xmm12, (%rsi)
    jmp        \pfx\()_fexit
\pfx\()_t32:
    vmovdqu    %xmm12,  0(%rsi)
    vmovdqu    %xmm13, 16(%rsi)
\pfx\()_fexit:
    vpxor      %xmm0, %xmm0, %xmm0
    vmovdqu    %xmm0, 128(%rsp)
    vmovdqu    %xmm0, 144(%rsp)
    testq      $63, %r13
    jz         \pfx\()_w_aad
    vmovdqu    %xmm0,   0(%rsp)
    vmovdqu    %xmm0,  16(%rsp)
    vmovdqu    %xmm0,  32(%rsp)
    vmovdqu    %xmm0,  48(%rsp)
\pfx\()_w_aad:
    testq      $63, %r12
    jz         \pfx\()_w_done
    vmovdqu    %xmm0,  64(%rsp)
    vmovdqu    %xmm0,  80(%rsp)
    vmovdqu    %xmm0,  96(%rsp)
    vmovdqu    %xmm0, 112(%rsp)
\pfx\()_w_done:
    ONESHOT_LEAVE_XMM_NOWIPE 160

    /* Above 8 KiB: 384 B state on the stack, tiled */
.p2align 5
\pfx\()_big:
    subq       $384, %rsp
    leaq       .L_ctx_x4(%rip), %rax
    DUAL256_INIT %rcx, %r8, %rax
    DUAL256_STORE %rsp, 64
    leaq       (.L_ctx_x4 + 32)(%rip), %rax
    DUAL256_INIT %rcx, %r8, %rax
    leaq       32(%rsp), %rax
    DUAL256_STORE %rax, 64

    movq       %r12, %rcx
    shrq       $6, %rcx
    jz         \pfx\()_bar
\pfx\()_bat:
    movq       %rcx, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    DUAL256_LOAD %rsp, 64
    movq       %r9, %rbx
    movq       %r10, %rax
\pfx\()_ba0:
    DUAL256_ABS_STEP %rbx, 0
    addq       $64, %rbx
    subq       $1, %rax
    jnz        \pfx\()_ba0
    DUAL256_STORE %rsp, 64
    leaq       32(%rsp), %rbx
    DUAL256_LOAD %rbx, 64
    leaq       32(%r9), %rbx
    movq       %r10, %rax
\pfx\()_ba1:
    DUAL256_ABS_STEP %rbx, 0
    addq       $64, %rbx
    subq       $1, %rax
    jnz        \pfx\()_ba1
    leaq       32(%rsp), %rbx
    DUAL256_STORE %rbx, 64
    movq       %r10, %rax
    shlq       $6, %rax
    addq       %rax, %r9
    subq       %r10, %rcx
    jnz        \pfx\()_bat
\pfx\()_bar:
    movq       %r12, %r10
    andq       $63, %r10
    jz         \pfx\()_bpt
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %xmm12, 384(%rsp)
    vmovdqu    %xmm12, 400(%rsp)
    vmovdqu    %xmm12, 416(%rsp)
    vmovdqu    %xmm12, 432(%rsp)
    leaq       384(%rsp), %rbx
    COPY_63 %rbx, %r9, %r10, \pfx\()_bac
    DUAL256_LOAD %rsp, 64
    DUAL256_ABS_STEP %rsp, 384
    DUAL256_STORE %rsp, 64
    leaq       32(%rsp), %rbx
    DUAL256_LOAD %rbx, 64
    DUAL256_ABS_STEP %rsp, 416
    leaq       32(%rsp), %rbx
    DUAL256_STORE %rbx, 64

\pfx\()_bpt:
    movq       %r13, %rcx
    shrq       $6, %rcx
    jz         \pfx\()_bpr
.p2align 5
\pfx\()_bpt_t:
    movq       %rcx, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    DUAL256_LOAD %rsp, 64
    movq       %rdi, %rbx
    movq       %rdx, %r8
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         \pfx\()_bp0_1
.p2align 5
\pfx\()_bp0_4:
.if \is_dec == 0
    DUAL256_ENC_STEP %rbx, %r8,   0
    DUAL256_ENC_STEP %rbx, %r8,  64
    DUAL256_ENC_STEP %rbx, %r8, 128
    DUAL256_ENC_STEP %rbx, %r8, 192
.else
    DUAL256_DEC_STEP %rbx, %r8,   0
    DUAL256_DEC_STEP %rbx, %r8,  64
    DUAL256_DEC_STEP %rbx, %r8, 128
    DUAL256_DEC_STEP %rbx, %r8, 192
.endif
    addq       $256, %rbx
    addq       $256, %r8
    subq       $4, %rax
    cmpq       $4, %rax
    jae        \pfx\()_bp0_4
\pfx\()_bp0_1:
    testq      %rax, %rax
    jz         \pfx\()_bp0_d
\pfx\()_bp0_1l:
.if \is_dec == 0
    DUAL256_ENC_STEP %rbx, %r8, 0
.else
    DUAL256_DEC_STEP %rbx, %r8, 0
.endif
    addq       $64, %rbx
    addq       $64, %r8
    subq       $1, %rax
    jnz        \pfx\()_bp0_1l
\pfx\()_bp0_d:
    DUAL256_STORE %rsp, 64

    leaq       32(%rsp), %rbx
    DUAL256_LOAD %rbx, 64
    leaq       32(%rdi), %rbx
    leaq       32(%rdx), %r8
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         \pfx\()_bp1_1
.p2align 5
\pfx\()_bp1_4:
.if \is_dec == 0
    DUAL256_ENC_STEP %rbx, %r8,   0
    DUAL256_ENC_STEP %rbx, %r8,  64
    DUAL256_ENC_STEP %rbx, %r8, 128
    DUAL256_ENC_STEP %rbx, %r8, 192
.else
    DUAL256_DEC_STEP %rbx, %r8,   0
    DUAL256_DEC_STEP %rbx, %r8,  64
    DUAL256_DEC_STEP %rbx, %r8, 128
    DUAL256_DEC_STEP %rbx, %r8, 192
.endif
    addq       $256, %rbx
    addq       $256, %r8
    subq       $4, %rax
    cmpq       $4, %rax
    jae        \pfx\()_bp1_4
\pfx\()_bp1_1:
    testq      %rax, %rax
    jz         \pfx\()_bp1_d
\pfx\()_bp1_1l:
.if \is_dec == 0
    DUAL256_ENC_STEP %rbx, %r8, 0
.else
    DUAL256_DEC_STEP %rbx, %r8, 0
.endif
    addq       $64, %rbx
    addq       $64, %r8
    subq       $1, %rax
    jnz        \pfx\()_bp1_1l
\pfx\()_bp1_d:
    leaq       32(%rsp), %rbx
    DUAL256_STORE %rbx, 64

    movq       %r10, %rax
    shlq       $6, %rax
    addq       %rax, %rdi
    addq       %rax, %rdx
    subq       %r10, %rcx
    jnz        \pfx\()_bpt_t

\pfx\()_bpr:
    movq       %r13, %r10
    andq       $63, %r10
    jz         \pfx\()_bfin
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %xmm12, 384(%rsp)
    vmovdqu    %xmm12, 400(%rsp)
    vmovdqu    %xmm12, 416(%rsp)
    vmovdqu    %xmm12, 432(%rsp)
    leaq       384(%rsp), %rbx
    COPY_63 %rbx, %rdx, %r10, \pfx\()_bpi
    DUAL256_LOAD %rsp, 64
.if \is_dec == 0
    DUAL256_ENC_STEP %rsp, %rsp, 384
.else
    vpand      %xmm2,  %xmm3,  %xmm12
    vpand      %xmm8,  %xmm9,  %xmm13
    vpxor      %xmm1,  %xmm12, %xmm12
    vpxor      %xmm7,  %xmm13, %xmm13
    vpxor      %xmm4,  %xmm12, %xmm12
    vpxor      %xmm10, %xmm13, %xmm13
    vpxor      %xmm5,  %xmm12, %xmm12
    vpxor      %xmm11, %xmm13, %xmm13
    vpxor      384(%rsp), %xmm12, %xmm12
    vpxor      400(%rsp), %xmm13, %xmm13
    leaq       (.L_mask + 128)(%rip), %rax
    subq       %r10, %rax
    vpand       0(%rax), %xmm12, %xmm12
    vpand      16(%rax), %xmm13, %xmm13
    vmovdqu    %xmm12, 384(%rsp)
    vmovdqu    %xmm13, 400(%rsp)
    DUAL256_UPD_REGS 12, 13
.endif
    DUAL256_STORE %rsp, 64
    leaq       32(%rsp), %rbx
    DUAL256_LOAD %rbx, 64
.if \is_dec == 0
    DUAL256_ENC_STEP %rsp, %rsp, 416
.else
    vpand      %xmm2,  %xmm3,  %xmm12
    vpand      %xmm8,  %xmm9,  %xmm13
    vpxor      %xmm1,  %xmm12, %xmm12
    vpxor      %xmm7,  %xmm13, %xmm13
    vpxor      %xmm4,  %xmm12, %xmm12
    vpxor      %xmm10, %xmm13, %xmm13
    vpxor      %xmm5,  %xmm12, %xmm12
    vpxor      %xmm11, %xmm13, %xmm13
    vpxor      416(%rsp), %xmm12, %xmm12
    vpxor      432(%rsp), %xmm13, %xmm13
    leaq       (.L_mask + 128)(%rip), %rax
    subq       %r10, %rax
    vpand      32(%rax), %xmm12, %xmm12
    vpand      48(%rax), %xmm13, %xmm13
    vmovdqu    %xmm12, 416(%rsp)
    vmovdqu    %xmm13, 432(%rsp)
    DUAL256_UPD_REGS 12, 13
.endif
    leaq       32(%rsp), %rbx
    DUAL256_STORE %rbx, 64
    leaq       384(%rsp), %rbx
    COPY_63 %rdi, %rbx, %r10, \pfx\()_bpo

\pfx\()_bfin:
    shlq       $3, %r12
    shlq       $3, %r13
    DUAL256_LOAD %rsp, 64
    DUAL256_FIN7 %r12, %r13
    vpxor      %xmm0,  %xmm1,  %xmm12
    vpxor      %xmm2,  %xmm12, %xmm12
    vpxor      %xmm6,  %xmm7,  %xmm14
    vpxor      %xmm8,  %xmm14, %xmm14
    vpxor      %xmm14, %xmm12, %xmm12
    vmovdqu    %xmm12, 512(%rsp)
    vpxor      %xmm3,  %xmm4,  %xmm13
    vpxor      %xmm5,  %xmm13, %xmm13
    vpxor      %xmm9,  %xmm10, %xmm15
    vpxor      %xmm11, %xmm15, %xmm15
    vpxor      %xmm15, %xmm13, %xmm13
    vmovdqu    %xmm13, 528(%rsp)

    leaq       32(%rsp), %rbx
    DUAL256_LOAD %rbx, 64
    DUAL256_FIN7 %r12, %r13
    vpxor      %xmm0,  %xmm1,  %xmm12
    vpxor      %xmm2,  %xmm12, %xmm12
    vpxor      %xmm6,  %xmm7,  %xmm14
    vpxor      %xmm8,  %xmm14, %xmm14
    vpxor      %xmm14, %xmm12, %xmm12
    vpxor      512(%rsp), %xmm12, %xmm12
    vpxor      %xmm3,  %xmm4,  %xmm13
    vpxor      %xmm5,  %xmm13, %xmm13
    vpxor      %xmm9,  %xmm10, %xmm15
    vpxor      %xmm11, %xmm15, %xmm15
    vpxor      %xmm15, %xmm13, %xmm13
    vpxor      528(%rsp), %xmm13, %xmm13
    cmpq       $16, %r11
    jne        \pfx\()_bf32
    vpxor      %xmm13, %xmm12, %xmm12
    vmovdqu    %xmm12, (%rsi)
    jmp        \pfx\()_bwipe
\pfx\()_bf32:
    vmovdqu    %xmm12,  0(%rsi)
    vmovdqu    %xmm13, 16(%rsi)
\pfx\()_bwipe:
    vpxor      %xmm0, %xmm0, %xmm0
    xorl       %eax, %eax
\pfx\()_bwl:
    vmovdqu    %xmm0, (%rsp, %rax, 1)
    addq       $16, %rax
    cmpq       $384, %rax
    jb         \pfx\()_bwl
    addq       $384, %rsp
    ONESHOT_LEAVE_XMM 160
.endm

FUNC_BEGIN(turkey_aegis256x4_seal_oneshot_aesni)
    X4_256_ONESHOT 0, .L_256x4s
FUNC_END(turkey_aegis256x4_seal_oneshot_aesni)

FUNC_BEGIN(turkey_aegis256x4_open_oneshot_aesni)
    X4_256_ONESHOT 1, .L_256x4o
FUNC_END(turkey_aegis256x4_open_oneshot_aesni)

FUNC_BEGIN(turkey_aegis256x4_mac_oneshot_aesni)
    MAC_ENTER_XMM 256
    /* Local 256 B: 0..63=pad, 64..159=st0 (96 B), 160..255=tags (96 B) */
    cmpq       $8192, %r12
    ja         .L_256x4m_big

    movq       %r12, %r10
    andq       $63, %r10
    jz         .L_256x4m_p0
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %xmm12,  0(%rsp)
    vmovdqu    %xmm12, 16(%rsp)
    vmovdqu    %xmm12, 32(%rsp)
    vmovdqu    %xmm12, 48(%rsp)
    movq       %r12, %rbx
    andq       $-64, %rbx
    addq       %rdx, %rbx
    movq       %rsp, %r15
    COPY_63 %r15, %rbx, %r10, .L_256x4m_cp

.L_256x4m_p0:
    DUAL256_LOAD %rdi, 64
    movq       %rdx, %rbx
    movq       %r12, %r10
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_256x4m_p0_1
.p2align 5
.L_256x4m_p0_4:
    DUAL256_ABS_STEP %rbx,   0
    DUAL256_ABS_STEP %rbx,  64
    DUAL256_ABS_STEP %rbx, 128
    DUAL256_ABS_STEP %rbx, 192
    addq       $256, %rbx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x4m_p0_4
.L_256x4m_p0_1:
    testq      %r10, %r10
    jz         .L_256x4m_p0_r
.L_256x4m_p0_1l:
    DUAL256_ABS_STEP %rbx, 0
    addq       $64, %rbx
    subq       $1, %r10
    jnz        .L_256x4m_p0_1l
.L_256x4m_p0_r:
    testq      $63, %r12
    jz         .L_256x4m_p0_f
    DUAL256_ABS_STEP %rsp, 0
.L_256x4m_p0_f:
    leaq       0(, %r12, 8), %r13
    leaq       0(, %r11, 8), %r15
    DUAL256_FIN7 %r13, %r15
    leaq       64(%rsp), %rbx
    A256_STORE %rbx
    vpxor      %xmm6,  %xmm7,  %xmm12
    vpxor      %xmm8,  %xmm12, %xmm12
    vpxor      %xmm9,  %xmm10, %xmm13
    vpxor      %xmm11, %xmm13, %xmm13
    cmpq       $16, %r11
    jne        .L_256x4m_p0_32
    vpxor      %xmm13, %xmm12, %xmm12
    vmovdqu    %xmm12, 160(%rsp)
    jmp        .L_256x4m_p1
.L_256x4m_p0_32:
    vmovdqu    %xmm12, 160(%rsp)
    vmovdqu    %xmm13, 176(%rsp)

.L_256x4m_p1:
    leaq       32(%rdi), %rbx
    DUAL256_LOAD %rbx, 64
    leaq       32(%rdx), %rbx
    movq       %r12, %r10
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_256x4m_p1_1
.p2align 5
.L_256x4m_p1_4:
    DUAL256_ABS_STEP %rbx,   0
    DUAL256_ABS_STEP %rbx,  64
    DUAL256_ABS_STEP %rbx, 128
    DUAL256_ABS_STEP %rbx, 192
    addq       $256, %rbx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x4m_p1_4
.L_256x4m_p1_1:
    testq      %r10, %r10
    jz         .L_256x4m_p1_r
.L_256x4m_p1_1l:
    DUAL256_ABS_STEP %rbx, 0
    addq       $64, %rbx
    subq       $1, %r10
    jnz        .L_256x4m_p1_1l
.L_256x4m_p1_r:
    testq      $63, %r12
    jz         .L_256x4m_p1_f
    DUAL256_ABS_STEP %rsp, 32
.L_256x4m_p1_f:
    DUAL256_FIN7 %r13, %r15
    vpxor      %xmm0,  %xmm1,  %xmm12
    vpxor      %xmm2,  %xmm12, %xmm12
    vpxor      %xmm3,  %xmm4,  %xmm13
    vpxor      %xmm5,  %xmm13, %xmm13
    vpxor      %xmm6,  %xmm7,  %xmm14
    vpxor      %xmm8,  %xmm14, %xmm14
    vpxor      %xmm9,  %xmm10, %xmm15
    vpxor      %xmm11, %xmm15, %xmm15
    cmpq       $16, %r11
    jne        .L_256x4m_p1_32
    vpxor      %xmm13, %xmm12, %xmm12
    vpxor      %xmm15, %xmm14, %xmm14
    vmovdqu    %xmm12, 176(%rsp)
    vmovdqu    %xmm14, 192(%rsp)
    jmp        .L_256x4m_tail
.L_256x4m_p1_32:
    vmovdqu    %xmm12, 192(%rsp)
    vmovdqu    %xmm13, 208(%rsp)
    vmovdqu    %xmm14, 224(%rsp)
    vmovdqu    %xmm15, 240(%rsp)

.L_256x4m_tail:
    leaq       64(%rsp), %rbx
    A256_LOAD %rbx
    cmpq       $16, %r11
    jne        .L_256x4m_ta32
    A256_ABS_STEP %rsp, 160
    A256_ABS_STEP %rsp, 176
    A256_ABS_STEP %rsp, 192
    jmp        .L_256x4m_fin
.L_256x4m_ta32:
    A256_ABS_STEP %rsp, 160
    A256_ABS_STEP %rsp, 176
    A256_ABS_STEP %rsp, 192
    A256_ABS_STEP %rsp, 208
    A256_ABS_STEP %rsp, 224
    A256_ABS_STEP %rsp, 240
.L_256x4m_fin:
    movl       $4, %eax
    A256_FIN_TAG %rsi, %r11, %rax, %r15, .L_256x4m_f32, .L_256x4m_fd
    ONESHOT_LEAVE_XMM 256

.p2align 5
.L_256x4m_big:
    subq       $384, %rsp
    xorl       %eax, %eax
.L_256x4m_bcp:
    vmovdqu    (%rdi, %rax, 1), %xmm0
    vmovdqu    %xmm0, (%rsp, %rax, 1)
    addq       $16, %rax
    cmpq       $384, %rax
    jb         .L_256x4m_bcp
    movq       %r12, %rcx
    shrq       $6, %rcx
.p2align 5
.L_256x4m_bt:
    movq       %rcx, %r10
    movl       $64, %eax
    cmpq       $64, %r10
    cmovaq     %rax, %r10
    DUAL256_LOAD %rsp, 64
    movq       %rdx, %rbx
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_256x4m_b0_1
.p2align 5
.L_256x4m_b0_4:
    DUAL256_ABS_STEP %rbx,   0
    DUAL256_ABS_STEP %rbx,  64
    DUAL256_ABS_STEP %rbx, 128
    DUAL256_ABS_STEP %rbx, 192
    addq       $256, %rbx
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_256x4m_b0_4
.L_256x4m_b0_1:
    testq      %rax, %rax
    jz         .L_256x4m_b0_d
.L_256x4m_b0_1l:
    DUAL256_ABS_STEP %rbx, 0
    addq       $64, %rbx
    subq       $1, %rax
    jnz        .L_256x4m_b0_1l
.L_256x4m_b0_d:
    DUAL256_STORE %rsp, 64

    leaq       32(%rsp), %rbx
    DUAL256_LOAD %rbx, 64
    leaq       32(%rdx), %rbx
    movq       %r10, %rax
    cmpq       $4, %rax
    jb         .L_256x4m_b1_1
.p2align 5
.L_256x4m_b1_4:
    DUAL256_ABS_STEP %rbx,   0
    DUAL256_ABS_STEP %rbx,  64
    DUAL256_ABS_STEP %rbx, 128
    DUAL256_ABS_STEP %rbx, 192
    addq       $256, %rbx
    subq       $4, %rax
    cmpq       $4, %rax
    jae        .L_256x4m_b1_4
.L_256x4m_b1_1:
    testq      %rax, %rax
    jz         .L_256x4m_b1_d
.L_256x4m_b1_1l:
    DUAL256_ABS_STEP %rbx, 0
    addq       $64, %rbx
    subq       $1, %rax
    jnz        .L_256x4m_b1_1l
.L_256x4m_b1_d:
    leaq       32(%rsp), %rbx
    DUAL256_STORE %rbx, 64

    movq       %r10, %rax
    shlq       $6, %rax
    addq       %rax, %rdx
    subq       %r10, %rcx
    jnz        .L_256x4m_bt
    movq       %r12, %r10
    andq       $63, %r10
    jz         .L_256x4m_bf
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %xmm12, 384(%rsp)
    vmovdqu    %xmm12, 400(%rsp)
    vmovdqu    %xmm12, 416(%rsp)
    vmovdqu    %xmm12, 432(%rsp)
    leaq       384(%rsp), %rbx
    COPY_63 %rbx, %rdx, %r10, .L_256x4m_brem
    DUAL256_LOAD %rsp, 64
    DUAL256_ABS_STEP %rsp, 384
    DUAL256_STORE %rsp, 64
    leaq       32(%rsp), %rbx
    DUAL256_LOAD %rbx, 64
    DUAL256_ABS_STEP %rsp, 416
    leaq       32(%rsp), %rbx
    DUAL256_STORE %rbx, 64
.L_256x4m_bf:
    leaq       0(, %r12, 8), %r13
    leaq       0(, %r11, 8), %r15
    DUAL256_LOAD %rsp, 64
    DUAL256_FIN7 %r13, %r15
    leaq       448(%rsp), %rbx
    A256_STORE %rbx
    vpxor      %xmm6,  %xmm7,  %xmm12
    vpxor      %xmm8,  %xmm12, %xmm12
    vpxor      %xmm9,  %xmm10, %xmm13
    vpxor      %xmm11, %xmm13, %xmm13
    cmpq       $16, %r11
    jne        .L_256x4m_bf0_32
    vpxor      %xmm13, %xmm12, %xmm12
    vmovdqu    %xmm12, 544(%rsp)
    jmp        .L_256x4m_bf1
.L_256x4m_bf0_32:
    vmovdqu    %xmm12, 544(%rsp)
    vmovdqu    %xmm13, 560(%rsp)
.L_256x4m_bf1:
    leaq       32(%rsp), %rbx
    DUAL256_LOAD %rbx, 64
    DUAL256_FIN7 %r13, %r15
    vpxor      %xmm0,  %xmm1,  %xmm12
    vpxor      %xmm2,  %xmm12, %xmm12
    vpxor      %xmm3,  %xmm4,  %xmm13
    vpxor      %xmm5,  %xmm13, %xmm13
    vpxor      %xmm6,  %xmm7,  %xmm14
    vpxor      %xmm8,  %xmm14, %xmm14
    vpxor      %xmm9,  %xmm10, %xmm15
    vpxor      %xmm11, %xmm15, %xmm15
    cmpq       $16, %r11
    jne        .L_256x4m_bf1_32
    vpxor      %xmm13, %xmm12, %xmm12
    vpxor      %xmm15, %xmm14, %xmm14
    vmovdqu    %xmm12, 560(%rsp)
    vmovdqu    %xmm14, 576(%rsp)
    jmp        .L_256x4m_bwipe
.L_256x4m_bf1_32:
    vmovdqu    %xmm12, 576(%rsp)
    vmovdqu    %xmm13, 592(%rsp)
    vmovdqu    %xmm14, 608(%rsp)
    vmovdqu    %xmm15, 624(%rsp)
.L_256x4m_bwipe:
    vpxor      %xmm0, %xmm0, %xmm0
    xorl       %eax, %eax
.L_256x4m_bwl:
    vmovdqu    %xmm0, (%rsp, %rax, 1)
    addq       $16, %rax
    cmpq       $384, %rax
    jb         .L_256x4m_bwl
    addq       $384, %rsp
    jmp        .L_256x4m_tail
FUNC_END(turkey_aegis256x4_mac_oneshot_aesni)

NOTE_GNU_STACK
