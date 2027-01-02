/*
 * aegis256_vaes256.S - AEGIS-256X2 and AEGIS-256X4 (RFC 10032) with 256-bit VAES and AVX2, for
 * CPUs without AVX-512 (MIT OR Apache-2.0).
 *
 * Partial blocks go through a stack pad with public-length copies; the pad is wiped before
 * return.
 *
 * State layouts (64-byte aligned):
 *   aegis256x2_state_t : s[0..5][32]  (192 B, stride 32)
 *   aegis256x4_state_t : s[0..5][64]  (384 B, stride 64: pairA=+0, pairB=+32)
 *
 * Register maps:
 *   256X2 : ymm0..5 = S0..S5, ymm6..11 = free registers of the rotation, m, z
 *   256X4 : ymm0..5 = pairA S0..S5, ymm6..11 = pairB S0..S5, ymm12..15 = scratch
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
/* 64 x 0xff followed by 64 x 0x00: at (.L_mask + 64 - len), bytes [0..len-1]=0xff. */
.p2align 5
.L_mask:
    .fill 64, 1, 0xff
    .fill 64, 1, 0x00

/* Frame helpers (Win64 saves xmm6..15 at pad_bytes(%rsp); SysV saves none) */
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

.macro WIPE_AND_LEAVE_VEX pad_bytes
    vpxor      %xmm0, %xmm0, %xmm0
.if \pad_bytes >= 32
    vmovdqu    %ymm0,  0(%rsp)
.endif
.if \pad_bytes >= 64
    vmovdqu    %ymm0, 32(%rsp)
.endif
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

/* Oneshot prologue with pad_bytes local scratch at 0(%rsp) + Win64 xmm6..15. */
.macro ONESHOT_ENTER_VEX pad_bytes
    pushq      %rbp
    movq       %rsp, %rbp
    pushq      %rbx
    pushq      %r12
    pushq      %r13
    pushq      %r14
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
    vpxor      %xmm0, %xmm0, %xmm0
.if \pad_bytes >= 32
    vmovdqu    %ymm0,  0(%rsp)
.endif
.if \pad_bytes >= 64
    vmovdqu    %ymm0, 32(%rsp)
.endif
    .irp r,1,2,3,4,5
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
    popq       %r14
    popq       %r13
    popq       %r12
    popq       %rbx
    popq       %rbp
    vzeroupper
    ret
.endm

/* Public-length copy (1..31 B or 1..63 B): clobbers dst, src, rax, r14. */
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

/*
 * Single-lane AEGIS-256 helpers for the 256X2/256X4 MAC finalize.
 * State in xmm0..5, scratch xmm12..15.
 */
.macro A256_X6_UPD mreg
    vaesenc    %xmm\mreg, %xmm5, %xmm12
    vaesenc    %xmm5, %xmm4, %xmm5
    vaesenc    %xmm4, %xmm3, %xmm4
    vaesenc    %xmm3, %xmm2, %xmm3
    vaesenc    %xmm2, %xmm1, %xmm2
    vaesenc    %xmm1, %xmm0, %xmm1
    vpxor      %xmm12, %xmm0, %xmm0
.endm

.macro A256_X6_FIN tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    vmovq      \ad_bits, %xmm13
    vpinsrq    $1, \msg_bits, %xmm13, %xmm13
    vpxor      %xmm3, %xmm13, %xmm13
    .rept 7
    A256_X6_UPD 13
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

/* AEGIS-256X2 (6 YMM, period-2 register rotation) */
.macro X2_256_LOAD base
    vmovdqu      0(\base), %ymm0
    vmovdqu     32(\base), %ymm1
    vmovdqu     64(\base), %ymm2
    vmovdqu     96(\base), %ymm3
    vmovdqu    128(\base), %ymm4
    vmovdqu    160(\base), %ymm5
.endm

.macro X2_256_STORE base
    vmovdqu    %ymm0,   0(\base)
    vmovdqu    %ymm1,  32(\base)
    vmovdqu    %ymm2,  64(\base)
    vmovdqu    %ymm3,  96(\base)
    vmovdqu    %ymm4, 128(\base)
    vmovdqu    %ymm5, 160(\base)
.endm

.macro X2_256_UPD_REG mreg
    vaesenc    %ymm\mreg, %ymm5, %ymm6
    vaesenc    %ymm5, %ymm4, %ymm5
    vaesenc    %ymm4, %ymm3, %ymm4
    vaesenc    %ymm3, %ymm2, %ymm3
    vaesenc    %ymm2, %ymm1, %ymm2
    vaesenc    %ymm1, %ymm0, %ymm1
    vpxor      %ymm6, %ymm0, %ymm0
.endm

.macro X2_256_ABS_STEP src_reg, off
    vmovdqu    (\off)(\src_reg), %ymm6
    vaesenc    %ymm6, %ymm5, %ymm6
    vaesenc    %ymm5, %ymm4, %ymm5
    vaesenc    %ymm4, %ymm3, %ymm4
    vaesenc    %ymm3, %ymm2, %ymm3
    vaesenc    %ymm2, %ymm1, %ymm2
    vaesenc    %ymm1, %ymm0, %ymm1
    vpxor      %ymm6, %ymm0, %ymm0
.endm

/* One 6-YMM encrypt/decrypt step. */
.macro X2_256_ENC_ROT s0,s1,s2,s3,s4,s5, n4,n5, m0, outp, inp, off
    vmovdqu    (\off)(\inp), %ymm11
    vaesenc    %ymm11, %ymm\s5, %ymm\m0
    vpand      %ymm\s2, %ymm\s3, %ymm10
    vpxor      %ymm11,  %ymm10,  %ymm10
    vaesenc    %ymm\s5, %ymm\s4, %ymm\n5
    vaesenc    %ymm\s4, %ymm\s3, %ymm\n4
    vpxor      %ymm\s1, %ymm\s4, %ymm\s4
    vpxor      %ymm\s5, %ymm\s4, %ymm\s4
    vpxor      %ymm10,  %ymm\s4, %ymm\s4
    vmovdqu    %ymm\s4, (\off)(\outp)
    vpxor      %ymm\s0, %ymm\m0, %ymm\m0
    vaesenc    %ymm\s3, %ymm\s2, %ymm\s3
    vaesenc    %ymm\s2, %ymm\s1, %ymm\s2
    vaesenc    %ymm\s1, %ymm\s0, %ymm\s1
.endm

.macro X2_256_DEC_ROT s0,s1,s2,s3,s4,s5, n4,n5, n0, outp, inp, off
    vpand      %ymm\s2, %ymm\s3, %ymm10
    vpxor      (\off)(\inp), %ymm10, %ymm10
    vpxor      %ymm\s4, %ymm\s5, %ymm9
    vpxor      %ymm9,   %ymm10,  %ymm10
    vpxor      %ymm\s1, %ymm10,  %ymm10
    vaesenc    %ymm\s0, %ymm\s5, %ymm\n0
    vmovdqu    %ymm10,  (\off)(\outp)
    vpxor      %ymm10,  %ymm\n0, %ymm\n0
    vaesenc    %ymm\s5, %ymm\s4, %ymm\n5
    vaesenc    %ymm\s4, %ymm\s3, %ymm\n4
    vaesenc    %ymm\s3, %ymm\s2, %ymm\s3
    vaesenc    %ymm\s2, %ymm\s1, %ymm\s2
    vaesenc    %ymm\s1, %ymm\s0, %ymm\s1
.endm

.macro X2_256_ENC_ONE outp, inp, off
    vmovdqu    (\off)(\inp), %ymm7
    vpand      %ymm2, %ymm3, %ymm8
    vpxor      %ymm1, %ymm4, %ymm9
    vpxor      %ymm5, %ymm8, %ymm8
    vpxor      %ymm8, %ymm9, %ymm9
    vpxor      %ymm7, %ymm9, %ymm9
    vmovdqu    %ymm9, (\off)(\outp)
    X2_256_UPD_REG 7
.endm

.macro X2_256_DEC_ONE outp, inp, off
    vpand      %ymm2, %ymm3, %ymm8
    vpxor      %ymm1, %ymm4, %ymm9
    vpxor      %ymm5, %ymm8, %ymm8
    vpxor      %ymm8, %ymm9, %ymm9
    vpxor      (\off)(\inp), %ymm9, %ymm9
    vmovdqu    %ymm9, (\off)(\outp)
    X2_256_UPD_REG 9
.endm

.macro X2_256_INIT key_reg, nonce_reg
    vbroadcasti128  0(\key_reg), %ymm8
    vbroadcasti128 16(\key_reg), %ymm9
    vbroadcasti128  0(\nonce_reg), %ymm10
    vbroadcasti128 16(\nonce_reg), %ymm11
    vmovdqa    .L_c0(%rip), %ymm3
    vmovdqa    .L_c1(%rip), %ymm2
    vmovdqa    .L_ctx_x2(%rip), %ymm12
    vpxor      %ymm10, %ymm8,  %ymm10
    vpxor      %ymm11, %ymm9,  %ymm11
    vmovdqa    %ymm10, %ymm0
    vmovdqa    %ymm11, %ymm1
    vpxor      %ymm3,  %ymm8,  %ymm4
    vpxor      %ymm2,  %ymm9,  %ymm5
    .rept 4
    .irp m,8,9,10,11
    vpxor      %ymm12, %ymm3, %ymm3
    vpxor      %ymm12, %ymm5, %ymm5
    X2_256_UPD_REG \m
    .endr
    .endr
.endm

.macro X2_256_FIN_AEAD tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    vmovq      \ad_bits, %xmm7
    vpinsrq    $1, \msg_bits, %xmm7, %xmm7
    vinserti128 $1, %xmm7, %ymm7, %ymm7
    vpxor      %ymm3, %ymm7, %ymm7
    .rept 7
    X2_256_UPD_REG 7
    .endr
    vpxor      %ymm0, %ymm1, %ymm8
    vpxor      %ymm2, %ymm8, %ymm8
    vpxor      %ymm3, %ymm4, %ymm9
    vpxor      %ymm5, %ymm9, %ymm9
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxor      %ymm9, %ymm8, %ymm8
    vextracti128 $1, %ymm8, %xmm9
    vpxor      %xmm9, %xmm8, %xmm8
    vmovdqu    %xmm8, (\tag_reg)
    jmp        \lbl_done
\lbl_32:
    vextracti128 $1, %ymm8, %xmm10
    vpxor      %xmm10, %xmm8, %xmm8
    vextracti128 $1, %ymm9, %xmm11
    vpxor      %xmm11, %xmm9, %xmm9
    vmovdqu    %xmm8,  0(\tag_reg)
    vmovdqu    %xmm9, 16(\tag_reg)
\lbl_done:
.endm

.macro X2_256_FIN_MAC tag_reg, taglen_reg, data_bits, lbl_32, lbl_f32, lbl_done
    leaq       0(, \taglen_reg, 8), %rax
    vmovq      \data_bits, %xmm7
    vpinsrq    $1, %rax, %xmm7, %xmm7
    vinserti128 $1, %xmm7, %ymm7, %ymm7
    vpxor      %ymm3, %ymm7, %ymm7
    .rept 7
    X2_256_UPD_REG 7
    .endr
    vpxor      %ymm0, %ymm1, %ymm8
    vpxor      %ymm2, %ymm8, %ymm8
    vpxor      %ymm3, %ymm4, %ymm9
    vpxor      %ymm5, %ymm9, %ymm9
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxor      %ymm9, %ymm8, %ymm8
    vextracti128 $1, %ymm8, %xmm8
    A256_X6_UPD 8
    jmp        \lbl_done\()_fin
\lbl_32:
    vextracti128 $1, %ymm8, %xmm8
    vextracti128 $1, %ymm9, %xmm9
    A256_X6_UPD 8
    A256_X6_UPD 9
\lbl_done\()_fin:
    movl       $2, %r10d
    A256_X6_FIN \tag_reg, \taglen_reg, %r10, %rax, \lbl_f32, \lbl_done
.endm

FUNC_BEGIN(turkey_aegis256x2_init_vaes256)
    ENTER_VEX 0
    X2_256_INIT ARG2, ARG3
    X2_256_STORE ARG1
    WIPE_AND_LEAVE_VEX 0
FUNC_END(turkey_aegis256x2_init_vaes256)

FUNC_BEGIN(turkey_aegis256x2_absorb_vaes256)
    testq      ARG3, ARG3
    jz         .L_256x2a_ret
    ENTER_VEX 0
    X2_256_LOAD ARG1
    cmpq       $4, ARG3
    jb         .L_256x2a_1
.p2align 5
.L_256x2a_4:
    X2_256_ABS_STEP ARG2,  0
    X2_256_ABS_STEP ARG2, 32
    X2_256_ABS_STEP ARG2, 64
    X2_256_ABS_STEP ARG2, 96
    addq       $128, ARG2
    subq       $4, ARG3
    cmpq       $4, ARG3
    jae        .L_256x2a_4
.L_256x2a_1:
    testq      ARG3, ARG3
    jz         .L_256x2a_done
.L_256x2a_1l:
    X2_256_ABS_STEP ARG2, 0
    addq       $32, ARG2
    subq       $1, ARG3
    jnz        .L_256x2a_1l
.L_256x2a_done:
    X2_256_STORE ARG1
    WIPE_AND_LEAVE_VEX 0
.L_256x2a_ret:
    ret
FUNC_END(turkey_aegis256x2_absorb_vaes256)

FUNC_BEGIN(turkey_aegis256x2_enc_vaes256)
    testq      ARG4, ARG4
    jz         .L_256x2e_ret
    ENTER_VEX 0
    X2_256_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_256x2e_1
.p2align 5
.L_256x2e_4:
    X2_256_ENC_ROT 0,1,2,3, 4,5, 6,7, 8, ARG2, ARG3,  0
    X2_256_ENC_ROT 8,1,2,3, 6,7, 4,5, 0, ARG2, ARG3, 32
    X2_256_ENC_ROT 0,1,2,3, 4,5, 6,7, 8, ARG2, ARG3, 64
    X2_256_ENC_ROT 8,1,2,3, 6,7, 4,5, 0, ARG2, ARG3, 96
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256x2e_4
.L_256x2e_1:
    testq      ARG4, ARG4
    jz         .L_256x2e_done
.L_256x2e_1l:
    X2_256_ENC_ONE ARG2, ARG3, 0
    addq       $32, ARG2
    addq       $32, ARG3
    subq       $1, ARG4
    jnz        .L_256x2e_1l
.L_256x2e_done:
    X2_256_STORE ARG1
    WIPE_AND_LEAVE_VEX 0
.L_256x2e_ret:
    ret
FUNC_END(turkey_aegis256x2_enc_vaes256)

FUNC_BEGIN(turkey_aegis256x2_dec_vaes256)
    testq      ARG4, ARG4
    jz         .L_256x2d_ret
    ENTER_VEX 0
    X2_256_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_256x2d_1
.p2align 5
.L_256x2d_4:
    X2_256_DEC_ROT 0,1,2,3, 4,5, 6,7, 8, ARG2, ARG3,  0
    X2_256_DEC_ROT 8,1,2,3, 6,7, 4,5, 0, ARG2, ARG3, 32
    X2_256_DEC_ROT 0,1,2,3, 4,5, 6,7, 8, ARG2, ARG3, 64
    X2_256_DEC_ROT 8,1,2,3, 6,7, 4,5, 0, ARG2, ARG3, 96
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256x2d_4
.L_256x2d_1:
    testq      ARG4, ARG4
    jz         .L_256x2d_done
.L_256x2d_1l:
    X2_256_DEC_ONE ARG2, ARG3, 0
    addq       $32, ARG2
    addq       $32, ARG3
    subq       $1, ARG4
    jnz        .L_256x2d_1l
.L_256x2d_done:
    X2_256_STORE ARG1
    WIPE_AND_LEAVE_VEX 0
.L_256x2d_ret:
    ret
FUNC_END(turkey_aegis256x2_dec_vaes256)

FUNC_BEGIN(turkey_aegis256x2_dec_partial_vaes256)
    pushq      %r14
    ENTER_VEX 32
    X2_256_LOAD ARG1
    vpxor      %xmm7, %xmm7, %xmm7
    vmovdqu    %ymm7, 0(%rsp)
    movq       %rsp, %r10
    movq       ARG3, %r11
    COPY_BYTES_31 %r10, %r11, ARG4, .L_256x2dp_in
    vpand      %ymm2, %ymm3, %ymm8
    vpxor      %ymm1, %ymm4, %ymm9
    vpxor      %ymm5, %ymm8, %ymm8
    vpxor      %ymm8, %ymm9, %ymm9
    vpxor      0(%rsp), %ymm9, %ymm9
    leaq       (.L_mask + 64)(%rip), %rax
    subq       ARG4, %rax
    vpand      0(%rax), %ymm9, %ymm9
    vmovdqu    %ymm9, 0(%rsp)
    movq       ARG2, %r10
    movq       %rsp, %r11
    COPY_BYTES_31 %r10, %r11, ARG4, .L_256x2dp_out
    X2_256_UPD_REG 9
    X2_256_STORE ARG1
    /* Wipe stack pad and leave (restore r14 after ENTER_VEX unwind). */
    vpxor      %xmm0, %xmm0, %xmm0
    vmovdqu    %ymm0, 0(%rsp)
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
    vzeroupper
    ret
FUNC_END(turkey_aegis256x2_dec_partial_vaes256)

FUNC_BEGIN(turkey_aegis256x2_finalize_vaes256)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    ENTER_VEX 0
    X2_256_LOAD ARG1
    X2_256_FIN_AEAD ARG2, ARG3, ARG4, %r10, .L_256x2f_32, .L_256x2f_d
    X2_256_STORE ARG1
    WIPE_AND_LEAVE_VEX 0
FUNC_END(turkey_aegis256x2_finalize_vaes256)

FUNC_BEGIN(turkey_aegis256x2_finalize_mac_vaes256)
    ENTER_VEX 0
    X2_256_LOAD ARG1
    X2_256_FIN_MAC ARG2, ARG3, ARG4, .L_256x2fm_32, .L_256x2fm_f32, .L_256x2fm_d
    WIPE_AND_LEAVE_VEX 0
FUNC_END(turkey_aegis256x2_finalize_mac_vaes256)

FUNC_BEGIN(turkey_aegis256x2_seal_oneshot_vaes256)
    ONESHOT_ENTER_VEX 32
    X2_256_INIT %rcx, %r8

    movq       %r12, %r10
    shrq       $5, %r10
    jz         .L_256x2s_ar
.p2align 5
.L_256x2s_al:
    X2_256_ABS_STEP %r9, 0
    addq       $32, %r9
    subq       $1, %r10
    jnz        .L_256x2s_al
.L_256x2s_ar:
    movq       %r12, %r10
    andq       $31, %r10
    jz         .L_256x2s_pt
    vpxor      %xmm7, %xmm7, %xmm7
    vmovdqu    %ymm7, 0(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_31 %rbx, %r9, %r10, .L_256x2s_ac
    X2_256_ABS_STEP %rsp, 0

.L_256x2s_pt:
    movq       %r13, %r10
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_256x2s_p1
.p2align 5
.L_256x2s_p4:
    X2_256_ENC_ROT 0,1,2,3, 4,5, 6,7, 8, %rdi, %rdx,  0
    X2_256_ENC_ROT 8,1,2,3, 6,7, 4,5, 0, %rdi, %rdx, 32
    X2_256_ENC_ROT 0,1,2,3, 4,5, 6,7, 8, %rdi, %rdx, 64
    X2_256_ENC_ROT 8,1,2,3, 6,7, 4,5, 0, %rdi, %rdx, 96
    addq       $128, %rdi
    addq       $128, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x2s_p4
.L_256x2s_p1:
    testq      %r10, %r10
    jz         .L_256x2s_pr
.L_256x2s_p1l:
    X2_256_ENC_ONE %rdi, %rdx, 0
    addq       $32, %rdi
    addq       $32, %rdx
    subq       $1, %r10
    jnz        .L_256x2s_p1l
.L_256x2s_pr:
    movq       %r13, %r10
    andq       $31, %r10
    jz         .L_256x2s_fin
    vpxor      %xmm7, %xmm7, %xmm7
    vmovdqu    %ymm7, 0(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_31 %rbx, %rdx, %r10, .L_256x2s_pi
    X2_256_ENC_ONE %rsp, %rsp, 0
    movq       %rsp, %rbx
    COPY_BYTES_31 %rdi, %rbx, %r10, .L_256x2s_po

.L_256x2s_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X2_256_FIN_AEAD %rsi, %r11, %r12, %r13, .L_256x2s_f32, .L_256x2s_fd
    ONESHOT_LEAVE_VEX 32
FUNC_END(turkey_aegis256x2_seal_oneshot_vaes256)

FUNC_BEGIN(turkey_aegis256x2_open_oneshot_vaes256)
    ONESHOT_ENTER_VEX 32
    X2_256_INIT %rcx, %r8

    movq       %r12, %r10
    shrq       $5, %r10
    jz         .L_256x2o_ar
.p2align 5
.L_256x2o_al:
    X2_256_ABS_STEP %r9, 0
    addq       $32, %r9
    subq       $1, %r10
    jnz        .L_256x2o_al
.L_256x2o_ar:
    movq       %r12, %r10
    andq       $31, %r10
    jz         .L_256x2o_ct
    vpxor      %xmm7, %xmm7, %xmm7
    vmovdqu    %ymm7, 0(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_31 %rbx, %r9, %r10, .L_256x2o_ac
    X2_256_ABS_STEP %rsp, 0

.L_256x2o_ct:
    movq       %r13, %r10
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_256x2o_p1
.p2align 5
.L_256x2o_p4:
    X2_256_DEC_ROT 0,1,2,3, 4,5, 6,7, 8, %rdi, %rdx,  0
    X2_256_DEC_ROT 8,1,2,3, 6,7, 4,5, 0, %rdi, %rdx, 32
    X2_256_DEC_ROT 0,1,2,3, 4,5, 6,7, 8, %rdi, %rdx, 64
    X2_256_DEC_ROT 8,1,2,3, 6,7, 4,5, 0, %rdi, %rdx, 96
    addq       $128, %rdi
    addq       $128, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x2o_p4
.L_256x2o_p1:
    testq      %r10, %r10
    jz         .L_256x2o_pr
.L_256x2o_p1l:
    X2_256_DEC_ONE %rdi, %rdx, 0
    addq       $32, %rdi
    addq       $32, %rdx
    subq       $1, %r10
    jnz        .L_256x2o_p1l
.L_256x2o_pr:
    movq       %r13, %r10
    andq       $31, %r10
    jz         .L_256x2o_fin
    vpxor      %xmm7, %xmm7, %xmm7
    vmovdqu    %ymm7, 0(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_31 %rbx, %rdx, %r10, .L_256x2o_ci
    vpand      %ymm2, %ymm3, %ymm8
    vpxor      %ymm1, %ymm4, %ymm9
    vpxor      %ymm5, %ymm8, %ymm8
    vpxor      %ymm8, %ymm9, %ymm9
    vpxor      0(%rsp), %ymm9, %ymm9
    leaq       (.L_mask + 64)(%rip), %rax
    subq       %r10, %rax
    vpand      0(%rax), %ymm9, %ymm9
    vmovdqu    %ymm9, 0(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_31 %rdi, %rbx, %r10, .L_256x2o_co
    X2_256_UPD_REG 9

.L_256x2o_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X2_256_FIN_AEAD %rsi, %r11, %r12, %r13, .L_256x2o_f32, .L_256x2o_fd
    ONESHOT_LEAVE_VEX 32
FUNC_END(turkey_aegis256x2_open_oneshot_vaes256)

FUNC_BEGIN(turkey_aegis256x2_mac_oneshot_vaes256)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    pushq      %r14
    ENTER_VEX 32
    movq       %r10, %r11
    X2_256_LOAD ARG1
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_256x2m_1
.p2align 5
.L_256x2m_4:
    X2_256_ABS_STEP ARG4,  0
    X2_256_ABS_STEP ARG4, 32
    X2_256_ABS_STEP ARG4, 64
    X2_256_ABS_STEP ARG4, 96
    addq       $128, ARG4
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x2m_4
.L_256x2m_1:
    testq      %r10, %r10
    jz         .L_256x2m_rem
.L_256x2m_1l:
    X2_256_ABS_STEP ARG4, 0
    addq       $32, ARG4
    subq       $1, %r10
    jnz        .L_256x2m_1l
.L_256x2m_rem:
    movq       %r11, %r10
    andq       $31, %r10
    jz         .L_256x2m_fin
    vpxor      %xmm7, %xmm7, %xmm7
    vmovdqu    %ymm7, 0(%rsp)
    movq       %rsp, %rax
    /* ARG1 is no longer needed: reuse it as the copy destination. */
    movq       %rsp, ARG1
    COPY_BYTES_31 ARG1, ARG4, %r10, .L_256x2m_cp
    X2_256_ABS_STEP %rsp, 0
.L_256x2m_fin:
    shlq       $3, %r11
    X2_256_FIN_MAC ARG2, ARG3, %r11, .L_256x2m_32, .L_256x2m_f32, .L_256x2m_d
    vpxor      %xmm0, %xmm0, %xmm0
    vmovdqu    %ymm0, 0(%rsp)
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
    vzeroupper
    ret
FUNC_END(turkey_aegis256x2_mac_oneshot_vaes256)

/*
 * AEGIS-256X4 (12 YMM, two interleaved pairs)
 * pairA = ymm0..5 (+0), pairB = ymm6..11 (+32), scratch = ymm12..15
 */
.macro X4_256_LOAD base
    vmovdqu      0(\base), %ymm0
    vmovdqu     32(\base), %ymm6
    vmovdqu     64(\base), %ymm1
    vmovdqu     96(\base), %ymm7
    vmovdqu    128(\base), %ymm2
    vmovdqu    160(\base), %ymm8
    vmovdqu    192(\base), %ymm3
    vmovdqu    224(\base), %ymm9
    vmovdqu    256(\base), %ymm4
    vmovdqu    288(\base), %ymm10
    vmovdqu    320(\base), %ymm5
    vmovdqu    352(\base), %ymm11
.endm

.macro X4_256_STORE base
    vmovdqu    %ymm0,    0(\base)
    vmovdqu    %ymm6,   32(\base)
    vmovdqu    %ymm1,   64(\base)
    vmovdqu    %ymm7,   96(\base)
    vmovdqu    %ymm2,  128(\base)
    vmovdqu    %ymm8,  160(\base)
    vmovdqu    %ymm3,  192(\base)
    vmovdqu    %ymm9,  224(\base)
    vmovdqu    %ymm4,  256(\base)
    vmovdqu    %ymm10, 288(\base)
    vmovdqu    %ymm5,  320(\base)
    vmovdqu    %ymm11, 352(\base)
.endm

.macro X4_256_UPD_REGS ma, mb
    vaesenc    %ymm\ma, %ymm5,  %ymm14
    vaesenc    %ymm\mb, %ymm11, %ymm15
    vaesenc    %ymm5,  %ymm4,  %ymm5
    vaesenc    %ymm11, %ymm10, %ymm11
    vaesenc    %ymm4,  %ymm3,  %ymm4
    vaesenc    %ymm10, %ymm9,  %ymm10
    vaesenc    %ymm3,  %ymm2,  %ymm3
    vaesenc    %ymm9,  %ymm8,  %ymm9
    vaesenc    %ymm2,  %ymm1,  %ymm2
    vaesenc    %ymm8,  %ymm7,  %ymm8
    vaesenc    %ymm1,  %ymm0,  %ymm1
    vaesenc    %ymm7,  %ymm6,  %ymm7
    vpxor      %ymm14, %ymm0,  %ymm0
    vpxor      %ymm15, %ymm6,  %ymm6
.endm

.macro X4_256_ABS_STEP src_reg, off
    vmovdqu    (\off+ 0)(\src_reg), %ymm14
    vmovdqu    (\off+32)(\src_reg), %ymm15
    vaesenc    %ymm14, %ymm5,  %ymm14
    vaesenc    %ymm15, %ymm11, %ymm15
    vaesenc    %ymm5,  %ymm4,  %ymm5
    vaesenc    %ymm11, %ymm10, %ymm11
    vaesenc    %ymm4,  %ymm3,  %ymm4
    vaesenc    %ymm10, %ymm9,  %ymm10
    vaesenc    %ymm3,  %ymm2,  %ymm3
    vaesenc    %ymm9,  %ymm8,  %ymm9
    vaesenc    %ymm2,  %ymm1,  %ymm2
    vaesenc    %ymm8,  %ymm7,  %ymm8
    vaesenc    %ymm1,  %ymm0,  %ymm1
    vaesenc    %ymm7,  %ymm6,  %ymm7
    vpxor      %ymm14, %ymm0,  %ymm0
    vpxor      %ymm15, %ymm6,  %ymm6
.endm

/* One encrypt/decrypt step on both pairs. */
.macro X4_256_ENC_STEP outp, inp, off
    vmovdqu    (\off+ 0)(\inp), %ymm12
    vpand      %ymm2,  %ymm3,  %ymm13
    vpxor      %ymm4,  %ymm5,  %ymm14
    vpxor      %ymm13, %ymm14, %ymm13
    vpxor      %ymm12, %ymm1,  %ymm14
    vpxor      %ymm14, %ymm13, %ymm13
    vmovdqu    %ymm13, (\off+ 0)(\outp)
    vaesenc    %ymm12, %ymm5,  %ymm12
    vaesenc    %ymm5,  %ymm4,  %ymm5
    vaesenc    %ymm4,  %ymm3,  %ymm4
    vaesenc    %ymm3,  %ymm2,  %ymm3
    vaesenc    %ymm2,  %ymm1,  %ymm2
    vaesenc    %ymm1,  %ymm0,  %ymm1
    vpxor      %ymm12, %ymm0,  %ymm0

    vmovdqu    (\off+32)(\inp), %ymm12
    vpand      %ymm8,  %ymm9,  %ymm13
    vpxor      %ymm10, %ymm11, %ymm14
    vpxor      %ymm13, %ymm14, %ymm13
    vpxor      %ymm12, %ymm7,  %ymm14
    vpxor      %ymm14, %ymm13, %ymm13
    vmovdqu    %ymm13, (\off+32)(\outp)
    vaesenc    %ymm12, %ymm11, %ymm12
    vaesenc    %ymm11, %ymm10, %ymm11
    vaesenc    %ymm10, %ymm9,  %ymm10
    vaesenc    %ymm9,  %ymm8,  %ymm9
    vaesenc    %ymm8,  %ymm7,  %ymm8
    vaesenc    %ymm7,  %ymm6,  %ymm7
    vpxor      %ymm12, %ymm6,  %ymm6
.endm

.macro X4_256_DEC_STEP outp, inp, off
    vpand      %ymm2,  %ymm3,  %ymm14
    vpand      %ymm8,  %ymm9,  %ymm15
    vpxor      (\off+ 0)(\inp), %ymm14, %ymm14
    vpxor      (\off+32)(\inp), %ymm15, %ymm15
    vpxor      %ymm4,  %ymm5,  %ymm12
    vpxor      %ymm10, %ymm11, %ymm13
    vpxor      %ymm12, %ymm14, %ymm14
    vpxor      %ymm13, %ymm15, %ymm15
    vpxor      %ymm1,  %ymm14, %ymm14
    vpxor      %ymm7,  %ymm15, %ymm15
    vaesenc    %ymm0,  %ymm5,  %ymm12
    vaesenc    %ymm6,  %ymm11, %ymm13
    vmovdqu    %ymm14, (\off+ 0)(\outp)
    vmovdqu    %ymm15, (\off+32)(\outp)
    vaesenc    %ymm5,  %ymm4,  %ymm5
    vaesenc    %ymm11, %ymm10, %ymm11
    vaesenc    %ymm4,  %ymm3,  %ymm4
    vaesenc    %ymm10, %ymm9,  %ymm10
    vaesenc    %ymm3,  %ymm2,  %ymm3
    vaesenc    %ymm9,  %ymm8,  %ymm9
    vaesenc    %ymm2,  %ymm1,  %ymm2
    vaesenc    %ymm8,  %ymm7,  %ymm8
    vaesenc    %ymm1,  %ymm0,  %ymm1
    vaesenc    %ymm7,  %ymm6,  %ymm7
    vpxor      %ymm14, %ymm12, %ymm0
    vpxor      %ymm15, %ymm13, %ymm6
.endm

/* Init of both pairs in 12 YMM (k0/k1 broadcast from memory, k0n0/k1n1 in ymm12..13). */
.macro X4_256_INIT key_reg, nonce_reg
    vbroadcasti128  0(\key_reg), %ymm14
    vbroadcasti128 16(\key_reg), %ymm15
    vbroadcasti128  0(\nonce_reg), %ymm12
    vbroadcasti128 16(\nonce_reg), %ymm13
    vmovdqa    .L_c0(%rip), %ymm3
    vmovdqa    .L_c1(%rip), %ymm2
    vpxor      %ymm14, %ymm12, %ymm12
    vpxor      %ymm15, %ymm13, %ymm13
    vmovdqa    %ymm12, %ymm0
    vmovdqa    %ymm13, %ymm1
    vpxor      %ymm3,  %ymm14, %ymm4
    vpxor      %ymm2,  %ymm15, %ymm5
    vmovdqa    %ymm0,  %ymm6
    vmovdqa    %ymm1,  %ymm7
    vmovdqa    %ymm2,  %ymm8
    vmovdqa    %ymm3,  %ymm9
    vmovdqa    %ymm4,  %ymm10
    vmovdqa    %ymm5,  %ymm11
    .rept 4
    vbroadcasti128 0(\key_reg), %ymm14
    vpxor      .L_ctx_x4a(%rip), %ymm3,  %ymm3
    vpxor      .L_ctx_x4a(%rip), %ymm5,  %ymm5
    vpxor      .L_ctx_x4b(%rip), %ymm9,  %ymm9
    vpxor      .L_ctx_x4b(%rip), %ymm11, %ymm11
    vaesenc    %ymm14, %ymm5,  %ymm15
    vaesenc    %ymm14, %ymm11, %ymm14
    vaesenc    %ymm5,  %ymm4,  %ymm5
    vaesenc    %ymm11, %ymm10, %ymm11
    vaesenc    %ymm4,  %ymm3,  %ymm4
    vaesenc    %ymm10, %ymm9,  %ymm10
    vaesenc    %ymm3,  %ymm2,  %ymm3
    vaesenc    %ymm9,  %ymm8,  %ymm9
    vaesenc    %ymm2,  %ymm1,  %ymm2
    vaesenc    %ymm8,  %ymm7,  %ymm8
    vaesenc    %ymm1,  %ymm0,  %ymm1
    vaesenc    %ymm7,  %ymm6,  %ymm7
    vpxor      %ymm15, %ymm0,  %ymm0
    vpxor      %ymm14, %ymm6,  %ymm6

    vbroadcasti128 16(\key_reg), %ymm14
    vpxor      .L_ctx_x4a(%rip), %ymm3,  %ymm3
    vpxor      .L_ctx_x4a(%rip), %ymm5,  %ymm5
    vpxor      .L_ctx_x4b(%rip), %ymm9,  %ymm9
    vpxor      .L_ctx_x4b(%rip), %ymm11, %ymm11
    vaesenc    %ymm14, %ymm5,  %ymm15
    vaesenc    %ymm14, %ymm11, %ymm14
    vaesenc    %ymm5,  %ymm4,  %ymm5
    vaesenc    %ymm11, %ymm10, %ymm11
    vaesenc    %ymm4,  %ymm3,  %ymm4
    vaesenc    %ymm10, %ymm9,  %ymm10
    vaesenc    %ymm3,  %ymm2,  %ymm3
    vaesenc    %ymm9,  %ymm8,  %ymm9
    vaesenc    %ymm2,  %ymm1,  %ymm2
    vaesenc    %ymm8,  %ymm7,  %ymm8
    vaesenc    %ymm1,  %ymm0,  %ymm1
    vaesenc    %ymm7,  %ymm6,  %ymm7
    vpxor      %ymm15, %ymm0,  %ymm0
    vpxor      %ymm14, %ymm6,  %ymm6

    vpxor      .L_ctx_x4a(%rip), %ymm3,  %ymm3
    vpxor      .L_ctx_x4a(%rip), %ymm5,  %ymm5
    vpxor      .L_ctx_x4b(%rip), %ymm9,  %ymm9
    vpxor      .L_ctx_x4b(%rip), %ymm11, %ymm11
    X4_256_UPD_REGS 12, 12

    vpxor      .L_ctx_x4a(%rip), %ymm3,  %ymm3
    vpxor      .L_ctx_x4a(%rip), %ymm5,  %ymm5
    vpxor      .L_ctx_x4b(%rip), %ymm9,  %ymm9
    vpxor      .L_ctx_x4b(%rip), %ymm11, %ymm11
    X4_256_UPD_REGS 13, 13
    .endr
.endm

.macro X4_256_FIN7 ad_bits, msg_bits
    vmovq      \ad_bits, %xmm14
    vpinsrq    $1, \msg_bits, %xmm14, %xmm14
    vinserti128 $1, %xmm14, %ymm14, %ymm14
    vpxor      %ymm3, %ymm14, %ymm12
    vpxor      %ymm9, %ymm14, %ymm13
    .rept 7
    X4_256_UPD_REGS 12, 13
    .endr
.endm

.macro X4_256_FIN_AEAD tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    X4_256_FIN7 \ad_bits, \msg_bits
    vpxor      %ymm0,  %ymm1,  %ymm12
    vpxor      %ymm2,  %ymm12, %ymm12
    vpxor      %ymm3,  %ymm4,  %ymm13
    vpxor      %ymm5,  %ymm13, %ymm13
    vpxor      %ymm6,  %ymm7,  %ymm14
    vpxor      %ymm8,  %ymm14, %ymm14
    vpxor      %ymm9,  %ymm10, %ymm15
    vpxor      %ymm11, %ymm15, %ymm15
    vpxor      %ymm14, %ymm12, %ymm12
    vpxor      %ymm15, %ymm13, %ymm13
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxor      %ymm13, %ymm12, %ymm12
    vextracti128 $1, %ymm12, %xmm14
    vpxor      %xmm14, %xmm12, %xmm12
    vmovdqu    %xmm12, (\tag_reg)
    jmp        \lbl_done
\lbl_32:
    vextracti128 $1, %ymm12, %xmm14
    vpxor      %xmm14, %xmm12, %xmm12
    vextracti128 $1, %ymm13, %xmm15
    vpxor      %xmm15, %xmm13, %xmm13
    vmovdqu    %xmm12,  0(\tag_reg)
    vmovdqu    %xmm13, 16(\tag_reg)
\lbl_done:
.endm

/* 256X4 MAC finalize in registers; lane 0 is xmm0..5. */
.macro X4_256_FIN_MAC tag_reg, taglen_reg, data_bits, lbl_32, lbl_f32, lbl_done
    leaq       0(, \taglen_reg, 8), %rax
    X4_256_FIN7 \data_bits, %rax
    vpxor      %ymm0,  %ymm1,  %ymm12
    vpxor      %ymm2,  %ymm12, %ymm12
    vpxor      %ymm3,  %ymm4,  %ymm13
    vpxor      %ymm5,  %ymm13, %ymm13
    vpxor      %ymm6,  %ymm7,  %ymm14
    vpxor      %ymm8,  %ymm14, %ymm14
    vpxor      %ymm9,  %ymm10, %ymm15
    vpxor      %ymm11, %ymm15, %ymm15
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    /* 16B: absorb t[1], t[2], t[3] into st0 (xmm0..5) */
    vpxor      %ymm13, %ymm12, %ymm6
    vpxor      %ymm15, %ymm14, %ymm7
    vextracti128 $1, %ymm6, %xmm8
    vextracti128 $1, %ymm7, %xmm9
    A256_X6_UPD 8
    A256_X6_UPD 7
    A256_X6_UPD 9
    jmp        \lbl_done\()_fin
\lbl_32:
    /* 32B: absorb x0[1], x1[1], x0[2], x1[2], x0[3], x1[3] into st0 (xmm0..5) */
    vextracti128 $1, %ymm12, %xmm6
    vextracti128 $1, %ymm13, %xmm7
    vmovdqa    %xmm14, %xmm8
    vmovdqa    %xmm15, %xmm9
    vextracti128 $1, %ymm14, %xmm10
    vextracti128 $1, %ymm15, %xmm11
    A256_X6_UPD 6
    A256_X6_UPD 7
    A256_X6_UPD 8
    A256_X6_UPD 9
    A256_X6_UPD 10
    A256_X6_UPD 11
\lbl_done\()_fin:
    movl       $4, %r10d
    A256_X6_FIN \tag_reg, \taglen_reg, %r10, %rax, \lbl_f32, \lbl_done
.endm

FUNC_BEGIN(turkey_aegis256x4_init_vaes256)
    ENTER_VEX 0
    X4_256_INIT ARG2, ARG3
    X4_256_STORE ARG1
    WIPE_AND_LEAVE_VEX 0
FUNC_END(turkey_aegis256x4_init_vaes256)

FUNC_BEGIN(turkey_aegis256x4_absorb_vaes256)
    testq      ARG3, ARG3
    jz         .L_256x4a_ret
    ENTER_VEX 0
    X4_256_LOAD ARG1
    cmpq       $4, ARG3
    jb         .L_256x4a_1
.p2align 5
.L_256x4a_4:
    X4_256_ABS_STEP ARG2,   0
    X4_256_ABS_STEP ARG2,  64
    X4_256_ABS_STEP ARG2, 128
    X4_256_ABS_STEP ARG2, 192
    addq       $256, ARG2
    subq       $4, ARG3
    cmpq       $4, ARG3
    jae        .L_256x4a_4
.L_256x4a_1:
    testq      ARG3, ARG3
    jz         .L_256x4a_done
.L_256x4a_1l:
    X4_256_ABS_STEP ARG2, 0
    addq       $64, ARG2
    subq       $1, ARG3
    jnz        .L_256x4a_1l
.L_256x4a_done:
    X4_256_STORE ARG1
    WIPE_AND_LEAVE_VEX 0
.L_256x4a_ret:
    ret
FUNC_END(turkey_aegis256x4_absorb_vaes256)

FUNC_BEGIN(turkey_aegis256x4_enc_vaes256)
    testq      ARG4, ARG4
    jz         .L_256x4e_ret
    ENTER_VEX 0
    X4_256_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_256x4e_1
.p2align 5
.L_256x4e_4:
    X4_256_ENC_STEP ARG2, ARG3,   0
    X4_256_ENC_STEP ARG2, ARG3,  64
    X4_256_ENC_STEP ARG2, ARG3, 128
    X4_256_ENC_STEP ARG2, ARG3, 192
    addq       $256, ARG2
    addq       $256, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256x4e_4
.L_256x4e_1:
    testq      ARG4, ARG4
    jz         .L_256x4e_done
.L_256x4e_1l:
    X4_256_ENC_STEP ARG2, ARG3, 0
    addq       $64, ARG2
    addq       $64, ARG3
    subq       $1, ARG4
    jnz        .L_256x4e_1l
.L_256x4e_done:
    X4_256_STORE ARG1
    WIPE_AND_LEAVE_VEX 0
.L_256x4e_ret:
    ret
FUNC_END(turkey_aegis256x4_enc_vaes256)

FUNC_BEGIN(turkey_aegis256x4_dec_vaes256)
    testq      ARG4, ARG4
    jz         .L_256x4d_ret
    ENTER_VEX 0
    X4_256_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_256x4d_1
.p2align 5
.L_256x4d_4:
    X4_256_DEC_STEP ARG2, ARG3,   0
    X4_256_DEC_STEP ARG2, ARG3,  64
    X4_256_DEC_STEP ARG2, ARG3, 128
    X4_256_DEC_STEP ARG2, ARG3, 192
    addq       $256, ARG2
    addq       $256, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256x4d_4
.L_256x4d_1:
    testq      ARG4, ARG4
    jz         .L_256x4d_done
.L_256x4d_1l:
    X4_256_DEC_STEP ARG2, ARG3, 0
    addq       $64, ARG2
    addq       $64, ARG3
    subq       $1, ARG4
    jnz        .L_256x4d_1l
.L_256x4d_done:
    X4_256_STORE ARG1
    WIPE_AND_LEAVE_VEX 0
.L_256x4d_ret:
    ret
FUNC_END(turkey_aegis256x4_dec_vaes256)

FUNC_BEGIN(turkey_aegis256x4_dec_partial_vaes256)
    pushq      %r14
    ENTER_VEX 64
    X4_256_LOAD ARG1
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %ymm12,  0(%rsp)
    vmovdqu    %ymm12, 32(%rsp)
    movq       %rsp, %r10
    movq       ARG3, %r11
    COPY_BYTES_63 %r10, %r11, ARG4, .L_256x4dp_in
    vpand      %ymm2,  %ymm3,  %ymm12
    vpand      %ymm8,  %ymm9,  %ymm13
    vpxor      %ymm1,  %ymm12, %ymm12
    vpxor      %ymm7,  %ymm13, %ymm13
    vpxor      %ymm4,  %ymm12, %ymm12
    vpxor      %ymm10, %ymm13, %ymm13
    vpxor      %ymm5,  %ymm12, %ymm12
    vpxor      %ymm11, %ymm13, %ymm13
    vpxor       0(%rsp), %ymm12, %ymm12
    vpxor      32(%rsp), %ymm13, %ymm13
    leaq       (.L_mask + 64)(%rip), %rax
    subq       ARG4, %rax
    vpand       0(%rax), %ymm12, %ymm12
    vpand      32(%rax), %ymm13, %ymm13
    vmovdqu    %ymm12,  0(%rsp)
    vmovdqu    %ymm13, 32(%rsp)
    movq       ARG2, %r10
    movq       %rsp, %r11
    COPY_BYTES_63 %r10, %r11, ARG4, .L_256x4dp_out
    X4_256_UPD_REGS 12, 13
    X4_256_STORE ARG1
    vpxor      %xmm0, %xmm0, %xmm0
    vmovdqu    %ymm0,  0(%rsp)
    vmovdqu    %ymm0, 32(%rsp)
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
FUNC_END(turkey_aegis256x4_dec_partial_vaes256)

FUNC_BEGIN(turkey_aegis256x4_finalize_vaes256)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    ENTER_VEX 0
    X4_256_LOAD ARG1
    X4_256_FIN_AEAD ARG2, ARG3, ARG4, %r10, .L_256x4f_32, .L_256x4f_d
    X4_256_STORE ARG1
    WIPE_AND_LEAVE_VEX 0
FUNC_END(turkey_aegis256x4_finalize_vaes256)

FUNC_BEGIN(turkey_aegis256x4_finalize_mac_vaes256)
    ENTER_VEX 0
    X4_256_LOAD ARG1
    X4_256_FIN_MAC ARG2, ARG3, ARG4, .L_256x4fm_32, .L_256x4fm_f32, .L_256x4fm_d
    WIPE_AND_LEAVE_VEX 0
FUNC_END(turkey_aegis256x4_finalize_mac_vaes256)

FUNC_BEGIN(turkey_aegis256x4_seal_oneshot_vaes256)
    ONESHOT_ENTER_VEX 64
    X4_256_INIT %rcx, %r8

    movq       %r12, %r10
    shrq       $6, %r10
    jz         .L_256x4s_ar
.p2align 5
.L_256x4s_al:
    X4_256_ABS_STEP %r9, 0
    addq       $64, %r9
    subq       $1, %r10
    jnz        .L_256x4s_al
.L_256x4s_ar:
    movq       %r12, %r10
    andq       $63, %r10
    jz         .L_256x4s_pt
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %ymm12,  0(%rsp)
    vmovdqu    %ymm12, 32(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_63 %rbx, %r9, %r10, .L_256x4s_ac
    X4_256_ABS_STEP %rsp, 0

.L_256x4s_pt:
    movq       %r13, %r10
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_256x4s_p1
.p2align 5
.L_256x4s_p4:
    X4_256_ENC_STEP %rdi, %rdx,   0
    X4_256_ENC_STEP %rdi, %rdx,  64
    X4_256_ENC_STEP %rdi, %rdx, 128
    X4_256_ENC_STEP %rdi, %rdx, 192
    addq       $256, %rdi
    addq       $256, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x4s_p4
.L_256x4s_p1:
    testq      %r10, %r10
    jz         .L_256x4s_pr
.L_256x4s_p1l:
    X4_256_ENC_STEP %rdi, %rdx, 0
    addq       $64, %rdi
    addq       $64, %rdx
    subq       $1, %r10
    jnz        .L_256x4s_p1l
.L_256x4s_pr:
    movq       %r13, %r10
    andq       $63, %r10
    jz         .L_256x4s_fin
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %ymm12,  0(%rsp)
    vmovdqu    %ymm12, 32(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_63 %rbx, %rdx, %r10, .L_256x4s_pi
    X4_256_ENC_STEP %rsp, %rsp, 0
    movq       %rsp, %rbx
    COPY_BYTES_63 %rdi, %rbx, %r10, .L_256x4s_po

.L_256x4s_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X4_256_FIN_AEAD %rsi, %r11, %r12, %r13, .L_256x4s_f32, .L_256x4s_fd
    ONESHOT_LEAVE_VEX 64
FUNC_END(turkey_aegis256x4_seal_oneshot_vaes256)

FUNC_BEGIN(turkey_aegis256x4_open_oneshot_vaes256)
    ONESHOT_ENTER_VEX 64
    X4_256_INIT %rcx, %r8

    movq       %r12, %r10
    shrq       $6, %r10
    jz         .L_256x4o_ar
.p2align 5
.L_256x4o_al:
    X4_256_ABS_STEP %r9, 0
    addq       $64, %r9
    subq       $1, %r10
    jnz        .L_256x4o_al
.L_256x4o_ar:
    movq       %r12, %r10
    andq       $63, %r10
    jz         .L_256x4o_ct
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %ymm12,  0(%rsp)
    vmovdqu    %ymm12, 32(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_63 %rbx, %r9, %r10, .L_256x4o_ac
    X4_256_ABS_STEP %rsp, 0

.L_256x4o_ct:
    movq       %r13, %r10
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_256x4o_p1
.p2align 5
.L_256x4o_p4:
    X4_256_DEC_STEP %rdi, %rdx,   0
    X4_256_DEC_STEP %rdi, %rdx,  64
    X4_256_DEC_STEP %rdi, %rdx, 128
    X4_256_DEC_STEP %rdi, %rdx, 192
    addq       $256, %rdi
    addq       $256, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x4o_p4
.L_256x4o_p1:
    testq      %r10, %r10
    jz         .L_256x4o_pr
.L_256x4o_p1l:
    X4_256_DEC_STEP %rdi, %rdx, 0
    addq       $64, %rdi
    addq       $64, %rdx
    subq       $1, %r10
    jnz        .L_256x4o_p1l
.L_256x4o_pr:
    movq       %r13, %r10
    andq       $63, %r10
    jz         .L_256x4o_fin
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %ymm12,  0(%rsp)
    vmovdqu    %ymm12, 32(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_63 %rbx, %rdx, %r10, .L_256x4o_ci
    vpand      %ymm2,  %ymm3,  %ymm12
    vpand      %ymm8,  %ymm9,  %ymm13
    vpxor      %ymm1,  %ymm12, %ymm12
    vpxor      %ymm7,  %ymm13, %ymm13
    vpxor      %ymm4,  %ymm12, %ymm12
    vpxor      %ymm10, %ymm13, %ymm13
    vpxor      %ymm5,  %ymm12, %ymm12
    vpxor      %ymm11, %ymm13, %ymm13
    vpxor       0(%rsp), %ymm12, %ymm12
    vpxor      32(%rsp), %ymm13, %ymm13
    leaq       (.L_mask + 64)(%rip), %rax
    subq       %r10, %rax
    vpand       0(%rax), %ymm12, %ymm12
    vpand      32(%rax), %ymm13, %ymm13
    vmovdqu    %ymm12,  0(%rsp)
    vmovdqu    %ymm13, 32(%rsp)
    movq       %rsp, %rbx
    COPY_BYTES_63 %rdi, %rbx, %r10, .L_256x4o_co
    X4_256_UPD_REGS 12, 13

.L_256x4o_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X4_256_FIN_AEAD %rsi, %r11, %r12, %r13, .L_256x4o_f32, .L_256x4o_fd
    ONESHOT_LEAVE_VEX 64
FUNC_END(turkey_aegis256x4_open_oneshot_vaes256)

FUNC_BEGIN(turkey_aegis256x4_mac_oneshot_vaes256)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    pushq      %r14
    ENTER_VEX 64
    movq       %r10, %r11
    X4_256_LOAD ARG1
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_256x4m_1
.p2align 5
.L_256x4m_4:
    X4_256_ABS_STEP ARG4,   0
    X4_256_ABS_STEP ARG4,  64
    X4_256_ABS_STEP ARG4, 128
    X4_256_ABS_STEP ARG4, 192
    addq       $256, ARG4
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x4m_4
.L_256x4m_1:
    testq      %r10, %r10
    jz         .L_256x4m_rem
.L_256x4m_1l:
    X4_256_ABS_STEP ARG4, 0
    addq       $64, ARG4
    subq       $1, %r10
    jnz        .L_256x4m_1l
.L_256x4m_rem:
    movq       %r11, %r10
    andq       $63, %r10
    jz         .L_256x4m_fin
    vpxor      %xmm12, %xmm12, %xmm12
    vmovdqu    %ymm12,  0(%rsp)
    vmovdqu    %ymm12, 32(%rsp)
    movq       %rsp, ARG1
    COPY_BYTES_63 ARG1, ARG4, %r10, .L_256x4m_cp
    X4_256_ABS_STEP %rsp, 0
.L_256x4m_fin:
    shlq       $3, %r11
    X4_256_FIN_MAC ARG2, ARG3, %r11, .L_256x4m_32, .L_256x4m_f32, .L_256x4m_d
    vpxor      %xmm0, %xmm0, %xmm0
    vmovdqu    %ymm0,  0(%rsp)
    vmovdqu    %ymm0, 32(%rsp)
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
FUNC_END(turkey_aegis256x4_mac_oneshot_vaes256)

NOTE_GNU_STACK
