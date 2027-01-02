/*
 * aegis256_vaes.S - AEGIS-256, AEGIS-256X2 and AEGIS-256X4 (RFC 10032) with VAES and
 * AVX-512F/VL/BW/DQ (MIT OR Apache-2.0).
 *
 * Only volatile vector registers are used (ymm0..5, ymm16..31): no function keeps data on the
 * stack or saves xmm6..15 on Win64.
 * AEGIS-256X4 uses 12 YMM registers instead of 6 ZMM: 256-bit VAES is faster on Zen 4.
 *
 * State layouts (64-byte aligned):
 *   aegis256_state_t   : s[0..5][16]  (96 B, stride 16)
 *   aegis256x2_state_t : s[0..5][32]  (192 B, stride 32)
 *   aegis256x4_state_t : s[0..5][64]  (384 B, stride 64: pairA=+0, pairB=+32)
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
.p2align 6
.L_ctx_x4a:
    .long 0x00000300,0,0,0, 0x00000301,0,0,0
.L_ctx_x4b:
    .long 0x00000302,0,0,0, 0x00000303,0,0,0

/* EVEX ymm16..31 never dirty legacy ymm0..15, so only 256X4 (ymm0..5) needs vzeroupper. */
.macro WIPE_256_X6
.endm

.macro WIPE_256X2
.endm

.macro WIPE_256_Y
    vzeroupper
.endm

.macro ONESHOT_PROLOGUE
    pushq      %r12
    pushq      %r13
#if ABI_WIN64
    pushq      %rdi
    pushq      %rsi
    movq       %rcx, %rdi
    movq       %rdx, %rsi
    movq       %r8,  %r11
    movq       %r9,  %rcx
    movq        72(%rsp), %r8
    movq        80(%rsp), %r9
    movq        88(%rsp), %r12
    movq        96(%rsp), %rdx
    movq       104(%rsp), %r13
#else
    movq       %rdx, %r11
    movq       24(%rsp), %r12
    movq       32(%rsp), %rdx
    movq       40(%rsp), %r13
#endif
.endm

.macro ONESHOT_EPILOGUE
#if ABI_WIN64
    popq       %rsi
    popq       %rdi
#endif
    popq       %r13
    popq       %r12
    ret
.endm

/* Macros for AEGIS-256 (xmm) and AEGIS-256X2 (ymm) */

.macro A256_LOAD pfx, stride, base
    vmovdqu64  (0 * \stride)(\base), %\pfx\()16
    vmovdqu64  (1 * \stride)(\base), %\pfx\()17
    vmovdqu64  (2 * \stride)(\base), %\pfx\()18
    vmovdqu64  (3 * \stride)(\base), %\pfx\()19
    vmovdqu64  (4 * \stride)(\base), %\pfx\()20
    vmovdqu64  (5 * \stride)(\base), %\pfx\()21
.endm

.macro A256_STORE pfx, stride, base
    vmovdqu64  %\pfx\()16, (0 * \stride)(\base)
    vmovdqu64  %\pfx\()17, (1 * \stride)(\base)
    vmovdqu64  %\pfx\()18, (2 * \stride)(\base)
    vmovdqu64  %\pfx\()19, (3 * \stride)(\base)
    vmovdqu64  %\pfx\()20, (4 * \stride)(\base)
    vmovdqu64  %\pfx\()21, (5 * \stride)(\base)
.endm

/* One update with message register mreg (clobbers register 22). */
.macro A256_UPD_REG pfx, mreg
    vaesenc    %\pfx\mreg, %\pfx\()21, %\pfx\()22
    vaesenc    %\pfx\()21, %\pfx\()20, %\pfx\()21
    vaesenc    %\pfx\()20, %\pfx\()19, %\pfx\()20
    vaesenc    %\pfx\()19, %\pfx\()18, %\pfx\()19
    vaesenc    %\pfx\()18, %\pfx\()17, %\pfx\()18
    vaesenc    %\pfx\()17, %\pfx\()16, %\pfx\()17
    vpxord     %\pfx\()22, %\pfx\()16, %\pfx\()16
.endm

.macro A256_ABS_STEP pfx, src_reg, off
    vmovdqu64  (\off)(\src_reg), %\pfx\()22
    vaesenc    %\pfx\()22, %\pfx\()21, %\pfx\()22
    vaesenc    %\pfx\()21, %\pfx\()20, %\pfx\()21
    vaesenc    %\pfx\()20, %\pfx\()19, %\pfx\()20
    vaesenc    %\pfx\()19, %\pfx\()18, %\pfx\()19
    vaesenc    %\pfx\()18, %\pfx\()17, %\pfx\()18
    vaesenc    %\pfx\()17, %\pfx\()16, %\pfx\()17
    vpxord     %\pfx\()22, %\pfx\()16, %\pfx\()16
.endm

/* One encrypt/decrypt step (swaps s0 with m0 and (s4,s5) with (n4,n5)). */
.macro A256_ENC_ROT pfx, s0,s1,s2,s3,s4,s5, n4,n5, m0, outp, inp, off
    vmovdqu64  (\off)(\inp), %\pfx\m0
    vaesenc    %\pfx\s5, %\pfx\s4, %\pfx\n5
    vaesenc    %\pfx\s4, %\pfx\s3, %\pfx\n4
    vpternlogd $0x78, %\pfx\s3, %\pfx\s2, %\pfx\s4
    vpternlogd $0x96, %\pfx\s1, %\pfx\s5, %\pfx\s4
    vpxord     %\pfx\m0, %\pfx\s4, %\pfx\s4
    vmovdqu64  %\pfx\s4, (\off)(\outp)
    vaesenc    %\pfx\m0, %\pfx\s5, %\pfx\m0
    vpxord     %\pfx\s0, %\pfx\m0, %\pfx\m0
    vaesenc    %\pfx\s3, %\pfx\s2, %\pfx\s3
    vaesenc    %\pfx\s2, %\pfx\s1, %\pfx\s2
    vaesenc    %\pfx\s1, %\pfx\s0, %\pfx\s1
.endm

.macro A256_DEC_ROT pfx, s0,s1,s2,s3,s4,s5, n4,n5, n0, outp, inp, off
    vaesenc    %\pfx\s5, %\pfx\s4, %\pfx\n5
    vaesenc    %\pfx\s4, %\pfx\s3, %\pfx\n4
    vpternlogd $0x78, %\pfx\s3, %\pfx\s2, %\pfx\s4
    vpternlogd $0x96, (\off)(\inp), %\pfx\s5, %\pfx\s4
    vpxord     %\pfx\s1, %\pfx\s4, %\pfx\s4
    vmovdqu64  %\pfx\s4, (\off)(\outp)
    vaesenc    %\pfx\s0, %\pfx\s5, %\pfx\n0
    vpxord     %\pfx\s4, %\pfx\n0, %\pfx\n0
    vaesenc    %\pfx\s3, %\pfx\s2, %\pfx\s3
    vaesenc    %\pfx\s2, %\pfx\s1, %\pfx\s2
    vaesenc    %\pfx\s1, %\pfx\s0, %\pfx\s1
.endm

.macro A256_ENC_ONE pfx, outp, inp, off
    vmovdqu64  (\off)(\inp), %\pfx\()23
    vpandd     %\pfx\()18, %\pfx\()19, %\pfx\()24
    vpternlogd $0x96, %\pfx\()17, %\pfx\()20, %\pfx\()24
    vpternlogd $0x96, %\pfx\()21, %\pfx\()23, %\pfx\()24
    vmovdqu64  %\pfx\()24, (\off)(\outp)
    A256_UPD_REG \pfx, 23
.endm

.macro A256_DEC_ONE pfx, outp, inp, off
    vpandd     %\pfx\()18, %\pfx\()19, %\pfx\()24
    vpternlogd $0x96, %\pfx\()17, %\pfx\()20, %\pfx\()24
    vpternlogd $0x96, (\off)(\inp), %\pfx\()21, %\pfx\()24
    vmovdqu64  %\pfx\()24, (\off)(\outp)
    A256_UPD_REG \pfx, 24
.endm

/* AEGIS-256 (6 XMM) */

.macro A256_X6_INIT key_reg, nonce_reg
    vmovdqu64   0(\key_reg), %xmm24
    vmovdqu64  16(\key_reg), %xmm25
    vmovdqu64   0(\nonce_reg), %xmm26
    vmovdqu64  16(\nonce_reg), %xmm27
    vmovdqa64  .L_c0(%rip), %xmm19
    vmovdqa64  .L_c1(%rip), %xmm18
    vpxord     %xmm26, %xmm24, %xmm26
    vpxord     %xmm27, %xmm25, %xmm27
    vmovdqa64  %xmm26, %xmm16
    vmovdqa64  %xmm27, %xmm17
    vpxord     %xmm19, %xmm24, %xmm20
    vpxord     %xmm18, %xmm25, %xmm21
    .rept 4
    A256_UPD_REG xmm, 24
    A256_UPD_REG xmm, 25
    A256_UPD_REG xmm, 26
    A256_UPD_REG xmm, 27
    .endr
.endm

.macro A256_X6_FIN tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    vmovq      \ad_bits, %xmm24
    vpinsrq    $1, \msg_bits, %xmm24, %xmm24
    vpxord     %xmm19, %xmm24, %xmm24
    .rept 7
    A256_UPD_REG xmm, 24
    .endr
    vmovdqa64  %xmm16, %xmm22
    vpternlogd $0x96, %xmm18, %xmm17, %xmm22
    vmovdqa64  %xmm19, %xmm23
    vpternlogd $0x96, %xmm21, %xmm20, %xmm23
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxord     %xmm23, %xmm22, %xmm22
    vmovdqu64  %xmm22, (\tag_reg)
    jmp        \lbl_done
\lbl_32:
    vmovdqu64  %xmm22,  0(\tag_reg)
    vmovdqu64  %xmm23, 16(\tag_reg)
\lbl_done:
.endm

FUNC_BEGIN(turkey_aegis256_init_vaes)
    A256_X6_INIT ARG2, ARG3
    A256_STORE xmm, 16, ARG1
    WIPE_256_X6
    ret
FUNC_END(turkey_aegis256_init_vaes)

FUNC_BEGIN(turkey_aegis256_absorb_vaes)
    testq      ARG3, ARG3
    jz         .L_256a_ret
    A256_LOAD xmm, 16, ARG1
    cmpq       $6, ARG3
    jb         .L_256a_1
.p2align 5
.L_256a_6:
    A256_ABS_STEP xmm, ARG2,  0
    A256_ABS_STEP xmm, ARG2, 16
    A256_ABS_STEP xmm, ARG2, 32
    A256_ABS_STEP xmm, ARG2, 48
    A256_ABS_STEP xmm, ARG2, 64
    A256_ABS_STEP xmm, ARG2, 80
    addq       $96, ARG2
    subq       $6, ARG3
    cmpq       $6, ARG3
    jae        .L_256a_6
.L_256a_1:
    testq      ARG3, ARG3
    jz         .L_256a_done
.L_256a_1l:
    A256_ABS_STEP xmm, ARG2, 0
    addq       $16, ARG2
    subq       $1, ARG3
    jnz        .L_256a_1l
.L_256a_done:
    A256_STORE xmm, 16, ARG1
    WIPE_256_X6
.L_256a_ret:
    ret
FUNC_END(turkey_aegis256_absorb_vaes)

FUNC_BEGIN(turkey_aegis256_enc_vaes)
    testq      ARG4, ARG4
    jz         .L_256e_ret
    A256_LOAD xmm, 16, ARG1
    cmpq       $4, ARG4
    jb         .L_256e_1
.p2align 5
.L_256e_4:
    A256_ENC_ROT xmm, 16,17,18,19, 20,21, 22,23, 24, ARG2, ARG3,  0
    A256_ENC_ROT xmm, 24,17,18,19, 22,23, 20,21, 16, ARG2, ARG3, 16
    A256_ENC_ROT xmm, 16,17,18,19, 20,21, 22,23, 24, ARG2, ARG3, 32
    A256_ENC_ROT xmm, 24,17,18,19, 22,23, 20,21, 16, ARG2, ARG3, 48
    addq       $64, ARG2
    addq       $64, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256e_4
.L_256e_1:
    testq      ARG4, ARG4
    jz         .L_256e_done
.L_256e_1l:
    A256_ENC_ONE xmm, ARG2, ARG3, 0
    addq       $16, ARG2
    addq       $16, ARG3
    subq       $1, ARG4
    jnz        .L_256e_1l
.L_256e_done:
    A256_STORE xmm, 16, ARG1
    WIPE_256_X6
.L_256e_ret:
    ret
FUNC_END(turkey_aegis256_enc_vaes)

FUNC_BEGIN(turkey_aegis256_dec_vaes)
    testq      ARG4, ARG4
    jz         .L_256d_ret
    A256_LOAD xmm, 16, ARG1
    cmpq       $4, ARG4
    jb         .L_256d_1
.p2align 5
.L_256d_4:
    A256_DEC_ROT xmm, 16,17,18,19, 20,21, 22,23, 24, ARG2, ARG3,  0
    A256_DEC_ROT xmm, 24,17,18,19, 22,23, 20,21, 16, ARG2, ARG3, 16
    A256_DEC_ROT xmm, 16,17,18,19, 20,21, 22,23, 24, ARG2, ARG3, 32
    A256_DEC_ROT xmm, 24,17,18,19, 22,23, 20,21, 16, ARG2, ARG3, 48
    addq       $64, ARG2
    addq       $64, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256d_4
.L_256d_1:
    testq      ARG4, ARG4
    jz         .L_256d_done
.L_256d_1l:
    A256_DEC_ONE xmm, ARG2, ARG3, 0
    addq       $16, ARG2
    addq       $16, ARG3
    subq       $1, ARG4
    jnz        .L_256d_1l
.L_256d_done:
    A256_STORE xmm, 16, ARG1
    WIPE_256_X6
.L_256d_ret:
    ret
FUNC_END(turkey_aegis256_dec_vaes)

FUNC_BEGIN(turkey_aegis256_dec_partial_vaes)
    A256_LOAD xmm, 16, ARG1
    movl       $-1, %eax
    bzhiq      ARG4, %rax, %rax
    kmovw      %eax, %k1
    vmovdqu8   (ARG3), %xmm23{%k1}{z}
    vpandd     %xmm18, %xmm19, %xmm24
    vpternlogd $0x96, %xmm17, %xmm20, %xmm24
    vpternlogd $0x96, %xmm21, %xmm23, %xmm24
    vmovdqu8   %xmm24, %xmm24{%k1}{z}
    vmovdqu8   %xmm24, (ARG2){%k1}
    A256_UPD_REG xmm, 24
    A256_STORE xmm, 16, ARG1
    WIPE_256_X6
    ret
FUNC_END(turkey_aegis256_dec_partial_vaes)

FUNC_BEGIN(turkey_aegis256_finalize_vaes)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    A256_LOAD xmm, 16, ARG1
    A256_X6_FIN ARG2, ARG3, ARG4, %r10, .L_256f_32, .L_256f_d
    A256_STORE xmm, 16, ARG1
    WIPE_256_X6
    ret
FUNC_END(turkey_aegis256_finalize_vaes)

FUNC_BEGIN(turkey_aegis256_finalize_mac_vaes)
    leaq       0(, ARG3, 8), %r10
    A256_LOAD xmm, 16, ARG1
    A256_X6_FIN ARG2, ARG3, ARG4, %r10, .L_256fm_32, .L_256fm_d
    A256_STORE xmm, 16, ARG1
    WIPE_256_X6
    ret
FUNC_END(turkey_aegis256_finalize_mac_vaes)

FUNC_BEGIN(turkey_aegis256_seal_oneshot_vaes)
    ONESHOT_PROLOGUE
    A256_X6_INIT %rcx, %r8

    testq      %r12, %r12
    jz         .L_256s_pt
    movq       %r12, %r10
    shrq       $4, %r10
    jz         .L_256s_ar
.p2align 5
.L_256s_al:
    A256_ABS_STEP xmm, %r9, 0
    addq       $16, %r9
    subq       $1, %r10
    jnz        .L_256s_al
.L_256s_ar:
    movq       %r12, %r10
    andl       $15, %r10d
    jz         .L_256s_pt
    movl       $-1, %eax
    bzhil      %r10d, %eax, %eax
    kmovw      %eax, %k1
    vmovdqu8   (%r9), %xmm23{%k1}{z}
    A256_UPD_REG xmm, 23

.L_256s_pt:
    movq       %r13, %r10
    shrq       $4, %r10
    cmpq       $4, %r10
    jb         .L_256s_p1
.p2align 5
.L_256s_p4:
    A256_ENC_ROT xmm, 16,17,18,19, 20,21, 22,23, 24, %rdi, %rdx,  0
    A256_ENC_ROT xmm, 24,17,18,19, 22,23, 20,21, 16, %rdi, %rdx, 16
    A256_ENC_ROT xmm, 16,17,18,19, 20,21, 22,23, 24, %rdi, %rdx, 32
    A256_ENC_ROT xmm, 24,17,18,19, 22,23, 20,21, 16, %rdi, %rdx, 48
    addq       $64, %rdi
    addq       $64, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256s_p4
.L_256s_p1:
    testq      %r10, %r10
    jz         .L_256s_pr
.L_256s_p1l:
    A256_ENC_ONE xmm, %rdi, %rdx, 0
    addq       $16, %rdi
    addq       $16, %rdx
    subq       $1, %r10
    jnz        .L_256s_p1l
.L_256s_pr:
    movq       %r13, %r10
    andl       $15, %r10d
    jz         .L_256s_fin
    movl       $-1, %eax
    bzhil      %r10d, %eax, %eax
    kmovw      %eax, %k1
    vmovdqu8   (%rdx), %xmm23{%k1}{z}
    vpandd     %xmm18, %xmm19, %xmm24
    vpternlogd $0x96, %xmm17, %xmm20, %xmm24
    vpternlogd $0x96, %xmm21, %xmm23, %xmm24
    vmovdqu8   %xmm24, (%rdi){%k1}
    A256_UPD_REG xmm, 23

.L_256s_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    A256_X6_FIN %rsi, %r11, %r12, %r13, .L_256s_f32, .L_256s_fd
    WIPE_256_X6
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis256_seal_oneshot_vaes)

FUNC_BEGIN(turkey_aegis256_open_oneshot_vaes)
    ONESHOT_PROLOGUE
    A256_X6_INIT %rcx, %r8

    testq      %r12, %r12
    jz         .L_256o_ct
    movq       %r12, %r10
    shrq       $4, %r10
    jz         .L_256o_ar
.p2align 5
.L_256o_al:
    A256_ABS_STEP xmm, %r9, 0
    addq       $16, %r9
    subq       $1, %r10
    jnz        .L_256o_al
.L_256o_ar:
    movq       %r12, %r10
    andl       $15, %r10d
    jz         .L_256o_ct
    movl       $-1, %eax
    bzhil      %r10d, %eax, %eax
    kmovw      %eax, %k1
    vmovdqu8   (%r9), %xmm23{%k1}{z}
    A256_UPD_REG xmm, 23

.L_256o_ct:
    movq       %r13, %r10
    shrq       $4, %r10
    cmpq       $4, %r10
    jb         .L_256o_p1
.p2align 5
.L_256o_p4:
    A256_DEC_ROT xmm, 16,17,18,19, 20,21, 22,23, 24, %rdi, %rdx,  0
    A256_DEC_ROT xmm, 24,17,18,19, 22,23, 20,21, 16, %rdi, %rdx, 16
    A256_DEC_ROT xmm, 16,17,18,19, 20,21, 22,23, 24, %rdi, %rdx, 32
    A256_DEC_ROT xmm, 24,17,18,19, 22,23, 20,21, 16, %rdi, %rdx, 48
    addq       $64, %rdi
    addq       $64, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256o_p4
.L_256o_p1:
    testq      %r10, %r10
    jz         .L_256o_pr
.L_256o_p1l:
    A256_DEC_ONE xmm, %rdi, %rdx, 0
    addq       $16, %rdi
    addq       $16, %rdx
    subq       $1, %r10
    jnz        .L_256o_p1l
.L_256o_pr:
    movq       %r13, %r10
    andl       $15, %r10d
    jz         .L_256o_fin
    movl       $-1, %eax
    bzhil      %r10d, %eax, %eax
    kmovw      %eax, %k1
    vmovdqu8   (%rdx), %xmm23{%k1}{z}
    vpandd     %xmm18, %xmm19, %xmm24
    vpternlogd $0x96, %xmm17, %xmm20, %xmm24
    vpternlogd $0x96, %xmm21, %xmm23, %xmm24
    vmovdqu8   %xmm24, %xmm24{%k1}{z}
    vmovdqu8   %xmm24, (%rdi){%k1}
    A256_UPD_REG xmm, 24

.L_256o_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    A256_X6_FIN %rsi, %r11, %r12, %r13, .L_256o_f32, .L_256o_fd
    WIPE_256_X6
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis256_open_oneshot_vaes)

FUNC_BEGIN(turkey_aegis256_mac_oneshot_vaes)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    movq       %r10, %r11
    A256_LOAD xmm, 16, ARG1
    shrq       $4, %r10
    cmpq       $6, %r10
    jb         .L_256m_1
.p2align 5
.L_256m_6:
    A256_ABS_STEP xmm, ARG4,  0
    A256_ABS_STEP xmm, ARG4, 16
    A256_ABS_STEP xmm, ARG4, 32
    A256_ABS_STEP xmm, ARG4, 48
    A256_ABS_STEP xmm, ARG4, 64
    A256_ABS_STEP xmm, ARG4, 80
    addq       $96, ARG4
    subq       $6, %r10
    cmpq       $6, %r10
    jae        .L_256m_6
.L_256m_1:
    testq      %r10, %r10
    jz         .L_256m_rem
.L_256m_1l:
    A256_ABS_STEP xmm, ARG4, 0
    addq       $16, ARG4
    subq       $1, %r10
    jnz        .L_256m_1l
.L_256m_rem:
    movl       %r11d, %eax
    andl       $15, %eax
    jz         .L_256m_fin
    movl       $-1, %r10d
    bzhil      %eax, %r10d, %eax
    kmovw      %eax, %k1
    vmovdqu8   (ARG4), %xmm23{%k1}{z}
    A256_UPD_REG xmm, 23
.L_256m_fin:
    shlq       $3, %r11
    leaq       0(, ARG3, 8), %r10
    A256_X6_FIN ARG2, ARG3, %r11, %r10, .L_256m_f32, .L_256m_fd
    WIPE_256_X6
    ret
FUNC_END(turkey_aegis256_mac_oneshot_vaes)

/* AEGIS-256X2 (6 YMM, period-2 register rotation) */

.macro A256X2_INIT key_reg, nonce_reg
    vbroadcasti32x4  0(\key_reg), %ymm24
    vbroadcasti32x4 16(\key_reg), %ymm25
    vbroadcasti32x4  0(\nonce_reg), %ymm26
    vbroadcasti32x4 16(\nonce_reg), %ymm27
    vmovdqa64  .L_c0(%rip), %ymm19
    vmovdqa64  .L_c1(%rip), %ymm18
    vmovdqa64  .L_ctx_x2(%rip), %ymm28
    vpxord     %ymm26, %ymm24, %ymm26
    vpxord     %ymm27, %ymm25, %ymm27
    vmovdqa64  %ymm26, %ymm16
    vmovdqa64  %ymm27, %ymm17
    vpxord     %ymm19, %ymm24, %ymm20
    vpxord     %ymm18, %ymm25, %ymm21
    .rept 4
    vpxord     %ymm28, %ymm19, %ymm19
    vpxord     %ymm28, %ymm21, %ymm21
    A256_UPD_REG ymm, 24
    vpxord     %ymm28, %ymm19, %ymm19
    vpxord     %ymm28, %ymm21, %ymm21
    A256_UPD_REG ymm, 25
    vpxord     %ymm28, %ymm19, %ymm19
    vpxord     %ymm28, %ymm21, %ymm21
    A256_UPD_REG ymm, 26
    vpxord     %ymm28, %ymm19, %ymm19
    vpxord     %ymm28, %ymm21, %ymm21
    A256_UPD_REG ymm, 27
    .endr
.endm

.macro A256X2_FIN_AEAD tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    vmovq      \ad_bits, %xmm24
    vpinsrq    $1, \msg_bits, %xmm24, %xmm24
    vinserti32x4 $1, %xmm24, %ymm24, %ymm24
    vpxord     %ymm19, %ymm24, %ymm24
    .rept 7
    A256_UPD_REG ymm, 24
    .endr
    vmovdqa64  %ymm16, %ymm22
    vpternlogd $0x96, %ymm18, %ymm17, %ymm22
    vmovdqa64  %ymm19, %ymm23
    vpternlogd $0x96, %ymm21, %ymm20, %ymm23
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxord     %ymm23, %ymm22, %ymm22
    vextracti32x4 $1, %ymm22, %xmm23
    vpxord     %xmm23, %xmm22, %xmm22
    vmovdqu64  %xmm22, (\tag_reg)
    jmp        \lbl_done
\lbl_32:
    vextracti32x4 $1, %ymm22, %xmm24
    vpxord     %xmm24, %xmm22, %xmm22
    vextracti32x4 $1, %ymm23, %xmm25
    vpxord     %xmm25, %xmm23, %xmm23
    vmovdqu64  %xmm22,  0(\tag_reg)
    vmovdqu64  %xmm23, 16(\tag_reg)
\lbl_done:
.endm

/* 256X2 MAC finalize in registers; lane 0 is xmm16..21. */
.macro A256X2_FIN_MAC tag_reg, taglen_reg, data_bits, lbl_32, lbl_f32, lbl_done
    leaq       0(, \taglen_reg, 8), %rax
    vmovq      \data_bits, %xmm24
    vpinsrq    $1, %rax, %xmm24, %xmm24
    vinserti32x4 $1, %xmm24, %ymm24, %ymm24
    vpxord     %ymm19, %ymm24, %ymm24
    .rept 7
    A256_UPD_REG ymm, 24
    .endr
    vmovdqa64  %ymm16, %ymm23
    vpternlogd $0x96, %ymm18, %ymm17, %ymm23
    vmovdqa64  %ymm19, %ymm25
    vpternlogd $0x96, %ymm21, %ymm20, %ymm25
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    /* 16B: absorb the lane 1 tag (high half of x0^x1) into st0 (xmm16..21). */
    vpxord     %ymm25, %ymm23, %ymm23
    vextracti32x4 $1, %ymm23, %xmm23
    A256_UPD_REG xmm, 23
    jmp        \lbl_done\()_fin
\lbl_32:
    /* 32B: absorb x0[lane 1], then x1[lane 1], into st0 (xmm16..21). */
    vextracti32x4 $1, %ymm23, %xmm23
    vextracti32x4 $1, %ymm25, %xmm25
    A256_UPD_REG xmm, 23
    A256_UPD_REG xmm, 25
\lbl_done\()_fin:
    movl       $2, %r10d
    A256_X6_FIN \tag_reg, \taglen_reg, %r10, %rax, \lbl_f32, \lbl_done
.endm

FUNC_BEGIN(turkey_aegis256x2_init_vaes)
    A256X2_INIT ARG2, ARG3
    A256_STORE ymm, 32, ARG1
    WIPE_256X2
    ret
FUNC_END(turkey_aegis256x2_init_vaes)

FUNC_BEGIN(turkey_aegis256x2_absorb_vaes)
    testq      ARG3, ARG3
    jz         .L_256x2a_ret
    A256_LOAD ymm, 32, ARG1
    cmpq       $4, ARG3
    jb         .L_256x2a_1
.p2align 5
.L_256x2a_4:
    A256_ABS_STEP ymm, ARG2,  0
    A256_ABS_STEP ymm, ARG2, 32
    A256_ABS_STEP ymm, ARG2, 64
    A256_ABS_STEP ymm, ARG2, 96
    addq       $128, ARG2
    subq       $4, ARG3
    cmpq       $4, ARG3
    jae        .L_256x2a_4
.L_256x2a_1:
    testq      ARG3, ARG3
    jz         .L_256x2a_done
.L_256x2a_1l:
    A256_ABS_STEP ymm, ARG2, 0
    addq       $32, ARG2
    subq       $1, ARG3
    jnz        .L_256x2a_1l
.L_256x2a_done:
    A256_STORE ymm, 32, ARG1
    WIPE_256X2
.L_256x2a_ret:
    ret
FUNC_END(turkey_aegis256x2_absorb_vaes)

FUNC_BEGIN(turkey_aegis256x2_enc_vaes)
    testq      ARG4, ARG4
    jz         .L_256x2e_ret
    A256_LOAD ymm, 32, ARG1
    cmpq       $4, ARG4
    jb         .L_256x2e_1
.p2align 5
.L_256x2e_4:
    A256_ENC_ROT ymm, 16,17,18,19, 20,21, 22,23, 24, ARG2, ARG3,  0
    A256_ENC_ROT ymm, 24,17,18,19, 22,23, 20,21, 16, ARG2, ARG3, 32
    A256_ENC_ROT ymm, 16,17,18,19, 20,21, 22,23, 24, ARG2, ARG3, 64
    A256_ENC_ROT ymm, 24,17,18,19, 22,23, 20,21, 16, ARG2, ARG3, 96
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256x2e_4
.L_256x2e_1:
    testq      ARG4, ARG4
    jz         .L_256x2e_done
.L_256x2e_1l:
    A256_ENC_ONE ymm, ARG2, ARG3, 0
    addq       $32, ARG2
    addq       $32, ARG3
    subq       $1, ARG4
    jnz        .L_256x2e_1l
.L_256x2e_done:
    A256_STORE ymm, 32, ARG1
    WIPE_256X2
.L_256x2e_ret:
    ret
FUNC_END(turkey_aegis256x2_enc_vaes)

FUNC_BEGIN(turkey_aegis256x2_dec_vaes)
    testq      ARG4, ARG4
    jz         .L_256x2d_ret
    A256_LOAD ymm, 32, ARG1
    cmpq       $4, ARG4
    jb         .L_256x2d_1
.p2align 5
.L_256x2d_4:
    A256_DEC_ROT ymm, 16,17,18,19, 20,21, 22,23, 24, ARG2, ARG3,  0
    A256_DEC_ROT ymm, 24,17,18,19, 22,23, 20,21, 16, ARG2, ARG3, 32
    A256_DEC_ROT ymm, 16,17,18,19, 20,21, 22,23, 24, ARG2, ARG3, 64
    A256_DEC_ROT ymm, 24,17,18,19, 22,23, 20,21, 16, ARG2, ARG3, 96
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256x2d_4
.L_256x2d_1:
    testq      ARG4, ARG4
    jz         .L_256x2d_done
.L_256x2d_1l:
    A256_DEC_ONE ymm, ARG2, ARG3, 0
    addq       $32, ARG2
    addq       $32, ARG3
    subq       $1, ARG4
    jnz        .L_256x2d_1l
.L_256x2d_done:
    A256_STORE ymm, 32, ARG1
    WIPE_256X2
.L_256x2d_ret:
    ret
FUNC_END(turkey_aegis256x2_dec_vaes)

FUNC_BEGIN(turkey_aegis256x2_dec_partial_vaes)
    A256_LOAD ymm, 32, ARG1
    movl       $-1, %eax
    bzhiq      ARG4, %rax, %rax
    kmovd      %eax, %k1
    vmovdqu8   (ARG3), %ymm23{%k1}{z}
    vpandd     %ymm18, %ymm19, %ymm24
    vpternlogd $0x96, %ymm17, %ymm20, %ymm24
    vpternlogd $0x96, %ymm21, %ymm23, %ymm24
    vmovdqu8   %ymm24, %ymm24{%k1}{z}
    vmovdqu8   %ymm24, (ARG2){%k1}
    A256_UPD_REG ymm, 24
    A256_STORE ymm, 32, ARG1
    WIPE_256X2
    ret
FUNC_END(turkey_aegis256x2_dec_partial_vaes)

FUNC_BEGIN(turkey_aegis256x2_finalize_vaes)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    A256_LOAD ymm, 32, ARG1
    A256X2_FIN_AEAD ARG2, ARG3, ARG4, %r10, .L_256x2f_32, .L_256x2f_d
    A256_STORE ymm, 32, ARG1
    WIPE_256X2
    ret
FUNC_END(turkey_aegis256x2_finalize_vaes)

FUNC_BEGIN(turkey_aegis256x2_finalize_mac_vaes)
    A256_LOAD ymm, 32, ARG1
    A256X2_FIN_MAC ARG2, ARG3, ARG4, .L_256x2fm_32, .L_256x2fm_f32, .L_256x2fm_d
    WIPE_256X2
    ret
FUNC_END(turkey_aegis256x2_finalize_mac_vaes)

FUNC_BEGIN(turkey_aegis256x2_seal_oneshot_vaes)
    ONESHOT_PROLOGUE
    A256X2_INIT %rcx, %r8

    testq      %r12, %r12
    jz         .L_256x2s_pt
    movq       %r12, %r10
    shrq       $5, %r10
    jz         .L_256x2s_ar
.p2align 5
.L_256x2s_al:
    A256_ABS_STEP ymm, %r9, 0
    addq       $32, %r9
    subq       $1, %r10
    jnz        .L_256x2s_al
.L_256x2s_ar:
    movq       %r12, %r10
    andl       $31, %r10d
    jz         .L_256x2s_pt
    movl       $-1, %eax
    bzhil      %r10d, %eax, %eax
    kmovd      %eax, %k1
    vmovdqu8   (%r9), %ymm23{%k1}{z}
    A256_UPD_REG ymm, 23

.L_256x2s_pt:
    movq       %r13, %r10
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_256x2s_p1
.p2align 5
.L_256x2s_p4:
    A256_ENC_ROT ymm, 16,17,18,19, 20,21, 22,23, 24, %rdi, %rdx,  0
    A256_ENC_ROT ymm, 24,17,18,19, 22,23, 20,21, 16, %rdi, %rdx, 32
    A256_ENC_ROT ymm, 16,17,18,19, 20,21, 22,23, 24, %rdi, %rdx, 64
    A256_ENC_ROT ymm, 24,17,18,19, 22,23, 20,21, 16, %rdi, %rdx, 96
    addq       $128, %rdi
    addq       $128, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x2s_p4
.L_256x2s_p1:
    testq      %r10, %r10
    jz         .L_256x2s_pr
.L_256x2s_p1l:
    A256_ENC_ONE ymm, %rdi, %rdx, 0
    addq       $32, %rdi
    addq       $32, %rdx
    subq       $1, %r10
    jnz        .L_256x2s_p1l
.L_256x2s_pr:
    movq       %r13, %r10
    andl       $31, %r10d
    jz         .L_256x2s_fin
    movl       $-1, %eax
    bzhil      %r10d, %eax, %eax
    kmovd      %eax, %k1
    vmovdqu8   (%rdx), %ymm23{%k1}{z}
    vpandd     %ymm18, %ymm19, %ymm24
    vpternlogd $0x96, %ymm17, %ymm20, %ymm24
    vpternlogd $0x96, %ymm21, %ymm23, %ymm24
    vmovdqu8   %ymm24, (%rdi){%k1}
    A256_UPD_REG ymm, 23

.L_256x2s_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    A256X2_FIN_AEAD %rsi, %r11, %r12, %r13, .L_256x2s_f32, .L_256x2s_fd
    WIPE_256X2
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis256x2_seal_oneshot_vaes)

FUNC_BEGIN(turkey_aegis256x2_open_oneshot_vaes)
    ONESHOT_PROLOGUE
    A256X2_INIT %rcx, %r8

    testq      %r12, %r12
    jz         .L_256x2o_ct
    movq       %r12, %r10
    shrq       $5, %r10
    jz         .L_256x2o_ar
.p2align 5
.L_256x2o_al:
    A256_ABS_STEP ymm, %r9, 0
    addq       $32, %r9
    subq       $1, %r10
    jnz        .L_256x2o_al
.L_256x2o_ar:
    movq       %r12, %r10
    andl       $31, %r10d
    jz         .L_256x2o_ct
    movl       $-1, %eax
    bzhil      %r10d, %eax, %eax
    kmovd      %eax, %k1
    vmovdqu8   (%r9), %ymm23{%k1}{z}
    A256_UPD_REG ymm, 23

.L_256x2o_ct:
    movq       %r13, %r10
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_256x2o_p1
.p2align 5
.L_256x2o_p4:
    A256_DEC_ROT ymm, 16,17,18,19, 20,21, 22,23, 24, %rdi, %rdx,  0
    A256_DEC_ROT ymm, 24,17,18,19, 22,23, 20,21, 16, %rdi, %rdx, 32
    A256_DEC_ROT ymm, 16,17,18,19, 20,21, 22,23, 24, %rdi, %rdx, 64
    A256_DEC_ROT ymm, 24,17,18,19, 22,23, 20,21, 16, %rdi, %rdx, 96
    addq       $128, %rdi
    addq       $128, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x2o_p4
.L_256x2o_p1:
    testq      %r10, %r10
    jz         .L_256x2o_pr
.L_256x2o_p1l:
    A256_DEC_ONE ymm, %rdi, %rdx, 0
    addq       $32, %rdi
    addq       $32, %rdx
    subq       $1, %r10
    jnz        .L_256x2o_p1l
.L_256x2o_pr:
    movq       %r13, %r10
    andl       $31, %r10d
    jz         .L_256x2o_fin
    movl       $-1, %eax
    bzhil      %r10d, %eax, %eax
    kmovd      %eax, %k1
    vmovdqu8   (%rdx), %ymm23{%k1}{z}
    vpandd     %ymm18, %ymm19, %ymm24
    vpternlogd $0x96, %ymm17, %ymm20, %ymm24
    vpternlogd $0x96, %ymm21, %ymm23, %ymm24
    vmovdqu8   %ymm24, %ymm24{%k1}{z}
    vmovdqu8   %ymm24, (%rdi){%k1}
    A256_UPD_REG ymm, 24

.L_256x2o_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    A256X2_FIN_AEAD %rsi, %r11, %r12, %r13, .L_256x2o_f32, .L_256x2o_fd
    WIPE_256X2
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis256x2_open_oneshot_vaes)

FUNC_BEGIN(turkey_aegis256x2_mac_oneshot_vaes)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    movq       %r10, %r11
    A256_LOAD ymm, 32, ARG1
    shrq       $5, %r10
    cmpq       $4, %r10
    jb         .L_256x2m_1
.p2align 5
.L_256x2m_4:
    A256_ABS_STEP ymm, ARG4,  0
    A256_ABS_STEP ymm, ARG4, 32
    A256_ABS_STEP ymm, ARG4, 64
    A256_ABS_STEP ymm, ARG4, 96
    addq       $128, ARG4
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x2m_4
.L_256x2m_1:
    testq      %r10, %r10
    jz         .L_256x2m_rem
.L_256x2m_1l:
    A256_ABS_STEP ymm, ARG4, 0
    addq       $32, ARG4
    subq       $1, %r10
    jnz        .L_256x2m_1l
.L_256x2m_rem:
    movl       %r11d, %eax
    andl       $31, %eax
    jz         .L_256x2m_fin
    movl       $-1, %r10d
    bzhil      %eax, %r10d, %eax
    kmovd      %eax, %k1
    vmovdqu8   (ARG4), %ymm23{%k1}{z}
    A256_UPD_REG ymm, 23
.L_256x2m_fin:
    shlq       $3, %r11
    A256X2_FIN_MAC ARG2, ARG3, %r11, .L_256x2m_32, .L_256x2m_f32, .L_256x2m_d
    WIPE_256X2
    ret
FUNC_END(turkey_aegis256x2_mac_oneshot_vaes)

/*
 * AEGIS-256X4 (12 YMM, two interleaved pairs, period-2 register rotation)
 * pairA = ymm16..21 (+0), pairB = ymm22..27 (+32), free = 28..31, m = 0..1
 */

.macro X4_256_LOAD base
    vmovdqu64    0(\base), %ymm16
    vmovdqu64   32(\base), %ymm22
    vmovdqu64   64(\base), %ymm17
    vmovdqu64   96(\base), %ymm23
    vmovdqu64  128(\base), %ymm18
    vmovdqu64  160(\base), %ymm24
    vmovdqu64  192(\base), %ymm19
    vmovdqu64  224(\base), %ymm25
    vmovdqu64  256(\base), %ymm20
    vmovdqu64  288(\base), %ymm26
    vmovdqu64  320(\base), %ymm21
    vmovdqu64  352(\base), %ymm27
.endm

.macro X4_256_STORE base
    vmovdqu64  %ymm16,   0(\base)
    vmovdqu64  %ymm22,  32(\base)
    vmovdqu64  %ymm17,  64(\base)
    vmovdqu64  %ymm23,  96(\base)
    vmovdqu64  %ymm18, 128(\base)
    vmovdqu64  %ymm24, 160(\base)
    vmovdqu64  %ymm19, 192(\base)
    vmovdqu64  %ymm25, 224(\base)
    vmovdqu64  %ymm20, 256(\base)
    vmovdqu64  %ymm26, 288(\base)
    vmovdqu64  %ymm21, 320(\base)
    vmovdqu64  %ymm27, 352(\base)
.endm

.macro X4_256_UPD_REGS ma, mb
    vaesenc    %ymm\ma, %ymm21, %ymm28
    vaesenc    %ymm\mb, %ymm27, %ymm29
    vaesenc    %ymm21, %ymm20, %ymm21
    vaesenc    %ymm27, %ymm26, %ymm27
    vaesenc    %ymm20, %ymm19, %ymm20
    vaesenc    %ymm26, %ymm25, %ymm26
    vaesenc    %ymm19, %ymm18, %ymm19
    vaesenc    %ymm25, %ymm24, %ymm25
    vaesenc    %ymm18, %ymm17, %ymm18
    vaesenc    %ymm24, %ymm23, %ymm24
    vaesenc    %ymm17, %ymm16, %ymm17
    vaesenc    %ymm23, %ymm22, %ymm23
    vpxord     %ymm28, %ymm16, %ymm16
    vpxord     %ymm29, %ymm22, %ymm22
.endm

.macro X4_256_ABS_STEP src_reg, off
    vmovdqu64  (\off+ 0)(\src_reg), %ymm28
    vmovdqu64  (\off+32)(\src_reg), %ymm29
    vaesenc    %ymm28, %ymm21, %ymm28
    vaesenc    %ymm29, %ymm27, %ymm29
    vaesenc    %ymm21, %ymm20, %ymm21
    vaesenc    %ymm27, %ymm26, %ymm27
    vaesenc    %ymm20, %ymm19, %ymm20
    vaesenc    %ymm26, %ymm25, %ymm26
    vaesenc    %ymm19, %ymm18, %ymm19
    vaesenc    %ymm25, %ymm24, %ymm25
    vaesenc    %ymm18, %ymm17, %ymm18
    vaesenc    %ymm24, %ymm23, %ymm24
    vaesenc    %ymm17, %ymm16, %ymm17
    vaesenc    %ymm23, %ymm22, %ymm23
    vpxord     %ymm28, %ymm16, %ymm16
    vpxord     %ymm29, %ymm22, %ymm22
.endm

.macro X4_256_ENC_ROT a0,a1,a2,a3,a4,a5, na4,na5, b0,b1,b2,b3,b4,b5, nb4,nb5, ma,mb, out,in,off
    vmovdqu64  (\off+ 0)(\in), %ymm2
    vmovdqu64  (\off+32)(\in), %ymm3
    vaesenc    %ymm2,  %ymm\a5, %ymm\ma
    vaesenc    %ymm3,  %ymm\b5, %ymm\mb
    vaesenc    %ymm\a5, %ymm\a4, %ymm\na5
    vaesenc    %ymm\b5, %ymm\b4, %ymm\nb5
    vaesenc    %ymm\a4, %ymm\a3, %ymm\na4
    vaesenc    %ymm\b4, %ymm\b3, %ymm\nb4
    vpternlogd $0x78, %ymm\a3, %ymm\a2, %ymm\a4
    vpternlogd $0x78, %ymm\b3, %ymm\b2, %ymm\b4
    vpternlogd $0x96, %ymm\a1, %ymm\a5, %ymm\a4
    vpternlogd $0x96, %ymm\b1, %ymm\b5, %ymm\b4
    vpxord     %ymm2,  %ymm\a4, %ymm\a4
    vpxord     %ymm3,  %ymm\b4, %ymm\b4
    vmovdqu64  %ymm\a4, (\off+ 0)(\out)
    vmovdqu64  %ymm\b4, (\off+32)(\out)
    vpxord     %ymm\a0, %ymm\ma, %ymm\ma
    vpxord     %ymm\b0, %ymm\mb, %ymm\mb
    vaesenc    %ymm\a3, %ymm\a2, %ymm\a3
    vaesenc    %ymm\b3, %ymm\b2, %ymm\b3
    vaesenc    %ymm\a2, %ymm\a1, %ymm\a2
    vaesenc    %ymm\b2, %ymm\b1, %ymm\b2
    vaesenc    %ymm\a1, %ymm\a0, %ymm\a1
    vaesenc    %ymm\b1, %ymm\b0, %ymm\b1
.endm

.macro X4_256_DEC_ROT a0,a1,a2,a3,a4,a5, na4,na5, b0,b1,b2,b3,b4,b5, nb4,nb5, na0,nb0, out,in,off
    vmovdqu64  (\off+ 0)(\in), %ymm2
    vmovdqu64  (\off+32)(\in), %ymm3
    vaesenc    %ymm\a0, %ymm\a5, %ymm\na0
    vaesenc    %ymm\b0, %ymm\b5, %ymm\nb0
    vaesenc    %ymm\a5, %ymm\a4, %ymm\na5
    vaesenc    %ymm\b5, %ymm\b4, %ymm\nb5
    vaesenc    %ymm\a4, %ymm\a3, %ymm\na4
    vaesenc    %ymm\b4, %ymm\b3, %ymm\nb4
    vpternlogd $0x78, %ymm\a3, %ymm\a2, %ymm\a4
    vpternlogd $0x78, %ymm\b3, %ymm\b2, %ymm\b4
    vpternlogd $0x96, %ymm\a1, %ymm\a5, %ymm\a4
    vpternlogd $0x96, %ymm\b1, %ymm\b5, %ymm\b4
    vpxord     %ymm2,  %ymm\a4, %ymm\a4
    vpxord     %ymm3,  %ymm\b4, %ymm\b4
    vmovdqu64  %ymm\a4, (\off+ 0)(\out)
    vmovdqu64  %ymm\b4, (\off+32)(\out)
    vpxord     %ymm\a4, %ymm\na0, %ymm\na0
    vpxord     %ymm\b4, %ymm\nb0, %ymm\nb0
    vaesenc    %ymm\a3, %ymm\a2, %ymm\a3
    vaesenc    %ymm\b3, %ymm\b2, %ymm\b3
    vaesenc    %ymm\a2, %ymm\a1, %ymm\a2
    vaesenc    %ymm\b2, %ymm\b1, %ymm\b2
    vaesenc    %ymm\a1, %ymm\a0, %ymm\a1
    vaesenc    %ymm\b1, %ymm\b0, %ymm\b1
.endm

.macro X4_256_ENC_ONE outp, inp
    vmovdqu64   0(\inp), %ymm0
    vmovdqu64  32(\inp), %ymm1
    vpandd     %ymm18, %ymm19, %ymm30
    vpandd     %ymm24, %ymm25, %ymm31
    vpternlogd $0x96, %ymm17, %ymm20, %ymm30
    vpternlogd $0x96, %ymm23, %ymm26, %ymm31
    vpternlogd $0x96, %ymm21, %ymm0,  %ymm30
    vpternlogd $0x96, %ymm27, %ymm1,  %ymm31
    vmovdqu64  %ymm30,  0(\outp)
    vmovdqu64  %ymm31, 32(\outp)
    X4_256_UPD_REGS 0, 1
.endm

.macro X4_256_DEC_ONE outp, inp
    vpandd     %ymm18, %ymm19, %ymm30
    vpandd     %ymm24, %ymm25, %ymm31
    vpternlogd $0x96, %ymm17, %ymm20, %ymm30
    vpternlogd $0x96, %ymm23, %ymm26, %ymm31
    vpternlogd $0x96,  0(\inp), %ymm21, %ymm30
    vpternlogd $0x96, 32(\inp), %ymm27, %ymm31
    vmovdqu64  %ymm30,  0(\outp)
    vmovdqu64  %ymm31, 32(\outp)
    X4_256_UPD_REGS 30, 31
.endm

.macro X4_256_INIT key_reg, nonce_reg
    vbroadcasti32x4  0(\key_reg), %ymm0
    vbroadcasti32x4 16(\key_reg), %ymm1
    vbroadcasti32x4  0(\nonce_reg), %ymm2
    vbroadcasti32x4 16(\nonce_reg), %ymm3
    vmovdqa64  .L_c0(%rip), %ymm19
    vmovdqa64  .L_c1(%rip), %ymm18
    vmovdqa64  .L_ctx_x4a(%rip), %ymm30
    vmovdqa64  .L_ctx_x4b(%rip), %ymm31
    vpxord     %ymm2, %ymm0, %ymm2
    vpxord     %ymm3, %ymm1, %ymm3
    vmovdqa64  %ymm2, %ymm16
    vmovdqa64  %ymm3, %ymm17
    vpxord     %ymm19, %ymm0, %ymm20
    vpxord     %ymm18, %ymm1, %ymm21
    vmovdqa64  %ymm16, %ymm22
    vmovdqa64  %ymm17, %ymm23
    vmovdqa64  %ymm18, %ymm24
    vmovdqa64  %ymm19, %ymm25
    vmovdqa64  %ymm20, %ymm26
    vmovdqa64  %ymm21, %ymm27
    .rept 4
    .irp m,0,1,2,3
    vpxord     %ymm30, %ymm19, %ymm19
    vpxord     %ymm30, %ymm21, %ymm21
    vpxord     %ymm31, %ymm25, %ymm25
    vpxord     %ymm31, %ymm27, %ymm27
    X4_256_UPD_REGS \m, \m
    .endr
    .endr
.endm

.macro X4_256_FIN7 ad_bits, msg_bits
    vmovq      \ad_bits, %xmm2
    vpinsrq    $1, \msg_bits, %xmm2, %xmm2
    vinserti32x4 $1, %xmm2, %ymm2, %ymm2
    vpxord     %ymm19, %ymm2, %ymm0
    vpxord     %ymm25, %ymm2, %ymm1
    .rept 7
    X4_256_UPD_REGS 0, 1
    .endr
.endm

.macro X4_256_FIN_AEAD tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    X4_256_FIN7 \ad_bits, \msg_bits
    vmovdqa64  %ymm16, %ymm0
    vpternlogd $0x96, %ymm18, %ymm17, %ymm0
    vmovdqa64  %ymm19, %ymm1
    vpternlogd $0x96, %ymm21, %ymm20, %ymm1
    vmovdqa64  %ymm22, %ymm2
    vpternlogd $0x96, %ymm24, %ymm23, %ymm2
    vmovdqa64  %ymm25, %ymm3
    vpternlogd $0x96, %ymm27, %ymm26, %ymm3
    vpxord     %ymm2,  %ymm0,  %ymm0
    vpxord     %ymm3,  %ymm1,  %ymm1
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxord     %ymm1,  %ymm0,  %ymm0
    vextracti32x4 $1, %ymm0, %xmm2
    vpxord     %xmm2,  %xmm0,  %xmm0
    vmovdqu64  %xmm0,  (\tag_reg)
    jmp        \lbl_done
\lbl_32:
    vextracti32x4 $1, %ymm0, %xmm2
    vpxord     %xmm2,  %xmm0,  %xmm0
    vextracti32x4 $1, %ymm1, %xmm3
    vpxord     %xmm3,  %xmm1,  %xmm1
    vmovdqu64  %xmm0,   0(\tag_reg)
    vmovdqu64  %xmm1,  16(\tag_reg)
\lbl_done:
.endm

/* 256X4 MAC finalize in registers; lane 0 is xmm16..21. */
.macro X4_256_FIN_MAC tag_reg, taglen_reg, data_bits, lbl_32, lbl_f32, lbl_done
    leaq       0(, \taglen_reg, 8), %rax
    X4_256_FIN7 \data_bits, %rax
    vmovdqa64  %ymm16, %ymm0
    vpternlogd $0x96, %ymm18, %ymm17, %ymm0
    vmovdqa64  %ymm19, %ymm1
    vpternlogd $0x96, %ymm21, %ymm20, %ymm1
    vmovdqa64  %ymm22, %ymm2
    vpternlogd $0x96, %ymm24, %ymm23, %ymm2
    vmovdqa64  %ymm25, %ymm3
    vpternlogd $0x96, %ymm27, %ymm26, %ymm3
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    /* 16B: absorb t[1] (hi of ymm0^ymm1), t[2] (lo of ymm2^ymm3), t[3] (hi of ymm2^ymm3). */
    vpxord     %ymm1,  %ymm0,  %ymm0
    vpxord     %ymm3,  %ymm2,  %ymm2
    vextracti32x4 $1, %ymm0, %xmm4
    vextracti32x4 $1, %ymm2, %xmm5
    A256_UPD_REG xmm, 4
    A256_UPD_REG xmm, 2
    A256_UPD_REG xmm, 5
    jmp        \lbl_done\()_fin
\lbl_32:
    /* 32B: absorb x0[1], x1[1], x0[2], x1[2], x0[3], x1[3] into st0 (xmm16..21) */
    vextracti32x4 $1, %ymm0, %xmm4
    vextracti32x4 $1, %ymm1, %xmm5
    vextracti32x4 $1, %ymm2, %xmm28
    vextracti32x4 $1, %ymm3, %xmm29
    A256_UPD_REG xmm, 4
    A256_UPD_REG xmm, 5
    A256_UPD_REG xmm, 2
    A256_UPD_REG xmm, 3
    A256_UPD_REG xmm, 28
    A256_UPD_REG xmm, 29
\lbl_done\()_fin:
    movl       $4, %r10d
    A256_X6_FIN \tag_reg, \taglen_reg, %r10, %rax, \lbl_f32, \lbl_done
.endm

FUNC_BEGIN(turkey_aegis256x4_init_vaes)
    X4_256_INIT ARG2, ARG3
    X4_256_STORE ARG1
    WIPE_256_Y
    ret
FUNC_END(turkey_aegis256x4_init_vaes)

FUNC_BEGIN(turkey_aegis256x4_absorb_vaes)
    testq      ARG3, ARG3
    jz         .L_256x4a_ret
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
    WIPE_256_Y
.L_256x4a_ret:
    ret
FUNC_END(turkey_aegis256x4_absorb_vaes)

FUNC_BEGIN(turkey_aegis256x4_enc_vaes)
    testq      ARG4, ARG4
    jz         .L_256x4e_ret
    X4_256_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_256x4e_1
.p2align 5
.L_256x4e_4:
    X4_256_ENC_ROT 16,17,18,19,20,21, 28,29, 22,23,24,25,26,27, 30,31,  0, 1, ARG2,ARG3,   0
    X4_256_ENC_ROT  0,17,18,19,28,29, 20,21,  1,23,24,25,30,31, 26,27, 16,22, ARG2,ARG3,  64
    X4_256_ENC_ROT 16,17,18,19,20,21, 28,29, 22,23,24,25,26,27, 30,31,  0, 1, ARG2,ARG3, 128
    X4_256_ENC_ROT  0,17,18,19,28,29, 20,21,  1,23,24,25,30,31, 26,27, 16,22, ARG2,ARG3, 192
    addq       $256, ARG2
    addq       $256, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256x4e_4
.L_256x4e_1:
    testq      ARG4, ARG4
    jz         .L_256x4e_done
.L_256x4e_1l:
    X4_256_ENC_ONE ARG2, ARG3
    addq       $64, ARG2
    addq       $64, ARG3
    subq       $1, ARG4
    jnz        .L_256x4e_1l
.L_256x4e_done:
    X4_256_STORE ARG1
    WIPE_256_Y
.L_256x4e_ret:
    ret
FUNC_END(turkey_aegis256x4_enc_vaes)

FUNC_BEGIN(turkey_aegis256x4_dec_vaes)
    testq      ARG4, ARG4
    jz         .L_256x4d_ret
    X4_256_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_256x4d_1
.p2align 5
.L_256x4d_4:
    X4_256_DEC_ROT 16,17,18,19,20,21, 28,29, 22,23,24,25,26,27, 30,31,  0, 1, ARG2,ARG3,   0
    X4_256_DEC_ROT  0,17,18,19,28,29, 20,21,  1,23,24,25,30,31, 26,27, 16,22, ARG2,ARG3,  64
    X4_256_DEC_ROT 16,17,18,19,20,21, 28,29, 22,23,24,25,26,27, 30,31,  0, 1, ARG2,ARG3, 128
    X4_256_DEC_ROT  0,17,18,19,28,29, 20,21,  1,23,24,25,30,31, 26,27, 16,22, ARG2,ARG3, 192
    addq       $256, ARG2
    addq       $256, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256x4d_4
.L_256x4d_1:
    testq      ARG4, ARG4
    jz         .L_256x4d_done
.L_256x4d_1l:
    X4_256_DEC_ONE ARG2, ARG3
    addq       $64, ARG2
    addq       $64, ARG3
    subq       $1, ARG4
    jnz        .L_256x4d_1l
.L_256x4d_done:
    X4_256_STORE ARG1
    WIPE_256_Y
.L_256x4d_ret:
    ret
FUNC_END(turkey_aegis256x4_dec_vaes)

FUNC_BEGIN(turkey_aegis256x4_dec_partial_vaes)
    X4_256_LOAD ARG1
    movq       $-1, %rax
    bzhiq      ARG4, %rax, %rax
    kmovd      %eax, %k1
    shrq       $32, %rax
    kmovd      %eax, %k2
    vmovdqu8    0(ARG3), %ymm0{%k1}{z}
    vmovdqu8   32(ARG3), %ymm1{%k2}{z}
    vpandd     %ymm18, %ymm19, %ymm30
    vpandd     %ymm24, %ymm25, %ymm31
    vpternlogd $0x96, %ymm17, %ymm20, %ymm30
    vpternlogd $0x96, %ymm23, %ymm26, %ymm31
    vpternlogd $0x96, %ymm21, %ymm0,  %ymm30
    vpternlogd $0x96, %ymm27, %ymm1,  %ymm31
    vmovdqu8   %ymm30, %ymm30{%k1}{z}
    vmovdqu8   %ymm31, %ymm31{%k2}{z}
    vmovdqu8   %ymm30,  0(ARG2){%k1}
    vmovdqu8   %ymm31, 32(ARG2){%k2}
    X4_256_UPD_REGS 30, 31
    X4_256_STORE ARG1
    WIPE_256_Y
    ret
FUNC_END(turkey_aegis256x4_dec_partial_vaes)

FUNC_BEGIN(turkey_aegis256x4_finalize_vaes)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    X4_256_LOAD ARG1
    X4_256_FIN_AEAD ARG2, ARG3, ARG4, %r10, .L_256x4f_32, .L_256x4f_d
    X4_256_STORE ARG1
    WIPE_256_Y
    ret
FUNC_END(turkey_aegis256x4_finalize_vaes)

FUNC_BEGIN(turkey_aegis256x4_finalize_mac_vaes)
    X4_256_LOAD ARG1
    X4_256_FIN_MAC ARG2, ARG3, ARG4, .L_256x4fm_32, .L_256x4fm_f32, .L_256x4fm_d
    WIPE_256_Y
    ret
FUNC_END(turkey_aegis256x4_finalize_mac_vaes)

FUNC_BEGIN(turkey_aegis256x4_seal_oneshot_vaes)
    ONESHOT_PROLOGUE
    X4_256_INIT %rcx, %r8

    testq      %r12, %r12
    jz         .L_256x4s_pt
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
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovd      %eax, %k1
    shrq       $32, %rax
    kmovd      %eax, %k2
    vmovdqu8    0(%r9), %ymm0{%k1}{z}
    vmovdqu8   32(%r9), %ymm1{%k2}{z}
    X4_256_UPD_REGS 0, 1

.L_256x4s_pt:
    movq       %r13, %r10
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_256x4s_p1
.p2align 5
.L_256x4s_p4:
    X4_256_ENC_ROT 16,17,18,19,20,21, 28,29, 22,23,24,25,26,27, 30,31,  0, 1, %rdi,%rdx,   0
    X4_256_ENC_ROT  0,17,18,19,28,29, 20,21,  1,23,24,25,30,31, 26,27, 16,22, %rdi,%rdx,  64
    X4_256_ENC_ROT 16,17,18,19,20,21, 28,29, 22,23,24,25,26,27, 30,31,  0, 1, %rdi,%rdx, 128
    X4_256_ENC_ROT  0,17,18,19,28,29, 20,21,  1,23,24,25,30,31, 26,27, 16,22, %rdi,%rdx, 192
    addq       $256, %rdi
    addq       $256, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x4s_p4
.L_256x4s_p1:
    testq      %r10, %r10
    jz         .L_256x4s_pr
.L_256x4s_p1l:
    X4_256_ENC_ONE %rdi, %rdx
    addq       $64, %rdi
    addq       $64, %rdx
    subq       $1, %r10
    jnz        .L_256x4s_p1l
.L_256x4s_pr:
    movq       %r13, %r10
    andq       $63, %r10
    jz         .L_256x4s_fin
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovd      %eax, %k1
    shrq       $32, %rax
    kmovd      %eax, %k2
    vmovdqu8    0(%rdx), %ymm0{%k1}{z}
    vmovdqu8   32(%rdx), %ymm1{%k2}{z}
    vpandd     %ymm18, %ymm19, %ymm30
    vpandd     %ymm24, %ymm25, %ymm31
    vpternlogd $0x96, %ymm17, %ymm20, %ymm30
    vpternlogd $0x96, %ymm23, %ymm26, %ymm31
    vpternlogd $0x96, %ymm21, %ymm0,  %ymm30
    vpternlogd $0x96, %ymm27, %ymm1,  %ymm31
    vmovdqu8   %ymm30,  0(%rdi){%k1}
    vmovdqu8   %ymm31, 32(%rdi){%k2}
    X4_256_UPD_REGS 0, 1

.L_256x4s_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X4_256_FIN_AEAD %rsi, %r11, %r12, %r13, .L_256x4s_f32, .L_256x4s_fd
    WIPE_256_Y
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis256x4_seal_oneshot_vaes)

FUNC_BEGIN(turkey_aegis256x4_open_oneshot_vaes)
    ONESHOT_PROLOGUE
    X4_256_INIT %rcx, %r8

    testq      %r12, %r12
    jz         .L_256x4o_ct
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
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovd      %eax, %k1
    shrq       $32, %rax
    kmovd      %eax, %k2
    vmovdqu8    0(%r9), %ymm0{%k1}{z}
    vmovdqu8   32(%r9), %ymm1{%k2}{z}
    X4_256_UPD_REGS 0, 1

.L_256x4o_ct:
    movq       %r13, %r10
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_256x4o_p1
.p2align 5
.L_256x4o_p4:
    X4_256_DEC_ROT 16,17,18,19,20,21, 28,29, 22,23,24,25,26,27, 30,31,  0, 1, %rdi,%rdx,   0
    X4_256_DEC_ROT  0,17,18,19,28,29, 20,21,  1,23,24,25,30,31, 26,27, 16,22, %rdi,%rdx,  64
    X4_256_DEC_ROT 16,17,18,19,20,21, 28,29, 22,23,24,25,26,27, 30,31,  0, 1, %rdi,%rdx, 128
    X4_256_DEC_ROT  0,17,18,19,28,29, 20,21,  1,23,24,25,30,31, 26,27, 16,22, %rdi,%rdx, 192
    addq       $256, %rdi
    addq       $256, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x4o_p4
.L_256x4o_p1:
    testq      %r10, %r10
    jz         .L_256x4o_pr
.L_256x4o_p1l:
    X4_256_DEC_ONE %rdi, %rdx
    addq       $64, %rdi
    addq       $64, %rdx
    subq       $1, %r10
    jnz        .L_256x4o_p1l
.L_256x4o_pr:
    movq       %r13, %r10
    andq       $63, %r10
    jz         .L_256x4o_fin
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovd      %eax, %k1
    shrq       $32, %rax
    kmovd      %eax, %k2
    vmovdqu8    0(%rdx), %ymm0{%k1}{z}
    vmovdqu8   32(%rdx), %ymm1{%k2}{z}
    vpandd     %ymm18, %ymm19, %ymm30
    vpandd     %ymm24, %ymm25, %ymm31
    vpternlogd $0x96, %ymm17, %ymm20, %ymm30
    vpternlogd $0x96, %ymm23, %ymm26, %ymm31
    vpternlogd $0x96, %ymm21, %ymm0,  %ymm30
    vpternlogd $0x96, %ymm27, %ymm1,  %ymm31
    vmovdqu8   %ymm30, %ymm30{%k1}{z}
    vmovdqu8   %ymm31, %ymm31{%k2}{z}
    vmovdqu8   %ymm30,  0(%rdi){%k1}
    vmovdqu8   %ymm31, 32(%rdi){%k2}
    X4_256_UPD_REGS 30, 31

.L_256x4o_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X4_256_FIN_AEAD %rsi, %r11, %r12, %r13, .L_256x4o_f32, .L_256x4o_fd
    WIPE_256_Y
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis256x4_open_oneshot_vaes)

FUNC_BEGIN(turkey_aegis256x4_mac_oneshot_vaes)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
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
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovd      %eax, %k1
    shrq       $32, %rax
    kmovd      %eax, %k2
    vmovdqu8    0(ARG4), %ymm0{%k1}{z}
    vmovdqu8   32(ARG4), %ymm1{%k2}{z}
    X4_256_UPD_REGS 0, 1
.L_256x4m_fin:
    shlq       $3, %r11
    X4_256_FIN_MAC ARG2, ARG3, %r11, .L_256x4m_32, .L_256x4m_f32, .L_256x4m_d
    WIPE_256_Y
    ret
FUNC_END(turkey_aegis256x4_mac_oneshot_vaes)

/*
 * AEGIS-256X4 native 512-bit ZMM (Intel AVX-512 VAES and AMD Zen 5+).
 * Reuses A256_* macros with zmm16..31 only (zero legacy ymm0..15 dirtying, no vzeroupper).
 */

.macro X4Z_256_INIT key_reg, nonce_reg
    vbroadcasti32x4  0(\key_reg), %zmm24
    vbroadcasti32x4 16(\key_reg), %zmm25
    vbroadcasti32x4  0(\nonce_reg), %zmm26
    vbroadcasti32x4 16(\nonce_reg), %zmm27
    vbroadcasti32x4 .L_c0(%rip), %zmm19
    vbroadcasti32x4 .L_c1(%rip), %zmm18
    vmovdqa64  .L_ctx_x4a(%rip), %zmm28
    vpxord     %zmm26, %zmm24, %zmm26
    vpxord     %zmm27, %zmm25, %zmm27
    vmovdqa64  %zmm26, %zmm16
    vmovdqa64  %zmm27, %zmm17
    vpxord     %zmm19, %zmm24, %zmm20
    vpxord     %zmm18, %zmm25, %zmm21
    .rept 4
    .irp m,24,25,26,27
    vpxord     %zmm28, %zmm19, %zmm19
    vpxord     %zmm28, %zmm21, %zmm21
    A256_UPD_REG zmm, \m
    .endr
    .endr
.endm

.macro X4Z_256_FIN_AEAD tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    vmovq      \ad_bits, %xmm24
    vpinsrq    $1, \msg_bits, %xmm24, %xmm24
    vshufi64x2 $0x00, %zmm24, %zmm24, %zmm24
    vpxord     %zmm19, %zmm24, %zmm24
    .rept 7
    A256_UPD_REG zmm, 24
    .endr
    vmovdqa64  %zmm16, %zmm24
    vpternlogd $0x96, %zmm18, %zmm17, %zmm24
    vmovdqa64  %zmm19, %zmm25
    vpternlogd $0x96, %zmm21, %zmm20, %zmm25
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxord     %zmm25, %zmm24, %zmm24
    vextracti64x4 $1, %zmm24, %ymm25
    vpxord     %ymm25, %ymm24, %ymm24
    vextracti32x4 $1, %ymm24, %xmm25
    vpxord     %xmm25, %xmm24, %xmm24
    vmovdqu64  %xmm24, (\tag_reg)
    jmp        \lbl_done
\lbl_32:
    vextracti64x4 $1, %zmm24, %ymm26
    vpxord     %ymm26, %ymm24, %ymm24
    vextracti32x4 $1, %ymm24, %xmm26
    vpxord     %xmm26, %xmm24, %xmm24
    vextracti64x4 $1, %zmm25, %ymm27
    vpxord     %ymm27, %ymm25, %ymm25
    vextracti32x4 $1, %ymm25, %xmm27
    vpxord     %xmm27, %xmm25, %xmm25
    vmovdqu64  %xmm24,  0(\tag_reg)
    vmovdqu64  %xmm25, 16(\tag_reg)
\lbl_done:
.endm

.macro X4Z_256_FIN_MAC tag_reg, taglen_reg, data_bits, lbl_32, lbl_f32, lbl_done
    leaq       0(, \taglen_reg, 8), %rax
    vmovq      \data_bits, %xmm24
    vpinsrq    $1, %rax, %xmm24, %xmm24
    vshufi64x2 $0x00, %zmm24, %zmm24, %zmm24
    vpxord     %zmm19, %zmm24, %zmm24
    .rept 7
    A256_UPD_REG zmm, 24
    .endr
    vmovdqa64  %zmm16, %zmm24
    vpternlogd $0x96, %zmm18, %zmm17, %zmm24
    vmovdqa64  %zmm19, %zmm25
    vpternlogd $0x96, %zmm21, %zmm20, %zmm25
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vpxord     %zmm25, %zmm24, %zmm24
    vextracti32x4 $1, %zmm24, %xmm26
    vextracti32x4 $2, %zmm24, %xmm27
    vextracti32x4 $3, %zmm24, %xmm28
    A256_UPD_REG xmm, 26
    A256_UPD_REG xmm, 27
    A256_UPD_REG xmm, 28
    jmp        \lbl_done\()_fin
\lbl_32:
    vextracti32x4 $1, %zmm24, %xmm26
    vextracti32x4 $1, %zmm25, %xmm27
    vextracti32x4 $2, %zmm24, %xmm28
    vextracti32x4 $2, %zmm25, %xmm29
    vextracti32x4 $3, %zmm24, %xmm30
    vextracti32x4 $3, %zmm25, %xmm31
    A256_UPD_REG xmm, 26
    A256_UPD_REG xmm, 27
    A256_UPD_REG xmm, 28
    A256_UPD_REG xmm, 29
    A256_UPD_REG xmm, 30
    A256_UPD_REG xmm, 31
\lbl_done\()_fin:
    movl       $4, %r10d
    A256_X6_FIN \tag_reg, \taglen_reg, %r10, %rax, \lbl_f32, \lbl_done
.endm

FUNC_BEGIN(turkey_aegis256x4_init_vaes512)
    X4Z_256_INIT ARG2, ARG3
    A256_STORE zmm, 64, ARG1
    ret
FUNC_END(turkey_aegis256x4_init_vaes512)

FUNC_BEGIN(turkey_aegis256x4_absorb_vaes512)
    testq      ARG3, ARG3
    jz         .L_256x4za_ret
    A256_LOAD zmm, 64, ARG1
    cmpq       $4, ARG3
    jb         .L_256x4za_1
.p2align 5
.L_256x4za_4:
    A256_ABS_STEP zmm, ARG2,   0
    A256_ABS_STEP zmm, ARG2,  64
    A256_ABS_STEP zmm, ARG2, 128
    A256_ABS_STEP zmm, ARG2, 192
    addq       $256, ARG2
    subq       $4, ARG3
    cmpq       $4, ARG3
    jae        .L_256x4za_4
.L_256x4za_1:
    testq      ARG3, ARG3
    jz         .L_256x4za_done
.L_256x4za_1l:
    A256_ABS_STEP zmm, ARG2, 0
    addq       $64, ARG2
    subq       $1, ARG3
    jnz        .L_256x4za_1l
.L_256x4za_done:
    A256_STORE zmm, 64, ARG1
.L_256x4za_ret:
    ret
FUNC_END(turkey_aegis256x4_absorb_vaes512)

FUNC_BEGIN(turkey_aegis256x4_enc_vaes512)
    testq      ARG4, ARG4
    jz         .L_256x4ze_ret
    A256_LOAD zmm, 64, ARG1
    cmpq       $4, ARG4
    jb         .L_256x4ze_1
.p2align 5
.L_256x4ze_4:
    A256_ENC_ROT zmm, 16,17,18,19, 20,21, 22,23, 24, ARG2, ARG3,   0
    A256_ENC_ROT zmm, 24,17,18,19, 22,23, 20,21, 16, ARG2, ARG3,  64
    A256_ENC_ROT zmm, 16,17,18,19, 20,21, 22,23, 24, ARG2, ARG3, 128
    A256_ENC_ROT zmm, 24,17,18,19, 22,23, 20,21, 16, ARG2, ARG3, 192
    addq       $256, ARG2
    addq       $256, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256x4ze_4
.L_256x4ze_1:
    testq      ARG4, ARG4
    jz         .L_256x4ze_done
.L_256x4ze_1l:
    A256_ENC_ONE zmm, ARG2, ARG3, 0
    addq       $64, ARG2
    addq       $64, ARG3
    subq       $1, ARG4
    jnz        .L_256x4ze_1l
.L_256x4ze_done:
    A256_STORE zmm, 64, ARG1
.L_256x4ze_ret:
    ret
FUNC_END(turkey_aegis256x4_enc_vaes512)

FUNC_BEGIN(turkey_aegis256x4_dec_vaes512)
    testq      ARG4, ARG4
    jz         .L_256x4zd_ret
    A256_LOAD zmm, 64, ARG1
    cmpq       $4, ARG4
    jb         .L_256x4zd_1
.p2align 5
.L_256x4zd_4:
    A256_DEC_ROT zmm, 16,17,18,19, 20,21, 22,23, 24, ARG2, ARG3,   0
    A256_DEC_ROT zmm, 24,17,18,19, 22,23, 20,21, 16, ARG2, ARG3,  64
    A256_DEC_ROT zmm, 16,17,18,19, 20,21, 22,23, 24, ARG2, ARG3, 128
    A256_DEC_ROT zmm, 24,17,18,19, 22,23, 20,21, 16, ARG2, ARG3, 192
    addq       $256, ARG2
    addq       $256, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_256x4zd_4
.L_256x4zd_1:
    testq      ARG4, ARG4
    jz         .L_256x4zd_done
.L_256x4zd_1l:
    A256_DEC_ONE zmm, ARG2, ARG3, 0
    addq       $64, ARG2
    addq       $64, ARG3
    subq       $1, ARG4
    jnz        .L_256x4zd_1l
.L_256x4zd_done:
    A256_STORE zmm, 64, ARG1
.L_256x4zd_ret:
    ret
FUNC_END(turkey_aegis256x4_dec_vaes512)

FUNC_BEGIN(turkey_aegis256x4_dec_partial_vaes512)
    A256_LOAD zmm, 64, ARG1
    movq       $-1, %rax
    bzhiq      ARG4, %rax, %rax
    kmovq      %rax, %k1
    vmovdqu8   (ARG3), %zmm23{%k1}{z}
    vpandd     %zmm18, %zmm19, %zmm24
    vpternlogd $0x96, %zmm17, %zmm20, %zmm24
    vpternlogd $0x96, %zmm21, %zmm23, %zmm24
    vmovdqu8   %zmm24, %zmm24{%k1}{z}
    vmovdqu8   %zmm24, (ARG2){%k1}
    A256_UPD_REG zmm, 24
    A256_STORE zmm, 64, ARG1
    ret
FUNC_END(turkey_aegis256x4_dec_partial_vaes512)

FUNC_BEGIN(turkey_aegis256x4_finalize_vaes512)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    A256_LOAD zmm, 64, ARG1
    X4Z_256_FIN_AEAD ARG2, ARG3, ARG4, %r10, .L_256x4zf_32, .L_256x4zf_d
    A256_STORE zmm, 64, ARG1
    ret
FUNC_END(turkey_aegis256x4_finalize_vaes512)

FUNC_BEGIN(turkey_aegis256x4_finalize_mac_vaes512)
    A256_LOAD zmm, 64, ARG1
    X4Z_256_FIN_MAC ARG2, ARG3, ARG4, .L_256x4zfm_32, .L_256x4zfm_f32, .L_256x4zfm_d
    ret
FUNC_END(turkey_aegis256x4_finalize_mac_vaes512)

FUNC_BEGIN(turkey_aegis256x4_seal_oneshot_vaes512)
    ONESHOT_PROLOGUE
    X4Z_256_INIT %rcx, %r8

    testq      %r12, %r12
    jz         .L_256x4zs_pt
    movq       %r12, %r10
    shrq       $6, %r10
    jz         .L_256x4zs_ar
.p2align 5
.L_256x4zs_al:
    A256_ABS_STEP zmm, %r9, 0
    addq       $64, %r9
    subq       $1, %r10
    jnz        .L_256x4zs_al
.L_256x4zs_ar:
    movq       %r12, %r10
    andq       $63, %r10
    jz         .L_256x4zs_pt
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovq      %rax, %k1
    vmovdqu8   (%r9), %zmm23{%k1}{z}
    A256_UPD_REG zmm, 23

.L_256x4zs_pt:
    movq       %r13, %r10
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_256x4zs_p1
.p2align 5
.L_256x4zs_p4:
    A256_ENC_ROT zmm, 16,17,18,19, 20,21, 22,23, 24, %rdi, %rdx,   0
    A256_ENC_ROT zmm, 24,17,18,19, 22,23, 20,21, 16, %rdi, %rdx,  64
    A256_ENC_ROT zmm, 16,17,18,19, 20,21, 22,23, 24, %rdi, %rdx, 128
    A256_ENC_ROT zmm, 24,17,18,19, 22,23, 20,21, 16, %rdi, %rdx, 192
    addq       $256, %rdi
    addq       $256, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x4zs_p4
.L_256x4zs_p1:
    testq      %r10, %r10
    jz         .L_256x4zs_pr
.L_256x4zs_p1l:
    A256_ENC_ONE zmm, %rdi, %rdx, 0
    addq       $64, %rdi
    addq       $64, %rdx
    subq       $1, %r10
    jnz        .L_256x4zs_p1l
.L_256x4zs_pr:
    movq       %r13, %r10
    andq       $63, %r10
    jz         .L_256x4zs_fin
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovq      %rax, %k1
    vmovdqu8   (%rdx), %zmm23{%k1}{z}
    vpandd     %zmm18, %zmm19, %zmm24
    vpternlogd $0x96, %zmm17, %zmm20, %zmm24
    vpternlogd $0x96, %zmm21, %zmm23, %zmm24
    vmovdqu8   %zmm24, (%rdi){%k1}
    A256_UPD_REG zmm, 23

.L_256x4zs_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X4Z_256_FIN_AEAD %rsi, %r11, %r12, %r13, .L_256x4zs_f32, .L_256x4zs_fd
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis256x4_seal_oneshot_vaes512)

FUNC_BEGIN(turkey_aegis256x4_open_oneshot_vaes512)
    ONESHOT_PROLOGUE
    X4Z_256_INIT %rcx, %r8

    testq      %r12, %r12
    jz         .L_256x4zo_ct
    movq       %r12, %r10
    shrq       $6, %r10
    jz         .L_256x4zo_ar
.p2align 5
.L_256x4zo_al:
    A256_ABS_STEP zmm, %r9, 0
    addq       $64, %r9
    subq       $1, %r10
    jnz        .L_256x4zo_al
.L_256x4zo_ar:
    movq       %r12, %r10
    andq       $63, %r10
    jz         .L_256x4zo_ct
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovq      %rax, %k1
    vmovdqu8   (%r9), %zmm23{%k1}{z}
    A256_UPD_REG zmm, 23

.L_256x4zo_ct:
    movq       %r13, %r10
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_256x4zo_p1
.p2align 5
.L_256x4zo_p4:
    A256_DEC_ROT zmm, 16,17,18,19, 20,21, 22,23, 24, %rdi, %rdx,   0
    A256_DEC_ROT zmm, 24,17,18,19, 22,23, 20,21, 16, %rdi, %rdx,  64
    A256_DEC_ROT zmm, 16,17,18,19, 20,21, 22,23, 24, %rdi, %rdx, 128
    A256_DEC_ROT zmm, 24,17,18,19, 22,23, 20,21, 16, %rdi, %rdx, 192
    addq       $256, %rdi
    addq       $256, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x4zo_p4
.L_256x4zo_p1:
    testq      %r10, %r10
    jz         .L_256x4zo_pr
.L_256x4zo_p1l:
    A256_DEC_ONE zmm, %rdi, %rdx, 0
    addq       $64, %rdi
    addq       $64, %rdx
    subq       $1, %r10
    jnz        .L_256x4zo_p1l
.L_256x4zo_pr:
    movq       %r13, %r10
    andq       $63, %r10
    jz         .L_256x4zo_fin
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovq      %rax, %k1
    vmovdqu8   (%rdx), %zmm23{%k1}{z}
    vpandd     %zmm18, %zmm19, %zmm24
    vpternlogd $0x96, %zmm17, %zmm20, %zmm24
    vpternlogd $0x96, %zmm21, %zmm23, %zmm24
    vmovdqu8   %zmm24, %zmm24{%k1}{z}
    vmovdqu8   %zmm24, (%rdi){%k1}
    A256_UPD_REG zmm, 24

.L_256x4zo_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X4Z_256_FIN_AEAD %rsi, %r11, %r12, %r13, .L_256x4zo_f32, .L_256x4zo_fd
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis256x4_open_oneshot_vaes512)

FUNC_BEGIN(turkey_aegis256x4_mac_oneshot_vaes512)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    movq       %r10, %r11
    A256_LOAD zmm, 64, ARG1
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_256x4zm_1
.p2align 5
.L_256x4zm_4:
    A256_ABS_STEP zmm, ARG4,   0
    A256_ABS_STEP zmm, ARG4,  64
    A256_ABS_STEP zmm, ARG4, 128
    A256_ABS_STEP zmm, ARG4, 192
    addq       $256, ARG4
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_256x4zm_4
.L_256x4zm_1:
    testq      %r10, %r10
    jz         .L_256x4zm_rem
.L_256x4zm_1l:
    A256_ABS_STEP zmm, ARG4, 0
    addq       $64, ARG4
    subq       $1, %r10
    jnz        .L_256x4zm_1l
.L_256x4zm_rem:
    movq       %r11, %r10
    andq       $63, %r10
    jz         .L_256x4zm_fin
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovq      %rax, %k1
    vmovdqu8   (ARG4), %zmm23{%k1}{z}
    A256_UPD_REG zmm, 23
.L_256x4zm_fin:
    shlq       $3, %r11
    X4Z_256_FIN_MAC ARG2, ARG3, %r11, .L_256x4zm_32, .L_256x4zm_f32, .L_256x4zm_d
    ret
FUNC_END(turkey_aegis256x4_mac_oneshot_vaes512)

NOTE_GNU_STACK
