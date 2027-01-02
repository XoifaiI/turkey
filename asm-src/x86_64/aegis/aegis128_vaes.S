/*
 * aegis128_vaes.S - AEGIS-128L, AEGIS-128X2 and AEGIS-128X4 (RFC 10032) with VAES and
 * AVX-512F/VL/BW/DQ (MIT OR Apache-2.0).
 *
 * Only volatile vector registers are used (ymm0..5, ymm16..31): no function keeps data on the
 * stack or saves xmm6..15 on Win64.
 * AEGIS-128X4 uses 16 YMM registers instead of 8 ZMM: 256-bit VAES is faster on Zen 4.
 *
 * State layouts (64-byte aligned):
 *   aegis128l_state_t  : s[0..7][16]  (128 B, stride 16)
 *   aegis128x2_state_t : s[0..7][32]  (256 B, stride 32)
 *   aegis128x4_state_t : s[0..7][64]  (512 B, stride 64: pairA=+0, pairB=+32)
 *
 * Register maps:
 *   128L, 4 YMM  : ymm16..19 = [S0,S4]..[S3,S7], ymm20..22 = scratch
 *   128L, 8 XMM  : xmm16..23 = S0..S7, xmm24..25 = scratch (absorb, MAC above 512 B)
 *   128X2, 8 YMM : ymm16..23 = S0..S7, ymm24..28 = free registers of the rotation, m0..m1
 *   128X4, 16 YMM: ymm16..23 = pairA S0..S7, ymm24..31 = pairB S0..S7,
 *                  ymm0..2 = free registers of the rotation, ymm3..4 = m0, m1, ymm5 = scratch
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

/* EVEX ymm16..31 never dirty legacy ymm0..15, so only 128X4 (ymm0..5) needs vzeroupper. */
.macro WIPE_128L_Y4
.endm

.macro WIPE_128L_X8
.endm

.macro WIPE_128X2
.endm

.macro WIPE_128X4
    vzeroupper
.endm

/*
 * Prologue and epilogue shared by the 9-argument oneshot functions (no data stack).
 * After it: rdi=out, rsi=tag, r11=tag_len, rcx=key, r8=nonce, r9=aad, r12=aad_len, rdx=in,
 * r13=len. Clobbers rax, r10.
 */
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

/* AEGIS-128L (VAES + AVX-512VL) */

.macro L128_Y4_LOAD base
    vmovdqu64   0(\base), %xmm16
    vinserti32x4 $1,  64(\base), %ymm16, %ymm16
    vmovdqu64  16(\base), %xmm17
    vinserti32x4 $1,  80(\base), %ymm17, %ymm17
    vmovdqu64  32(\base), %xmm18
    vinserti32x4 $1,  96(\base), %ymm18, %ymm18
    vmovdqu64  48(\base), %xmm19
    vinserti32x4 $1, 112(\base), %ymm19, %ymm19
.endm

.macro L128_Y4_STORE base
    vmovdqu64  %xmm16,   0(\base)
    vextracti32x4 $1, %ymm16,  64(\base)
    vmovdqu64  %xmm17,  16(\base)
    vextracti32x4 $1, %ymm17,  80(\base)
    vmovdqu64  %xmm18,  32(\base)
    vextracti32x4 $1, %ymm18,  96(\base)
    vmovdqu64  %xmm19,  48(\base)
    vextracti32x4 $1, %ymm19, 112(\base)
.endm

/* 4-YMM update: y0..y3 in ymm16..19, m in ymm_m, scratch ymm21. */
.macro L128_Y4_UPD mreg
    vshufi64x2 $0x01, %ymm19, %ymm19, %ymm21
    vaesenc    %ymm\mreg, %ymm21, %ymm21
    vaesenc    %ymm19, %ymm18, %ymm19
    vaesenc    %ymm18, %ymm17, %ymm18
    vaesenc    %ymm17, %ymm16, %ymm17
    vpxord     %ymm21, %ymm16, %ymm16
.endm

.macro L128_Y4_ENC_STEP outp, inp, off
    vmovdqu64  (\off)(\inp), %ymm20
    vshufi64x2 $0x01, %ymm19, %ymm19, %ymm21
    vshufi64x2 $0x01, %ymm18, %ymm18, %ymm22
    vaesenc    %ymm20, %ymm21, %ymm21
    vpternlogd $0x78, %ymm19, %ymm18, %ymm22
    vpternlogd $0x96, %ymm20, %ymm17, %ymm22
    vmovdqu64  %ymm22, (\off)(\outp)
    vaesenc    %ymm19, %ymm18, %ymm19
    vaesenc    %ymm18, %ymm17, %ymm18
    vaesenc    %ymm17, %ymm16, %ymm17
    vpxord     %ymm21, %ymm16, %ymm16
.endm

.macro L128_Y4_DEC_STEP outp, inp, off
    vmovdqu64  (\off)(\inp), %ymm20
    vshufi64x2 $0x01, %ymm19, %ymm19, %ymm21
    vshufi64x2 $0x01, %ymm18, %ymm18, %ymm22
    vaesenc    %ymm16, %ymm21, %ymm21
    vpternlogd $0x78, %ymm19, %ymm18, %ymm22
    vpternlogd $0x96, %ymm20, %ymm17, %ymm22
    vmovdqu64  %ymm22, (\off)(\outp)
    vaesenc    %ymm19, %ymm18, %ymm19
    vaesenc    %ymm18, %ymm17, %ymm18
    vaesenc    %ymm17, %ymm16, %ymm17
    vpxord     %ymm22, %ymm21, %ymm16
.endm

/* Build 128L state in ymm16..19 from (key_reg, nonce_reg). Clobbers ymm20..24. */
.macro L128_Y4_INIT key_reg, nonce_reg
    vmovdqu64  (\key_reg), %xmm20
    vmovdqu64  (\nonce_reg), %xmm21
    vpxord     %xmm21, %xmm20, %xmm16
    vinserti32x4 $1, %xmm16, %ymm16, %ymm16
    vmovdqa64  .L_c0(%rip), %xmm22
    vmovdqa64  .L_c1(%rip), %xmm23
    vpxord     %xmm22, %xmm20, %xmm24
    vinserti32x4 $1, %xmm24, %ymm23, %ymm17
    vpxord     %xmm23, %xmm20, %xmm24
    vinserti32x4 $1, %xmm24, %ymm22, %ymm18
    vmovdqa64  %ymm17, %ymm19
    vinserti32x4 $1, %xmm20, %ymm21, %ymm20
    .rept 10
    L128_Y4_UPD 20
    .endr
.endm

/* Finalize 128L in ymm16..19 -> store tag to (tag_reg), length taglen_reg. */
.macro L128_Y4_FIN tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    vmovq      \ad_bits, %xmm20
    vpinsrq    $1, \msg_bits, %xmm20, %xmm20
    vpxord     %xmm18, %xmm20, %xmm20
    vinserti32x4 $1, %xmm20, %ymm20, %ymm20
    .rept 7
    L128_Y4_UPD 20
    .endr
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vmovdqa64  %ymm16, %ymm20
    vpternlogd $0x96, %ymm18, %ymm17, %ymm20
    vextracti32x4 $1, %ymm20, %xmm21
    vpternlogd $0x96, %xmm19, %xmm21, %xmm20
    vmovdqu64  %xmm20, (\tag_reg)
    jmp        \lbl_done
\lbl_32:
    vpxord     %ymm17, %ymm16, %ymm20
    vpxord     %ymm19, %ymm18, %ymm21
    vpxord     %ymm21, %ymm20, %ymm20
    vmovdqu64  %ymm20, (\tag_reg)
\lbl_done:
.endm

/* 8-XMM single-step absorb update in xmm16..23 from (src_reg + off). */
.macro L128_X8_ABS_STEP src_reg, off
    vmovdqu64  (\off)(\src_reg), %xmm24
    vmovdqu64  (\off+16)(\src_reg), %xmm25
    vaesenc    %xmm24, %xmm23, %xmm24
    vaesenc    %xmm25, %xmm19, %xmm25
    vaesenc    %xmm23, %xmm22, %xmm23
    vaesenc    %xmm19, %xmm18, %xmm19
    vaesenc    %xmm22, %xmm21, %xmm22
    vaesenc    %xmm18, %xmm17, %xmm18
    vaesenc    %xmm21, %xmm20, %xmm21
    vaesenc    %xmm17, %xmm16, %xmm17
    vpxord     %xmm24, %xmm16, %xmm16
    vpxord     %xmm25, %xmm20, %xmm20
.endm

/* 8-XMM update with register inputs m0, m1 (clobbers xmm24, xmm25). */
.macro L128_X8_UPD_REG m0, m1
    vaesenc    %xmm\m0, %xmm23, %xmm24
    vaesenc    %xmm\m1, %xmm19, %xmm25
    vaesenc    %xmm23, %xmm22, %xmm23
    vaesenc    %xmm19, %xmm18, %xmm19
    vaesenc    %xmm22, %xmm21, %xmm22
    vaesenc    %xmm18, %xmm17, %xmm18
    vaesenc    %xmm21, %xmm20, %xmm21
    vaesenc    %xmm17, %xmm16, %xmm17
    vpxord     %xmm24, %xmm16, %xmm16
    vpxord     %xmm25, %xmm20, %xmm20
.endm

/* 8-XMM init (no cross-lane vshufi64x2): S0..S7 in xmm16..23. Clobbers xmm24..27. */
.macro L128_X8_INIT key_reg, nonce_reg
    vmovdqu64  (\key_reg), %xmm27
    vmovdqu64  (\nonce_reg), %xmm26
    vpxord     %xmm26, %xmm27, %xmm16
    vmovdqa64  .L_c0(%rip), %xmm18
    vmovdqa64  .L_c1(%rip), %xmm17
    vmovdqa64  %xmm17, %xmm19
    vmovdqa64  %xmm16, %xmm20
    vpxord     %xmm18, %xmm27, %xmm21
    vpxord     %xmm17, %xmm27, %xmm22
    vmovdqa64  %xmm21, %xmm23
    .rept 10
    L128_X8_UPD_REG 26, 27
    .endr
.endm

FUNC_BEGIN(turkey_aegis128l_init_vaes)
    L128_X8_INIT ARG2, ARG3
    vmovdqu64  %xmm16,   0(ARG1)
    vmovdqu64  %xmm17,  16(ARG1)
    vmovdqu64  %xmm18,  32(ARG1)
    vmovdqu64  %xmm19,  48(ARG1)
    vmovdqu64  %xmm20,  64(ARG1)
    vmovdqu64  %xmm21,  80(ARG1)
    vmovdqu64  %xmm22,  96(ARG1)
    vmovdqu64  %xmm23, 112(ARG1)
    WIPE_128L_X8
    ret
FUNC_END(turkey_aegis128l_init_vaes)

FUNC_BEGIN(turkey_aegis128l_absorb_vaes)
    testq      ARG3, ARG3
    jz         .L_128l_abs_ret
    vmovdqu64    0(ARG1), %xmm16
    vmovdqu64   16(ARG1), %xmm17
    vmovdqu64   32(ARG1), %xmm18
    vmovdqu64   48(ARG1), %xmm19
    vmovdqu64   64(ARG1), %xmm20
    vmovdqu64   80(ARG1), %xmm21
    vmovdqu64   96(ARG1), %xmm22
    vmovdqu64  112(ARG1), %xmm23
    cmpq       $4, ARG3
    jb         .L_128l_abs_1
.p2align 5
.L_128l_abs_4:
    L128_X8_ABS_STEP ARG2,  0
    L128_X8_ABS_STEP ARG2, 32
    L128_X8_ABS_STEP ARG2, 64
    L128_X8_ABS_STEP ARG2, 96
    addq       $128, ARG2
    subq       $4, ARG3
    cmpq       $4, ARG3
    jae        .L_128l_abs_4
.L_128l_abs_1:
    testq      ARG3, ARG3
    jz         .L_128l_abs_done
.L_128l_abs_1l:
    L128_X8_ABS_STEP ARG2, 0
    addq       $32, ARG2
    subq       $1, ARG3
    jnz        .L_128l_abs_1l
.L_128l_abs_done:
    vmovdqu64  %xmm16,   0(ARG1)
    vmovdqu64  %xmm17,  16(ARG1)
    vmovdqu64  %xmm18,  32(ARG1)
    vmovdqu64  %xmm19,  48(ARG1)
    vmovdqu64  %xmm20,  64(ARG1)
    vmovdqu64  %xmm21,  80(ARG1)
    vmovdqu64  %xmm22,  96(ARG1)
    vmovdqu64  %xmm23, 112(ARG1)
    WIPE_128L_X8
.L_128l_abs_ret:
    ret
FUNC_END(turkey_aegis128l_absorb_vaes)

FUNC_BEGIN(turkey_aegis128l_enc_vaes)
    testq      ARG4, ARG4
    jz         .L_128l_enc_ret
    L128_Y4_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_128l_enc_1
.p2align 5
.L_128l_enc_4:
    L128_Y4_ENC_STEP ARG2, ARG3,  0
    L128_Y4_ENC_STEP ARG2, ARG3, 32
    L128_Y4_ENC_STEP ARG2, ARG3, 64
    L128_Y4_ENC_STEP ARG2, ARG3, 96
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_128l_enc_4
.L_128l_enc_1:
    testq      ARG4, ARG4
    jz         .L_128l_enc_done
.L_128l_enc_1l:
    L128_Y4_ENC_STEP ARG2, ARG3, 0
    addq       $32, ARG2
    addq       $32, ARG3
    subq       $1, ARG4
    jnz        .L_128l_enc_1l
.L_128l_enc_done:
    L128_Y4_STORE ARG1
    WIPE_128L_Y4
.L_128l_enc_ret:
    ret
FUNC_END(turkey_aegis128l_enc_vaes)

FUNC_BEGIN(turkey_aegis128l_dec_vaes)
    testq      ARG4, ARG4
    jz         .L_128l_dec_ret
    L128_Y4_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_128l_dec_1
.p2align 5
.L_128l_dec_4:
    L128_Y4_DEC_STEP ARG2, ARG3,  0
    L128_Y4_DEC_STEP ARG2, ARG3, 32
    L128_Y4_DEC_STEP ARG2, ARG3, 64
    L128_Y4_DEC_STEP ARG2, ARG3, 96
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_128l_dec_4
.L_128l_dec_1:
    testq      ARG4, ARG4
    jz         .L_128l_dec_done
.L_128l_dec_1l:
    L128_Y4_DEC_STEP ARG2, ARG3, 0
    addq       $32, ARG2
    addq       $32, ARG3
    subq       $1, ARG4
    jnz        .L_128l_dec_1l
.L_128l_dec_done:
    L128_Y4_STORE ARG1
    WIPE_128L_Y4
.L_128l_dec_ret:
    ret
FUNC_END(turkey_aegis128l_dec_vaes)

FUNC_BEGIN(turkey_aegis128l_dec_partial_vaes)
    L128_Y4_LOAD ARG1
    movl       $-1, %eax
    bzhiq      ARG4, %rax, %rax
    kmovd      %eax, %k1
    vmovdqu8   (ARG3), %ymm20{%k1}{z}
    vshufi64x2 $0x01, %ymm18, %ymm18, %ymm22
    vpternlogd $0x78, %ymm19, %ymm18, %ymm22
    vpternlogd $0x96, %ymm20, %ymm17, %ymm22
    vmovdqu8   %ymm22, %ymm20{%k1}{z}
    vmovdqu8   %ymm20, (ARG2){%k1}
    L128_Y4_UPD 20
    L128_Y4_STORE ARG1
    WIPE_128L_Y4
    ret
FUNC_END(turkey_aegis128l_dec_partial_vaes)

FUNC_BEGIN(turkey_aegis128l_finalize_vaes)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    L128_Y4_LOAD ARG1
    L128_Y4_FIN ARG2, ARG3, ARG4, %r10, .L_128l_f32, .L_128l_fd
    L128_Y4_STORE ARG1
    WIPE_128L_Y4
    ret
FUNC_END(turkey_aegis128l_finalize_vaes)

FUNC_BEGIN(turkey_aegis128l_finalize_mac_vaes)
    leaq       0(, ARG3, 8), %r10
    L128_Y4_LOAD ARG1
    L128_Y4_FIN ARG2, ARG3, ARG4, %r10, .L_128l_fm32, .L_128l_fmd
    L128_Y4_STORE ARG1
    WIPE_128L_Y4
    ret
FUNC_END(turkey_aegis128l_finalize_mac_vaes)

FUNC_BEGIN(turkey_aegis128l_seal_oneshot_vaes)
    ONESHOT_PROLOGUE
    L128_Y4_INIT %rcx, %r8

    /* Absorb AAD (%r9, %r12) */
    testq      %r12, %r12
    jz         .L_128ls_pt
    movq       %r12, %r10
    shrq       $5, %r10
    jz         .L_128ls_ar
.p2align 5
.L_128ls_al:
    vmovdqu64  (%r9), %ymm20
    L128_Y4_UPD 20
    addq       $32, %r9
    subq       $1, %r10
    jnz        .L_128ls_al
.L_128ls_ar:
    movq       %r12, %r10
    andl       $31, %r10d
    jz         .L_128ls_pt
    movl       $-1, %eax
    bzhil      %r10d, %eax, %eax
    kmovd      %eax, %k1
    vmovdqu8   (%r9), %ymm20{%k1}{z}
    L128_Y4_UPD 20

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
    andl       $31, %r10d
    jz         .L_128ls_fin
    movl       $-1, %eax
    bzhil      %r10d, %eax, %eax
    kmovd      %eax, %k1
    vmovdqu8   (%rdx), %ymm20{%k1}{z}
    vshufi64x2 $0x01, %ymm18, %ymm18, %ymm22
    vpternlogd $0x78, %ymm19, %ymm18, %ymm22
    vpternlogd $0x96, %ymm20, %ymm17, %ymm22
    vmovdqu8   %ymm22, (%rdi){%k1}
    L128_Y4_UPD 20

.L_128ls_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    L128_Y4_FIN %rsi, %r11, %r12, %r13, .L_128ls_f32, .L_128ls_fd
    WIPE_128L_Y4
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis128l_seal_oneshot_vaes)

FUNC_BEGIN(turkey_aegis128l_open_oneshot_vaes)
    ONESHOT_PROLOGUE
    L128_Y4_INIT %rcx, %r8

    testq      %r12, %r12
    jz         .L_128lo_ct
    movq       %r12, %r10
    shrq       $5, %r10
    jz         .L_128lo_ar
.p2align 5
.L_128lo_al:
    vmovdqu64  (%r9), %ymm20
    L128_Y4_UPD 20
    addq       $32, %r9
    subq       $1, %r10
    jnz        .L_128lo_al
.L_128lo_ar:
    movq       %r12, %r10
    andl       $31, %r10d
    jz         .L_128lo_ct
    movl       $-1, %eax
    bzhil      %r10d, %eax, %eax
    kmovd      %eax, %k1
    vmovdqu8   (%r9), %ymm20{%k1}{z}
    L128_Y4_UPD 20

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
    andl       $31, %r10d
    jz         .L_128lo_fin
    movl       $-1, %eax
    bzhil      %r10d, %eax, %eax
    kmovd      %eax, %k1
    vmovdqu8   (%rdx), %ymm20{%k1}{z}
    vshufi64x2 $0x01, %ymm18, %ymm18, %ymm22
    vpternlogd $0x78, %ymm19, %ymm18, %ymm22
    vpternlogd $0x96, %ymm20, %ymm17, %ymm22
    vmovdqu8   %ymm22, %ymm20{%k1}{z}
    vmovdqu8   %ymm20, (%rdi){%k1}
    L128_Y4_UPD 20

.L_128lo_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    L128_Y4_FIN %rsi, %r11, %r12, %r13, .L_128lo_f32, .L_128lo_fd
    WIPE_128L_Y4
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis128l_open_oneshot_vaes)

/* mac_oneshot(init_st, tag, tag_len, data, data_len); no stack, no pushes. */
FUNC_BEGIN(turkey_aegis128l_mac_oneshot_vaes)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    movq       %r10, %r11
    cmpq       $512, %r10
    ja         .L_128lm_big

    /* Up to 512 B: 4 YMM throughout. */
    L128_Y4_LOAD ARG1
    shrq       $5, %r10
    jz         .L_128lm_sr
.p2align 5
.L_128lm_sl:
    vmovdqu64  (ARG4), %ymm20
    L128_Y4_UPD 20
    addq       $32, ARG4
    subq       $1, %r10
    jnz        .L_128lm_sl
.L_128lm_sr:
    movl       %r11d, %eax
    andl       $31, %eax
    jz         .L_128lm_sf
    movl       $-1, %r10d
    bzhil      %eax, %r10d, %eax
    kmovd      %eax, %k1
    vmovdqu8   (ARG4), %ymm20{%k1}{z}
    L128_Y4_UPD 20
.L_128lm_sf:
    shlq       $3, %r11
    leaq       0(, ARG3, 8), %r10
    L128_Y4_FIN ARG2, ARG3, %r11, %r10, .L_128lm_sf32, .L_128lm_sfd
    WIPE_128L_Y4
    ret

.p2align 5
.L_128lm_big:
    /* Above 512 B: 8-XMM absorb, then the 4-YMM finalize. */
    vmovdqu64    0(ARG1), %xmm16
    vmovdqu64   16(ARG1), %xmm17
    vmovdqu64   32(ARG1), %xmm18
    vmovdqu64   48(ARG1), %xmm19
    vmovdqu64   64(ARG1), %xmm20
    vmovdqu64   80(ARG1), %xmm21
    vmovdqu64   96(ARG1), %xmm22
    vmovdqu64  112(ARG1), %xmm23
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
    movl       %r11d, %eax
    andl       $31, %eax
    jz         .L_128lm_bf
    movl       $-1, %r10d
    bzhil      %eax, %r10d, %eax
    kmovd      %eax, %k1
    vmovdqu8   (ARG4), %ymm24{%k1}{z}
    vextracti32x4 $1, %ymm24, %xmm25
    L128_X8_UPD_REG 24, 25
.L_128lm_bf:
    /* Pack xmm16..23 into ymm16..19 for the 4-YMM finalize. */
    vinserti32x4 $1, %xmm20, %ymm16, %ymm16
    vinserti32x4 $1, %xmm21, %ymm17, %ymm17
    vinserti32x4 $1, %xmm22, %ymm18, %ymm18
    vinserti32x4 $1, %xmm23, %ymm19, %ymm19
    shlq       $3, %r11
    leaq       0(, ARG3, 8), %r10
    L128_Y4_FIN ARG2, ARG3, %r11, %r10, .L_128lm_bf32, .L_128lm_bfd
    WIPE_128L_Y4
    ret
FUNC_END(turkey_aegis128l_mac_oneshot_vaes)

/* AEGIS-128X2 (8 YMM, period-2 register rotation) */

.macro X2_LOAD base
    vmovdqu64    0(\base), %ymm16
    vmovdqu64   32(\base), %ymm17
    vmovdqu64   64(\base), %ymm18
    vmovdqu64   96(\base), %ymm19
    vmovdqu64  128(\base), %ymm20
    vmovdqu64  160(\base), %ymm21
    vmovdqu64  192(\base), %ymm22
    vmovdqu64  224(\base), %ymm23
.endm

.macro X2_STORE base
    vmovdqu64  %ymm16,   0(\base)
    vmovdqu64  %ymm17,  32(\base)
    vmovdqu64  %ymm18,  64(\base)
    vmovdqu64  %ymm19,  96(\base)
    vmovdqu64  %ymm20, 128(\base)
    vmovdqu64  %ymm21, 160(\base)
    vmovdqu64  %ymm22, 192(\base)
    vmovdqu64  %ymm23, 224(\base)
.endm

.macro X2_UPD_REG m0, m1
    vaesenc    %ymm\m0, %ymm23, %ymm24
    vaesenc    %ymm\m1, %ymm19, %ymm25
    vaesenc    %ymm23, %ymm22, %ymm23
    vaesenc    %ymm19, %ymm18, %ymm19
    vaesenc    %ymm22, %ymm21, %ymm22
    vaesenc    %ymm18, %ymm17, %ymm18
    vaesenc    %ymm21, %ymm20, %ymm21
    vaesenc    %ymm17, %ymm16, %ymm17
    vpxord     %ymm24, %ymm16, %ymm16
    vpxord     %ymm25, %ymm20, %ymm20
.endm

.macro X2_ABS_STEP src_reg, off
    vmovdqu64  (\off)(\src_reg), %ymm24
    vmovdqu64  (\off+32)(\src_reg), %ymm25
    vaesenc    %ymm24, %ymm23, %ymm24
    vaesenc    %ymm25, %ymm19, %ymm25
    vaesenc    %ymm23, %ymm22, %ymm23
    vaesenc    %ymm19, %ymm18, %ymm19
    vaesenc    %ymm22, %ymm21, %ymm22
    vaesenc    %ymm18, %ymm17, %ymm18
    vaesenc    %ymm21, %ymm20, %ymm21
    vaesenc    %ymm17, %ymm16, %ymm17
    vpxord     %ymm24, %ymm16, %ymm16
    vpxord     %ymm25, %ymm20, %ymm20
.endm

/* One 128X2 encrypt/decrypt step; swaps (s0,s4) with (m0,m1) and (s5..7) with (n5..7). */
.macro X2_ENC_ROT s0,s1,s2,s3,s4,s5,s6,s7, n5,n6,n7, m0,m1, outp, inp, off
    vmovdqu64  (\off)(\inp), %ymm\m0
    vmovdqu64  (\off+32)(\inp), %ymm\m1
    vaesenc    %ymm\s6, %ymm\s5, %ymm\n6
    vaesenc    %ymm\s5, %ymm\s4, %ymm\n5
    vpternlogd $0x78, %ymm\s7, %ymm\s6, %ymm\s5
    vaesenc    %ymm\s7, %ymm\s6, %ymm\n7
    vpternlogd $0x78, %ymm\s3, %ymm\s2, %ymm\s6
    vpternlogd $0x96, %ymm\m0, %ymm\s1, %ymm\s6
    vmovdqu64  %ymm\s6, (\off)(\outp)
    vpternlogd $0x96, %ymm\m1, %ymm\s2, %ymm\s5
    vmovdqu64  %ymm\s5, (\off+32)(\outp)
    vaesenc    %ymm\m0, %ymm\s7, %ymm\m0
    vaesenc    %ymm\m1, %ymm\s3, %ymm\m1
    vpxord     %ymm\s0, %ymm\m0, %ymm\m0
    vpxord     %ymm\s4, %ymm\m1, %ymm\m1
    vaesenc    %ymm\s3, %ymm\s2, %ymm\s3
    vaesenc    %ymm\s2, %ymm\s1, %ymm\s2
    vaesenc    %ymm\s1, %ymm\s0, %ymm\s1
.endm

.macro X2_DEC_ROT s0,s1,s2,s3,s4,s5,s6,s7, n5,n6,n7, n0,n4, outp, inp, off
    vmovdqu64  (\off)(\inp), %ymm29
    vmovdqu64  (\off+32)(\inp), %ymm30
    vaesenc    %ymm\s0, %ymm\s7, %ymm\n0
    vaesenc    %ymm\s4, %ymm\s3, %ymm\n4
    vaesenc    %ymm\s6, %ymm\s5, %ymm\n6
    vaesenc    %ymm\s5, %ymm\s4, %ymm\n5
    vpternlogd $0x78, %ymm\s7, %ymm\s6, %ymm\s5
    vaesenc    %ymm\s7, %ymm\s6, %ymm\n7
    vpternlogd $0x78, %ymm\s3, %ymm\s2, %ymm\s6
    vpternlogd $0x96, %ymm29, %ymm\s1, %ymm\s6
    vpternlogd $0x96, %ymm30, %ymm\s2, %ymm\s5
    vmovdqu64  %ymm\s6, (\off)(\outp)
    vmovdqu64  %ymm\s5, (\off+32)(\outp)
    vpxord     %ymm\s6, %ymm\n0, %ymm\n0
    vpxord     %ymm\s5, %ymm\n4, %ymm\n4
    vaesenc    %ymm\s3, %ymm\s2, %ymm\s3
    vaesenc    %ymm\s2, %ymm\s1, %ymm\s2
    vaesenc    %ymm\s1, %ymm\s0, %ymm\s1
.endm

.macro X2_ENC_ONE outp, inp, off
    vmovdqu64  (\off)(\inp), %ymm24
    vmovdqu64  (\off+32)(\inp), %ymm25
    vpandd     %ymm18, %ymm19, %ymm26
    vpandd     %ymm22, %ymm23, %ymm27
    vpternlogd $0x96, %ymm17, %ymm22, %ymm26
    vpternlogd $0x96, %ymm18, %ymm21, %ymm27
    vpxord     %ymm24, %ymm26, %ymm26
    vpxord     %ymm25, %ymm27, %ymm27
    vmovdqu64  %ymm26, (\off)(\outp)
    vmovdqu64  %ymm27, (\off+32)(\outp)
    X2_UPD_REG 24, 25
.endm

.macro X2_DEC_ONE outp, inp, off
    vpandd     %ymm18, %ymm19, %ymm26
    vpandd     %ymm22, %ymm23, %ymm27
    vpternlogd $0x96, %ymm17, %ymm22, %ymm26
    vpternlogd $0x96, %ymm18, %ymm21, %ymm27
    vpxord     (\off)(\inp), %ymm26, %ymm26
    vpxord     (\off+32)(\inp), %ymm27, %ymm27
    vmovdqu64  %ymm26, (\off)(\outp)
    vmovdqu64  %ymm27, (\off+32)(\outp)
    X2_UPD_REG 26, 27
.endm

/* Build 128X2 state in ymm16..23 from (key_reg, nonce_reg) and ctx_sym. */
.macro X2_INIT_REGS key_reg, nonce_reg, ctx_sym
    vbroadcasti32x4 (\key_reg), %ymm26
    vbroadcasti32x4 (\nonce_reg), %ymm27
    vmovdqa64  .L_c0(%rip), %ymm18
    vmovdqa64  .L_c1(%rip), %ymm17
    vmovdqa64  \ctx_sym(%rip), %ymm28
    vpxord     %ymm27, %ymm26, %ymm16
    vmovdqa64  %ymm17, %ymm19
    vmovdqa64  %ymm16, %ymm20
    vpxord     %ymm18, %ymm26, %ymm21
    vpxord     %ymm17, %ymm26, %ymm22
    vmovdqa64  %ymm21, %ymm23
    .rept 10
    vpxord     %ymm28, %ymm19, %ymm19
    vpxord     %ymm28, %ymm23, %ymm23
    X2_UPD_REG 27, 26
    .endr
.endm

/* AEAD finalize 128X2 in ymm16..23 -> store tag (16 or 32 B). */
.macro X2_FIN_AEAD tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    vmovq      \ad_bits, %xmm26
    vpinsrq    $1, \msg_bits, %xmm26, %xmm26
    vinserti32x4 $1, %xmm26, %ymm26, %ymm26
    vpxord     %ymm18, %ymm26, %ymm26
    .rept 7
    X2_UPD_REG 26, 26
    .endr
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vmovdqa64  %ymm16, %ymm24
    vpternlogd $0x96, %ymm18, %ymm17, %ymm24
    vmovdqa64  %ymm19, %ymm25
    vpternlogd $0x96, %ymm21, %ymm20, %ymm25
    vpternlogd $0x96, %ymm22, %ymm25, %ymm24
    vextracti32x4 $1, %ymm24, %xmm25
    vpxord     %xmm25, %xmm24, %xmm24
    vmovdqu64  %xmm24, (\tag_reg)
    jmp        \lbl_done
\lbl_32:
    vmovdqa64  %ymm16, %ymm24
    vpternlogd $0x96, %ymm18, %ymm17, %ymm24
    vpxord     %ymm19, %ymm24, %ymm24
    vmovdqa64  %ymm20, %ymm25
    vpternlogd $0x96, %ymm22, %ymm21, %ymm25
    vpxord     %ymm23, %ymm25, %ymm25
    vextracti32x4 $1, %ymm24, %xmm26
    vpxord     %xmm26, %xmm24, %xmm24
    vextracti32x4 $1, %ymm25, %xmm27
    vpxord     %xmm27, %xmm25, %xmm25
    vmovdqu64  %xmm24, (\tag_reg)
    vmovdqu64  %xmm25, 16(\tag_reg)
\lbl_done:
.endm

/*
 * 128X2 MAC finalize in registers.
 * Consumes ymm16..23 (lane 0 is xmm16..23).
 */
.macro X2_FIN_MAC tag_reg, taglen_reg, data_bits, lbl_32, lbl_f32, lbl_done
    leaq       0(, \taglen_reg, 8), %rax
    vmovq      \data_bits, %xmm26
    vpinsrq    $1, %rax, %xmm26, %xmm26
    vinserti32x4 $1, %xmm26, %ymm26, %ymm26
    vpxord     %ymm18, %ymm26, %ymm26
    .rept 7
    X2_UPD_REG 26, 26
    .endr
    /* Compute the lane tags first, then pack lane 0 (xmm16..23) into ymm0..3 ([S0,S4]..[S3,S7]). */
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    /* 16B tag: absorb [t_lane0, t_lane1] into st0 (now in ymm16..19). */
    vmovdqa64  %ymm16, %ymm24
    vpternlogd $0x96, %ymm18, %ymm17, %ymm24
    vmovdqa64  %ymm19, %ymm25
    vpternlogd $0x96, %ymm21, %ymm20, %ymm25
    vpternlogd $0x96, %ymm22, %ymm25, %ymm24
    vinserti32x4 $1, %xmm20, %ymm16, %ymm16
    vinserti32x4 $1, %xmm21, %ymm17, %ymm17
    vinserti32x4 $1, %xmm22, %ymm18, %ymm18
    vinserti32x4 $1, %xmm23, %ymm19, %ymm19
    L128_Y4_UPD 24
    jmp        \lbl_done\()_fin
\lbl_32:
    /* 32B tag: absorb [x0_lane1, x1_lane1] into st0. */
    vmovdqa64  %ymm16, %ymm24
    vpternlogd $0x96, %ymm18, %ymm17, %ymm24
    vpxord     %ymm19, %ymm24, %ymm24
    vmovdqa64  %ymm20, %ymm25
    vpternlogd $0x96, %ymm22, %ymm21, %ymm25
    vpxord     %ymm23, %ymm25, %ymm25
    vextracti32x4 $1, %ymm24, %xmm24
    vextracti32x4 $1, %ymm25, %xmm25
    vinserti32x4 $1, %xmm25, %ymm24, %ymm24
    vinserti32x4 $1, %xmm20, %ymm16, %ymm16
    vinserti32x4 $1, %xmm21, %ymm17, %ymm17
    vinserti32x4 $1, %xmm22, %ymm18, %ymm18
    vinserti32x4 $1, %xmm23, %ymm19, %ymm19
    L128_Y4_UPD 24
\lbl_done\()_fin:
    movl       $2, %r10d
    L128_Y4_FIN \tag_reg, \taglen_reg, %r10, %rax, \lbl_f32, \lbl_done
.endm

FUNC_BEGIN(turkey_aegis128x2_init_vaes)
    X2_INIT_REGS ARG2, ARG3, .L_ctx_x2
    X2_STORE ARG1
    WIPE_128X2
    ret
FUNC_END(turkey_aegis128x2_init_vaes)

FUNC_BEGIN(turkey_aegis128x2_absorb_vaes)
    testq      ARG3, ARG3
    jz         .L_x2a_ret
    X2_LOAD ARG1
    cmpq       $4, ARG3
    jb         .L_x2a_1
.p2align 5
.L_x2a_4:
    X2_ABS_STEP ARG2,   0
    X2_ABS_STEP ARG2,  64
    X2_ABS_STEP ARG2, 128
    X2_ABS_STEP ARG2, 192
    addq       $256, ARG2
    subq       $4, ARG3
    cmpq       $4, ARG3
    jae        .L_x2a_4
.L_x2a_1:
    testq      ARG3, ARG3
    jz         .L_x2a_done
.L_x2a_1l:
    X2_ABS_STEP ARG2, 0
    addq       $64, ARG2
    subq       $1, ARG3
    jnz        .L_x2a_1l
.L_x2a_done:
    X2_STORE ARG1
    WIPE_128X2
.L_x2a_ret:
    ret
FUNC_END(turkey_aegis128x2_absorb_vaes)

FUNC_BEGIN(turkey_aegis128x2_enc_vaes)
    testq      ARG4, ARG4
    jz         .L_x2e_ret
    X2_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_x2e_1
.p2align 5
.L_x2e_4:
    X2_ENC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, ARG2, ARG3,   0
    X2_ENC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, ARG2, ARG3,  64
    X2_ENC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, ARG2, ARG3, 128
    X2_ENC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, ARG2, ARG3, 192
    addq       $256, ARG2
    addq       $256, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_x2e_4
.L_x2e_1:
    testq      ARG4, ARG4
    jz         .L_x2e_done
.L_x2e_1l:
    X2_ENC_ONE ARG2, ARG3, 0
    addq       $64, ARG2
    addq       $64, ARG3
    subq       $1, ARG4
    jnz        .L_x2e_1l
.L_x2e_done:
    X2_STORE ARG1
    WIPE_128X2
.L_x2e_ret:
    ret
FUNC_END(turkey_aegis128x2_enc_vaes)

FUNC_BEGIN(turkey_aegis128x2_dec_vaes)
    testq      ARG4, ARG4
    jz         .L_x2d_ret
    X2_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_x2d_1
.p2align 5
.L_x2d_4:
    X2_DEC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, ARG2, ARG3,   0
    X2_DEC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, ARG2, ARG3,  64
    X2_DEC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, ARG2, ARG3, 128
    X2_DEC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, ARG2, ARG3, 192
    addq       $256, ARG2
    addq       $256, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_x2d_4
.L_x2d_1:
    testq      ARG4, ARG4
    jz         .L_x2d_done
.L_x2d_1l:
    X2_DEC_ONE ARG2, ARG3, 0
    addq       $64, ARG2
    addq       $64, ARG3
    subq       $1, ARG4
    jnz        .L_x2d_1l
.L_x2d_done:
    X2_STORE ARG1
    WIPE_128X2
.L_x2d_ret:
    ret
FUNC_END(turkey_aegis128x2_dec_vaes)

FUNC_BEGIN(turkey_aegis128x2_dec_partial_vaes)
    X2_LOAD ARG1
    movq       $-1, %rax
    bzhiq      ARG4, %rax, %rax
    kmovd      %eax, %k1
    shrq       $32, %rax
    kmovd      %eax, %k2
    vmovdqu8   0(ARG3), %ymm24{%k1}{z}
    vmovdqu8  32(ARG3), %ymm25{%k2}{z}
    vpandd     %ymm18, %ymm19, %ymm26
    vpandd     %ymm22, %ymm23, %ymm27
    vpternlogd $0x96, %ymm17, %ymm22, %ymm26
    vpternlogd $0x96, %ymm18, %ymm21, %ymm27
    vpxord     %ymm24, %ymm26, %ymm26
    vpxord     %ymm25, %ymm27, %ymm27
    vmovdqu8   %ymm26, %ymm26{%k1}{z}
    vmovdqu8   %ymm27, %ymm27{%k2}{z}
    vmovdqu8   %ymm26,  0(ARG2){%k1}
    vmovdqu8   %ymm27, 32(ARG2){%k2}
    X2_UPD_REG 26, 27
    X2_STORE ARG1
    WIPE_128X2
    ret
FUNC_END(turkey_aegis128x2_dec_partial_vaes)

FUNC_BEGIN(turkey_aegis128x2_finalize_vaes)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    X2_LOAD ARG1
    X2_FIN_AEAD ARG2, ARG3, ARG4, %r10, .L_x2f_32, .L_x2f_d
    X2_STORE ARG1
    WIPE_128X2
    ret
FUNC_END(turkey_aegis128x2_finalize_vaes)

FUNC_BEGIN(turkey_aegis128x2_finalize_mac_vaes)
    X2_LOAD ARG1
    X2_FIN_MAC ARG2, ARG3, ARG4, .L_x2fm_32, .L_x2fm_f32, .L_x2fm_d
    WIPE_128X2
    ret
FUNC_END(turkey_aegis128x2_finalize_mac_vaes)

FUNC_BEGIN(turkey_aegis128x2_seal_oneshot_vaes)
    ONESHOT_PROLOGUE
    X2_INIT_REGS %rcx, %r8, .L_ctx_x2

    testq      %r12, %r12
    jz         .L_x2s_pt
    movq       %r12, %r10
    shrq       $6, %r10
    jz         .L_x2s_ar
.p2align 5
.L_x2s_al:
    X2_ABS_STEP %r9, 0
    addq       $64, %r9
    subq       $1, %r10
    jnz        .L_x2s_al
.L_x2s_ar:
    movq       %r12, %r10
    andq       $63, %r10
    jz         .L_x2s_pt
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovd      %eax, %k1
    shrq       $32, %rax
    kmovd      %eax, %k2
    vmovdqu8   0(%r9), %ymm26{%k1}{z}
    vmovdqu8  32(%r9), %ymm27{%k2}{z}
    X2_UPD_REG 26, 27

.L_x2s_pt:
    movq       %r13, %r10
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_x2s_p1
.p2align 5
.L_x2s_p4:
    X2_ENC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, %rdi, %rdx,   0
    X2_ENC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, %rdi, %rdx,  64
    X2_ENC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, %rdi, %rdx, 128
    X2_ENC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, %rdi, %rdx, 192
    addq       $256, %rdi
    addq       $256, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_x2s_p4
.L_x2s_p1:
    testq      %r10, %r10
    jz         .L_x2s_pr
.L_x2s_p1l:
    X2_ENC_ONE %rdi, %rdx, 0
    addq       $64, %rdi
    addq       $64, %rdx
    subq       $1, %r10
    jnz        .L_x2s_p1l
.L_x2s_pr:
    movq       %r13, %r10
    andq       $63, %r10
    jz         .L_x2s_fin
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovd      %eax, %k1
    shrq       $32, %rax
    kmovd      %eax, %k2
    vmovdqu8   0(%rdx), %ymm24{%k1}{z}
    vmovdqu8  32(%rdx), %ymm25{%k2}{z}
    vpandd     %ymm18, %ymm19, %ymm26
    vpandd     %ymm22, %ymm23, %ymm27
    vpternlogd $0x96, %ymm17, %ymm22, %ymm26
    vpternlogd $0x96, %ymm18, %ymm21, %ymm27
    vpxord     %ymm24, %ymm26, %ymm26
    vpxord     %ymm25, %ymm27, %ymm27
    vmovdqu8   %ymm26,  0(%rdi){%k1}
    vmovdqu8   %ymm27, 32(%rdi){%k2}
    X2_UPD_REG 24, 25

.L_x2s_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X2_FIN_AEAD %rsi, %r11, %r12, %r13, .L_x2s_f32, .L_x2s_fd
    WIPE_128X2
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis128x2_seal_oneshot_vaes)

FUNC_BEGIN(turkey_aegis128x2_open_oneshot_vaes)
    ONESHOT_PROLOGUE
    X2_INIT_REGS %rcx, %r8, .L_ctx_x2

    testq      %r12, %r12
    jz         .L_x2o_ct
    movq       %r12, %r10
    shrq       $6, %r10
    jz         .L_x2o_ar
.p2align 5
.L_x2o_al:
    X2_ABS_STEP %r9, 0
    addq       $64, %r9
    subq       $1, %r10
    jnz        .L_x2o_al
.L_x2o_ar:
    movq       %r12, %r10
    andq       $63, %r10
    jz         .L_x2o_ct
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovd      %eax, %k1
    shrq       $32, %rax
    kmovd      %eax, %k2
    vmovdqu8   0(%r9), %ymm26{%k1}{z}
    vmovdqu8  32(%r9), %ymm27{%k2}{z}
    X2_UPD_REG 26, 27

.L_x2o_ct:
    movq       %r13, %r10
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_x2o_p1
.p2align 5
.L_x2o_p4:
    X2_DEC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, %rdi, %rdx,   0
    X2_DEC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, %rdi, %rdx,  64
    X2_DEC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, %rdi, %rdx, 128
    X2_DEC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, %rdi, %rdx, 192
    addq       $256, %rdi
    addq       $256, %rdx
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_x2o_p4
.L_x2o_p1:
    testq      %r10, %r10
    jz         .L_x2o_pr
.L_x2o_p1l:
    X2_DEC_ONE %rdi, %rdx, 0
    addq       $64, %rdi
    addq       $64, %rdx
    subq       $1, %r10
    jnz        .L_x2o_p1l
.L_x2o_pr:
    movq       %r13, %r10
    andq       $63, %r10
    jz         .L_x2o_fin
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovd      %eax, %k1
    shrq       $32, %rax
    kmovd      %eax, %k2
    vmovdqu8   0(%rdx), %ymm24{%k1}{z}
    vmovdqu8  32(%rdx), %ymm25{%k2}{z}
    vpandd     %ymm18, %ymm19, %ymm26
    vpandd     %ymm22, %ymm23, %ymm27
    vpternlogd $0x96, %ymm17, %ymm22, %ymm26
    vpternlogd $0x96, %ymm18, %ymm21, %ymm27
    vpxord     %ymm24, %ymm26, %ymm26
    vpxord     %ymm25, %ymm27, %ymm27
    vmovdqu8   %ymm26, %ymm26{%k1}{z}
    vmovdqu8   %ymm27, %ymm27{%k2}{z}
    vmovdqu8   %ymm26,  0(%rdi){%k1}
    vmovdqu8   %ymm27, 32(%rdi){%k2}
    X2_UPD_REG 26, 27

.L_x2o_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X2_FIN_AEAD %rsi, %r11, %r12, %r13, .L_x2o_f32, .L_x2o_fd
    WIPE_128X2
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis128x2_open_oneshot_vaes)

FUNC_BEGIN(turkey_aegis128x2_mac_oneshot_vaes)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    movq       %r10, %r11
    X2_LOAD ARG1
    shrq       $6, %r10
    cmpq       $4, %r10
    jb         .L_x2m_1
.p2align 5
.L_x2m_4:
    X2_ABS_STEP ARG4,   0
    X2_ABS_STEP ARG4,  64
    X2_ABS_STEP ARG4, 128
    X2_ABS_STEP ARG4, 192
    addq       $256, ARG4
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_x2m_4
.L_x2m_1:
    testq      %r10, %r10
    jz         .L_x2m_rem
.L_x2m_1l:
    X2_ABS_STEP ARG4, 0
    addq       $64, ARG4
    subq       $1, %r10
    jnz        .L_x2m_1l
.L_x2m_rem:
    movq       %r11, %r10
    andq       $63, %r10
    jz         .L_x2m_fin
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovd      %eax, %k1
    shrq       $32, %rax
    kmovd      %eax, %k2
    vmovdqu8   0(ARG4), %ymm26{%k1}{z}
    vmovdqu8  32(ARG4), %ymm27{%k2}{z}
    X2_UPD_REG 26, 27
.L_x2m_fin:
    shlq       $3, %r11
    X2_FIN_MAC ARG2, ARG3, %r11, .L_x2m_32, .L_x2m_f32, .L_x2m_d
    WIPE_128X2
    ret
FUNC_END(turkey_aegis128x2_mac_oneshot_vaes)

/*
 * AEGIS-128X4 (16 YMM, period-3 register rotation)
 * pairA = ymm16..23 (lanes 0,1 at +0/+64), pairB = ymm24..31 (+32/+96).
 * The free triple moves (0,1,2) -> (21,22,23) -> (29,30,31); m = (3,4).
 */

.macro X4_LOAD base
    vmovdqu64    0(\base), %ymm16
    vmovdqu64   32(\base), %ymm24
    vmovdqu64   64(\base), %ymm17
    vmovdqu64   96(\base), %ymm25
    vmovdqu64  128(\base), %ymm18
    vmovdqu64  160(\base), %ymm26
    vmovdqu64  192(\base), %ymm19
    vmovdqu64  224(\base), %ymm27
    vmovdqu64  256(\base), %ymm20
    vmovdqu64  288(\base), %ymm28
    vmovdqu64  320(\base), %ymm21
    vmovdqu64  352(\base), %ymm29
    vmovdqu64  384(\base), %ymm22
    vmovdqu64  416(\base), %ymm30
    vmovdqu64  448(\base), %ymm23
    vmovdqu64  480(\base), %ymm31
.endm

.macro X4_STORE base
    vmovdqu64  %ymm16,   0(\base)
    vmovdqu64  %ymm24,  32(\base)
    vmovdqu64  %ymm17,  64(\base)
    vmovdqu64  %ymm25,  96(\base)
    vmovdqu64  %ymm18, 128(\base)
    vmovdqu64  %ymm26, 160(\base)
    vmovdqu64  %ymm19, 192(\base)
    vmovdqu64  %ymm27, 224(\base)
    vmovdqu64  %ymm20, 256(\base)
    vmovdqu64  %ymm28, 288(\base)
    vmovdqu64  %ymm21, 320(\base)
    vmovdqu64  %ymm29, 352(\base)
    vmovdqu64  %ymm22, 384(\base)
    vmovdqu64  %ymm30, 416(\base)
    vmovdqu64  %ymm23, 448(\base)
    vmovdqu64  %ymm31, 480(\base)
.endm

/* Single 128-byte absorb step across both pairs (ymm16..23 & ymm24..31). */
.macro X4_ABS_STEP src_reg, off
    vmovdqu64  (\off+ 0)(\src_reg), %ymm0
    vmovdqu64  (\off+32)(\src_reg), %ymm2
    vmovdqu64  (\off+64)(\src_reg), %ymm1
    vmovdqu64  (\off+96)(\src_reg), %ymm3
    vaesenc    %ymm0,  %ymm23, %ymm0
    vaesenc    %ymm2,  %ymm31, %ymm2
    vaesenc    %ymm1,  %ymm19, %ymm1
    vaesenc    %ymm3,  %ymm27, %ymm3
    vaesenc    %ymm23, %ymm22, %ymm23
    vaesenc    %ymm31, %ymm30, %ymm31
    vaesenc    %ymm19, %ymm18, %ymm19
    vaesenc    %ymm27, %ymm26, %ymm27
    vaesenc    %ymm22, %ymm21, %ymm22
    vaesenc    %ymm30, %ymm29, %ymm30
    vaesenc    %ymm18, %ymm17, %ymm18
    vaesenc    %ymm26, %ymm25, %ymm26
    vaesenc    %ymm21, %ymm20, %ymm21
    vaesenc    %ymm29, %ymm28, %ymm29
    vaesenc    %ymm17, %ymm16, %ymm17
    vaesenc    %ymm25, %ymm24, %ymm25
    vpxord     %ymm0,  %ymm16, %ymm16
    vpxord     %ymm2,  %ymm24, %ymm24
    vpxord     %ymm1,  %ymm20, %ymm20
    vpxord     %ymm3,  %ymm28, %ymm28
.endm

/*
 * Register-input 128-byte update: pairA m=(ma0,ma1), pairB m=(mb0,mb1).
 * Clobbers ymm4, ymm5.
 */
.macro X4_UPD_REGS ma0, ma1, mb0, mb1
    vaesenc    %ymm\ma0, %ymm23, %ymm4
    vaesenc    %ymm\mb0, %ymm31, %ymm5
    vaesenc    %ymm23, %ymm22, %ymm23
    vaesenc    %ymm31, %ymm30, %ymm31
    vaesenc    %ymm22, %ymm21, %ymm22
    vaesenc    %ymm30, %ymm29, %ymm30
    vaesenc    %ymm21, %ymm20, %ymm21
    vaesenc    %ymm29, %ymm28, %ymm29
    vpxord     %ymm4,  %ymm16, %ymm4
    vpxord     %ymm5,  %ymm24, %ymm5
    vaesenc    %ymm\ma1, %ymm19, %ymm\ma1
    vaesenc    %ymm\mb1, %ymm27, %ymm\mb1
    vaesenc    %ymm19, %ymm18, %ymm19
    vaesenc    %ymm27, %ymm26, %ymm27
    vaesenc    %ymm18, %ymm17, %ymm18
    vaesenc    %ymm26, %ymm25, %ymm26
    vaesenc    %ymm17, %ymm16, %ymm17
    vaesenc    %ymm25, %ymm24, %ymm25
    vmovdqa64  %ymm4,  %ymm16
    vmovdqa64  %ymm5,  %ymm24
    vpxord     %ymm\ma1, %ymm20, %ymm20
    vpxord     %ymm\mb1, %ymm28, %ymm28
.endm

/*
 * Half of a 128X4 encrypt/decrypt step (one pair) using the free triple (n5,n6,n7), m in (3,4).
 * Overwrites (s5,s6) with keystream and leaves (s5,s6,s7) free for the other pair.
 */
.macro X4_PAIR_ENC s0,s1,s2,s3,s4,s5,s6,s7, n5,n6,n7, outp, inp, off0, off1
    vmovdqu64  (\off0)(\inp), %ymm3
    vmovdqu64  (\off1)(\inp), %ymm4
    vaesenc    %ymm\s5, %ymm\s4, %ymm\n5
    vaesenc    %ymm\s6, %ymm\s5, %ymm\n6
    vpternlogd $0x78, %ymm\s7, %ymm\s6, %ymm\s5
    vaesenc    %ymm\s7, %ymm\s6, %ymm\n7
    vpternlogd $0x78, %ymm\s3, %ymm\s2, %ymm\s6
    vpternlogd $0x96, %ymm3, %ymm\s1, %ymm\s6
    vmovdqu64  %ymm\s6, (\off0)(\outp)
    vpternlogd $0x96, %ymm4, %ymm\s2, %ymm\s5
    vmovdqu64  %ymm\s5, (\off1)(\outp)
    vaesenc    %ymm3,  %ymm\s7, %ymm3
    vaesenc    %ymm4,  %ymm\s3, %ymm4
    vaesenc    %ymm\s3, %ymm\s2, %ymm\s3
    vaesenc    %ymm\s2, %ymm\s1, %ymm\s2
    vaesenc    %ymm\s1, %ymm\s0, %ymm\s1
    vpxord     %ymm3,  %ymm\s0, %ymm\s0
    vpxord     %ymm4,  %ymm\s4, %ymm\s4
.endm

.macro X4_PAIR_DEC s0,s1,s2,s3,s4,s5,s6,s7, n5,n6,n7, outp, inp, off0, off1
    vmovdqu64  (\off0)(\inp), %ymm3
    vmovdqu64  (\off1)(\inp), %ymm4
    vaesenc    %ymm\s5, %ymm\s4, %ymm\n5
    vaesenc    %ymm\s6, %ymm\s5, %ymm\n6
    vpternlogd $0x78, %ymm\s7, %ymm\s6, %ymm\s5
    vaesenc    %ymm\s7, %ymm\s6, %ymm\n7
    vpternlogd $0x78, %ymm\s3, %ymm\s2, %ymm\s6
    vpternlogd $0x96, %ymm3, %ymm\s1, %ymm\s6
    vpternlogd $0x96, %ymm4, %ymm\s2, %ymm\s5
    vmovdqu64  %ymm\s6, (\off0)(\outp)
    vmovdqu64  %ymm\s5, (\off1)(\outp)
    vaesenc    %ymm\s0, %ymm\s7, %ymm3
    vaesenc    %ymm\s4, %ymm\s3, %ymm4
    vaesenc    %ymm\s3, %ymm\s2, %ymm\s3
    vaesenc    %ymm\s2, %ymm\s1, %ymm\s2
    vaesenc    %ymm\s1, %ymm\s0, %ymm\s1
    vpxord     %ymm\s6, %ymm3, %ymm\s0
    vpxord     %ymm\s5, %ymm4, %ymm\s4
.endm

/* Three 128X4 encrypt/decrypt blocks (384 bytes), one full register rotation. */
.macro X4_ENC_3BLKS outp, inp
    X4_PAIR_ENC 16,17,18,19,20, 21,22,23,  0, 1, 2, \outp, \inp,   0,  64
    X4_PAIR_ENC 24,25,26,27,28, 29,30,31, 21,22,23, \outp, \inp,  32,  96
    X4_PAIR_ENC 16,17,18,19,20,  0, 1, 2, 29,30,31, \outp, \inp, 128, 192
    X4_PAIR_ENC 24,25,26,27,28, 21,22,23,  0, 1, 2, \outp, \inp, 160, 224
    X4_PAIR_ENC 16,17,18,19,20, 29,30,31, 21,22,23, \outp, \inp, 256, 320
    X4_PAIR_ENC 24,25,26,27,28,  0, 1, 2, 29,30,31, \outp, \inp, 288, 352
.endm

.macro X4_DEC_3BLKS outp, inp
    X4_PAIR_DEC 16,17,18,19,20, 21,22,23,  0, 1, 2, \outp, \inp,   0,  64
    X4_PAIR_DEC 24,25,26,27,28, 29,30,31, 21,22,23, \outp, \inp,  32,  96
    X4_PAIR_DEC 16,17,18,19,20,  0, 1, 2, 29,30,31, \outp, \inp, 128, 192
    X4_PAIR_DEC 24,25,26,27,28, 21,22,23,  0, 1, 2, \outp, \inp, 160, 224
    X4_PAIR_DEC 16,17,18,19,20, 29,30,31, 21,22,23, \outp, \inp, 256, 320
    X4_PAIR_DEC 24,25,26,27,28,  0, 1, 2, 29,30,31, \outp, \inp, 288, 352
.endm

/* One 128-byte encrypt/decrypt tail block (returns the state to ymm16..31). */
.macro X4_ENC_ONE outp, inp
    X4_PAIR_ENC 16,17,18,19,20, 21,22,23,  0, 1, 2, \outp, \inp,  0, 64
    X4_PAIR_ENC 24,25,26,27,28, 29,30,31, 21,22,23, \outp, \inp, 32, 96
    vmovdqa64  %ymm21, %ymm29
    vmovdqa64  %ymm22, %ymm30
    vmovdqa64  %ymm23, %ymm31
    vmovdqa64  %ymm0,  %ymm21
    vmovdqa64  %ymm1,  %ymm22
    vmovdqa64  %ymm2,  %ymm23
.endm

.macro X4_DEC_ONE outp, inp
    X4_PAIR_DEC 16,17,18,19,20, 21,22,23,  0, 1, 2, \outp, \inp,  0, 64
    X4_PAIR_DEC 24,25,26,27,28, 29,30,31, 21,22,23, \outp, \inp, 32, 96
    vmovdqa64  %ymm21, %ymm29
    vmovdqa64  %ymm22, %ymm30
    vmovdqa64  %ymm23, %ymm31
    vmovdqa64  %ymm0,  %ymm21
    vmovdqa64  %ymm1,  %ymm22
    vmovdqa64  %ymm2,  %ymm23
.endm

/* Two 128-byte encrypt/decrypt tail blocks (6 moves instead of 12; hits 1/4/16/64 KiB). */
.macro X4_ENC_TWO outp, inp
    X4_PAIR_ENC 16,17,18,19,20, 21,22,23,  0, 1, 2, \outp, \inp,   0,  64
    X4_PAIR_ENC 24,25,26,27,28, 29,30,31, 21,22,23, \outp, \inp,  32,  96
    X4_PAIR_ENC 16,17,18,19,20,  0, 1, 2, 29,30,31, \outp, \inp, 128, 192
    X4_PAIR_ENC 24,25,26,27,28, 21,22,23,  0, 1, 2, \outp, \inp, 160, 224
    vmovdqa64  %ymm29, %ymm21
    vmovdqa64  %ymm30, %ymm22
    vmovdqa64  %ymm31, %ymm23
    vmovdqa64  %ymm0,  %ymm29
    vmovdqa64  %ymm1,  %ymm30
    vmovdqa64  %ymm2,  %ymm31
.endm

.macro X4_DEC_TWO outp, inp
    X4_PAIR_DEC 16,17,18,19,20, 21,22,23,  0, 1, 2, \outp, \inp,   0,  64
    X4_PAIR_DEC 24,25,26,27,28, 29,30,31, 21,22,23, \outp, \inp,  32,  96
    X4_PAIR_DEC 16,17,18,19,20,  0, 1, 2, 29,30,31, \outp, \inp, 128, 192
    X4_PAIR_DEC 24,25,26,27,28, 21,22,23,  0, 1, 2, \outp, \inp, 160, 224
    vmovdqa64  %ymm29, %ymm21
    vmovdqa64  %ymm30, %ymm22
    vmovdqa64  %ymm31, %ymm23
    vmovdqa64  %ymm0,  %ymm29
    vmovdqa64  %ymm1,  %ymm30
    vmovdqa64  %ymm2,  %ymm31
.endm

/* Build 128X4 state in ymm16..23 (pairA) & ymm24..31 (pairB). Uses ymm0..5. */
.macro X4_INIT_CLEAN key_reg, nonce_reg
    vbroadcasti32x4 (\key_reg), %ymm0
    vbroadcasti32x4 (\nonce_reg), %ymm1
    vmovdqa64  .L_ctx_x4a(%rip), %ymm2
    vmovdqa64  .L_ctx_x4b(%rip), %ymm3
    vmovdqa64  .L_c0(%rip), %ymm18
    vmovdqa64  .L_c1(%rip), %ymm17
    vpxord     %ymm1, %ymm0, %ymm16
    vmovdqa64  %ymm17, %ymm19
    vmovdqa64  %ymm16, %ymm20
    vpxord     %ymm18, %ymm0, %ymm21
    vpxord     %ymm17, %ymm0, %ymm22
    vmovdqa64  %ymm21, %ymm23
    vmovdqa64  %ymm16, %ymm24
    vmovdqa64  %ymm17, %ymm25
    vmovdqa64  %ymm18, %ymm26
    vmovdqa64  %ymm19, %ymm27
    vmovdqa64  %ymm20, %ymm28
    vmovdqa64  %ymm21, %ymm29
    vmovdqa64  %ymm22, %ymm30
    vmovdqa64  %ymm23, %ymm31
    .rept 10
    vpxord     %ymm2,  %ymm19, %ymm19
    vpxord     %ymm2,  %ymm23, %ymm23
    vpxord     %ymm3,  %ymm27, %ymm27
    vpxord     %ymm3,  %ymm31, %ymm31
    vaesenc    %ymm1,  %ymm23, %ymm4
    vaesenc    %ymm0,  %ymm19, %ymm5
    vaesenc    %ymm23, %ymm22, %ymm23
    vaesenc    %ymm19, %ymm18, %ymm19
    vaesenc    %ymm22, %ymm21, %ymm22
    vaesenc    %ymm18, %ymm17, %ymm18
    vaesenc    %ymm21, %ymm20, %ymm21
    vaesenc    %ymm17, %ymm16, %ymm17
    vpxord     %ymm4,  %ymm16, %ymm16
    vpxord     %ymm5,  %ymm20, %ymm20
    vaesenc    %ymm1,  %ymm31, %ymm4
    vaesenc    %ymm0,  %ymm27, %ymm5
    vaesenc    %ymm31, %ymm30, %ymm31
    vaesenc    %ymm27, %ymm26, %ymm27
    vaesenc    %ymm30, %ymm29, %ymm30
    vaesenc    %ymm26, %ymm25, %ymm26
    vaesenc    %ymm29, %ymm28, %ymm29
    vaesenc    %ymm25, %ymm24, %ymm25
    vpxord     %ymm4,  %ymm24, %ymm24
    vpxord     %ymm5,  %ymm28, %ymm28
    .endr
.endm

/* Build byte masks k1..k4 (32 bits each) for len_reg in 1..127. Clobbers rax, r10. */
.macro X4_MAKE_MASKS len_reg
    movq       $-1, %rax
    bzhiq      \len_reg, %rax, %rax
    kmovd      %eax, %k1
    shrq       $32, %rax
    kmovd      %eax, %k2
    xorl       %eax, %eax
    movq       \len_reg, %r10
    subq       $64, %r10
    cmovbq     %rax, %r10
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovd      %eax, %k3
    shrq       $32, %rax
    kmovd      %eax, %k4
.endm

/* 7 finalize rounds on 128X4 (ymm16..31) with u = bcast([ad_bits, msg_bits]). */
.macro X4_FIN7_CLEAN ad_bits, msg_bits
    vmovq      \ad_bits, %xmm2
    vpinsrq    $1, \msg_bits, %xmm2, %xmm2
    vinserti32x4 $1, %xmm2, %ymm2, %ymm2
    vpxord     %ymm18, %ymm2, %ymm0
    vpxord     %ymm26, %ymm2, %ymm1
    .rept 7
    vaesenc    %ymm0,  %ymm23, %ymm2
    vaesenc    %ymm1,  %ymm31, %ymm3
    vaesenc    %ymm0,  %ymm19, %ymm4
    vaesenc    %ymm1,  %ymm27, %ymm5
    vaesenc    %ymm23, %ymm22, %ymm23
    vaesenc    %ymm31, %ymm30, %ymm31
    vaesenc    %ymm19, %ymm18, %ymm19
    vaesenc    %ymm27, %ymm26, %ymm27
    vaesenc    %ymm22, %ymm21, %ymm22
    vaesenc    %ymm30, %ymm29, %ymm30
    vaesenc    %ymm18, %ymm17, %ymm18
    vaesenc    %ymm26, %ymm25, %ymm26
    vaesenc    %ymm21, %ymm20, %ymm21
    vaesenc    %ymm29, %ymm28, %ymm29
    vaesenc    %ymm17, %ymm16, %ymm17
    vaesenc    %ymm25, %ymm24, %ymm25
    vpxord     %ymm2,  %ymm16, %ymm16
    vpxord     %ymm3,  %ymm24, %ymm24
    vpxord     %ymm4,  %ymm20, %ymm20
    vpxord     %ymm5,  %ymm28, %ymm28
    .endr
.endm

.macro X4_FIN_AEAD tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    X4_FIN7_CLEAN \ad_bits, \msg_bits
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vmovdqa64  %ymm16, %ymm0
    vpternlogd $0x96, %ymm18, %ymm17, %ymm0
    vmovdqa64  %ymm19, %ymm1
    vpternlogd $0x96, %ymm21, %ymm20, %ymm1
    vpternlogd $0x96, %ymm22, %ymm1,  %ymm0
    vmovdqa64  %ymm24, %ymm2
    vpternlogd $0x96, %ymm26, %ymm25, %ymm2
    vmovdqa64  %ymm27, %ymm3
    vpternlogd $0x96, %ymm29, %ymm28, %ymm3
    vpternlogd $0x96, %ymm30, %ymm3,  %ymm2
    vpxord     %ymm2,  %ymm0,  %ymm0
    vextracti32x4 $1, %ymm0, %xmm1
    vpxord     %xmm1,  %xmm0,  %xmm0
    vmovdqu64  %xmm0,  (\tag_reg)
    jmp        \lbl_done
\lbl_32:
    vmovdqa64  %ymm16, %ymm0
    vpternlogd $0x96, %ymm18, %ymm17, %ymm0
    vpxord     %ymm19, %ymm0,  %ymm0
    vmovdqa64  %ymm24, %ymm2
    vpternlogd $0x96, %ymm26, %ymm25, %ymm2
    vpxord     %ymm27, %ymm2,  %ymm2
    vpxord     %ymm2,  %ymm0,  %ymm0
    vextracti32x4 $1, %ymm0, %xmm1
    vpxord     %xmm1,  %xmm0,  %xmm0
    vmovdqu64  %xmm0,  (\tag_reg)

    vmovdqa64  %ymm20, %ymm0
    vpternlogd $0x96, %ymm22, %ymm21, %ymm0
    vpxord     %ymm23, %ymm0,  %ymm0
    vmovdqa64  %ymm28, %ymm2
    vpternlogd $0x96, %ymm30, %ymm29, %ymm2
    vpxord     %ymm31, %ymm2,  %ymm2
    vpxord     %ymm2,  %ymm0,  %ymm0
    vextracti32x4 $1, %ymm0, %xmm1
    vpxord     %xmm1,  %xmm0,  %xmm0
    vmovdqu64  %xmm0,  16(\tag_reg)
\lbl_done:
.endm

/* 128X4 MAC finalize in registers. */
.macro X4_FIN_MAC tag_reg, taglen_reg, data_bits, lbl_32, lbl_f32, lbl_done
    leaq       0(, \taglen_reg, 8), %rax
    X4_FIN7_CLEAN \data_bits, %rax
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    /* 16B tag: ymm0 = [t0, t1], ymm2 = [t2, t3]; absorb both into st0 (ymm16..19). */
    vmovdqa64  %ymm16, %ymm0
    vpternlogd $0x96, %ymm18, %ymm17, %ymm0
    vmovdqa64  %ymm19, %ymm1
    vpternlogd $0x96, %ymm21, %ymm20, %ymm1
    vpternlogd $0x96, %ymm22, %ymm1,  %ymm0
    vmovdqa64  %ymm24, %ymm2
    vpternlogd $0x96, %ymm26, %ymm25, %ymm2
    vmovdqa64  %ymm27, %ymm3
    vpternlogd $0x96, %ymm29, %ymm28, %ymm3
    vpternlogd $0x96, %ymm30, %ymm3,  %ymm2
    vinserti32x4 $1, %xmm20, %ymm16, %ymm16
    vinserti32x4 $1, %xmm21, %ymm17, %ymm17
    vinserti32x4 $1, %xmm22, %ymm18, %ymm18
    vinserti32x4 $1, %xmm23, %ymm19, %ymm19
    L128_Y4_UPD 0
    L128_Y4_UPD 2
    jmp        \lbl_done\()_fin
\lbl_32:
    /* 32B tag: absorb [x0[1],x1[1]], [x0[2],x1[2]], [x0[3],x1[3]] into st0. */
    vmovdqa64  %ymm16, %ymm0
    vpternlogd $0x96, %ymm18, %ymm17, %ymm0
    vpxord     %ymm19, %ymm0,  %ymm0
    vmovdqa64  %ymm20, %ymm1
    vpternlogd $0x96, %ymm22, %ymm21, %ymm1
    vpxord     %ymm23, %ymm1,  %ymm1
    vmovdqa64  %ymm24, %ymm2
    vpternlogd $0x96, %ymm26, %ymm25, %ymm2
    vpxord     %ymm27, %ymm2,  %ymm2
    vmovdqa64  %ymm28, %ymm3
    vpternlogd $0x96, %ymm30, %ymm29, %ymm3
    vpxord     %ymm31, %ymm3,  %ymm3
    /* Build the 3 absorb inputs in ymm0..2 before packing st0. */
    vextracti32x4 $1, %ymm0, %xmm0
    vextracti32x4 $1, %ymm1, %xmm4
    vinserti32x4 $1, %xmm4, %ymm0, %ymm0
    vinserti32x4 $1, %xmm3, %ymm2, %ymm1
    vextracti32x4 $1, %ymm2, %xmm2
    vextracti32x4 $1, %ymm3, %xmm4
    vinserti32x4 $1, %xmm4, %ymm2, %ymm2
    vinserti32x4 $1, %xmm20, %ymm16, %ymm16
    vinserti32x4 $1, %xmm21, %ymm17, %ymm17
    vinserti32x4 $1, %xmm22, %ymm18, %ymm18
    vinserti32x4 $1, %xmm23, %ymm19, %ymm19
    L128_Y4_UPD 0
    L128_Y4_UPD 1
    L128_Y4_UPD 2
\lbl_done\()_fin:
    movl       $4, %r10d
    L128_Y4_FIN \tag_reg, \taglen_reg, %r10, %rax, \lbl_f32, \lbl_done
.endm

/* Update both pairs from masked tail at (src_reg) using masks k1..k4. */
.macro X4_ABS_TAIL src_reg
    vmovdqu8    0(\src_reg), %ymm0{%k1}{z}
    vmovdqu8   32(\src_reg), %ymm2{%k2}{z}
    vmovdqu8   64(\src_reg), %ymm1{%k3}{z}
    vmovdqu8   96(\src_reg), %ymm3{%k4}{z}
    X4_UPD_REGS 0, 1, 2, 3
.endm

FUNC_BEGIN(turkey_aegis128x4_init_vaes)
    X4_INIT_CLEAN ARG2, ARG3
    X4_STORE ARG1
    WIPE_128X4
    ret
FUNC_END(turkey_aegis128x4_init_vaes)

FUNC_BEGIN(turkey_aegis128x4_absorb_vaes)
    testq      ARG3, ARG3
    jz         .L_x4a_ret
    X4_LOAD ARG1
    cmpq       $2, ARG3
    jb         .L_x4a_1
.p2align 5
.L_x4a_2:
    X4_ABS_STEP ARG2,   0
    X4_ABS_STEP ARG2, 128
    addq       $256, ARG2
    subq       $2, ARG3
    cmpq       $2, ARG3
    jae        .L_x4a_2
.L_x4a_1:
    testq      ARG3, ARG3
    jz         .L_x4a_done
    X4_ABS_STEP ARG2, 0
.L_x4a_done:
    X4_STORE ARG1
    WIPE_128X4
.L_x4a_ret:
    ret
FUNC_END(turkey_aegis128x4_absorb_vaes)

FUNC_BEGIN(turkey_aegis128x4_enc_vaes)
    testq      ARG4, ARG4
    jz         .L_x4e_ret
    X4_LOAD ARG1
    cmpq       $3, ARG4
    jb         .L_x4e_1
.p2align 5
.L_x4e_3:
    X4_ENC_3BLKS ARG2, ARG3
    addq       $384, ARG2
    addq       $384, ARG3
    subq       $3, ARG4
    cmpq       $3, ARG4
    jae        .L_x4e_3
.L_x4e_1:
    testq      ARG4, ARG4
    jz         .L_x4e_done
.L_x4e_1l:
    X4_ENC_ONE ARG2, ARG3
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $1, ARG4
    jnz        .L_x4e_1l
.L_x4e_done:
    X4_STORE ARG1
    WIPE_128X4
.L_x4e_ret:
    ret
FUNC_END(turkey_aegis128x4_enc_vaes)

FUNC_BEGIN(turkey_aegis128x4_dec_vaes)
    testq      ARG4, ARG4
    jz         .L_x4d_ret
    X4_LOAD ARG1
    cmpq       $3, ARG4
    jb         .L_x4d_1
.p2align 5
.L_x4d_3:
    X4_DEC_3BLKS ARG2, ARG3
    addq       $384, ARG2
    addq       $384, ARG3
    subq       $3, ARG4
    cmpq       $3, ARG4
    jae        .L_x4d_3
.L_x4d_1:
    testq      ARG4, ARG4
    jz         .L_x4d_done
.L_x4d_1l:
    X4_DEC_ONE ARG2, ARG3
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $1, ARG4
    jnz        .L_x4d_1l
.L_x4d_done:
    X4_STORE ARG1
    WIPE_128X4
.L_x4d_ret:
    ret
FUNC_END(turkey_aegis128x4_dec_vaes)

FUNC_BEGIN(turkey_aegis128x4_dec_partial_vaes)
    X4_LOAD ARG1
    X4_MAKE_MASKS ARG4
    vmovdqu8    0(ARG3), %ymm0{%k1}{z}
    vmovdqu8   32(ARG3), %ymm2{%k2}{z}
    vmovdqu8   64(ARG3), %ymm1{%k3}{z}
    vmovdqu8   96(ARG3), %ymm3{%k4}{z}
    vpandd     %ymm18, %ymm19, %ymm4
    vpandd     %ymm22, %ymm23, %ymm5
    vpternlogd $0x96, %ymm17, %ymm22, %ymm4
    vpternlogd $0x96, %ymm18, %ymm21, %ymm5
    vpxord     %ymm0,  %ymm4,  %ymm0
    vpxord     %ymm1,  %ymm5,  %ymm1
    vmovdqu8   %ymm0,  %ymm0{%k1}{z}
    vmovdqu8   %ymm1,  %ymm1{%k3}{z}
    vmovdqu8   %ymm0,   0(ARG2){%k1}
    vmovdqu8   %ymm1,  64(ARG2){%k3}
    vpandd     %ymm26, %ymm27, %ymm4
    vpandd     %ymm30, %ymm31, %ymm5
    vpternlogd $0x96, %ymm25, %ymm30, %ymm4
    vpternlogd $0x96, %ymm26, %ymm29, %ymm5
    vpxord     %ymm2,  %ymm4,  %ymm2
    vpxord     %ymm3,  %ymm5,  %ymm3
    vmovdqu8   %ymm2,  %ymm2{%k2}{z}
    vmovdqu8   %ymm3,  %ymm3{%k4}{z}
    vmovdqu8   %ymm2,  32(ARG2){%k2}
    vmovdqu8   %ymm3,  96(ARG2){%k4}
    X4_UPD_REGS 0, 1, 2, 3
    X4_STORE ARG1
    WIPE_128X4
    ret
FUNC_END(turkey_aegis128x4_dec_partial_vaes)

FUNC_BEGIN(turkey_aegis128x4_finalize_vaes)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    X4_LOAD ARG1
    X4_FIN_AEAD ARG2, ARG3, ARG4, %r10, .L_x4f_32, .L_x4f_d
    X4_STORE ARG1
    WIPE_128X4
    ret
FUNC_END(turkey_aegis128x4_finalize_vaes)

FUNC_BEGIN(turkey_aegis128x4_finalize_mac_vaes)
    X4_LOAD ARG1
    X4_FIN_MAC ARG2, ARG3, ARG4, .L_x4fm_32, .L_x4fm_f32, .L_x4fm_d
    WIPE_128X4
    ret
FUNC_END(turkey_aegis128x4_finalize_mac_vaes)

FUNC_BEGIN(turkey_aegis128x4_seal_oneshot_vaes)
    ONESHOT_PROLOGUE
    X4_INIT_CLEAN %rcx, %r8

    testq      %r12, %r12
    jz         .L_x4s_pt
    movq       %r12, %rcx
    shrq       $7, %rcx
    jz         .L_x4s_ar
.p2align 5
.L_x4s_al:
    X4_ABS_STEP %r9, 0
    addq       $128, %r9
    subq       $1, %rcx
    jnz        .L_x4s_al
.L_x4s_ar:
    movq       %r12, %rcx
    andq       $127, %rcx
    jz         .L_x4s_pt
    X4_MAKE_MASKS %rcx
    X4_ABS_TAIL %r9

.L_x4s_pt:
    movq       %r13, %rcx
    shrq       $7, %rcx
    cmpq       $3, %rcx
    jb         .L_x4s_p1
.p2align 5
.L_x4s_p3:
    X4_ENC_3BLKS %rdi, %rdx
    addq       $384, %rdi
    addq       $384, %rdx
    subq       $3, %rcx
    cmpq       $3, %rcx
    jae        .L_x4s_p3
.L_x4s_p1:
    cmpq       $2, %rcx
    jb         .L_x4s_p1_chk
    X4_ENC_TWO %rdi, %rdx
    addq       $256, %rdi
    addq       $256, %rdx
    jmp        .L_x4s_pr
.L_x4s_p1_chk:
    testq      %rcx, %rcx
    jz         .L_x4s_pr
    X4_ENC_ONE %rdi, %rdx
    addq       $128, %rdi
    addq       $128, %rdx
.L_x4s_pr:
    movq       %r13, %rcx
    andq       $127, %rcx
    jz         .L_x4s_fin
    X4_MAKE_MASKS %rcx
    vmovdqu8    0(%rdx), %ymm0{%k1}{z}
    vmovdqu8   32(%rdx), %ymm2{%k2}{z}
    vmovdqu8   64(%rdx), %ymm1{%k3}{z}
    vmovdqu8   96(%rdx), %ymm3{%k4}{z}
    vpandd     %ymm18, %ymm19, %ymm4
    vpandd     %ymm22, %ymm23, %ymm5
    vpternlogd $0x96, %ymm17, %ymm22, %ymm4
    vpternlogd $0x96, %ymm18, %ymm21, %ymm5
    vpxord     %ymm0,  %ymm4,  %ymm4
    vpxord     %ymm1,  %ymm5,  %ymm5
    vmovdqu8   %ymm4,   0(%rdi){%k1}
    vmovdqu8   %ymm5,  64(%rdi){%k3}
    vpandd     %ymm26, %ymm27, %ymm4
    vpandd     %ymm30, %ymm31, %ymm5
    vpternlogd $0x96, %ymm25, %ymm30, %ymm4
    vpternlogd $0x96, %ymm26, %ymm29, %ymm5
    vpxord     %ymm2,  %ymm4,  %ymm4
    vpxord     %ymm3,  %ymm5,  %ymm5
    vmovdqu8   %ymm4,  32(%rdi){%k2}
    vmovdqu8   %ymm5,  96(%rdi){%k4}
    X4_UPD_REGS 0, 1, 2, 3

.L_x4s_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X4_FIN_AEAD %rsi, %r11, %r12, %r13, .L_x4s_f32, .L_x4s_fd
    WIPE_128X4
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis128x4_seal_oneshot_vaes)

FUNC_BEGIN(turkey_aegis128x4_open_oneshot_vaes)
    ONESHOT_PROLOGUE
    X4_INIT_CLEAN %rcx, %r8

    testq      %r12, %r12
    jz         .L_x4o_ct
    movq       %r12, %rcx
    shrq       $7, %rcx
    jz         .L_x4o_ar
.p2align 5
.L_x4o_al:
    X4_ABS_STEP %r9, 0
    addq       $128, %r9
    subq       $1, %rcx
    jnz        .L_x4o_al
.L_x4o_ar:
    movq       %r12, %rcx
    andq       $127, %rcx
    jz         .L_x4o_ct
    X4_MAKE_MASKS %rcx
    X4_ABS_TAIL %r9

.L_x4o_ct:
    movq       %r13, %rcx
    shrq       $7, %rcx
    cmpq       $3, %rcx
    jb         .L_x4o_p1
.p2align 5
.L_x4o_p3:
    X4_DEC_3BLKS %rdi, %rdx
    addq       $384, %rdi
    addq       $384, %rdx
    subq       $3, %rcx
    cmpq       $3, %rcx
    jae        .L_x4o_p3
.L_x4o_p1:
    cmpq       $2, %rcx
    jb         .L_x4o_p1_chk
    X4_DEC_TWO %rdi, %rdx
    addq       $256, %rdi
    addq       $256, %rdx
    jmp        .L_x4o_pr
.L_x4o_p1_chk:
    testq      %rcx, %rcx
    jz         .L_x4o_pr
    X4_DEC_ONE %rdi, %rdx
    addq       $128, %rdi
    addq       $128, %rdx
.L_x4o_pr:
    movq       %r13, %rcx
    andq       $127, %rcx
    jz         .L_x4o_fin
    X4_MAKE_MASKS %rcx
    vmovdqu8    0(%rdx), %ymm0{%k1}{z}
    vmovdqu8   32(%rdx), %ymm2{%k2}{z}
    vmovdqu8   64(%rdx), %ymm1{%k3}{z}
    vmovdqu8   96(%rdx), %ymm3{%k4}{z}
    vpandd     %ymm18, %ymm19, %ymm4
    vpandd     %ymm22, %ymm23, %ymm5
    vpternlogd $0x96, %ymm17, %ymm22, %ymm4
    vpternlogd $0x96, %ymm18, %ymm21, %ymm5
    vpxord     %ymm0,  %ymm4,  %ymm0
    vpxord     %ymm1,  %ymm5,  %ymm1
    vmovdqu8   %ymm0,  %ymm0{%k1}{z}
    vmovdqu8   %ymm1,  %ymm1{%k3}{z}
    vmovdqu8   %ymm0,   0(%rdi){%k1}
    vmovdqu8   %ymm1,  64(%rdi){%k3}
    vpandd     %ymm26, %ymm27, %ymm4
    vpandd     %ymm30, %ymm31, %ymm5
    vpternlogd $0x96, %ymm25, %ymm30, %ymm4
    vpternlogd $0x96, %ymm26, %ymm29, %ymm5
    vpxord     %ymm2,  %ymm4,  %ymm2
    vpxord     %ymm3,  %ymm5,  %ymm3
    vmovdqu8   %ymm2,  %ymm2{%k2}{z}
    vmovdqu8   %ymm3,  %ymm3{%k4}{z}
    vmovdqu8   %ymm2,  32(%rdi){%k2}
    vmovdqu8   %ymm3,  96(%rdi){%k4}
    X4_UPD_REGS 0, 1, 2, 3

.L_x4o_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X4_FIN_AEAD %rsi, %r11, %r12, %r13, .L_x4o_f32, .L_x4o_fd
    WIPE_128X4
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis128x4_open_oneshot_vaes)

FUNC_BEGIN(turkey_aegis128x4_mac_oneshot_vaes)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    movq       %r10, %r11
    X4_LOAD ARG1
    shrq       $7, %r10
    cmpq       $2, %r10
    jb         .L_x4m_1
.p2align 5
.L_x4m_2:
    X4_ABS_STEP ARG4,   0
    X4_ABS_STEP ARG4, 128
    addq       $256, ARG4
    subq       $2, %r10
    cmpq       $2, %r10
    jae        .L_x4m_2
.L_x4m_1:
    testq      %r10, %r10
    jz         .L_x4m_rem
    X4_ABS_STEP ARG4, 0
    addq       $128, ARG4
.L_x4m_rem:
    movq       %r11, %rax
    andq       $127, %rax
    jz         .L_x4m_fin
    /* Preserve data_len in %r11 while building masks in %rax, %r10. */
    movq       %r11, %r10
    andq       $127, %r10
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovd      %eax, %k1
    shrq       $32, %rax
    kmovd      %eax, %k2
    xorl       %eax, %eax
    subq       $64, %r10
    cmovbq     %rax, %r10
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovd      %eax, %k3
    shrq       $32, %rax
    kmovd      %eax, %k4
    X4_ABS_TAIL ARG4
.L_x4m_fin:
    shlq       $3, %r11
    X4_FIN_MAC ARG2, ARG3, %r11, .L_x4m_32, .L_x4m_f32, .L_x4m_d
    WIPE_128X4
    ret
FUNC_END(turkey_aegis128x4_mac_oneshot_vaes)

/*
 * AEGIS-128X4 native 512-bit ZMM (Intel AVX-512 VAES and AMD Zen 5+).
 * Uses zmm16..30 only: zero legacy ymm0..15 dirtying (no vzeroupper) and period-2 rotation.
 */

.macro X4Z_LOAD base
    vmovdqu64    0(\base), %zmm16
    vmovdqu64   64(\base), %zmm17
    vmovdqu64  128(\base), %zmm18
    vmovdqu64  192(\base), %zmm19
    vmovdqu64  256(\base), %zmm20
    vmovdqu64  320(\base), %zmm21
    vmovdqu64  384(\base), %zmm22
    vmovdqu64  448(\base), %zmm23
.endm

.macro X4Z_STORE base
    vmovdqu64  %zmm16,   0(\base)
    vmovdqu64  %zmm17,  64(\base)
    vmovdqu64  %zmm18, 128(\base)
    vmovdqu64  %zmm19, 192(\base)
    vmovdqu64  %zmm20, 256(\base)
    vmovdqu64  %zmm21, 320(\base)
    vmovdqu64  %zmm22, 384(\base)
    vmovdqu64  %zmm23, 448(\base)
.endm

.macro X4Z_UPD_REG m0, m1
    vaesenc    %zmm\m0, %zmm23, %zmm24
    vaesenc    %zmm\m1, %zmm19, %zmm25
    vaesenc    %zmm23,  %zmm22, %zmm23
    vaesenc    %zmm19,  %zmm18, %zmm19
    vaesenc    %zmm22,  %zmm21, %zmm22
    vaesenc    %zmm18,  %zmm17, %zmm18
    vaesenc    %zmm21,  %zmm20, %zmm21
    vaesenc    %zmm17,  %zmm16, %zmm17
    vpxord     %zmm24,  %zmm16, %zmm16
    vpxord     %zmm25,  %zmm20, %zmm20
.endm

.macro X4Z_ABS_STEP src_reg, off
    vmovdqu64  (\off)(\src_reg), %zmm24
    vmovdqu64  (\off+64)(\src_reg), %zmm25
    vaesenc    %zmm24, %zmm23, %zmm24
    vaesenc    %zmm25, %zmm19, %zmm25
    vaesenc    %zmm23, %zmm22, %zmm23
    vaesenc    %zmm19, %zmm18, %zmm19
    vaesenc    %zmm22, %zmm21, %zmm22
    vaesenc    %zmm18, %zmm17, %zmm18
    vaesenc    %zmm21, %zmm20, %zmm21
    vaesenc    %zmm17, %zmm16, %zmm17
    vpxord     %zmm24, %zmm16, %zmm16
    vpxord     %zmm25, %zmm20, %zmm20
.endm

/* Output prefetch distance (hides L1D RFO misses when dst != src > L1D). */
#define X4Z_PFW_DIST 1024
/* Minimum blocks remaining so a 512 B step stays inside the output buffer. */
#define X4Z_PFW_NEED ((X4Z_PFW_DIST + 512) / 128)

.macro X4Z_ENC_ROT s0,s1,s2,s3,s4,s5,s6,s7, n5,n6,n7, m0,m1, outp, inp, off, pfw=0
.if \pfw
    prefetchw  (\off+X4Z_PFW_DIST)(\outp)
    prefetchw  (\off+X4Z_PFW_DIST+64)(\outp)
.endif
    vmovdqu64  (\off)(\inp), %zmm\m0
    vmovdqu64  (\off+64)(\inp), %zmm\m1
    vaesenc    %zmm\s6, %zmm\s5, %zmm\n6
    vaesenc    %zmm\s5, %zmm\s4, %zmm\n5
    vpternlogd $0x78, %zmm\s7, %zmm\s6, %zmm\s5
    vaesenc    %zmm\s7, %zmm\s6, %zmm\n7
    vpternlogd $0x78, %zmm\s3, %zmm\s2, %zmm\s6
    vpternlogd $0x96, %zmm\m0, %zmm\s1, %zmm\s6
    vmovdqu64  %zmm\s6, (\off)(\outp)
    vpternlogd $0x96, %zmm\m1, %zmm\s2, %zmm\s5
    vmovdqu64  %zmm\s5, (\off+64)(\outp)
    vaesenc    %zmm\m0, %zmm\s7, %zmm\m0
    vaesenc    %zmm\m1, %zmm\s3, %zmm\m1
    vpxord     %zmm\s0, %zmm\m0, %zmm\m0
    vpxord     %zmm\s4, %zmm\m1, %zmm\m1
    vaesenc    %zmm\s3, %zmm\s2, %zmm\s3
    vaesenc    %zmm\s2, %zmm\s1, %zmm\s2
    vaesenc    %zmm\s1, %zmm\s0, %zmm\s1
.endm

.macro X4Z_DEC_ROT s0,s1,s2,s3,s4,s5,s6,s7, n5,n6,n7, n0,n4, outp, inp, off, pfw=0
.if \pfw
    prefetchw  (\off+X4Z_PFW_DIST)(\outp)
    prefetchw  (\off+X4Z_PFW_DIST+64)(\outp)
.endif
    vmovdqu64  (\off)(\inp), %zmm29
    vmovdqu64  (\off+64)(\inp), %zmm30
    vaesenc    %zmm\s0, %zmm\s7, %zmm\n0
    vaesenc    %zmm\s4, %zmm\s3, %zmm\n4
    vaesenc    %zmm\s6, %zmm\s5, %zmm\n6
    vaesenc    %zmm\s5, %zmm\s4, %zmm\n5
    vpternlogd $0x78, %zmm\s7, %zmm\s6, %zmm\s5
    vaesenc    %zmm\s7, %zmm\s6, %zmm\n7
    vpternlogd $0x78, %zmm\s3, %zmm\s2, %zmm\s6
    vpternlogd $0x96, %zmm29, %zmm\s1, %zmm\s6
    vpternlogd $0x96, %zmm30, %zmm\s2, %zmm\s5
    vmovdqu64  %zmm\s6, (\off)(\outp)
    vmovdqu64  %zmm\s5, (\off+64)(\outp)
    vpxord     %zmm\s6, %zmm\n0, %zmm\n0
    vpxord     %zmm\s5, %zmm\n4, %zmm\n4
    vaesenc    %zmm\s3, %zmm\s2, %zmm\s3
    vaesenc    %zmm\s2, %zmm\s1, %zmm\s2
    vaesenc    %zmm\s1, %zmm\s0, %zmm\s1
.endm

.macro X4Z_ENC_ONE outp, inp, off
    vmovdqu64  (\off)(\inp), %zmm26
    vmovdqu64  (\off+64)(\inp), %zmm27
    vpandd     %zmm18, %zmm19, %zmm24
    vpandd     %zmm22, %zmm23, %zmm25
    vpternlogd $0x96, %zmm17, %zmm22, %zmm24
    vpternlogd $0x96, %zmm18, %zmm21, %zmm25
    vpxord     %zmm26, %zmm24, %zmm24
    vpxord     %zmm27, %zmm25, %zmm25
    vmovdqu64  %zmm24, (\off)(\outp)
    vmovdqu64  %zmm25, (\off+64)(\outp)
    X4Z_UPD_REG 26, 27
.endm

.macro X4Z_DEC_ONE outp, inp, off
    vpandd     %zmm18, %zmm19, %zmm26
    vpandd     %zmm22, %zmm23, %zmm27
    vpternlogd $0x96, %zmm17, %zmm22, %zmm26
    vpternlogd $0x96, %zmm18, %zmm21, %zmm27
    vpxord     (\off)(\inp), %zmm26, %zmm26
    vpxord     (\off+64)(\inp), %zmm27, %zmm27
    vmovdqu64  %zmm26, (\off)(\outp)
    vmovdqu64  %zmm27, (\off+64)(\outp)
    X4Z_UPD_REG 26, 27
.endm

.macro X4Z_MAKE_MASKS len_reg
    movq       $-1, %rax
    bzhiq      \len_reg, %rax, %rax
    kmovq      %rax, %k1
    xorl       %eax, %eax
    movq       \len_reg, %r10
    subq       $64, %r10
    cmovbq     %rax, %r10
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovq      %rax, %k2
.endm

.macro X4Z_INIT key_reg, nonce_reg
    vbroadcasti32x4 (\key_reg), %zmm26
    vbroadcasti32x4 (\nonce_reg), %zmm27
    vbroadcasti32x4 .L_c0(%rip), %zmm18
    vbroadcasti32x4 .L_c1(%rip), %zmm17
    vmovdqa64  .L_ctx_x4a(%rip), %zmm28
    vpxord     %zmm27, %zmm26, %zmm16
    vmovdqa64  %zmm17, %zmm19
    vmovdqa64  %zmm16, %zmm20
    vpxord     %zmm18, %zmm26, %zmm21
    vpxord     %zmm17, %zmm26, %zmm22
    vmovdqa64  %zmm21, %zmm23
    .rept 10
    vpxord     %zmm28, %zmm19, %zmm19
    vpxord     %zmm28, %zmm23, %zmm23
    X4Z_UPD_REG 27, 26
    .endr
.endm

.macro X4Z_FIN_AEAD tag_reg, taglen_reg, ad_bits, msg_bits, lbl_32, lbl_done
    vmovq      \ad_bits, %xmm26
    vpinsrq    $1, \msg_bits, %xmm26, %xmm26
    vshufi64x2 $0x00, %zmm26, %zmm26, %zmm26
    vpxord     %zmm18, %zmm26, %zmm26
    .rept 7
    X4Z_UPD_REG 26, 26
    .endr
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vmovdqa64  %zmm16, %zmm24
    vpternlogd $0x96, %zmm18, %zmm17, %zmm24
    vmovdqa64  %zmm19, %zmm25
    vpternlogd $0x96, %zmm21, %zmm20, %zmm25
    vpternlogd $0x96, %zmm22, %zmm25, %zmm24
    vextracti64x4 $1, %zmm24, %ymm25
    vpxord     %ymm25, %ymm24, %ymm24
    vextracti32x4 $1, %ymm24, %xmm25
    vpxord     %xmm25, %xmm24, %xmm24
    vmovdqu64  %xmm24, (\tag_reg)
    jmp        \lbl_done
\lbl_32:
    vmovdqa64  %zmm16, %zmm24
    vpternlogd $0x96, %zmm18, %zmm17, %zmm24
    vpxord     %zmm19, %zmm24, %zmm24
    vextracti64x4 $1, %zmm24, %ymm25
    vpxord     %ymm25, %ymm24, %ymm24
    vextracti32x4 $1, %ymm24, %xmm25
    vpxord     %xmm25, %xmm24, %xmm24
    vmovdqu64  %xmm24,  0(\tag_reg)
    vmovdqa64  %zmm20, %zmm24
    vpternlogd $0x96, %zmm22, %zmm21, %zmm24
    vpxord     %zmm23, %zmm24, %zmm24
    vextracti64x4 $1, %zmm24, %ymm25
    vpxord     %ymm25, %ymm24, %ymm24
    vextracti32x4 $1, %ymm24, %xmm25
    vpxord     %xmm25, %xmm24, %xmm24
    vmovdqu64  %xmm24, 16(\tag_reg)
\lbl_done:
.endm

.macro X4Z_FIN_MAC tag_reg, taglen_reg, data_bits, lbl_32, lbl_f32, lbl_done
    leaq       0(, \taglen_reg, 8), %rax
    vmovq      \data_bits, %xmm26
    vpinsrq    $1, %rax, %xmm26, %xmm26
    vshufi64x2 $0x00, %zmm26, %zmm26, %zmm26
    vpxord     %zmm18, %zmm26, %zmm26
    .rept 7
    X4Z_UPD_REG 26, 26
    .endr
    cmpq       $16, \taglen_reg
    jne        \lbl_32
    vmovdqa64  %zmm16, %zmm24
    vpternlogd $0x96, %zmm18, %zmm17, %zmm24
    vmovdqa64  %zmm19, %zmm25
    vpternlogd $0x96, %zmm21, %zmm20, %zmm25
    vpternlogd $0x96, %zmm22, %zmm25, %zmm24
    vextracti64x4 $1, %zmm24, %ymm25
    vinserti32x4 $1, %xmm20, %ymm16, %ymm16
    vinserti32x4 $1, %xmm21, %ymm17, %ymm17
    vinserti32x4 $1, %xmm22, %ymm18, %ymm18
    vinserti32x4 $1, %xmm23, %ymm19, %ymm19
    L128_Y4_UPD 24
    L128_Y4_UPD 25
    jmp        \lbl_done\()_fin
\lbl_32:
    vmovdqa64  %zmm16, %zmm24
    vpternlogd $0x96, %zmm18, %zmm17, %zmm24
    vpxord     %zmm19, %zmm24, %zmm24
    vmovdqa64  %zmm20, %zmm25
    vpternlogd $0x96, %zmm22, %zmm21, %zmm25
    vpxord     %zmm23, %zmm25, %zmm25
    vextracti32x4 $1, %zmm24, %xmm26
    vextracti32x4 $1, %zmm25, %xmm29
    vinserti32x4 $1, %xmm29, %ymm26, %ymm26
    vextracti32x4 $2, %zmm24, %xmm27
    vextracti32x4 $2, %zmm25, %xmm29
    vinserti32x4 $1, %xmm29, %ymm27, %ymm27
    vextracti32x4 $3, %zmm24, %xmm28
    vextracti32x4 $3, %zmm25, %xmm29
    vinserti32x4 $1, %xmm29, %ymm28, %ymm28
    vinserti32x4 $1, %xmm20, %ymm16, %ymm16
    vinserti32x4 $1, %xmm21, %ymm17, %ymm17
    vinserti32x4 $1, %xmm22, %ymm18, %ymm18
    vinserti32x4 $1, %xmm23, %ymm19, %ymm19
    L128_Y4_UPD 26
    L128_Y4_UPD 27
    L128_Y4_UPD 28
\lbl_done\()_fin:
    movl       $4, %r10d
    L128_Y4_FIN \tag_reg, \taglen_reg, %r10, %rax, \lbl_f32, \lbl_done
.endm

FUNC_BEGIN(turkey_aegis128x4_init_vaes512)
    X4Z_INIT ARG2, ARG3
    X4Z_STORE ARG1
    ret
FUNC_END(turkey_aegis128x4_init_vaes512)

FUNC_BEGIN(turkey_aegis128x4_absorb_vaes512)
    testq      ARG3, ARG3
    jz         .L_x4za_ret
    X4Z_LOAD ARG1
    cmpq       $4, ARG3
    jb         .L_x4za_1
.p2align 5
.L_x4za_4:
    X4Z_ABS_STEP ARG2,   0
    X4Z_ABS_STEP ARG2, 128
    X4Z_ABS_STEP ARG2, 256
    X4Z_ABS_STEP ARG2, 384
    addq       $512, ARG2
    subq       $4, ARG3
    cmpq       $4, ARG3
    jae        .L_x4za_4
.L_x4za_1:
    testq      ARG3, ARG3
    jz         .L_x4za_done
.L_x4za_1l:
    X4Z_ABS_STEP ARG2, 0
    addq       $128, ARG2
    subq       $1, ARG3
    jnz        .L_x4za_1l
.L_x4za_done:
    X4Z_STORE ARG1
.L_x4za_ret:
    ret
FUNC_END(turkey_aegis128x4_absorb_vaes512)

FUNC_BEGIN(turkey_aegis128x4_enc_vaes512)
    testq      ARG4, ARG4
    jz         .L_x4ze_ret
    X4Z_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_x4ze_1
    cmpq       $X4Z_PFW_NEED, ARG4
    jb         .L_x4ze_4
.p2align 5
.L_x4ze_4_pfw:
    X4Z_ENC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, ARG2, ARG3,   0, 1
    X4Z_ENC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, ARG2, ARG3, 128, 1
    X4Z_ENC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, ARG2, ARG3, 256, 1
    X4Z_ENC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, ARG2, ARG3, 384, 1
    addq       $512, ARG2
    addq       $512, ARG3
    subq       $4, ARG4
    cmpq       $X4Z_PFW_NEED, ARG4
    jae        .L_x4ze_4_pfw
.p2align 5
.L_x4ze_4:
    X4Z_ENC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, ARG2, ARG3,   0
    X4Z_ENC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, ARG2, ARG3, 128
    X4Z_ENC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, ARG2, ARG3, 256
    X4Z_ENC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, ARG2, ARG3, 384
    addq       $512, ARG2
    addq       $512, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_x4ze_4
.L_x4ze_1:
    testq      ARG4, ARG4
    jz         .L_x4ze_done
.L_x4ze_1l:
    X4Z_ENC_ONE ARG2, ARG3, 0
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $1, ARG4
    jnz        .L_x4ze_1l
.L_x4ze_done:
    X4Z_STORE ARG1
.L_x4ze_ret:
    ret
FUNC_END(turkey_aegis128x4_enc_vaes512)

FUNC_BEGIN(turkey_aegis128x4_dec_vaes512)
    testq      ARG4, ARG4
    jz         .L_x4zd_ret
    X4Z_LOAD ARG1
    cmpq       $4, ARG4
    jb         .L_x4zd_1
    cmpq       $X4Z_PFW_NEED, ARG4
    jb         .L_x4zd_4
.p2align 5
.L_x4zd_4_pfw:
    X4Z_DEC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, ARG2, ARG3,   0, 1
    X4Z_DEC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, ARG2, ARG3, 128, 1
    X4Z_DEC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, ARG2, ARG3, 256, 1
    X4Z_DEC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, ARG2, ARG3, 384, 1
    addq       $512, ARG2
    addq       $512, ARG3
    subq       $4, ARG4
    cmpq       $X4Z_PFW_NEED, ARG4
    jae        .L_x4zd_4_pfw
.p2align 5
.L_x4zd_4:
    X4Z_DEC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, ARG2, ARG3,   0
    X4Z_DEC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, ARG2, ARG3, 128
    X4Z_DEC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, ARG2, ARG3, 256
    X4Z_DEC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, ARG2, ARG3, 384
    addq       $512, ARG2
    addq       $512, ARG3
    subq       $4, ARG4
    cmpq       $4, ARG4
    jae        .L_x4zd_4
.L_x4zd_1:
    testq      ARG4, ARG4
    jz         .L_x4zd_done
.L_x4zd_1l:
    X4Z_DEC_ONE ARG2, ARG3, 0
    addq       $128, ARG2
    addq       $128, ARG3
    subq       $1, ARG4
    jnz        .L_x4zd_1l
.L_x4zd_done:
    X4Z_STORE ARG1
.L_x4zd_ret:
    ret
FUNC_END(turkey_aegis128x4_dec_vaes512)

FUNC_BEGIN(turkey_aegis128x4_dec_partial_vaes512)
    X4Z_LOAD ARG1
    X4Z_MAKE_MASKS ARG4
    vmovdqu8    0(ARG3), %zmm24{%k1}{z}
    vmovdqu8   64(ARG3), %zmm25{%k2}{z}
    vpandd     %zmm18, %zmm19, %zmm26
    vpandd     %zmm22, %zmm23, %zmm27
    vpternlogd $0x96, %zmm17, %zmm22, %zmm26
    vpternlogd $0x96, %zmm18, %zmm21, %zmm27
    vpxord     %zmm24, %zmm26, %zmm26
    vpxord     %zmm25, %zmm27, %zmm27
    vmovdqu8   %zmm26, %zmm26{%k1}{z}
    vmovdqu8   %zmm27, %zmm27{%k2}{z}
    vmovdqu8   %zmm26,  0(ARG2){%k1}
    vmovdqu8   %zmm27, 64(ARG2){%k2}
    X4Z_UPD_REG 26, 27
    X4Z_STORE ARG1
    ret
FUNC_END(turkey_aegis128x4_dec_partial_vaes512)

FUNC_BEGIN(turkey_aegis128x4_finalize_vaes512)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    X4Z_LOAD ARG1
    X4Z_FIN_AEAD ARG2, ARG3, ARG4, %r10, .L_x4zf_32, .L_x4zf_d
    X4Z_STORE ARG1
    ret
FUNC_END(turkey_aegis128x4_finalize_vaes512)

FUNC_BEGIN(turkey_aegis128x4_finalize_mac_vaes512)
    X4Z_LOAD ARG1
    X4Z_FIN_MAC ARG2, ARG3, ARG4, .L_x4zfm_32, .L_x4zfm_f32, .L_x4zfm_d
    ret
FUNC_END(turkey_aegis128x4_finalize_mac_vaes512)

FUNC_BEGIN(turkey_aegis128x4_seal_oneshot_vaes512)
    ONESHOT_PROLOGUE
    X4Z_INIT %rcx, %r8

    testq      %r12, %r12
    jz         .L_x4zs_pt
    movq       %r12, %rcx
    shrq       $7, %rcx
    jz         .L_x4zs_ar
.p2align 5
.L_x4zs_al:
    X4Z_ABS_STEP %r9, 0
    addq       $128, %r9
    subq       $1, %rcx
    jnz        .L_x4zs_al
.L_x4zs_ar:
    movq       %r12, %rcx
    andq       $127, %rcx
    jz         .L_x4zs_pt
    X4Z_MAKE_MASKS %rcx
    vmovdqu8    0(%r9), %zmm26{%k1}{z}
    vmovdqu8   64(%r9), %zmm27{%k2}{z}
    X4Z_UPD_REG 26, 27

.L_x4zs_pt:
    movq       %r13, %rcx
    shrq       $7, %rcx
    cmpq       $4, %rcx
    jb         .L_x4zs_p1
    cmpq       $X4Z_PFW_NEED, %rcx
    jb         .L_x4zs_p4
.p2align 5
.L_x4zs_p4_pfw:
    X4Z_ENC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, %rdi, %rdx,   0, 1
    X4Z_ENC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, %rdi, %rdx, 128, 1
    X4Z_ENC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, %rdi, %rdx, 256, 1
    X4Z_ENC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, %rdi, %rdx, 384, 1
    addq       $512, %rdi
    addq       $512, %rdx
    subq       $4, %rcx
    cmpq       $X4Z_PFW_NEED, %rcx
    jae        .L_x4zs_p4_pfw
.p2align 5
.L_x4zs_p4:
    X4Z_ENC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, %rdi, %rdx,   0
    X4Z_ENC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, %rdi, %rdx, 128
    X4Z_ENC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, %rdi, %rdx, 256
    X4Z_ENC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, %rdi, %rdx, 384
    addq       $512, %rdi
    addq       $512, %rdx
    subq       $4, %rcx
    cmpq       $4, %rcx
    jae        .L_x4zs_p4
.L_x4zs_p1:
    testq      %rcx, %rcx
    jz         .L_x4zs_pr
.L_x4zs_p1l:
    X4Z_ENC_ONE %rdi, %rdx, 0
    addq       $128, %rdi
    addq       $128, %rdx
    subq       $1, %rcx
    jnz        .L_x4zs_p1l
.L_x4zs_pr:
    movq       %r13, %rcx
    andq       $127, %rcx
    jz         .L_x4zs_fin
    X4Z_MAKE_MASKS %rcx
    vmovdqu8    0(%rdx), %zmm26{%k1}{z}
    vmovdqu8   64(%rdx), %zmm27{%k2}{z}
    vpandd     %zmm18, %zmm19, %zmm24
    vpandd     %zmm22, %zmm23, %zmm25
    vpternlogd $0x96, %zmm17, %zmm22, %zmm24
    vpternlogd $0x96, %zmm18, %zmm21, %zmm25
    vpxord     %zmm26, %zmm24, %zmm24
    vpxord     %zmm27, %zmm25, %zmm25
    vmovdqu8   %zmm24,  0(%rdi){%k1}
    vmovdqu8   %zmm25, 64(%rdi){%k2}
    X4Z_UPD_REG 26, 27

.L_x4zs_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X4Z_FIN_AEAD %rsi, %r11, %r12, %r13, .L_x4zs_f32, .L_x4zs_fd
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis128x4_seal_oneshot_vaes512)

FUNC_BEGIN(turkey_aegis128x4_open_oneshot_vaes512)
    ONESHOT_PROLOGUE
    X4Z_INIT %rcx, %r8

    testq      %r12, %r12
    jz         .L_x4zo_ct
    movq       %r12, %rcx
    shrq       $7, %rcx
    jz         .L_x4zo_ar
.p2align 5
.L_x4zo_al:
    X4Z_ABS_STEP %r9, 0
    addq       $128, %r9
    subq       $1, %rcx
    jnz        .L_x4zo_al
.L_x4zo_ar:
    movq       %r12, %rcx
    andq       $127, %rcx
    jz         .L_x4zo_ct
    X4Z_MAKE_MASKS %rcx
    vmovdqu8    0(%r9), %zmm26{%k1}{z}
    vmovdqu8   64(%r9), %zmm27{%k2}{z}
    X4Z_UPD_REG 26, 27

.L_x4zo_ct:
    movq       %r13, %rcx
    shrq       $7, %rcx
    cmpq       $4, %rcx
    jb         .L_x4zo_p1
    cmpq       $X4Z_PFW_NEED, %rcx
    jb         .L_x4zo_p4
.p2align 5
.L_x4zo_p4_pfw:
    X4Z_DEC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, %rdi, %rdx,   0, 1
    X4Z_DEC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, %rdi, %rdx, 128, 1
    X4Z_DEC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, %rdi, %rdx, 256, 1
    X4Z_DEC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, %rdi, %rdx, 384, 1
    addq       $512, %rdi
    addq       $512, %rdx
    subq       $4, %rcx
    cmpq       $X4Z_PFW_NEED, %rcx
    jae        .L_x4zo_p4_pfw
.p2align 5
.L_x4zo_p4:
    X4Z_DEC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, %rdi, %rdx,   0
    X4Z_DEC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, %rdi, %rdx, 128
    X4Z_DEC_ROT 16,17,18,19,20, 21,22,23, 24,25,26, 27,28, %rdi, %rdx, 256
    X4Z_DEC_ROT 27,17,18,19,28, 24,25,26, 21,22,23, 16,20, %rdi, %rdx, 384
    addq       $512, %rdi
    addq       $512, %rdx
    subq       $4, %rcx
    cmpq       $4, %rcx
    jae        .L_x4zo_p4
.L_x4zo_p1:
    testq      %rcx, %rcx
    jz         .L_x4zo_pr
.L_x4zo_p1l:
    X4Z_DEC_ONE %rdi, %rdx, 0
    addq       $128, %rdi
    addq       $128, %rdx
    subq       $1, %rcx
    jnz        .L_x4zo_p1l
.L_x4zo_pr:
    movq       %r13, %rcx
    andq       $127, %rcx
    jz         .L_x4zo_fin
    X4Z_MAKE_MASKS %rcx
    vmovdqu8    0(%rdx), %zmm24{%k1}{z}
    vmovdqu8   64(%rdx), %zmm25{%k2}{z}
    vpandd     %zmm18, %zmm19, %zmm26
    vpandd     %zmm22, %zmm23, %zmm27
    vpternlogd $0x96, %zmm17, %zmm22, %zmm26
    vpternlogd $0x96, %zmm18, %zmm21, %zmm27
    vpxord     %zmm24, %zmm26, %zmm26
    vpxord     %zmm25, %zmm27, %zmm27
    vmovdqu8   %zmm26, %zmm26{%k1}{z}
    vmovdqu8   %zmm27, %zmm27{%k2}{z}
    vmovdqu8   %zmm26,  0(%rdi){%k1}
    vmovdqu8   %zmm27, 64(%rdi){%k2}
    X4Z_UPD_REG 26, 27

.L_x4zo_fin:
    shlq       $3, %r12
    shlq       $3, %r13
    X4Z_FIN_AEAD %rsi, %r11, %r12, %r13, .L_x4zo_f32, .L_x4zo_fd
    ONESHOT_EPILOGUE
FUNC_END(turkey_aegis128x4_open_oneshot_vaes512)

FUNC_BEGIN(turkey_aegis128x4_mac_oneshot_vaes512)
#if ABI_WIN64
    movq       40(%rsp), %r10
#else
    movq       %r8, %r10
#endif
    movq       %r10, %r11
    X4Z_LOAD ARG1
    shrq       $7, %r10
    cmpq       $4, %r10
    jb         .L_x4zm_1
.p2align 5
.L_x4zm_4:
    X4Z_ABS_STEP ARG4,   0
    X4Z_ABS_STEP ARG4, 128
    X4Z_ABS_STEP ARG4, 256
    X4Z_ABS_STEP ARG4, 384
    addq       $512, ARG4
    subq       $4, %r10
    cmpq       $4, %r10
    jae        .L_x4zm_4
.L_x4zm_1:
    testq      %r10, %r10
    jz         .L_x4zm_rem
.L_x4zm_1l:
    X4Z_ABS_STEP ARG4, 0
    addq       $128, ARG4
    subq       $1, %r10
    jnz        .L_x4zm_1l
.L_x4zm_rem:
    movq       %r11, %r10
    andq       $127, %r10
    jz         .L_x4zm_fin
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovq      %rax, %k1
    xorl       %eax, %eax
    subq       $64, %r10
    cmovbq     %rax, %r10
    movq       $-1, %rax
    bzhiq      %r10, %rax, %rax
    kmovq      %rax, %k2
    vmovdqu8    0(ARG4), %zmm26{%k1}{z}
    vmovdqu8   64(ARG4), %zmm27{%k2}{z}
    X4Z_UPD_REG 26, 27
.L_x4zm_fin:
    shlq       $3, %r11
    X4Z_FIN_MAC ARG2, ARG3, %r11, .L_x4zm_32, .L_x4zm_f32, .L_x4zm_d
    ret
FUNC_END(turkey_aegis128x4_mac_oneshot_vaes512)

NOTE_GNU_STACK
