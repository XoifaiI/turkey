/*
 * aes256gcm_arm64.S - AES-256-GCM for ARMv8-A with AES and PMULL (MIT OR Apache-2.0).
 *
 * Exports:
 *   turkey_aes256gcm_init_arm64
 *   turkey_aes256_encrypt_block_arm64
 *   turkey_ghash_update_arm64
 *   turkey_aes256gcm_ctr_ghash_enc_arm64
 *   turkey_aes256gcm_ctr_ghash_dec_arm64
 *   turkey_aes256gcm_seal_arm64
 *   turkey_aes256gcm_open_arm64
 *
 * Structure:
 *   - The 16-block loop interleaves AES-CTR and GHASH in pairs of instructions (2:2), which
 *     keeps aese+aesmc pairs 8-byte aligned.
 *   - The counter is kept big-endian and advanced by a byte add on byte 15. When that byte
 *     would carry, the slow path does the full 32-bit increment of SP 800-38D (inc_32).
 *   - Short messages encrypt J0 together with the tail blocks.
 * Secrets are never written to the stack.
 */

#include "arm64_asm_abi.inc"

.arch armv8-a+aes

TURKEY_ASM_RODATA
.p2align 4
TURKEY_ASM_LOCAL(aes_rot_idx):
    .byte 9, 6, 3, 12, 9, 6, 3, 12, 9, 6, 3, 12, 9, 6, 3, 12
TURKEY_ASM_LOCAL(aes_sub_idx):
    .byte 12, 9, 6, 3, 12, 9, 6, 3, 12, 9, 6, 3, 12, 9, 6, 3
TURKEY_ASM_LOCAL(be_incs):
    .byte 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1
    .byte 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,2
    .byte 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,4
TURKEY_ASM_LOCAL(le_incs):
    .word 0, 0, 0, 1
    .word 0, 0, 0, 2
    .word 0, 0, 0, 4
TURKEY_ASM_LOCAL(tail_mask):
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00

.text

/* Shared GHASH and AES macros (no EOR3) */

.macro GH_FINISH_BASE accH, accL, accM, poly, zero, t0, t1
    eor     \accM\().16b, \accM\().16b, \accL\().16b
    eor     \accM\().16b, \accM\().16b, \accH\().16b
    ext     \t0\().16b, \zero\().16b, \accM\().16b, #8
    ext     \t1\().16b, \accM\().16b, \zero\().16b, #8
    eor     \accL\().16b, \accL\().16b, \t0\().16b
    eor     \accH\().16b, \accH\().16b, \t1\().16b
    pmull   \t0\().1q, \accL\().1d, \poly\().1d
    ext     \accL\().16b, \accL\().16b, \accL\().16b, #8
    eor     \accL\().16b, \accL\().16b, \t0\().16b
    pmull   \t1\().1q, \accL\().1d, \poly\().1d
    ext     \accL\().16b, \accL\().16b, \accL\().16b, #8
    eor     \accH\().16b, \accH\().16b, \accL\().16b
    eor     \accH\().16b, \accH\().16b, \t1\().16b
    ext     \accH\().16b, \accH\().16b, \accH\().16b, #8
.endm

.macro GH_FINISH_BASE_V12 accH, accL, accM, poly, t0, t1
    eor     \accM\().16b, \accM\().16b, \accL\().16b
    eor     \accM\().16b, \accM\().16b, \accH\().16b
    ext     \t0\().16b, \poly\().16b, \accM\().16b, #8
    uzp2    \t1\().2d, \accM\().2d, \poly\().2d
    eor     \accL\().16b, \accL\().16b, \t0\().16b
    eor     \accH\().16b, \accH\().16b, \t1\().16b
    pmull   \t0\().1q, \accL\().1d, \poly\().1d
    ext     \accL\().16b, \accL\().16b, \accL\().16b, #8
    eor     \accL\().16b, \accL\().16b, \t0\().16b
    pmull   \t1\().1q, \accL\().1d, \poly\().1d
    ext     \accL\().16b, \accL\().16b, \accL\().16b, #8
    eor     \accH\().16b, \accH\().16b, \accL\().16b
    eor     \accH\().16b, \accH\().16b, \t1\().16b
    ext     \accH\().16b, \accH\().16b, \accH\().16b, #8
.endm

.macro GH_MUL1_BASE a, b, poly, zero, t0, t1, t2, t3, t4
    pmull   \t0\().1q, \a\().1d, \b\().1d
    pmull2  \t1\().1q, \a\().2d, \b\().2d
    ext     \t3\().16b, \a\().16b, \a\().16b, #8
    ext     \t4\().16b, \b\().16b, \b\().16b, #8
    eor     \t3\().8b, \t3\().8b, \a\().8b
    eor     \t4\().8b, \t4\().8b, \b\().8b
    pmull   \t2\().1q, \t3\().1d, \t4\().1d
    GH_FINISH_BASE \t0, \t1, \t2, \poly, \zero, \t3, \t4
    mov     \a\().16b, \t0\().16b
.endm

.macro GH_MUL1_BASE_V12 a, b, poly, t0, t1, t2, t3, t4
    pmull   \t0\().1q, \a\().1d, \b\().1d
    pmull2  \t1\().1q, \a\().2d, \b\().2d
    ext     \t3\().16b, \a\().16b, \a\().16b, #8
    ext     \t4\().16b, \b\().16b, \b\().16b, #8
    eor     \t3\().8b, \t3\().8b, \a\().8b
    eor     \t4\().8b, \t4\().8b, \b\().8b
    pmull   \t2\().1q, \t3\().1d, \t4\().1d
    GH_FINISH_BASE_V12 \t0, \t1, \t2, \poly, \t3, \t4
    mov     \a\().16b, \t0\().16b
.endm

.macro LOAD_HPOW1 vDst, vTmp, hp_base, idx, r0, r1
    and     \r0, \idx, #14
    ubfiz   \r1, \idx, #3, #1
    add     \r0, \hp_base, \r0, lsl #4
    add     \r0, \r0, \r1
    ldr     d\vDst, [\r0]
    ldr     d\vTmp, [\r0, #16]
    zip1    v\vDst\().2d, v\vDst\().2d, v\vTmp\().2d
.endm

.macro LOAD_PARTIAL vDst, ptr_reg, len_reg, p_tmp, r_lo, r_hi, r_t, r_sh
    mov     \p_tmp, \ptr_reg
    mov     \r_lo, #0
    mov     \r_hi, #0
    mov     \r_sh, #0
    tbz     \len_reg, #3, 10f
    ldr     \r_lo, [\p_tmp], #8
10:
    tbz     \len_reg, #2, 11f
    ldr     w\r_t, [\p_tmp], #4
    mov     \r_hi, x\r_t
    mov     \r_sh, #32
11:
    tbz     \len_reg, #1, 12f
    ldrh    w\r_t, [\p_tmp], #2
    lsl     x\r_t, x\r_t, \r_sh
    orr     \r_hi, \r_hi, x\r_t
    add     \r_sh, \r_sh, #16
12:
    tbz     \len_reg, #0, 13f
    ldrb    w\r_t, [\p_tmp]
    lsl     x\r_t, x\r_t, \r_sh
    orr     \r_hi, \r_hi, x\r_t
13:
    tbnz    \len_reg, #3, 14f
    mov     \r_lo, \r_hi
    mov     \r_hi, #0
14:
    fmov    d\vDst, \r_lo
    mov     v\vDst\().d[1], \r_hi
.endm

.macro STORE_PARTIAL vSrc, dst_reg, len_reg, p_tmp, r_lo, r_hi
    mov     \p_tmp, \dst_reg
    fmov    x\r_lo, d\vSrc
    mov     x\r_hi, v\vSrc\().d[1]
    tbz     \len_reg, #3, 20f
    str     x\r_lo, [\p_tmp], #8
    mov     x\r_lo, x\r_hi
20:
    tbz     \len_reg, #2, 21f
    str     w\r_lo, [\p_tmp], #4
    lsr     x\r_lo, x\r_lo, #32
21:
    tbz     \len_reg, #1, 22f
    strh    w\r_lo, [\p_tmp], #2
    lsr     x\r_lo, x\r_lo, #16
22:
    tbz     \len_reg, #0, 23f
    strb    w\r_lo, [\p_tmp]
23:
.endm

.macro AES_KEY_PREFIX state, mask, zero, tmp
    ext     \tmp\().16b, \zero\().16b, \state\().16b, #12
    eor     \state\().16b, \state\().16b, \tmp\().16b
    ext     \tmp\().16b, \zero\().16b, \tmp\().16b, #12
    eor     \state\().16b, \state\().16b, \tmp\().16b
    ext     \tmp\().16b, \zero\().16b, \tmp\().16b, #12
    eor     \state\().16b, \state\().16b, \tmp\().16b
    eor     \state\().16b, \state\().16b, \mask\().16b
.endm

/* turkey_aes256gcm_init_arm64(aes256gcm_key_impl_t *k, const u8 key[32]) */
TURKEY_ASM_FUNC turkey_aes256gcm_init_arm64
    ldp     q0, q1, [x1]
    movi    v2.16b, #0
    movi    v3.16b, #0
    TURKEY_ASM_ADR_LOCAL x2, TURKEY_ASM_LOCAL(aes_rot_idx)
    ldp     q4, q5, [x2]
    stp     q0, q1, [x0, #0]

    aese    v2.16b, v0.16b; aesmc v2.16b, v2.16b
    aese    v2.16b, v1.16b; aesmc v2.16b, v2.16b

    mov     w3, #1
    add     x4, x0, #32
.Linit_rk_loop:
    dup     v6.4s, w3
    mov     v7.16b, v1.16b
    aese    v7.16b, v3.16b
    tbl     v7.16b, {v7.16b}, v4.16b
    eor     v7.16b, v7.16b, v6.16b
    AES_KEY_PREFIX v0, v7, v3, v16
    aese    v2.16b, v0.16b; aesmc v2.16b, v2.16b

    mov     v7.16b, v0.16b
    aese    v7.16b, v3.16b
    tbl     v7.16b, {v7.16b}, v5.16b
    AES_KEY_PREFIX v1, v7, v3, v16
    stp     q0, q1, [x4], #32
    lsl     w3, w3, #1
    cmp     w3, #0x40
    b.eq    .Linit_rk_last
    aese    v2.16b, v1.16b; aesmc v2.16b, v2.16b
    b       .Linit_rk_loop

.Linit_rk_last:
    aese    v2.16b, v1.16b
    dup     v6.4s, w3
    mov     v7.16b, v1.16b
    aese    v7.16b, v3.16b
    tbl     v7.16b, {v7.16b}, v4.16b
    eor     v7.16b, v7.16b, v6.16b
    AES_KEY_PREFIX v0, v7, v3, v16
    str     q0, [x0, #224]
    eor     v2.16b, v2.16b, v0.16b

    rev64   v2.16b, v2.16b
    ext     v2.16b, v2.16b, v2.16b, #8
    fmov    x5, d2
    mov     x6, v2.d[1]
    asr     x7, x6, #63
    mov     x9, #0xc200000000000000
    lsl     x10, x6, #1
    orr     x10, x10, x5, lsr #63
    and     x11, x9, x7
    eor     x10, x10, x11
    lsl     x12, x5, #1
    and     x11, x7, #1
    eor     x12, x12, x11
    fmov    d0, x10
    mov     v0.d[1], x12

    fmov    d4, x9
    mov     v1.16b, v0.16b
    GH_MUL1_BASE v1, v0, v4, v3, v16, v17, v18, v19, v20
    mov     v5.16b, v1.16b

    add     x4, x0, #480
    zip1    v6.2d, v1.2d, v0.2d
    zip2    v7.2d, v1.2d, v0.2d
    stp     q6, q7, [x4]
    mov     w3, #7
.Linit_hp_loop:
    sub     x4, x4, #32
    pmull   v16.1q, v0.1d, v5.1d
    pmull2  v17.1q, v0.2d, v5.2d
    pmull   v20.1q, v1.1d, v5.1d
    pmull2  v21.1q, v1.2d, v5.2d
    ext     v19.16b, v0.16b, v0.16b, #8
    ext     v23.16b, v1.16b, v1.16b, #8
    ext     v24.16b, v5.16b, v5.16b, #8
    eor     v19.8b, v19.8b, v0.8b
    eor     v23.8b, v23.8b, v1.8b
    eor     v24.8b, v24.8b, v5.8b
    pmull   v18.1q, v19.1d, v24.1d
    pmull   v22.1q, v23.1d, v24.1d
    GH_FINISH_BASE v16, v17, v18, v4, v3, v25, v26
    GH_FINISH_BASE v20, v21, v22, v4, v3, v25, v26
    mov     v0.16b, v16.16b
    mov     v1.16b, v20.16b
    zip1    v6.2d, v1.2d, v0.2d
    zip2    v7.2d, v1.2d, v0.2d
    stp     q6, q7, [x4]
    subs    w3, w3, #1
    b.ne    .Linit_hp_loop
    ret
TURKEY_ASM_END turkey_aes256gcm_init_arm64

/* turkey_aes256_encrypt_block_arm64(out, rk, in); no stack */
TURKEY_ASM_FUNC turkey_aes256_encrypt_block_arm64
    ldr     q0, [x2]
    ldp     q1, q2, [x1, #0]
    ldp     q3, q4, [x1, #32]
    aese    v0.16b, v1.16b; aesmc v0.16b, v0.16b
    ldp     q5, q6, [x1, #64]
    aese    v0.16b, v2.16b; aesmc v0.16b, v0.16b
    ldp     q7, q16, [x1, #96]
    aese    v0.16b, v3.16b; aesmc v0.16b, v0.16b
    ldp     q17, q18, [x1, #128]
    aese    v0.16b, v4.16b; aesmc v0.16b, v0.16b
    ldp     q19, q20, [x1, #160]
    aese    v0.16b, v5.16b; aesmc v0.16b, v0.16b
    ldp     q21, q22, [x1, #192]
    aese    v0.16b, v6.16b; aesmc v0.16b, v0.16b
    ldr     q23, [x1, #224]
    aese    v0.16b, v7.16b;  aesmc v0.16b, v0.16b
    aese    v0.16b, v16.16b; aesmc v0.16b, v0.16b
    aese    v0.16b, v17.16b; aesmc v0.16b, v0.16b
    aese    v0.16b, v18.16b; aesmc v0.16b, v0.16b
    aese    v0.16b, v19.16b; aesmc v0.16b, v0.16b
    aese    v0.16b, v20.16b; aesmc v0.16b, v0.16b
    aese    v0.16b, v21.16b; aesmc v0.16b, v0.16b
    aese    v0.16b, v22.16b
    eor     v0.16b, v0.16b, v23.16b
    str     q0, [x0]
    ret
TURKEY_ASM_END turkey_aes256_encrypt_block_arm64

/* 16-block GHASH macros with one reduction, and tail macros */
.macro GH16_LDP_2ACC_INIT hp, blk, hoff, boff, hx
    ldp     q20, q21, [\blk, #\boff\()]
    ldp     q22, q23, [\hp, #\hoff\()]
    zip1    v24.2d, v20.2d, v21.2d
    zip2    v21.2d, v20.2d, v21.2d
    rev64   v20.16b, v24.16b
    rev64   v21.16b, v21.16b
    eor     v24.16b, v20.16b, v21.16b
    pmull   v17.1q, v20.1d, v22.1d
    pmull2  v10.1q, v20.2d, v22.2d
    pmull   v18.1q, v21.1d, v23.1d
    pmull2  v11.1q, v21.2d, v23.2d
    pmull   v19.1q, v24.1d, \hx\().1d
    pmull2  v12.1q, v24.2d, \hx\().2d
.endm

.macro GH16_LDP_2ACC hp, blk, hoff, boff, hx
    ldp     q20, q21, [\blk, #\boff\()]
    ldp     q22, q23, [\hp, #\hoff\()]
    zip1    v24.2d, v20.2d, v21.2d
    zip2    v21.2d, v20.2d, v21.2d
    rev64   v20.16b, v24.16b
    rev64   v21.16b, v21.16b
    eor     v24.16b, v20.16b, v21.16b
    pmull   v25.1q, v20.1d, v22.1d
    pmull2  v20.1q, v20.2d, v22.2d
    eor     v17.16b, v17.16b, v25.16b
    pmull   v26.1q, v21.1d, v23.1d
    eor     v10.16b, v10.16b, v20.16b
    pmull2  v21.1q, v21.2d, v23.2d
    eor     v18.16b, v18.16b, v26.16b
    pmull   v27.1q, v24.1d, \hx\().1d
    eor     v11.16b, v11.16b, v21.16b
    pmull2  v24.1q, v24.2d, \hx\().2d
    eor     v19.16b, v19.16b, v27.16b
    eor     v12.16b, v12.16b, v24.16b
.endm

.macro GH16_LDP_2ACC_INIT_ONCE hp, blk, hoff, boff
    ldp     q20, q21, [\blk, #\boff\()]
    ldp     q22, q23, [\hp, #\hoff\()]
    zip1    v24.2d, v20.2d, v21.2d
    zip2    v21.2d, v20.2d, v21.2d
    rev64   v20.16b, v24.16b
    rev64   v21.16b, v21.16b
    eor     v24.16b, v20.16b, v21.16b
    eor     v28.16b, v22.16b, v23.16b
    pmull   v17.1q, v20.1d, v22.1d
    pmull2  v10.1q, v20.2d, v22.2d
    pmull   v18.1q, v21.1d, v23.1d
    pmull2  v11.1q, v21.2d, v23.2d
    pmull   v19.1q, v24.1d, v28.1d
    pmull2  v12.1q, v24.2d, v28.2d
.endm

.macro GH16_LDP_2ACC_ONCE hp, blk, hoff, boff
    ldp     q20, q21, [\blk, #\boff\()]
    ldp     q22, q23, [\hp, #\hoff\()]
    zip1    v24.2d, v20.2d, v21.2d
    zip2    v21.2d, v20.2d, v21.2d
    rev64   v20.16b, v24.16b
    rev64   v21.16b, v21.16b
    eor     v24.16b, v20.16b, v21.16b
    eor     v28.16b, v22.16b, v23.16b
    pmull   v25.1q, v20.1d, v22.1d
    pmull2  v20.1q, v20.2d, v22.2d
    eor     v17.16b, v17.16b, v25.16b
    pmull   v26.1q, v21.1d, v23.1d
    eor     v10.16b, v10.16b, v20.16b
    pmull2  v21.1q, v21.2d, v23.2d
    eor     v18.16b, v18.16b, v26.16b
    pmull   v27.1q, v24.1d, v28.1d
    eor     v11.16b, v11.16b, v21.16b
    pmull2  v24.1q, v24.2d, v28.2d
    eor     v19.16b, v19.16b, v27.16b
    eor     v12.16b, v12.16b, v24.16b
.endm

.macro GHASH_BLOCKS_BASE hp, blk, nblk, r_n16, r_idx, r_t0, r_t1, lbl
    lsr     \r_n16, \nblk, #4
    cbz     \r_n16, .L\lbl\()_tail
    cmp     \r_n16, #1
    b.eq    .L\lbl\()_16_once
    ldp     q20, q21, [\hp, #0]
    ldp     q22, q23, [\hp, #32]
    ldp     q24, q25, [\hp, #64]
    ldp     q26, q27, [\hp, #96]
    eor     v0.16b, v20.16b, v21.16b
    eor     v1.16b, v22.16b, v23.16b
    eor     v2.16b, v24.16b, v25.16b
    eor     v3.16b, v26.16b, v27.16b
    ldp     q20, q21, [\hp, #128]
    ldp     q22, q23, [\hp, #160]
    ldp     q24, q25, [\hp, #192]
    ldp     q26, q27, [\hp, #224]
    eor     v4.16b, v20.16b, v21.16b
    eor     v5.16b, v22.16b, v23.16b
    eor     v6.16b, v24.16b, v25.16b
    eor     v7.16b, v26.16b, v27.16b
.p2align 4
.L\lbl\()_16:
    GH16_LDP_2ACC_INIT \hp, \blk, 224, 224, v7
    GH16_LDP_2ACC      \hp, \blk, 192, 192, v6
    GH16_LDP_2ACC      \hp, \blk, 160, 160, v5
    GH16_LDP_2ACC      \hp, \blk, 128, 128, v4
    GH16_LDP_2ACC      \hp, \blk,  96,  96, v3
    GH16_LDP_2ACC      \hp, \blk,  64,  64, v2
    GH16_LDP_2ACC      \hp, \blk,  32,  32, v1
    ldp     q20, q21, [\blk, #0]
    add     \blk, \blk, #256
    ldp     q22, q23, [\hp, #0]
    zip1    v24.2d, v20.2d, v21.2d
    zip2    v21.2d, v20.2d, v21.2d
    rev64   v20.16b, v24.16b
    rev64   v21.16b, v21.16b
    zip2    v28.2d, v16.2d, v9.2d
    mov     v16.d[1], xzr
    eor     v20.16b, v20.16b, v16.16b
    eor     v21.16b, v21.16b, v28.16b
    eor     v24.16b, v20.16b, v21.16b
    pmull   v25.1q, v20.1d, v22.1d
    pmull2  v20.1q, v20.2d, v22.2d
    eor     v17.16b, v17.16b, v25.16b
    pmull   v26.1q, v21.1d, v23.1d
    eor     v10.16b, v10.16b, v20.16b
    pmull2  v21.1q, v21.2d, v23.2d
    eor     v18.16b, v18.16b, v26.16b
    pmull   v27.1q, v24.1d, v0.1d
    eor     v11.16b, v11.16b, v21.16b
    pmull2  v24.1q, v24.2d, v0.2d
    eor     v19.16b, v19.16b, v27.16b
    eor     v12.16b, v12.16b, v24.16b
    eor     v16.16b, v17.16b, v10.16b
    eor     v18.16b, v18.16b, v11.16b
    eor     v19.16b, v19.16b, v12.16b
    GH_FINISH_BASE v16, v18, v19, v8, v9, v28, v29
    subs    \r_n16, \r_n16, #1
    b.ne    .L\lbl\()_16
    and     \nblk, \nblk, #15
    b       .L\lbl\()_tail
.L\lbl\()_16_once:
    GH16_LDP_2ACC_INIT_ONCE \hp, \blk, 224, 224
    GH16_LDP_2ACC_ONCE      \hp, \blk, 192, 192
    GH16_LDP_2ACC_ONCE      \hp, \blk, 160, 160
    GH16_LDP_2ACC_ONCE      \hp, \blk, 128, 128
    GH16_LDP_2ACC_ONCE      \hp, \blk,  96,  96
    GH16_LDP_2ACC_ONCE      \hp, \blk,  64,  64
    GH16_LDP_2ACC_ONCE      \hp, \blk,  32,  32
    ldp     q20, q21, [\blk, #0]
    add     \blk, \blk, #256
    ldp     q22, q23, [\hp, #0]
    zip1    v24.2d, v20.2d, v21.2d
    zip2    v21.2d, v20.2d, v21.2d
    rev64   v20.16b, v24.16b
    rev64   v21.16b, v21.16b
    zip2    v28.2d, v16.2d, v9.2d
    mov     v16.d[1], xzr
    eor     v20.16b, v20.16b, v16.16b
    eor     v21.16b, v21.16b, v28.16b
    eor     v24.16b, v20.16b, v21.16b
    eor     v28.16b, v22.16b, v23.16b
    pmull   v25.1q, v20.1d, v22.1d
    pmull2  v20.1q, v20.2d, v22.2d
    eor     v17.16b, v17.16b, v25.16b
    pmull   v26.1q, v21.1d, v23.1d
    eor     v10.16b, v10.16b, v20.16b
    pmull2  v21.1q, v21.2d, v23.2d
    eor     v18.16b, v18.16b, v26.16b
    pmull   v27.1q, v24.1d, v28.1d
    eor     v11.16b, v11.16b, v21.16b
    pmull2  v24.1q, v24.2d, v28.2d
    eor     v19.16b, v19.16b, v27.16b
    eor     v12.16b, v12.16b, v24.16b
    eor     v16.16b, v17.16b, v10.16b
    eor     v18.16b, v18.16b, v11.16b
    eor     v19.16b, v19.16b, v12.16b
    GH_FINISH_BASE v16, v18, v19, v8, v9, v28, v29
    and     \nblk, \nblk, #15
.L\lbl\()_tail:
    cbz     \nblk, .L\lbl\()_done
    mov     \r_idx, #16
    sub     \r_idx, \r_idx, \nblk
    ldr     q20, [\blk], #16
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v16.16b
    LOAD_HPOW1 21, 22, \hp, \r_idx, \r_t0, \r_t1
    pmull   v17.1q, v20.1d, v21.1d
    pmull2  v18.1q, v20.2d, v21.2d
    ext     v22.16b, v20.16b, v20.16b, #8
    ext     v23.16b, v21.16b, v21.16b, #8
    eor     v22.8b, v22.8b, v20.8b
    eor     v23.8b, v23.8b, v21.8b
    pmull   v19.1q, v22.1d, v23.1d
    add     \r_idx, \r_idx, #1
    subs    \nblk, \nblk, #1
    b.eq    .L\lbl\()_tred
.L\lbl\()_tloop:
    ldr     q20, [\blk], #16
    rev64   v20.16b, v20.16b
    LOAD_HPOW1 21, 22, \hp, \r_idx, \r_t0, \r_t1
    pmull   v24.1q, v20.1d, v21.1d
    pmull2  v25.1q, v20.2d, v21.2d
    ext     v22.16b, v20.16b, v20.16b, #8
    ext     v23.16b, v21.16b, v21.16b, #8
    eor     v22.8b, v22.8b, v20.8b
    eor     v23.8b, v23.8b, v21.8b
    pmull   v26.1q, v22.1d, v23.1d
    eor     v17.16b, v17.16b, v24.16b
    eor     v18.16b, v18.16b, v25.16b
    eor     v19.16b, v19.16b, v26.16b
    add     \r_idx, \r_idx, #1
    subs    \nblk, \nblk, #1
    b.ne    .L\lbl\()_tloop
.L\lbl\()_tred:
    mov     v16.16b, v17.16b
    GH_FINISH_BASE v16, v18, v19, v8, v9, v28, v29
.L\lbl\()_done:
.endm

/* turkey_ghash_update_arm64(k, acc, blocks, num_blocks) */
TURKEY_ASM_FUNC turkey_ghash_update_arm64
    cbz     x3, .Lgh_upd_ret
    stp     d8, d9, [sp, #-64]!
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]

    add     x4, x0, #256
    mov     x5, #0xc200000000000000
    fmov    d8, x5
    movi    v9.16b, #0
    ldr     q16, [x1]
    rev64   v16.16b, v16.16b

    GHASH_BLOCKS_BASE x4, x2, x3, x5, x6, x7, x9, gh_upd

    rev64   v16.16b, v16.16b
    str     q16, [x1]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8, d9, [sp], #64
.Lgh_upd_ret:
    ret
TURKEY_ASM_END turkey_ghash_update_arm64

/* Interleaved 16-block AES-CTR + GHASH macros and plain AES-CTR macros */
.macro A2 vA, vB, rk
    aese    \vA\().16b, \rk\().16b; aesmc \vA\().16b, \vA\().16b
    aese    \vB\().16b, \rk\().16b; aesmc \vB\().16b, \vB\().16b
.endm

.macro AES8_R rk
    A2 v15, v16, \rk; A2 v17, v18, \rk; A2 v19, v20, \rk; A2 v21, v22, \rk
.endm

.macro AES4_R rk
    A2 v15, v16, \rk; A2 v17, v18, \rk
.endm

.macro AES3_R rk
    aese    v15.16b, \rk\().16b; aesmc v15.16b, v15.16b
    aese    v16.16b, \rk\().16b; aesmc v16.16b, v16.16b
    aese    v17.16b, \rk\().16b; aesmc v17.16b, v17.16b
.endm

.macro AES2_R d0, d1, rk
    aese    \d0\().16b, \rk\().16b; aesmc \d0\().16b, \d0\().16b
    aese    \d1\().16b, \rk\().16b; aesmc \d1\().16b, \d1\().16b
.endm

.macro AES5_REGS_R rk
    aese    v15.16b, \rk\().16b; aesmc v15.16b, v15.16b
    aese    v16.16b, \rk\().16b; aesmc v16.16b, v16.16b
    aese    v17.16b, \rk\().16b; aesmc v17.16b, v17.16b
    aese    v18.16b, \rk\().16b; aesmc v18.16b, v18.16b
    aese    v19.16b, \rk\().16b; aesmc v19.16b, v19.16b
.endm

/*
 * GHASH pairs (ldp + zip1/zip2) interleaved 2:2 with AES. Relies on v12.d[1] == 0, which leaves
 * v13 free for BE +1.
 */
.macro P0_2X2_BASE x_hp, x_gh, hoff, rA, rB, rC
    ldp     q26, q27, [\x_gh, #0]
    add     \x_gh, \x_gh, #32
    A2      v15, v16, \rA
    ldp     q29, q30, [\x_hp, #\hoff\()]
    zip1    v28.2d, v26.2d, v27.2d
    A2      v17, v18, \rA
    zip2    v27.2d, v26.2d, v27.2d
    rev64   v26.16b, v28.16b
    A2      v19, v20, \rA
    rev64   v27.16b, v27.16b
    zip2    v31.2d, v23.2d, v12.2d
    A2      v21, v22, \rA

    mov     v23.d[1], xzr
    eor     v26.16b, v26.16b, v23.16b
    A2      v15, v16, \rB
    eor     v27.16b, v27.16b, v31.16b
    eor     v28.16b, v26.16b, v27.16b
    A2      v17, v18, \rB
    pmull   v23.1q, v26.1d, v29.1d
    pmull2  v26.1q, v26.2d, v29.2d
    A2      v19, v20, \rB
    eor     v29.16b, v29.16b, v30.16b
    pmull   v24.1q, v27.1d, v30.1d
    A2      v21, v22, \rB

    pmull2  v27.1q, v27.2d, v30.2d
    eor     v23.16b, v23.16b, v26.16b
    A2      v15, v16, \rC
    pmull   v25.1q, v28.1d, v29.1d
    pmull2  v28.1q, v28.2d, v29.2d
    A2      v17, v18, \rC
    eor     v24.16b, v24.16b, v27.16b
    eor     v25.16b, v25.16b, v28.16b
    A2      v19, v20, \rC
    A2      v21, v22, \rC
.endm

.macro P_2X2_BASE x_hp, x_gh, hoff, rA, rB, rC
    ldp     q26, q27, [\x_gh], #32
    ldp     q29, q30, [\x_hp, #\hoff\()]
    A2      v15, v16, \rA
    zip1    v28.2d, v26.2d, v27.2d
    zip2    v27.2d, v26.2d, v27.2d
    A2      v17, v18, \rA
    rev64   v26.16b, v28.16b
    rev64   v27.16b, v27.16b
    A2      v19, v20, \rA
    eor     v28.16b, v26.16b, v27.16b
    pmull   v31.1q, v26.1d, v29.1d
    A2      v21, v22, \rA

    pmull2  v26.1q, v26.2d, v29.2d
    eor     v29.16b, v29.16b, v30.16b
    A2      v15, v16, \rB
    eor     v23.16b, v23.16b, v31.16b
    pmull   v31.1q, v27.1d, v30.1d
    A2      v17, v18, \rB
    eor     v23.16b, v23.16b, v26.16b
    pmull2  v27.1q, v27.2d, v30.2d
    A2      v19, v20, \rB
    eor     v24.16b, v24.16b, v31.16b
    pmull   v31.1q, v28.1d, v29.1d
    A2      v21, v22, \rB

    eor     v24.16b, v24.16b, v27.16b
    pmull2  v28.1q, v28.2d, v29.2d
    A2      v15, v16, \rC
    eor     v25.16b, v25.16b, v31.16b
    eor     v25.16b, v25.16b, v28.16b
    A2      v17, v18, \rC
    A2      v19, v20, \rC
    A2      v21, v22, \rC
.endm

.macro P_2X2_LAST_BASE x_k, x_hp, x_gh, hoff, rA, rB, rC, load_rk14
    ldp     q26, q27, [\x_gh], #32
    ldp     q29, q30, [\x_hp, #\hoff\()]
    A2      v15, v16, \rA
    zip1    v28.2d, v26.2d, v27.2d
    zip2    v27.2d, v26.2d, v27.2d
    A2      v17, v18, \rA
    rev64   v26.16b, v28.16b
    rev64   v27.16b, v27.16b
    A2      v19, v20, \rA
    eor     v28.16b, v26.16b, v27.16b
    pmull   v31.1q, v26.1d, v29.1d
    A2      v21, v22, \rA

    pmull2  v26.1q, v26.2d, v29.2d
    eor     v29.16b, v29.16b, v30.16b
    A2      v15, v16, \rB
    eor     v23.16b, v23.16b, v31.16b
    pmull   v31.1q, v27.1d, v30.1d
    A2      v17, v18, \rB
    eor     v23.16b, v23.16b, v26.16b
    pmull2  v27.1q, v27.2d, v30.2d
    A2      v19, v20, \rB
    eor     v24.16b, v24.16b, v31.16b
    pmull   v31.1q, v28.1d, v29.1d
    A2      v21, v22, \rB

    eor     v24.16b, v24.16b, v27.16b
    pmull2  v28.1q, v28.2d, v29.2d
    A2      v15, v16, \rC
    eor     v25.16b, v25.16b, v31.16b
    eor     v25.16b, v25.16b, v28.16b
    A2      v17, v18, \rC
    .if \load_rk14
    ldp     q26, q27, [\x_k, #192]
    ldr     q28, [\x_k, #224]
    .else
    ldp     q26, q27, [\x_k, #192]
    eor     v25.16b, v25.16b, v24.16b
    .endif
    A2      v19, v20, \rC
    A2      v21, v22, \rC
.endm

/* Baseline GHASH pairs interleaved with one AES block (J0) or two (J0, tail) */
.macro ST16_PAIR_BASE_J1 x_hp, x_gh, hoff, rA, rB, rC
    ldp     q26, q27, [\x_gh], #32
    ldp     q29, q30, [\x_hp, #\hoff\()]
    aese    v15.16b, \rA\().16b; aesmc v15.16b, v15.16b
    zip1    v28.2d, v26.2d, v27.2d
    zip2    v27.2d, v26.2d, v27.2d
    rev64   v26.16b, v28.16b
    rev64   v27.16b, v27.16b
    eor     v28.16b, v26.16b, v27.16b
    pmull   v31.1q, v26.1d, v29.1d
    pmull2  v26.1q, v26.2d, v29.2d
    eor     v29.16b, v29.16b, v30.16b
    aese    v15.16b, \rB\().16b; aesmc v15.16b, v15.16b
    eor     v23.16b, v23.16b, v31.16b
    pmull   v31.1q, v27.1d, v30.1d
    eor     v23.16b, v23.16b, v26.16b
    pmull2  v27.1q, v27.2d, v30.2d
    eor     v24.16b, v24.16b, v31.16b
    pmull   v31.1q, v28.1d, v29.1d
    eor     v24.16b, v24.16b, v27.16b
    pmull2  v28.1q, v28.2d, v29.2d
    aese    v15.16b, \rC\().16b; aesmc v15.16b, v15.16b
    eor     v25.16b, v25.16b, v31.16b
    eor     v25.16b, v25.16b, v28.16b
.endm

.macro ST16_PAIR_BASE_J2 x_hp, x_gh, hoff, rA, rB, rC
    ldp     q26, q27, [\x_gh], #32
    ldp     q29, q30, [\x_hp, #\hoff\()]
    AES2_R  v15, v16, \rA
    zip1    v28.2d, v26.2d, v27.2d
    zip2    v27.2d, v26.2d, v27.2d
    rev64   v26.16b, v28.16b
    rev64   v27.16b, v27.16b
    eor     v28.16b, v26.16b, v27.16b
    pmull   v31.1q, v26.1d, v29.1d
    pmull2  v26.1q, v26.2d, v29.2d
    eor     v29.16b, v29.16b, v30.16b
    AES2_R  v15, v16, \rB
    eor     v23.16b, v23.16b, v31.16b
    pmull   v31.1q, v27.1d, v30.1d
    eor     v23.16b, v23.16b, v26.16b
    pmull2  v27.1q, v27.2d, v30.2d
    eor     v24.16b, v24.16b, v31.16b
    pmull   v31.1q, v28.1d, v29.1d
    eor     v24.16b, v24.16b, v27.16b
    pmull2  v28.1q, v28.2d, v29.2d
    AES2_R  v15, v16, \rC
    eor     v25.16b, v25.16b, v31.16b
    eor     v25.16b, v25.16b, v28.16b
.endm

/*
 * Interleaved 16-block AES-CTR + GHASH loop (v13 = BE +1, no counter loads).
 * Inputs:
 *   x_k, x_hp (k+256), x_dst, x_src, x_gh (may equal x_src and x_dst),
 *   x_n16 (>= 1, decremented to 0), w_ctr (ctr_u32 LE, updated += n16*16),
 *   x_inc (pointer to be_incs; le_incs at +48).
 *   v0..v11 = rk[0..11], v12 = {poly, 0}, v13 = BE +1, v14 = ctr_be (updated), v23 = acc_r.
 * Clobbers: w9, v15..v22, v24..v31.
 */
.macro STITCH16_BE_BASE x_k, x_hp, x_dst, x_src, x_gh, x_n16, w_ctr, x_inc, lbl
    add     v26.16b, v13.16b, v13.16b    /* BE +2 */
    add     v27.16b, v26.16b, v26.16b    /* BE +4 */
.p2align 6
.L\lbl\()_st16:
    and     w9, \w_ctr, #0xff
    cmp     w9, #239
    b.hi    .L\lbl\()_sh0
    mov     v15.16b, v14.16b
    add     v16.16b, v14.16b, v13.16b
    add     v17.16b, v14.16b, v26.16b
    add     v19.16b, v14.16b, v27.16b
    add     v18.16b, v16.16b, v26.16b
    add     v20.16b, v16.16b, v27.16b
    add     v21.16b, v17.16b, v27.16b
    add     v22.16b, v18.16b, v27.16b
    add     v14.16b, v19.16b, v27.16b
.L\lbl\()_h0:
    P0_2X2_BASE     \x_hp, \x_gh,  0, v0, v1, v2
    P_2X2_BASE      \x_hp, \x_gh, 32, v3, v4, v5
    P_2X2_BASE      \x_hp, \x_gh, 64, v6, v7, v8
    P_2X2_LAST_BASE \x_k, \x_hp, \x_gh, 96, v9, v10, v11, 1

    A2      v15, v16, v26
    A2      v17, v18, v26
    A2      v19, v20, v26
    A2      v21, v22, v26
    ldp     q29, q30, [\x_src, #0]
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b
    aese    v17.16b, v27.16b; aese v18.16b, v27.16b
    eor     v15.16b, v15.16b, v28.16b; eor v16.16b, v16.16b, v28.16b
    aese    v19.16b, v27.16b; aese v20.16b, v27.16b
    eor     v15.16b, v15.16b, v29.16b; eor v16.16b, v16.16b, v30.16b
    ldp     q29, q30, [\x_src, #32]; stp q15, q16, [\x_dst, #0]
    aese    v21.16b, v27.16b; aese v22.16b, v27.16b
    add     v26.16b, v13.16b, v13.16b
    eor     v17.16b, v17.16b, v28.16b; eor v18.16b, v18.16b, v28.16b
    eor     v19.16b, v19.16b, v28.16b; eor v20.16b, v20.16b, v28.16b
    eor     v17.16b, v17.16b, v29.16b; eor v18.16b, v18.16b, v30.16b
    ldp     q29, q30, [\x_src, #64]; stp q17, q18, [\x_dst, #32]
    add     v27.16b, v26.16b, v26.16b
    eor     v21.16b, v21.16b, v28.16b; eor v22.16b, v22.16b, v28.16b
    eor     v19.16b, v19.16b, v29.16b; eor v20.16b, v20.16b, v30.16b
    ldp     q29, q30, [\x_src, #96]; stp q19, q20, [\x_dst, #64]
    eor     v21.16b, v21.16b, v29.16b; eor v22.16b, v22.16b, v30.16b
    stp     q21, q22, [\x_dst, #96]

    cmp     w9, #239
    b.hi    .L\lbl\()_sh1
    add     \w_ctr, \w_ctr, #16
    mov     v15.16b, v14.16b
    add     v16.16b, v14.16b, v13.16b
    add     v17.16b, v14.16b, v26.16b
    add     v19.16b, v14.16b, v27.16b
    add     v18.16b, v16.16b, v26.16b
    add     v20.16b, v16.16b, v27.16b
    add     v21.16b, v17.16b, v27.16b
    add     v22.16b, v18.16b, v27.16b
    add     v14.16b, v19.16b, v27.16b
.L\lbl\()_h1:
    P_2X2_BASE      \x_hp, \x_gh, 128, v0, v1, v2
    P_2X2_BASE      \x_hp, \x_gh, 160, v3, v4, v5
    P_2X2_BASE      \x_hp, \x_gh, 192, v6, v7, v8
    P_2X2_LAST_BASE \x_k, \x_hp, \x_gh, 224, v9, v10, v11, 0

    A2      v15, v16, v26
    eor     v25.16b, v25.16b, v23.16b
    ext     v28.16b, v12.16b, v25.16b, #8
    A2      v17, v18, v26
    uzp2    v29.2d, v25.2d, v12.2d
    eor     v24.16b, v24.16b, v28.16b
    A2      v19, v20, v26
    eor     v23.16b, v23.16b, v29.16b
    pmull   v28.1q, v24.1d, v12.1d
    A2      v21, v22, v26
    ext     v24.16b, v24.16b, v24.16b, #8; aese v15.16b, v27.16b
    eor     v24.16b, v24.16b, v28.16b;     aese v16.16b, v27.16b
    pmull   v29.1q, v24.1d, v12.1d;        aese v17.16b, v27.16b
    ext     v24.16b, v24.16b, v24.16b, #8; aese v18.16b, v27.16b
    eor     v23.16b, v23.16b, v24.16b;     aese v19.16b, v27.16b
    ldr     q28, [\x_k, #224];             aese v20.16b, v27.16b
    eor     v23.16b, v23.16b, v29.16b;     aese v21.16b, v27.16b
    ext     v23.16b, v23.16b, v23.16b, #8; aese v22.16b, v27.16b
    ldp     q29, q30, [\x_src, #128]
    add     v26.16b, v13.16b, v13.16b
    eor     v15.16b, v15.16b, v28.16b; eor v16.16b, v16.16b, v28.16b
    eor     v17.16b, v17.16b, v28.16b; eor v18.16b, v18.16b, v28.16b
    eor     v15.16b, v15.16b, v29.16b; eor v16.16b, v16.16b, v30.16b
    ldp     q29, q30, [\x_src, #160]; stp q15, q16, [\x_dst, #128]
    add     v27.16b, v26.16b, v26.16b
    eor     v19.16b, v19.16b, v28.16b; eor v20.16b, v20.16b, v28.16b
    eor     v17.16b, v17.16b, v29.16b; eor v18.16b, v18.16b, v30.16b
    ldp     q29, q30, [\x_src, #192]; stp q17, q18, [\x_dst, #160]
    eor     v21.16b, v21.16b, v28.16b; eor v22.16b, v22.16b, v28.16b
    eor     v19.16b, v19.16b, v29.16b; eor v20.16b, v20.16b, v30.16b
    ldp     q29, q30, [\x_src, #224]; stp q19, q20, [\x_dst, #192]
    add     \x_src, \x_src, #256
    eor     v21.16b, v21.16b, v29.16b; eor v22.16b, v22.16b, v30.16b
    stp     q21, q22, [\x_dst, #224]
    add     \x_dst, \x_dst, #256
    subs    \x_n16, \x_n16, #1
    b.ne    .L\lbl\()_st16
    b       .L\lbl\()_st_done
.L\lbl\()_sh0:
    rev32   v14.16b, v14.16b
    ldp     q26, q27, [\x_inc, #48]; ldr q28, [\x_inc, #80]
    add     v16.4s, v14.4s, v26.4s; add v17.4s, v14.4s, v27.4s; add v18.4s, v16.4s, v27.4s
    add     v19.4s, v14.4s, v28.4s; add v20.4s, v16.4s, v28.4s; add v21.4s, v17.4s, v28.4s
    add     v22.4s, v18.4s, v28.4s; rev32 v15.16b, v14.16b; add v14.4s, v19.4s, v28.4s
    rev32   v16.16b, v16.16b; rev32 v17.16b, v17.16b; rev32 v18.16b, v18.16b
    rev32   v19.16b, v19.16b; rev32 v20.16b, v20.16b; rev32 v21.16b, v21.16b
    rev32   v22.16b, v22.16b
    b       .L\lbl\()_h0
.L\lbl\()_sh1:
    add     \w_ctr, \w_ctr, #16
    ldp     q26, q27, [\x_inc, #48]; ldr q28, [\x_inc, #80]
    add     v16.4s, v14.4s, v26.4s; add v17.4s, v14.4s, v27.4s; add v18.4s, v16.4s, v27.4s
    add     v19.4s, v14.4s, v28.4s; add v20.4s, v16.4s, v28.4s; add v21.4s, v17.4s, v28.4s
    add     v22.4s, v18.4s, v28.4s; rev32 v15.16b, v14.16b; add v14.4s, v19.4s, v28.4s
    rev32   v16.16b, v16.16b; rev32 v17.16b, v17.16b; rev32 v18.16b, v18.16b
    rev32   v19.16b, v19.16b; rev32 v20.16b, v20.16b; rev32 v21.16b, v21.16b
    rev32   v22.16b, v22.16b; rev32 v14.16b, v14.16b
    b       .L\lbl\()_h1
.L\lbl\()_st_done:
.endm

/*
 * AES-CTR XOR on nblk blocks, 8/4/3/2/1 at a time.
 * Expects v0..v11 = rk[0..11], v13 = BE +1, v14 = ctr_be (updated),
 * w_ctr = ctr_u32 (updated), x_inc = be_incs (LE at +48), x_k = k.
 */
.macro AES_CTR_SMALL_BASE x_k, x_dst, x_src, x_n, w_ctr, x_inc, lbl
    cmp     \x_n, #8
    b.lo    .L\lbl\()_lt8
.L\lbl\()_8:
    and     w9, \w_ctr, #0xff
    add     \w_ctr, \w_ctr, #8
    cmp     w9, #247
    b.hi    .L\lbl\()_8slow
    add     v26.16b, v13.16b, v13.16b
    add     v27.16b, v26.16b, v26.16b
    mov     v15.16b, v14.16b
    add     v16.16b, v14.16b, v13.16b
    add     v17.16b, v14.16b, v26.16b
    add     v19.16b, v14.16b, v27.16b
    add     v18.16b, v16.16b, v26.16b
    add     v20.16b, v16.16b, v27.16b
    add     v21.16b, v17.16b, v27.16b
    add     v22.16b, v18.16b, v27.16b
    add     v14.16b, v19.16b, v27.16b
.L\lbl\()_8body:
    ldp     q26, q27, [\x_k, #192]
    ldr     q28, [\x_k, #224]
    AES8_R  v0;  AES8_R v1;  AES8_R v2;  AES8_R v3
    AES8_R  v4;  AES8_R v5;  AES8_R v6;  AES8_R v7
    AES8_R  v8;  AES8_R v9;  AES8_R v10; AES8_R v11; AES8_R v26
    ldp     q29, q30, [\x_src, #0]
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b
    aese    v17.16b, v27.16b; aese v18.16b, v27.16b
    aese    v19.16b, v27.16b; aese v20.16b, v27.16b
    aese    v21.16b, v27.16b; aese v22.16b, v27.16b
    eor     v15.16b, v15.16b, v28.16b; eor v16.16b, v16.16b, v28.16b
    eor     v17.16b, v17.16b, v28.16b; eor v18.16b, v18.16b, v28.16b
    eor     v15.16b, v15.16b, v29.16b; eor v16.16b, v16.16b, v30.16b
    ldp     q29, q30, [\x_src, #32]; stp q15, q16, [\x_dst, #0]
    eor     v19.16b, v19.16b, v28.16b; eor v20.16b, v20.16b, v28.16b
    eor     v17.16b, v17.16b, v29.16b; eor v18.16b, v18.16b, v30.16b
    ldp     q29, q30, [\x_src, #64]; stp q17, q18, [\x_dst, #32]
    eor     v21.16b, v21.16b, v28.16b; eor v22.16b, v22.16b, v28.16b
    eor     v19.16b, v19.16b, v29.16b; eor v20.16b, v20.16b, v30.16b
    ldp     q29, q30, [\x_src, #96]; stp q19, q20, [\x_dst, #64]
    add     \x_src, \x_src, #128
    eor     v21.16b, v21.16b, v29.16b; eor v22.16b, v22.16b, v30.16b
    stp     q21, q22, [\x_dst, #96]
    add     \x_dst, \x_dst, #128
    sub     \x_n, \x_n, #8
    cmp     \x_n, #8
    b.hs    .L\lbl\()_8
    b       .L\lbl\()_lt8
.L\lbl\()_8slow:
    rev32   v14.16b, v14.16b
    ldp     q26, q27, [\x_inc, #48]; ldr q28, [\x_inc, #80]
    add     v16.4s, v14.4s, v26.4s; add v17.4s, v14.4s, v27.4s; add v18.4s, v16.4s, v27.4s
    add     v19.4s, v14.4s, v28.4s; add v20.4s, v16.4s, v28.4s; add v21.4s, v17.4s, v28.4s
    add     v22.4s, v18.4s, v28.4s; rev32 v15.16b, v14.16b; add v14.4s, v19.4s, v28.4s
    rev32   v16.16b, v16.16b; rev32 v17.16b, v17.16b; rev32 v18.16b, v18.16b
    rev32   v19.16b, v19.16b; rev32 v20.16b, v20.16b; rev32 v21.16b, v21.16b
    rev32   v22.16b, v22.16b; rev32 v14.16b, v14.16b
    b       .L\lbl\()_8body
.L\lbl\()_lt8:
    cmp     \x_n, #4
    b.lo    .L\lbl\()_lt4
    ldp     q26, q27, [\x_inc, #48]; ldr q28, [\x_inc, #80]
    rev32   v14.16b, v14.16b
    add     v16.4s, v14.4s, v26.4s; add v17.4s, v14.4s, v27.4s; add v18.4s, v16.4s, v27.4s
    rev32   v15.16b, v14.16b; add v14.4s, v14.4s, v28.4s; add \w_ctr, \w_ctr, #4
    rev32   v16.16b, v16.16b; rev32 v17.16b, v17.16b; rev32 v18.16b, v18.16b
    rev32   v14.16b, v14.16b
    ldp     q26, q27, [\x_k, #192]; ldr q28, [\x_k, #224]
    AES4_R  v0;  AES4_R v1;  AES4_R v2;  AES4_R v3
    AES4_R  v4;  AES4_R v5;  AES4_R v6;  AES4_R v7
    AES4_R  v8;  AES4_R v9;  AES4_R v10; AES4_R v11; AES4_R v26
    ldp     q29, q30, [\x_src, #0]
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b
    aese    v17.16b, v27.16b; aese v18.16b, v27.16b
    eor     v15.16b, v15.16b, v28.16b; eor v16.16b, v16.16b, v28.16b
    eor     v17.16b, v17.16b, v28.16b; eor v18.16b, v18.16b, v28.16b
    eor     v15.16b, v15.16b, v29.16b; eor v16.16b, v16.16b, v30.16b
    ldp     q29, q30, [\x_src, #32]; add \x_src, \x_src, #64
    stp     q15, q16, [\x_dst, #0]
    eor     v17.16b, v17.16b, v29.16b; eor v18.16b, v18.16b, v30.16b
    stp     q17, q18, [\x_dst, #32]; add \x_dst, \x_dst, #64
    sub     \x_n, \x_n, #4
.L\lbl\()_lt4:
    cbz     \x_n, .L\lbl\()_done
    ldp     q29, q30, [\x_inc, #48]
    rev32   v14.16b, v14.16b
    ldp     q26, q27, [\x_k, #192]
    ldr     q28, [\x_k, #224]
    cmp     \x_n, #2
    b.lo    .L\lbl\()_1
    b.eq    .L\lbl\()_2
    add     v16.4s, v14.4s, v29.4s; add v17.4s, v14.4s, v30.4s
    rev32   v15.16b, v14.16b; add v14.4s, v16.4s, v30.4s; add \w_ctr, \w_ctr, #3
    rev32   v16.16b, v16.16b; rev32 v17.16b, v17.16b; rev32 v14.16b, v14.16b
    AES3_R  v0;  AES3_R v1;  AES3_R v2;  AES3_R v3
    AES3_R  v4;  AES3_R v5;  AES3_R v6;  AES3_R v7
    AES3_R  v8;  AES3_R v9;  AES3_R v10; AES3_R v11; AES3_R v26
    ldp     q29, q30, [\x_src, #0]
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b; aese v17.16b, v27.16b
    eor     v15.16b, v15.16b, v28.16b; eor v16.16b, v16.16b, v28.16b
    eor     v17.16b, v17.16b, v28.16b
    eor     v15.16b, v15.16b, v29.16b; eor v16.16b, v16.16b, v30.16b
    ldr     q29, [\x_src, #32]; add \x_src, \x_src, #48
    stp     q15, q16, [\x_dst, #0]
    eor     v17.16b, v17.16b, v29.16b
    str     q17, [\x_dst, #32]; add \x_dst, \x_dst, #48
    b       .L\lbl\()_done
.L\lbl\()_2:
    add     v16.4s, v14.4s, v29.4s
    rev32   v15.16b, v14.16b; add v14.4s, v14.4s, v30.4s; add \w_ctr, \w_ctr, #2
    rev32   v16.16b, v16.16b; rev32 v14.16b, v14.16b
    AES2_R  v15, v16, v0;  AES2_R v15, v16, v1;  AES2_R v15, v16, v2
    AES2_R  v15, v16, v3;  AES2_R v15, v16, v4;  AES2_R v15, v16, v5
    AES2_R  v15, v16, v6;  AES2_R v15, v16, v7;  AES2_R v15, v16, v8
    AES2_R  v15, v16, v9;  AES2_R v15, v16, v10; AES2_R v15, v16, v11
    AES2_R  v15, v16, v26
    ldp     q29, q30, [\x_src], #32
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b
    eor     v15.16b, v15.16b, v28.16b; eor v16.16b, v16.16b, v28.16b
    eor     v15.16b, v15.16b, v29.16b; eor v16.16b, v16.16b, v30.16b
    stp     q15, q16, [\x_dst], #32
    b       .L\lbl\()_done
.L\lbl\()_1:
    rev32   v15.16b, v14.16b; add v14.4s, v14.4s, v29.4s; add \w_ctr, \w_ctr, #1
    rev32   v14.16b, v14.16b
    ldr     q30, [\x_src], #16
    aese    v15.16b, v0.16b;  aesmc v15.16b, v15.16b
    aese    v15.16b, v1.16b;  aesmc v15.16b, v15.16b
    aese    v15.16b, v2.16b;  aesmc v15.16b, v15.16b
    aese    v15.16b, v3.16b;  aesmc v15.16b, v15.16b
    aese    v15.16b, v4.16b;  aesmc v15.16b, v15.16b
    aese    v15.16b, v5.16b;  aesmc v15.16b, v15.16b
    aese    v15.16b, v6.16b;  aesmc v15.16b, v15.16b
    aese    v15.16b, v7.16b;  aesmc v15.16b, v15.16b
    aese    v15.16b, v8.16b;  aesmc v15.16b, v15.16b
    aese    v15.16b, v9.16b;  aesmc v15.16b, v15.16b
    aese    v15.16b, v10.16b; aesmc v15.16b, v15.16b
    aese    v15.16b, v11.16b; aesmc v15.16b, v15.16b
    aese    v15.16b, v26.16b; aesmc v15.16b, v15.16b
    aese    v15.16b, v27.16b
    eor     v30.16b, v30.16b, v28.16b
    eor     v15.16b, v15.16b, v30.16b
    str     q15, [\x_dst], #16
.L\lbl\()_done:
.endm

/* turkey_aes256gcm_ctr_ghash_enc_arm64(k, ct, pt, nblk, ctr_be, acc) */
TURKEY_ASM_FUNC turkey_aes256gcm_ctr_ghash_enc_arm64
    cbz     x3, .Lcg_enc_ret
    stp     d8, d9, [sp, #-96]!
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    stp     x19, x20, [sp, #64]
    stp     x21, x22, [sp, #80]

    ldp     q0, q1, [x0, #0];   ldp q2, q3, [x0, #32];   ldp q4, q5, [x0, #64]
    ldp     q6, q7, [x0, #96];  ldp q8, q9, [x0, #128];  ldp q10, q11, [x0, #160]
    mov     x9, #0xc200000000000000
    fmov    d12, x9
    TURKEY_ASM_ADR_LOCAL x21, TURKEY_ASM_LOCAL(be_incs)
    ldr     q13, [x21, #0]
    ldr     q14, [x4]
    mov     w8, v14.s[3]
    rev     w8, w8
    ldr     q23, [x5]
    rev64   v23.16b, v23.16b
    add     x6, x0, #256

    cmp     x3, #32
    b.lo    .Lcg_enc_tail

    mov     x19, x1
    mov     x7, #16
    AES_CTR_SMALL_BASE x0, x1, x2, x7, w8, x21, cge_pre
    lsr     x7, x3, #4
    sub     x7, x7, #1
    STITCH16_BE_BASE x0, x6, x1, x2, x19, x7, w8, x21, cge_main
    and     x3, x3, #15
    mov     x20, x19
    mov     x7, x3
    AES_CTR_SMALL_BASE x0, x1, x2, x7, w8, x21, cge_rem
    add     x3, x3, #16
    b       .Lcg_enc_gh

.Lcg_enc_tail:
    mov     x20, x1
    mov     x7, x3
    AES_CTR_SMALL_BASE x0, x1, x2, x7, w8, x21, cge_sm

.Lcg_enc_gh:
    str     q14, [x4]
    mov     v16.16b, v23.16b
    mov     v8.16b, v12.16b
    movi    v9.16b, #0
    GHASH_BLOCKS_BASE x6, x20, x3, x7, x10, x11, x12, cge_gh
    rev64   v16.16b, v16.16b
    str     q16, [x5]

    ldp     x21, x22, [sp, #80]
    ldp     x19, x20, [sp, #64]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8, d9, [sp], #96
.Lcg_enc_ret:
    ret
TURKEY_ASM_END turkey_aes256gcm_ctr_ghash_enc_arm64

/* turkey_aes256gcm_ctr_ghash_dec_arm64(k, pt, ct, nblk, ctr_be, acc) */
TURKEY_ASM_FUNC turkey_aes256gcm_ctr_ghash_dec_arm64
    cbz     x3, .Lcg_dec_ret
    stp     d8, d9, [sp, #-96]!
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    stp     x19, x20, [sp, #64]
    stp     x21, x22, [sp, #80]

    ldp     q0, q1, [x0, #0];   ldp q2, q3, [x0, #32];   ldp q4, q5, [x0, #64]
    ldp     q6, q7, [x0, #96];  ldp q8, q9, [x0, #128];  ldp q10, q11, [x0, #160]
    mov     x9, #0xc200000000000000
    fmov    d12, x9
    TURKEY_ASM_ADR_LOCAL x21, TURKEY_ASM_LOCAL(be_incs)
    ldr     q13, [x21, #0]
    ldr     q14, [x4]
    mov     w8, v14.s[3]
    rev     w8, w8
    ldr     q23, [x5]
    rev64   v23.16b, v23.16b
    add     x6, x0, #256

    lsr     x7, x3, #4
    cbz     x7, .Lcg_dec_rem
    mov     x19, x2
    STITCH16_BE_BASE x0, x6, x1, x2, x19, x7, w8, x21, cgd_main
    and     x3, x3, #15
    cbz     x3, .Lcg_dec_finish

.Lcg_dec_rem:
    mov     x19, x2
    mov     x20, x3
    mov     v16.16b, v23.16b
    mov     x11, #16
    sub     x11, x11, x3
    ldr     q20, [x2], #16
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v16.16b
    LOAD_HPOW1 21, 22, x6, x11, x12, x13
    pmull   v17.1q, v20.1d, v21.1d
    pmull2  v18.1q, v20.2d, v21.2d
    ext     v22.16b, v20.16b, v20.16b, #8
    ext     v23.16b, v21.16b, v21.16b, #8
    eor     v22.8b, v22.8b, v20.8b
    eor     v23.8b, v23.8b, v21.8b
    pmull   v19.1q, v22.1d, v23.1d
    add     x11, x11, #1
    subs    x3, x3, #1
    b.eq    .Lcg_dec_tred
.Lcg_dec_tloop:
    ldr     q20, [x2], #16
    rev64   v20.16b, v20.16b
    LOAD_HPOW1 21, 22, x6, x11, x12, x13
    pmull   v24.1q, v20.1d, v21.1d
    pmull2  v25.1q, v20.2d, v21.2d
    ext     v22.16b, v20.16b, v20.16b, #8
    ext     v23.16b, v21.16b, v21.16b, #8
    eor     v22.8b, v22.8b, v20.8b
    eor     v23.8b, v23.8b, v21.8b
    pmull   v26.1q, v22.1d, v23.1d
    eor     v17.16b, v17.16b, v24.16b
    eor     v18.16b, v18.16b, v25.16b
    eor     v19.16b, v19.16b, v26.16b
    add     x11, x11, #1
    subs    x3, x3, #1
    b.ne    .Lcg_dec_tloop
.Lcg_dec_tred:
    mov     v23.16b, v17.16b
    GH_FINISH_BASE_V12 v23, v18, v19, v12, v28, v29
    AES_CTR_SMALL_BASE x0, x1, x19, x20, w8, x21, cgd_rem

.Lcg_dec_finish:
    str     q14, [x4]
    rev64   v23.16b, v23.16b
    str     q23, [x5]
    ldp     x21, x22, [sp, #80]
    ldp     x19, x20, [sp, #64]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8, d9, [sp], #96
.Lcg_dec_ret:
    ret
TURKEY_ASM_END turkey_aes256gcm_ctr_ghash_dec_arm64

/* Macros for 1/2/5-block AES interleaved with the J0 and length-block GHASH */
.macro AES1_FROM_REGS x_k, dst
    ldp     q26, q27, [\x_k, #192]
    ldr     q28, [\x_k, #224]
    aese \dst\().16b, v0.16b;  aesmc \dst\().16b, \dst\().16b
    aese \dst\().16b, v1.16b;  aesmc \dst\().16b, \dst\().16b
    aese \dst\().16b, v2.16b;  aesmc \dst\().16b, \dst\().16b
    aese \dst\().16b, v3.16b;  aesmc \dst\().16b, \dst\().16b
    aese \dst\().16b, v4.16b;  aesmc \dst\().16b, \dst\().16b
    aese \dst\().16b, v5.16b;  aesmc \dst\().16b, \dst\().16b
    aese \dst\().16b, v6.16b;  aesmc \dst\().16b, \dst\().16b
    aese \dst\().16b, v7.16b;  aesmc \dst\().16b, \dst\().16b
    aese \dst\().16b, v8.16b;  aesmc \dst\().16b, \dst\().16b
    aese \dst\().16b, v9.16b;  aesmc \dst\().16b, \dst\().16b
    aese \dst\().16b, v10.16b; aesmc \dst\().16b, \dst\().16b
    aese \dst\().16b, v11.16b; aesmc \dst\().16b, \dst\().16b
    aese \dst\().16b, v26.16b; aesmc \dst\().16b, \dst\().16b
    aese \dst\().16b, v27.16b
    eor  \dst\().16b, \dst\().16b, v28.16b
.endm

.macro AES1_AND_LEN_MUL x_k
    ldp     q26, q27, [\x_k, #192]
    ldr     q28, [\x_k, #224]
    aese    v15.16b, v0.16b;  aesmc v15.16b, v15.16b
    pmull   v22.1q, v20.1d, v21.1d
    pmull2  v24.1q, v20.2d, v21.2d
    aese    v15.16b, v1.16b;  aesmc v15.16b, v15.16b
    ext     v29.16b, v20.16b, v20.16b, #8
    ext     v30.16b, v21.16b, v21.16b, #8
    aese    v15.16b, v2.16b;  aesmc v15.16b, v15.16b
    eor     v29.8b, v29.8b, v20.8b
    eor     v30.8b, v30.8b, v21.8b
    aese    v15.16b, v3.16b;  aesmc v15.16b, v15.16b
    pmull   v25.1q, v29.1d, v30.1d
    aese    v15.16b, v4.16b;  aesmc v15.16b, v15.16b
    aese    v15.16b, v5.16b;  aesmc v15.16b, v15.16b
    eor     v25.16b, v25.16b, v24.16b
    eor     v25.16b, v25.16b, v22.16b
    aese    v15.16b, v6.16b;  aesmc v15.16b, v15.16b
    ext     v29.16b, v12.16b, v25.16b, #8
    uzp2    v30.2d, v25.2d, v12.2d
    aese    v15.16b, v7.16b;  aesmc v15.16b, v15.16b
    eor     v24.16b, v24.16b, v29.16b
    eor     v22.16b, v22.16b, v30.16b
    aese    v15.16b, v8.16b;  aesmc v15.16b, v15.16b
    pmull   v29.1q, v24.1d, v12.1d
    ext     v24.16b, v24.16b, v24.16b, #8
    aese    v15.16b, v9.16b;  aesmc v15.16b, v15.16b
    eor     v24.16b, v24.16b, v29.16b
    pmull   v30.1q, v24.1d, v12.1d
    aese    v15.16b, v10.16b; aesmc v15.16b, v15.16b
    ext     v24.16b, v24.16b, v24.16b, #8
    eor     v22.16b, v22.16b, v24.16b
    aese    v15.16b, v11.16b; aesmc v15.16b, v15.16b
    eor     v22.16b, v22.16b, v30.16b
    ext     v22.16b, v22.16b, v22.16b, #8
    aese    v15.16b, v26.16b; aesmc v15.16b, v15.16b
    aese    v15.16b, v27.16b
    rev64   v20.16b, v22.16b
    eor     v15.16b, v15.16b, v28.16b
.endm

.macro AES2_FROM_REGS x_k, d0, d1
    ldp     q26, q27, [\x_k, #192]
    ldr     q28, [\x_k, #224]
    AES2_R  \d0, \d1, v0;  AES2_R \d0, \d1, v1;  AES2_R \d0, \d1, v2
    AES2_R  \d0, \d1, v3;  AES2_R \d0, \d1, v4;  AES2_R \d0, \d1, v5
    AES2_R  \d0, \d1, v6;  AES2_R \d0, \d1, v7;  AES2_R \d0, \d1, v8
    AES2_R  \d0, \d1, v9;  AES2_R \d0, \d1, v10; AES2_R \d0, \d1, v11
    AES2_R  \d0, \d1, v26
    aese    \d0\().16b, v27.16b; aese \d1\().16b, v27.16b
    eor     \d0\().16b, \d0\().16b, v28.16b
    eor     \d1\().16b, \d1\().16b, v28.16b
.endm

.macro AES5_FROM_REGS x_k
    ldp     q26, q27, [\x_k, #192]
    ldr     q28, [\x_k, #224]
    AES5_REGS_R v0;  AES5_REGS_R v1;  AES5_REGS_R v2;  AES5_REGS_R v3
    AES5_REGS_R v4;  AES5_REGS_R v5;  AES5_REGS_R v6;  AES5_REGS_R v7
    AES5_REGS_R v8;  AES5_REGS_R v9;  AES5_REGS_R v10; AES5_REGS_R v11
    AES5_REGS_R v26
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b
    aese    v17.16b, v27.16b; aese v18.16b, v27.16b
    aese    v19.16b, v27.16b
    eor     v15.16b, v15.16b, v28.16b; eor v16.16b, v16.16b, v28.16b
    eor     v17.16b, v17.16b, v28.16b; eor v18.16b, v18.16b, v28.16b
    eor     v19.16b, v19.16b, v28.16b
.endm

.macro AES5_R rk
    aese    v0.16b, \rk\().16b; aesmc v0.16b, v0.16b
    aese    v1.16b, \rk\().16b; aesmc v1.16b, v1.16b
    aese    v2.16b, \rk\().16b; aesmc v2.16b, v2.16b
    aese    v3.16b, \rk\().16b; aesmc v3.16b, v3.16b
    aese    v4.16b, \rk\().16b; aesmc v4.16b, v4.16b
.endm

/* turkey_aes256gcm_seal_arm64(k, ct, tag, nonce, aad, aad_len, pt, len) */
TURKEY_ASM_FUNC turkey_aes256gcm_seal_arm64
    cmp     x7, #64
    ccmp    x5, #16, #0, eq
    b.ne    .Lseal_gen

    ldr     d0, [x3]
    ldr     w9, [x3, #8]
    mov     v0.s[2], w9
    mov     w10, #0x01000000; mov v0.s[3], w10
    mov     v1.16b, v0.16b; mov v2.16b, v0.16b; mov v3.16b, v0.16b; mov v4.16b, v0.16b
    mov     w10, #0x02000000; mov v1.s[3], w10
    mov     w10, #0x03000000; mov v2.s[3], w10
    mov     w10, #0x04000000; mov v3.s[3], w10
    mov     w10, #0x05000000; mov v4.s[3], w10

    ldr     q20, [x4]
    ldp     q5, q6, [x0, #0]; ldp q7, q16, [x0, #32]
    rev64   v20.16b, v20.16b
    mov     x9, #128; mov x10, #512; fmov d21, x9; mov v21.d[1], x10
    AES5_R  v5; ldp q22, q23, [x0, #416]
    AES5_R  v6; ldp q24, q25, [x0, #448]
    AES5_R  v7; ldp q26, q27, [x0, #480]
    AES5_R  v16
    ldp     q5, q6, [x0, #64]; ldp q7, q16, [x0, #96]
    AES5_R  v5; ldp q28, q29, [x6, #0]
    AES5_R  v6; ldp q30, q31, [x6, #32]
    AES5_R  v7; mov x9, #0xc200000000000000; fmov d19, x9
    AES5_R  v16
    ldp     q5, q6, [x0, #128]; ldp q7, q16, [x0, #160]
    AES5_R  v5; AES5_R v6; AES5_R v7; AES5_R v16
    ldp     q5, q6, [x0, #192]; ldr q7, [x0, #224]
    AES5_R  v5
    aese    v0.16b, v6.16b; aese v1.16b, v6.16b; aese v2.16b, v6.16b
    aese    v3.16b, v6.16b; aese v4.16b, v6.16b
    eor     v0.16b, v0.16b, v7.16b
    eor     v28.16b, v28.16b, v7.16b; eor v29.16b, v29.16b, v7.16b
    eor     v30.16b, v30.16b, v7.16b; eor v31.16b, v31.16b, v7.16b
    eor     v1.16b, v1.16b, v28.16b; eor v2.16b, v2.16b, v29.16b
    eor     v3.16b, v3.16b, v30.16b; eor v4.16b, v4.16b, v31.16b
    stp     q1, q2, [x1, #0]; stp q3, q4, [x1, #32]

    rev64   v1.16b, v1.16b; rev64 v2.16b, v2.16b; rev64 v3.16b, v3.16b; rev64 v4.16b, v4.16b
    zip1    v5.2d, v20.2d, v1.2d; zip2 v6.2d, v20.2d, v1.2d
    zip1    v7.2d, v2.2d, v3.2d;  zip2 v16.2d, v2.2d, v3.2d
    zip1    v17.2d, v4.2d, v21.2d; zip2 v18.2d, v4.2d, v21.2d

    eor     v20.16b, v5.16b, v6.16b; eor v21.16b, v22.16b, v23.16b
    pmull   v28.1q, v5.1d, v22.1d;  pmull2 v5.1q, v5.2d, v22.2d
    pmull   v29.1q, v6.1d, v23.1d;  pmull2 v6.1q, v6.2d, v23.2d
    pmull   v30.1q, v20.1d, v21.1d; pmull2 v20.1q, v20.2d, v21.2d
    eor     v28.16b, v28.16b, v5.16b; eor v29.16b, v29.16b, v6.16b; eor v30.16b, v30.16b, v20.16b

    eor     v20.16b, v7.16b, v16.16b; eor v21.16b, v24.16b, v25.16b
    pmull   v31.1q, v7.1d, v24.1d;  pmull2 v7.1q, v7.2d, v24.2d
    eor     v28.16b, v28.16b, v31.16b; pmull v31.1q, v16.1d, v25.1d
    eor     v28.16b, v28.16b, v7.16b;  pmull2 v16.1q, v16.2d, v25.2d
    eor     v29.16b, v29.16b, v31.16b; pmull v31.1q, v20.1d, v21.1d
    eor     v29.16b, v29.16b, v16.16b; pmull2 v20.1q, v20.2d, v21.2d
    eor     v30.16b, v30.16b, v31.16b; eor v30.16b, v30.16b, v20.16b

    eor     v20.16b, v17.16b, v18.16b; eor v21.16b, v26.16b, v27.16b
    pmull   v31.1q, v17.1d, v26.1d; pmull2 v17.1q, v17.2d, v26.2d
    eor     v28.16b, v28.16b, v31.16b; pmull v31.1q, v18.1d, v27.1d
    eor     v28.16b, v28.16b, v17.16b; pmull2 v18.1q, v18.2d, v27.2d
    eor     v29.16b, v29.16b, v31.16b; pmull v31.1q, v20.1d, v21.1d
    eor     v29.16b, v29.16b, v18.16b; pmull2 v20.1q, v20.2d, v21.2d
    eor     v30.16b, v30.16b, v31.16b; eor v30.16b, v30.16b, v20.16b

    movi    v5.16b, #0
    GH_FINISH_BASE v28, v29, v30, v19, v5, v6, v7
    rev64   v28.16b, v28.16b
    eor     v28.16b, v28.16b, v0.16b
    str     q28, [x2]
    ret

.Lseal_gen:
    stp     d8, d9, [sp, #-128]!
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    stp     x19, x20, [sp, #64]
    stp     x21, x22, [sp, #80]
    stp     x23, x24, [sp, #96]
    stp     x25, x26, [sp, #112]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x5
    mov     x23, x7
    add     x24, x0, #256
    TURKEY_ASM_ADR_LOCAL x25, TURKEY_ASM_LOCAL(be_incs)

    ldr     d14, [x3]
    ldr     w9, [x3, #8]
    mov     v14.s[2], w9
    mov     w9, #0x02000000
    mov     v14.s[3], w9                 /* v14 = ctr_be (ctr = 2) */
    mov     w8, #2

    /* 16 B AAD with a 256 B message: AAD*H^1 is computed during the first AES-8 */
    mov     x9, #0xc200000000000000
    fmov    d12, x9
    ldr     q13, [x25, #0]               /* v13 = BE +1 */
    cmp     x7, #256
    ccmp    x5, #16, #0, eq
    b.eq    .Lseal_256_aad16

    /* 16 B AAD: a single multiply by H^1 instead of GHASH_BLOCKS_BASE */
    cmp     x5, #16
    b.ne    .Lseal_aad_gen
    ldr     q23, [x4]
    rev64   v23.16b, v23.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_BASE_V12 v23, v21, v12, v22, v24, v25, v26, v27
    b       .Lseal_aad_done

.Lseal_aad_gen:
    mov     v8.16b, v12.16b
    movi    v9.16b, #0
    movi    v16.16b, #0
    lsr     x10, x5, #4
    cbz     x10, .Lseal_aad_rem
    GHASH_BLOCKS_BASE x24, x4, x10, x11, x12, x13, x14, seal_aadb
.Lseal_aad_rem:
    and     x10, x22, #15
    cbz     x10, .Lseal_aad_fin
    LOAD_PARTIAL 20, x4, x10, x11, x12, x13, 14, x15
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v16.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_BASE v20, v21, v8, v9, v22, v23, v24, v25, v26
    mov     v16.16b, v20.16b
.Lseal_aad_fin:
    mov     v23.16b, v16.16b
    mov     v12.16b, v8.16b
    ldr     q13, [x25, #0]
.Lseal_aad_done:

    ldp     q0, q1, [x19, #0];   ldp q2, q3, [x19, #32];   ldp q4, q5, [x19, #64]
    ldp     q6, q7, [x19, #96];  ldp q8, q9, [x19, #128];  ldp q10, q11, [x19, #160]

    lsr     x3, x23, #4                  /* full_blocks */
    cbz     x3, .Lseal_after_full
    cmp     x3, #16
    b.eq    .Lseal_blk16
    cmp     x3, #32
    b.lo    .Lseal_full_small

    /* 32 or more full blocks: encrypt 16 blocks first, then the interleaved loop */
    mov     x4, x20
    mov     x7, #16
    AES_CTR_SMALL_BASE x19, x20, x6, x7, w8, x25, seal_pre
    lsr     x7, x3, #4
    sub     x7, x7, #1
    STITCH16_BE_BASE x19, x24, x20, x6, x4, x7, w8, x25, seal_st16
    and     x3, x3, #15
    mov     x5, x4                       /* unhashed ct start (16 + rem blks) */
    /* No full or partial blocks left: hash the last 16 blocks together with J0 */
    and     x11, x23, #15
    orr     x10, x3, x11
    cbz     x10, .Lseal_last16_j0

    and     x7, x3, #~3
    cbz     x7, .Lseal_st_rem
    AES_CTR_SMALL_BASE x19, x20, x6, x7, w8, x25, seal_rem
.Lseal_st_rem:
    and     x7, x3, #3
    add     x3, x3, #16
    b       .Lseal_full_gh

.Lseal_last16_j0:
    /* Pairs 4..7 of the last 16 blocks are interleaved with the AES of J0 */
    mov     v15.16b, v14.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9
    /* Pairs 0..3 of last 16 blocks at [x5] */
    ldp     q26, q27, [x5, #0];  ldp q29, q30, [x24, #0]
    zip1    v28.2d, v26.2d, v27.2d; zip2 v27.2d, v26.2d, v27.2d
    rev64   v26.16b, v28.16b;    rev64 v27.16b, v27.16b
    zip2    v31.2d, v23.2d, v12.2d; mov v23.d[1], xzr
    eor     v26.16b, v26.16b, v23.16b; eor v27.16b, v27.16b, v31.16b
    eor     v28.16b, v26.16b, v27.16b; eor v31.16b, v29.16b, v30.16b
    pmull   v23.1q, v26.1d, v29.1d; pmull2 v26.1q, v26.2d, v29.2d
    pmull   v24.1q, v27.1d, v30.1d; pmull2 v27.1q, v27.2d, v30.2d
    pmull   v25.1q, v28.1d, v31.1d; pmull2 v28.1q, v28.2d, v31.2d
    eor     v23.16b, v23.16b, v26.16b; eor v24.16b, v24.16b, v27.16b
    eor     v25.16b, v25.16b, v28.16b
    add     x4, x5, #32
    .irp hoff, 32, 64, 96
    ldp     q26, q27, [x4], #32; ldp q29, q30, [x24, #\hoff\()]
    zip1    v28.2d, v26.2d, v27.2d; zip2 v27.2d, v26.2d, v27.2d
    rev64   v26.16b, v28.16b; rev64 v27.16b, v27.16b
    eor     v28.16b, v26.16b, v27.16b
    pmull   v31.1q, v26.1d, v29.1d; pmull2 v26.1q, v26.2d, v29.2d
    eor     v29.16b, v29.16b, v30.16b
    eor     v23.16b, v23.16b, v31.16b; pmull v31.1q, v27.1d, v30.1d
    eor     v23.16b, v23.16b, v26.16b; pmull2 v27.1q, v27.2d, v30.2d
    eor     v24.16b, v24.16b, v31.16b; pmull v31.1q, v28.1d, v29.1d
    eor     v24.16b, v24.16b, v27.16b; pmull2 v28.1q, v28.2d, v29.2d
    eor     v25.16b, v25.16b, v31.16b; eor v25.16b, v25.16b, v28.16b
    .endr
    /* Pairs 4..7 with the AES of J0 */
    ST16_PAIR_BASE_J1 x24, x4, 128, v0, v1, v2
    ST16_PAIR_BASE_J1 x24, x4, 160, v3, v4, v5
    ST16_PAIR_BASE_J1 x24, x4, 192, v6, v7, v8
    ST16_PAIR_BASE_J1 x24, x4, 224, v9, v10, v11
    ldp     q26, q27, [x19, #192]; ldr q22, [x19, #224]
    aese    v15.16b, v26.16b; aesmc v15.16b, v15.16b
    GH_FINISH_BASE_V12 v23, v24, v25, v12, v28, v29
    aese    v15.16b, v27.16b
    eor     v15.16b, v15.16b, v22.16b
    lsl     x11, x22, #3; lsl x12, x23, #3
    fmov    d20, x11; mov v20.d[1], x12
    eor     v20.16b, v20.16b, v23.16b
    ldr     d21, [x24, #232]; ldr d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_BASE_V12 v20, v21, v12, v22, v24, v25, v26, v27
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v15.16b
    str     q20, [x21]
    b       .Lseal_epilog

.Lseal_full_small:
    mov     x5, x20
    and     x7, x3, #~3
    cbz     x7, .Lseal_sm_rem
    AES_CTR_SMALL_BASE x19, x20, x6, x7, w8, x25, seal_sm
.Lseal_sm_rem:
    and     x7, x3, #3

.Lseal_full_gh:
    mov     v15.16b, v14.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9
    and     x11, x23, #15
    cbnz    x7, .Lseal_rem_5way
    cbnz    x11, .Lseal_j0_tail_pre

    AES1_FROM_REGS x19, v15
    mov     v16.16b, v23.16b
    mov     v8.16b, v12.16b
    movi    v9.16b, #0
    GHASH_BLOCKS_BASE x24, x5, x3, x10, x11, x12, x13, seal_fgh
    lsl     x11, x22, #3; lsl x12, x23, #3
    fmov    d20, x11; mov v20.d[1], x12
    eor     v20.16b, v20.16b, v16.16b
    ldr     d21, [x24, #232]; ldr d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_BASE v20, v21, v8, v9, v22, v23, v24, v25, v26
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v15.16b
    str     q20, [x21]
    b       .Lseal_epilog

.Lseal_rem_5way:
    ldp     q29, q30, [x25, #48]
    rev32   v14.16b, v14.16b
    add     v17.4s, v14.4s, v29.4s
    add     v18.4s, v14.4s, v30.4s
    add     v19.4s, v17.4s, v30.4s
    rev32   v16.16b, v14.16b
    rev32   v17.16b, v17.16b
    rev32   v18.16b, v18.16b
    rev32   v19.16b, v19.16b
    AES5_FROM_REGS x19
    ldr     q27, [x6], #16
    eor     v16.16b, v16.16b, v27.16b
    str     q16, [x20], #16
    cmp     x7, #1
    b.eq    .Lseal_r5_k1
    ldr     q27, [x6], #16
    eor     v17.16b, v17.16b, v27.16b
    str     q17, [x20], #16
    cmp     x7, #2
    b.eq    .Lseal_r5_k2
    ldr     q27, [x6], #16
    eor     v18.16b, v18.16b, v27.16b
    str     q18, [x20], #16
    mov     v14.16b, v19.16b
    b       .Lseal_r5_chk
.Lseal_r5_k1:
    mov     v14.16b, v17.16b
    b       .Lseal_r5_chk
.Lseal_r5_k2:
    mov     v14.16b, v18.16b
.Lseal_r5_chk:
    cbnz    x11, .Lseal_tail_store
    mov     v16.16b, v23.16b
    mov     v8.16b, v12.16b
    movi    v9.16b, #0
    GHASH_BLOCKS_BASE x24, x5, x3, x10, x11, x12, x13, seal_fgh3
    lsl     x11, x22, #3; lsl x12, x23, #3
    fmov    d20, x11; mov v20.d[1], x12
    eor     v20.16b, v20.16b, v16.16b
    ldr     d21, [x24, #232]; ldr d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_BASE v20, v21, v8, v9, v22, v23, v24, v25, v26
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v15.16b
    str     q20, [x21]
    b       .Lseal_epilog

.Lseal_j0_tail_pre:
    AES2_FROM_REGS x19, v15, v14
.Lseal_tail_store:
    LOAD_PARTIAL 20, x6, x11, x12, x13, x14, 15, x16
    eor     v14.16b, v14.16b, v20.16b
    TURKEY_ASM_ADR_LOCAL x12, TURKEY_ASM_LOCAL(tail_mask)
    add     x12, x12, #16
    sub     x12, x12, x11
    ldr     q21, [x12]
    and     v14.16b, v14.16b, v21.16b
    STORE_PARTIAL 14, x20, x11, x12, 13, 14
    rev64   v14.16b, v14.16b

    mov     v16.16b, v23.16b
    mov     v8.16b, v12.16b
    movi    v9.16b, #0
    GHASH_BLOCKS_BASE x24, x5, x3, x10, x11, x12, x13, seal_fgh2
    eor     v14.16b, v14.16b, v16.16b
    lsl     x11, x22, #3; lsl x12, x23, #3
    fmov    d20, x11; mov v20.d[1], x12
    zip1    v21.2d, v14.2d, v20.2d; zip2 v22.2d, v14.2d, v20.2d
    ldp     q24, q25, [x24, #224]
    eor     v23.16b, v21.16b, v22.16b; eor v26.16b, v24.16b, v25.16b
    pmull   v16.1q, v21.1d, v24.1d; pmull2 v21.1q, v21.2d, v24.2d
    pmull   v17.1q, v22.1d, v25.1d; pmull2 v22.1q, v22.2d, v25.2d
    pmull   v18.1q, v23.1d, v26.1d; pmull2 v23.1q, v23.2d, v26.2d
    eor     v16.16b, v16.16b, v21.16b; eor v17.16b, v17.16b, v22.16b
    eor     v18.16b, v18.16b, v23.16b
    GH_FINISH_BASE v16, v17, v18, v8, v9, v28, v29
    rev64   v16.16b, v16.16b
    eor     v16.16b, v16.16b, v15.16b
    str     q16, [x21]
    b       .Lseal_epilog

    /* Seal of 256 B with 16 B AAD: AAD*H^1 is computed during the stage 1 AES-8 */
.Lseal_256_aad16:
    ldp     q0, q1, [x19, #0];   ldp q2, q3, [x19, #32];   ldp q4, q5, [x19, #64]
    ldp     q6, q7, [x19, #96];  ldp q8, q9, [x19, #128];  ldp q10, q11, [x19, #160]
    add     v26.16b, v13.16b, v13.16b
    add     v27.16b, v26.16b, v26.16b
    mov     v15.16b, v14.16b
    add     v16.16b, v14.16b, v13.16b; add v17.16b, v14.16b, v26.16b
    add     v19.16b, v14.16b, v27.16b; add v18.16b, v16.16b, v26.16b
    add     v20.16b, v16.16b, v27.16b; add v21.16b, v17.16b, v27.16b
    add     v22.16b, v18.16b, v27.16b; add v14.16b, v19.16b, v27.16b
    /* Stage 1: AES-8 (blocks 0..7) with AAD * H^1 -> v23 */
    ldr     q29, [x4];               ldr d30, [x24, #232]
    AES8_R  v0
    ldr     d31, [x24, #248];        rev64 v29.16b, v29.16b
    AES8_R  v1
    zip1    v30.2d, v30.2d, v31.2d;  pmull v23.1q, v29.1d, v30.1d
    AES8_R  v2
    pmull2  v24.1q, v29.2d, v30.2d;  ext v26.16b, v29.16b, v29.16b, #8
    AES8_R  v3
    ext     v27.16b, v30.16b, v30.16b, #8; eor v26.8b, v26.8b, v29.8b
    AES8_R  v4
    eor     v27.8b, v27.8b, v30.8b;  pmull v25.1q, v26.1d, v27.1d
    AES8_R  v5
    eor     v25.16b, v25.16b, v24.16b; eor v25.16b, v25.16b, v23.16b
    AES8_R  v6
    ext     v26.16b, v12.16b, v25.16b, #8; uzp2 v27.2d, v25.2d, v12.2d
    AES8_R  v7
    eor     v24.16b, v24.16b, v26.16b; eor v23.16b, v23.16b, v27.16b
    AES8_R  v8
    pmull   v26.1q, v24.1d, v12.1d;  ext v24.16b, v24.16b, v24.16b, #8
    AES8_R  v9
    eor     v24.16b, v24.16b, v26.16b; pmull v27.1q, v24.1d, v12.1d
    AES8_R  v10
    ext     v24.16b, v24.16b, v24.16b, #8; eor v23.16b, v23.16b, v24.16b
    AES8_R  v11
    eor     v23.16b, v23.16b, v27.16b; ext v23.16b, v23.16b, v23.16b, #8
    ldp     q26, q27, [x19, #192];   ldr q28, [x19, #224]
    AES8_R  v26
    mov     x4, x20
    ldp     q29, q30, [x6, #0]
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b
    aese    v17.16b, v27.16b; aese v18.16b, v27.16b
    eor     v15.16b, v15.16b, v28.16b; eor v16.16b, v16.16b, v28.16b
    aese    v19.16b, v27.16b; aese v20.16b, v27.16b
    eor     v15.16b, v15.16b, v29.16b; eor v16.16b, v16.16b, v30.16b
    ldp     q29, q30, [x6, #32]; stp q15, q16, [x20, #0]
    aese    v21.16b, v27.16b; aese v22.16b, v27.16b
    add     v26.16b, v13.16b, v13.16b
    eor     v17.16b, v17.16b, v28.16b; eor v18.16b, v18.16b, v28.16b
    eor     v19.16b, v19.16b, v28.16b; eor v20.16b, v20.16b, v28.16b
    eor     v17.16b, v17.16b, v29.16b; eor v18.16b, v18.16b, v30.16b
    ldp     q29, q30, [x6, #64]; stp q17, q18, [x20, #32]
    add     v27.16b, v26.16b, v26.16b
    eor     v21.16b, v21.16b, v28.16b; eor v22.16b, v22.16b, v28.16b
    eor     v19.16b, v19.16b, v29.16b; eor v20.16b, v20.16b, v30.16b
    ldp     q29, q30, [x6, #96]; stp q19, q20, [x20, #64]
    add     x6, x6, #128
    eor     v21.16b, v21.16b, v29.16b; eor v22.16b, v22.16b, v30.16b
    stp     q21, q22, [x20, #96]; add x20, x20, #128
    b       .Lseal_blk16_s2

    /* Seal of 256..271 B, 16 blocks interleaved (v13 = BE +1, no counter loads) */
.Lseal_blk16:
    mov     x4, x20
    /* Stage 1: encrypt blocks 0..7 (ctr 2..9) */
    add     v26.16b, v13.16b, v13.16b
    add     v27.16b, v26.16b, v26.16b
    mov     v15.16b, v14.16b
    add     v16.16b, v14.16b, v13.16b; add v17.16b, v14.16b, v26.16b
    add     v19.16b, v14.16b, v27.16b; add v18.16b, v16.16b, v26.16b
    add     v20.16b, v16.16b, v27.16b; add v21.16b, v17.16b, v27.16b
    add     v22.16b, v18.16b, v27.16b; add v14.16b, v19.16b, v27.16b
    ldp     q26, q27, [x19, #192]; ldr q28, [x19, #224]
    AES8_R  v0;  AES8_R v1;  AES8_R v2;  AES8_R v3
    AES8_R  v4;  AES8_R v5;  AES8_R v6;  AES8_R v7
    AES8_R  v8;  AES8_R v9;  AES8_R v10; AES8_R v11; AES8_R v26
    ldp     q29, q30, [x6, #0]
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b
    aese    v17.16b, v27.16b; aese v18.16b, v27.16b
    eor     v15.16b, v15.16b, v28.16b; eor v16.16b, v16.16b, v28.16b
    aese    v19.16b, v27.16b; aese v20.16b, v27.16b
    eor     v15.16b, v15.16b, v29.16b; eor v16.16b, v16.16b, v30.16b
    ldp     q29, q30, [x6, #32]; stp q15, q16, [x20, #0]
    aese    v21.16b, v27.16b; aese v22.16b, v27.16b
    add     v26.16b, v13.16b, v13.16b
    eor     v17.16b, v17.16b, v28.16b; eor v18.16b, v18.16b, v28.16b
    eor     v19.16b, v19.16b, v28.16b; eor v20.16b, v20.16b, v28.16b
    eor     v17.16b, v17.16b, v29.16b; eor v18.16b, v18.16b, v30.16b
    ldp     q29, q30, [x6, #64]; stp q17, q18, [x20, #32]
    add     v27.16b, v26.16b, v26.16b
    eor     v21.16b, v21.16b, v28.16b; eor v22.16b, v22.16b, v28.16b
    eor     v19.16b, v19.16b, v29.16b; eor v20.16b, v20.16b, v30.16b
    ldp     q29, q30, [x6, #96]; stp q19, q20, [x20, #64]
    add     x6, x6, #128
    eor     v21.16b, v21.16b, v29.16b; eor v22.16b, v22.16b, v30.16b
    stp     q21, q22, [x20, #96]; add x20, x20, #128

.Lseal_blk16_s2:
    /* Stage 2: encrypt blocks 8..15 (ctr 10..17) with GHASH pairs 0..3 (CT[0..7]) */
    mov     v15.16b, v14.16b
    add     v16.16b, v14.16b, v13.16b; add v17.16b, v14.16b, v26.16b
    add     v19.16b, v14.16b, v27.16b; add v18.16b, v16.16b, v26.16b
    add     v20.16b, v16.16b, v27.16b; add v21.16b, v17.16b, v27.16b
    add     v22.16b, v18.16b, v27.16b; add v14.16b, v19.16b, v27.16b
    P0_2X2_BASE     x24, x4,  0, v0, v1, v2
    P_2X2_BASE      x24, x4, 32, v3, v4, v5
    P_2X2_BASE      x24, x4, 64, v6, v7, v8
    P_2X2_LAST_BASE x19, x24, x4, 96, v9, v10, v11, 1
    A2      v15, v16, v26; A2 v17, v18, v26; A2 v19, v20, v26; A2 v21, v22, v26
    ldp     q29, q30, [x6, #0]
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b
    aese    v17.16b, v27.16b; aese v18.16b, v27.16b
    eor     v15.16b, v15.16b, v28.16b; eor v16.16b, v16.16b, v28.16b
    aese    v19.16b, v27.16b; aese v20.16b, v27.16b
    eor     v15.16b, v15.16b, v29.16b; eor v16.16b, v16.16b, v30.16b
    ldp     q29, q30, [x6, #32]; stp q15, q16, [x20, #0]
    aese    v21.16b, v27.16b; aese v22.16b, v27.16b
    eor     v17.16b, v17.16b, v28.16b; eor v18.16b, v18.16b, v28.16b
    eor     v19.16b, v19.16b, v28.16b; eor v20.16b, v20.16b, v28.16b
    eor     v17.16b, v17.16b, v29.16b; eor v18.16b, v18.16b, v30.16b
    ldp     q29, q30, [x6, #64]; stp q17, q18, [x20, #32]
    eor     v21.16b, v21.16b, v28.16b; eor v22.16b, v22.16b, v28.16b
    eor     v19.16b, v19.16b, v29.16b; eor v20.16b, v20.16b, v30.16b
    ldp     q29, q30, [x6, #96]; stp q19, q20, [x20, #64]
    add     x6, x6, #128
    eor     v21.16b, v21.16b, v29.16b; eor v22.16b, v22.16b, v30.16b
    stp     q21, q22, [x20, #96]; add x20, x20, #128

    /* Stage 3: v14 = ctr_be(18). J0 goes in v15, the optional tail counter in v16. */
    mov     v15.16b, v14.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9                 /* J0_be */
    and     x11, x23, #15
    cbnz    x11, .Lseal_blk16_tail

    ST16_PAIR_BASE_J1 x24, x4, 128, v0, v1, v2
    ST16_PAIR_BASE_J1 x24, x4, 160, v3, v4, v5
    ST16_PAIR_BASE_J1 x24, x4, 192, v6, v7, v8
    ST16_PAIR_BASE_J1 x24, x4, 224, v9, v10, v11
    ldp     q26, q27, [x19, #192]; ldr q22, [x19, #224]
    aese    v15.16b, v26.16b; aesmc v15.16b, v15.16b
    GH_FINISH_BASE_V12 v23, v24, v25, v12, v28, v29
    aese    v15.16b, v27.16b
    eor     v15.16b, v15.16b, v22.16b
    lsl     x11, x22, #3; lsl x12, x23, #3
    fmov    d20, x11; mov v20.d[1], x12
    eor     v20.16b, v20.16b, v23.16b
    ldr     d21, [x24, #232]; ldr d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_BASE_V12 v20, v21, v12, v22, v24, v25, v26, v27
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v15.16b
    str     q20, [x21]
    b       .Lseal_epilog

.Lseal_blk16_tail:
    mov     v16.16b, v14.16b             /* tail_ctr_be = 18 */
    ST16_PAIR_BASE_J2 x24, x4, 128, v0, v1, v2
    ST16_PAIR_BASE_J2 x24, x4, 160, v3, v4, v5
    ST16_PAIR_BASE_J2 x24, x4, 192, v6, v7, v8
    ST16_PAIR_BASE_J2 x24, x4, 224, v9, v10, v11
    ldp     q26, q27, [x19, #192]; ldr q22, [x19, #224]
    AES2_R  v15, v16, v26
    GH_FINISH_BASE_V12 v23, v24, v25, v12, v28, v29
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b
    eor     v15.16b, v15.16b, v22.16b; eor v16.16b, v16.16b, v22.16b
    LOAD_PARTIAL 20, x6, x11, x12, x13, x14, 15, x16
    eor     v16.16b, v16.16b, v20.16b
    TURKEY_ASM_ADR_LOCAL x12, TURKEY_ASM_LOCAL(tail_mask)
    add     x12, x12, #16
    sub     x12, x12, x11
    ldr     q21, [x12]
    and     v16.16b, v16.16b, v21.16b
    STORE_PARTIAL 16, x20, x11, x12, 13, 14
    rev64   v14.16b, v16.16b
    eor     v14.16b, v14.16b, v23.16b
    lsl     x11, x22, #3; lsl x12, x23, #3
    fmov    d20, x11; mov v20.d[1], x12
    zip1    v21.2d, v14.2d, v20.2d; zip2 v22.2d, v14.2d, v20.2d
    ldp     q24, q25, [x24, #224]
    eor     v23.16b, v21.16b, v22.16b; eor v26.16b, v24.16b, v25.16b
    pmull   v16.1q, v21.1d, v24.1d; pmull2 v21.1q, v21.2d, v24.2d
    pmull   v17.1q, v22.1d, v25.1d; pmull2 v22.1q, v22.2d, v25.2d
    pmull   v18.1q, v23.1d, v26.1d; pmull2 v23.1q, v23.2d, v26.2d
    eor     v16.16b, v16.16b, v21.16b; eor v17.16b, v17.16b, v22.16b
    eor     v18.16b, v18.16b, v23.16b
    GH_FINISH_BASE_V12 v16, v17, v18, v12, v28, v29
    rev64   v16.16b, v16.16b
    eor     v16.16b, v16.16b, v15.16b
    str     q16, [x21]
    b       .Lseal_epilog

.Lseal_after_full:
    mov     v15.16b, v14.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9
    and     x11, x23, #15
    cbnz    x11, .Lseal_zero_tail

    lsl     x11, x22, #3
    fmov    d20, x11
    eor     v20.16b, v20.16b, v23.16b
    ldr     d21, [x24, #232]; ldr d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    AES1_AND_LEN_MUL x19
    eor     v20.16b, v20.16b, v15.16b
    str     q20, [x21]
    b       .Lseal_epilog

.Lseal_zero_tail:
    AES2_FROM_REGS x19, v15, v14
    LOAD_PARTIAL 20, x6, x11, x12, x13, x14, 15, x16
    eor     v14.16b, v14.16b, v20.16b
    TURKEY_ASM_ADR_LOCAL x12, TURKEY_ASM_LOCAL(tail_mask)
    add     x12, x12, #16
    sub     x12, x12, x11
    ldr     q21, [x12]
    and     v14.16b, v14.16b, v21.16b
    STORE_PARTIAL 14, x20, x11, x12, 13, 14
    rev64   v14.16b, v14.16b
    eor     v14.16b, v14.16b, v23.16b
    lsl     x11, x22, #3; lsl x12, x23, #3
    fmov    d20, x11; mov v20.d[1], x12
    zip1    v21.2d, v14.2d, v20.2d; zip2 v22.2d, v14.2d, v20.2d
    ldp     q24, q25, [x24, #224]
    eor     v23.16b, v21.16b, v22.16b; eor v26.16b, v24.16b, v25.16b
    pmull   v16.1q, v21.1d, v24.1d; pmull2 v21.1q, v21.2d, v24.2d
    pmull   v17.1q, v22.1d, v25.1d; pmull2 v22.1q, v22.2d, v25.2d
    pmull   v18.1q, v23.1d, v26.1d; pmull2 v23.1q, v23.2d, v26.2d
    eor     v16.16b, v16.16b, v21.16b; eor v17.16b, v17.16b, v22.16b
    eor     v18.16b, v18.16b, v23.16b
    GH_FINISH_BASE_V12 v16, v17, v18, v12, v28, v29
    rev64   v16.16b, v16.16b
    eor     v16.16b, v16.16b, v15.16b
    str     q16, [x21]

.Lseal_epilog:
    ldp     x25, x26, [sp, #112]
    ldp     x23, x24, [sp, #96]
    ldp     x21, x22, [sp, #80]
    ldp     x19, x20, [sp, #64]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8, d9, [sp], #128
    ret
TURKEY_ASM_END turkey_aes256gcm_seal_arm64

/* turkey_aes256gcm_open_arm64(k, pt, exp_tag, nonce, aad, alen, ct, len) */
TURKEY_ASM_FUNC turkey_aes256gcm_open_arm64
    cmp     x7, #64
    ccmp    x5, #16, #0, eq
    b.ne    .Lopen_gen

    ldr     d0, [x3]
    ldr     w9, [x3, #8]
    mov     v0.s[2], w9
    mov     w10, #0x01000000; mov v0.s[3], w10
    mov     v1.16b, v0.16b; mov v2.16b, v0.16b; mov v3.16b, v0.16b; mov v4.16b, v0.16b
    mov     w10, #0x02000000; mov v1.s[3], w10
    mov     w10, #0x03000000; mov v2.s[3], w10
    mov     w10, #0x04000000; mov v3.s[3], w10
    mov     w10, #0x05000000; mov v4.s[3], w10

    ldr     q20, [x4]
    ldp     q24, q25, [x6, #0]; ldp q26, q27, [x6, #32]
    ldp     q5, q6, [x0, #0];   ldp q7, q16, [x0, #32]

    AES5_R  v5
    zip1    v17.2d, v20.2d, v24.2d; zip2 v18.2d, v20.2d, v24.2d
    ldp     q22, q23, [x0, #416]
    rev64   v17.16b, v17.16b; rev64 v18.16b, v18.16b
    AES5_R  v6
    eor     v19.16b, v17.16b, v18.16b; eor v20.16b, v22.16b, v23.16b
    pmull   v28.1q, v17.1d, v22.1d; pmull2 v17.1q, v17.2d, v22.2d
    pmull   v29.1q, v18.1d, v23.1d; pmull2 v18.1q, v18.2d, v23.2d
    AES5_R  v7
    pmull   v30.1q, v19.1d, v20.1d; pmull2 v19.1q, v19.2d, v20.2d
    eor     v28.16b, v28.16b, v17.16b; eor v29.16b, v29.16b, v18.16b; eor v30.16b, v30.16b, v19.16b
    AES5_R  v16

    ldp     q5, q6, [x0, #64]; ldp q7, q16, [x0, #96]
    zip1    v17.2d, v25.2d, v26.2d; zip2 v18.2d, v25.2d, v26.2d
    ldp     q22, q23, [x0, #448]
    AES5_R  v5
    rev64   v17.16b, v17.16b; rev64 v18.16b, v18.16b
    eor     v19.16b, v17.16b, v18.16b; eor v20.16b, v22.16b, v23.16b
    AES5_R  v6
    pmull   v31.1q, v17.1d, v22.1d; pmull2 v17.1q, v17.2d, v22.2d
    eor     v28.16b, v28.16b, v31.16b; pmull v31.1q, v18.1d, v23.1d
    eor     v28.16b, v28.16b, v17.16b; pmull2 v18.1q, v18.2d, v23.2d
    AES5_R  v7
    eor     v29.16b, v29.16b, v31.16b; pmull v31.1q, v19.1d, v20.1d
    eor     v29.16b, v29.16b, v18.16b; pmull2 v19.1q, v19.2d, v20.2d
    eor     v30.16b, v30.16b, v31.16b; eor v30.16b, v30.16b, v19.16b
    AES5_R  v16

    ldp     q5, q6, [x0, #128]; ldp q7, q16, [x0, #160]
    rev64   v21.16b, v27.16b
    mov     x9, #128; mov x10, #512; fmov d20, x9; mov v20.d[1], x10
    AES5_R  v5
    zip1    v17.2d, v21.2d, v20.2d; zip2 v18.2d, v21.2d, v20.2d
    ldp     q22, q23, [x0, #480]
    eor     v19.16b, v17.16b, v18.16b; eor v20.16b, v22.16b, v23.16b
    AES5_R  v6
    pmull   v31.1q, v17.1d, v22.1d; pmull2 v17.1q, v17.2d, v22.2d
    eor     v28.16b, v28.16b, v31.16b; pmull v31.1q, v18.1d, v23.1d
    eor     v28.16b, v28.16b, v17.16b; pmull2 v18.1q, v18.2d, v23.2d
    AES5_R  v7
    eor     v29.16b, v29.16b, v31.16b; pmull v31.1q, v19.1d, v20.1d
    eor     v29.16b, v29.16b, v18.16b; pmull2 v19.1q, v19.2d, v20.2d
    eor     v30.16b, v30.16b, v31.16b; eor v30.16b, v30.16b, v19.16b
    AES5_R  v16

    ldp     q5, q6, [x0, #192]; ldr q7, [x0, #224]
    mov     x9, #0xc200000000000000; fmov d22, x9; movi v23.16b, #0
    AES5_R  v5
    GH_FINISH_BASE v28, v29, v30, v22, v23, v17, v18
    aese    v0.16b, v6.16b; aese v1.16b, v6.16b; aese v2.16b, v6.16b
    aese    v3.16b, v6.16b; aese v4.16b, v6.16b
    eor     v0.16b, v0.16b, v7.16b
    eor     v24.16b, v24.16b, v7.16b; eor v25.16b, v25.16b, v7.16b
    eor     v26.16b, v26.16b, v7.16b; eor v27.16b, v27.16b, v7.16b
    eor     v1.16b, v1.16b, v24.16b; eor v2.16b, v2.16b, v25.16b
    eor     v3.16b, v3.16b, v26.16b; eor v4.16b, v4.16b, v27.16b
    stp     q1, q2, [x1, #0]; stp q3, q4, [x1, #32]
    rev64   v28.16b, v28.16b
    eor     v28.16b, v28.16b, v0.16b
    str     q28, [x2]
    ret

.Lopen_gen:
    stp     d8, d9, [sp, #-128]!
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    stp     x19, x20, [sp, #64]
    stp     x21, x22, [sp, #80]
    stp     x23, x24, [sp, #96]
    stp     x25, x26, [sp, #112]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x5
    mov     x23, x7
    add     x24, x0, #256
    TURKEY_ASM_ADR_LOCAL x25, TURKEY_ASM_LOCAL(be_incs)

    ldr     d14, [x3]
    ldr     w9, [x3, #8]
    mov     v14.s[2], w9
    mov     w9, #0x02000000
    mov     v14.s[3], w9
    mov     w8, #2

    /* 16 B AAD -> acc_r in v23, v12 = {poly,0}, v13 = BE +1 */
    mov     x9, #0xc200000000000000
    fmov    d12, x9
    cmp     x5, #16
    b.ne    .Lopen_aad_gen
    ldr     q23, [x4]
    rev64   v23.16b, v23.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_BASE_V12 v23, v21, v12, v22, v24, v25, v26, v27
    ldr     q13, [x25, #0]
    b       .Lopen_aad_done

.Lopen_aad_gen:
    mov     v8.16b, v12.16b
    movi    v9.16b, #0
    movi    v16.16b, #0
    lsr     x10, x5, #4
    cbz     x10, .Lopen_aad_rem
    GHASH_BLOCKS_BASE x24, x4, x10, x11, x12, x13, x14, open_aadb
.Lopen_aad_rem:
    and     x10, x22, #15
    cbz     x10, .Lopen_aad_fin
    LOAD_PARTIAL 20, x4, x10, x11, x12, x13, 14, x15
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v16.16b
    ldr     d21, [x24, #232]; ldr d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_BASE v20, v21, v8, v9, v22, v23, v24, v25, v26
    mov     v16.16b, v20.16b
.Lopen_aad_fin:
    mov     v23.16b, v16.16b
    mov     v12.16b, v8.16b
    ldr     q13, [x25, #0]
.Lopen_aad_done:

    ldp     q0, q1, [x19, #0];   ldp q2, q3, [x19, #32];   ldp q4, q5, [x19, #64]
    ldp     q6, q7, [x19, #96];  ldp q8, q9, [x19, #128];  ldp q10, q11, [x19, #160]

    lsr     x3, x23, #4
    lsr     x7, x3, #4
    cbz     x7, .Lopen_rem_full
    mov     x4, x6
    STITCH16_BE_BASE x19, x24, x20, x6, x4, x7, w8, x25, open_st16
    and     x3, x3, #15

.Lopen_rem_full:
    cbz     x3, .Lopen_tail_j0
    mov     x4, x6
    mov     x5, x3
    mov     x11, #16
    sub     x11, x11, x3
    ldr     q20, [x6], #16
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v23.16b
    LOAD_HPOW1 21, 22, x24, x11, x12, x13
    pmull   v17.1q, v20.1d, v21.1d
    pmull2  v18.1q, v20.2d, v21.2d
    ext     v22.16b, v20.16b, v20.16b, #8
    ext     v23.16b, v21.16b, v21.16b, #8
    eor     v22.8b, v22.8b, v20.8b
    eor     v23.8b, v23.8b, v21.8b
    pmull   v19.1q, v22.1d, v23.1d
    add     x11, x11, #1
    subs    x3, x3, #1
    b.eq    .Lopen_rem_red
.Lopen_rem_loop:
    ldr     q20, [x6], #16
    rev64   v20.16b, v20.16b
    LOAD_HPOW1 21, 22, x24, x11, x12, x13
    pmull   v24.1q, v20.1d, v21.1d
    pmull2  v25.1q, v20.2d, v21.2d
    ext     v22.16b, v20.16b, v20.16b, #8
    ext     v23.16b, v21.16b, v21.16b, #8
    eor     v22.8b, v22.8b, v20.8b
    eor     v23.8b, v23.8b, v21.8b
    pmull   v26.1q, v22.1d, v23.1d
    eor     v17.16b, v17.16b, v24.16b
    eor     v18.16b, v18.16b, v25.16b
    eor     v19.16b, v19.16b, v26.16b
    add     x11, x11, #1
    subs    x3, x3, #1
    b.ne    .Lopen_rem_loop
.Lopen_rem_red:
    mov     v23.16b, v17.16b
    GH_FINISH_BASE_V12 v23, v18, v19, v12, v28, v29

    and     x7, x5, #~3
    cbz     x7, .Lopen_rem_check
    AES_CTR_SMALL_BASE x19, x20, x4, x7, w8, x25, open_rem
.Lopen_rem_check:
    and     x5, x5, #3
    cbz     x5, .Lopen_tail_j0

    mov     v15.16b, v14.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9
    ldp     q29, q30, [x25, #48]
    rev32   v14.16b, v14.16b
    add     v17.4s, v14.4s, v29.4s
    add     v18.4s, v14.4s, v30.4s
    add     v19.4s, v17.4s, v30.4s
    rev32   v16.16b, v14.16b
    rev32   v17.16b, v17.16b
    rev32   v18.16b, v18.16b
    rev32   v19.16b, v19.16b
    AES5_FROM_REGS x19
    ldr     q27, [x4], #16
    eor     v16.16b, v16.16b, v27.16b
    str     q16, [x20], #16
    cmp     x5, #1
    b.eq    .Lopen_r5_k1
    ldr     q27, [x4], #16
    eor     v17.16b, v17.16b, v27.16b
    str     q17, [x20], #16
    cmp     x5, #2
    b.eq    .Lopen_r5_k2
    ldr     q27, [x4], #16
    eor     v18.16b, v18.16b, v27.16b
    str     q18, [x20], #16
    mov     v14.16b, v19.16b
    b       .Lopen_r5_tail
.Lopen_r5_k1:
    mov     v14.16b, v17.16b
    b       .Lopen_r5_tail
.Lopen_r5_k2:
    mov     v14.16b, v18.16b
.Lopen_r5_tail:
    and     x11, x23, #15
    cbnz    x11, .Lopen_r5_has_tail
    lsl     x11, x22, #3; lsl x12, x23, #3
    fmov    d20, x11; mov v20.d[1], x12
    eor     v20.16b, v20.16b, v23.16b
    ldr     d21, [x24, #232]; ldr d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_BASE_V12 v20, v21, v12, v22, v24, v25, v26, v27
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v15.16b
    str     q20, [x21]
    b       .Lopen_epilog
.Lopen_r5_has_tail:
    LOAD_PARTIAL 29, x6, x11, x12, x13, x14, 15, x16
    eor     v14.16b, v14.16b, v29.16b
    STORE_PARTIAL 14, x20, x11, x12, 13, 14
    b       .Lopen_gh_tail_len

.Lopen_tail_j0:
    mov     v15.16b, v14.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9
    and     x11, x23, #15
    cbnz    x11, .Lopen_has_tail

    lsl     x11, x22, #3; lsl x12, x23, #3
    fmov    d20, x11; mov v20.d[1], x12
    eor     v20.16b, v20.16b, v23.16b
    ldr     d21, [x24, #232]; ldr d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    AES1_AND_LEN_MUL x19
    eor     v20.16b, v20.16b, v15.16b
    str     q20, [x21]
    b       .Lopen_epilog

.Lopen_has_tail:
    LOAD_PARTIAL 29, x6, x11, x12, x13, x14, 15, x16
    AES2_FROM_REGS x19, v15, v14
    eor     v14.16b, v14.16b, v29.16b
    STORE_PARTIAL 14, x20, x11, x12, 13, 14
.Lopen_gh_tail_len:
    rev64   v29.16b, v29.16b
    eor     v29.16b, v29.16b, v23.16b
    lsl     x11, x22, #3; lsl x12, x23, #3
    fmov    d20, x11; mov v20.d[1], x12
    zip1    v21.2d, v29.2d, v20.2d; zip2 v22.2d, v29.2d, v20.2d
    ldp     q24, q25, [x24, #224]
    eor     v23.16b, v21.16b, v22.16b; eor v26.16b, v24.16b, v25.16b
    pmull   v16.1q, v21.1d, v24.1d; pmull2 v21.1q, v21.2d, v24.2d
    pmull   v17.1q, v22.1d, v25.1d; pmull2 v22.1q, v22.2d, v25.2d
    pmull   v18.1q, v23.1d, v26.1d; pmull2 v23.1q, v23.2d, v26.2d
    eor     v16.16b, v16.16b, v21.16b; eor v17.16b, v17.16b, v22.16b
    eor     v18.16b, v18.16b, v23.16b
    GH_FINISH_BASE_V12 v16, v17, v18, v12, v28, v29
    rev64   v16.16b, v16.16b
    eor     v16.16b, v16.16b, v15.16b
    str     q16, [x21]

.Lopen_epilog:
    ldp     x25, x26, [sp, #112]
    ldp     x23, x24, [sp, #96]
    ldp     x21, x22, [sp, #80]
    ldp     x19, x20, [sp, #64]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8, d9, [sp], #128
    ret
TURKEY_ASM_END turkey_aes256gcm_open_arm64

TURKEY_ASM_NOTES
