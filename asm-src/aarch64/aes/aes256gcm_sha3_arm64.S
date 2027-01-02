/*
 * aes256gcm_sha3_arm64.S - AES-256-GCM for ARMv8.2-A with AES, PMULL and SHA3 (EOR3)
 * (MIT OR Apache-2.0).
 *
 * Exports:
 *   turkey_ghash_update_arm64_sha3
 *   turkey_aes256gcm_ctr_ghash_enc_arm64_sha3
 *   turkey_aes256gcm_ctr_ghash_dec_arm64_sha3
 *   turkey_aes256gcm_seal_arm64_sha3
 *   turkey_aes256gcm_open_arm64_sha3
 *
 * Structure:
 *   - 64 B messages with 16 B AAD have their own path without a stack frame.
 *   - Long messages run in 64 KB (4096-block) tiles: AES-CTR 8 blocks wide with all 15 round
 *     keys in registers, then GHASH 16 blocks at a time.
 *   - open on 16..128 blocks and seal on 256 B interleave AES-CTR with GHASH instead.
 *   - The tail (1..3 full blocks, J0 and a partial block) is encrypted as 5 parallel blocks.
 *   - The counter is kept big-endian and advanced by a byte add on byte 15. When that byte
 *     would carry, the slow path does the full 32-bit increment of SP 800-38D (inc_32).
 * Secrets are never written to the stack.
 */

#include "arm64_asm_abi.inc"

.arch armv8.2-a+aes+sha3

TURKEY_ASM_RODATA
.p2align 4
TURKEY_ASM_LOCAL(sha3_be_incs):
    .byte 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1
    .byte 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,2
    .byte 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,4
TURKEY_ASM_LOCAL(sha3_le_incs):
    .word 0, 0, 0, 1
    .word 0, 0, 0, 2
    .word 0, 0, 0, 4
TURKEY_ASM_LOCAL(sha3_tail_mask):
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00

.text

/* Shared GHASH and AES macros using EOR3 */

.macro GH_FINISH_EOR3 accH, accL, accM, poly, zero, t0, t1
    eor3    \accM\().16b, \accM\().16b, \accL\().16b, \accH\().16b
    ext     \t0\().16b, \zero\().16b, \accM\().16b, #8
    ext     \t1\().16b, \accM\().16b, \zero\().16b, #8
    eor     \accL\().16b, \accL\().16b, \t0\().16b
    eor     \accH\().16b, \accH\().16b, \t1\().16b
    pmull   \t0\().1q, \accL\().1d, \poly\().1d
    ext     \accL\().16b, \accL\().16b, \accL\().16b, #8
    eor     \accL\().16b, \accL\().16b, \t0\().16b
    pmull   \t1\().1q, \accL\().1d, \poly\().1d
    ext     \accL\().16b, \accL\().16b, \accL\().16b, #8
    eor3    \accH\().16b, \accH\().16b, \accL\().16b, \t1\().16b
    ext     \accH\().16b, \accH\().16b, \accH\().16b, #8
.endm

.macro GH_FINISH_EOR3_V12 accH, accL, accM, poly, t0, t1
    eor3    \accM\().16b, \accM\().16b, \accL\().16b, \accH\().16b
    ext     \t0\().16b, \poly\().16b, \accM\().16b, #8
    uzp2    \t1\().2d, \accM\().2d, \poly\().2d
    eor     \accL\().16b, \accL\().16b, \t0\().16b
    eor     \accH\().16b, \accH\().16b, \t1\().16b
    pmull   \t0\().1q, \accL\().1d, \poly\().1d
    ext     \accL\().16b, \accL\().16b, \accL\().16b, #8
    eor     \accL\().16b, \accL\().16b, \t0\().16b
    pmull   \t1\().1q, \accL\().1d, \poly\().1d
    ext     \accL\().16b, \accL\().16b, \accL\().16b, #8
    eor3    \accH\().16b, \accH\().16b, \accL\().16b, \t1\().16b
    ext     \accH\().16b, \accH\().16b, \accH\().16b, #8
.endm

.macro GH_MUL1_EOR3_V12 a, b, poly, t0, t1, t2, t3, t4
    pmull   \t0\().1q, \a\().1d, \b\().1d
    pmull2  \t1\().1q, \a\().2d, \b\().2d
    ext     \t3\().16b, \a\().16b, \a\().16b, #8
    ext     \t4\().16b, \b\().16b, \b\().16b, #8
    eor     \t3\().8b, \t3\().8b, \a\().8b
    eor     \t4\().8b, \t4\().8b, \b\().8b
    pmull   \t2\().1q, \t3\().1d, \t4\().1d
    GH_FINISH_EOR3_V12 \t0, \t1, \t2, \poly, \t3, \t4
    mov     \a\().16b, \t0\().16b
.endm

.macro LOAD_HPOW1_S vDst, vTmp, hp_base, idx, r0, r1
    and     \r0, \idx, #14
    ubfiz   \r1, \idx, #3, #1
    add     \r0, \hp_base, \r0, lsl #4
    add     \r0, \r0, \r1
    ldr     d\vDst, [\r0]
    ldr     d\vTmp, [\r0, #16]
    zip1    v\vDst\().2d, v\vDst\().2d, v\vTmp\().2d
.endm

.macro LOAD_PARTIAL_S vDst, ptr_reg, len_reg, p_tmp, r_lo, r_hi, r_t, r_sh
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

.macro STORE_PARTIAL_S vSrc, dst_reg, len_reg, p_tmp, r_lo, r_hi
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

/* 16-block GHASH (ld2 + eor3) with one reduction. Preserves v10..v15, v30, v31. */
.macro GH16_PAIR_INIT_S hp, blk, hoff, boff, hx, rtmp
    add     \rtmp, \blk, #\boff\()
    ld2     {v20.2d, v21.2d}, [\rtmp]
    ldp     q22, q23, [\hp, #\hoff\()]
    rev64   v20.16b, v20.16b
    rev64   v21.16b, v21.16b
    eor     v24.16b, v20.16b, v21.16b
    pmull   v17.1q, v20.1d, v22.1d
    pmull2  v20.1q, v20.2d, v22.2d
    pmull   v18.1q, v21.1d, v23.1d
    pmull2  v21.1q, v21.2d, v23.2d
    pmull   v19.1q, v24.1d, \hx\().1d
    pmull2  v24.1q, v24.2d, \hx\().2d
    eor     v17.16b, v17.16b, v20.16b
    eor     v18.16b, v18.16b, v21.16b
    eor     v19.16b, v19.16b, v24.16b
.endm

.macro GH16_PAIR_EOR3_S hp, blk, hoff, boff, hx, rtmp
    add     \rtmp, \blk, #\boff\()
    ld2     {v20.2d, v21.2d}, [\rtmp]
    ldp     q22, q23, [\hp, #\hoff\()]
    rev64   v20.16b, v20.16b
    rev64   v21.16b, v21.16b
    eor     v24.16b, v20.16b, v21.16b
    pmull   v25.1q, v20.1d, v22.1d
    pmull2  v20.1q, v20.2d, v22.2d
    pmull   v26.1q, v21.1d, v23.1d
    pmull2  v21.1q, v21.2d, v23.2d
    pmull   v27.1q, v24.1d, \hx\().1d
    pmull2  v24.1q, v24.2d, \hx\().2d
    eor3    v17.16b, v17.16b, v25.16b, v20.16b
    eor3    v18.16b, v18.16b, v26.16b, v21.16b
    eor3    v19.16b, v19.16b, v27.16b, v24.16b
.endm

.macro GH16_PAIR_INIT_S_ONCE hp, blk, hoff, boff, rtmp
    add     \rtmp, \blk, #\boff\()
    ld2     {v20.2d, v21.2d}, [\rtmp]
    ldp     q22, q23, [\hp, #\hoff\()]
    rev64   v20.16b, v20.16b
    rev64   v21.16b, v21.16b
    eor     v24.16b, v20.16b, v21.16b
    eor     v28.16b, v22.16b, v23.16b
    pmull   v17.1q, v20.1d, v22.1d
    pmull2  v20.1q, v20.2d, v22.2d
    pmull   v18.1q, v21.1d, v23.1d
    pmull2  v21.1q, v21.2d, v23.2d
    pmull   v19.1q, v24.1d, v28.1d
    pmull2  v24.1q, v24.2d, v28.2d
    eor     v17.16b, v17.16b, v20.16b
    eor     v18.16b, v18.16b, v21.16b
    eor     v19.16b, v19.16b, v24.16b
.endm

.macro GH16_PAIR_EOR3_S_ONCE hp, blk, hoff, boff, rtmp
    add     \rtmp, \blk, #\boff\()
    ld2     {v20.2d, v21.2d}, [\rtmp]
    ldp     q22, q23, [\hp, #\hoff\()]
    rev64   v20.16b, v20.16b
    rev64   v21.16b, v21.16b
    eor     v24.16b, v20.16b, v21.16b
    eor     v28.16b, v22.16b, v23.16b
    pmull   v25.1q, v20.1d, v22.1d
    pmull2  v20.1q, v20.2d, v22.2d
    pmull   v26.1q, v21.1d, v23.1d
    pmull2  v21.1q, v21.2d, v23.2d
    pmull   v27.1q, v24.1d, v28.1d
    pmull2  v24.1q, v24.2d, v28.2d
    eor3    v17.16b, v17.16b, v25.16b, v20.16b
    eor3    v18.16b, v18.16b, v26.16b, v21.16b
    eor3    v19.16b, v19.16b, v27.16b, v24.16b
.endm

.macro GHASH_BLOCKS_EOR3 hp, blk, nblk, r_n16, r_idx, r_t0, r_t1, lbl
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
.p2align 6
.L\lbl\()_16:
    GH16_PAIR_INIT_S \hp, \blk, 224, 224, v7, \r_t0
    GH16_PAIR_EOR3_S \hp, \blk, 192, 192, v6, \r_t0
    GH16_PAIR_EOR3_S \hp, \blk, 160, 160, v5, \r_t0
    GH16_PAIR_EOR3_S \hp, \blk, 128, 128, v4, \r_t0
    GH16_PAIR_EOR3_S \hp, \blk,  96,  96, v3, \r_t0
    GH16_PAIR_EOR3_S \hp, \blk,  64,  64, v2, \r_t0
    GH16_PAIR_EOR3_S \hp, \blk,  32,  32, v1, \r_t0
    ld2     {v20.2d, v21.2d}, [\blk]
    add     \blk, \blk, #256
    ldp     q22, q23, [\hp, #0]
    rev64   v20.16b, v20.16b
    rev64   v21.16b, v21.16b
    zip2    v28.2d, v16.2d, v9.2d
    mov     v16.d[1], xzr
    eor     v20.16b, v20.16b, v16.16b
    eor     v21.16b, v21.16b, v28.16b
    eor     v24.16b, v20.16b, v21.16b
    pmull   v25.1q, v20.1d, v22.1d
    pmull2  v20.1q, v20.2d, v22.2d
    pmull   v26.1q, v21.1d, v23.1d
    pmull2  v21.1q, v21.2d, v23.2d
    pmull   v27.1q, v24.1d, v0.1d
    pmull2  v24.1q, v24.2d, v0.2d
    eor3    v16.16b, v17.16b, v25.16b, v20.16b
    eor3    v18.16b, v18.16b, v26.16b, v21.16b
    eor3    v19.16b, v19.16b, v27.16b, v24.16b
    GH_FINISH_EOR3 v16, v18, v19, v8, v9, v28, v29
    subs    \r_n16, \r_n16, #1
    b.ne    .L\lbl\()_16
    and     \nblk, \nblk, #15
    b       .L\lbl\()_tail
.L\lbl\()_16_once:
    GH16_PAIR_INIT_S_ONCE \hp, \blk, 224, 224, \r_t0
    GH16_PAIR_EOR3_S_ONCE \hp, \blk, 192, 192, \r_t0
    GH16_PAIR_EOR3_S_ONCE \hp, \blk, 160, 160, \r_t0
    GH16_PAIR_EOR3_S_ONCE \hp, \blk, 128, 128, \r_t0
    GH16_PAIR_EOR3_S_ONCE \hp, \blk,  96,  96, \r_t0
    GH16_PAIR_EOR3_S_ONCE \hp, \blk,  64,  64, \r_t0
    GH16_PAIR_EOR3_S_ONCE \hp, \blk,  32,  32, \r_t0
    ld2     {v20.2d, v21.2d}, [\blk]
    add     \blk, \blk, #256
    ldp     q22, q23, [\hp, #0]
    rev64   v20.16b, v20.16b
    rev64   v21.16b, v21.16b
    zip2    v28.2d, v16.2d, v9.2d
    mov     v16.d[1], xzr
    eor     v20.16b, v20.16b, v16.16b
    eor     v21.16b, v21.16b, v28.16b
    eor     v24.16b, v20.16b, v21.16b
    eor     v28.16b, v22.16b, v23.16b
    pmull   v25.1q, v20.1d, v22.1d
    pmull2  v20.1q, v20.2d, v22.2d
    pmull   v26.1q, v21.1d, v23.1d
    pmull2  v21.1q, v21.2d, v23.2d
    pmull   v27.1q, v24.1d, v28.1d
    pmull2  v24.1q, v24.2d, v28.2d
    eor3    v16.16b, v17.16b, v25.16b, v20.16b
    eor3    v18.16b, v18.16b, v26.16b, v21.16b
    eor3    v19.16b, v19.16b, v27.16b, v24.16b
    GH_FINISH_EOR3 v16, v18, v19, v8, v9, v28, v29
    and     \nblk, \nblk, #15
.L\lbl\()_tail:
    cbz     \nblk, .L\lbl\()_done
    mov     \r_idx, #16
    sub     \r_idx, \r_idx, \nblk
    ldr     q20, [\blk], #16
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v16.16b
    LOAD_HPOW1_S 21, 22, \hp, \r_idx, \r_t0, \r_t1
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
    LOAD_HPOW1_S 21, 22, \hp, \r_idx, \r_t0, \r_t1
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
    GH_FINISH_EOR3 v16, v18, v19, v8, v9, v28, v29
.L\lbl\()_done:
.endm

/* turkey_ghash_update_arm64_sha3(k, acc, blocks, num_blocks) */
TURKEY_ASM_FUNC turkey_ghash_update_arm64_sha3
    cbz     x3, .Lghs_upd_ret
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

    GHASH_BLOCKS_EOR3 x4, x2, x3, x5, x6, x7, x9, ghs_upd

    rev64   v16.16b, v16.16b
    str     q16, [x1]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8, d9, [sp], #64
.Lghs_upd_ret:
    ret
TURKEY_ASM_END turkey_ghash_update_arm64_sha3

/* AES-256-CTR macros (big-endian counter, 15 round keys in registers) */
.macro A2_S vA, vB, rk
    aese    \vA\().16b, \rk\().16b; aesmc \vA\().16b, \vA\().16b
    aese    \vB\().16b, \rk\().16b; aesmc \vB\().16b, \vB\().16b
.endm

.macro AES8_R_S rk
    A2_S v15, v16, \rk; A2_S v17, v18, \rk; A2_S v19, v20, \rk; A2_S v21, v22, \rk
.endm

.macro AES4_R_S rk
    A2_S v15, v16, \rk; A2_S v17, v18, \rk
.endm

.macro AES3_R_S rk
    aese    v15.16b, \rk\().16b; aesmc v15.16b, v15.16b
    aese    v16.16b, \rk\().16b; aesmc v16.16b, v16.16b
    aese    v17.16b, \rk\().16b; aesmc v17.16b, v17.16b
.endm

.macro AES2_R_S d0, d1, rk
    aese    \d0\().16b, \rk\().16b; aesmc \d0\().16b, \d0\().16b
    aese    \d1\().16b, \rk\().16b; aesmc \d1\().16b, \d1\().16b
.endm

.macro AES5_PINNED_R rk
    aese    v15.16b, \rk\().16b; aesmc v15.16b, v15.16b
    aese    v16.16b, \rk\().16b; aesmc v16.16b, v16.16b
    aese    v17.16b, \rk\().16b; aesmc v17.16b, v17.16b
    aese    v18.16b, \rk\().16b; aesmc v18.16b, v18.16b
    aese    v19.16b, \rk\().16b; aesmc v19.16b, v19.16b
.endm

.macro AES5_PINNED_ALL
    AES5_PINNED_R v0;  AES5_PINNED_R v1;  AES5_PINNED_R v2;  AES5_PINNED_R v3
    AES5_PINNED_R v4;  AES5_PINNED_R v5;  AES5_PINNED_R v6;  AES5_PINNED_R v7
    AES5_PINNED_R v8;  AES5_PINNED_R v9;  AES5_PINNED_R v10; AES5_PINNED_R v11
    AES5_PINNED_R v12
    aese    v15.16b, v13.16b; aese v16.16b, v13.16b
    aese    v17.16b, v13.16b; aese v18.16b, v13.16b
    aese    v19.16b, v13.16b
    eor     v15.16b, v15.16b, v14.16b; eor v16.16b, v16.16b, v14.16b
    eor     v17.16b, v17.16b, v14.16b; eor v18.16b, v18.16b, v14.16b
    eor     v19.16b, v19.16b, v14.16b
.endm

/*
 * AES-256-CTR on x_n blocks from x_src to x_dst.
 * Inputs:
 *   v0..v14 : rk[0..14] (preserved)
 *   v23     : ctr_be, big-endian (updated)
 *   v24..v26: BE +1, +2, +4 (preserved)
 *   w_ctr   : 32-bit counter, host order (updated)
 *   x_inc   : pointer to sha3_be_incs (LE at +48; preserved)
 *   v31     : acc_r (preserved)
 * Clobbers: x_n (->0), r_n8, r_tmp, v15..v22, v27..v30.
 * Oryon fuses aese+aesmc only while the pairs are decoded at an even position. The isb before
 * the loop fixes that position, and the loop has an even instruction count (14 before the
 * AES rounds, 210 in them, 26 after), so it stays fixed. Keep both when editing.
 */
.macro AES_CTR_EOR3 x_dst, x_src, x_n, r_n8, w_ctr, r_tmp, x_inc, lbl
    lsr     \r_n8, \x_n, #3
    cbz     \r_n8, .L\lbl\()_lt8
    cmp     \r_n8, #4
    b.lo    .L\lbl\()_8loop
.p2align 3
    nop
    isb
.p2align 6
.L\lbl\()_8loop:
    and     w\r_tmp, \w_ctr, #0xff
    add     \w_ctr, \w_ctr, #8
    cmp     w\r_tmp, #247
    b.hi    .L\lbl\()_8slow
    mov     v15.16b, v23.16b
    add     v16.16b, v23.16b, v24.16b
    add     v17.16b, v23.16b, v25.16b
    add     v19.16b, v23.16b, v26.16b
    add     v18.16b, v16.16b, v25.16b
    add     v20.16b, v16.16b, v26.16b
    add     v21.16b, v17.16b, v26.16b
    add     v22.16b, v18.16b, v26.16b
    add     v23.16b, v19.16b, v26.16b
    prfm    pldl1keep, [\x_src, #256]    /* 14 instructions before the AES rounds */
.L\lbl\()_8body:
    AES8_R_S v0;  AES8_R_S v1;  AES8_R_S v2;  AES8_R_S v3
    AES8_R_S v4;  AES8_R_S v5;  AES8_R_S v6;  AES8_R_S v7
    AES8_R_S v8;  AES8_R_S v9;  AES8_R_S v10; AES8_R_S v11
    ldp     q27, q28, [\x_src, #0]
    ldp     q29, q30, [\x_src, #32]
    AES8_R_S v12
    aese    v15.16b, v13.16b; aese v16.16b, v13.16b
    aese    v17.16b, v13.16b; aese v18.16b, v13.16b
    eor3    v27.16b, v15.16b, v14.16b, v27.16b
    aese    v19.16b, v13.16b
    eor3    v28.16b, v16.16b, v14.16b, v28.16b
    aese    v20.16b, v13.16b
    stp     q27, q28, [\x_dst, #0]
    aese    v21.16b, v13.16b
    eor3    v29.16b, v17.16b, v14.16b, v29.16b
    aese    v22.16b, v13.16b
    eor3    v30.16b, v18.16b, v14.16b, v30.16b
    stp     q29, q30, [\x_dst, #32]
    ldp     q27, q28, [\x_src, #64]
    ldp     q29, q30, [\x_src, #96]
    add     \x_src, \x_src, #128
    eor3    v19.16b, v19.16b, v14.16b, v27.16b
    eor3    v20.16b, v20.16b, v14.16b, v28.16b
    stp     q19, q20, [\x_dst, #64]
    eor3    v21.16b, v21.16b, v14.16b, v29.16b
    eor3    v22.16b, v22.16b, v14.16b, v30.16b
    stp     q21, q22, [\x_dst, #96]
    add     \x_dst, \x_dst, #128
    subs    \r_n8, \r_n8, #1
    b.ne    .L\lbl\()_8loop
    and     \x_n, \x_n, #7
    b       .L\lbl\()_lt8
.L\lbl\()_8slow:
    /* Byte 15 would carry (1 in 32): full 32-bit inc_32, then isb to restore the decode position */
    ldp     q27, q28, [\x_inc, #48]
    ldr     q29, [\x_inc, #80]
    rev32   v23.16b, v23.16b
    add     v16.4s, v23.4s, v27.4s
    add     v17.4s, v23.4s, v28.4s
    add     v18.4s, v16.4s, v28.4s
    add     v19.4s, v23.4s, v29.4s
    add     v20.4s, v16.4s, v29.4s
    add     v21.4s, v17.4s, v29.4s
    add     v22.4s, v18.4s, v29.4s
    rev32   v15.16b, v23.16b
    add     v23.4s, v19.4s, v29.4s
    rev32   v16.16b, v16.16b
    rev32   v17.16b, v17.16b
    rev32   v18.16b, v18.16b
    rev32   v19.16b, v19.16b
    rev32   v20.16b, v20.16b
    rev32   v21.16b, v21.16b
    rev32   v22.16b, v22.16b
    rev32   v23.16b, v23.16b
    isb
    b       .L\lbl\()_8body
.L\lbl\()_lt8:
    cmp     \x_n, #4
    b.lo    .L\lbl\()_lt4
    ldp     q27, q28, [\x_inc, #48]
    ldr     q29, [\x_inc, #80]
    rev32   v23.16b, v23.16b
    add     v16.4s, v23.4s, v27.4s
    add     v17.4s, v23.4s, v28.4s
    add     v18.4s, v16.4s, v28.4s
    rev32   v15.16b, v23.16b
    add     v23.4s, v23.4s, v29.4s
    add     \w_ctr, \w_ctr, #4
    rev32   v16.16b, v16.16b
    rev32   v17.16b, v17.16b
    rev32   v18.16b, v18.16b
    rev32   v23.16b, v23.16b
    AES4_R_S v0;  AES4_R_S v1;  AES4_R_S v2;  AES4_R_S v3
    AES4_R_S v4;  AES4_R_S v5;  AES4_R_S v6;  AES4_R_S v7
    AES4_R_S v8;  AES4_R_S v9;  AES4_R_S v10; AES4_R_S v11
    AES4_R_S v12
    ldp     q27, q28, [\x_src, #0]
    ldp     q29, q30, [\x_src, #32]
    add     \x_src, \x_src, #64
    aese    v15.16b, v13.16b; aese v16.16b, v13.16b
    aese    v17.16b, v13.16b; aese v18.16b, v13.16b
    eor3    v15.16b, v15.16b, v14.16b, v27.16b
    eor3    v16.16b, v16.16b, v14.16b, v28.16b
    eor3    v17.16b, v17.16b, v14.16b, v29.16b
    eor3    v18.16b, v18.16b, v14.16b, v30.16b
    stp     q15, q16, [\x_dst, #0]
    stp     q17, q18, [\x_dst, #32]
    add     \x_dst, \x_dst, #64
    sub     \x_n, \x_n, #4
.L\lbl\()_lt4:
    cbz     \x_n, .L\lbl\()_done
    ldp     q27, q28, [\x_inc, #48]
    rev32   v23.16b, v23.16b
    cmp     \x_n, #2
    b.lo    .L\lbl\()_1
    b.eq    .L\lbl\()_2
    add     v16.4s, v23.4s, v27.4s
    add     v17.4s, v23.4s, v28.4s
    rev32   v15.16b, v23.16b
    add     v23.4s, v16.4s, v28.4s
    add     \w_ctr, \w_ctr, #3
    rev32   v16.16b, v16.16b
    rev32   v17.16b, v17.16b
    rev32   v23.16b, v23.16b
    AES3_R_S v0;  AES3_R_S v1;  AES3_R_S v2;  AES3_R_S v3
    AES3_R_S v4;  AES3_R_S v5;  AES3_R_S v6;  AES3_R_S v7
    AES3_R_S v8;  AES3_R_S v9;  AES3_R_S v10; AES3_R_S v11
    AES3_R_S v12
    ldp     q27, q28, [\x_src, #0]
    ldr     q29, [\x_src, #32]
    add     \x_src, \x_src, #48
    aese    v15.16b, v13.16b; aese v16.16b, v13.16b; aese v17.16b, v13.16b
    eor3    v15.16b, v15.16b, v14.16b, v27.16b
    eor3    v16.16b, v16.16b, v14.16b, v28.16b
    eor3    v17.16b, v17.16b, v14.16b, v29.16b
    stp     q15, q16, [\x_dst, #0]
    str     q17, [\x_dst, #32]
    add     \x_dst, \x_dst, #48
    b       .L\lbl\()_done
.L\lbl\()_2:
    add     v16.4s, v23.4s, v27.4s
    rev32   v15.16b, v23.16b
    add     v23.4s, v23.4s, v28.4s
    add     \w_ctr, \w_ctr, #2
    rev32   v16.16b, v16.16b
    rev32   v23.16b, v23.16b
    AES2_R_S v15, v16, v0;  AES2_R_S v15, v16, v1;  AES2_R_S v15, v16, v2
    AES2_R_S v15, v16, v3;  AES2_R_S v15, v16, v4;  AES2_R_S v15, v16, v5
    AES2_R_S v15, v16, v6;  AES2_R_S v15, v16, v7;  AES2_R_S v15, v16, v8
    AES2_R_S v15, v16, v9;  AES2_R_S v15, v16, v10; AES2_R_S v15, v16, v11
    AES2_R_S v15, v16, v12
    ldp     q27, q28, [\x_src], #32
    aese    v15.16b, v13.16b; aese v16.16b, v13.16b
    eor3    v15.16b, v15.16b, v14.16b, v27.16b
    eor3    v16.16b, v16.16b, v14.16b, v28.16b
    stp     q15, q16, [\x_dst], #32
    b       .L\lbl\()_done
.L\lbl\()_1:
    rev32   v15.16b, v23.16b
    add     v23.4s, v23.4s, v27.4s
    add     \w_ctr, \w_ctr, #1
    rev32   v23.16b, v23.16b
    ldr     q27, [\x_src], #16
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
    aese    v15.16b, v12.16b; aesmc v15.16b, v15.16b
    aese    v15.16b, v13.16b
    eor3    v15.16b, v15.16b, v14.16b, v27.16b
    str     q15, [\x_dst], #16
.L\lbl\()_done:
.endm

.macro AES1_PINNED dst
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
    aese \dst\().16b, v12.16b; aesmc \dst\().16b, \dst\().16b
    aese \dst\().16b, v13.16b
    eor  \dst\().16b, \dst\().16b, v14.16b
.endm

/* AES of J0 (v15) interleaved with v20 * H^1 (v21), two instructions at a time */
.macro AES1_AND_LEN_MUL_EOR3 x_k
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
    eor3    v25.16b, v25.16b, v24.16b, v22.16b
    ext     v29.16b, v12.16b, v25.16b, #8
    aese    v15.16b, v6.16b;  aesmc v15.16b, v15.16b
    uzp2    v30.2d, v25.2d, v12.2d
    eor     v24.16b, v24.16b, v29.16b
    aese    v15.16b, v7.16b;  aesmc v15.16b, v15.16b
    eor     v22.16b, v22.16b, v30.16b
    pmull   v29.1q, v24.1d, v12.1d
    aese    v15.16b, v8.16b;  aesmc v15.16b, v15.16b
    ext     v24.16b, v24.16b, v24.16b, #8
    eor     v24.16b, v24.16b, v29.16b
    aese    v15.16b, v9.16b;  aesmc v15.16b, v15.16b
    pmull   v30.1q, v24.1d, v12.1d
    ext     v24.16b, v24.16b, v24.16b, #8
    aese    v15.16b, v10.16b; aesmc v15.16b, v15.16b
    eor3    v22.16b, v22.16b, v24.16b, v30.16b
    ext     v22.16b, v22.16b, v22.16b, #8
    aese    v15.16b, v11.16b; aesmc v15.16b, v15.16b
    aese    v15.16b, v26.16b; aesmc v15.16b, v15.16b
    aese    v15.16b, v27.16b
    rev64   v20.16b, v22.16b
    eor3    v20.16b, v20.16b, v15.16b, v28.16b
.endm

.macro AES2_PINNED d0, d1
    AES2_R_S \d0, \d1, v0;  AES2_R_S \d0, \d1, v1;  AES2_R_S \d0, \d1, v2
    AES2_R_S \d0, \d1, v3;  AES2_R_S \d0, \d1, v4;  AES2_R_S \d0, \d1, v5
    AES2_R_S \d0, \d1, v6;  AES2_R_S \d0, \d1, v7;  AES2_R_S \d0, \d1, v8
    AES2_R_S \d0, \d1, v9;  AES2_R_S \d0, \d1, v10; AES2_R_S \d0, \d1, v11
    AES2_R_S \d0, \d1, v12
    aese \d0\().16b, v13.16b; aese \d1\().16b, v13.16b
    eor  \d0\().16b, \d0\().16b, v14.16b
    eor  \d1\().16b, \d1\().16b, v14.16b
.endm

.macro AES5_R_S rk
    aese    v0.16b, \rk\().16b; aesmc v0.16b, v0.16b
    aese    v1.16b, \rk\().16b; aesmc v1.16b, v1.16b
    aese    v2.16b, \rk\().16b; aesmc v2.16b, v2.16b
    aese    v3.16b, \rk\().16b; aesmc v3.16b, v3.16b
    aese    v4.16b, \rk\().16b; aesmc v4.16b, v4.16b
.endm

.macro LOAD_RK15 x_k
    ldp     q0, q1, [\x_k, #0]
    ldp     q2, q3, [\x_k, #32]
    ldp     q4, q5, [\x_k, #64]
    ldp     q6, q7, [\x_k, #96]
    ldp     q8, q9, [\x_k, #128]
    ldp     q10, q11, [\x_k, #160]
    ldp     q12, q13, [\x_k, #192]
    ldr     q14, [\x_k, #224]
.endm

/* Interleaved 16-block AES-CTR + GHASH macros (medium open and 256 B seal) */
.macro ST16_P0_S x_hp, x_gh, hoff, rA, rB, rC
    ld2     {v26.2d, v27.2d}, [\x_gh]
    add     \x_gh, \x_gh, #32
    A2_S    v15, v16, \rA
    ldp     q29, q30, [\x_hp, #\hoff\()]
    rev64   v26.16b, v26.16b
    A2_S    v17, v18, \rA
    rev64   v27.16b, v27.16b
    zip2    v31.2d, v23.2d, v12.2d
    A2_S    v19, v20, \rA
    mov     v23.d[1], xzr
    eor     v26.16b, v26.16b, v23.16b
    A2_S    v21, v22, \rA
    eor     v27.16b, v27.16b, v31.16b
    eor     v28.16b, v26.16b, v27.16b
    A2_S    v15, v16, \rB
    pmull   v23.1q, v26.1d, v29.1d
    pmull2  v26.1q, v26.2d, v29.2d
    A2_S    v17, v18, \rB
    eor     v29.16b, v29.16b, v30.16b
    pmull   v24.1q, v27.1d, v30.1d
    A2_S    v19, v20, \rB
    pmull2  v27.1q, v27.2d, v30.2d
    eor     v23.16b, v23.16b, v26.16b
    A2_S    v21, v22, \rB
    pmull   v25.1q, v28.1d, v29.1d
    pmull2  v28.1q, v28.2d, v29.2d
    A2_S    v15, v16, \rC
    eor     v24.16b, v24.16b, v27.16b
    eor     v25.16b, v25.16b, v28.16b
    A2_S    v17, v18, \rC
    A2_S    v19, v20, \rC
    A2_S    v21, v22, \rC
.endm

.macro ST16_P_S x_hp, x_gh, hoff, rA, rB, rC
    ld2     {v26.2d, v27.2d}, [\x_gh]
    add     \x_gh, \x_gh, #32
    A2_S    v15, v16, \rA
    ldp     q29, q30, [\x_hp, #\hoff\()]
    rev64   v26.16b, v26.16b
    A2_S    v17, v18, \rA
    rev64   v27.16b, v27.16b
    eor     v28.16b, v26.16b, v27.16b
    A2_S    v19, v20, \rA
    pmull   v31.1q, v26.1d, v29.1d
    pmull2  v26.1q, v26.2d, v29.2d
    A2_S    v21, v22, \rA
    eor     v29.16b, v29.16b, v30.16b
    eor3    v23.16b, v23.16b, v31.16b, v26.16b
    A2_S    v15, v16, \rB
    pmull   v31.1q, v27.1d, v30.1d
    pmull2  v27.1q, v27.2d, v30.2d
    A2_S    v17, v18, \rB
    eor3    v24.16b, v24.16b, v31.16b, v27.16b
    pmull   v31.1q, v28.1d, v29.1d
    A2_S    v19, v20, \rB
    pmull2  v28.1q, v28.2d, v29.2d
    eor3    v25.16b, v25.16b, v31.16b, v28.16b
    A2_S    v21, v22, \rB
    A2_S    v15, v16, \rC
    A2_S    v17, v18, \rC
    A2_S    v19, v20, \rC
    A2_S    v21, v22, \rC
.endm

.macro ST16_P_LAST_S x_k, x_hp, x_gh, hoff, rA, rB, rC, load_rk14
    ld2     {v26.2d, v27.2d}, [\x_gh]
    add     \x_gh, \x_gh, #32
    A2_S    v15, v16, \rA
    ldp     q29, q30, [\x_hp, #\hoff\()]
    rev64   v26.16b, v26.16b
    A2_S    v17, v18, \rA
    rev64   v27.16b, v27.16b
    eor     v28.16b, v26.16b, v27.16b
    A2_S    v19, v20, \rA
    pmull   v31.1q, v26.1d, v29.1d
    pmull2  v26.1q, v26.2d, v29.2d
    A2_S    v21, v22, \rA
    eor     v29.16b, v29.16b, v30.16b
    eor3    v23.16b, v23.16b, v31.16b, v26.16b
    A2_S    v15, v16, \rB
    pmull   v31.1q, v27.1d, v30.1d
    pmull2  v27.1q, v27.2d, v30.2d
    A2_S    v17, v18, \rB
    eor3    v24.16b, v24.16b, v31.16b, v27.16b
    pmull   v31.1q, v28.1d, v29.1d
    A2_S    v19, v20, \rB
    pmull2  v28.1q, v28.2d, v29.2d
    eor3    v25.16b, v25.16b, v31.16b, v28.16b
    A2_S    v21, v22, \rB
    A2_S    v15, v16, \rC
    .if \load_rk14
    ldp     q26, q27, [\x_k, #192]
    ldr     q28, [\x_k, #224]
    .else
    ldp     q26, q27, [\x_k, #192]
    eor3    v25.16b, v25.16b, v24.16b, v23.16b
    .endif
    A2_S    v17, v18, \rC
    A2_S    v19, v20, \rC
    A2_S    v21, v22, \rC
.endm

.macro ST16_PAIR_LDP_J1 x_hp, x_gh, hoff, rA, rB, rC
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
    eor3    v23.16b, v23.16b, v31.16b, v26.16b
    pmull   v31.1q, v27.1d, v30.1d
    pmull2  v27.1q, v27.2d, v30.2d
    eor3    v24.16b, v24.16b, v31.16b, v27.16b
    pmull   v31.1q, v28.1d, v29.1d
    pmull2  v28.1q, v28.2d, v29.2d
    aese    v15.16b, \rC\().16b; aesmc v15.16b, v15.16b
    eor3    v25.16b, v25.16b, v31.16b, v28.16b
.endm

.macro ST16_PAIR_LDP_J2 x_hp, x_gh, hoff, rA, rB, rC
    ldp     q26, q27, [\x_gh], #32
    ldp     q29, q30, [\x_hp, #\hoff\()]
    AES2_R_S v15, v16, \rA
    zip1    v28.2d, v26.2d, v27.2d
    zip2    v27.2d, v26.2d, v27.2d
    rev64   v26.16b, v28.16b
    rev64   v27.16b, v27.16b
    eor     v28.16b, v26.16b, v27.16b
    pmull   v31.1q, v26.1d, v29.1d
    pmull2  v26.1q, v26.2d, v29.2d
    eor     v29.16b, v29.16b, v30.16b
    AES2_R_S v15, v16, \rB
    eor3    v23.16b, v23.16b, v31.16b, v26.16b
    pmull   v31.1q, v27.1d, v30.1d
    pmull2  v27.1q, v27.2d, v30.2d
    eor3    v24.16b, v24.16b, v31.16b, v27.16b
    pmull   v31.1q, v28.1d, v29.1d
    pmull2  v28.1q, v28.2d, v29.2d
    AES2_R_S v15, v16, \rC
    eor3    v25.16b, v25.16b, v31.16b, v28.16b
.endm

/*
 * Interleaved 16-block AES-CTR + GHASH loop (v13 = BE +1, no counter loads).
 * Inputs: v0..v11=rk[0..11], v12={poly,0}, v13=BE+1, v14=ctr_be, v23=acc_r,
 *         w_ctr=ctr_u32, x_inc=sha3_be_incs (LE at +48).
 */
.macro STITCH16_BE_EOR3 x_k, x_hp, x_dst, x_src, x_gh, x_n16, w_ctr, x_inc, lbl
    add     v26.16b, v13.16b, v13.16b
    add     v27.16b, v26.16b, v26.16b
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
    ST16_P0_S     \x_hp, \x_gh,  0, v0, v1, v2
    ST16_P_S      \x_hp, \x_gh, 32, v3, v4, v5
    ST16_P_S      \x_hp, \x_gh, 64, v6, v7, v8
    ST16_P_LAST_S \x_k, \x_hp, \x_gh, 96, v9, v10, v11, 1

    AES8_R_S v26
    ldp     q29, q30, [\x_src, #0]
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b
    aese    v17.16b, v27.16b; aese v18.16b, v27.16b
    eor3    v15.16b, v15.16b, v28.16b, v29.16b
    aese    v19.16b, v27.16b
    eor3    v16.16b, v16.16b, v28.16b, v30.16b
    aese    v20.16b, v27.16b
    ldp     q29, q30, [\x_src, #32]; stp q15, q16, [\x_dst, #0]
    aese    v21.16b, v27.16b
    eor3    v17.16b, v17.16b, v28.16b, v29.16b
    aese    v22.16b, v27.16b
    add     v26.16b, v13.16b, v13.16b
    eor3    v18.16b, v18.16b, v28.16b, v30.16b
    ldp     q29, q30, [\x_src, #64]; stp q17, q18, [\x_dst, #32]
    add     v27.16b, v26.16b, v26.16b
    eor3    v19.16b, v19.16b, v28.16b, v29.16b
    eor3    v20.16b, v20.16b, v28.16b, v30.16b
    ldp     q29, q30, [\x_src, #96]; stp q19, q20, [\x_dst, #64]
    eor3    v21.16b, v21.16b, v28.16b, v29.16b
    eor3    v22.16b, v22.16b, v28.16b, v30.16b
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
    ST16_P_S      \x_hp, \x_gh, 128, v0, v1, v2
    ST16_P_S      \x_hp, \x_gh, 160, v3, v4, v5
    ST16_P_S      \x_hp, \x_gh, 192, v6, v7, v8
    ST16_P_LAST_S \x_k, \x_hp, \x_gh, 224, v9, v10, v11, 0

    A2_S    v15, v16, v26
    ext     v28.16b, v12.16b, v25.16b, #8
    uzp2    v29.2d, v25.2d, v12.2d
    A2_S    v17, v18, v26
    eor     v24.16b, v24.16b, v28.16b
    eor     v23.16b, v23.16b, v29.16b
    A2_S    v19, v20, v26
    pmull   v28.1q, v24.1d, v12.1d
    ext     v24.16b, v24.16b, v24.16b, #8
    A2_S    v21, v22, v26

    eor     v24.16b, v24.16b, v28.16b; aese v15.16b, v27.16b
    pmull   v29.1q, v24.1d, v12.1d;    aese v16.16b, v27.16b
    ext     v24.16b, v24.16b, v24.16b, #8; aese v17.16b, v27.16b
    eor3    v23.16b, v23.16b, v24.16b, v29.16b; aese v18.16b, v27.16b
    ldr     q28, [\x_k, #224];         aese v19.16b, v27.16b
    ext     v23.16b, v23.16b, v23.16b, #8; aese v20.16b, v27.16b
    ldp     q29, q30, [\x_src, #128];  aese v21.16b, v27.16b
    aese    v22.16b, v27.16b
    add     v26.16b, v13.16b, v13.16b
    eor3    v15.16b, v15.16b, v28.16b, v29.16b
    eor3    v16.16b, v16.16b, v28.16b, v30.16b
    ldp     q29, q30, [\x_src, #160]; stp q15, q16, [\x_dst, #128]
    add     v27.16b, v26.16b, v26.16b
    eor3    v17.16b, v17.16b, v28.16b, v29.16b
    eor3    v18.16b, v18.16b, v28.16b, v30.16b
    ldp     q29, q30, [\x_src, #192]; stp q17, q18, [\x_dst, #160]
    eor3    v19.16b, v19.16b, v28.16b, v29.16b
    eor3    v20.16b, v20.16b, v28.16b, v30.16b
    ldp     q29, q30, [\x_src, #224]; stp q19, q20, [\x_dst, #192]
    add     \x_src, \x_src, #256
    eor3    v21.16b, v21.16b, v28.16b, v29.16b
    eor3    v22.16b, v22.16b, v28.16b, v30.16b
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

/* turkey_aes256gcm_ctr_ghash_enc_arm64_sha3(k, ct, pt, nblk, ctr, acc) */
TURKEY_ASM_FUNC turkey_aes256gcm_ctr_ghash_enc_arm64_sha3
    cbz     x3, .Lcgs_enc_ret
    stp     d8, d9, [sp, #-96]!
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    stp     x19, x20, [sp, #64]
    stp     x21, x22, [sp, #80]

    add     x6, x0, #256                 /* hp */
    TURKEY_ASM_ADR_LOCAL x21, TURKEY_ASM_LOCAL(sha3_be_incs)
    ldr     q10, [x4]                    /* v10 = ctr_be (preserved by GHASH) */
    mov     w22, v10.s[3]
    rev     w22, w22                     /* w22 = ctr_u32 (host LE) */
    ldp     q11, q12, [x21, #0]          /* BE +1, +2 */
    ldr     q13, [x21, #32]              /* BE +4 */
    ldr     q31, [x5]
    rev64   v31.16b, v31.16b
    mov     x19, #0xc200000000000000

.Lcgs_enc_tile:
    mov     x7, #4096
    cmp     x3, x7
    csel    x7, x3, x7, lo
    sub     x3, x3, x7
    mov     x20, x1
    mov     x9, x7

    mov     v23.16b, v10.16b
    mov     v24.16b, v11.16b
    mov     v25.16b, v12.16b
    mov     v26.16b, v13.16b
    LOAD_RK15 x0
    AES_CTR_EOR3 x1, x2, x9, x10, w22, 11, x21, cges_aes

    mov     v10.16b, v23.16b
    mov     v11.16b, v24.16b
    mov     v12.16b, v25.16b
    mov     v13.16b, v26.16b
    fmov    d8, x19
    movi    v9.16b, #0
    mov     v16.16b, v31.16b
    GHASH_BLOCKS_EOR3 x6, x20, x7, x9, x10, x11, x12, cges_gh
    mov     v31.16b, v16.16b

    cbnz    x3, .Lcgs_enc_tile

    str     q10, [x4]
    rev64   v31.16b, v31.16b
    str     q31, [x5]
    ldp     x21, x22, [sp, #80]
    ldp     x19, x20, [sp, #64]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8, d9, [sp], #96
.Lcgs_enc_ret:
    ret
TURKEY_ASM_END turkey_aes256gcm_ctr_ghash_enc_arm64_sha3

/* turkey_aes256gcm_ctr_ghash_dec_arm64_sha3(k, pt, ct, nblk, ctr, acc) */
TURKEY_ASM_FUNC turkey_aes256gcm_ctr_ghash_dec_arm64_sha3
    cbz     x3, .Lcgs_dec_ret
    stp     d8, d9, [sp, #-96]!
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    stp     x19, x20, [sp, #64]
    stp     x21, x22, [sp, #80]

    add     x6, x0, #256
    TURKEY_ASM_ADR_LOCAL x21, TURKEY_ASM_LOCAL(sha3_be_incs)
    ldr     q10, [x4]
    mov     w22, v10.s[3]
    rev     w22, w22
    ldp     q11, q12, [x21, #0]
    ldr     q13, [x21, #32]
    ldr     q31, [x5]
    rev64   v31.16b, v31.16b
    mov     x19, #0xc200000000000000

.Lcgs_dec_tile:
    mov     x7, #4096
    cmp     x3, x7
    csel    x7, x3, x7, lo
    sub     x3, x3, x7
    mov     x20, x2
    mov     x9, x7

    fmov    d8, x19
    movi    v9.16b, #0
    mov     v16.16b, v31.16b
    GHASH_BLOCKS_EOR3 x6, x20, x9, x10, x11, x12, x13, cgds_gh
    mov     v31.16b, v16.16b

    mov     v23.16b, v10.16b
    mov     v24.16b, v11.16b
    mov     v25.16b, v12.16b
    mov     v26.16b, v13.16b
    LOAD_RK15 x0
    AES_CTR_EOR3 x1, x2, x7, x10, w22, 11, x21, cgds_aes
    mov     v10.16b, v23.16b
    mov     v11.16b, v24.16b
    mov     v12.16b, v25.16b
    mov     v13.16b, v26.16b

    cbnz    x3, .Lcgs_dec_tile

    str     q10, [x4]
    rev64   v31.16b, v31.16b
    str     q31, [x5]
    ldp     x21, x22, [sp, #80]
    ldp     x19, x20, [sp, #64]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8, d9, [sp], #96
.Lcgs_dec_ret:
    ret
TURKEY_ASM_END turkey_aes256gcm_ctr_ghash_dec_arm64_sha3

/* turkey_aes256gcm_seal_arm64_sha3(k, ct, tag, nonce, aad, alen, pt, l) */
TURKEY_ASM_FUNC turkey_aes256gcm_seal_arm64_sha3
    /* pt_len == 64 and aad_len == 16: no stack frame */
    cmp     x7, #64
    ccmp    x5, #16, #0, eq
    b.ne    .Lseals_gen

    ldr     d0, [x3]
    ldr     w9, [x3, #8]
    mov     v0.s[2], w9
    mov     w10, #0x01000000
    mov     v0.s[3], w10
    mov     v1.16b, v0.16b; mov v2.16b, v0.16b; mov v3.16b, v0.16b; mov v4.16b, v0.16b
    mov     w10, #0x02000000; mov v1.s[3], w10
    mov     w10, #0x03000000; mov v2.s[3], w10
    mov     w10, #0x04000000; mov v3.s[3], w10
    mov     w10, #0x05000000; mov v4.s[3], w10

    ldr     q20, [x4]
    ldp     q5, q6, [x0, #0]; ldp q7, q16, [x0, #32]
    rev64   v20.16b, v20.16b
    mov     x9, #128; mov x10, #512; fmov d21, x9; mov v21.d[1], x10
    AES5_R_S v5; ldp q22, q23, [x0, #416]
    AES5_R_S v6; ldp q24, q25, [x0, #448]
    AES5_R_S v7; ldp q26, q27, [x0, #480]
    AES5_R_S v16
    ldp     q5, q6, [x0, #64]; ldp q7, q16, [x0, #96]
    AES5_R_S v5; ldp q28, q29, [x6, #0]
    AES5_R_S v6; ldp q30, q31, [x6, #32]
    AES5_R_S v7; mov x9, #0xc200000000000000; fmov d19, x9
    AES5_R_S v16
    ldp     q5, q6, [x0, #128]; ldp q7, q16, [x0, #160]
    AES5_R_S v5; AES5_R_S v6; AES5_R_S v7; AES5_R_S v16
    ldp     q5, q6, [x0, #192]; ldr q7, [x0, #224]
    AES5_R_S v5
    aese    v0.16b, v6.16b; aese v1.16b, v6.16b; aese v2.16b, v6.16b
    aese    v3.16b, v6.16b; aese v4.16b, v6.16b
    eor     v0.16b, v0.16b, v7.16b
    eor3    v1.16b, v1.16b, v7.16b, v28.16b
    eor3    v2.16b, v2.16b, v7.16b, v29.16b
    eor3    v3.16b, v3.16b, v7.16b, v30.16b
    eor3    v4.16b, v4.16b, v7.16b, v31.16b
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
    pmull   v5.1q, v16.1d, v25.1d;  pmull2 v16.1q, v16.2d, v25.2d
    pmull   v6.1q, v20.1d, v21.1d;  pmull2 v20.1q, v20.2d, v21.2d
    eor3    v28.16b, v28.16b, v31.16b, v7.16b
    eor3    v29.16b, v29.16b, v5.16b, v16.16b
    eor3    v30.16b, v30.16b, v6.16b, v20.16b

    eor     v20.16b, v17.16b, v18.16b; eor v21.16b, v26.16b, v27.16b
    pmull   v31.1q, v17.1d, v26.1d; pmull2 v17.1q, v17.2d, v26.2d
    pmull   v5.1q, v18.1d, v27.1d;  pmull2 v18.1q, v18.2d, v27.2d
    pmull   v6.1q, v20.1d, v21.1d;  pmull2 v20.1q, v20.2d, v21.2d
    eor3    v28.16b, v28.16b, v31.16b, v17.16b
    eor3    v29.16b, v29.16b, v5.16b, v18.16b
    eor3    v30.16b, v30.16b, v6.16b, v20.16b

    movi    v5.16b, #0
    GH_FINISH_EOR3 v28, v29, v30, v19, v5, v6, v7
    rev64   v28.16b, v28.16b
    eor     v28.16b, v28.16b, v0.16b
    str     q28, [x2]
    ret

.Lseals_gen:
    stp     d8, d9, [sp, #-128]!
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    stp     x19, x20, [sp, #64]
    stp     x21, x22, [sp, #80]
    stp     x23, x24, [sp, #96]
    stp     x25, x26, [sp, #112]

    /* x19=k, x20=ct, x21=tag, x22=aad_len, x23=pt_len, x24=hp, x25=be_incs, w26=ctr_u32 */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x5
    mov     x23, x7
    add     x24, x0, #256
    TURKEY_ASM_ADR_LOCAL x25, TURKEY_ASM_LOCAL(sha3_be_incs)

    ldr     d10, [x3]
    ldr     w9, [x3, #8]
    mov     v10.s[2], w9
    mov     w9, #0x02000000
    mov     v10.s[3], w9                 /* v10 = ctr_be (ctr = 2) */
    mov     w26, #2

    /* 16 B AAD with a 256 B message: AAD*H^1 is computed during the first AES-8 */
    mov     x9, #0xc200000000000000
    fmov    d8, x9
    cmp     x7, #256
    ccmp    x5, #16, #0, eq
    b.eq    .Lseals_256_aad16

    /* 16 B AAD: a single multiply by H^1 instead of GHASH_BLOCKS_EOR3 */
    cmp     x5, #16
    b.ne    .Lseals_aad_gen
    ldr     q31, [x4]
    rev64   v31.16b, v31.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_EOR3_V12 v31, v21, v8, v22, v23, v24, v25, v26
    b       .Lseals_aad_done

.Lseals_aad_gen:
    movi    v9.16b, #0
    movi    v16.16b, #0
    lsr     x10, x5, #4
    cbz     x10, .Lseals_aad_rem
    GHASH_BLOCKS_EOR3 x24, x4, x10, x11, x12, x13, x14, seals_aadb
.Lseals_aad_rem:
    and     x10, x22, #15
    cbz     x10, .Lseals_aad_fin
    LOAD_PARTIAL_S 20, x4, x10, x11, x12, x13, 14, x15
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v16.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_EOR3_V12 v20, v21, v8, v22, v23, v24, v25, v26
    mov     v16.16b, v20.16b
.Lseals_aad_fin:
    mov     v31.16b, v16.16b
.Lseals_aad_done:

    lsr     x3, x23, #4                  /* full_blocks */
    cmp     x3, #16
    b.eq    .Lseals_blk16

    ldp     q11, q12, [x25, #0]          /* BE +1, +2 */
    ldr     q13, [x25, #32]              /* BE +4 */
    cbz     x3, .Lseals_zero_full

    /* 64 KB (4096-block) tiles: AES-CTR, then GHASH */
.Lseals_tile:
    mov     x4, #4096
    cmp     x3, x4
    csel    x4, x3, x4, lo
    sub     x3, x3, x4
    mov     x5, x20

    mov     v23.16b, v10.16b
    mov     v24.16b, v11.16b
    mov     v25.16b, v12.16b
    mov     v26.16b, v13.16b
    LOAD_RK15 x19

    cbz     x3, .Lseals_last_tile

    mov     x7, x4
    AES_CTR_EOR3 x20, x6, x7, x9, w26, 10, x25, seals_aesm
    mov     v10.16b, v23.16b
    mov     v11.16b, v24.16b
    mov     v12.16b, v25.16b
    mov     v13.16b, v26.16b
    mov     x9, #0xc200000000000000
    fmov    d8, x9
    movi    v9.16b, #0
    mov     v16.16b, v31.16b
    GHASH_BLOCKS_EOR3 x24, x5, x4, x9, x10, x11, x12, seals_ghm
    mov     v31.16b, v16.16b
    b       .Lseals_tile

.Lseals_last_tile:
    and     x7, x4, #~3
    cbz     x7, .Lseals_last_rem
    AES_CTR_EOR3 x20, x6, x7, x9, w26, 10, x25, seals_aes
.Lseals_last_rem:
    and     x10, x4, #3                  /* rem in 0..3 */
    and     x11, x23, #15                /* tail_len in 0..15 */
    mov     v15.16b, v23.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9                 /* J0_be */
    cbnz    x10, .Lseals_rem_5way
    cbnz    x11, .Lseals_last_with_tail

    AES1_PINNED v15
    mov     x9, #0xc200000000000000
    fmov    d8, x9
    movi    v9.16b, #0
    mov     v16.16b, v31.16b
    GHASH_BLOCKS_EOR3 x24, x5, x4, x9, x10, x11, x12, seals_ghf
    lsl     x11, x22, #3
    lsl     x12, x23, #3
    fmov    d20, x11
    mov     v20.d[1], x12
    eor     v20.16b, v20.16b, v16.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_EOR3_V12 v20, v21, v8, v22, v23, v24, v25, v26
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v15.16b
    str     q20, [x21]
    b       .Lseals_epilog

.Lseals_rem_5way:
    ldp     q27, q28, [x25, #48]         /* LE +1, +2 */
    rev32   v23.16b, v23.16b
    add     v17.4s, v23.4s, v27.4s
    add     v18.4s, v23.4s, v28.4s
    add     v19.4s, v17.4s, v28.4s
    rev32   v16.16b, v23.16b
    rev32   v17.16b, v17.16b
    rev32   v18.16b, v18.16b
    rev32   v19.16b, v19.16b
    AES5_PINNED_ALL
    ldr     q27, [x6], #16
    eor     v16.16b, v16.16b, v27.16b
    str     q16, [x20], #16
    cmp     x10, #1
    b.eq    .Lseals_r5_k1
    ldr     q27, [x6], #16
    eor     v17.16b, v17.16b, v27.16b
    str     q17, [x20], #16
    cmp     x10, #2
    b.eq    .Lseals_r5_k2
    ldr     q27, [x6], #16
    eor     v18.16b, v18.16b, v27.16b
    str     q18, [x20], #16
    mov     v23.16b, v19.16b
    b       .Lseals_r5_chk
.Lseals_r5_k1:
    mov     v23.16b, v17.16b
    b       .Lseals_r5_chk
.Lseals_r5_k2:
    mov     v23.16b, v18.16b
.Lseals_r5_chk:
    cbnz    x11, .Lseals_tail_finish
    mov     x9, #0xc200000000000000
    fmov    d8, x9
    movi    v9.16b, #0
    mov     v16.16b, v31.16b
    GHASH_BLOCKS_EOR3 x24, x5, x4, x9, x10, x11, x12, seals_ghf3
    lsl     x11, x22, #3
    lsl     x12, x23, #3
    fmov    d20, x11
    mov     v20.d[1], x12
    eor     v20.16b, v20.16b, v16.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_EOR3_V12 v20, v21, v8, v22, v23, v24, v25, v26
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v15.16b
    str     q20, [x21]
    b       .Lseals_epilog

.Lseals_last_with_tail:
    AES2_PINNED v15, v23
.Lseals_tail_finish:
    LOAD_PARTIAL_S 20, x6, x11, x12, x13, x14, 15, x16
    eor     v23.16b, v23.16b, v20.16b
    TURKEY_ASM_ADR_LOCAL x12, TURKEY_ASM_LOCAL(sha3_tail_mask)
    add     x12, x12, #16
    sub     x12, x12, x11
    ldr     q21, [x12]
    and     v23.16b, v23.16b, v21.16b
    STORE_PARTIAL_S 23, x20, x11, x12, 13, 14
    rev64   v14.16b, v23.16b

    mov     x9, #0xc200000000000000
    fmov    d8, x9
    movi    v9.16b, #0
    mov     v16.16b, v31.16b
    GHASH_BLOCKS_EOR3 x24, x5, x4, x9, x10, x11, x12, seals_ghf2
    eor     v14.16b, v14.16b, v16.16b
    lsl     x11, x22, #3
    lsl     x12, x23, #3
    fmov    d20, x11
    mov     v20.d[1], x12
    zip1    v21.2d, v14.2d, v20.2d
    zip2    v22.2d, v14.2d, v20.2d
    ldp     q24, q25, [x24, #224]
    eor     v23.16b, v21.16b, v22.16b
    eor     v26.16b, v24.16b, v25.16b
    pmull   v16.1q, v21.1d, v24.1d
    pmull2  v21.1q, v21.2d, v24.2d
    pmull   v17.1q, v22.1d, v25.1d
    pmull2  v22.1q, v22.2d, v25.2d
    pmull   v18.1q, v23.1d, v26.1d
    pmull2  v23.1q, v23.2d, v26.2d
    eor     v16.16b, v16.16b, v21.16b
    eor     v17.16b, v17.16b, v22.16b
    eor     v18.16b, v18.16b, v23.16b
    GH_FINISH_EOR3_V12 v16, v17, v18, v8, v28, v29
    rev64   v16.16b, v16.16b
    eor     v16.16b, v16.16b, v15.16b
    str     q16, [x21]
    b       .Lseals_epilog

    /* Seal of 256 B with 16 B AAD: AAD*H^1 is computed during the stage 1 AES-8 */
.Lseals_256_aad16:
    mov     v14.16b, v10.16b             /* ctr_be = 2 */
    mov     v12.16b, v8.16b              /* {poly, 0} */
    ldr     q13, [x25, #0]               /* BE +1 */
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
    AES8_R_S v0
    ldr     d31, [x24, #248];        rev64 v29.16b, v29.16b
    AES8_R_S v1
    zip1    v30.2d, v30.2d, v31.2d;  pmull v23.1q, v29.1d, v30.1d
    AES8_R_S v2
    pmull2  v24.1q, v29.2d, v30.2d;  ext v26.16b, v29.16b, v29.16b, #8
    AES8_R_S v3
    ext     v27.16b, v30.16b, v30.16b, #8; eor v26.8b, v26.8b, v29.8b
    AES8_R_S v4
    eor     v27.8b, v27.8b, v30.8b;  pmull v25.1q, v26.1d, v27.1d
    AES8_R_S v5
    eor3    v25.16b, v25.16b, v24.16b, v23.16b; ext v26.16b, v12.16b, v25.16b, #8
    AES8_R_S v6
    uzp2    v27.2d, v25.2d, v12.2d;  eor v24.16b, v24.16b, v26.16b
    AES8_R_S v7
    eor     v23.16b, v23.16b, v27.16b; pmull v26.1q, v24.1d, v12.1d
    AES8_R_S v8
    ext     v24.16b, v24.16b, v24.16b, #8; eor v24.16b, v24.16b, v26.16b
    AES8_R_S v9
    pmull   v27.1q, v24.1d, v12.1d;  ext v24.16b, v24.16b, v24.16b, #8
    AES8_R_S v10
    eor3    v23.16b, v23.16b, v24.16b, v27.16b; ext v23.16b, v23.16b, v23.16b, #8
    AES8_R_S v11
    ldp     q26, q27, [x19, #192];   ldr q28, [x19, #224]
    AES8_R_S v26
    mov     x4, x20
    ldp     q29, q30, [x6, #0]
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b
    aese    v17.16b, v27.16b; aese v18.16b, v27.16b
    eor3    v15.16b, v15.16b, v28.16b, v29.16b
    aese    v19.16b, v27.16b
    eor3    v16.16b, v16.16b, v28.16b, v30.16b
    aese    v20.16b, v27.16b
    ldp     q29, q30, [x6, #32]; stp q15, q16, [x20, #0]
    aese    v21.16b, v27.16b
    eor3    v17.16b, v17.16b, v28.16b, v29.16b
    aese    v22.16b, v27.16b
    add     v26.16b, v13.16b, v13.16b
    eor3    v18.16b, v18.16b, v28.16b, v30.16b
    ldp     q29, q30, [x6, #64]; stp q17, q18, [x20, #32]
    add     v27.16b, v26.16b, v26.16b
    eor3    v19.16b, v19.16b, v28.16b, v29.16b
    eor3    v20.16b, v20.16b, v28.16b, v30.16b
    ldp     q29, q30, [x6, #96]; stp q19, q20, [x20, #64]
    add     x6, x6, #128
    eor3    v21.16b, v21.16b, v28.16b, v29.16b
    eor3    v22.16b, v22.16b, v28.16b, v30.16b
    stp     q21, q22, [x20, #96]; add x20, x20, #128
    b       .Lseals_blk16_s2

    /* Seal of 256..271 B, 16 blocks interleaved (v13 = BE +1, no counter loads) */
.Lseals_blk16:
    mov     v14.16b, v10.16b             /* ctr_be = 2 */
    mov     v12.16b, v8.16b              /* {poly, 0} */
    ldr     q13, [x25, #0]               /* BE +1 */
    mov     v23.16b, v31.16b             /* acc_r */
    mov     x4, x20
    ldp     q0, q1, [x19, #0];   ldp q2, q3, [x19, #32];   ldp q4, q5, [x19, #64]
    ldp     q6, q7, [x19, #96];  ldp q8, q9, [x19, #128];  ldp q10, q11, [x19, #160]

    /* Stage 1: encrypt blocks 0..7 (ctr 2..9) */
    add     v26.16b, v13.16b, v13.16b
    add     v27.16b, v26.16b, v26.16b
    mov     v15.16b, v14.16b
    add     v16.16b, v14.16b, v13.16b; add v17.16b, v14.16b, v26.16b
    add     v19.16b, v14.16b, v27.16b; add v18.16b, v16.16b, v26.16b
    add     v20.16b, v16.16b, v27.16b; add v21.16b, v17.16b, v27.16b
    add     v22.16b, v18.16b, v27.16b; add v14.16b, v19.16b, v27.16b
    ldp     q26, q27, [x19, #192]; ldr q28, [x19, #224]
    AES8_R_S v0;  AES8_R_S v1;  AES8_R_S v2;  AES8_R_S v3
    AES8_R_S v4;  AES8_R_S v5;  AES8_R_S v6;  AES8_R_S v7
    AES8_R_S v8;  AES8_R_S v9;  AES8_R_S v10; AES8_R_S v11; AES8_R_S v26
    ldp     q29, q30, [x6, #0]
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b
    aese    v17.16b, v27.16b; aese v18.16b, v27.16b
    aese    v19.16b, v27.16b; aese v20.16b, v27.16b
    aese    v21.16b, v27.16b; aese v22.16b, v27.16b
    add     v26.16b, v13.16b, v13.16b
    eor3    v15.16b, v15.16b, v28.16b, v29.16b
    eor3    v16.16b, v16.16b, v28.16b, v30.16b
    ldp     q29, q30, [x6, #32]; stp q15, q16, [x20, #0]
    add     v27.16b, v26.16b, v26.16b
    eor3    v17.16b, v17.16b, v28.16b, v29.16b
    eor3    v18.16b, v18.16b, v28.16b, v30.16b
    ldp     q29, q30, [x6, #64]; stp q17, q18, [x20, #32]
    eor3    v19.16b, v19.16b, v28.16b, v29.16b
    eor3    v20.16b, v20.16b, v28.16b, v30.16b
    ldp     q29, q30, [x6, #96]; stp q19, q20, [x20, #64]
    add     x6, x6, #128
    eor3    v21.16b, v21.16b, v28.16b, v29.16b
    eor3    v22.16b, v22.16b, v28.16b, v30.16b
    stp     q21, q22, [x20, #96]; add x20, x20, #128

.Lseals_blk16_s2:
    /* Stage 2: encrypt blocks 8..15 (ctr 10..17) with GHASH pairs 0..3 (CT[0..7]) */
    mov     v15.16b, v14.16b
    add     v16.16b, v14.16b, v13.16b; add v17.16b, v14.16b, v26.16b
    add     v19.16b, v14.16b, v27.16b; add v18.16b, v16.16b, v26.16b
    add     v20.16b, v16.16b, v27.16b; add v21.16b, v17.16b, v27.16b
    add     v22.16b, v18.16b, v27.16b; add v14.16b, v19.16b, v27.16b
    ST16_P0_S     x24, x4,  0, v0, v1, v2
    ST16_P_S      x24, x4, 32, v3, v4, v5
    ST16_P_S      x24, x4, 64, v6, v7, v8
    ST16_P_LAST_S x19, x24, x4, 96, v9, v10, v11, 1
    AES8_R_S v26
    ldp     q29, q30, [x6, #0]
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b
    aese    v17.16b, v27.16b; aese v18.16b, v27.16b
    aese    v19.16b, v27.16b; aese v20.16b, v27.16b
    aese    v21.16b, v27.16b; aese v22.16b, v27.16b
    eor3    v15.16b, v15.16b, v28.16b, v29.16b
    eor3    v16.16b, v16.16b, v28.16b, v30.16b
    ldp     q29, q30, [x6, #32]; stp q15, q16, [x20, #0]
    eor3    v17.16b, v17.16b, v28.16b, v29.16b
    eor3    v18.16b, v18.16b, v28.16b, v30.16b
    ldp     q29, q30, [x6, #64]; stp q17, q18, [x20, #32]
    eor3    v19.16b, v19.16b, v28.16b, v29.16b
    eor3    v20.16b, v20.16b, v28.16b, v30.16b
    ldp     q29, q30, [x6, #96]; stp q19, q20, [x20, #64]
    add     x6, x6, #128
    eor3    v21.16b, v21.16b, v28.16b, v29.16b
    eor3    v22.16b, v22.16b, v28.16b, v30.16b
    stp     q21, q22, [x20, #96]; add x20, x20, #128

    /* Stage 3: AES of J0 (and the optional tail) with GHASH pairs 4..7 and the reduction */
    mov     v15.16b, v14.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9
    and     x11, x23, #15
    cbnz    x11, .Lseals_blk16_tail

    ST16_PAIR_LDP_J1 x24, x4, 128, v0, v1, v2
    ST16_PAIR_LDP_J1 x24, x4, 160, v3, v4, v5
    ST16_PAIR_LDP_J1 x24, x4, 192, v6, v7, v8
    ST16_PAIR_LDP_J1 x24, x4, 224, v9, v10, v11
    ldp     q26, q27, [x19, #192]
    ldr     q22, [x19, #224]
    aese    v15.16b, v26.16b; aesmc v15.16b, v15.16b
    GH_FINISH_EOR3_V12 v23, v24, v25, v12, v28, v29
    aese    v15.16b, v27.16b
    eor     v15.16b, v15.16b, v22.16b
    lsl     x11, x22, #3
    lsl     x12, x23, #3
    fmov    d20, x11
    mov     v20.d[1], x12
    eor     v20.16b, v20.16b, v23.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_EOR3_V12 v20, v21, v12, v22, v24, v25, v26, v27
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v15.16b
    str     q20, [x21]
    b       .Lseals_epilog

.Lseals_blk16_tail:
    mov     v16.16b, v14.16b             /* ctr_be = 18 */
    ST16_PAIR_LDP_J2 x24, x4, 128, v0, v1, v2
    ST16_PAIR_LDP_J2 x24, x4, 160, v3, v4, v5
    ST16_PAIR_LDP_J2 x24, x4, 192, v6, v7, v8
    ST16_PAIR_LDP_J2 x24, x4, 224, v9, v10, v11
    ldp     q26, q27, [x19, #192]
    ldr     q22, [x19, #224]
    AES2_R_S v15, v16, v26
    GH_FINISH_EOR3_V12 v23, v24, v25, v12, v28, v29
    aese    v15.16b, v27.16b; aese v16.16b, v27.16b
    eor     v15.16b, v15.16b, v22.16b
    eor     v16.16b, v16.16b, v22.16b
    LOAD_PARTIAL_S 20, x6, x11, x12, x13, x14, 15, x16
    eor     v16.16b, v16.16b, v20.16b
    TURKEY_ASM_ADR_LOCAL x12, TURKEY_ASM_LOCAL(sha3_tail_mask)
    add     x12, x12, #16
    sub     x12, x12, x11
    ldr     q21, [x12]
    and     v16.16b, v16.16b, v21.16b
    STORE_PARTIAL_S 16, x20, x11, x12, 13, 14
    rev64   v14.16b, v16.16b
    eor     v14.16b, v14.16b, v23.16b
    lsl     x11, x22, #3
    lsl     x12, x23, #3
    fmov    d20, x11
    mov     v20.d[1], x12
    zip1    v21.2d, v14.2d, v20.2d
    zip2    v22.2d, v14.2d, v20.2d
    ldp     q24, q25, [x24, #224]
    eor     v23.16b, v21.16b, v22.16b
    eor     v26.16b, v24.16b, v25.16b
    pmull   v16.1q, v21.1d, v24.1d
    pmull2  v21.1q, v21.2d, v24.2d
    pmull   v17.1q, v22.1d, v25.1d
    pmull2  v22.1q, v22.2d, v25.2d
    pmull   v18.1q, v23.1d, v26.1d
    pmull2  v23.1q, v23.2d, v26.2d
    eor     v16.16b, v16.16b, v21.16b
    eor     v17.16b, v17.16b, v22.16b
    eor     v18.16b, v18.16b, v23.16b
    GH_FINISH_EOR3_V12 v16, v17, v18, v12, v28, v29
    rev64   v16.16b, v16.16b
    eor     v16.16b, v16.16b, v15.16b
    str     q16, [x21]
    b       .Lseals_epilog

.Lseals_zero_full:
    mov     v23.16b, v10.16b
    LOAD_RK15 x19
    mov     v15.16b, v23.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9
    and     x11, x23, #15
    cbnz    x11, .Lseals_zf_tail

    AES1_PINNED v15
    mov     x9, #0xc200000000000000
    fmov    d8, x9
    movi    v9.16b, #0
    lsl     x11, x22, #3
    fmov    d20, x11
    eor     v20.16b, v20.16b, v31.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_EOR3_V12 v20, v21, v8, v22, v23, v24, v25, v26
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v15.16b
    str     q20, [x21]
    b       .Lseals_epilog

.Lseals_zf_tail:
    AES2_PINNED v15, v23
    LOAD_PARTIAL_S 20, x6, x11, x12, x13, x14, 15, x16
    eor     v23.16b, v23.16b, v20.16b
    TURKEY_ASM_ADR_LOCAL x12, TURKEY_ASM_LOCAL(sha3_tail_mask)
    add     x12, x12, #16
    sub     x12, x12, x11
    ldr     q21, [x12]
    and     v23.16b, v23.16b, v21.16b
    STORE_PARTIAL_S 23, x20, x11, x12, 13, 14
    rev64   v14.16b, v23.16b
    eor     v14.16b, v14.16b, v31.16b
    mov     x9, #0xc200000000000000
    fmov    d8, x9
    movi    v9.16b, #0
    lsl     x11, x22, #3
    lsl     x12, x23, #3
    fmov    d20, x11
    mov     v20.d[1], x12
    zip1    v21.2d, v14.2d, v20.2d
    zip2    v22.2d, v14.2d, v20.2d
    ldp     q24, q25, [x24, #224]
    eor     v23.16b, v21.16b, v22.16b
    eor     v26.16b, v24.16b, v25.16b
    pmull   v16.1q, v21.1d, v24.1d
    pmull2  v21.1q, v21.2d, v24.2d
    pmull   v17.1q, v22.1d, v25.1d
    pmull2  v22.1q, v22.2d, v25.2d
    pmull   v18.1q, v23.1d, v26.1d
    pmull2  v23.1q, v23.2d, v26.2d
    eor     v16.16b, v16.16b, v21.16b
    eor     v17.16b, v17.16b, v22.16b
    eor     v18.16b, v18.16b, v23.16b
    GH_FINISH_EOR3_V12 v16, v17, v18, v8, v28, v29
    rev64   v16.16b, v16.16b
    eor     v16.16b, v16.16b, v15.16b
    str     q16, [x21]

.Lseals_epilog:
    ldp     x25, x26, [sp, #112]
    ldp     x23, x24, [sp, #96]
    ldp     x21, x22, [sp, #80]
    ldp     x19, x20, [sp, #64]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8, d9, [sp], #128
    ret
TURKEY_ASM_END turkey_aes256gcm_seal_arm64_sha3

/* turkey_aes256gcm_open_arm64_sha3(k, pt, exp_tag, nonce, aad, al, ct, l) */
TURKEY_ASM_FUNC turkey_aes256gcm_open_arm64_sha3
    /* ct_len == 64 and aad_len == 16: no stack frame */
    cmp     x7, #64
    ccmp    x5, #16, #0, eq
    b.ne    .Lopens_gen

    ldr     d0, [x3]
    ldr     w9, [x3, #8]
    mov     v0.s[2], w9
    mov     w10, #0x01000000
    mov     v0.s[3], w10
    mov     v1.16b, v0.16b; mov v2.16b, v0.16b; mov v3.16b, v0.16b; mov v4.16b, v0.16b
    mov     w10, #0x02000000; mov v1.s[3], w10
    mov     w10, #0x03000000; mov v2.s[3], w10
    mov     w10, #0x04000000; mov v3.s[3], w10
    mov     w10, #0x05000000; mov v4.s[3], w10

    ldr     q20, [x4]
    ldp     q24, q25, [x6, #0]; ldp q26, q27, [x6, #32]
    ldp     q5, q6, [x0, #0];   ldp q7, q16, [x0, #32]

    AES5_R_S v5
    zip1    v17.2d, v20.2d, v24.2d; zip2 v18.2d, v20.2d, v24.2d
    ldp     q22, q23, [x0, #416]
    rev64   v17.16b, v17.16b; rev64 v18.16b, v18.16b
    AES5_R_S v6
    eor     v19.16b, v17.16b, v18.16b; eor v20.16b, v22.16b, v23.16b
    pmull   v28.1q, v17.1d, v22.1d; pmull2 v17.1q, v17.2d, v22.2d
    pmull   v29.1q, v18.1d, v23.1d; pmull2 v18.1q, v18.2d, v23.2d
    AES5_R_S v7
    pmull   v30.1q, v19.1d, v20.1d; pmull2 v19.1q, v19.2d, v20.2d
    eor     v28.16b, v28.16b, v17.16b; eor v29.16b, v29.16b, v18.16b; eor v30.16b, v30.16b, v19.16b
    AES5_R_S v16

    ldp     q5, q6, [x0, #64]; ldp q7, q16, [x0, #96]
    zip1    v17.2d, v25.2d, v26.2d; zip2 v18.2d, v25.2d, v26.2d
    ldp     q22, q23, [x0, #448]
    AES5_R_S v5
    rev64   v17.16b, v17.16b; rev64 v18.16b, v18.16b
    eor     v19.16b, v17.16b, v18.16b; eor v20.16b, v22.16b, v23.16b
    AES5_R_S v6
    pmull   v31.1q, v17.1d, v22.1d; pmull2 v17.1q, v17.2d, v22.2d
    pmull   v21.1q, v18.1d, v23.1d; pmull2 v18.1q, v18.2d, v23.2d
    eor3    v28.16b, v28.16b, v31.16b, v17.16b
    AES5_R_S v7
    pmull   v31.1q, v19.1d, v20.1d; pmull2 v19.1q, v19.2d, v20.2d
    eor3    v29.16b, v29.16b, v21.16b, v18.16b
    eor3    v30.16b, v30.16b, v31.16b, v19.16b
    AES5_R_S v16

    ldp     q5, q6, [x0, #128]; ldp q7, q16, [x0, #160]
    rev64   v21.16b, v27.16b
    mov     x9, #128; mov x10, #512; fmov d20, x9; mov v20.d[1], x10
    AES5_R_S v5
    zip1    v17.2d, v21.2d, v20.2d; zip2 v18.2d, v21.2d, v20.2d
    ldp     q22, q23, [x0, #480]
    eor     v19.16b, v17.16b, v18.16b; eor v20.16b, v22.16b, v23.16b
    AES5_R_S v6
    pmull   v31.1q, v17.1d, v22.1d; pmull2 v17.1q, v17.2d, v22.2d
    pmull   v21.1q, v18.1d, v23.1d; pmull2 v18.1q, v18.2d, v23.2d
    eor3    v28.16b, v28.16b, v31.16b, v17.16b
    AES5_R_S v7
    pmull   v31.1q, v19.1d, v20.1d; pmull2 v19.1q, v19.2d, v20.2d
    eor3    v29.16b, v29.16b, v21.16b, v18.16b
    eor3    v30.16b, v30.16b, v31.16b, v19.16b
    AES5_R_S v16

    ldp     q5, q6, [x0, #192]; ldr q7, [x0, #224]
    mov     x9, #0xc200000000000000; fmov d22, x9; movi v23.16b, #0
    AES5_R_S v5
    GH_FINISH_EOR3 v28, v29, v30, v22, v23, v17, v18
    aese    v0.16b, v6.16b; aese v1.16b, v6.16b; aese v2.16b, v6.16b
    aese    v3.16b, v6.16b; aese v4.16b, v6.16b
    eor     v0.16b, v0.16b, v7.16b
    eor3    v1.16b, v1.16b, v7.16b, v24.16b
    eor3    v2.16b, v2.16b, v7.16b, v25.16b
    eor3    v3.16b, v3.16b, v7.16b, v26.16b
    eor3    v4.16b, v4.16b, v7.16b, v27.16b
    stp     q1, q2, [x1, #0]; stp q3, q4, [x1, #32]
    rev64   v28.16b, v28.16b
    eor     v28.16b, v28.16b, v0.16b
    str     q28, [x2]
    ret

.Lopens_gen:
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
    TURKEY_ASM_ADR_LOCAL x25, TURKEY_ASM_LOCAL(sha3_be_incs)

    ldr     d10, [x3]
    ldr     w9, [x3, #8]
    mov     v10.s[2], w9
    mov     w9, #0x02000000
    mov     v10.s[3], w9
    mov     w26, #2

    /* 16 B AAD -> v31 */
    mov     x9, #0xc200000000000000
    fmov    d8, x9
    cmp     x5, #16
    b.ne    .Lopens_aad_gen
    ldr     q31, [x4]
    rev64   v31.16b, v31.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_EOR3_V12 v31, v21, v8, v22, v23, v24, v25, v26
    b       .Lopens_aad_done

.Lopens_aad_gen:
    movi    v9.16b, #0
    movi    v16.16b, #0
    lsr     x10, x5, #4
    cbz     x10, .Lopens_aad_rem
    GHASH_BLOCKS_EOR3 x24, x4, x10, x11, x12, x13, x14, opens_aadb
.Lopens_aad_rem:
    and     x10, x22, #15
    cbz     x10, .Lopens_aad_fin
    LOAD_PARTIAL_S 20, x4, x10, x11, x12, x13, 14, x15
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v16.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_EOR3_V12 v20, v21, v8, v22, v23, v24, v25, v26
    mov     v16.16b, v20.16b
.Lopens_aad_fin:
    mov     v31.16b, v16.16b
.Lopens_aad_done:

    lsr     x3, x23, #4
    sub     x4, x3, #16
    cmp     x4, #112
    b.ls    .Lopens_med_st16

    ldp     q11, q12, [x25, #0]
    ldr     q13, [x25, #32]
    cbz     x3, .Lopens_zero_full

    /* 64 KB (4096-block) tiles: GHASH first, so in-place decryption works, then AES-CTR */
.Lopens_tile:
    mov     x4, #4096
    cmp     x3, x4
    csel    x4, x3, x4, lo
    sub     x3, x3, x4
    mov     x5, x6
    mov     x7, x4

    mov     x9, #0xc200000000000000
    fmov    d8, x9
    movi    v9.16b, #0
    mov     v16.16b, v31.16b
    GHASH_BLOCKS_EOR3 x24, x5, x7, x9, x10, x11, x12, opens_gh
    mov     v31.16b, v16.16b

    cbz     x3, .Lopens_last_tile

    mov     v23.16b, v10.16b
    mov     v24.16b, v11.16b
    mov     v25.16b, v12.16b
    mov     v26.16b, v13.16b
    LOAD_RK15 x19
    AES_CTR_EOR3 x20, x6, x4, x9, w26, 10, x25, opens_aesm
    mov     v10.16b, v23.16b
    mov     v11.16b, v24.16b
    mov     v12.16b, v25.16b
    mov     v13.16b, v26.16b
    b       .Lopens_tile

.Lopens_last_tile:
    and     x11, x23, #15
    cbnz    x11, .Lopens_last_tail_gh

    lsl     x11, x22, #3
    lsl     x12, x23, #3
    fmov    d20, x11
    mov     v20.d[1], x12
    eor     v20.16b, v20.16b, v31.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_EOR3_V12 v20, v21, v8, v22, v23, v24, v25, v26
    rev64   v31.16b, v20.16b

    mov     v23.16b, v10.16b
    mov     v24.16b, v11.16b
    mov     v25.16b, v12.16b
    mov     v26.16b, v13.16b
    LOAD_RK15 x19
    and     x7, x4, #~3
    cbz     x7, .Lopens_lt_rem0
    AES_CTR_EOR3 x20, x6, x7, x9, w26, 10, x25, opens_aesf
.Lopens_lt_rem0:
    and     x10, x4, #3
    mov     v15.16b, v23.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9
    cbnz    x10, .Lopens_lt_5way_notail
    AES1_PINNED v15
    eor     v31.16b, v31.16b, v15.16b
    str     q31, [x21]
    b       .Lopens_epilog

.Lopens_lt_5way_notail:
    ldp     q27, q28, [x25, #48]
    rev32   v23.16b, v23.16b
    add     v17.4s, v23.4s, v27.4s
    add     v18.4s, v23.4s, v28.4s
    rev32   v16.16b, v23.16b
    rev32   v17.16b, v17.16b
    rev32   v18.16b, v18.16b
    AES5_PINNED_ALL
    ldr     q27, [x6], #16
    eor     v16.16b, v16.16b, v27.16b
    str     q16, [x20], #16
    cmp     x10, #1
    b.eq    .Lopens_lt_nt_done
    ldr     q27, [x6], #16
    eor     v17.16b, v17.16b, v27.16b
    str     q17, [x20], #16
    cmp     x10, #2
    b.eq    .Lopens_lt_nt_done
    ldr     q27, [x6], #16
    eor     v18.16b, v18.16b, v27.16b
    str     q18, [x20], #16
.Lopens_lt_nt_done:
    eor     v31.16b, v31.16b, v15.16b
    str     q31, [x21]
    b       .Lopens_epilog

.Lopens_last_tail_gh:
    LOAD_PARTIAL_S 30, x5, x11, x12, x13, x14, 15, x16
    rev64   v14.16b, v30.16b
    eor     v14.16b, v14.16b, v31.16b
    lsl     x12, x22, #3
    lsl     x13, x23, #3
    fmov    d20, x12
    mov     v20.d[1], x13
    zip1    v21.2d, v14.2d, v20.2d
    zip2    v22.2d, v14.2d, v20.2d
    ldp     q24, q25, [x24, #224]
    eor     v23.16b, v21.16b, v22.16b
    eor     v26.16b, v24.16b, v25.16b
    pmull   v16.1q, v21.1d, v24.1d
    pmull2  v21.1q, v21.2d, v24.2d
    pmull   v17.1q, v22.1d, v25.1d
    pmull2  v22.1q, v22.2d, v25.2d
    pmull   v18.1q, v23.1d, v26.1d
    pmull2  v23.1q, v23.2d, v26.2d
    eor     v16.16b, v16.16b, v21.16b
    eor     v17.16b, v17.16b, v22.16b
    eor     v18.16b, v18.16b, v23.16b
    GH_FINISH_EOR3_V12 v16, v17, v18, v8, v28, v29
    rev64   v31.16b, v16.16b

    mov     v23.16b, v10.16b
    mov     v24.16b, v11.16b
    mov     v25.16b, v12.16b
    mov     v26.16b, v13.16b
    LOAD_RK15 x19
    and     x7, x4, #~3
    cbz     x7, .Lopens_lt_t_rem
    AES_CTR_EOR3 x20, x6, x7, x9, w26, 10, x25, opens_aesf2
.Lopens_lt_t_rem:
    and     x10, x4, #3
    mov     v15.16b, v23.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9
    cbnz    x10, .Lopens_lt_5way_tail
    AES2_PINNED v15, v23
    b       .Lopens_lt_t_store
.Lopens_lt_5way_tail:
    ldp     q27, q28, [x25, #48]
    rev32   v23.16b, v23.16b
    add     v17.4s, v23.4s, v27.4s
    add     v18.4s, v23.4s, v28.4s
    add     v19.4s, v17.4s, v28.4s
    rev32   v16.16b, v23.16b
    rev32   v17.16b, v17.16b
    rev32   v18.16b, v18.16b
    rev32   v19.16b, v19.16b
    AES5_PINNED_ALL
    ldr     q27, [x6], #16
    eor     v16.16b, v16.16b, v27.16b
    str     q16, [x20], #16
    cmp     x10, #1
    b.eq    .Lopens_lt_t1
    ldr     q27, [x6], #16
    eor     v17.16b, v17.16b, v27.16b
    str     q17, [x20], #16
    cmp     x10, #2
    b.eq    .Lopens_lt_t2
    ldr     q27, [x6], #16
    eor     v18.16b, v18.16b, v27.16b
    str     q18, [x20], #16
    mov     v23.16b, v19.16b
    b       .Lopens_lt_t_store
.Lopens_lt_t1:
    mov     v23.16b, v17.16b
    b       .Lopens_lt_t_store
.Lopens_lt_t2:
    mov     v23.16b, v18.16b
.Lopens_lt_t_store:
    and     x11, x23, #15
    LOAD_PARTIAL_S 20, x6, x11, x12, x13, x14, 15, x16
    eor     v23.16b, v23.16b, v20.16b
    STORE_PARTIAL_S 23, x20, x11, x12, 13, 14
    eor     v31.16b, v31.16b, v15.16b
    str     q31, [x21]
    b       .Lopens_epilog

    /*
     * open on 16..128 full blocks: interleaved AES-CTR + GHASH, J0 together with the length block
     */
.Lopens_med_st16:
    mov     v14.16b, v10.16b             /* ctr_be = 2 */
    mov     v12.16b, v8.16b              /* {poly, 0} */
    ldr     q13, [x25, #0]               /* BE +1 */
    mov     v23.16b, v31.16b             /* acc_r */
    ldp     q0, q1, [x19, #0];   ldp q2, q3, [x19, #32];   ldp q4, q5, [x19, #64]
    ldp     q6, q7, [x19, #96];  ldp q8, q9, [x19, #128];  ldp q10, q11, [x19, #160]

    lsr     x7, x3, #4                   /* n16 in 1..8 */
    mov     x4, x6                       /*
                                          * gh_ptr = ct (hashed before it is overwritten in place)
                                          */
    STITCH16_BE_EOR3 x19, x24, x20, x6, x4, x7, w26, x25, opens_m
    and     x3, x3, #15                  /* rem_full in 0..15 */

    /* No blocks left after the loop: interleave the AES of J0 with the length block */
    and     x11, x23, #15
    orr     x10, x3, x11
    cbnz    x10, .Lopens_med_has_rem
    mov     v15.16b, v14.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9
    lsl     x12, x22, #3
    lsl     x13, x23, #3
    fmov    d20, x12
    mov     v20.d[1], x13
    eor     v20.16b, v20.16b, v23.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    AES1_AND_LEN_MUL_EOR3 x19
    str     q20, [x21]
    b       .Lopens_epilog

.Lopens_med_has_rem:
    mov     x5, x6                       /* save ct_rem start */
    cbz     x3, .Lopens_med_gh_fin
    mov     x11, #16
    sub     x11, x11, x3
    mov     x10, x3
    ldr     q20, [x4], #16
    rev64   v20.16b, v20.16b
    eor     v20.16b, v20.16b, v23.16b
    LOAD_HPOW1_S 21, 22, x24, x11, x12, x13
    pmull   v17.1q, v20.1d, v21.1d
    pmull2  v18.1q, v20.2d, v21.2d
    ext     v22.16b, v20.16b, v20.16b, #8
    ext     v23.16b, v21.16b, v21.16b, #8
    eor     v22.8b, v22.8b, v20.8b
    eor     v23.8b, v23.8b, v21.8b
    pmull   v19.1q, v22.1d, v23.1d
    add     x11, x11, #1
    subs    x10, x10, #1
    b.eq    .Lopens_med_gh_red
.Lopens_med_gh_loop:
    ldr     q20, [x4], #16
    rev64   v20.16b, v20.16b
    LOAD_HPOW1_S 21, 22, x24, x11, x12, x13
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
    subs    x10, x10, #1
    b.ne    .Lopens_med_gh_loop
.Lopens_med_gh_red:
    mov     v23.16b, v17.16b
    GH_FINISH_EOR3_V12 v23, v18, v19, v12, v28, v29

.Lopens_med_gh_fin:
    and     x11, x23, #15
    cbnz    x11, .Lopens_med_fin_tail
    lsl     x12, x22, #3
    lsl     x13, x23, #3
    fmov    d20, x12
    mov     v20.d[1], x13
    eor     v20.16b, v20.16b, v23.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_EOR3_V12 v20, v21, v12, v22, v24, v25, v26, v27
    rev64   v31.16b, v20.16b
    b       .Lopens_med_dec

.Lopens_med_fin_tail:
    LOAD_PARTIAL_S 30, x4, x11, x12, x13, x14, 15, x16
    rev64   v29.16b, v30.16b
    eor     v29.16b, v29.16b, v23.16b
    lsl     x12, x22, #3
    lsl     x13, x23, #3
    fmov    d20, x12
    mov     v20.d[1], x13
    zip1    v21.2d, v29.2d, v20.2d
    zip2    v22.2d, v29.2d, v20.2d
    ldp     q24, q25, [x24, #224]
    eor     v23.16b, v21.16b, v22.16b
    eor     v26.16b, v24.16b, v25.16b
    pmull   v16.1q, v21.1d, v24.1d
    pmull2  v21.1q, v21.2d, v24.2d
    pmull   v17.1q, v22.1d, v25.1d
    pmull2  v22.1q, v22.2d, v25.2d
    pmull   v18.1q, v23.1d, v26.1d
    pmull2  v23.1q, v23.2d, v26.2d
    eor     v16.16b, v16.16b, v21.16b
    eor     v17.16b, v17.16b, v22.16b
    eor     v18.16b, v18.16b, v23.16b
    GH_FINISH_EOR3_V12 v16, v17, v18, v12, v28, v29
    rev64   v31.16b, v16.16b

.Lopens_med_dec:
    mov     v23.16b, v14.16b             /* ctr_be */
    ldp     q12, q13, [x19, #192]
    ldr     q14, [x19, #224]
    ldp     q24, q25, [x25, #0]
    ldr     q26, [x25, #32]
    and     x7, x3, #~3
    cbz     x7, .Lopens_med_lt4
    AES_CTR_EOR3 x20, x5, x7, x9, w26, 10, x25, opens_mrem
.Lopens_med_lt4:
    and     x3, x3, #3
    mov     v15.16b, v23.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9
    and     x11, x23, #15
    cbnz    x3, .Lopens_med_5way
    cbnz    x11, .Lopens_med_2way
    AES1_PINNED v15
    eor     v31.16b, v31.16b, v15.16b
    str     q31, [x21]
    b       .Lopens_epilog
.Lopens_med_2way:
    AES2_PINNED v15, v23
    LOAD_PARTIAL_S 20, x5, x11, x12, x13, x14, 15, x16
    eor     v23.16b, v23.16b, v20.16b
    STORE_PARTIAL_S 23, x20, x11, x12, 13, 14
    eor     v31.16b, v31.16b, v15.16b
    str     q31, [x21]
    b       .Lopens_epilog
.Lopens_med_5way:
    ldp     q27, q28, [x25, #48]
    rev32   v23.16b, v23.16b
    add     v17.4s, v23.4s, v27.4s
    add     v18.4s, v23.4s, v28.4s
    add     v19.4s, v17.4s, v28.4s
    rev32   v16.16b, v23.16b
    rev32   v17.16b, v17.16b
    rev32   v18.16b, v18.16b
    rev32   v19.16b, v19.16b
    AES5_PINNED_ALL
    ldr     q27, [x5], #16
    eor     v16.16b, v16.16b, v27.16b
    str     q16, [x20], #16
    cmp     x3, #1
    b.eq    .Lopens_med_5k1
    ldr     q27, [x5], #16
    eor     v17.16b, v17.16b, v27.16b
    str     q17, [x20], #16
    cmp     x3, #2
    b.eq    .Lopens_med_5k2
    ldr     q27, [x5], #16
    eor     v18.16b, v18.16b, v27.16b
    str     q18, [x20], #16
    mov     v16.16b, v19.16b
    b       .Lopens_med_5t
.Lopens_med_5k1:
    mov     v16.16b, v17.16b
    b       .Lopens_med_5t
.Lopens_med_5k2:
    mov     v16.16b, v18.16b
.Lopens_med_5t:
    cbz     x11, .Lopens_med_5done
    LOAD_PARTIAL_S 20, x5, x11, x12, x13, x14, 15, x16
    eor     v16.16b, v16.16b, v20.16b
    STORE_PARTIAL_S 16, x20, x11, x12, 13, 14
.Lopens_med_5done:
    eor     v31.16b, v31.16b, v15.16b
    str     q31, [x21]
    b       .Lopens_epilog

.Lopens_zero_full:
    and     x11, x23, #15
    cbnz    x11, .Lopens_zf_tail

    lsl     x11, x22, #3
    fmov    d20, x11
    eor     v20.16b, v20.16b, v31.16b
    ldr     d21, [x24, #232]
    ldr     d22, [x24, #248]
    zip1    v21.2d, v21.2d, v22.2d
    GH_MUL1_EOR3_V12 v20, v21, v8, v22, v23, v24, v25, v26
    rev64   v31.16b, v20.16b
    mov     v15.16b, v10.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9
    LOAD_RK15 x19
    AES1_PINNED v15
    eor     v31.16b, v31.16b, v15.16b
    str     q31, [x21]
    b       .Lopens_epilog

.Lopens_zf_tail:
    LOAD_PARTIAL_S 30, x6, x11, x12, x13, x14, 15, x16
    rev64   v14.16b, v30.16b
    eor     v14.16b, v14.16b, v31.16b
    lsl     x12, x22, #3
    lsl     x13, x23, #3
    fmov    d20, x12
    mov     v20.d[1], x13
    zip1    v21.2d, v14.2d, v20.2d
    zip2    v22.2d, v14.2d, v20.2d
    ldp     q24, q25, [x24, #224]
    eor     v23.16b, v21.16b, v22.16b
    eor     v26.16b, v24.16b, v25.16b
    pmull   v16.1q, v21.1d, v24.1d
    pmull2  v21.1q, v21.2d, v24.2d
    pmull   v17.1q, v22.1d, v25.1d
    pmull2  v22.1q, v22.2d, v25.2d
    pmull   v18.1q, v23.1d, v26.1d
    pmull2  v23.1q, v23.2d, v26.2d
    eor     v16.16b, v16.16b, v21.16b
    eor     v17.16b, v17.16b, v22.16b
    eor     v18.16b, v18.16b, v23.16b
    GH_FINISH_EOR3_V12 v16, v17, v18, v8, v28, v29
    rev64   v31.16b, v16.16b

    mov     v15.16b, v10.16b
    mov     w9, #0x01000000
    mov     v15.s[3], w9
    mov     v23.16b, v10.16b
    LOAD_RK15 x19
    AES2_PINNED v15, v23
    eor     v23.16b, v23.16b, v30.16b
    STORE_PARTIAL_S 23, x20, x11, x12, 13, 14
    eor     v31.16b, v31.16b, v15.16b
    str     q31, [x21]

.Lopens_epilog:
    ldp     x25, x26, [sp, #112]
    ldp     x23, x24, [sp, #96]
    ldp     x21, x22, [sp, #80]
    ldp     x19, x20, [sp, #64]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8, d9, [sp], #128
    ret
TURKEY_ASM_END turkey_aes256gcm_open_arm64_sha3

TURKEY_ASM_NOTES
