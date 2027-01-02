/*
 * rng_vaes.S - AES-256-CTR fast-key-erasure block generator with VAES and AVX-512, 32 blocks per
 * batch (MIT OR Apache-2.0).
 *
 * Same scheme as rng_aes.S: blocks 0 and 1 become next_key and are encrypted during the key
 * expansion, and the batches start at counter 2. A tail of up to 16 blocks uses half a batch.
 *
 * Register map:
 *   ARG1..ARG4 : pointers to key, next_key and out, and the remaining blocks
 *   zmm0..7    : AES states of one batch, 4 blocks each
 *   zmm8       : counter of the first block of the batch, one copy per 128-bit lane
 *   zmm16..30  : rk[0..14], one copy per 128-bit lane
 *   zmm31      : counter step
 *   xmm0..5    : key expansion and next_key blocks
 *
 * No secret is written to the stack. On Win64 it holds the caller's xmm6..xmm15.
 */

#include "x86_asm_abi.inc"

RODATA_SECTION
/* Block counters 0..31 as 128-bit little-endian values. */
.p2align 6
.L_rngz_ctr:
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    .quad \i, 0
    .endr
.L_rngz_step:
    .quad 32,0

/*
 * One key schedule step: the next round key from dst (two keys back) and src (one key back), copied
 * to all lanes of zmm rk. Even keys use the round constant and shuffle 0xff, odd keys use 0 and
 * 0xaa. Then one round (op) of the next_key blocks xmm2, xmm3.
 */
.macro KEY_STEP rk, dst, src, rcon, shuf, op
    vaeskeygenassist $\rcon, %xmm\src, %xmm4
    vpshufd    $\shuf, %xmm4, %xmm4
    vpslldq    $4, %xmm\dst, %xmm5
    vpxor      %xmm5, %xmm\dst, %xmm\dst
    vpslldq    $4, %xmm5, %xmm5
    vpxor      %xmm5, %xmm\dst, %xmm\dst
    vpslldq    $4, %xmm5, %xmm5
    vpxor      %xmm5, %xmm\dst, %xmm\dst
    vpxor      %xmm4, %xmm\dst, %xmm\dst
    vshufi32x4 $0, %zmm\dst, %zmm\dst, %zmm\rk
    \op        %xmm\dst, %xmm2, %xmm2
    \op        %xmm\dst, %xmm3, %xmm3
.endm

.macro ROUND rk, op, regs:vararg
    .irp i,\regs
    \op        %zmm\rk, %zmm\i, %zmm\i
    .endr
.endm

/* Encrypt the 4 blocks in each of the states listed in regs, from counter zmm8 on. */
.macro ENCRYPT_BATCH regs:vararg
    .irp i,\regs
    vpaddq     .L_rngz_ctr+(64 * \i)(%rip), %zmm8, %zmm\i
    vpxorq     %zmm16, %zmm\i, %zmm\i
    .endr
    ROUND      17, vaesenc, \regs
    ROUND      18, vaesenc, \regs
    ROUND      19, vaesenc, \regs
    ROUND      20, vaesenc, \regs
    ROUND      21, vaesenc, \regs
    ROUND      22, vaesenc, \regs
    ROUND      23, vaesenc, \regs
    ROUND      24, vaesenc, \regs
    ROUND      25, vaesenc, \regs
    ROUND      26, vaesenc, \regs
    ROUND      27, vaesenc, \regs
    ROUND      28, vaesenc, \regs
    ROUND      29, vaesenc, \regs
    ROUND      30, vaesenclast, \regs
.endm

/*
 * void turkey_rng_gen_vaes(const uint8_t key[32], uint8_t next_key[32], uint8_t *out,
 *                          size_t nblocks)
 */
FUNC_BEGIN(turkey_rng_gen_vaes)
#if ABI_WIN64
    subq       $168, %rsp
    SAVE_XMMS_WIN64 0
#endif
    vmovdqu    (ARG1), %xmm0
    vmovdqu    16(ARG1), %xmm1
    vshufi32x4 $0, %zmm0, %zmm0, %zmm16
    vshufi32x4 $0, %zmm1, %zmm1, %zmm17
    vpxor      .L_rngz_ctr+16(%rip), %xmm0, %xmm3
    vaesenc    %xmm1, %xmm0, %xmm2
    vaesenc    %xmm1, %xmm3, %xmm3
    KEY_STEP   18, 0, 1, 0x01, 0xff, vaesenc
    KEY_STEP   19, 1, 0, 0x00, 0xaa, vaesenc
    KEY_STEP   20, 0, 1, 0x02, 0xff, vaesenc
    KEY_STEP   21, 1, 0, 0x00, 0xaa, vaesenc
    KEY_STEP   22, 0, 1, 0x04, 0xff, vaesenc
    KEY_STEP   23, 1, 0, 0x00, 0xaa, vaesenc
    KEY_STEP   24, 0, 1, 0x08, 0xff, vaesenc
    KEY_STEP   25, 1, 0, 0x00, 0xaa, vaesenc
    KEY_STEP   26, 0, 1, 0x10, 0xff, vaesenc
    KEY_STEP   27, 1, 0, 0x00, 0xaa, vaesenc
    KEY_STEP   28, 0, 1, 0x20, 0xff, vaesenc
    KEY_STEP   29, 1, 0, 0x00, 0xaa, vaesenc
    KEY_STEP   30, 0, 1, 0x40, 0xff, vaesenclast
    vmovdqu    %xmm2, (ARG2)
    vmovdqu    %xmm3, 16(ARG2)

    vbroadcasti32x4 .L_rngz_ctr+32(%rip), %zmm8
    vbroadcasti32x4 .L_rngz_step(%rip), %zmm31
    subq       $32, ARG4
    jb         .L_rngz_tail
.p2align 5
.L_rngz_loop:
    ENCRYPT_BATCH 0, 1, 2, 3, 4, 5, 6, 7
    vpaddq     %zmm31, %zmm8, %zmm8
    .irp i,0,1,2,3,4,5,6,7
    vmovdqu64  %zmm\i, (64 * \i)(ARG3)
    .endr
    addq       $512, ARG3
    subq       $32, ARG4
    jae        .L_rngz_loop

.L_rngz_tail:
    addq       $32, ARG4
    jz         .L_rngz_done
    cmpq       $16, ARG4
    jbe        .L_rngz_half
    ENCRYPT_BATCH 0, 1, 2, 3, 4, 5, 6, 7
    vmovdqu64  %zmm0, (ARG3)
    vmovdqu64  %zmm1, 64(ARG3)
    vmovdqu64  %zmm2, 128(ARG3)
    vmovdqu64  %zmm3, 192(ARG3)
    vmovdqa64  %zmm4, %zmm0
    vmovdqa64  %zmm5, %zmm1
    vmovdqa64  %zmm6, %zmm2
    vmovdqa64  %zmm7, %zmm3
    addq       $256, ARG3
    subq       $16, ARG4
    jmp        .L_rngz_tail_store
.L_rngz_half:
    ENCRYPT_BATCH 0, 1, 2, 3
/* 1 to 16 blocks are left, in zmm0..zmm3. */
.L_rngz_tail_store:
    cmpq       $16, ARG4
    jb         .L_rngz_tail_8
    vmovdqu64  %zmm0, (ARG3)
    vmovdqu64  %zmm1, 64(ARG3)
    vmovdqu64  %zmm2, 128(ARG3)
    vmovdqu64  %zmm3, 192(ARG3)
    jmp        .L_rngz_done
.L_rngz_tail_8:
    testq      $8, ARG4
    jz         .L_rngz_tail_4
    vmovdqu64  %zmm0, (ARG3)
    vmovdqu64  %zmm1, 64(ARG3)
    vmovdqa64  %zmm2, %zmm0
    vmovdqa64  %zmm3, %zmm1
    addq       $128, ARG3
.L_rngz_tail_4:
    testq      $4, ARG4
    jz         .L_rngz_tail_2
    vmovdqu64  %zmm0, (ARG3)
    vmovdqa64  %zmm1, %zmm0
    addq       $64, ARG3
.L_rngz_tail_2:
    testq      $2, ARG4
    jz         .L_rngz_tail_1
    vmovdqu    %ymm0, (ARG3)
    vextracti32x4 $2, %zmm0, %xmm0
    addq       $32, ARG3
.L_rngz_tail_1:
    testq      $1, ARG4
    jz         .L_rngz_done
    vmovdqu    %xmm0, (ARG3)

.L_rngz_done:
    /* Clears zmm0..zmm15. The round keys need their own clears. */
    vzeroall
    .irp rk,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30
    vpxord     %xmm\rk, %xmm\rk, %xmm\rk
    .endr
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    .irp off,0,16,32,48,64,80,96,112,128,144
    vmovdqa    %xmm0, \off(%rsp)
    .endr
    addq       $168, %rsp
#endif
    ret
FUNC_END(turkey_rng_gen_vaes)

NOTE_GNU_STACK
