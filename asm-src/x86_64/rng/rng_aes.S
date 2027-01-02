/*
 * rng_aes.S - AES-256-CTR fast-key-erasure block generators for CPUs without AVX-512
 * (MIT OR Apache-2.0).
 *
 *   turkey_rng_gen_aesni   : AES-NI + AVX,  8 blocks per batch in xmm registers
 *   turkey_rng_gen_vaes256 : VAES + AVX2,  16 blocks per batch in ymm registers
 *
 * void turkey_rng_gen_*(const uint8_t key[32], uint8_t next_key[32], uint8_t *out, size_t nblocks)
 *
 * Blocks 0 and 1 become next_key. Their rounds are interleaved with the key expansion, which is
 * limited by latency and leaves the AES units free. The batches start at counter 2, so a full
 * buffer refill has no partial batch.
 *
 * Register map (v = xmm or ymm):
 *   ARG1..ARG4 : pointers to key, next_key and out, and the remaining blocks
 *   v0..v7     : AES states of one batch
 *   v8         : current counter, one copy per 128-bit lane
 *   v9         : current round key
 *   v10        : counter step
 *   xmm0..5    : key expansion and next_key blocks
 *
 * Stack:
 *   +0..+239   : rk[0..14], wiped before return
 *   +240..+399 : Win64 only, the caller's xmm6..xmm15, wiped after they are restored
 */

#include "x86_asm_abi.inc"

#if ABI_WIN64
#define RNG_FRAME (240 + 160 + 8)
#else
#define RNG_FRAME (240 + 8)
#endif

RODATA_SECTION
/*
 * Block counters 0..16 as 128-bit little-endian values. Entry 8 or 16 is also the counter step,
 * because it equals the blocks per batch.
 */
.p2align 5
.L_rng_ctr:
    .quad 0,0, 1,0, 2,0, 3,0, 4,0, 5,0, 6,0, 7,0, 8,0
    .quad 9,0, 10,0, 11,0, 12,0, 13,0, 14,0, 15,0, 16,0

/*
 * One key schedule step: rk[r] from dst = rk[r-2] and src = rk[r-1]. Even r uses the round constant
 * and shuffle 0xff, odd r uses 0 and 0xaa. Then one round (op) of the next_key blocks xmm2, xmm3.
 */
.macro KEY_STEP r, dst, src, rcon, shuf, op
    vaeskeygenassist $\rcon, %xmm\src, %xmm4
    vpshufd    $\shuf, %xmm4, %xmm4
    vpslldq    $4, %xmm\dst, %xmm5
    vpxor      %xmm5, %xmm\dst, %xmm\dst
    vpslldq    $4, %xmm5, %xmm5
    vpxor      %xmm5, %xmm\dst, %xmm\dst
    vpslldq    $4, %xmm5, %xmm5
    vpxor      %xmm5, %xmm\dst, %xmm\dst
    vpxor      %xmm4, %xmm\dst, %xmm\dst
    vmovdqa    %xmm\dst, (16 * \r)(%rsp)
    \op        %xmm\dst, %xmm2, %xmm2
    \op        %xmm\dst, %xmm3, %xmm3
.endm

/* Expand key into rk[0..14] on the stack and store blocks 0 and 1 in next_key. */
.macro EXPAND_AND_NEXT_KEY key, next_key
    vmovdqu    (\key), %xmm0
    vmovdqu    16(\key), %xmm1
    vmovdqa    %xmm0, (%rsp)
    vmovdqa    %xmm1, 16(%rsp)
    vpxor      .L_rng_ctr+16(%rip), %xmm0, %xmm3
    vaesenc    %xmm1, %xmm0, %xmm2
    vaesenc    %xmm1, %xmm3, %xmm3
    KEY_STEP   2, 0, 1, 0x01, 0xff, vaesenc
    KEY_STEP   3, 1, 0, 0x00, 0xaa, vaesenc
    KEY_STEP   4, 0, 1, 0x02, 0xff, vaesenc
    KEY_STEP   5, 1, 0, 0x00, 0xaa, vaesenc
    KEY_STEP   6, 0, 1, 0x04, 0xff, vaesenc
    KEY_STEP   7, 1, 0, 0x00, 0xaa, vaesenc
    KEY_STEP   8, 0, 1, 0x08, 0xff, vaesenc
    KEY_STEP   9, 1, 0, 0x00, 0xaa, vaesenc
    KEY_STEP   10, 0, 1, 0x10, 0xff, vaesenc
    KEY_STEP   11, 1, 0, 0x00, 0xaa, vaesenc
    KEY_STEP   12, 0, 1, 0x20, 0xff, vaesenc
    KEY_STEP   13, 1, 0, 0x00, 0xaa, vaesenc
    KEY_STEP   14, 0, 1, 0x40, 0xff, vaesenclast
    vmovdqu    %xmm2, (\next_key)
    vmovdqu    %xmm3, 16(\next_key)
.endm

.macro ROUND_8 v, load, r, op
    \load      (16 * \r)(%rsp), %\v\()9
    \op        %\v\()9, %\v\()0, %\v\()0
    \op        %\v\()9, %\v\()1, %\v\()1
    \op        %\v\()9, %\v\()2, %\v\()2
    \op        %\v\()9, %\v\()3, %\v\()3
    \op        %\v\()9, %\v\()4, %\v\()4
    \op        %\v\()9, %\v\()5, %\v\()5
    \op        %\v\()9, %\v\()6, %\v\()6
    \op        %\v\()9, %\v\()7, %\v\()7
.endm

.macro CTR_XOR_RK0 v, i, width
    vpaddq     .L_rng_ctr+(\i * \width)(%rip), %\v\()8, %\v\()\i
    vpxor      %\v\()9, %\v\()\i, %\v\()\i
.endm

/* Encrypt the next batch of counters into v0..v7 and advance v8. */
.macro ENCRYPT_BATCH v, load, width
    \load      (%rsp), %\v\()9
    CTR_XOR_RK0 \v, 0, \width
    CTR_XOR_RK0 \v, 1, \width
    CTR_XOR_RK0 \v, 2, \width
    CTR_XOR_RK0 \v, 3, \width
    CTR_XOR_RK0 \v, 4, \width
    CTR_XOR_RK0 \v, 5, \width
    CTR_XOR_RK0 \v, 6, \width
    CTR_XOR_RK0 \v, 7, \width
    vpaddq     %\v\()10, %\v\()8, %\v\()8
    ROUND_8    \v, \load, 1, vaesenc
    ROUND_8    \v, \load, 2, vaesenc
    ROUND_8    \v, \load, 3, vaesenc
    ROUND_8    \v, \load, 4, vaesenc
    ROUND_8    \v, \load, 5, vaesenc
    ROUND_8    \v, \load, 6, vaesenc
    ROUND_8    \v, \load, 7, vaesenc
    ROUND_8    \v, \load, 8, vaesenc
    ROUND_8    \v, \load, 9, vaesenc
    ROUND_8    \v, \load, 10, vaesenc
    ROUND_8    \v, \load, 11, vaesenc
    ROUND_8    \v, \load, 12, vaesenc
    ROUND_8    \v, \load, 13, vaesenc
    ROUND_8    \v, \load, 14, vaesenclast
.endm

/*
 * v: xmm or ymm. load: instruction that puts a 16-byte round key in every lane.
 * width: register bytes. lanes: blocks per register, so one batch is 8 * lanes blocks.
 */
.macro DEFINE_RNG_GEN fn_name, pfx, v, load, width, lanes
FUNC_BEGIN(\fn_name)
    subq       $RNG_FRAME, %rsp
    SAVE_XMMS_WIN64 240
    EXPAND_AND_NEXT_KEY ARG1, ARG2

    \load      .L_rng_ctr+32(%rip), %\v\()8
    \load      .L_rng_ctr+(8 * \width)(%rip), %\v\()10
    subq       $(8 * \lanes), ARG4
    jb         \pfx\()_tail
.p2align 5
\pfx\()_loop:
    ENCRYPT_BATCH \v, \load, \width
    vmovdqu    %\v\()0, (ARG3)
    vmovdqu    %\v\()1, (1 * \width)(ARG3)
    vmovdqu    %\v\()2, (2 * \width)(ARG3)
    vmovdqu    %\v\()3, (3 * \width)(ARG3)
    vmovdqu    %\v\()4, (4 * \width)(ARG3)
    vmovdqu    %\v\()5, (5 * \width)(ARG3)
    vmovdqu    %\v\()6, (6 * \width)(ARG3)
    vmovdqu    %\v\()7, (7 * \width)(ARG3)
    addq       $(8 * \width), ARG3
    subq       $(8 * \lanes), ARG4
    jae        \pfx\()_loop

\pfx\()_tail:
    addq       $(8 * \lanes), ARG4
    jz         \pfx\()_done
    ENCRYPT_BATCH \v, \load, \width
    testq      $(4 * \lanes), ARG4
    jz         \pfx\()_tail_2
    vmovdqu    %\v\()0, (ARG3)
    vmovdqu    %\v\()1, (1 * \width)(ARG3)
    vmovdqu    %\v\()2, (2 * \width)(ARG3)
    vmovdqu    %\v\()3, (3 * \width)(ARG3)
    vmovdqa    %\v\()4, %\v\()0
    vmovdqa    %\v\()5, %\v\()1
    vmovdqa    %\v\()6, %\v\()2
    vmovdqa    %\v\()7, %\v\()3
    addq       $(4 * \width), ARG3
\pfx\()_tail_2:
    testq      $(2 * \lanes), ARG4
    jz         \pfx\()_tail_1
    vmovdqu    %\v\()0, (ARG3)
    vmovdqu    %\v\()1, (1 * \width)(ARG3)
    vmovdqa    %\v\()2, %\v\()0
    vmovdqa    %\v\()3, %\v\()1
    addq       $(2 * \width), ARG3
\pfx\()_tail_1:
    testq      $\lanes, ARG4
    jz         \pfx\()_tail_half
    vmovdqu    %\v\()0, (ARG3)
    vmovdqa    %\v\()1, %\v\()0
    addq       $\width, ARG3
\pfx\()_tail_half:
.if \lanes == 2
    testq      $(1), ARG4
    jz         \pfx\()_done
    vmovdqu    %xmm0, (ARG3)
.endif

\pfx\()_done:
.if \lanes == 2
    vzeroupper
.endif
    vpxor      %xmm0, %xmm0, %xmm0
    .irp off,0,16,32,48,64,80,96,112,128,144,160,176,192,208,224
    vmovdqa    %xmm0, \off(%rsp)
    .endr
    vpxor      %xmm1, %xmm1, %xmm1
    vpxor      %xmm2, %xmm2, %xmm2
    vpxor      %xmm3, %xmm3, %xmm3
    vpxor      %xmm4, %xmm4, %xmm4
    vpxor      %xmm5, %xmm5, %xmm5
#if ABI_WIN64
    RESTORE_XMMS_WIN64 240
    .irp off,240,256,272,288,304,320,336,352,368,384
    vmovdqa    %xmm0, \off(%rsp)
    .endr
#else
    vpxor      %xmm6, %xmm6, %xmm6
    vpxor      %xmm7, %xmm7, %xmm7
    vpxor      %xmm9, %xmm9, %xmm9
#endif
    addq       $RNG_FRAME, %rsp
    ret
FUNC_END(\fn_name)
.endm

DEFINE_RNG_GEN turkey_rng_gen_aesni, .L_rng_a, xmm, vmovdqa, 16, 1
DEFINE_RNG_GEN turkey_rng_gen_vaes256, .L_rng_v, ymm, vbroadcasti128, 32, 2

NOTE_GNU_STACK
