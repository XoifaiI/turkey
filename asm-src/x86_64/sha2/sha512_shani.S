/*
 * sha512_shani.S - x86-64 SHA-512 compression using the SHA512NI ISA extension
 * (vsha512rnds2 / vsha512msg1 / vsha512msg2 + AVX2) (MIT OR Apache-2.0).
 *
 *   void turkey_sha512_compress_shani(
 *       uint64_t h[8], const uint8_t *blocks, size_t nblocks
 *   );
 *
 * Register map:
 *   ARG1 (%rcx/%rdi) : uint64_t h[8] state pointer
 *   ARG2 (%rdx/%rsi) : input block pointer (128B per block)
 *   ARG3 (%r8/%rdx)  : public block count
 *   %rax             : turkey_sha512_k[80] table pointer
 *   %ymm0            : W_t + K_t (4 qwords; low 2 for rounds 0..1, high 2 for rounds 2..3)
 *   %ymm1, %ymm2     : working state ABEF ([F,E,B,A]) and CDGH ([H,G,D,C])
 *   %ymm3..%ymm6     : sliding 16-word message schedule W[4i..4i+3]
 *   %ymm7            : scratch (W[t-7..t-4] align + state load/store permute)
 *   %ymm8            : 64-bit byte-swap shuffle mask
 *   %ymm9, %ymm10    : saved block-entry ABEF / CDGH (xmm6..xmm10 saved & wiped on Win64)
 */

#include "x86_asm_abi.inc"

RODATA_SECTION
.p2align 4
.Lsha512_bswap:
    .byte 7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8

.macro SHA512_R4_INIT idx, m0
    vmovdqu         (32 * \idx)(ARG2), \m0
    vpshufb         %ymm8, \m0, \m0
    vpaddq          (32 * \idx)(%rax), \m0, %ymm0
    vsha512rnds2    %xmm0, %ymm1, %ymm2
    vextracti128    $(1), %ymm0, %xmm0
    vsha512rnds2    %xmm0, %ymm2, %ymm1
.endm

.macro SHA512_R4_SCHED idx, m0, m1x, m2, m3
    vsha512msg1     \m1x, \m0
    vperm2i128      $(0x21), \m3, \m2, %ymm7
    vpalignr        $(8), \m2, %ymm7, %ymm7
    vpaddq          %ymm7, \m0, \m0
    vsha512msg2     \m3, \m0
    vpaddq          (32 * \idx)(%rax), \m0, %ymm0
    vsha512rnds2    %xmm0, %ymm1, %ymm2
    vextracti128    $(1), %ymm0, %xmm0
    vsha512rnds2    %xmm0, %ymm2, %ymm1
.endm

FUNC_BEGIN(turkey_sha512_compress_shani)
    testq           ARG3, ARG3
    jz              .Lsha512_shani_ret
#if ABI_WIN64
    subq            $(80), %rsp
    vmovdqu         %xmm6,   0(%rsp)
    vmovdqu         %xmm7,  16(%rsp)
    vmovdqu         %xmm8,  32(%rsp)
    vmovdqu         %xmm9,  48(%rsp)
    vmovdqu         %xmm10, 64(%rsp)
#endif
    vbroadcasti128  .Lsha512_bswap(%rip), %ymm8
    leaq            SYM(turkey_sha512_k)(%rip), %rax

    /* Load H[0..7] -> ymm1 = ABEF ([H5,H4,H1,H0]), ymm2 = CDGH ([H7,H6,H3,H2]). */
    vmovdqu         0(ARG1), %ymm1
    vmovdqu         32(ARG1), %ymm2
    vperm2i128      $(0x20), %ymm1, %ymm2, %ymm7
    vperm2i128      $(0x31), %ymm1, %ymm2, %ymm2
    vpermq          $(0xb1), %ymm7, %ymm1
    vpermq          $(0xb1), %ymm2, %ymm2

.p2align 5
.Lsha512_shani_block:
    vmovdqa         %ymm1, %ymm9
    vmovdqa         %ymm2, %ymm10

    SHA512_R4_INIT   0, %ymm3
    SHA512_R4_INIT   1, %ymm4
    SHA512_R4_INIT   2, %ymm5
    SHA512_R4_INIT   3, %ymm6

    SHA512_R4_SCHED  4, %ymm3, %xmm4, %ymm5, %ymm6
    SHA512_R4_SCHED  5, %ymm4, %xmm5, %ymm6, %ymm3
    SHA512_R4_SCHED  6, %ymm5, %xmm6, %ymm3, %ymm4
    SHA512_R4_SCHED  7, %ymm6, %xmm3, %ymm4, %ymm5
    SHA512_R4_SCHED  8, %ymm3, %xmm4, %ymm5, %ymm6
    SHA512_R4_SCHED  9, %ymm4, %xmm5, %ymm6, %ymm3
    SHA512_R4_SCHED 10, %ymm5, %xmm6, %ymm3, %ymm4
    SHA512_R4_SCHED 11, %ymm6, %xmm3, %ymm4, %ymm5
    SHA512_R4_SCHED 12, %ymm3, %xmm4, %ymm5, %ymm6
    SHA512_R4_SCHED 13, %ymm4, %xmm5, %ymm6, %ymm3
    SHA512_R4_SCHED 14, %ymm5, %xmm6, %ymm3, %ymm4
    SHA512_R4_SCHED 15, %ymm6, %xmm3, %ymm4, %ymm5
    SHA512_R4_SCHED 16, %ymm3, %xmm4, %ymm5, %ymm6
    SHA512_R4_SCHED 17, %ymm4, %xmm5, %ymm6, %ymm3
    SHA512_R4_SCHED 18, %ymm5, %xmm6, %ymm3, %ymm4
    SHA512_R4_SCHED 19, %ymm6, %xmm3, %ymm4, %ymm5

    vpaddq          %ymm9, %ymm1, %ymm1
    vpaddq          %ymm10, %ymm2, %ymm2
    addq            $(128), ARG2
    decq            ARG3
    jnz             .Lsha512_shani_block

    /* Store ABEF / CDGH back as H[0..7]. */
    vpermq          $(0xb1), %ymm1, %ymm1
    vpermq          $(0xb1), %ymm2, %ymm2
    vperm2i128      $(0x31), %ymm2, %ymm1, %ymm7
    vperm2i128      $(0x20), %ymm2, %ymm1, %ymm1
    vmovdqu         %ymm7, 0(ARG1)
    vmovdqu         %ymm1, 32(ARG1)
    vzeroupper
#if ABI_WIN64
    vmovdqu         0(%rsp),  %xmm6
    vmovdqu         16(%rsp), %xmm7
    vmovdqu         32(%rsp), %xmm8
    vmovdqu         48(%rsp), %xmm9
    vmovdqu         64(%rsp), %xmm10
    vpxor           %xmm0, %xmm0, %xmm0
    vmovdqu         %xmm0,  0(%rsp)
    vmovdqu         %xmm0, 16(%rsp)
    vmovdqu         %xmm0, 32(%rsp)
    vmovdqu         %xmm0, 48(%rsp)
    vmovdqu         %xmm0, 64(%rsp)
    addq            $(80), %rsp
#endif
.Lsha512_shani_ret:
    ret
FUNC_END(turkey_sha512_compress_shani)

NOTE_GNU_STACK
