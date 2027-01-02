/*
 * aes256gcm_vaes256.S - AES-256-GCM with 256-bit VAES, VPCLMULQDQ and AVX2, for CPUs without
 * AVX-512 (MIT OR Apache-2.0).
 *
 *   - 8 YMM hold 16 blocks, enough to fill two AES units with a 4-cycle latency.
 *   - The counter is kept big-endian and advanced by a byte add on byte 15; when that byte
 *     would carry, a slow path does the full 32-bit increment.
 *   - GHASH: Karatsuba with one reduction per 32 blocks from 1536 B (64 blocks when streaming);
 *     schoolbook over 16 blocks from 257 B, which needs no table on the stack.
 *   - Up to 256 B, seal and open encrypt J0 in parallel with the payload.
 *
 * Key handle layout (aes256gcm_key_impl_t, 512 bytes):
 *   +0..+224   : rk[0..14] (15 x 16 B)
 *   +256..+496 : ghash.h_pow[0..15] = H^16..H^1 (reflected, scaled by x)
 *
 * Register map (8-YMM loop):
 *   %rdi       : const aes256gcm_key_impl_t *k
 *   %rsi       : output pointer (ct for enc/seal, pt for dec/open)
 *   %rdx       : input pointer  (pt for enc/seal, ct for dec/open)
 *   %rcx       : remaining block count
 *   %r8        : ctr_be (ctr_ghash) or tag/exp_tag (seal/open)
 *   %r9        : acc (ctr_ghash) or aad (seal/open)
 *   %r10d      : host-endian 32-bit block counter (public wrap check)
 *   %ymm0..7   : 8 AES-CTR states (16 blocks)
 *   %ymm8..10  : GHASH accumulators (glo, ghi, gmid)
 *   %ymm11     : current big-endian 2-block counter [ctr, ctr+1]
 *   %ymm12     : GHASH input (gx)
 *   %ymm13     : broadcast round key / h_pow
 *   %ymm14     : temp
 *   %ymm15     : acc_ref in xmm15 (upper 128 zeroed by VEX write)
 */

#include "x86_asm_abi.inc"

RODATA_SECTION
.p2align 5
.L_bswap:
    .byte 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
    .byte 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
.p2align 5
.L_ctr_bswap:
    .byte 0,1,2,3,4,5,6,7,8,9,10,11,15,14,13,12
    .byte 0,1,2,3,4,5,6,7,8,9,10,11,15,14,13,12
.p2align 5
.L_poly:
    .quad 1, 0xC200000000000000
    .quad 1, 0xC200000000000000
.p2align 5
.L_add01:
    .long 0,0,0,0, 0,0,0,1
.p2align 5
.L_keep_mask:
    .byte 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
.p2align 5
.L_inc2:  .long 0,0,0,2,  0,0,0,2
.p2align 5
.L_inc4:  .long 0,0,0,4,  0,0,0,4
.p2align 5
.L_inc6:  .long 0,0,0,6,  0,0,0,6
.p2align 5
.L_inc8:  .long 0,0,0,8,  0,0,0,8
.p2align 5
.L_inc10: .long 0,0,0,10, 0,0,0,10
.p2align 5
.L_inc12: .long 0,0,0,12, 0,0,0,12
.p2align 5
.L_inc14: .long 0,0,0,14, 0,0,0,14
.p2align 5
.L_inc16: .long 0,0,0,16, 0,0,0,16
.p2align 5
.L_be2:   .long 0,0,0,0x02000000, 0,0,0,0x02000000
.p2align 5
.L_be4:   .long 0,0,0,0x04000000, 0,0,0,0x04000000
.p2align 5
.L_be6:   .long 0,0,0,0x06000000, 0,0,0,0x06000000
.p2align 5
.L_be8:   .long 0,0,0,0x08000000, 0,0,0,0x08000000
.p2align 5
.L_be10:  .long 0,0,0,0x0A000000, 0,0,0,0x0A000000
.p2align 5
.L_be12:  .long 0,0,0,0x0C000000, 0,0,0,0x0C000000
.p2align 5
.L_be14:  .long 0,0,0,0x0E000000, 0,0,0,0x0E000000
.p2align 5
.L_be16:  .long 0,0,0,0x10000000, 0,0,0,0x10000000
.p2align 5
.L_be01:  .long 0,0,0,0x01000000, 0,0,0,0x02000000
.p2align 4
.L_inc1:  .long 0,0,0,1
.p2align 4
.L_be1:   .long 0,0,0,0x01000000

/* Shared 128/256-bit VEX helper macros */

.macro REDUCE_128 hi, lo, dst, t1, t2
    vpclmulqdq $0x10, .L_poly(%rip), %xmm\lo, %xmm\t1
    vpshufd    $0x4e, %xmm\lo, %xmm\t2
    vpxor      %xmm\t1, %xmm\t2, %xmm\t2
    vpclmulqdq $0x10, .L_poly(%rip), %xmm\t2, %xmm\t1
    vpshufd    $0x4e, %xmm\t2, %xmm\t2
    vpxor      %xmm\t1, %xmm\t2, %xmm\t2
    vpxor      %xmm\hi, %xmm\t2, %xmm\dst
.endm

.macro HXOR_YMM y, t
    vextracti128 $1, %ymm\y, %xmm\t
    vpxor        %xmm\t, %xmm\y, %xmm\y
.endm

.macro GMUL_128 a, b, dst, t0, t1, t2
    vpclmulqdq $0x00, %xmm\b, %xmm\a, %xmm\t0
    vpclmulqdq $0x11, %xmm\b, %xmm\a, %xmm\t1
    vpclmulqdq $0x01, %xmm\b, %xmm\a, %xmm\t2
    vpclmulqdq $0x10, %xmm\b, %xmm\a, %xmm\dst
    vpxor      %xmm\t2, %xmm\dst, %xmm\dst
    vpslldq    $8, %xmm\dst, %xmm\t2
    vpxor      %xmm\t2, %xmm\t0, %xmm\t0
    vpsrldq    $8, %xmm\dst, %xmm\t2
    vpxor      %xmm\t2, %xmm\t1, %xmm\t1
    REDUCE_128 \t1, \t0, \dst, \t2, \t0
.endm

/* 2x128 GF(2^128) multiply in YMM: a = a * b (preserves b; clobbers t0..t3). */
.macro GMUL_YMM2 a, b, t0, t1, t2, t3
    vpclmulqdq $0x00, %ymm\b, %ymm\a, %ymm\t0
    vpclmulqdq $0x11, %ymm\b, %ymm\a, %ymm\t1
    vpclmulqdq $0x01, %ymm\b, %ymm\a, %ymm\t2
    vpclmulqdq $0x10, %ymm\b, %ymm\a, %ymm\a
    vpxor      %ymm\t2, %ymm\a, %ymm\a
    vpslldq    $8, %ymm\a, %ymm\t2
    vpsrldq    $8, %ymm\a, %ymm\t3
    vpxor      %ymm\t2, %ymm\t0, %ymm\t0
    vpxor      %ymm\t3, %ymm\t1, %ymm\t1
    vmovdqa    .L_poly(%rip), %ymm\t3
    vpclmulqdq $0x10, %ymm\t3, %ymm\t0, %ymm\t2
    vpshufd    $0x4e, %ymm\t0, %ymm\t0
    vpxor      %ymm\t2, %ymm\t0, %ymm\t0
    vpclmulqdq $0x10, %ymm\t3, %ymm\t0, %ymm\t2
    vpshufd    $0x4e, %ymm\t0, %ymm\t0
    vpxor      %ymm\t2, %ymm\t0, %ymm\t0
    vpxor      %ymm\t1, %ymm\t0, %ymm\a
.endm

.macro AES256_ASSIST1 dst, src, rcon, tmp
    vaeskeygenassist $\rcon, %xmm\src, %xmm\tmp
    vpshufd    $0xff, %xmm\tmp, %xmm\tmp
    vpslldq    $4, %xmm\dst, %xmm5
    vpxor      %xmm5, %xmm\dst, %xmm\dst
    vpslldq    $4, %xmm5, %xmm5
    vpxor      %xmm5, %xmm\dst, %xmm\dst
    vpslldq    $4, %xmm5, %xmm5
    vpxor      %xmm5, %xmm\dst, %xmm\dst
    vpxor      %xmm\tmp, %xmm\dst, %xmm\dst
.endm

.macro AES256_ASSIST2 dst, src, tmp
    vaeskeygenassist $0x00, %xmm\src, %xmm\tmp
    vpshufd    $0xaa, %xmm\tmp, %xmm\tmp
    vpslldq    $4, %xmm\dst, %xmm5
    vpxor      %xmm5, %xmm\dst, %xmm\dst
    vpslldq    $4, %xmm5, %xmm5
    vpxor      %xmm5, %xmm\dst, %xmm\dst
    vpslldq    $4, %xmm5, %xmm5
    vpxor      %xmm5, %xmm\dst, %xmm\dst
    vpxor      %xmm\tmp, %xmm\dst, %xmm\dst
.endm

/* One YMM VAES round across ymm0..ymm7. */
.macro YMM8_RND r
    vbroadcasti128 (16 * \r)(%rdi), %ymm13
    vaesenc    %ymm13, %ymm0, %ymm0
    vaesenc    %ymm13, %ymm1, %ymm1
    vaesenc    %ymm13, %ymm2, %ymm2
    vaesenc    %ymm13, %ymm3, %ymm3
    vaesenc    %ymm13, %ymm4, %ymm4
    vaesenc    %ymm13, %ymm5, %ymm5
    vaesenc    %ymm13, %ymm6, %ymm6
    vaesenc    %ymm13, %ymm7, %ymm7
.endm

/* Build 16 AES-CTR initial states in ymm0..ymm7 from BE ymm11 and advance by 16. */
.macro CTR16_YMM_INIT lbl_s, lbl_d
    vbroadcasti128 0(%rdi), %ymm13
    cmpb       $238, %r10b
    ja         \lbl_s
    vpaddb     .L_be2(%rip),  %ymm11, %ymm1
    vpaddb     .L_be4(%rip),  %ymm11, %ymm2
    vpaddb     .L_be6(%rip),  %ymm11, %ymm3
    vpaddb     .L_be8(%rip),  %ymm11, %ymm4
    vpaddb     .L_be10(%rip), %ymm11, %ymm5
    vpaddb     .L_be12(%rip), %ymm11, %ymm6
    vpaddb     .L_be14(%rip), %ymm11, %ymm7
    vpxor      %ymm13, %ymm11, %ymm0
    vpxor      %ymm13, %ymm1, %ymm1
    vpxor      %ymm13, %ymm2, %ymm2
    vpxor      %ymm13, %ymm3, %ymm3
    vpxor      %ymm13, %ymm4, %ymm4
    vpxor      %ymm13, %ymm5, %ymm5
    vpxor      %ymm13, %ymm6, %ymm6
    vpxor      %ymm13, %ymm7, %ymm7
    vpaddb     .L_be16(%rip), %ymm11, %ymm11
    addl       $16, %r10d
    jmp        \lbl_d
\lbl_s:
    vmovdqa    .L_ctr_bswap(%rip), %ymm14
    vpshufb    %ymm14, %ymm11, %ymm11
    vpaddd     .L_inc2(%rip),  %ymm11, %ymm1
    vpaddd     .L_inc4(%rip),  %ymm11, %ymm2
    vpaddd     .L_inc6(%rip),  %ymm11, %ymm3
    vpaddd     .L_inc8(%rip),  %ymm11, %ymm4
    vpaddd     .L_inc10(%rip), %ymm11, %ymm5
    vpaddd     .L_inc12(%rip), %ymm11, %ymm6
    vpaddd     .L_inc14(%rip), %ymm11, %ymm7
    vpshufb    %ymm14, %ymm11, %ymm0
    vpxor      %ymm13, %ymm0, %ymm0
    vpshufb    %ymm14, %ymm1, %ymm1
    vpxor      %ymm13, %ymm1, %ymm1
    vpshufb    %ymm14, %ymm2, %ymm2
    vpxor      %ymm13, %ymm2, %ymm2
    vpshufb    %ymm14, %ymm3, %ymm3
    vpxor      %ymm13, %ymm3, %ymm3
    vpshufb    %ymm14, %ymm4, %ymm4
    vpxor      %ymm13, %ymm4, %ymm4
    vpshufb    %ymm14, %ymm5, %ymm5
    vpxor      %ymm13, %ymm5, %ymm5
    vpshufb    %ymm14, %ymm6, %ymm6
    vpxor      %ymm13, %ymm6, %ymm6
    vpshufb    %ymm14, %ymm7, %ymm7
    vpxor      %ymm13, %ymm7, %ymm7
    vpaddd     .L_inc16(%rip), %ymm11, %ymm11
    vpshufb    %ymm14, %ymm11, %ymm11
    addl       $16, %r10d
\lbl_d:
.endm

.macro YMM8_FINISH
    vbroadcasti128 224(%rdi), %ymm13
    .irp i,0,1,2,3,4,5,6,7
    vaesenclast %ymm13, %ymm\i, %ymm\i
    vpxor      (32 * \i)(%rdx), %ymm\i, %ymm\i
    vmovdqu    %ymm\i, (32 * \i)(%rsi)
    .endr
    addq       $(256), %rdx
    addq       $(256), %rsi
.endm

/* Karatsuba YMM GHASH step on 32B block at src_off(src_reg). */
.macro GHASH_YMM_KARA src_reg, src_off, h_reg, h_off, x_off, is_first
    vmovdqu    \src_off(\src_reg), %ymm12
    vpshufb    .L_bswap(%rip), %ymm12, %ymm12
.if \is_first
    vpxor      %ymm15, %ymm12, %ymm12
    vmovdqu    \h_off(\h_reg), %ymm13
    vpclmulqdq $0x00, %ymm13, %ymm12, %ymm8
    vpclmulqdq $0x11, %ymm13, %ymm12, %ymm9
    vpshufd    $0x4e, %ymm12, %ymm14
    vpxor      %ymm14, %ymm12, %ymm12
    vpclmulqdq $0x00, \x_off(%rsp), %ymm12, %ymm10
.else
    vmovdqu    \h_off(\h_reg), %ymm13
    vpclmulqdq $0x00, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm8, %ymm8
    vpclmulqdq $0x11, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm9, %ymm9
    vpshufd    $0x4e, %ymm12, %ymm14
    vpxor      %ymm14, %ymm12, %ymm12
    vpclmulqdq $0x00, \x_off(%rsp), %ymm12, %ymm14
    vpxor      %ymm14, %ymm10, %ymm10
.endif
.endm

/* Schoolbook YMM GHASH step on 32B block (no table on the stack). */
.macro GHASH_YMM_SB src_reg, src_off, h_off, is_first
    vmovdqu    \src_off(\src_reg), %ymm12
    vpshufb    .L_bswap(%rip), %ymm12, %ymm12
.if \is_first
    vpxor      %ymm15, %ymm12, %ymm12
    vmovdqu    \h_off(%rdi), %ymm13
    vpclmulqdq $0x00, %ymm13, %ymm12, %ymm8
    vpclmulqdq $0x11, %ymm13, %ymm12, %ymm9
    vpclmulqdq $0x01, %ymm13, %ymm12, %ymm10
    vpclmulqdq $0x10, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm10, %ymm10
.else
    vmovdqu    \h_off(%rdi), %ymm13
    vpclmulqdq $0x00, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm8, %ymm8
    vpclmulqdq $0x11, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm9, %ymm9
    vpclmulqdq $0x01, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm10, %ymm10
    vpclmulqdq $0x10, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm10, %ymm10
.endif
.endm

/*
 * Precompute H^32..H^17 -> 0..255(%rsp), X(H^32..H^17) -> 256..511(%rsp),
 * X(H^16..H^1) -> 512..767(%rsp). Uses ymm0..5, ymm10.
 */
.macro PRECOMPUTE_H32_YMM
    vbroadcasti128 256(%rdi), %ymm10
    .irp idx,0,1,2,3,4,5,6,7
    vmovdqu    (256 + 32 * \idx)(%rdi), %ymm0
    vpshufd    $(0x4e), %ymm0, %ymm1
    vpxor      %ymm1, %ymm0, %ymm1
    vmovdqa    %ymm1, (512 + 32 * \idx)(%rsp)
    GMUL_YMM2  0, 10, 2, 3, 4, 5
    vmovdqa    %ymm0, (32 * \idx)(%rsp)
    vpshufd    $(0x4e), %ymm0, %ymm1
    vpxor      %ymm1, %ymm0, %ymm1
    vmovdqa    %ymm1, (256 + 32 * \idx)(%rsp)
    .endr
.endm

/* Stitched 16-block YMM VAES + H^32..H^17 Karatsuba GHASH (no reduction). */
.macro STITCH16_YMM_KARA_HI src_reg, src_base, lbl_s, lbl_d
    CTR16_YMM_INIT \lbl_s, \lbl_d
    YMM8_RND   1
    GHASH_YMM_KARA \src_reg, (\src_base +   0), %rsp,   0, 256, 1
    YMM8_RND   2
    GHASH_YMM_KARA \src_reg, (\src_base +  32), %rsp,  32, 288, 0
    YMM8_RND   3
    YMM8_RND   4
    GHASH_YMM_KARA \src_reg, (\src_base +  64), %rsp,  64, 320, 0
    YMM8_RND   5
    GHASH_YMM_KARA \src_reg, (\src_base +  96), %rsp,  96, 352, 0
    YMM8_RND   6
    YMM8_RND   7
    GHASH_YMM_KARA \src_reg, (\src_base + 128), %rsp, 128, 384, 0
    YMM8_RND   8
    GHASH_YMM_KARA \src_reg, (\src_base + 160), %rsp, 160, 416, 0
    YMM8_RND   9
    YMM8_RND   10
    GHASH_YMM_KARA \src_reg, (\src_base + 192), %rsp, 192, 448, 0
    YMM8_RND   11
    GHASH_YMM_KARA \src_reg, (\src_base + 224), %rsp, 224, 480, 0
    YMM8_RND   12
    YMM8_RND   13
    YMM8_FINISH
.endm

/* Stitched 16-block YMM VAES + H^16..H^1 Karatsuba GHASH + reduction. */
.macro STITCH16_YMM_KARA_LO src_reg, src_base, is_first, lbl_s, lbl_d
    CTR16_YMM_INIT \lbl_s, \lbl_d
    YMM8_RND   1
    GHASH_YMM_KARA \src_reg, (\src_base +   0), %rdi, 256, 512, \is_first
    YMM8_RND   2
    GHASH_YMM_KARA \src_reg, (\src_base +  32), %rdi, 288, 544, 0
    YMM8_RND   3
    GHASH_YMM_KARA \src_reg, (\src_base +  64), %rdi, 320, 576, 0
    YMM8_RND   4
    GHASH_YMM_KARA \src_reg, (\src_base +  96), %rdi, 352, 608, 0
    YMM8_RND   5
    GHASH_YMM_KARA \src_reg, (\src_base + 128), %rdi, 384, 640, 0
    YMM8_RND   6
    GHASH_YMM_KARA \src_reg, (\src_base + 160), %rdi, 416, 672, 0
    YMM8_RND   7
    GHASH_YMM_KARA \src_reg, (\src_base + 192), %rdi, 448, 704, 0
    YMM8_RND   8
    GHASH_YMM_KARA \src_reg, (\src_base + 224), %rdi, 480, 736, 0
    YMM8_RND   9
    vpxor      %ymm8, %ymm10, %ymm10
    vpxor      %ymm9, %ymm10, %ymm10
    HXOR_YMM   8, 12
    HXOR_YMM   9, 14
    YMM8_RND   10
    HXOR_YMM   10, 12
    vpslldq    $8, %xmm10, %xmm12
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm12, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    YMM8_RND   11
    REDUCE_128 9, 8, 15, 12, 14
    YMM8_RND   12
    YMM8_RND   13
    YMM8_FINISH
.endm

/* Interleaved 16-block YMM AES + schoolbook GHASH (no table on the stack). */
.macro STITCH16_YMM_SB src_reg, src_base, lbl_s, lbl_d
    CTR16_YMM_INIT \lbl_s, \lbl_d
    YMM8_RND   1
    GHASH_YMM_SB \src_reg, (\src_base +   0), 256, 1
    YMM8_RND   2
    GHASH_YMM_SB \src_reg, (\src_base +  32), 288, 0
    YMM8_RND   3
    GHASH_YMM_SB \src_reg, (\src_base +  64), 320, 0
    YMM8_RND   4
    GHASH_YMM_SB \src_reg, (\src_base +  96), 352, 0
    YMM8_RND   5
    GHASH_YMM_SB \src_reg, (\src_base + 128), 384, 0
    YMM8_RND   6
    GHASH_YMM_SB \src_reg, (\src_base + 160), 416, 0
    YMM8_RND   7
    GHASH_YMM_SB \src_reg, (\src_base + 192), 448, 0
    YMM8_RND   8
    GHASH_YMM_SB \src_reg, (\src_base + 224), 480, 0
    YMM8_RND   9
    HXOR_YMM   8, 12
    HXOR_YMM   9, 14
    YMM8_RND   10
    HXOR_YMM   10, 12
    vpslldq    $8, %xmm10, %xmm12
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm12, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    YMM8_RND   11
    REDUCE_128 9, 8, 15, 12, 14
    YMM8_RND   12
    YMM8_RND   13
    YMM8_FINISH
.endm

.macro LOAD_PARTIAL src_reg, len_reg, dst, l_ge4, l_lt4, l_done
    cmpq       $8, \len_reg
    jbe        \l_ge4
    movq       (\src_reg), %rax
    movq       -8(\src_reg, \len_reg), %r11
    movq       $16, %rcx
    subq       \len_reg, %rcx
    shlq       $3, %rcx
    shrq       %cl, %r11
    vmovq      %rax, %xmm\dst
    vpinsrq    $1, %r11, %xmm\dst, %xmm\dst
    jmp        \l_done
\l_ge4:
    cmpq       $4, \len_reg
    jb         \l_lt4
    movl       (\src_reg), %eax
    movl       -4(\src_reg, \len_reg), %r11d
    leaq       -4(\len_reg), %rcx
    shlq       $3, %rcx
    shlq       %cl, %r11
    orq        %r11, %rax
    vmovq      %rax, %xmm\dst
    jmp        \l_done
\l_lt4:
    movzbl     (\src_reg), %eax
    cmpq       $1, \len_reg
    je         \l_lt4\()_v
    movzbl     1(\src_reg), %r11d
    shll       $8, %r11d
    orl        %r11d, %eax
    cmpq       $2, \len_reg
    je         \l_lt4\()_v
    movzbl     2(\src_reg), %r11d
    shll       $16, %r11d
    orl        %r11d, %eax
\l_lt4\()_v:
    vmovd      %eax, %xmm\dst
\l_done:
    xorl       %eax, %eax
    xorl       %r11d, %r11d
.endm

.macro STORE_PARTIAL dst_reg, len_reg, src, l_ge4, l_lt4, l_done
    cmpq       $8, \len_reg
    jbe        \l_ge4
    vmovq      %xmm\src, %rax
    vpextrq    $1, %xmm\src, %r11
    movq       %rax, (\dst_reg)
    leaq       -8(\len_reg), %rcx
    shlq       $3, %rcx
    shrdq      %cl, %r11, %rax
    movq       %rax, -8(\dst_reg, \len_reg)
    jmp        \l_done
\l_ge4:
    cmpq       $4, \len_reg
    jb         \l_lt4
    vmovq      %xmm\src, %rax
    movl       %eax, (\dst_reg)
    leaq       -4(\len_reg), %rcx
    shlq       $3, %rcx
    shrq       %cl, %rax
    movl       %eax, -4(\dst_reg, \len_reg)
    jmp        \l_done
\l_lt4:
    vmovd      %xmm\src, %eax
    movb       %al, (\dst_reg)
    cmpq       $1, \len_reg
    je         \l_done
    movb       %ah, 1(\dst_reg)
    cmpq       $2, \len_reg
    je         \l_done
    shrl       $16, %eax
    movb       %al, 2(\dst_reg)
\l_done:
    xorl       %eax, %eax
    xorl       %r11d, %r11d
.endm

/*
 * turkey_aes256gcm_init_vaes256(aes256gcm_key_impl_t *k, const uint8_t rk[32])
 * No stack; uses only ymm0..ymm5.
 */
FUNC_BEGIN(turkey_aes256gcm_init_vaes256)
    vmovdqu    0(ARG2), %xmm0
    vmovdqu    16(ARG2), %xmm1
    vmovdqu    %xmm0,   0(ARG1)
    vmovdqu    %xmm1,  16(ARG1)
    vmovdqa    %xmm0, %xmm2
    vaesenc    %xmm1, %xmm2, %xmm2

    AES256_ASSIST1 0, 1, 0x01, 4
    vmovdqu    %xmm0,  32(ARG1)
    vaesenc    %xmm0, %xmm2, %xmm2
    AES256_ASSIST2 1, 0, 4
    vmovdqu    %xmm1,  48(ARG1)
    vaesenc    %xmm1, %xmm2, %xmm2

    AES256_ASSIST1 0, 1, 0x02, 4
    vmovdqu    %xmm0,  64(ARG1)
    vaesenc    %xmm0, %xmm2, %xmm2
    AES256_ASSIST2 1, 0, 4
    vmovdqu    %xmm1,  80(ARG1)
    vaesenc    %xmm1, %xmm2, %xmm2

    AES256_ASSIST1 0, 1, 0x04, 4
    vmovdqu    %xmm0,  96(ARG1)
    vaesenc    %xmm0, %xmm2, %xmm2
    AES256_ASSIST2 1, 0, 4
    vmovdqu    %xmm1, 112(ARG1)
    vaesenc    %xmm1, %xmm2, %xmm2

    AES256_ASSIST1 0, 1, 0x08, 4
    vmovdqu    %xmm0, 128(ARG1)
    vaesenc    %xmm0, %xmm2, %xmm2
    AES256_ASSIST2 1, 0, 4
    vmovdqu    %xmm1, 144(ARG1)
    vaesenc    %xmm1, %xmm2, %xmm2

    AES256_ASSIST1 0, 1, 0x10, 4
    vmovdqu    %xmm0, 160(ARG1)
    vaesenc    %xmm0, %xmm2, %xmm2
    AES256_ASSIST2 1, 0, 4
    vmovdqu    %xmm1, 176(ARG1)
    vaesenc    %xmm1, %xmm2, %xmm2

    AES256_ASSIST1 0, 1, 0x20, 4
    vmovdqu    %xmm0, 192(ARG1)
    vaesenc    %xmm0, %xmm2, %xmm2
    AES256_ASSIST2 1, 0, 4
    vmovdqu    %xmm1, 208(ARG1)
    vaesenc    %xmm1, %xmm2, %xmm2

    AES256_ASSIST1 0, 1, 0x40, 4
    vmovdqu    %xmm0, 224(ARG1)
    vaesenclast %xmm0, %xmm2, %xmm2

    /* Reflected H scaled by x mod P^*(x) -> xmm0 = H^1. */
    vpshufb    .L_bswap(%rip), %xmm2, %xmm2
    vpsrad     $31, %xmm2, %xmm3
    vpshufd    $0xff, %xmm3, %xmm3
    vpand      .L_poly(%rip), %xmm3, %xmm3
    vpsllq     $1, %xmm2, %xmm4
    vpsrlq     $63, %xmm2, %xmm5
    vpslldq    $8, %xmm5, %xmm5
    vpxor      %xmm5, %xmm4, %xmm4
    vpxor      %xmm3, %xmm4, %xmm0

    /* YMM power tree: [H^2, H^1] -> [H^4, H^3] -> [H^8..H^5] -> [H^16..H^9]. */
    GMUL_128   0, 0, 1, 2, 3, 4
    vinserti128 $1, %xmm0, %ymm1, %ymm0
    vmovdqu    %ymm0, 480(ARG1)

    vbroadcasti128 480(ARG1), %ymm1
    GMUL_YMM2  0, 1, 2, 3, 4, 5
    vmovdqu    %ymm0, 448(ARG1)

    vbroadcasti128 448(ARG1), %ymm1
    vmovdqu    480(ARG1), %ymm0
    GMUL_YMM2  0, 1, 2, 3, 4, 5
    vmovdqu    %ymm0, 416(ARG1)
    vmovdqu    448(ARG1), %ymm0
    GMUL_YMM2  0, 1, 2, 3, 4, 5
    vmovdqu    %ymm0, 384(ARG1)

    vbroadcasti128 384(ARG1), %ymm1
    vmovdqu    480(ARG1), %ymm0
    GMUL_YMM2  0, 1, 2, 3, 4, 5
    vmovdqu    %ymm0, 352(ARG1)
    vmovdqu    448(ARG1), %ymm0
    GMUL_YMM2  0, 1, 2, 3, 4, 5
    vmovdqu    %ymm0, 320(ARG1)
    vmovdqu    416(ARG1), %ymm0
    GMUL_YMM2  0, 1, 2, 3, 4, 5
    vmovdqu    %ymm0, 288(ARG1)
    vmovdqu    384(ARG1), %ymm0
    GMUL_YMM2  0, 1, 2, 3, 4, 5
    vmovdqu    %ymm0, 256(ARG1)

    vpxor      %xmm0, %xmm0, %xmm0
    vpxor      %xmm1, %xmm1, %xmm1
    vpxor      %xmm2, %xmm2, %xmm2
    vpxor      %xmm3, %xmm3, %xmm3
    vpxor      %xmm4, %xmm4, %xmm4
    vpxor      %xmm5, %xmm5, %xmm5
    vzeroupper
    ret
FUNC_END(turkey_aes256gcm_init_vaes256)

/*
 * turkey_ghash_update_vaes256(k, acc, blocks, num_blocks)
 * No stack; uses only ymm0..ymm5.
 */
FUNC_BEGIN(turkey_ghash_update_vaes256)
    testq      ARG4, ARG4
    jz         .L_gv_ret
    vmovdqu    (ARG2), %xmm0
    vpshufb    .L_bswap(%rip), %xmm0, %xmm0

    cmpq       $16, ARG4
    jb         .L_gv_tail
.p2align 5
.L_gv_loop16:
    vmovdqu    0(ARG3), %ymm3
    vpshufb    .L_bswap(%rip), %ymm3, %ymm3
    vpxor      %ymm0, %ymm3, %ymm3
    vmovdqu    256(ARG1), %ymm4
    vpclmulqdq $0x00, %ymm4, %ymm3, %ymm0
    vpclmulqdq $0x11, %ymm4, %ymm3, %ymm1
    vpclmulqdq $0x01, %ymm4, %ymm3, %ymm2
    vpclmulqdq $0x10, %ymm4, %ymm3, %ymm5
    vpxor      %ymm5, %ymm2, %ymm2
    .irp idx,1,2,3,4,5,6,7
    vmovdqu    (32 * \idx)(ARG3), %ymm3
    vpshufb    .L_bswap(%rip), %ymm3, %ymm3
    vmovdqu    (256 + 32 * \idx)(ARG1), %ymm4
    vpclmulqdq $0x00, %ymm4, %ymm3, %ymm5
    vpxor      %ymm5, %ymm0, %ymm0
    vpclmulqdq $0x11, %ymm4, %ymm3, %ymm5
    vpxor      %ymm5, %ymm1, %ymm1
    vpclmulqdq $0x01, %ymm4, %ymm3, %ymm5
    vpxor      %ymm5, %ymm2, %ymm2
    vpclmulqdq $0x10, %ymm4, %ymm3, %ymm5
    vpxor      %ymm5, %ymm2, %ymm2
    .endr
    HXOR_YMM   0, 3
    HXOR_YMM   1, 4
    HXOR_YMM   2, 5
    vpslldq    $8, %xmm2, %xmm3
    vpsrldq    $8, %xmm2, %xmm4
    vpxor      %xmm3, %xmm0, %xmm0
    vpxor      %xmm4, %xmm1, %xmm1
    REDUCE_128 1, 0, 0, 3, 4
    addq       $256, ARG3
    subq       $16, ARG4
    cmpq       $16, ARG4
    jae        .L_gv_loop16

.L_gv_tail:
    testq      ARG4, ARG4
    jz         .L_gv_store
    movq       ARG4, %rax
    negq       %rax
    shlq       $4, %rax
    leaq       512(ARG1, %rax), %r10
    vpxor      %ymm1, %ymm1, %ymm1
    vpxor      %ymm2, %ymm2, %ymm2
    /* Keep acc_ref in xmm0 until first term XORs it in; use ymm5 as acc_in. */
    vmovdqa    %xmm0, %xmm5
    vpxor      %ymm0, %ymm0, %ymm0
.L_gv_t2:
    cmpq       $2, ARG4
    jb         .L_gv_t1
    vmovdqu    (ARG3), %ymm3
    vpshufb    .L_bswap(%rip), %ymm3, %ymm3
    vpxor      %ymm5, %ymm3, %ymm3
    vpxor      %ymm5, %ymm5, %ymm5
    vmovdqu    (%r10), %ymm4
    vpclmulqdq $0x00, %ymm4, %ymm3, %ymm4
    vpxor      %ymm4, %ymm0, %ymm0
    vmovdqu    (%r10), %ymm4
    vpclmulqdq $0x11, %ymm4, %ymm3, %ymm4
    vpxor      %ymm4, %ymm1, %ymm1
    vmovdqu    (%r10), %ymm4
    vpclmulqdq $0x01, %ymm4, %ymm3, %ymm4
    vpxor      %ymm4, %ymm2, %ymm2
    vmovdqu    (%r10), %ymm4
    vpclmulqdq $0x10, %ymm4, %ymm3, %ymm4
    vpxor      %ymm4, %ymm2, %ymm2
    addq       $32, ARG3
    addq       $32, %r10
    subq       $2, ARG4
    jmp        .L_gv_t2
.L_gv_t1:
    testq      ARG4, ARG4
    jz         .L_gv_tred
    vmovdqu    (ARG3), %xmm3
    vpshufb    .L_bswap(%rip), %xmm3, %xmm3
    vpxor      %xmm5, %xmm3, %xmm3
    vmovdqu    496(ARG1), %xmm4
    vpclmulqdq $0x00, %xmm4, %xmm3, %xmm5
    vpxor      %ymm5, %ymm0, %ymm0
    vpclmulqdq $0x11, %xmm4, %xmm3, %xmm5
    vpxor      %ymm5, %ymm1, %ymm1
    vpclmulqdq $0x01, %xmm4, %xmm3, %xmm5
    vpxor      %ymm5, %ymm2, %ymm2
    vpclmulqdq $0x10, %xmm4, %xmm3, %xmm5
    vpxor      %ymm5, %ymm2, %ymm2
.L_gv_tred:
    HXOR_YMM   0, 3
    HXOR_YMM   1, 4
    HXOR_YMM   2, 5
    vpslldq    $8, %xmm2, %xmm3
    vpsrldq    $8, %xmm2, %xmm4
    vpxor      %xmm3, %xmm0, %xmm0
    vpxor      %xmm4, %xmm1, %xmm1
    REDUCE_128 1, 0, 0, 3, 4

.L_gv_store:
    vpshufb    .L_bswap(%rip), %xmm0, %xmm0
    vmovdqu    %xmm0, (ARG2)
    vpxor      %xmm0, %xmm0, %xmm0
    vpxor      %xmm1, %xmm1, %xmm1
    vpxor      %xmm2, %xmm2, %xmm2
    vpxor      %xmm3, %xmm3, %xmm3
    vpxor      %xmm4, %xmm4, %xmm4
    vpxor      %xmm5, %xmm5, %xmm5
    vzeroupper
.L_gv_ret:
    ret
FUNC_END(turkey_ghash_update_vaes256)

/*
 * 1..15 block YMM tail for ctr_ghash_enc/dec_vaes256
 * Input: rdi=k, rsi=out, rdx=in, rcx=nblks (1..15), xmm11=BE ctr, xmm15=acc
 */
.macro CTR_TAIL_YMM pfx, is_dec
    movq       %rcx, %rax
    negq       %rax
    shlq       $4, %rax
    leaq       512(%rdi, %rax), %r11
    vpxor      %ymm8, %ymm8, %ymm8
    vpxor      %ymm9, %ymm9, %ymm9
    vpxor      %ymm10, %ymm10, %ymm10
    vmovdqa    .L_ctr_bswap(%rip), %ymm6
    /* Convert xmm11 (BE single block) to LE 2-block ymm11 = [c, c+1]. */
    vpshufb    %xmm6, %xmm11, %xmm11
    vinserti128 $1, %xmm11, %ymm11, %ymm11
    vpaddd     .L_add01(%rip), %ymm11, %ymm11
\pfx\()_t2:
    cmpq       $2, %rcx
    jb         \pfx\()_t1
    vpshufb    %ymm6, %ymm11, %ymm0
    vpaddd     .L_inc2(%rip), %ymm11, %ymm11
    vbroadcasti128 0(%rdi), %ymm13
    vpxor      %ymm13, %ymm0, %ymm0
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti128 (16 * \r)(%rdi), %ymm13
    vaesenc    %ymm13, %ymm0, %ymm0
    .endr
    vbroadcasti128 224(%rdi), %ymm13
    vaesenclast %ymm13, %ymm0, %ymm0
    vmovdqu    (%rdx), %ymm1
    vpxor      %ymm1, %ymm0, %ymm0
    vmovdqu    %ymm0, (%rsi)
.if \is_dec
    vpshufb    .L_bswap(%rip), %ymm1, %ymm12
.else
    vpshufb    .L_bswap(%rip), %ymm0, %ymm12
.endif
    vpxor      %ymm15, %ymm12, %ymm12
    vpxor      %ymm15, %ymm15, %ymm15
    vmovdqu    (%r11), %ymm13
    vpclmulqdq $0x00, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm8, %ymm8
    vpclmulqdq $0x11, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm9, %ymm9
    vpclmulqdq $0x01, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm10, %ymm10
    vpclmulqdq $0x10, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm10, %ymm10
    addq       $32, %rdx
    addq       $32, %rsi
    addq       $32, %r11
    subq       $2, %rcx
    jmp        \pfx\()_t2
\pfx\()_t1:
    testq      %rcx, %rcx
    jz         \pfx\()_tred
    vpshufb    %xmm6, %xmm11, %xmm0
    vpaddd     .L_inc1(%rip), %xmm11, %xmm11
    vpxor        0(%rdi), %xmm0, %xmm0
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vaesenc    (16 * \r)(%rdi), %xmm0, %xmm0
    .endr
    vaesenclast 224(%rdi), %xmm0, %xmm0
    vmovdqu    (%rdx), %xmm1
    vpxor      %xmm1, %xmm0, %xmm0
    vmovdqu    %xmm0, (%rsi)
.if \is_dec
    vpshufb    .L_bswap(%rip), %xmm1, %xmm12
.else
    vpshufb    .L_bswap(%rip), %xmm0, %xmm12
.endif
    vpxor      %xmm15, %xmm12, %xmm12
    vmovdqu    496(%rdi), %xmm13
    vpclmulqdq $0x00, %xmm13, %xmm12, %xmm14
    vpxor      %ymm14, %ymm8, %ymm8
    vpclmulqdq $0x11, %xmm13, %xmm12, %xmm14
    vpxor      %ymm14, %ymm9, %ymm9
    vpclmulqdq $0x01, %xmm13, %xmm12, %xmm14
    vpxor      %ymm14, %ymm10, %ymm10
    vpclmulqdq $0x10, %xmm13, %xmm12, %xmm14
    vpxor      %ymm14, %ymm10, %ymm10
\pfx\()_tred:
    vpshufb    %xmm6, %xmm11, %xmm11
    HXOR_YMM   8, 12
    HXOR_YMM   9, 14
    HXOR_YMM   10, 12
    vpslldq    $8, %xmm10, %xmm12
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm12, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    REDUCE_128 9, 8, 15, 12, 14
.endm

/*
 * turkey_aes256gcm_ctr_ghash_enc_vaes256 and dec_vaes256.
 * Stack (32B aligned): 0..767 = H32+X32+X16; Win64: 768..927 = xmm6..15
 */
#if ABI_WIN64
#define V256_CTR_FRAME 960
#else
#define V256_CTR_FRAME 768
#endif

.macro WIPE_V256_FRAME bytes
    vpxor      %xmm0, %xmm0, %xmm0
    .set _off, 0
    .rept (\bytes / 32)
    vmovdqa    %ymm0, _off(%rsp)
    .set _off, _off + 32
    .endr
    vpxor      %xmm1, %xmm1, %xmm1
    vpxor      %xmm2, %xmm2, %xmm2
    vpxor      %xmm3, %xmm3, %xmm3
    vpxor      %xmm4, %xmm4, %xmm4
    vpxor      %xmm5, %xmm5, %xmm5
#if !ABI_WIN64
    vpxor      %xmm6, %xmm6, %xmm6
    vpxor      %xmm7, %xmm7, %xmm7
    vpxor      %xmm8, %xmm8, %xmm8
    vpxor      %xmm9, %xmm9, %xmm9
    vpxor      %xmm10, %xmm10, %xmm10
    vpxor      %xmm11, %xmm11, %xmm11
    vpxor      %xmm12, %xmm12, %xmm12
    vpxor      %xmm13, %xmm13, %xmm13
    vpxor      %xmm14, %xmm14, %xmm14
    vpxor      %xmm15, %xmm15, %xmm15
#endif
.endm

FUNC_BEGIN(turkey_aes256gcm_ctr_ghash_enc_vaes256)
    testq      ARG4, ARG4
    jz         .L_v2e_ret0
    pushq      %rbp
    movq       %rsp, %rbp
#if ABI_WIN64
    pushq      %rdi
    pushq      %rsi
    movq       %rcx, %rdi
    movq       %rdx, %rsi
    movq       %r8,  %rdx
    movq       %r9,  %rcx
    movq       48(%rbp), %r8
    movq       56(%rbp), %r9
#endif
    andq       $-32, %rsp
    subq       $V256_CTR_FRAME, %rsp
    SAVE_XMMS_WIN64 768

    vmovdqu    (%r9), %xmm15
    vpshufb    .L_bswap(%rip), %xmm15, %xmm15
    movl       12(%r8), %r10d
    bswapl     %r10d
    vmovdqu    (%r8), %xmm11
    cmpq       $16, %rcx
    jb         .L_v2e_tail

    /* Build BE 2-block counter [ctr, ctr+1] in ymm11. */
    vpshufb    .L_ctr_bswap(%rip), %xmm11, %xmm11
    vinserti128 $1, %xmm11, %ymm11, %ymm11
    vpaddd     .L_add01(%rip), %ymm11, %ymm11
    vpshufb    .L_ctr_bswap(%rip), %ymm11, %ymm11

    cmpq       $64, %rcx
    jb         .L_v2e_sb16

    /* 64 blocks and more: 32-block Karatsuba. */
    PRECOMPUTE_H32_YMM
    CTR16_YMM_INIT .L_v2e_p_s, .L_v2e_p_d
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    YMM8_RND   \r
    .endr
    YMM8_FINISH
    subq       $16, %rcx
    cmpq       $32, %rcx
    jb         .L_v2e_k_a32
.p2align 5
.L_v2e_k_l32:
    STITCH16_YMM_KARA_HI %rsi, -256, .L_v2e_khi_s, .L_v2e_khi_d
    STITCH16_YMM_KARA_LO %rsi, -256, 0, .L_v2e_klo_s, .L_v2e_klo_d
    subq       $32, %rcx
    cmpq       $32, %rcx
    jae        .L_v2e_k_l32
.L_v2e_k_a32:
    cmpq       $16, %rcx
    jb         .L_v2e_k_fin16
    STITCH16_YMM_KARA_LO %rsi, -256, 1, .L_v2e_kt16_s, .L_v2e_kt16_d
    subq       $16, %rcx
.L_v2e_k_fin16:
    .irp i,0,1,2,3,4,5,6,7
    GHASH_YMM_KARA %rsi, (-256 + 32 * \i), %rdi, (256 + 32 * \i), (512 + 32 * \i), (\i == 0)
    .endr
    vpxor      %ymm8, %ymm10, %ymm10
    vpxor      %ymm9, %ymm10, %ymm10
    HXOR_YMM   8, 12
    HXOR_YMM   9, 14
    HXOR_YMM   10, 12
    vpslldq    $8, %xmm10, %xmm12
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm12, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    REDUCE_128 9, 8, 15, 12, 14
    jmp        .L_v2e_tail

.L_v2e_sb16:
    /* 16..63 blocks: 16-block schoolbook loop. */
    CTR16_YMM_INIT .L_v2e_sp_s, .L_v2e_sp_d
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    YMM8_RND   \r
    .endr
    YMM8_FINISH
    subq       $16, %rcx
    cmpq       $16, %rcx
    jb         .L_v2e_sb_fin
.p2align 5
.L_v2e_sb_l16:
    STITCH16_YMM_SB %rsi, -256, .L_v2e_sl_s, .L_v2e_sl_d
    subq       $16, %rcx
    cmpq       $16, %rcx
    jae        .L_v2e_sb_l16
.L_v2e_sb_fin:
    .irp i,0,1,2,3,4,5,6,7
    GHASH_YMM_SB %rsi, (-256 + 32 * \i), (256 + 32 * \i), (\i == 0)
    .endr
    HXOR_YMM   8, 12
    HXOR_YMM   9, 14
    HXOR_YMM   10, 12
    vpslldq    $8, %xmm10, %xmm12
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm12, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    REDUCE_128 9, 8, 15, 12, 14

.L_v2e_tail:
    testq      %rcx, %rcx
    jz         .L_v2e_done
    CTR_TAIL_YMM .L_v2e, 0

.L_v2e_done:
    vpshufb    .L_bswap(%rip), %xmm15, %xmm15
    vmovdqu    %xmm15, (%r9)
    vmovdqu    %xmm11, (%r8)

    RESTORE_XMMS_WIN64 768
    WIPE_V256_FRAME V256_CTR_FRAME
    vzeroupper
#if ABI_WIN64
    leaq       -16(%rbp), %rsp
    popq       %rsi
    popq       %rdi
#else
    movq       %rbp, %rsp
#endif
    popq       %rbp
.L_v2e_ret0:
    ret
FUNC_END(turkey_aes256gcm_ctr_ghash_enc_vaes256)

FUNC_BEGIN(turkey_aes256gcm_ctr_ghash_dec_vaes256)
    testq      ARG4, ARG4
    jz         .L_v2d_ret0
    pushq      %rbp
    movq       %rsp, %rbp
#if ABI_WIN64
    pushq      %rdi
    pushq      %rsi
    movq       %rcx, %rdi
    movq       %rdx, %rsi
    movq       %r8,  %rdx
    movq       %r9,  %rcx
    movq       48(%rbp), %r8
    movq       56(%rbp), %r9
#endif
    andq       $-32, %rsp
    subq       $V256_CTR_FRAME, %rsp
    SAVE_XMMS_WIN64 768

    vmovdqu    (%r9), %xmm15
    vpshufb    .L_bswap(%rip), %xmm15, %xmm15
    movl       12(%r8), %r10d
    bswapl     %r10d
    vmovdqu    (%r8), %xmm11
    cmpq       $16, %rcx
    jb         .L_v2d_tail

    vpshufb    .L_ctr_bswap(%rip), %xmm11, %xmm11
    vinserti128 $1, %xmm11, %ymm11, %ymm11
    vpaddd     .L_add01(%rip), %ymm11, %ymm11
    vpshufb    .L_ctr_bswap(%rip), %ymm11, %ymm11

    cmpq       $64, %rcx
    jb         .L_v2d_sb16

    PRECOMPUTE_H32_YMM
.p2align 5
.L_v2d_k_l32:
    STITCH16_YMM_KARA_HI %rdx, 0, .L_v2d_khi_s, .L_v2d_khi_d
    STITCH16_YMM_KARA_LO %rdx, 0, 0, .L_v2d_klo_s, .L_v2d_klo_d
    subq       $32, %rcx
    cmpq       $32, %rcx
    jae        .L_v2d_k_l32
    cmpq       $16, %rcx
    jb         .L_v2d_tail
    STITCH16_YMM_KARA_LO %rdx, 0, 1, .L_v2d_kt16_s, .L_v2d_kt16_d
    subq       $16, %rcx
    jmp        .L_v2d_tail

.p2align 5
.L_v2d_sb16:
    STITCH16_YMM_SB %rdx, 0, .L_v2d_sl_s, .L_v2d_sl_d
    subq       $16, %rcx
    cmpq       $16, %rcx
    jae        .L_v2d_sb16

.L_v2d_tail:
    testq      %rcx, %rcx
    jz         .L_v2d_done
    CTR_TAIL_YMM .L_v2d, 1

.L_v2d_done:
    vpshufb    .L_bswap(%rip), %xmm15, %xmm15
    vmovdqu    %xmm15, (%r9)
    vmovdqu    %xmm11, (%r8)

    RESTORE_XMMS_WIN64 768
    WIPE_V256_FRAME V256_CTR_FRAME
    vzeroupper
#if ABI_WIN64
    leaq       -16(%rbp), %rsp
    popq       %rsi
    popq       %rdi
#else
    movq       %rbp, %rsp
#endif
    popq       %rbp
.L_v2d_ret0:
    ret
FUNC_END(turkey_aes256gcm_ctr_ghash_dec_vaes256)

/*
 * Shared body of turkey_aes256gcm_seal_vaes256 / open_vaes256.
 * Frame (32B aligned): 0..767 = H32+X32+X16, 768..799 = j0_mask+pad,
 * Win64: 800..959 = xmm6..15. Below 1536 B the H32 table is not built.
 */
#if ABI_WIN64
#define V256_OS_FRAME 960
#define V256_SM_FRAME 192
#else
#define V256_OS_FRAME 800
#define V256_SM_FRAME 32
#endif

/*
 * GHASH arbitrary-length AAD at %r9 (length %rbx) -> acc_ref in xmm15.
 * Clobbers %r9, %rbx, %rax, %rcx, %r10, %r11, %ymm0..%ymm5.
 */
.macro GHASH_AAD_YMM pfx
    vpxor      %xmm15, %xmm15, %xmm15
    testq      %rbx, %rbx
    jz         \pfx\()_ad_done
    cmpq       $16, %rbx
    ja         \pfx\()_ad_gt16
    je         \pfx\()_ad_eq16
    LOAD_PARTIAL %r9, %rbx, 3, \pfx\()_a14, \pfx\()_a11, \pfx\()_a1d
    jmp        \pfx\()_a1_mul
\pfx\()_ad_eq16:
    vmovdqu    (%r9), %xmm3
\pfx\()_a1_mul:
    vpshufb    .L_bswap(%rip), %xmm3, %xmm3
    vmovdqu    496(%rdi), %xmm4
    GMUL_128   3, 4, 15, 0, 1, 2
    jmp        \pfx\()_ad_done
\pfx\()_ad_gt16:
    cmpq       $256, %rbx
    jb         \pfx\()_ad_tail
.p2align 5
\pfx\()_ad_l16:
    vmovdqu    0(%r9), %ymm3
    vpshufb    .L_bswap(%rip), %ymm3, %ymm3
    vpxor      %ymm15, %ymm3, %ymm3
    vmovdqu    256(%rdi), %ymm4
    vpclmulqdq $0x00, %ymm4, %ymm3, %ymm0
    vpclmulqdq $0x11, %ymm4, %ymm3, %ymm1
    vpclmulqdq $0x01, %ymm4, %ymm3, %ymm2
    vpclmulqdq $0x10, %ymm4, %ymm3, %ymm5
    vpxor      %ymm5, %ymm2, %ymm2
    .irp idx,1,2,3,4,5,6,7
    vmovdqu    (32 * \idx)(%r9), %ymm3
    vpshufb    .L_bswap(%rip), %ymm3, %ymm3
    vmovdqu    (256 + 32 * \idx)(%rdi), %ymm4
    vpclmulqdq $0x00, %ymm4, %ymm3, %ymm5
    vpxor      %ymm5, %ymm0, %ymm0
    vpclmulqdq $0x11, %ymm4, %ymm3, %ymm5
    vpxor      %ymm5, %ymm1, %ymm1
    vpclmulqdq $0x01, %ymm4, %ymm3, %ymm5
    vpxor      %ymm5, %ymm2, %ymm2
    vpclmulqdq $0x10, %ymm4, %ymm3, %ymm5
    vpxor      %ymm5, %ymm2, %ymm2
    .endr
    HXOR_YMM   0, 3
    HXOR_YMM   1, 4
    HXOR_YMM   2, 5
    vpslldq    $8, %xmm2, %xmm3
    vpsrldq    $8, %xmm2, %xmm4
    vpxor      %xmm3, %xmm0, %xmm0
    vpxor      %xmm4, %xmm1, %xmm1
    REDUCE_128 1, 0, 15, 3, 4
    addq       $256, %r9
    subq       $256, %rbx
    cmpq       $256, %rbx
    jae        \pfx\()_ad_l16

\pfx\()_ad_tail:
    testq      %rbx, %rbx
    jz         \pfx\()_ad_done
    leaq       15(%rbx), %rax
    shrq       $4, %rax
    negq       %rax
    shlq       $4, %rax
    leaq       512(%rdi, %rax), %r10
    vpxor      %ymm0, %ymm0, %ymm0
    vpxor      %ymm1, %ymm1, %ymm1
    vpxor      %ymm2, %ymm2, %ymm2
\pfx\()_ad_t2:
    cmpq       $32, %rbx
    jb         \pfx\()_ad_t1
    vmovdqu    (%r9), %ymm3
    vpshufb    .L_bswap(%rip), %ymm3, %ymm3
    vpxor      %ymm15, %ymm3, %ymm3
    vpxor      %ymm15, %ymm15, %ymm15
    vmovdqu    (%r10), %ymm4
    vpclmulqdq $0x00, %ymm4, %ymm3, %ymm5
    vpxor      %ymm5, %ymm0, %ymm0
    vpclmulqdq $0x11, %ymm4, %ymm3, %ymm5
    vpxor      %ymm5, %ymm1, %ymm1
    vpclmulqdq $0x01, %ymm4, %ymm3, %ymm5
    vpxor      %ymm5, %ymm2, %ymm2
    vpclmulqdq $0x10, %ymm4, %ymm3, %ymm5
    vpxor      %ymm5, %ymm2, %ymm2
    addq       $32, %r9
    addq       $32, %r10
    subq       $32, %rbx
    jmp        \pfx\()_ad_t2
\pfx\()_ad_t1:
    cmpq       $16, %rbx
    jb         \pfx\()_ad_part
    vmovdqu    (%r9), %xmm3
    vpshufb    .L_bswap(%rip), %xmm3, %xmm3
    vpxor      %xmm15, %xmm3, %xmm3
    vpxor      %xmm15, %xmm15, %xmm15
    vmovdqu    (%r10), %xmm4
    vpclmulqdq $0x00, %xmm4, %xmm3, %xmm5
    vpxor      %ymm5, %ymm0, %ymm0
    vpclmulqdq $0x11, %xmm4, %xmm3, %xmm5
    vpxor      %ymm5, %ymm1, %ymm1
    vpclmulqdq $0x01, %xmm4, %xmm3, %xmm5
    vpxor      %ymm5, %ymm2, %ymm2
    vpclmulqdq $0x10, %xmm4, %xmm3, %xmm5
    vpxor      %ymm5, %ymm2, %ymm2
    addq       $16, %r9
    addq       $16, %r10
    subq       $16, %rbx
\pfx\()_ad_part:
    testq      %rbx, %rbx
    jz         \pfx\()_ad_red
    LOAD_PARTIAL %r9, %rbx, 3, \pfx\()_ap4, \pfx\()_ap1, \pfx\()_apd
    vpshufb    .L_bswap(%rip), %xmm3, %xmm3
    vpxor      %xmm15, %xmm3, %xmm3
    vmovdqu    496(%rdi), %xmm4
    vpclmulqdq $0x00, %xmm4, %xmm3, %xmm5
    vpxor      %ymm5, %ymm0, %ymm0
    vpclmulqdq $0x11, %xmm4, %xmm3, %xmm5
    vpxor      %ymm5, %ymm1, %ymm1
    vpclmulqdq $0x01, %xmm4, %xmm3, %xmm5
    vpxor      %ymm5, %ymm2, %ymm2
    vpclmulqdq $0x10, %xmm4, %xmm3, %xmm5
    vpxor      %ymm5, %ymm2, %ymm2
\pfx\()_ad_red:
    HXOR_YMM   0, 3
    HXOR_YMM   1, 4
    HXOR_YMM   2, 5
    vpslldq    $8, %xmm2, %xmm3
    vpsrldq    $8, %xmm2, %xmm4
    vpxor      %xmm3, %xmm0, %xmm0
    vpxor      %xmm4, %xmm1, %xmm1
    REDUCE_128 1, 0, 15, 3, 4
\pfx\()_ad_done:
.endm

/*
 * Process 1..255 remaining bytes with pre-encrypted keystreams in ymm0..ymm7.
 * Length in %r15 (1..255), acc_ref in xmm15.
 */
.macro ONESHOT_TAIL_YMM256 pfx, is_open
    leaq       15(%r15), %rax
    shrq       $4, %rax
    negq       %rax
    shlq       $4, %rax
    leaq       512(%rdi, %rax), %r10
    vpxor      %ymm8, %ymm8, %ymm8
    vpxor      %ymm9, %ymm9, %ymm9
    vpxor      %ymm10, %ymm10, %ymm10
    .irp idx,0,1,2,3,4,5,6,7
    cmpq       $32, %r15
    jb         \pfx\()_ytp_\idx
    vmovdqu    (%rdx), %ymm12
    vpxor      %ymm12, %ymm\idx, %ymm\idx
    vmovdqu    %ymm\idx, (%rsi)
.if \is_open
    vpshufb    .L_bswap(%rip), %ymm12, %ymm12
.else
    vpshufb    .L_bswap(%rip), %ymm\idx, %ymm12
.endif
    vpxor      %ymm15, %ymm12, %ymm12
    vpxor      %ymm15, %ymm15, %ymm15
    vmovdqu    (%r10), %ymm13
    vpclmulqdq $0x00, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm8, %ymm8
    vpclmulqdq $0x11, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm9, %ymm9
    vpclmulqdq $0x01, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm10, %ymm10
    vpclmulqdq $0x10, %ymm13, %ymm12, %ymm14
    vpxor      %ymm14, %ymm10, %ymm10
    addq       $32, %rdx
    addq       $32, %rsi
    addq       $32, %r10
    subq       $32, %r15
    jz         \pfx\()_ytred
    .endr
    jmp        \pfx\()_ytred
    .irp idx,0,1,2,3,4,5,6,7
\pfx\()_ytp_\idx:
    vmovdqa    %ymm\idx, %ymm0
    jmp        \pfx\()_ydo_lt32
    .endr
\pfx\()_ydo_lt32:
    /* ymm0 holds 2 keystream blocks; %r15 is 1..31. */
    cmpq       $16, %r15
    jb         \pfx\()_ydo_part
    vmovdqu    (%rdx), %xmm12
    vpxor      %xmm12, %xmm0, %xmm1
    vmovdqu    %xmm1, (%rsi)
.if \is_open
    vpshufb    .L_bswap(%rip), %xmm12, %xmm12
.else
    vpshufb    .L_bswap(%rip), %xmm1, %xmm12
.endif
    vpxor      %xmm15, %xmm12, %xmm12
    vpxor      %xmm15, %xmm15, %xmm15
    vmovdqu    (%r10), %xmm13
    vpclmulqdq $0x00, %xmm13, %xmm12, %xmm14
    vpxor      %ymm14, %ymm8, %ymm8
    vpclmulqdq $0x11, %xmm13, %xmm12, %xmm14
    vpxor      %ymm14, %ymm9, %ymm9
    vpclmulqdq $0x01, %xmm13, %xmm12, %xmm14
    vpxor      %ymm14, %ymm10, %ymm10
    vpclmulqdq $0x10, %xmm13, %xmm12, %xmm14
    vpxor      %ymm14, %ymm10, %ymm10
    addq       $16, %rdx
    addq       $16, %rsi
    addq       $16, %r10
    subq       $16, %r15
    jz         \pfx\()_ytred
    vextracti128 $1, %ymm0, %xmm0
\pfx\()_ydo_part:
    LOAD_PARTIAL %rdx, %r15, 1, \pfx\()_ypl4, \pfx\()_ypl1, \pfx\()_ypld
    vpxor      %xmm1, %xmm0, %xmm0
    leaq       .L_keep_mask(%rip), %r10
    movq       $16, %rax
    subq       %r15, %rax
    vpand      (%r10, %rax), %xmm0, %xmm0
    STORE_PARTIAL %rsi, %r15, 0, \pfx\()_yps4, \pfx\()_yps1, \pfx\()_ypsd
.if \is_open
    vpshufb    .L_bswap(%rip), %xmm1, %xmm12
.else
    vpshufb    .L_bswap(%rip), %xmm0, %xmm12
.endif
    vpxor      %xmm15, %xmm12, %xmm12
    vmovdqu    496(%rdi), %xmm13
    vpclmulqdq $0x00, %xmm13, %xmm12, %xmm14
    vpxor      %ymm14, %ymm8, %ymm8
    vpclmulqdq $0x11, %xmm13, %xmm12, %xmm14
    vpxor      %ymm14, %ymm9, %ymm9
    vpclmulqdq $0x01, %xmm13, %xmm12, %xmm14
    vpxor      %ymm14, %ymm10, %ymm10
    vpclmulqdq $0x10, %xmm13, %xmm12, %xmm14
    vpxor      %ymm14, %ymm10, %ymm10
\pfx\()_ytred:
    HXOR_YMM   8, 12
    HXOR_YMM   9, 14
    HXOR_YMM   10, 12
    vpslldq    $8, %xmm10, %xmm12
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm12, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    REDUCE_128 9, 8, 15, 12, 14
.endm

/* Encrypt 2, 4, or 8 YMM tail keystream blocks for %r15 in 1..255 B. */
.macro CTR_TAIL_ENC_YMM pfx
    cmpq       $64, %r15
    ja         \pfx\()_gt64
    vbroadcasti128 0(%rdi), %ymm13
    cmpb       $252, %r10b
    ja         \pfx\()_2s
    vpaddb     .L_be2(%rip), %ymm11, %ymm1
    vpxor      %ymm13, %ymm11, %ymm0
    vpxor      %ymm13, %ymm1, %ymm1
    jmp        \pfx\()_2r
\pfx\()_2s:
    vmovdqa    .L_ctr_bswap(%rip), %ymm14
    vpshufb    %ymm14, %ymm11, %ymm11
    vpaddd     .L_inc2(%rip), %ymm11, %ymm1
    vpshufb    %ymm14, %ymm11, %ymm0
    vpshufb    %ymm14, %ymm1, %ymm1
    vpxor      %ymm13, %ymm0, %ymm0
    vpxor      %ymm13, %ymm1, %ymm1
\pfx\()_2r:
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti128 (16 * \r)(%rdi), %ymm13
    vaesenc    %ymm13, %ymm0, %ymm0
    vaesenc    %ymm13, %ymm1, %ymm1
    .endr
    vbroadcasti128 224(%rdi), %ymm13
    vaesenclast %ymm13, %ymm0, %ymm0
    vaesenclast %ymm13, %ymm1, %ymm1
    jmp        \pfx\()_done
\pfx\()_gt64:
    cmpq       $128, %r15
    ja         \pfx\()_gt128
    vbroadcasti128 0(%rdi), %ymm13
    cmpb       $248, %r10b
    ja         \pfx\()_4s
    vpaddb     .L_be2(%rip), %ymm11, %ymm1
    vpaddb     .L_be4(%rip), %ymm11, %ymm2
    vpaddb     .L_be6(%rip), %ymm11, %ymm3
    vpxor      %ymm13, %ymm11, %ymm0
    vpxor      %ymm13, %ymm1, %ymm1
    vpxor      %ymm13, %ymm2, %ymm2
    vpxor      %ymm13, %ymm3, %ymm3
    jmp        \pfx\()_4r
\pfx\()_4s:
    vmovdqa    .L_ctr_bswap(%rip), %ymm14
    vpshufb    %ymm14, %ymm11, %ymm11
    vpaddd     .L_inc2(%rip), %ymm11, %ymm1
    vpaddd     .L_inc4(%rip), %ymm11, %ymm2
    vpaddd     .L_inc6(%rip), %ymm11, %ymm3
    vpshufb    %ymm14, %ymm11, %ymm0
    vpshufb    %ymm14, %ymm1, %ymm1
    vpshufb    %ymm14, %ymm2, %ymm2
    vpshufb    %ymm14, %ymm3, %ymm3
    vpxor      %ymm13, %ymm0, %ymm0
    vpxor      %ymm13, %ymm1, %ymm1
    vpxor      %ymm13, %ymm2, %ymm2
    vpxor      %ymm13, %ymm3, %ymm3
\pfx\()_4r:
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti128 (16 * \r)(%rdi), %ymm13
    vaesenc    %ymm13, %ymm0, %ymm0
    vaesenc    %ymm13, %ymm1, %ymm1
    vaesenc    %ymm13, %ymm2, %ymm2
    vaesenc    %ymm13, %ymm3, %ymm3
    .endr
    vbroadcasti128 224(%rdi), %ymm13
    vaesenclast %ymm13, %ymm0, %ymm0
    vaesenclast %ymm13, %ymm1, %ymm1
    vaesenclast %ymm13, %ymm2, %ymm2
    vaesenclast %ymm13, %ymm3, %ymm3
    jmp        \pfx\()_done
\pfx\()_gt128:
    CTR16_YMM_INIT \pfx\()_8s, \pfx\()_8d
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    YMM8_RND   \r
    .endr
    vbroadcasti128 224(%rdi), %ymm13
    .irp i,0,1,2,3,4,5,6,7
    vaesenclast %ymm13, %ymm\i, %ymm\i
    .endr
\pfx\()_done:
.endm

.macro DEFINE_ONESHOT_VAES256 fn_name, pfx, is_open
FUNC_BEGIN(\fn_name)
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
    movq       %rcx, %rdi
    movq       %rdx, %rsi
    movq       %r8,  %r14
    movq       %r9,  %rax
    movq       48(%rbp), %r9
    movq       56(%rbp), %r12
    movq       64(%rbp), %rdx
    movq       72(%rbp), %r13
    movq       %r14, %r8
    movq       %rax, %r14
#else
    movq       %rdx, %r10
    movq       %rcx, %r14
    movq       %r8,  %rax
    movq       %r9,  %r12
    movq       16(%rbp), %rdx
    movq       24(%rbp), %r13
    movq       %r10, %r8
    movq       %rax, %r9
#endif
    /* rdi=k, rsi=out, rdx=in, r8=tag, r9=aad, r12=aad_len, r13=len, r14=nonce. */
    andq       $-32, %rsp
    cmpq       $1536, %r13
    jae        \pfx\()_large

    /* Below 1536 B: small frame (32B SysV / 192B Win64), no H32 table. */
    subq       $V256_SM_FRAME, %rsp
    SAVE_XMMS_WIN64 32

    movq       %r12, %rbx
    GHASH_AAD_YMM \pfx\()_s

    vmovq      (%r14), %xmm11
    vpinsrd    $2, 8(%r14), %xmm11, %xmm11
    movl       $0x01000000, %eax
    vpinsrd    $3, %eax, %xmm11, %xmm11

    testq      %r13, %r13
    jz         \pfx\()_s_len0

    cmpq       $256, %r13
    ja         \pfx\()_s_med

    /* 1..256 B: encrypt J0 (xmm11) in parallel with the payload. */
    vinserti128 $1, %xmm11, %ymm11, %ymm0
    vpaddb     .L_be01(%rip), %ymm0, %ymm0
    vbroadcasti128 0(%rdi), %ymm13
    cmpq       $64, %r13
    ja         \pfx\()_s_gt64

    /* 1..64 B: 2 YMMs (ymm0..1) + J0 (xmm11) in parallel */
    vpaddb     .L_be2(%rip), %ymm0, %ymm1
    vpxor      %xmm13, %xmm11, %xmm11
    vpxor      %ymm13, %ymm0, %ymm0
    vpxor      %ymm13, %ymm1, %ymm1
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti128 (16 * \r)(%rdi), %ymm13
    vaesenc    %ymm13, %ymm0, %ymm0
    vaesenc    %ymm13, %ymm1, %ymm1
    vaesenc    %xmm13, %xmm11, %xmm11
    .endr
    vbroadcasti128 224(%rdi), %ymm13
    vaesenclast %ymm13, %ymm0, %ymm0
    vaesenclast %ymm13, %ymm1, %ymm1
    vaesenclast %xmm13, %xmm11, %xmm11
    vmovdqa    %xmm11, 0(%rsp)
    movq       %r13, %r15
    jmp        \pfx\()_s_tail

\pfx\()_s_gt64:
    cmpq       $128, %r13
    ja         \pfx\()_s_gt128
    /* 65..128 B: 4 YMMs (ymm0..3) + J0 (xmm11) in parallel */
    vpaddb     .L_be2(%rip), %ymm0, %ymm1
    vpaddb     .L_be4(%rip), %ymm0, %ymm2
    vpaddb     .L_be6(%rip), %ymm0, %ymm3
    vpxor      %xmm13, %xmm11, %xmm11
    vpxor      %ymm13, %ymm0, %ymm0
    vpxor      %ymm13, %ymm1, %ymm1
    vpxor      %ymm13, %ymm2, %ymm2
    vpxor      %ymm13, %ymm3, %ymm3
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti128 (16 * \r)(%rdi), %ymm13
    vaesenc    %ymm13, %ymm0, %ymm0
    vaesenc    %ymm13, %ymm1, %ymm1
    vaesenc    %ymm13, %ymm2, %ymm2
    vaesenc    %ymm13, %ymm3, %ymm3
    vaesenc    %xmm13, %xmm11, %xmm11
    .endr
    vbroadcasti128 224(%rdi), %ymm13
    vaesenclast %ymm13, %ymm0, %ymm0
    vaesenclast %ymm13, %ymm1, %ymm1
    vaesenclast %ymm13, %ymm2, %ymm2
    vaesenclast %ymm13, %ymm3, %ymm3
    vaesenclast %xmm13, %xmm11, %xmm11
    vmovdqa    %xmm11, 0(%rsp)
    movq       %r13, %r15
    jmp        \pfx\()_s_tail

\pfx\()_s_gt128:
    /* 129..255 B: 8 YMMs (ymm0..7) + J0 (xmm11) in parallel */
    vpaddb     .L_be2(%rip),  %ymm0, %ymm1
    vpaddb     .L_be4(%rip),  %ymm0, %ymm2
    vpaddb     .L_be6(%rip),  %ymm0, %ymm3
    vpaddb     .L_be8(%rip),  %ymm0, %ymm4
    vpaddb     .L_be10(%rip), %ymm0, %ymm5
    vpaddb     .L_be12(%rip), %ymm0, %ymm6
    vpaddb     .L_be14(%rip), %ymm0, %ymm7
    vpxor      %xmm13, %xmm11, %xmm11
    .irp i,0,1,2,3,4,5,6,7
    vpxor      %ymm13, %ymm\i, %ymm\i
    .endr
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    YMM8_RND   \r
    vaesenc    %xmm13, %xmm11, %xmm11
    .endr
    vbroadcasti128 224(%rdi), %ymm13
    .irp i,0,1,2,3,4,5,6,7
    vaesenclast %ymm13, %ymm\i, %ymm\i
    .endr
    vaesenclast %xmm13, %xmm11, %xmm11
    vmovdqa    %xmm11, 0(%rsp)
    movq       %r13, %r15
    jmp        \pfx\()_s_tail

\pfx\()_s_len0:
    vpxor      0(%rdi), %xmm11, %xmm0
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vaesenc    (16 * \r)(%rdi), %xmm0, %xmm0
    .endr
    vaesenclast 224(%rdi), %xmm0, %xmm0
    vmovdqa    %xmm0, 0(%rsp)
    jmp        \pfx\()_s_fin

\pfx\()_s_med:
    /* 257..1535 B: 16-block schoolbook loop, then the tail. */
.if \is_open
    vpxor      0(%rdi), %xmm11, %xmm0
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vaesenc    (16 * \r)(%rdi), %xmm0, %xmm0
    .endr
    vaesenclast 224(%rdi), %xmm0, %xmm0
    vmovdqa    %xmm0, 0(%rsp)
    vinserti128 $1, %xmm11, %ymm11, %ymm11
    vpaddb     .L_be01(%rip), %ymm11, %ymm11
    movl       $2, %r10d
    movq       %r13, %rcx
    shrq       $4, %rcx
.p2align 5
\pfx\()_sm_l16:
    STITCH16_YMM_SB %rdx, 0, \pfx\()_sml_s, \pfx\()_sml_d
    subq       $16, %rcx
    cmpq       $16, %rcx
    jae        \pfx\()_sm_l16
.else
    /* Seal: encrypt J0 (xmm8) during the first 16 blocks. */
    vmovdqa    %xmm11, %xmm8
    vinserti128 $1, %xmm11, %ymm11, %ymm11
    vpaddb     .L_be01(%rip), %ymm11, %ymm11
    movl       $2, %r10d
    movq       %r13, %rcx
    shrq       $4, %rcx
    CTR16_YMM_INIT \pfx\()_smp_s, \pfx\()_smp_d
    vpxor      %xmm13, %xmm8, %xmm8
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    YMM8_RND   \r
    vaesenc    %xmm13, %xmm8, %xmm8
    .endr
    YMM8_FINISH
    vaesenclast %xmm13, %xmm8, %xmm8
    vmovdqa    %xmm8, 0(%rsp)
    subq       $16, %rcx
    cmpq       $16, %rcx
    jb         \pfx\()_sm_fin
.p2align 5
\pfx\()_sm_l16:
    STITCH16_YMM_SB %rsi, -256, \pfx\()_sml_s, \pfx\()_sml_d
    subq       $16, %rcx
    cmpq       $16, %rcx
    jae        \pfx\()_sm_l16
\pfx\()_sm_fin:
    .irp i,0,1,2,3,4,5,6,7
    GHASH_YMM_SB %rsi, (-256 + 32 * \i), (256 + 32 * \i), (\i == 0)
    .endr
    HXOR_YMM   8, 12
    HXOR_YMM   9, 14
    HXOR_YMM   10, 12
    vpslldq    $8, %xmm10, %xmm12
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm12, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    REDUCE_128 9, 8, 15, 12, 14
.endif
    movq       %r13, %r15
    andq       $255, %r15
    jz         \pfx\()_s_fin
    CTR_TAIL_ENC_YMM \pfx\()_smt

\pfx\()_s_tail:
    ONESHOT_TAIL_YMM256 \pfx\()_st, \is_open

\pfx\()_s_fin:
    shlq       $3, %r13
    shlq       $3, %r12
    vmovq      %r13, %xmm12
    vpinsrq    $1, %r12, %xmm12, %xmm12
    vpxor      %xmm15, %xmm12, %xmm12
    vmovdqu    496(%rdi), %xmm13
    GMUL_128   12, 13, 15, 0, 1, 2
    vpshufb    .L_bswap(%rip), %xmm15, %xmm15
    vpxor      0(%rsp), %xmm15, %xmm15
    vmovdqu    %xmm15, (%r8)

    RESTORE_XMMS_WIN64 32
    WIPE_V256_FRAME V256_SM_FRAME
    vzeroupper
#if ABI_WIN64
    leaq       -56(%rbp), %rsp
    popq       %rsi
    popq       %rdi
#else
    leaq       -40(%rbp), %rsp
#endif
    popq       %r15
    popq       %r14
    popq       %r13
    popq       %r12
    popq       %rbx
    popq       %rbp
    ret

    /* 1536 B and more: 32-block Karatsuba. */
.p2align 5
\pfx\()_large:
    subq       $V256_OS_FRAME, %rsp
    SAVE_XMMS_WIN64 800

    movq       %r12, %rbx
    GHASH_AAD_YMM \pfx\()_l

    vmovq      (%r14), %xmm11
    vpinsrd    $2, 8(%r14), %xmm11, %xmm11
    movl       $0x01000000, %eax
    vpinsrd    $3, %eax, %xmm11, %xmm11
.if \is_open
    vpxor      0(%rdi), %xmm11, %xmm0
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vaesenc    (16 * \r)(%rdi), %xmm0, %xmm0
    .endr
    vaesenclast 224(%rdi), %xmm0, %xmm0
    vmovdqa    %xmm0, 768(%rsp)
.else
    vmovdqa    %xmm11, 768(%rsp)
.endif

    vinserti128 $1, %xmm11, %ymm11, %ymm11
    vpaddb     .L_be01(%rip), %ymm11, %ymm11
    movl       $2, %r10d
    movq       %r13, %rcx
    shrq       $4, %rcx

    PRECOMPUTE_H32_YMM
.if \is_open
.p2align 5
\pfx\()_lg_l32:
    STITCH16_YMM_KARA_HI %rdx, 0, \pfx\()_lhi_s, \pfx\()_lhi_d
    STITCH16_YMM_KARA_LO %rdx, 0, 0, \pfx\()_llo_s, \pfx\()_llo_d
    subq       $32, %rcx
    cmpq       $32, %rcx
    jae        \pfx\()_lg_l32
    cmpq       $16, %rcx
    jb         \pfx\()_lg_rem
    STITCH16_YMM_KARA_LO %rdx, 0, 1, \pfx\()_lt16_s, \pfx\()_lt16_d
    subq       $16, %rcx
.else
    vmovdqa    768(%rsp), %xmm8
    CTR16_YMM_INIT \pfx\()_lp_s, \pfx\()_lp_d
    vpxor      %xmm13, %xmm8, %xmm8
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    YMM8_RND   \r
    vaesenc    %xmm13, %xmm8, %xmm8
    .endr
    YMM8_FINISH
    vaesenclast %xmm13, %xmm8, %xmm8
    vmovdqa    %xmm8, 768(%rsp)
    subq       $16, %rcx
    cmpq       $32, %rcx
    jb         \pfx\()_lg_a32
.p2align 5
\pfx\()_lg_l32:
    STITCH16_YMM_KARA_HI %rsi, -256, \pfx\()_lhi_s, \pfx\()_lhi_d
    STITCH16_YMM_KARA_LO %rsi, -256, 0, \pfx\()_llo_s, \pfx\()_llo_d
    subq       $32, %rcx
    cmpq       $32, %rcx
    jae        \pfx\()_lg_l32
\pfx\()_lg_a32:
    cmpq       $16, %rcx
    jb         \pfx\()_lg_fin16
    STITCH16_YMM_KARA_LO %rsi, -256, 1, \pfx\()_lt16_s, \pfx\()_lt16_d
    subq       $16, %rcx
\pfx\()_lg_fin16:
    .irp i,0,1,2,3,4,5,6,7
    GHASH_YMM_KARA %rsi, (-256 + 32 * \i), %rdi, (256 + 32 * \i), (512 + 32 * \i), (\i == 0)
    .endr
    vpxor      %ymm8, %ymm10, %ymm10
    vpxor      %ymm9, %ymm10, %ymm10
    HXOR_YMM   8, 12
    HXOR_YMM   9, 14
    HXOR_YMM   10, 12
    vpslldq    $8, %xmm10, %xmm12
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm12, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    REDUCE_128 9, 8, 15, 12, 14
.endif

\pfx\()_lg_rem:
    movq       %r13, %r15
    andq       $255, %r15
    jz         \pfx\()_lg_fin
    CTR_TAIL_ENC_YMM \pfx\()_lrt
    ONESHOT_TAIL_YMM256 \pfx\()_lt, \is_open

\pfx\()_lg_fin:
    shlq       $3, %r13
    shlq       $3, %r12
    vmovq      %r13, %xmm12
    vpinsrq    $1, %r12, %xmm12, %xmm12
    vpxor      %xmm15, %xmm12, %xmm12
    vmovdqu    496(%rdi), %xmm13
    GMUL_128   12, 13, 15, 0, 1, 2
    vpshufb    .L_bswap(%rip), %xmm15, %xmm15
    vpxor      768(%rsp), %xmm15, %xmm15
    vmovdqu    %xmm15, (%r8)

    RESTORE_XMMS_WIN64 800
    WIPE_V256_FRAME V256_OS_FRAME
    vzeroupper
#if ABI_WIN64
    leaq       -56(%rbp), %rsp
    popq       %rsi
    popq       %rdi
#else
    leaq       -40(%rbp), %rsp
#endif
    popq       %r15
    popq       %r14
    popq       %r13
    popq       %r12
    popq       %rbx
    popq       %rbp
    ret
FUNC_END(\fn_name)
.endm

DEFINE_ONESHOT_VAES256 turkey_aes256gcm_seal_vaes256, .L_sv2, 0
DEFINE_ONESHOT_VAES256 turkey_aes256gcm_open_vaes256, .L_ov2, 1

NOTE_GNU_STACK
