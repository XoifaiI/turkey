/*
 * aes256gcm_vaes.S - AES-256-GCM with 512-bit VAES, VPCLMULQDQ and AVX-512F/VL/BW/DQ
 * (MIT OR Apache-2.0).
 *
 *   - Below 2048 B (oneshot) or 96 blocks (streaming) only volatile registers are used
 *     (zmm0..5, zmm16..31): no stack frame and no Win64 xmm6..15 saves. Partial blocks use
 *     masked loads and stores.
 *   - Above that, 8 ZMM hold 32 blocks, all 15 round keys stay in zmm16..30, and GHASH
 *     (Karatsuba) reduces once per 32 blocks.
 *
 * Key handle layout (aes256gcm_key_impl_t, 512 bytes):
 *   +0..+224   : rk[0..14] (15 x 16 B)
 *   +256..+496 : ghash.h_pow[0..15] = H^16..H^1 (reflected, scaled by x)
 *
 * Register map (32-block loop):
 *   %rdi       : const aes256gcm_key_impl_t *k
 *   %rsi       : output pointer (ct for enc/seal, pt for dec/open)
 *   %rdx       : input pointer  (pt for enc/seal, ct for dec/open)
 *   %rcx       : remaining block count
 *   %r8        : ctr_be (ctr_ghash) or tag/exp_tag (seal/open)
 *   %r9        : acc (ctr_ghash) or aad (seal/open)
 *   %r10d      : host-endian 32-bit block counter (public wrap check)
 *   %zmm0..7   : 8 AES-CTR states (32 blocks)
 *   %zmm8..10  : GHASH accumulators (glo, ghi, gmid)
 *   %zmm11..13 : GHASH input (gx), temp (t1), h_pow (hcur)
 *   %zmm14     : current big-endian 4-block counter [ctr..ctr+3]
 *   %zmm15     : byte-swap mask (.L_bswap)
 *   %zmm16..30 : all 15 broadcast AES-256 round keys rk[0..14]
 *   %zmm31     : reflected GHASH accumulator in xmm31 (upper 384 = 0)
 */

#include "x86_asm_abi.inc"

RODATA_SECTION
.p2align 6
.L_bswap:
    .byte 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
    .byte 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
    .byte 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
    .byte 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
.p2align 6
.L_ctr_bswap:
    .byte 0,1,2,3,4,5,6,7,8,9,10,11,15,14,13,12
    .byte 0,1,2,3,4,5,6,7,8,9,10,11,15,14,13,12
    .byte 0,1,2,3,4,5,6,7,8,9,10,11,15,14,13,12
    .byte 0,1,2,3,4,5,6,7,8,9,10,11,15,14,13,12
.p2align 6
.L_poly:
    .quad 1, 0xC200000000000000
    .quad 1, 0xC200000000000000
    .quad 1, 0xC200000000000000
    .quad 1, 0xC200000000000000
.p2align 6
.L_add0123:
    .long 0,0,0,0, 0,0,0,1, 0,0,0,2, 0,0,0,3
.p2align 6
.L_be1234:
    .long 0,0,0,0x01000000, 0,0,0,0x02000000, 0,0,0,0x03000000, 0,0,0,0x04000000
.p2align 6
.L_inc4:  .long 0,0,0,4,  0,0,0,4,  0,0,0,4,  0,0,0,4
.p2align 6
.L_inc8:  .long 0,0,0,8,  0,0,0,8,  0,0,0,8,  0,0,0,8
.p2align 6
.L_inc12: .long 0,0,0,12, 0,0,0,12, 0,0,0,12, 0,0,0,12
.p2align 6
.L_inc16: .long 0,0,0,16, 0,0,0,16, 0,0,0,16, 0,0,0,16
.p2align 6
.L_inc20: .long 0,0,0,20, 0,0,0,20, 0,0,0,20, 0,0,0,20
.p2align 6
.L_inc24: .long 0,0,0,24, 0,0,0,24, 0,0,0,24, 0,0,0,24
.p2align 6
.L_inc28: .long 0,0,0,28, 0,0,0,28, 0,0,0,28, 0,0,0,28
.p2align 6
.L_inc32: .long 0,0,0,32, 0,0,0,32, 0,0,0,32, 0,0,0,32
.p2align 6
.L_be4:   .long 0,0,0,0x04000000, 0,0,0,0x04000000, 0,0,0,0x04000000, 0,0,0,0x04000000
.p2align 6
.L_be8:   .long 0,0,0,0x08000000, 0,0,0,0x08000000, 0,0,0,0x08000000, 0,0,0,0x08000000
.p2align 6
.L_be12:  .long 0,0,0,0x0C000000, 0,0,0,0x0C000000, 0,0,0,0x0C000000, 0,0,0,0x0C000000
.p2align 6
.L_be16:  .long 0,0,0,0x10000000, 0,0,0,0x10000000, 0,0,0,0x10000000, 0,0,0,0x10000000
.p2align 6
.L_be20:  .long 0,0,0,0x14000000, 0,0,0,0x14000000, 0,0,0,0x14000000, 0,0,0,0x14000000
.p2align 6
.L_be24:  .long 0,0,0,0x18000000, 0,0,0,0x18000000, 0,0,0,0x18000000, 0,0,0,0x18000000
.p2align 6
.L_be28:  .long 0,0,0,0x1C000000, 0,0,0,0x1C000000, 0,0,0,0x1C000000, 0,0,0,0x1C000000
.p2align 6
.L_be32:  .long 0,0,0,0x20000000, 0,0,0,0x20000000, 0,0,0,0x20000000, 0,0,0,0x20000000
.p2align 4
.L_inc1:  .long 0,0,0,1

/* Shared EVEX 128/256/512-bit helper macros */

.macro REDUCE_128_EVEX hi, lo, dst, t1, t2
    vpclmulqdq $0x10, .L_poly(%rip), %xmm\lo, %xmm\t1
    vpshufd    $0x4e, %xmm\lo, %xmm\t2
    vpxord     %xmm\t1, %xmm\t2, %xmm\t2
    vpclmulqdq $0x10, .L_poly(%rip), %xmm\t2, %xmm\t1
    vpshufd    $0x4e, %xmm\t2, %xmm\dst
    vpternlogq $0x96, %xmm\hi, %xmm\t1, %xmm\dst
.endm

.macro HXOR_ZMM z, t
    vextracti64x4 $1, %zmm\z, %ymm\t
    vpxorq        %ymm\t, %ymm\z, %ymm\z
    vextracti32x4 $1, %ymm\z, %xmm\t
    vpxorq        %xmm\t, %xmm\z, %xmm\z
.endm

/* 128-bit GF mul using EVEX registers (dst may alias a). */
.macro GMUL_128_EVEX a, b, dst, t0, t1, t2
    vpclmulqdq $0x00, %xmm\b, %xmm\a, %xmm\t0
    vpclmulqdq $0x11, %xmm\b, %xmm\a, %xmm\t1
    vpclmulqdq $0x01, %xmm\b, %xmm\a, %xmm\t2
    vpclmulqdq $0x10, %xmm\b, %xmm\a, %xmm\dst
    vpxord     %xmm\t2, %xmm\dst, %xmm\dst
    vpslldq    $8, %xmm\dst, %xmm\t2
    vpxord     %xmm\t2, %xmm\t0, %xmm\t0
    vpsrldq    $8, %xmm\dst, %xmm\t2
    vpxord     %xmm\t2, %xmm\t1, %xmm\t1
    REDUCE_128_EVEX \t1, \t0, \dst, \t2, \t0
.endm

/* 2x128 GF mul in EVEX YMM: dst = a * b (dst may alias a, preserves b). */
.macro GMUL_YMM2_EVEX a, b, dst, t0, t1, t2, t3
    vpclmulqdq $0x00, %ymm\b, %ymm\a, %ymm\t0
    vpclmulqdq $0x11, %ymm\b, %ymm\a, %ymm\t1
    vpclmulqdq $0x01, %ymm\b, %ymm\a, %ymm\t2
    vpclmulqdq $0x10, %ymm\b, %ymm\a, %ymm\t3
    vpxorq     %ymm\t3, %ymm\t2, %ymm\t2
    vpslldq    $8, %ymm\t2, %ymm\t3
    vpxorq     %ymm\t3, %ymm\t0, %ymm\t0
    vpsrldq    $8, %ymm\t2, %ymm\t3
    vpxorq     %ymm\t3, %ymm\t1, %ymm\t1
    vmovdqa64  .L_poly(%rip), %ymm\t3
    vpclmulqdq $0x10, %ymm\t3, %ymm\t0, %ymm\t2
    vpshufd    $0x4e, %ymm\t0, %ymm\t0
    vpxorq     %ymm\t2, %ymm\t0, %ymm\t0
    vpclmulqdq $0x10, %ymm\t3, %ymm\t0, %ymm\t2
    vpshufd    $0x4e, %ymm\t0, %ymm\dst
    vpternlogq $0x96, %ymm\t1, %ymm\t2, %ymm\dst
.endm

/* 4x128 GF mul in ZMM: dst = a * b (dst may alias a, preserves b). */
.macro GMUL_ZMM4 a, b, dst, t0, t1, t2, t3
    vpclmulqdq $0x00, %zmm\b, %zmm\a, %zmm\t0
    vpclmulqdq $0x11, %zmm\b, %zmm\a, %zmm\t1
    vpclmulqdq $0x01, %zmm\b, %zmm\a, %zmm\t2
    vpclmulqdq $0x10, %zmm\b, %zmm\a, %zmm\t3
    vpxorq     %zmm\t3, %zmm\t2, %zmm\t2
    vpslldq    $8, %zmm\t2, %zmm\t3
    vpxorq     %zmm\t3, %zmm\t0, %zmm\t0
    vpsrldq    $8, %zmm\t2, %zmm\t3
    vpxorq     %zmm\t3, %zmm\t1, %zmm\t1
    vmovdqa64  .L_poly(%rip), %zmm\t3
    vpclmulqdq $0x10, %zmm\t3, %zmm\t0, %zmm\t2
    vpshufd    $0x4e, %zmm\t0, %zmm\t0
    vpxorq     %zmm\t2, %zmm\t0, %zmm\t0
    vpclmulqdq $0x10, %zmm\t3, %zmm\t0, %zmm\t2
    vpshufd    $0x4e, %zmm\t0, %zmm\dst
    vpternlogq $0x96, %zmm\t1, %zmm\t2, %zmm\dst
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

/* Clear the 22 volatile ZMMs (writing an xmm clears bits 128..511). */
.macro WIPE_VOL_ZMMS
    vpxor      %xmm0,  %xmm0,  %xmm0
    vpxor      %xmm1,  %xmm1,  %xmm1
    vpxor      %xmm2,  %xmm2,  %xmm2
    vpxor      %xmm3,  %xmm3,  %xmm3
    vpxor      %xmm4,  %xmm4,  %xmm4
    vpxor      %xmm5,  %xmm5,  %xmm5
    .irp r,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    vpxord     %xmm\r, %xmm\r, %xmm\r
    .endr
.endm

/* 8-ZMM (32-block) macros (all 15 round keys in zmm16..30) */

.macro ZMM8_RND rk_reg
    vaesenc    %zmm\rk_reg, %zmm0, %zmm0
    vaesenc    %zmm\rk_reg, %zmm1, %zmm1
    vaesenc    %zmm\rk_reg, %zmm2, %zmm2
    vaesenc    %zmm\rk_reg, %zmm3, %zmm3
    vaesenc    %zmm\rk_reg, %zmm4, %zmm4
    vaesenc    %zmm\rk_reg, %zmm5, %zmm5
    vaesenc    %zmm\rk_reg, %zmm6, %zmm6
    vaesenc    %zmm\rk_reg, %zmm7, %zmm7
.endm

/* Build 32 AES-CTR states in zmm0..7 from BE zmm14; advance zmm14 by 32. */
.macro CTR32_ZMM_INIT lbl_s, lbl_d
    cmpb       $220, %r10b
    ja         \lbl_s
    vpaddb     .L_be4(%rip),  %zmm14, %zmm1
    vpaddb     .L_be8(%rip),  %zmm14, %zmm2
    vpaddb     .L_be12(%rip), %zmm14, %zmm3
    vpaddb     .L_be16(%rip), %zmm14, %zmm4
    vpaddb     .L_be20(%rip), %zmm14, %zmm5
    vpaddb     .L_be24(%rip), %zmm14, %zmm6
    vpaddb     .L_be28(%rip), %zmm14, %zmm7
    vpxorq     %zmm16, %zmm14, %zmm0
    vpxorq     %zmm16, %zmm1, %zmm1
    vpxorq     %zmm16, %zmm2, %zmm2
    vpxorq     %zmm16, %zmm3, %zmm3
    vpxorq     %zmm16, %zmm4, %zmm4
    vpxorq     %zmm16, %zmm5, %zmm5
    vpxorq     %zmm16, %zmm6, %zmm6
    vpxorq     %zmm16, %zmm7, %zmm7
    vpaddb     .L_be32(%rip), %zmm14, %zmm14
    addl       $32, %r10d
    jmp        \lbl_d
\lbl_s:
    vmovdqa64  .L_ctr_bswap(%rip), %zmm12
    vpshufb    %zmm12, %zmm14, %zmm14
    vpaddd     .L_inc4(%rip),  %zmm14, %zmm1
    vpaddd     .L_inc8(%rip),  %zmm14, %zmm2
    vpaddd     .L_inc12(%rip), %zmm14, %zmm3
    vpaddd     .L_inc16(%rip), %zmm14, %zmm4
    vpaddd     .L_inc20(%rip), %zmm14, %zmm5
    vpaddd     .L_inc24(%rip), %zmm14, %zmm6
    vpaddd     .L_inc28(%rip), %zmm14, %zmm7
    vpshufb    %zmm12, %zmm14, %zmm0
    vpxorq     %zmm16, %zmm0, %zmm0
    .irp i,1,2,3,4,5,6,7
    vpshufb    %zmm12, %zmm\i, %zmm\i
    vpxorq     %zmm16, %zmm\i, %zmm\i
    .endr
    vpaddd     .L_inc32(%rip), %zmm14, %zmm14
    vpshufb    %zmm12, %zmm14, %zmm14
    addl       $32, %r10d
\lbl_d:
.endm

.macro ZMM8_FINISH
    .irp i,0,1,2,3,4,5,6,7
    vaesenclast %zmm30, %zmm\i, %zmm\i
    vpxorq     (64 * \i)(%rdx), %zmm\i, %zmm\i
    vmovdqu64  %zmm\i, (64 * \i)(%rsi)
    .endr
    addq       $(512), %rdx
    addq       $(512), %rsi
.endm

.macro GHASH_ZMM_KARA src_reg, src_off, h_reg, h_off, x_off, is_first
    vmovdqu64  \src_off(\src_reg), %zmm11
    vpshufb    %zmm15, %zmm11, %zmm11
    vmovdqu64  \h_off(\h_reg), %zmm13
.if \is_first
    vpxorq     %zmm31, %zmm11, %zmm11
    vpclmulqdq $0x00, %zmm13, %zmm11, %zmm8
    vpclmulqdq $0x11, %zmm13, %zmm11, %zmm9
    vpshufd    $0x4e, %zmm11, %zmm12
    vpxorq     %zmm12, %zmm11, %zmm11
    vpclmulqdq $0x00, \x_off(%rsp), %zmm11, %zmm10
.else
    vpclmulqdq $0x00, %zmm13, %zmm11, %zmm12
    vpxorq     %zmm12, %zmm8, %zmm8
    vpclmulqdq $0x11, %zmm13, %zmm11, %zmm12
    vpxorq     %zmm12, %zmm9, %zmm9
    vpshufd    $0x4e, %zmm11, %zmm12
    vpxorq     %zmm12, %zmm11, %zmm11
    vpclmulqdq $0x00, \x_off(%rsp), %zmm11, %zmm12
    vpxorq     %zmm12, %zmm10, %zmm10
.endif
.endm

/*
 * Precompute H^32..H^17 -> 0..255(%rsp), X(H^32..H^17) -> 256..511(%rsp),
 * X(H^16..H^1) -> 512..767(%rsp). Uses zmm0..5, zmm10.
 */
.macro PRECOMPUTE_H32_ZMM
    vbroadcasti32x4 256(%rdi), %zmm10
    .irp idx,0,1,2,3
    vmovdqu64  (256 + 64 * \idx)(%rdi), %zmm0
    vpshufd    $(0x4e), %zmm0, %zmm1
    vpxorq     %zmm1, %zmm0, %zmm1
    vmovdqa64  %zmm1, (512 + 64 * \idx)(%rsp)
    GMUL_ZMM4  0, 10, 0, 1, 2, 3, 4
    vmovdqa64  %zmm0, (64 * \idx)(%rsp)
    vpshufd    $(0x4e), %zmm0, %zmm1
    vpxorq     %zmm1, %zmm0, %zmm1
    vmovdqa64  %zmm1, (256 + 64 * \idx)(%rsp)
    .endr
.endm

/* Stitched 32-block ZMM VAES + 32-block Karatsuba GHASH + single reduction. */
.macro STITCH32_ZMM_KARA src_reg, src_base, lbl_s, lbl_d
    CTR32_ZMM_INIT \lbl_s, \lbl_d
    ZMM8_RND   17
    GHASH_ZMM_KARA \src_reg, (\src_base +   0), %rsp,   0, 256, 1
    ZMM8_RND   18
    GHASH_ZMM_KARA \src_reg, (\src_base +  64), %rsp,  64, 320, 0
    ZMM8_RND   19
    GHASH_ZMM_KARA \src_reg, (\src_base + 128), %rsp, 128, 384, 0
    ZMM8_RND   20
    GHASH_ZMM_KARA \src_reg, (\src_base + 192), %rsp, 192, 448, 0
    ZMM8_RND   21
    GHASH_ZMM_KARA \src_reg, (\src_base + 256), %rdi, 256, 512, 0
    ZMM8_RND   22
    GHASH_ZMM_KARA \src_reg, (\src_base + 320), %rdi, 320, 576, 0
    ZMM8_RND   23
    GHASH_ZMM_KARA \src_reg, (\src_base + 384), %rdi, 384, 640, 0
    ZMM8_RND   24
    GHASH_ZMM_KARA \src_reg, (\src_base + 448), %rdi, 448, 704, 0
    ZMM8_RND   25
    vpternlogq $0x96, %zmm8, %zmm9, %zmm10
    HXOR_ZMM   8, 11
    ZMM8_RND   26
    HXOR_ZMM   9, 12
    ZMM8_RND   27
    HXOR_ZMM   10, 11
    vpslldq    $8, %xmm10, %xmm11
    vpsrldq    $8, %xmm10, %xmm12
    vpxord     %xmm11, %xmm8, %xmm8
    vpxord     %xmm12, %xmm9, %xmm9
    ZMM8_RND   28
    REDUCE_128_EVEX 9, 8, 31, 11, 12
    ZMM8_RND   29
    ZMM8_FINISH
.endm

/*
 * Macros using only volatile ZMMs (zmm0..5, zmm16..31).
 * Layout: zmm16..19=s0..3, zmm20..23=p0..3, zmm24..26=glo/ghi/gmid,
 *         zmm27=gx, zmm28=hcur, zmm29=t1, zmm30=c0(BE), zmm31=acc_ref,
 *         zmm0=bswap, zmm1=rk0, zmm2=rk14, zmm3=rk_tmp, xmm4=j0_mask,
 *         zmm5=ctr_bswap/tmp.
 */

.macro VOL4_RND r
    vbroadcasti32x4 (16 * \r)(%rdi), %zmm3
    vaesenc    %zmm3, %zmm16, %zmm16
    vaesenc    %zmm3, %zmm17, %zmm17
    vaesenc    %zmm3, %zmm18, %zmm18
    vaesenc    %zmm3, %zmm19, %zmm19
.endm

.macro CTR16_VOL_INIT d0, d1, d2, d3, lbl_s, lbl_d
    cmpb       $236, %r10b
    ja         \lbl_s
    vpaddb     .L_be4(%rip),  %zmm30, %zmm\d1
    vpaddb     .L_be8(%rip),  %zmm30, %zmm\d2
    vpaddb     .L_be12(%rip), %zmm30, %zmm\d3
    vpxorq     %zmm1, %zmm30,   %zmm\d0
    vpxorq     %zmm1, %zmm\d1,  %zmm\d1
    vpxorq     %zmm1, %zmm\d2,  %zmm\d2
    vpxorq     %zmm1, %zmm\d3,  %zmm\d3
    vpaddb     .L_be16(%rip), %zmm30, %zmm30
    addl       $16, %r10d
    jmp        \lbl_d
\lbl_s:
    vpshufb    %zmm5, %zmm30, %zmm30
    vpaddd     .L_inc4(%rip),  %zmm30, %zmm\d1
    vpaddd     .L_inc8(%rip),  %zmm30, %zmm\d2
    vpaddd     .L_inc12(%rip), %zmm30, %zmm\d3
    vpshufb    %zmm5, %zmm30,   %zmm\d0
    vpxorq     %zmm1, %zmm\d0,  %zmm\d0
    vpshufb    %zmm5, %zmm\d1,  %zmm\d1
    vpxorq     %zmm1, %zmm\d1,  %zmm\d1
    vpshufb    %zmm5, %zmm\d2,  %zmm\d2
    vpxorq     %zmm1, %zmm\d2,  %zmm\d2
    vpshufb    %zmm5, %zmm\d3,  %zmm\d3
    vpxorq     %zmm1, %zmm\d3,  %zmm\d3
    vpaddd     .L_inc16(%rip), %zmm30, %zmm30
    vpshufb    %zmm5, %zmm30, %zmm30
    addl       $16, %r10d
\lbl_d:
.endm

/* Interleaved 16-block AES + schoolbook GHASH on zmm20..23. */
.macro STITCH16_VOL_REGS
    vpshufb    %zmm0, %zmm20, %zmm27
    vpxorq     %zmm31, %zmm27, %zmm27
    vmovdqu64  256(%rdi), %zmm28
    VOL4_RND   1
    vpclmulqdq $(0x00), %zmm28, %zmm27, %zmm24
    vpclmulqdq $(0x11), %zmm28, %zmm27, %zmm25
    VOL4_RND   2
    vpclmulqdq $(0x01), %zmm28, %zmm27, %zmm26
    vpclmulqdq $(0x10), %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm26, %zmm26

    vpshufb    %zmm0, %zmm21, %zmm27
    vmovdqu64  320(%rdi), %zmm28
    VOL4_RND   3
    vpclmulqdq $(0x00), %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm24, %zmm24
    vpclmulqdq $(0x11), %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm25, %zmm25
    VOL4_RND   4
    vpclmulqdq $(0x01), %zmm28, %zmm27, %zmm29
    vpclmulqdq $(0x10), %zmm28, %zmm27, %zmm28
    vpternlogq $(0x96), %zmm28, %zmm29, %zmm26

    vpshufb    %zmm0, %zmm22, %zmm27
    vmovdqu64  384(%rdi), %zmm28
    VOL4_RND   5
    vpclmulqdq $(0x00), %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm24, %zmm24
    vpclmulqdq $(0x11), %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm25, %zmm25
    VOL4_RND   6
    vpclmulqdq $(0x01), %zmm28, %zmm27, %zmm29
    vpclmulqdq $(0x10), %zmm28, %zmm27, %zmm28
    vpternlogq $(0x96), %zmm28, %zmm29, %zmm26

    vpshufb    %zmm0, %zmm23, %zmm27
    vmovdqu64  448(%rdi), %zmm28
    VOL4_RND   7
    vpclmulqdq $(0x00), %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm24, %zmm24
    vpclmulqdq $(0x11), %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm25, %zmm25
    VOL4_RND   8
    vpclmulqdq $(0x01), %zmm28, %zmm27, %zmm29
    vpclmulqdq $(0x10), %zmm28, %zmm27, %zmm28
    vpternlogq $(0x96), %zmm28, %zmm29, %zmm26

    VOL4_RND   9
    HXOR_ZMM   24, 27
    VOL4_RND   10
    HXOR_ZMM   25, 28
    VOL4_RND   11
    HXOR_ZMM   26, 29
    vpslldq    $(8), %xmm26, %xmm27
    vpsrldq    $(8), %xmm26, %xmm28
    vpxord     %xmm27, %xmm24, %xmm24
    vpxord     %xmm28, %xmm25, %xmm25
    VOL4_RND   12
    REDUCE_128_EVEX 25, 24, 31, 27, 28
    VOL4_RND   13
.endm

/* 16-block GHASH on zmm20..23 -> xmm31. */
.macro GHASH16_VOL_ADD reg, hoff
    vpshufb    %zmm0, %zmm\reg, %zmm27
    vmovdqu64  \hoff(%rdi), %zmm28
    vpclmulqdq $0x00, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm24, %zmm24
    vpclmulqdq $0x11, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm25, %zmm25
    vpclmulqdq $0x01, %zmm28, %zmm27, %zmm29
    vpclmulqdq $0x10, %zmm28, %zmm27, %zmm28
    vpternlogq $0x96, %zmm28, %zmm29, %zmm26
.endm

.macro GHASH16_VOL_REGS
    vpshufb    %zmm0, %zmm20, %zmm27
    vpxorq     %zmm31, %zmm27, %zmm27
    vmovdqu64  256(%rdi), %zmm28
    vpclmulqdq $(0x00), %zmm28, %zmm27, %zmm24
    vpclmulqdq $(0x11), %zmm28, %zmm27, %zmm25
    vpclmulqdq $(0x01), %zmm28, %zmm27, %zmm26
    vpclmulqdq $(0x10), %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm26, %zmm26
    GHASH16_VOL_ADD 21, 320
    GHASH16_VOL_ADD 22, 384
    GHASH16_VOL_ADD 23, 448
    HXOR_ZMM   24, 27
    HXOR_ZMM   25, 28
    HXOR_ZMM   26, 29
    vpslldq    $(8), %xmm26, %xmm27
    vpsrldq    $(8), %xmm26, %xmm28
    vpxord     %xmm27, %xmm24, %xmm24
    vpxord     %xmm28, %xmm25, %xmm25
    REDUCE_128_EVEX 25, 24, 31, 27, 28
.endm

.macro LOAD_RK15_ZMM
    vbroadcasti32x4   0(%rdi), %zmm16
    vbroadcasti32x4  16(%rdi), %zmm17
    vbroadcasti32x4  32(%rdi), %zmm18
    vbroadcasti32x4  48(%rdi), %zmm19
    vbroadcasti32x4  64(%rdi), %zmm20
    vbroadcasti32x4  80(%rdi), %zmm21
    vbroadcasti32x4  96(%rdi), %zmm22
    vbroadcasti32x4 112(%rdi), %zmm23
    vbroadcasti32x4 128(%rdi), %zmm24
    vbroadcasti32x4 144(%rdi), %zmm25
    vbroadcasti32x4 160(%rdi), %zmm26
    vbroadcasti32x4 176(%rdi), %zmm27
    vbroadcasti32x4 192(%rdi), %zmm28
    vbroadcasti32x4 208(%rdi), %zmm29
    vbroadcasti32x4 224(%rdi), %zmm30
.endm

.macro VOL4_ENC_STORE s0, s1, s2, s3, d0, d1, d2, d3
    vaesenclast %zmm2, %zmm\s0, %zmm\d0
    vpxorq       0(%rdx), %zmm\d0, %zmm\d0
    vmovdqu64  %zmm\d0,   0(%rsi)
    vaesenclast %zmm2, %zmm\s1, %zmm\d1
    vpxorq      64(%rdx), %zmm\d1, %zmm\d1
    vmovdqu64  %zmm\d1,  64(%rsi)
    vaesenclast %zmm2, %zmm\s2, %zmm\d2
    vpxorq     128(%rdx), %zmm\d2, %zmm\d2
    vmovdqu64  %zmm\d2, 128(%rsi)
    vaesenclast %zmm2, %zmm\s3, %zmm\d3
    vpxorq     192(%rdx), %zmm\d3, %zmm\d3
    vmovdqu64  %zmm\d3, 192(%rsi)
.endm

.macro VOL4_DEC_STORE
    vaesenclast %zmm2, %zmm16, %zmm16
    vpxorq     %zmm20, %zmm16, %zmm16
    vmovdqu64  %zmm16,   0(%rsi)
    vaesenclast %zmm2, %zmm17, %zmm17
    vpxorq     %zmm21, %zmm17, %zmm17
    vmovdqu64  %zmm17,  64(%rsi)
    vaesenclast %zmm2, %zmm18, %zmm18
    vpxorq     %zmm22, %zmm18, %zmm18
    vmovdqu64  %zmm18, 128(%rsi)
    vaesenclast %zmm2, %zmm19, %zmm19
    vpxorq     %zmm23, %zmm19, %zmm19
    vmovdqu64  %zmm19, 192(%rsi)
.endm

/*
 * turkey_aes256gcm_init_vaes(aes256gcm_key_impl_t *k, const uint8_t rk[32])
 * No stack; volatile registers only.
 */
FUNC_BEGIN(turkey_aes256gcm_init_vaes)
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

    /* Reflected H scaled by x mod P^*(x) -> xmm16 = H^1. */
    vpshufb    .L_bswap(%rip), %xmm2, %xmm2
    vpsrad     $31, %xmm2, %xmm3
    vpshufd    $0xff, %xmm3, %xmm3
    vpand      .L_poly(%rip), %xmm3, %xmm3
    vpsllq     $1, %xmm2, %xmm4
    vpsrlq     $63, %xmm2, %xmm5
    vpslldq    $8, %xmm5, %xmm5
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vmovdqa64  %xmm4, %xmm16

    /* Depth-4 ZMM power tree: H^2 -> [H^4..H^1] -> [H^8..H^5] -> [H^16..H^9]. */
    GMUL_128_EVEX 16, 16, 17, 0, 1, 2
    vinserti32x4 $1, %xmm16, %ymm17, %ymm18
    vshufi32x4 $0x00, %ymm17, %ymm17, %ymm19
    GMUL_YMM2_EVEX 18, 19, 19, 0, 1, 2, 3
    vinserti64x4 $1, %ymm18, %zmm19, %zmm20
    vmovdqu64  %zmm20, 448(ARG1)

    vshufi32x4 $0x00, %zmm19, %zmm19, %zmm22
    GMUL_ZMM4  20, 22, 21, 0, 1, 2, 3
    vmovdqu64  %zmm21, 384(ARG1)

    vshufi32x4 $0x00, %zmm21, %zmm21, %zmm22
    GMUL_ZMM4  20, 22, 20, 0, 1, 2, 3
    vmovdqu64  %zmm20, 320(ARG1)
    GMUL_ZMM4  21, 22, 21, 0, 1, 2, 3
    vmovdqu64  %zmm21, 256(ARG1)

    WIPE_VOL_ZMMS
    vzeroupper
    ret
FUNC_END(turkey_aes256gcm_init_vaes)

/*
 * turkey_ghash_update_vaes(k, acc, blocks, num_blocks)
 * No stack; volatile registers only. H^16..H^1 are loaded in zmm16..19.
 */
FUNC_BEGIN(turkey_ghash_update_vaes)
    testq      ARG4, ARG4
    jz         .L_gz_ret
    vmovdqa64  .L_bswap(%rip), %zmm0
    vmovdqu64  (ARG2), %xmm31
    vpshufb    %xmm0, %xmm31, %xmm31

    cmpq       $16, ARG4
    jb         .L_gz_tail
    vmovdqu64  256(ARG1), %zmm16
    vmovdqu64  320(ARG1), %zmm17
    vmovdqu64  384(ARG1), %zmm18
    vmovdqu64  448(ARG1), %zmm19
.p2align 5
.L_gz_l16:
    vmovdqu64    0(ARG3), %zmm20
    vpshufb    %zmm0, %zmm20, %zmm20
    vpxorq     %zmm31, %zmm20, %zmm20
    vpclmulqdq $0x00, %zmm16, %zmm20, %zmm1
    vpclmulqdq $0x11, %zmm16, %zmm20, %zmm2
    vpclmulqdq $0x01, %zmm16, %zmm20, %zmm3
    vpclmulqdq $0x10, %zmm16, %zmm20, %zmm4
    vpxorq     %zmm4, %zmm3, %zmm3

    vmovdqu64   64(ARG3), %zmm20
    vpshufb    %zmm0, %zmm20, %zmm20
    vpclmulqdq $0x00, %zmm17, %zmm20, %zmm4
    vpxorq     %zmm4, %zmm1, %zmm1
    vpclmulqdq $0x11, %zmm17, %zmm20, %zmm4
    vpxorq     %zmm4, %zmm2, %zmm2
    vpclmulqdq $0x01, %zmm17, %zmm20, %zmm4
    vpclmulqdq $0x10, %zmm17, %zmm20, %zmm5
    vpternlogq $0x96, %zmm5, %zmm4, %zmm3
    vmovdqu64  128(ARG3), %zmm20
    vpshufb    %zmm0, %zmm20, %zmm20
    vpclmulqdq $0x00, %zmm18, %zmm20, %zmm4
    vpxorq     %zmm4, %zmm1, %zmm1
    vpclmulqdq $0x11, %zmm18, %zmm20, %zmm4
    vpxorq     %zmm4, %zmm2, %zmm2
    vpclmulqdq $0x01, %zmm18, %zmm20, %zmm4
    vpclmulqdq $0x10, %zmm18, %zmm20, %zmm5
    vpternlogq $0x96, %zmm5, %zmm4, %zmm3
    vmovdqu64  192(ARG3), %zmm20
    vpshufb    %zmm0, %zmm20, %zmm20
    vpclmulqdq $0x00, %zmm19, %zmm20, %zmm4
    vpxorq     %zmm4, %zmm1, %zmm1
    vpclmulqdq $0x11, %zmm19, %zmm20, %zmm4
    vpxorq     %zmm4, %zmm2, %zmm2
    vpclmulqdq $0x01, %zmm19, %zmm20, %zmm4
    vpclmulqdq $0x10, %zmm19, %zmm20, %zmm5
    vpternlogq $0x96, %zmm5, %zmm4, %zmm3

    HXOR_ZMM   1, 4
    HXOR_ZMM   2, 5
    HXOR_ZMM   3, 20
    vpslldq    $8, %xmm3, %xmm4
    vpsrldq    $8, %xmm3, %xmm5
    vpxord     %xmm4, %xmm1, %xmm1
    vpxord     %xmm5, %xmm2, %xmm2
    REDUCE_128_EVEX 2, 1, 31, 4, 5
    addq       $256, ARG3
    subq       $16, ARG4
    cmpq       $16, ARG4
    jae        .L_gz_l16

.L_gz_tail:
    testq      ARG4, ARG4
    jz         .L_gz_store
    movq       ARG4, %rax
    negq       %rax
    shlq       $4, %rax
    leaq       512(ARG1, %rax), %r10
    vpxorq     %zmm1, %zmm1, %zmm1
    vpxorq     %zmm2, %zmm2, %zmm2
    vpxorq     %zmm3, %zmm3, %zmm3
.L_gz_t4:
    cmpq       $4, ARG4
    jb         .L_gz_t13
    vmovdqu64  (ARG3), %zmm20
    vpshufb    %zmm0, %zmm20, %zmm20
    vpxorq     %zmm31, %zmm20, %zmm20
    vpxorq     %zmm31, %zmm31, %zmm31
    vmovdqu64  (%r10), %zmm21
    vpclmulqdq $0x00, %zmm21, %zmm20, %zmm4
    vpxorq     %zmm4, %zmm1, %zmm1
    vpclmulqdq $0x11, %zmm21, %zmm20, %zmm4
    vpxorq     %zmm4, %zmm2, %zmm2
    vpclmulqdq $0x01, %zmm21, %zmm20, %zmm4
    vpclmulqdq $0x10, %zmm21, %zmm20, %zmm5
    vpternlogq $0x96, %zmm5, %zmm4, %zmm3
    addq       $64, ARG3
    addq       $64, %r10
    subq       $4, ARG4
    jmp        .L_gz_t4
.L_gz_t13:
    testq      ARG4, ARG4
    jz         .L_gz_tred
    /* 1..3 remaining blocks: qword mask = (1 << (2 * n)) - 1 in k1. */
    leal       (ARG4, ARG4), %eax
    movl       $-1, %r11d
    bzhil      %eax, %r11d, %r11d
    kmovw      %r11d, %k1
    vmovdqu64  (ARG3), %zmm20{%k1}{z}
    vpshufb    %zmm0, %zmm20, %zmm20
    vpxorq     %zmm31, %zmm20, %zmm20
    vmovdqu64  (%r10), %zmm21{%k1}{z}
    vpclmulqdq $0x00, %zmm21, %zmm20, %zmm4
    vpxorq     %zmm4, %zmm1, %zmm1
    vpclmulqdq $0x11, %zmm21, %zmm20, %zmm4
    vpxorq     %zmm4, %zmm2, %zmm2
    vpclmulqdq $0x01, %zmm21, %zmm20, %zmm4
    vpclmulqdq $0x10, %zmm21, %zmm20, %zmm5
    vpternlogq $0x96, %zmm5, %zmm4, %zmm3
.L_gz_tred:
    HXOR_ZMM   1, 4
    HXOR_ZMM   2, 5
    HXOR_ZMM   3, 20
    vpslldq    $8, %xmm3, %xmm4
    vpsrldq    $8, %xmm3, %xmm5
    vpxord     %xmm4, %xmm1, %xmm1
    vpxord     %xmm5, %xmm2, %xmm2
    REDUCE_128_EVEX 2, 1, 31, 4, 5

.L_gz_store:
    vpshufb    %xmm0, %xmm31, %xmm31
    vmovdqu64  %xmm31, (ARG2)
    WIPE_VOL_ZMMS
    vzeroupper
.L_gz_ret:
    ret
FUNC_END(turkey_ghash_update_vaes)

/*
 * 1..15 block tail for ctr_ghash_enc/dec_vaes.
 * No stack; volatile registers only (zmm0..5, zmm16..31).
 * Input: rdi=k, rsi=out, rdx=in, rcx=nblks (1..15), zmm30=BE ctr0,
 *        xmm31=acc_ref, zmm0=bswap, zmm1=rk0, zmm2=rk14, zmm5=ctr_bswap.
 */
.macro CTR_TAIL_ZMM_VOL pfx, is_dec
    movq       %rcx, %rax
    negq       %rax
    shlq       $4, %rax
    leaq       512(%rdi, %rax), %r11
    vpxorq     %zmm24, %zmm24, %zmm24
    vpxorq     %zmm25, %zmm25, %zmm25
    vpxorq     %zmm26, %zmm26, %zmm26
    /* Convert xmm30 (BE single block) to LE 4-block zmm30 = [c..c+3]. */
    vpshufb    %xmm5, %xmm30, %xmm30
    vshufi32x4 $0x00, %zmm30, %zmm30, %zmm30
    vpaddd     .L_add0123(%rip), %zmm30, %zmm30
\pfx\()_zt4:
    cmpq       $4, %rcx
    jb         \pfx\()_zt13
    vpshufb    %zmm5, %zmm30, %zmm16
    vpaddd     .L_inc4(%rip), %zmm30, %zmm30
    vpxorq     %zmm1, %zmm16, %zmm16
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti32x4 (16 * \r)(%rdi), %zmm3
    vaesenc    %zmm3, %zmm16, %zmm16
    .endr
    vaesenclast %zmm2, %zmm16, %zmm16
    vmovdqu64  (%rdx), %zmm27
    vpxorq     %zmm27, %zmm16, %zmm16
    vmovdqu64  %zmm16, (%rsi)
.if \is_dec
    vpshufb    %zmm0, %zmm27, %zmm27
.else
    vpshufb    %zmm0, %zmm16, %zmm27
.endif
    vpxorq     %zmm31, %zmm27, %zmm27
    vpxorq     %zmm31, %zmm31, %zmm31
    vmovdqu64  (%r11), %zmm28
    vpclmulqdq $0x00, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm24, %zmm24
    vpclmulqdq $0x11, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm25, %zmm25
    vpclmulqdq $0x01, %zmm28, %zmm27, %zmm29
    vpclmulqdq $0x10, %zmm28, %zmm27, %zmm28
    vpternlogq $0x96, %zmm28, %zmm29, %zmm26
    addq       $64, %rdx
    addq       $64, %rsi
    addq       $64, %r11
    subq       $4, %rcx
    jmp        \pfx\()_zt4
\pfx\()_zt13:
    testq      %rcx, %rcx
    jz         \pfx\()_ztred
    /* 1..3 blocks via qword mask k1 = (1 << (2 * rcx)) - 1. */
    vpshufb    %zmm5, %zmm30, %zmm16
    /* Advance scalar lane 0 of LE zmm30 by rcx (1..3) for final ctr writeback. */
    movq       %rcx, %rax
\pfx\()_zadv:
    vpaddd     .L_inc1(%rip), %xmm30, %xmm30
    decq       %rax
    jnz        \pfx\()_zadv
    vpxorq     %zmm1, %zmm16, %zmm16
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti32x4 (16 * \r)(%rdi), %zmm3
    vaesenc    %zmm3, %zmm16, %zmm16
    .endr
    vaesenclast %zmm2, %zmm16, %zmm16
    leal       (%rcx, %rcx), %eax
    movl       $-1, %r10d
    bzhil      %eax, %r10d, %r10d
    kmovw      %r10d, %k1
    vmovdqu64  (%rdx), %zmm27{%k1}{z}
    vpxorq     %zmm27, %zmm16, %zmm16
    vmovdqu64  %zmm16, (%rsi){%k1}
.if \is_dec
    vpshufb    %zmm0, %zmm27, %zmm27
.else
    vmovdqu64  %zmm16, %zmm27{%k1}{z}
    vpshufb    %zmm0, %zmm27, %zmm27
.endif
    vpxorq     %zmm31, %zmm27, %zmm27
    vmovdqu64  (%r11), %zmm28{%k1}{z}
    vpclmulqdq $0x00, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm24, %zmm24
    vpclmulqdq $0x11, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm25, %zmm25
    vpclmulqdq $0x01, %zmm28, %zmm27, %zmm29
    vpclmulqdq $0x10, %zmm28, %zmm27, %zmm28
    vpternlogq $0x96, %zmm28, %zmm29, %zmm26
\pfx\()_ztred:
    vpshufb    %xmm5, %xmm30, %xmm30
    HXOR_ZMM   24, 27
    HXOR_ZMM   25, 28
    HXOR_ZMM   26, 29
    vpslldq    $8, %xmm26, %xmm27
    vpsrldq    $8, %xmm26, %xmm28
    vpxord     %xmm27, %xmm24, %xmm24
    vpxord     %xmm28, %xmm25, %xmm25
    REDUCE_128_EVEX 25, 24, 31, 27, 28
.endm

/* Frame wipe helper for 64B-aligned large ZMM frames */
#if ABI_WIN64
#define V512_LG_FRAME 1024
#else
#define V512_LG_FRAME 832
#endif

.macro WIPE_V512_FRAME bytes
    vpxor      %xmm0, %xmm0, %xmm0
    .set _zoff, 0
    .rept (\bytes / 64)
    vmovdqa64  %zmm0, _zoff(%rsp)
    .set _zoff, _zoff + 64
    .endr
    WIPE_VOL_ZMMS
#if !ABI_WIN64
    .irp r,6,7,8,9,10,11,12,13,14,15
    vpxor      %xmm\r, %xmm\r, %xmm\r
    .endr
#endif
.endm

/* turkey_aes256gcm_ctr_ghash_enc_vaes(k, ct, pt, num_blocks, ctr_be, acc) */
FUNC_BEGIN(turkey_aes256gcm_ctr_ghash_enc_vaes)
    testq      ARG4, ARG4
    jz         .L_z5e_ret0
    cmpq       $96, ARG4
    jae        .L_z5e_large

    /* 1..95 blocks (16..1520 B): volatile registers only. */
#if ABI_WIN64
    pushq      %rdi
    pushq      %rsi
    movq       %rcx, %rdi
    movq       %rdx, %rsi
    movq       %r8,  %rdx
    movq       %r9,  %rcx
    movq       56(%rsp), %r8
    movq       64(%rsp), %r9
#endif
    vmovdqa64  .L_bswap(%rip), %zmm0
    vmovdqa64  .L_ctr_bswap(%rip), %zmm5
    vbroadcasti32x4   0(%rdi), %zmm1
    vbroadcasti32x4 224(%rdi), %zmm2
    vmovdqu64  (%r9), %xmm31
    vpshufb    %xmm0, %xmm31, %xmm31
    movl       12(%r8), %r10d
    bswapl     %r10d
    vmovdqu64  (%r8), %xmm30
    cmpq       $16, %rcx
    jb         .L_z5e_sm_tail

    /* Build BE 4-block zmm30 = [ctr..ctr+3]. */
    vpshufb    %xmm5, %xmm30, %xmm30
    vshufi32x4 $0x00, %zmm30, %zmm30, %zmm30
    vpaddd     .L_add0123(%rip), %zmm30, %zmm30
    vpshufb    %zmm5, %zmm30, %zmm30

    CTR16_VOL_INIT 20, 21, 22, 23, .L_z5e_sp_s, .L_z5e_sp_d
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti32x4 (16 * \r)(%rdi), %zmm3
    vaesenc    %zmm3, %zmm20, %zmm20
    vaesenc    %zmm3, %zmm21, %zmm21
    vaesenc    %zmm3, %zmm22, %zmm22
    vaesenc    %zmm3, %zmm23, %zmm23
    .endr
    VOL4_ENC_STORE 20, 21, 22, 23, 20, 21, 22, 23
    addq       $256, %rdx
    addq       $256, %rsi
    subq       $16, %rcx
    cmpq       $16, %rcx
    jb         .L_z5e_sm_fin16
.p2align 5
.L_z5e_sm_l16:
    CTR16_VOL_INIT 16, 17, 18, 19, .L_z5e_sl_s, .L_z5e_sl_d
    STITCH16_VOL_REGS
    VOL4_ENC_STORE 16, 17, 18, 19, 20, 21, 22, 23
    addq       $256, %rdx
    addq       $256, %rsi
    subq       $16, %rcx
    cmpq       $16, %rcx
    jae        .L_z5e_sm_l16
.L_z5e_sm_fin16:
    GHASH16_VOL_REGS
.L_z5e_sm_tail:
    testq      %rcx, %rcx
    jz         .L_z5e_sm_done
    CTR_TAIL_ZMM_VOL .L_z5e_s, 0
.L_z5e_sm_done:
    vpshufb    %xmm0, %xmm31, %xmm31
    vmovdqu64  %xmm31, (%r9)
    vmovdqu64  %xmm30, (%r8)
    WIPE_VOL_ZMMS
    vzeroupper
#if ABI_WIN64
    popq       %rsi
    popq       %rdi
#endif
    ret

    /* 96 blocks and more: 32 blocks at a time. */
.p2align 5
.L_z5e_large:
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
    andq       $-64, %rsp
    subq       $V512_LG_FRAME, %rsp
    SAVE_XMMS_WIN64 832

    vmovdqa64  .L_bswap(%rip), %zmm15
    PRECOMPUTE_H32_ZMM
    LOAD_RK15_ZMM
    vmovdqu64  (%r9), %xmm31
    vpshufb    %xmm15, %xmm31, %xmm31
    movl       12(%r8), %r10d
    bswapl     %r10d
    vmovdqu64  (%r8), %xmm14
    vpshufb    .L_ctr_bswap(%rip), %xmm14, %xmm14
    vshufi32x4 $0x00, %zmm14, %zmm14, %zmm14
    vpaddd     .L_add0123(%rip), %zmm14, %zmm14
    vpshufb    .L_ctr_bswap(%rip), %zmm14, %zmm14

    /* Prologue 32 blocks. */
    CTR32_ZMM_INIT .L_z5e_lp_s, .L_z5e_lp_d
    .irp rk,17,18,19,20,21,22,23,24,25,26,27,28,29
    ZMM8_RND   \rk
    .endr
    ZMM8_FINISH
    subq       $32, %rcx
    cmpq       $32, %rcx
    jb         .L_z5e_lg_fin32
.p2align 5
.L_z5e_lg_l32:
    STITCH32_ZMM_KARA %rsi, -512, .L_z5e_ll_s, .L_z5e_ll_d
    subq       $32, %rcx
    cmpq       $32, %rcx
    jae        .L_z5e_lg_l32

.L_z5e_lg_fin32:
    GHASH_ZMM_KARA %rsi, -512, %rsp,   0, 256, 1
    GHASH_ZMM_KARA %rsi, -448, %rsp,  64, 320, 0
    GHASH_ZMM_KARA %rsi, -384, %rsp, 128, 384, 0
    GHASH_ZMM_KARA %rsi, -320, %rsp, 192, 448, 0
    GHASH_ZMM_KARA %rsi, -256, %rdi, 256, 512, 0
    GHASH_ZMM_KARA %rsi, -192, %rdi, 320, 576, 0
    GHASH_ZMM_KARA %rsi, -128, %rdi, 384, 640, 0
    GHASH_ZMM_KARA %rsi,  -64, %rdi, 448, 704, 0
    vpternlogq $0x96, %zmm8, %zmm9, %zmm10
    HXOR_ZMM   8, 11
    HXOR_ZMM   9, 12
    HXOR_ZMM   10, 11
    vpslldq    $8, %xmm10, %xmm11
    vpsrldq    $8, %xmm10, %xmm12
    vpxord     %xmm11, %xmm8, %xmm8
    vpxord     %xmm12, %xmm9, %xmm9
    REDUCE_128_EVEX 9, 8, 31, 11, 12

    /* Remaining 0..31 blocks using volatile ZMMs (save rk14 before ctr move). */
    vmovdqa64  %zmm30, %zmm2
    vmovdqa64  %zmm14, %zmm30
    vmovdqa64  %zmm15, %zmm0
    vmovdqa64  .L_ctr_bswap(%rip), %zmm5
    vmovdqa64  %zmm16, %zmm1
    cmpq       $16, %rcx
    jb         .L_z5e_lg_t15
    CTR16_VOL_INIT 20, 21, 22, 23, .L_z5e_l16_s, .L_z5e_l16_d
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti32x4 (16 * \r)(%rdi), %zmm3
    vaesenc    %zmm3, %zmm20, %zmm20
    vaesenc    %zmm3, %zmm21, %zmm21
    vaesenc    %zmm3, %zmm22, %zmm22
    vaesenc    %zmm3, %zmm23, %zmm23
    .endr
    VOL4_ENC_STORE 20, 21, 22, 23, 20, 21, 22, 23
    addq       $256, %rdx
    addq       $256, %rsi
    subq       $16, %rcx
    GHASH16_VOL_REGS
.L_z5e_lg_t15:
    testq      %rcx, %rcx
    jz         .L_z5e_lg_done
    CTR_TAIL_ZMM_VOL .L_z5e_l, 0

.L_z5e_lg_done:
    vpshufb    %xmm0, %xmm31, %xmm31
    vmovdqu64  %xmm31, (%r9)
    vmovdqu64  %xmm30, (%r8)

    RESTORE_XMMS_WIN64 832
    WIPE_V512_FRAME V512_LG_FRAME
    vzeroupper
#if ABI_WIN64
    leaq       -16(%rbp), %rsp
    popq       %rsi
    popq       %rdi
#else
    movq       %rbp, %rsp
#endif
    popq       %rbp
.L_z5e_ret0:
    ret
FUNC_END(turkey_aes256gcm_ctr_ghash_enc_vaes)

/* turkey_aes256gcm_ctr_ghash_dec_vaes(k, pt, ct, num_blocks, ctr_be, acc) */
FUNC_BEGIN(turkey_aes256gcm_ctr_ghash_dec_vaes)
    testq      ARG4, ARG4
    jz         .L_z5d_ret0
    cmpq       $96, ARG4
    jae        .L_z5d_large

    /* 1..95 blocks: volatile registers only. */
#if ABI_WIN64
    pushq      %rdi
    pushq      %rsi
    movq       %rcx, %rdi
    movq       %rdx, %rsi
    movq       %r8,  %rdx
    movq       %r9,  %rcx
    movq       56(%rsp), %r8
    movq       64(%rsp), %r9
#endif
    vmovdqa64  .L_bswap(%rip), %zmm0
    vmovdqa64  .L_ctr_bswap(%rip), %zmm5
    vbroadcasti32x4   0(%rdi), %zmm1
    vbroadcasti32x4 224(%rdi), %zmm2
    vmovdqu64  (%r9), %xmm31
    vpshufb    %xmm0, %xmm31, %xmm31
    movl       12(%r8), %r10d
    bswapl     %r10d
    vmovdqu64  (%r8), %xmm30
    cmpq       $16, %rcx
    jb         .L_z5d_sm_tail

    vpshufb    %xmm5, %xmm30, %xmm30
    vshufi32x4 $0x00, %zmm30, %zmm30, %zmm30
    vpaddd     .L_add0123(%rip), %zmm30, %zmm30
    vpshufb    %zmm5, %zmm30, %zmm30
.p2align 5
.L_z5d_sm_l16:
    vmovdqu64    0(%rdx), %zmm20
    vmovdqu64   64(%rdx), %zmm21
    vmovdqu64  128(%rdx), %zmm22
    vmovdqu64  192(%rdx), %zmm23
    CTR16_VOL_INIT 16, 17, 18, 19, .L_z5d_sl_s, .L_z5d_sl_d
    STITCH16_VOL_REGS
    VOL4_DEC_STORE
    addq       $256, %rdx
    addq       $256, %rsi
    subq       $16, %rcx
    cmpq       $16, %rcx
    jae        .L_z5d_sm_l16

.L_z5d_sm_tail:
    testq      %rcx, %rcx
    jz         .L_z5d_sm_done
    CTR_TAIL_ZMM_VOL .L_z5d_s, 1
.L_z5d_sm_done:
    vpshufb    %xmm0, %xmm31, %xmm31
    vmovdqu64  %xmm31, (%r9)
    vmovdqu64  %xmm30, (%r8)
    WIPE_VOL_ZMMS
    vzeroupper
#if ABI_WIN64
    popq       %rsi
    popq       %rdi
#endif
    ret

    /* 96 blocks and more: 32 blocks at a time. */
.p2align 5
.L_z5d_large:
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
    andq       $-64, %rsp
    subq       $V512_LG_FRAME, %rsp
    SAVE_XMMS_WIN64 832

    vmovdqa64  .L_bswap(%rip), %zmm15
    PRECOMPUTE_H32_ZMM
    LOAD_RK15_ZMM
    vmovdqu64  (%r9), %xmm31
    vpshufb    %xmm15, %xmm31, %xmm31
    movl       12(%r8), %r10d
    bswapl     %r10d
    vmovdqu64  (%r8), %xmm14
    vpshufb    .L_ctr_bswap(%rip), %xmm14, %xmm14
    vshufi32x4 $0x00, %zmm14, %zmm14, %zmm14
    vpaddd     .L_add0123(%rip), %zmm14, %zmm14
    vpshufb    .L_ctr_bswap(%rip), %zmm14, %zmm14

.p2align 5
.L_z5d_lg_l32:
    STITCH32_ZMM_KARA %rdx, 0, .L_z5d_ll_s, .L_z5d_ll_d
    subq       $32, %rcx
    cmpq       $32, %rcx
    jae        .L_z5d_lg_l32

    /* Remaining 0..31 blocks using volatile ZMMs. */
    vmovdqa64  %zmm30, %zmm2
    vmovdqa64  %zmm14, %zmm30
    vmovdqa64  %zmm15, %zmm0
    vmovdqa64  .L_ctr_bswap(%rip), %zmm5
    vmovdqa64  %zmm16, %zmm1
    cmpq       $16, %rcx
    jb         .L_z5d_lg_t15
    vmovdqu64    0(%rdx), %zmm20
    vmovdqu64   64(%rdx), %zmm21
    vmovdqu64  128(%rdx), %zmm22
    vmovdqu64  192(%rdx), %zmm23
    CTR16_VOL_INIT 16, 17, 18, 19, .L_z5d_l16_s, .L_z5d_l16_d
    STITCH16_VOL_REGS
    VOL4_DEC_STORE
    addq       $256, %rdx
    addq       $256, %rsi
    subq       $16, %rcx
.L_z5d_lg_t15:
    testq      %rcx, %rcx
    jz         .L_z5d_lg_done
    CTR_TAIL_ZMM_VOL .L_z5d_l, 1

.L_z5d_lg_done:
    vpshufb    %xmm0, %xmm31, %xmm31
    vmovdqu64  %xmm31, (%r9)
    vmovdqu64  %xmm30, (%r8)

    RESTORE_XMMS_WIN64 832
    WIPE_V512_FRAME V512_LG_FRAME
    vzeroupper
#if ABI_WIN64
    leaq       -16(%rbp), %rsp
    popq       %rsi
    popq       %rdi
#else
    movq       %rbp, %rsp
#endif
    popq       %rbp
.L_z5d_ret0:
    ret
FUNC_END(turkey_aes256gcm_ctr_ghash_dec_vaes)

/*
 * Shared body of turkey_aes256gcm_seal_vaes / open_vaes:
 *   - 0..256 B    : volatile registers only, J0 in parallel, masked tail
 *   - 257..2047 B : volatile registers only, 16-block loop + tail
 *   - >= 2048 B   : 32-block loop + tail
 */

/*
 * GHASH of the AAD: aad in %r9, len in %r11 -> acc_ref in xmm31. No stack.
 * Requires zmm0 = bswap; clobbers %r9, %r11, %rax, %r10, zmm16..26, k1, k2.
 */
.macro GHASH_AAD_ZMM pfx
    vpxord     %xmm31, %xmm31, %xmm31
    testq      %r11, %r11
    jz         \pfx\()_ad_done
    cmpq       $16, %r11
    ja         \pfx\()_ad_gt16
    /* 1..16 B AAD (covers the 13 B of TLS 1.3): one 128-bit multiply. */
    je         \pfx\()_ad_eq16
    movl       $-1, %eax
    bzhil      %r11d, %eax, %eax
    kmovw      %eax, %k1
    vmovdqu8   (%r9), %xmm20{%k1}{z}
    jmp        \pfx\()_ad_m16
\pfx\()_ad_eq16:
    vmovdqu64  (%r9), %xmm20
\pfx\()_ad_m16:
    vpshufb    %xmm0, %xmm20, %xmm20
    vmovdqu64  496(%rdi), %xmm21
    GMUL_128_EVEX 20, 21, 31, 24, 25, 26
    jmp        \pfx\()_ad_done
\pfx\()_ad_gt16:
    cmpq       $256, %r11
    jb         \pfx\()_ad_tail
    vmovdqu64  256(%rdi), %zmm16
    vmovdqu64  320(%rdi), %zmm17
    vmovdqu64  384(%rdi), %zmm18
    vmovdqu64  448(%rdi), %zmm19
.p2align 5
\pfx\()_ad_l16:
    vmovdqu64    0(%r9), %zmm20
    vpshufb    %zmm0, %zmm20, %zmm20
    vpxorq     %zmm31, %zmm20, %zmm20
    vpclmulqdq $0x00, %zmm16, %zmm20, %zmm24
    vpclmulqdq $0x11, %zmm16, %zmm20, %zmm25
    vpclmulqdq $0x01, %zmm16, %zmm20, %zmm26
    vpclmulqdq $0x10, %zmm16, %zmm20, %zmm21
    vpxorq     %zmm21, %zmm26, %zmm26
    vmovdqu64   64(%r9), %zmm20
    vpshufb    %zmm0, %zmm20, %zmm20
    vpclmulqdq $0x00, %zmm17, %zmm20, %zmm21
    vpxorq     %zmm21, %zmm24, %zmm24
    vpclmulqdq $0x11, %zmm17, %zmm20, %zmm21
    vpxorq     %zmm21, %zmm25, %zmm25
    vpclmulqdq $0x01, %zmm17, %zmm20, %zmm21
    vpclmulqdq $0x10, %zmm17, %zmm20, %zmm22
    vpternlogq $0x96, %zmm22, %zmm21, %zmm26
    vmovdqu64  128(%r9), %zmm20
    vpshufb    %zmm0, %zmm20, %zmm20
    vpclmulqdq $0x00, %zmm18, %zmm20, %zmm21
    vpxorq     %zmm21, %zmm24, %zmm24
    vpclmulqdq $0x11, %zmm18, %zmm20, %zmm21
    vpxorq     %zmm21, %zmm25, %zmm25
    vpclmulqdq $0x01, %zmm18, %zmm20, %zmm21
    vpclmulqdq $0x10, %zmm18, %zmm20, %zmm22
    vpternlogq $0x96, %zmm22, %zmm21, %zmm26
    vmovdqu64  192(%r9), %zmm20
    vpshufb    %zmm0, %zmm20, %zmm20
    vpclmulqdq $0x00, %zmm19, %zmm20, %zmm21
    vpxorq     %zmm21, %zmm24, %zmm24
    vpclmulqdq $0x11, %zmm19, %zmm20, %zmm21
    vpxorq     %zmm21, %zmm25, %zmm25
    vpclmulqdq $0x01, %zmm19, %zmm20, %zmm21
    vpclmulqdq $0x10, %zmm19, %zmm20, %zmm22
    vpternlogq $0x96, %zmm22, %zmm21, %zmm26
    HXOR_ZMM   24, 21
    HXOR_ZMM   25, 22
    HXOR_ZMM   26, 20
    vpslldq    $8, %xmm26, %xmm21
    vpsrldq    $8, %xmm26, %xmm22
    vpxord     %xmm21, %xmm24, %xmm24
    vpxord     %xmm22, %xmm25, %xmm25
    REDUCE_128_EVEX 25, 24, 31, 21, 22
    addq       $256, %r9
    subq       $256, %r11
    cmpq       $256, %r11
    jae        \pfx\()_ad_l16

\pfx\()_ad_tail:
    testq      %r11, %r11
    jz         \pfx\()_ad_done
    leaq       15(%r11), %rax
    shrq       $4, %rax
    negq       %rax
    shlq       $4, %rax
    leaq       512(%rdi, %rax), %r10
    vpxorq     %zmm24, %zmm24, %zmm24
    vpxorq     %zmm25, %zmm25, %zmm25
    vpxorq     %zmm26, %zmm26, %zmm26
\pfx\()_ad_t4:
    cmpq       $64, %r11
    jb         \pfx\()_ad_part
    vmovdqu64  (%r9), %zmm20
    vpshufb    %zmm0, %zmm20, %zmm20
    vpxorq     %zmm31, %zmm20, %zmm20
    vpxorq     %zmm31, %zmm31, %zmm31
    vmovdqu64  (%r10), %zmm21
    vpclmulqdq $0x00, %zmm21, %zmm20, %zmm22
    vpxorq     %zmm22, %zmm24, %zmm24
    vpclmulqdq $0x11, %zmm21, %zmm20, %zmm22
    vpxorq     %zmm22, %zmm25, %zmm25
    vpclmulqdq $0x01, %zmm21, %zmm20, %zmm22
    vpclmulqdq $0x10, %zmm21, %zmm20, %zmm23
    vpternlogq $0x96, %zmm23, %zmm22, %zmm26
    addq       $64, %r9
    addq       $64, %r10
    subq       $64, %r11
    jmp        \pfx\()_ad_t4
\pfx\()_ad_part:
    testq      %r11, %r11
    jz         \pfx\()_ad_red
    movq       $-1, %rax
    bzhiq      %r11, %rax, %rax
    kmovq      %rax, %k1
    leaq       15(%r11), %rax
    shrq       $4, %rax
    addq       %rax, %rax
    movl       $-1, %r11d
    bzhil      %eax, %r11d, %r11d
    kmovw      %r11d, %k2
    vmovdqu8   (%r9), %zmm20{%k1}{z}
    vpshufb    %zmm0, %zmm20, %zmm20
    vpxorq     %zmm31, %zmm20, %zmm20
    vmovdqu64  (%r10), %zmm21{%k2}{z}
    vpclmulqdq $0x00, %zmm21, %zmm20, %zmm22
    vpxorq     %zmm22, %zmm24, %zmm24
    vpclmulqdq $0x11, %zmm21, %zmm20, %zmm22
    vpxorq     %zmm22, %zmm25, %zmm25
    vpclmulqdq $0x01, %zmm21, %zmm20, %zmm22
    vpclmulqdq $0x10, %zmm21, %zmm20, %zmm23
    vpternlogq $0x96, %zmm23, %zmm22, %zmm26
\pfx\()_ad_red:
    HXOR_ZMM   24, 21
    HXOR_ZMM   25, 22
    HXOR_ZMM   26, 20
    vpslldq    $8, %xmm26, %xmm21
    vpsrldq    $8, %xmm26, %xmm22
    vpxord     %xmm21, %xmm24, %xmm24
    vpxord     %xmm22, %xmm25, %xmm25
    REDUCE_128_EVEX 25, 24, 31, 21, 22
\pfx\()_ad_done:
.endm

.macro ONESHOT_TAIL_ZMM_STEP pfx, ks_reg, is_open
    cmpq       $64, %rcx
    jb         \pfx\()_ztp_\ks_reg
    vmovdqu64  (%rdx), %zmm27
    vpxorq     %zmm27, %zmm\ks_reg, %zmm\ks_reg
    vmovdqu64  %zmm\ks_reg, (%rsi)
.if \is_open
    vpshufb    %zmm0, %zmm27, %zmm27
.else
    vpshufb    %zmm0, %zmm\ks_reg, %zmm27
.endif
    vpxorq     %zmm31, %zmm27, %zmm27
    vpxorq     %zmm31, %zmm31, %zmm31
    vmovdqu64  (%r10), %zmm28
    vpclmulqdq $0x00, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm24, %zmm24
    vpclmulqdq $0x11, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm25, %zmm25
    vpclmulqdq $0x01, %zmm28, %zmm27, %zmm29
    vpclmulqdq $0x10, %zmm28, %zmm27, %zmm28
    vpternlogq $0x96, %zmm28, %zmm29, %zmm26
    addq       $64, %rdx
    addq       $64, %rsi
    addq       $64, %r10
    subq       $64, %rcx
    jz         \pfx\()_ztred
.endm

/*
 * Process 1..256 bytes with pre-encrypted keystreams in zmm16..19.
 * Length in %rcx (1..256), acc_ref in xmm31, bswap in zmm0.
 * Uses only volatile ZMMs (preserves xmm4 = j0_mask).
 */
.macro ONESHOT_TAIL_ZMM256 pfx, is_open
    leaq       15(%rcx), %rax
    shrq       $4, %rax
    negq       %rax
    shlq       $4, %rax
    leaq       512(%rdi, %rax), %r10
    vpxorq     %zmm24, %zmm24, %zmm24
    vpxorq     %zmm25, %zmm25, %zmm25
    vpxorq     %zmm26, %zmm26, %zmm26
    ONESHOT_TAIL_ZMM_STEP \pfx, 16, \is_open
    ONESHOT_TAIL_ZMM_STEP \pfx, 17, \is_open
    ONESHOT_TAIL_ZMM_STEP \pfx, 18, \is_open
    ONESHOT_TAIL_ZMM_STEP \pfx, 19, \is_open
    jmp        \pfx\()_ztred
    .irp r,16,17,18,19
\pfx\()_ztp_\r:
    vmovdqa64  %zmm\r, %zmm16
    jmp        \pfx\()_zdo_part
    .endr
\pfx\()_zdo_part:
    /* zmm16 holds 4 keystream blocks; %rcx is 1..63 bytes. */
    movq       $-1, %rax
    bzhiq      %rcx, %rax, %rax
    kmovq      %rax, %k1
    leaq       15(%rcx), %rax
    shrq       $4, %rax
    addq       %rax, %rax
    movl       $-1, %r11d
    bzhil      %eax, %r11d, %r11d
    kmovw      %r11d, %k2
    vmovdqu8   (%rdx), %zmm27{%k1}{z}
    vpxorq     %zmm27, %zmm16, %zmm16
    vmovdqu8   %zmm16, (%rsi){%k1}
.if \is_open
    vpshufb    %zmm0, %zmm27, %zmm27
.else
    vmovdqu8   %zmm16, %zmm27{%k1}{z}
    vpshufb    %zmm0, %zmm27, %zmm27
.endif
    vpxorq     %zmm31, %zmm27, %zmm27
    vmovdqu64  (%r10), %zmm28{%k2}{z}
    vpclmulqdq $0x00, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm24, %zmm24
    vpclmulqdq $0x11, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm25, %zmm25
    vpclmulqdq $0x01, %zmm28, %zmm27, %zmm29
    vpclmulqdq $0x10, %zmm28, %zmm27, %zmm28
    vpternlogq $0x96, %zmm28, %zmm29, %zmm26
\pfx\()_ztred:
    HXOR_ZMM   24, 27
    HXOR_ZMM   25, 28
    HXOR_ZMM   26, 29
    vpslldq    $8, %xmm26, %xmm27
    vpsrldq    $8, %xmm26, %xmm28
    vpxord     %xmm27, %xmm24, %xmm24
    vpxord     %xmm28, %xmm25, %xmm25
    REDUCE_128_EVEX 25, 24, 31, 27, 28
.endm

.macro DEFINE_ONESHOT_VAES fn_name, pfx, is_open
FUNC_BEGIN(\fn_name)
    /* Check the length first: up to 2047 B needs no stack frame and no Win64 xmm saves. */
#if ABI_WIN64
    cmpq       $2048, 64(%rsp)
    jae        \pfx\()_large
    pushq      %r12
    pushq      %r13
    pushq      %rdi
    pushq      %rsi
    /* 4 pushes = 32 B; stack args shifted by +32 -> 72, 80, 88, 96(%rsp). */
    movq       %rcx, %rdi
    movq       %rdx, %rsi
    movq       %r9,  %rax
    movq       72(%rsp), %r9
    movq       80(%rsp), %r12
    movq       88(%rsp), %rdx
    movq       96(%rsp), %r13
#else
    cmpq       $2048, 16(%rsp)
    jae        \pfx\()_large
    pushq      %r12
    pushq      %r13
    /* 2 pushes = 16 B; stack args shifted by +16 -> 24, 32(%rsp). */
    movq       %rdx, %r10
    movq       %rcx, %rax
    movq       %r8,  %r11
    movq       %r9,  %r12
    movq       24(%rsp), %rdx
    movq       32(%rsp), %r13
    movq       %r10, %r8
    movq       %r11, %r9
#endif
    /*
     * 0..2047 B, volatile registers only:
     * rdi=k, rsi=out, rdx=in, r8=tag, r9=aad, r12=aad_len, r13=len, rax=nonce.
     */
    vmovdqa64  .L_bswap(%rip), %zmm0
    /* Build J0 = [nonce, BE(1)] in xmm4 before GHASH_AAD clobbers rax. */
    vmovq      (%rax), %xmm4
    vpinsrd    $2, 8(%rax), %xmm4, %xmm4
    movl       $0x01000000, %r10d
    vpinsrd    $3, %r10d, %xmm4, %xmm4

    movq       %r12, %r11
    GHASH_AAD_ZMM \pfx\()_s

    vbroadcasti32x4   0(%rdi), %zmm1
    vbroadcasti32x4 224(%rdi), %zmm2

    testq      %r13, %r13
    jz         \pfx\()_s_len0

    cmpq       $256, %r13
    ja         \pfx\()_s_med

    /* 1..256 B: encrypt J0 (xmm4) in parallel with the payload. */
    vshufi32x4 $0x00, %zmm4, %zmm4, %zmm16
    vpaddb     .L_be1234(%rip), %zmm16, %zmm16
    cmpq       $64, %r13
    ja         \pfx\()_s_gt64

    /* 1..64 B: zmm16 (4 blks) + xmm4 (J0) in parallel. */
    vpxord     %xmm1, %xmm4, %xmm4
    vpxorq     %zmm1, %zmm16, %zmm16
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti32x4 (16 * \r)(%rdi), %zmm3
    vaesenc    %zmm3, %zmm16, %zmm16
    vaesenc    %xmm3, %xmm4, %xmm4
    .endr
    vaesenclast %zmm2, %zmm16, %zmm16
    vaesenclast %xmm2, %xmm4, %xmm4
    movq       %r13, %rcx
    jmp        \pfx\()_s_tail

\pfx\()_s_gt64:
    cmpq       $128, %r13
    ja         \pfx\()_s_gt128
    /* 65..128 B: zmm16..17 (8 blks) + xmm4 (J0) in parallel. */
    vpaddb     .L_be4(%rip), %zmm16, %zmm17
    vpxord     %xmm1, %xmm4, %xmm4
    vpxorq     %zmm1, %zmm16, %zmm16
    vpxorq     %zmm1, %zmm17, %zmm17
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti32x4 (16 * \r)(%rdi), %zmm3
    vaesenc    %zmm3, %zmm16, %zmm16
    vaesenc    %zmm3, %zmm17, %zmm17
    vaesenc    %xmm3, %xmm4, %xmm4
    .endr
    vaesenclast %zmm2, %zmm16, %zmm16
    vaesenclast %zmm2, %zmm17, %zmm17
    vaesenclast %xmm2, %xmm4, %xmm4
    movq       %r13, %rcx
    jmp        \pfx\()_s_tail

\pfx\()_s_gt128:
    /* 129..256 B: zmm16..19 (up to 16 blks) + xmm4 (J0) in parallel. */
    vpaddb     .L_be4(%rip),  %zmm16, %zmm17
    vpaddb     .L_be8(%rip),  %zmm16, %zmm18
    vpaddb     .L_be12(%rip), %zmm16, %zmm19
    vpxord     %xmm1, %xmm4, %xmm4
    vpxorq     %zmm1, %zmm16, %zmm16
    vpxorq     %zmm1, %zmm17, %zmm17
    vpxorq     %zmm1, %zmm18, %zmm18
    vpxorq     %zmm1, %zmm19, %zmm19
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    VOL4_RND   \r
    vaesenc    %xmm3, %xmm4, %xmm4
    .endr
    vaesenclast %zmm2, %zmm16, %zmm16
    vaesenclast %zmm2, %zmm17, %zmm17
    vaesenclast %zmm2, %zmm18, %zmm18
    vaesenclast %zmm2, %zmm19, %zmm19
    vaesenclast %xmm2, %xmm4, %xmm4
    movq       %r13, %rcx
    jmp        \pfx\()_s_tail

\pfx\()_s_len0:
    vpxord     %xmm1, %xmm4, %xmm4
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vaesenc    (16 * \r)(%rdi), %xmm4, %xmm4
    .endr
    vaesenclast %xmm2, %xmm4, %xmm4
    jmp        \pfx\()_s_fin

\pfx\()_s_med:
    /*
     * 257..2047 B: 16-block loop with volatile registers only.
     * J0 (xmm4) is encrypted during the first 16 blocks.
     */
    vmovdqa64  .L_ctr_bswap(%rip), %zmm5
    vshufi32x4 $0x00, %zmm4, %zmm4, %zmm30
    vpaddb     .L_be1234(%rip), %zmm30, %zmm30
    vpxord     %xmm1, %xmm4, %xmm4

    movl       $2, %r10d
    movq       %r13, %rcx
    shrq       $4, %rcx
.if \is_open
    /* First 16-block chunk, with the AES of J0. */
    vmovdqu64    0(%rdx), %zmm20
    vmovdqu64   64(%rdx), %zmm21
    vmovdqu64  128(%rdx), %zmm22
    vmovdqu64  192(%rdx), %zmm23
    CTR16_VOL_INIT 16, 17, 18, 19, \pfx\()_smp_s, \pfx\()_smp_d
    vpshufb    %zmm0, %zmm20, %zmm27
    vpxorq     %zmm31, %zmm27, %zmm27
    vmovdqu64  256(%rdi), %zmm28
    VOL4_RND   1
    vaesenc    %xmm3, %xmm4, %xmm4
    vpclmulqdq $0x00, %zmm28, %zmm27, %zmm24
    vpclmulqdq $0x11, %zmm28, %zmm27, %zmm25
    VOL4_RND   2
    vaesenc    %xmm3, %xmm4, %xmm4
    vpclmulqdq $0x01, %zmm28, %zmm27, %zmm26
    vpclmulqdq $0x10, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm26, %zmm26
    vpshufb    %zmm0, %zmm21, %zmm27
    vmovdqu64  320(%rdi), %zmm28
    VOL4_RND   3
    vaesenc    %xmm3, %xmm4, %xmm4
    vpclmulqdq $0x00, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm24, %zmm24
    vpclmulqdq $0x11, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm25, %zmm25
    VOL4_RND   4
    vaesenc    %xmm3, %xmm4, %xmm4
    vpclmulqdq $0x01, %zmm28, %zmm27, %zmm29
    vpclmulqdq $0x10, %zmm28, %zmm27, %zmm28
    vpternlogq $0x96, %zmm28, %zmm29, %zmm26
    vpshufb    %zmm0, %zmm22, %zmm27
    vmovdqu64  384(%rdi), %zmm28
    VOL4_RND   5
    vaesenc    %xmm3, %xmm4, %xmm4
    vpclmulqdq $0x00, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm24, %zmm24
    vpclmulqdq $0x11, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm25, %zmm25
    VOL4_RND   6
    vaesenc    %xmm3, %xmm4, %xmm4
    vpclmulqdq $0x01, %zmm28, %zmm27, %zmm29
    vpclmulqdq $0x10, %zmm28, %zmm27, %zmm28
    vpternlogq $0x96, %zmm28, %zmm29, %zmm26
    vpshufb    %zmm0, %zmm23, %zmm27
    vmovdqu64  448(%rdi), %zmm28
    VOL4_RND   7
    vaesenc    %xmm3, %xmm4, %xmm4
    vpclmulqdq $0x00, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm24, %zmm24
    vpclmulqdq $0x11, %zmm28, %zmm27, %zmm29
    vpxorq     %zmm29, %zmm25, %zmm25
    VOL4_RND   8
    vaesenc    %xmm3, %xmm4, %xmm4
    vpclmulqdq $0x01, %zmm28, %zmm27, %zmm29
    vpclmulqdq $0x10, %zmm28, %zmm27, %zmm28
    vpternlogq $0x96, %zmm28, %zmm29, %zmm26
    VOL4_RND   9
    vaesenc    %xmm3, %xmm4, %xmm4
    HXOR_ZMM   24, 27
    VOL4_RND   10
    vaesenc    %xmm3, %xmm4, %xmm4
    HXOR_ZMM   25, 28
    VOL4_RND   11
    vaesenc    %xmm3, %xmm4, %xmm4
    HXOR_ZMM   26, 29
    vpslldq    $8, %xmm26, %xmm27
    vpsrldq    $8, %xmm26, %xmm28
    vpxord     %xmm27, %xmm24, %xmm24
    vpxord     %xmm28, %xmm25, %xmm25
    VOL4_RND   12
    vaesenc    %xmm3, %xmm4, %xmm4
    REDUCE_128_EVEX 25, 24, 31, 27, 28
    VOL4_RND   13
    vaesenc    %xmm3, %xmm4, %xmm4
    vaesenclast %xmm2, %xmm4, %xmm4
    VOL4_DEC_STORE
    addq       $256, %rdx
    addq       $256, %rsi
    subq       $16, %rcx
    cmpq       $16, %rcx
    jb         \pfx\()_sm_rem
.p2align 5
\pfx\()_sm_l16:
    vmovdqu64    0(%rdx), %zmm20
    vmovdqu64   64(%rdx), %zmm21
    vmovdqu64  128(%rdx), %zmm22
    vmovdqu64  192(%rdx), %zmm23
    CTR16_VOL_INIT 16, 17, 18, 19, \pfx\()_sml_s, \pfx\()_sml_d
    STITCH16_VOL_REGS
    VOL4_DEC_STORE
    addq       $256, %rdx
    addq       $256, %rsi
    subq       $16, %rcx
    cmpq       $16, %rcx
    jae        \pfx\()_sm_l16
.else
    CTR16_VOL_INIT 20, 21, 22, 23, \pfx\()_smp_s, \pfx\()_smp_d
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti32x4 (16 * \r)(%rdi), %zmm3
    vaesenc    %zmm3, %zmm20, %zmm20
    vaesenc    %zmm3, %zmm21, %zmm21
    vaesenc    %zmm3, %zmm22, %zmm22
    vaesenc    %zmm3, %zmm23, %zmm23
    vaesenc    %xmm3, %xmm4, %xmm4
    .endr
    vaesenclast %xmm2, %xmm4, %xmm4
    VOL4_ENC_STORE 20, 21, 22, 23, 20, 21, 22, 23
    addq       $256, %rdx
    addq       $256, %rsi
    subq       $16, %rcx
    cmpq       $16, %rcx
    jb         \pfx\()_sm_fin16
.p2align 5
\pfx\()_sm_l16:
    CTR16_VOL_INIT 16, 17, 18, 19, \pfx\()_sml_s, \pfx\()_sml_d
    STITCH16_VOL_REGS
    VOL4_ENC_STORE 16, 17, 18, 19, 20, 21, 22, 23
    addq       $256, %rdx
    addq       $256, %rsi
    subq       $16, %rcx
    cmpq       $16, %rcx
    jae        \pfx\()_sm_l16
\pfx\()_sm_fin16:
    GHASH16_VOL_REGS
.endif
\pfx\()_sm_rem:
    movq       %r13, %rcx
    andq       $255, %rcx
    jz         \pfx\()_s_fin
    CTR16_VOL_INIT 16, 17, 18, 19, \pfx\()_smt_s, \pfx\()_smt_d
    cmpq       $64, %rcx
    ja         \pfx\()_smt_gt64
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti32x4 (16 * \r)(%rdi), %zmm3
    vaesenc    %zmm3, %zmm16, %zmm16
    .endr
    vaesenclast %zmm2, %zmm16, %zmm16
    jmp        \pfx\()_s_tail
\pfx\()_smt_gt64:
    cmpq       $128, %rcx
    ja         \pfx\()_smt_gt128
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti32x4 (16 * \r)(%rdi), %zmm3
    vaesenc    %zmm3, %zmm16, %zmm16
    vaesenc    %zmm3, %zmm17, %zmm17
    .endr
    vaesenclast %zmm2, %zmm16, %zmm16
    vaesenclast %zmm2, %zmm17, %zmm17
    jmp        \pfx\()_s_tail
\pfx\()_smt_gt128:
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    VOL4_RND   \r
    .endr
    vaesenclast %zmm2, %zmm16, %zmm16
    vaesenclast %zmm2, %zmm17, %zmm17
    vaesenclast %zmm2, %zmm18, %zmm18
    vaesenclast %zmm2, %zmm19, %zmm19

\pfx\()_s_tail:
    ONESHOT_TAIL_ZMM256 \pfx\()_st, \is_open

\pfx\()_s_fin:
    shlq       $3, %r13
    shlq       $3, %r12
    vmovq      %r13, %xmm27
    vpinsrq    $1, %r12, %xmm27, %xmm27
    vpxord     %xmm31, %xmm27, %xmm27
    vmovdqu64  496(%rdi), %xmm28
    GMUL_128_EVEX 27, 28, 31, 24, 25, 26
    vpshufb    %xmm0, %xmm31, %xmm31
    vpxord     %xmm4, %xmm31, %xmm31
    vmovdqu64  %xmm31, (%r8)
    WIPE_VOL_ZMMS
    vzeroupper
#if ABI_WIN64
    popq       %rsi
    popq       %rdi
#endif
    popq       %r13
    popq       %r12
    ret

    /* 2048 B and more: 32 blocks at a time. */
.p2align 5
\pfx\()_large:
    pushq      %rbp
    movq       %rsp, %rbp
    pushq      %r12
    pushq      %r13
    pushq      %r14
#if ABI_WIN64
    pushq      %rdi
    pushq      %rsi
    movq       %rcx, %rdi
    movq       %rdx, %rsi
    movq       %r9,  %r14
    movq       48(%rbp), %r9
    movq       56(%rbp), %r12
    movq       64(%rbp), %rdx
    movq       72(%rbp), %r13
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
    andq       $-64, %rsp
    subq       $V512_LG_FRAME, %rsp
    SAVE_XMMS_WIN64 832

    vmovdqa64  .L_bswap(%rip), %zmm0
    movq       %r12, %r11
    GHASH_AAD_ZMM \pfx\()_l

    /* Encrypt J0 -> 768(%rsp); build BE 4-block zmm14 = [nonce, BE(2..5)]. */
    vmovq      (%r14), %xmm14
    vpinsrd    $2, 8(%r14), %xmm14, %xmm14
    movl       $0x01000000, %eax
    vpinsrd    $3, %eax, %xmm14, %xmm14
    vpxor        0(%rdi), %xmm14, %xmm1
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vaesenc    (16 * \r)(%rdi), %xmm1, %xmm1
    .endr
    vaesenclast 224(%rdi), %xmm1, %xmm1
    vmovdqa    %xmm1, 768(%rsp)

    vshufi32x4 $0x00, %zmm14, %zmm14, %zmm14
    vpaddb     .L_be1234(%rip), %zmm14, %zmm14
    vmovdqa64  %zmm0, %zmm15

    PRECOMPUTE_H32_ZMM
    LOAD_RK15_ZMM

    movl       $2, %r10d
    movq       %r13, %rcx
    shrq       $4, %rcx
.if \is_open
.p2align 5
\pfx\()_lg_l32:
    STITCH32_ZMM_KARA %rdx, 0, \pfx\()_ll_s, \pfx\()_ll_d
    subq       $32, %rcx
    cmpq       $32, %rcx
    jae        \pfx\()_lg_l32
.else
    CTR32_ZMM_INIT \pfx\()_lp_s, \pfx\()_lp_d
    .irp rk,17,18,19,20,21,22,23,24,25,26,27,28,29
    ZMM8_RND   \rk
    .endr
    ZMM8_FINISH
    subq       $32, %rcx
    cmpq       $32, %rcx
    jb         \pfx\()_lg_fin32
.p2align 5
\pfx\()_lg_l32:
    STITCH32_ZMM_KARA %rsi, -512, \pfx\()_ll_s, \pfx\()_ll_d
    subq       $32, %rcx
    cmpq       $32, %rcx
    jae        \pfx\()_lg_l32
\pfx\()_lg_fin32:
    GHASH_ZMM_KARA %rsi, -512, %rsp,   0, 256, 1
    GHASH_ZMM_KARA %rsi, -448, %rsp,  64, 320, 0
    GHASH_ZMM_KARA %rsi, -384, %rsp, 128, 384, 0
    GHASH_ZMM_KARA %rsi, -320, %rsp, 192, 448, 0
    GHASH_ZMM_KARA %rsi, -256, %rdi, 256, 512, 0
    GHASH_ZMM_KARA %rsi, -192, %rdi, 320, 576, 0
    GHASH_ZMM_KARA %rsi, -128, %rdi, 384, 640, 0
    GHASH_ZMM_KARA %rsi,  -64, %rdi, 448, 704, 0
    vpternlogq $0x96, %zmm8, %zmm9, %zmm10
    HXOR_ZMM   8, 11
    HXOR_ZMM   9, 12
    HXOR_ZMM   10, 11
    vpslldq    $8, %xmm10, %xmm11
    vpsrldq    $8, %xmm10, %xmm12
    vpxord     %xmm11, %xmm8, %xmm8
    vpxord     %xmm12, %xmm9, %xmm9
    REDUCE_128_EVEX 9, 8, 31, 11, 12
.endif

    /* Remaining 0..511 bytes = (rcx << 4) + (r13 & 15). */
    vmovdqa64  %zmm30, %zmm2
    vmovdqa64  %zmm14, %zmm30
    vmovdqa64  %zmm15, %zmm0
    vmovdqa64  .L_ctr_bswap(%rip), %zmm5
    vmovdqa64  %zmm16, %zmm1

    cmpq       $16, %rcx
    jb         \pfx\()_lg_rem255
.if \is_open
    vmovdqu64    0(%rdx), %zmm20
    vmovdqu64   64(%rdx), %zmm21
    vmovdqu64  128(%rdx), %zmm22
    vmovdqu64  192(%rdx), %zmm23
    CTR16_VOL_INIT 16, 17, 18, 19, \pfx\()_l16_s, \pfx\()_l16_d
    STITCH16_VOL_REGS
    VOL4_DEC_STORE
    addq       $256, %rdx
    addq       $256, %rsi
.else
    CTR16_VOL_INIT 20, 21, 22, 23, \pfx\()_l16_s, \pfx\()_l16_d
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vbroadcasti32x4 (16 * \r)(%rdi), %zmm3
    vaesenc    %zmm3, %zmm20, %zmm20
    vaesenc    %zmm3, %zmm21, %zmm21
    vaesenc    %zmm3, %zmm22, %zmm22
    vaesenc    %zmm3, %zmm23, %zmm23
    .endr
    VOL4_ENC_STORE 20, 21, 22, 23, 20, 21, 22, 23
    addq       $256, %rdx
    addq       $256, %rsi
    GHASH16_VOL_REGS
.endif

\pfx\()_lg_rem255:
    movq       %r13, %rcx
    andq       $255, %rcx
    jz         \pfx\()_lg_fin
    CTR16_VOL_INIT 16, 17, 18, 19, \pfx\()_lrt_s, \pfx\()_lrt_d
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    VOL4_RND   \r
    .endr
    vaesenclast %zmm2, %zmm16, %zmm16
    vaesenclast %zmm2, %zmm17, %zmm17
    vaesenclast %zmm2, %zmm18, %zmm18
    vaesenclast %zmm2, %zmm19, %zmm19
    ONESHOT_TAIL_ZMM256 \pfx\()_lt, \is_open

\pfx\()_lg_fin:
    shlq       $3, %r13
    shlq       $3, %r12
    vmovq      %r13, %xmm27
    vpinsrq    $1, %r12, %xmm27, %xmm27
    vpxord     %xmm31, %xmm27, %xmm27
    vmovdqu64  496(%rdi), %xmm28
    GMUL_128_EVEX 27, 28, 31, 24, 25, 26
    vpshufb    %xmm0, %xmm31, %xmm31
    vpxord     768(%rsp), %xmm31, %xmm31
    vmovdqu64  %xmm31, (%r8)

    RESTORE_XMMS_WIN64 832
    WIPE_V512_FRAME V512_LG_FRAME
    vzeroupper
#if ABI_WIN64
    leaq       -40(%rbp), %rsp
    popq       %rsi
    popq       %rdi
#else
    leaq       -24(%rbp), %rsp
#endif
    popq       %r14
    popq       %r13
    popq       %r12
    popq       %rbp
    ret
FUNC_END(\fn_name)
.endm

DEFINE_ONESHOT_VAES turkey_aes256gcm_seal_vaes, .L_sz5, 0
DEFINE_ONESHOT_VAES turkey_aes256gcm_open_vaes, .L_oz5, 1

NOTE_GNU_STACK
