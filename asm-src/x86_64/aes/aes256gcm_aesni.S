/*
 * aes256gcm_aesni.S - AES-256-GCM baseline with AES-NI and PCLMULQDQ: key setup, block encryption,
 * GHASH, CTR+GHASH, and one-shot seal/open (MIT OR Apache-2.0).
 *
 * 128-bit VEX code only, so no vzeroupper is needed.
 *
 * Key handle layout (aes256gcm_key_impl_t, 512 bytes):
 *   +0..+224   : rk[0..14] (15 x 16 B)
 *   +240       : magic (8 B) + 8 B pad
 *   +256..+496 : ghash.h_pow[0..15] = H^16..H^1 (reflected, scaled by x)
 *
 * Register map (bulk CTR+GHASH / seal / open):
 *   %rdi       : const aes256gcm_key_impl_t *k
 *   %rsi       : output pointer (ct for enc/seal, pt for dec/open)
 *   %rdx       : input pointer  (pt for enc/seal, ct for dec/open)
 *   %rcx       : remaining block count or byte length
 *   %r8        : ctr_be (ctr_ghash) or tag/exp_tag (seal/open)
 *   %r9        : acc (ctr_ghash) or aad (seal/open)
 *   %r10d      : host-endian 32-bit block counter (public wrap check)
 *   %r11, %rax : public loop/mask/partial-load scratch
 *   %xmm0..7   : 8 AES-CTR states (s0..s7)
 *   %xmm8..10  : GHASH accumulators (glo, ghi, gmid)
 *   %xmm11     : current big-endian 128-bit counter block
 *   %xmm12     : byte-swap mask (.L_bswap)
 *   %xmm13..14 : GHASH input / round-key / temp
 *   %xmm15     : reflected GHASH accumulator (acc_ref), temp mid-chunk
 */

#include "x86_asm_abi.inc"

RODATA_SECTION
.p2align 4
.L_bswap:
    .byte 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
.L_ctr_bswap:
    .byte 0,1,2,3,4,5,6,7,8,9,10,11,15,14,13,12
.L_poly:
    .quad 1, 0xC200000000000000
.L_keep_mask:
    .byte 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
.L_inc1:
    .long 0,0,0,1
.L_inc2:
    .long 0,0,0,2
.L_inc3:
    .long 0,0,0,3
.L_inc4:
    .long 0,0,0,4
.L_inc5:
    .long 0,0,0,5
.L_inc6:
    .long 0,0,0,6
.L_inc7:
    .long 0,0,0,7
.L_inc8:
    .long 0,0,0,8
.L_be1:
    .long 0,0,0,0x01000000
.L_be2:
    .long 0,0,0,0x02000000
.L_be3:
    .long 0,0,0,0x03000000
.L_be4:
    .long 0,0,0,0x04000000
.L_be5:
    .long 0,0,0,0x05000000
.L_be6:
    .long 0,0,0,0x06000000
.L_be7:
    .long 0,0,0,0x07000000
.L_be8:
    .long 0,0,0,0x08000000

/* Shared 128-bit VEX helper macros */

/*
 * Montgomery reduction of reflected 256-bit (hi, lo) -> dst.
 * t2 may alias lo; t1 must be distinct from hi, lo, t2.
 */
.macro REDUCE_128 hi, lo, dst, t1, t2
    vpclmulqdq $0x10, .L_poly(%rip), %xmm\lo, %xmm\t1
    vpshufd    $0x4e, %xmm\lo, %xmm\t2
    vpxor      %xmm\t1, %xmm\t2, %xmm\t2
    vpclmulqdq $0x10, .L_poly(%rip), %xmm\t2, %xmm\t1
    vpshufd    $0x4e, %xmm\t2, %xmm\t2
    vpxor      %xmm\t1, %xmm\t2, %xmm\t2
    vpxor      %xmm\hi, %xmm\t2, %xmm\dst
.endm

/* Reflected GF(2^128) multiply: dst = a * b. dst may alias a; t0..t2 distinct. */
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

/* AES-256 key schedule helpers (clobber xmm5 and tmp). */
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

/* One AES round across xmm0..xmm7 loading rk[r] once into xmm14. */
.macro AES8_RND r
    vmovdqu    (16 * \r)(%rdi), %xmm14
    vaesenc    %xmm14, %xmm0, %xmm0
    vaesenc    %xmm14, %xmm1, %xmm1
    vaesenc    %xmm14, %xmm2, %xmm2
    vaesenc    %xmm14, %xmm3, %xmm3
    vaesenc    %xmm14, %xmm4, %xmm4
    vaesenc    %xmm14, %xmm5, %xmm5
    vaesenc    %xmm14, %xmm6, %xmm6
    vaesenc    %xmm14, %xmm7, %xmm7
.endm

/*
 * Build 8 AES-CTR initial states (xmm0..xmm7 = BE_ctr[0..7] ^ rk0) and
 * advance BE counter xmm11 by 8. Fast path avoids vpshufb via vpaddb.
 */
.macro CTR8_INIT lbl_slow, lbl_done
    vmovdqu    0(%rdi), %xmm14
    cmpb       $247, %r10b
    ja         \lbl_slow
    vpaddb     .L_be1(%rip), %xmm11, %xmm1
    vpaddb     .L_be2(%rip), %xmm11, %xmm2
    vpaddb     .L_be3(%rip), %xmm11, %xmm3
    vpaddb     .L_be4(%rip), %xmm11, %xmm4
    vpaddb     .L_be5(%rip), %xmm11, %xmm5
    vpaddb     .L_be6(%rip), %xmm11, %xmm6
    vpaddb     .L_be7(%rip), %xmm11, %xmm7
    vpxor      %xmm14, %xmm11, %xmm0
    vpxor      %xmm14, %xmm1, %xmm1
    vpxor      %xmm14, %xmm2, %xmm2
    vpxor      %xmm14, %xmm3, %xmm3
    vpxor      %xmm14, %xmm4, %xmm4
    vpxor      %xmm14, %xmm5, %xmm5
    vpxor      %xmm14, %xmm6, %xmm6
    vpxor      %xmm14, %xmm7, %xmm7
    vpaddb     .L_be8(%rip), %xmm11, %xmm11
    addl       $8, %r10d
    jmp        \lbl_done
\lbl_slow:
    vmovdqa    .L_ctr_bswap(%rip), %xmm13
    vpshufb    %xmm13, %xmm11, %xmm11
    vpaddd     .L_inc1(%rip), %xmm11, %xmm1
    vpaddd     .L_inc2(%rip), %xmm11, %xmm2
    vpaddd     .L_inc3(%rip), %xmm11, %xmm3
    vpaddd     .L_inc4(%rip), %xmm11, %xmm4
    vpaddd     .L_inc5(%rip), %xmm11, %xmm5
    vpaddd     .L_inc6(%rip), %xmm11, %xmm6
    vpaddd     .L_inc7(%rip), %xmm11, %xmm7
    vpshufb    %xmm13, %xmm11, %xmm0
    vpxor      %xmm14, %xmm0, %xmm0
    vpshufb    %xmm13, %xmm1, %xmm1
    vpxor      %xmm14, %xmm1, %xmm1
    vpshufb    %xmm13, %xmm2, %xmm2
    vpxor      %xmm14, %xmm2, %xmm2
    vpshufb    %xmm13, %xmm3, %xmm3
    vpxor      %xmm14, %xmm3, %xmm3
    vpshufb    %xmm13, %xmm4, %xmm4
    vpxor      %xmm14, %xmm4, %xmm4
    vpshufb    %xmm13, %xmm5, %xmm5
    vpxor      %xmm14, %xmm5, %xmm5
    vpshufb    %xmm13, %xmm6, %xmm6
    vpxor      %xmm14, %xmm6, %xmm6
    vpshufb    %xmm13, %xmm7, %xmm7
    vpxor      %xmm14, %xmm7, %xmm7
    vpaddd     .L_inc8(%rip), %xmm11, %xmm11
    vpshufb    %xmm13, %xmm11, %xmm11
    addl       $8, %r10d
\lbl_done:
.endm

/* Final AES round + XOR with input + store to output (in-place safe). */
.macro AES8_FINISH
    vmovdqu    224(%rdi), %xmm14
    vaesenclast %xmm14, %xmm0, %xmm0
    vpxor        0(%rdx), %xmm0, %xmm0
    vmovdqu    %xmm0,   0(%rsi)
    vaesenclast %xmm14, %xmm1, %xmm1
    vpxor       16(%rdx), %xmm1, %xmm1
    vmovdqu    %xmm1,  16(%rsi)
    vaesenclast %xmm14, %xmm2, %xmm2
    vpxor       32(%rdx), %xmm2, %xmm2
    vmovdqu    %xmm2,  32(%rsi)
    vaesenclast %xmm14, %xmm3, %xmm3
    vpxor       48(%rdx), %xmm3, %xmm3
    vmovdqu    %xmm3,  48(%rsi)
    vaesenclast %xmm14, %xmm4, %xmm4
    vpxor       64(%rdx), %xmm4, %xmm4
    vmovdqu    %xmm4,  64(%rsi)
    vaesenclast %xmm14, %xmm5, %xmm5
    vpxor       80(%rdx), %xmm5, %xmm5
    vmovdqu    %xmm5,  80(%rsi)
    vaesenclast %xmm14, %xmm6, %xmm6
    vpxor       96(%rdx), %xmm6, %xmm6
    vmovdqu    %xmm6,  96(%rsi)
    vaesenclast %xmm14, %xmm7, %xmm7
    vpxor      112(%rdx), %xmm7, %xmm7
    vmovdqu    %xmm7, 112(%rsi)
    addq       $(128), %rdx
    addq       $(128), %rsi
.endm

/*
 * Single Karatsuba GHASH step on 16B ciphertext block at src_off(src_reg).
 * Uses h_pow at h_off(%rdi) and precomputed h_xor at x_off(%rsp).
 */
.macro GHASH_KARA_STEP src_reg, src_off, h_off, x_off, is_first
    vmovdqu    \src_off(\src_reg), %xmm13
    vpshufb    %xmm12, %xmm13, %xmm13
.if \is_first
    vpxor      %xmm15, %xmm13, %xmm13
    vmovdqu    \h_off(%rdi), %xmm15
    vpclmulqdq $0x00, %xmm15, %xmm13, %xmm8
    vpclmulqdq $0x11, %xmm15, %xmm13, %xmm9
    vpshufd    $0x4e, %xmm13, %xmm14
    vpxor      %xmm14, %xmm13, %xmm13
    vpclmulqdq $0x00, \x_off(%rsp), %xmm13, %xmm10
.else
    vmovdqu    \h_off(%rdi), %xmm15
    vpclmulqdq $0x00, %xmm15, %xmm13, %xmm14
    vpxor      %xmm14, %xmm8, %xmm8
    vpclmulqdq $0x11, %xmm15, %xmm13, %xmm14
    vpxor      %xmm14, %xmm9, %xmm9
    vpshufd    $0x4e, %xmm13, %xmm14
    vpxor      %xmm14, %xmm13, %xmm13
    vpclmulqdq $0x00, \x_off(%rsp), %xmm13, %xmm14
    vpxor      %xmm14, %xmm10, %xmm10
.endif
.endm

/* Single schoolbook GHASH step on 16B block (no h_xor table needed). */
.macro GHASH_SB_STEP src_reg, src_off, h_off, is_first
    vmovdqu    \src_off(\src_reg), %xmm13
    vpshufb    %xmm12, %xmm13, %xmm13
.if \is_first
    vpxor      %xmm15, %xmm13, %xmm13
    vmovdqu    \h_off(%rdi), %xmm15
    vpclmulqdq $0x00, %xmm15, %xmm13, %xmm8
    vpclmulqdq $0x11, %xmm15, %xmm13, %xmm9
    vpclmulqdq $0x01, %xmm15, %xmm13, %xmm10
    vpclmulqdq $0x10, %xmm15, %xmm13, %xmm14
    vpxor      %xmm14, %xmm10, %xmm10
.else
    vmovdqu    \h_off(%rdi), %xmm15
    vpclmulqdq $0x00, %xmm15, %xmm13, %xmm14
    vpxor      %xmm14, %xmm8, %xmm8
    vpclmulqdq $0x11, %xmm15, %xmm13, %xmm14
    vpxor      %xmm14, %xmm9, %xmm9
    vpclmulqdq $0x01, %xmm15, %xmm13, %xmm14
    vpxor      %xmm14, %xmm10, %xmm10
    vpclmulqdq $0x10, %xmm15, %xmm13, %xmm14
    vpxor      %xmm14, %xmm10, %xmm10
.endif
.endm

/* Precompute h_xor[0..15] = (H_hi ^ H_lo) into 0..255(%rsp). */
.macro PRECOMPUTE_HXOR16
    .irp idx,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    vmovdqu    (256 + 16 * \idx)(%rdi), %xmm0
    vpshufd    $(0x4e), %xmm0, %xmm1
    vpxor      %xmm1, %xmm0, %xmm0
    vmovdqu    %xmm0, (16 * \idx)(%rsp)
    .endr
.endm

/*
 * Stitched 8-block AES + 8-block Karatsuba GHASH (first half of 16-blk agg,
 * spread across rounds 1..13, no reduction).
 */
.macro STITCH8_KARA_HI src_reg, src_base, lbl_s, lbl_d
    CTR8_INIT  \lbl_s, \lbl_d
    AES8_RND   1
    GHASH_KARA_STEP \src_reg, (\src_base +   0), 256,   0, 1
    AES8_RND   2
    GHASH_KARA_STEP \src_reg, (\src_base +  16), 272,  16, 0
    AES8_RND   3
    AES8_RND   4
    GHASH_KARA_STEP \src_reg, (\src_base +  32), 288,  32, 0
    AES8_RND   5
    GHASH_KARA_STEP \src_reg, (\src_base +  48), 304,  48, 0
    AES8_RND   6
    AES8_RND   7
    GHASH_KARA_STEP \src_reg, (\src_base +  64), 320,  64, 0
    AES8_RND   8
    GHASH_KARA_STEP \src_reg, (\src_base +  80), 336,  80, 0
    AES8_RND   9
    AES8_RND   10
    GHASH_KARA_STEP \src_reg, (\src_base +  96), 352,  96, 0
    AES8_RND   11
    GHASH_KARA_STEP \src_reg, (\src_base + 112), 368, 112, 0
    AES8_RND   12
    AES8_RND   13
    AES8_FINISH
.endm

/* Stitched 8-block AES + 8-block Karatsuba GHASH (H^8..H^1) + final reduction. */
.macro STITCH8_KARA_LO src_reg, src_base, is_first, lbl_s, lbl_d
    CTR8_INIT  \lbl_s, \lbl_d
    AES8_RND   1
    GHASH_KARA_STEP \src_reg, (\src_base +   0), 384, 128, \is_first
    AES8_RND   2
    GHASH_KARA_STEP \src_reg, (\src_base +  16), 400, 144, 0
    AES8_RND   3
    GHASH_KARA_STEP \src_reg, (\src_base +  32), 416, 160, 0
    AES8_RND   4
    GHASH_KARA_STEP \src_reg, (\src_base +  48), 432, 176, 0
    AES8_RND   5
    GHASH_KARA_STEP \src_reg, (\src_base +  64), 448, 192, 0
    AES8_RND   6
    GHASH_KARA_STEP \src_reg, (\src_base +  80), 464, 208, 0
    AES8_RND   7
    GHASH_KARA_STEP \src_reg, (\src_base +  96), 480, 224, 0
    AES8_RND   8
    GHASH_KARA_STEP \src_reg, (\src_base + 112), 496, 240, 0
    AES8_RND   9
    vpxor      %xmm8, %xmm10, %xmm10
    vpxor      %xmm9, %xmm10, %xmm10
    vpslldq    $8, %xmm10, %xmm13
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm13, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    AES8_RND   10
    REDUCE_128 9, 8, 15, 13, 14
    AES8_RND   11
    AES8_RND   12
    AES8_RND   13
    AES8_FINISH
.endm

/* Stitched 8-block AES + 8-block schoolbook GHASH (H^8..H^1, no h_xor needed). */
.macro STITCH8_SB src_reg, src_base, lbl_s, lbl_d
    CTR8_INIT  \lbl_s, \lbl_d
    AES8_RND   1
    GHASH_SB_STEP \src_reg, (\src_base +   0), 384, 1
    AES8_RND   2
    GHASH_SB_STEP \src_reg, (\src_base +  16), 400, 0
    AES8_RND   3
    GHASH_SB_STEP \src_reg, (\src_base +  32), 416, 0
    AES8_RND   4
    GHASH_SB_STEP \src_reg, (\src_base +  48), 432, 0
    AES8_RND   5
    GHASH_SB_STEP \src_reg, (\src_base +  64), 448, 0
    AES8_RND   6
    GHASH_SB_STEP \src_reg, (\src_base +  80), 464, 0
    AES8_RND   7
    GHASH_SB_STEP \src_reg, (\src_base +  96), 480, 0
    AES8_RND   8
    GHASH_SB_STEP \src_reg, (\src_base + 112), 496, 0
    AES8_RND   9
    vpslldq    $8, %xmm10, %xmm13
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm13, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    AES8_RND   10
    REDUCE_128 9, 8, 15, 13, 14
    AES8_RND   11
    AES8_RND   12
    AES8_RND   13
    AES8_FINISH
.endm

/*
 * Load 1..15 bytes from (src_reg) with public length len_reg (clobbers %rax,
 * %r11, %rcx; result zero-padded in xmm\dst). Never reads out of bounds.
 */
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

/*
 * Store 1..15 bytes of xmm\src to (dst_reg) with public length len_reg.
 * Clobbers %rax, %r11, %rcx. Never writes out of bounds.
 */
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
 * turkey_aes256gcm_init_aesni(aes256gcm_key_impl_t *k, const uint8_t rk[32])
 * No stack; uses only xmm0..xmm5.
 */
FUNC_BEGIN(turkey_aes256gcm_init_aesni)
    vmovdqu    0(ARG2), %xmm0
    vmovdqu    16(ARG2), %xmm1
    vmovdqu    %xmm0,   0(ARG1)
    vmovdqu    %xmm1,  16(ARG1)
    /* Overlap H = AES(K, 0^128) in xmm2 with key expansion. */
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
    vmovdqu    %xmm0, 496(ARG1)

    /* Parallel depth-4 power tree: H^2, H^3, H^4 -> H^5..H^8 -> H^9..H^16. */
    GMUL_128   0, 0, 1, 2, 3, 4
    vmovdqu    %xmm1, 480(ARG1)
    GMUL_128   0, 1, 0, 2, 3, 4
    vmovdqu    %xmm0, 464(ARG1)
    GMUL_128   1, 1, 1, 2, 3, 4
    vmovdqu    %xmm1, 448(ARG1)

    /* H^5..H^8 = H^1..H^4 * H^4 (xmm1 = H^4). */
    vmovdqu    496(ARG1), %xmm0
    GMUL_128   0, 1, 0, 2, 3, 4
    vmovdqu    %xmm0, 432(ARG1)
    vmovdqu    480(ARG1), %xmm0
    GMUL_128   0, 1, 0, 2, 3, 4
    vmovdqu    %xmm0, 416(ARG1)
    vmovdqu    464(ARG1), %xmm0
    GMUL_128   0, 1, 0, 2, 3, 4
    vmovdqu    %xmm0, 400(ARG1)
    vmovdqu    448(ARG1), %xmm0
    GMUL_128   0, 1, 1, 2, 3, 4
    vmovdqu    %xmm1, 384(ARG1)

    /* H^9..H^16 = H^1..H^8 * H^8 (xmm1 = H^8). */
    .irp idx,0,1,2,3,4,5,6,7
    vmovdqu    (496 - 16 * \idx)(ARG1), %xmm0
    GMUL_128   0, 1, 0, 2, 3, 4
    vmovdqu    %xmm0, (368 - 16 * \idx)(ARG1)
    .endr

    vpxor      %xmm0, %xmm0, %xmm0
    vpxor      %xmm1, %xmm1, %xmm1
    vpxor      %xmm2, %xmm2, %xmm2
    vpxor      %xmm3, %xmm3, %xmm3
    vpxor      %xmm4, %xmm4, %xmm4
    vpxor      %xmm5, %xmm5, %xmm5
    ret
FUNC_END(turkey_aes256gcm_init_aesni)

/* turkey_aes256_encrypt_block_aesni(uint8_t out[16], rk[15][16], in[16]) */
FUNC_BEGIN(turkey_aes256_encrypt_block_aesni)
    vmovdqu    (ARG3), %xmm0
    vpxor        0(ARG2), %xmm0, %xmm0
    vaesenc     16(ARG2), %xmm0, %xmm0
    vaesenc     32(ARG2), %xmm0, %xmm0
    vaesenc     48(ARG2), %xmm0, %xmm0
    vaesenc     64(ARG2), %xmm0, %xmm0
    vaesenc     80(ARG2), %xmm0, %xmm0
    vaesenc     96(ARG2), %xmm0, %xmm0
    vaesenc    112(ARG2), %xmm0, %xmm0
    vaesenc    128(ARG2), %xmm0, %xmm0
    vaesenc    144(ARG2), %xmm0, %xmm0
    vaesenc    160(ARG2), %xmm0, %xmm0
    vaesenc    176(ARG2), %xmm0, %xmm0
    vaesenc    192(ARG2), %xmm0, %xmm0
    vaesenc    208(ARG2), %xmm0, %xmm0
    vaesenclast 224(ARG2), %xmm0, %xmm0
    vmovdqu    %xmm0, (ARG1)
    vpxor      %xmm0, %xmm0, %xmm0
    ret
FUNC_END(turkey_aes256_encrypt_block_aesni)

/*
 * turkey_ghash_update_aesni(k, acc, blocks, num_blocks)
 * No stack; uses only xmm0..xmm5.
 */
FUNC_BEGIN(turkey_ghash_update_aesni)
    testq      ARG4, ARG4
    jz         .L_gu_ret
    vmovdqu    (ARG2), %xmm0
    vpshufb    .L_bswap(%rip), %xmm0, %xmm0

    cmpq       $16, ARG4
    jb         .L_gu_tail
.p2align 5
.L_gu_loop16:
    vmovdqu    0(ARG3), %xmm3
    vpshufb    .L_bswap(%rip), %xmm3, %xmm3
    vpxor      %xmm0, %xmm3, %xmm3
    vmovdqu    256(ARG1), %xmm4
    vpclmulqdq $0x00, %xmm4, %xmm3, %xmm0
    vpclmulqdq $0x11, %xmm4, %xmm3, %xmm1
    vpclmulqdq $0x01, %xmm4, %xmm3, %xmm2
    vpclmulqdq $0x10, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm2, %xmm2
    .irp idx,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    vmovdqu    (16 * \idx)(ARG3), %xmm3
    vpshufb    .L_bswap(%rip), %xmm3, %xmm3
    vmovdqu    (256 + 16 * \idx)(ARG1), %xmm4
    vpclmulqdq $0x00, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm0, %xmm0
    vpclmulqdq $0x11, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm1, %xmm1
    vpclmulqdq $0x01, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm2, %xmm2
    vpclmulqdq $0x10, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm2, %xmm2
    .endr
    vpslldq    $8, %xmm2, %xmm3
    vpsrldq    $8, %xmm2, %xmm4
    vpxor      %xmm3, %xmm0, %xmm0
    vpxor      %xmm4, %xmm1, %xmm1
    REDUCE_128 1, 0, 0, 3, 4
    addq       $256, ARG3
    subq       $16, ARG4
    cmpq       $16, ARG4
    jae        .L_gu_loop16

.L_gu_tail:
    testq      ARG4, ARG4
    jz         .L_gu_store
    /* 1..15 remaining blocks: multiply by H^n..H^1, reduce once. */
    movq       ARG4, %rax
    negq       %rax
    shlq       $4, %rax
    leaq       512(ARG1, %rax), %r10
    vmovdqu    (ARG3), %xmm3
    vpshufb    .L_bswap(%rip), %xmm3, %xmm3
    vpxor      %xmm0, %xmm3, %xmm3
    vmovdqu    (%r10), %xmm4
    vpclmulqdq $0x00, %xmm4, %xmm3, %xmm0
    vpclmulqdq $0x11, %xmm4, %xmm3, %xmm1
    vpclmulqdq $0x01, %xmm4, %xmm3, %xmm2
    vpclmulqdq $0x10, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm2, %xmm2
    addq       $16, ARG3
    addq       $16, %r10
    decq       ARG4
    jz         .L_gu_tail_red
.L_gu_tail_loop:
    vmovdqu    (ARG3), %xmm3
    vpshufb    .L_bswap(%rip), %xmm3, %xmm3
    vmovdqu    (%r10), %xmm4
    vpclmulqdq $0x00, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm0, %xmm0
    vpclmulqdq $0x11, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm1, %xmm1
    vpclmulqdq $0x01, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm2, %xmm2
    vpclmulqdq $0x10, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm2, %xmm2
    addq       $16, ARG3
    addq       $16, %r10
    decq       ARG4
    jnz        .L_gu_tail_loop
.L_gu_tail_red:
    vpslldq    $8, %xmm2, %xmm3
    vpsrldq    $8, %xmm2, %xmm4
    vpxor      %xmm3, %xmm0, %xmm0
    vpxor      %xmm4, %xmm1, %xmm1
    REDUCE_128 1, 0, 0, 3, 4

.L_gu_store:
    vpshufb    .L_bswap(%rip), %xmm0, %xmm0
    vmovdqu    %xmm0, (ARG2)
    vpxor      %xmm0, %xmm0, %xmm0
    vpxor      %xmm1, %xmm1, %xmm1
    vpxor      %xmm2, %xmm2, %xmm2
    vpxor      %xmm3, %xmm3, %xmm3
    vpxor      %xmm4, %xmm4, %xmm4
    vpxor      %xmm5, %xmm5, %xmm5
.L_gu_ret:
    ret
FUNC_END(turkey_ghash_update_aesni)

/*
 * turkey_aes256gcm_ctr_ghash_enc_aesni(k, ct, pt, nblks, ctr_be, acc)
 * Stack: 0..255 = h_xor[0..15]; Win64: +256..415 = xmm6..15 save (all wiped)
 */
#if ABI_WIN64
#define CTR_FRAME 424
#else
#define CTR_FRAME 264
#endif

FUNC_BEGIN(turkey_aes256gcm_ctr_ghash_enc_aesni)
    testq      ARG4, ARG4
    jz         .L_cge_ret_fast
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
    subq       $CTR_FRAME, %rsp
    SAVE_XMMS_WIN64 256

    vmovdqa    .L_bswap(%rip), %xmm12
    vmovdqu    (%r9), %xmm15
    vpshufb    %xmm12, %xmm15, %xmm15
    movl       12(%r8), %r10d
    bswapl     %r10d
    vmovdqu    (%r8), %xmm11

    cmpq       $16, %rcx
    jb         .L_cge_lt16

    PRECOMPUTE_HXOR16
    CTR8_INIT  .L_cge_p_s, .L_cge_p_d
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    AES8_RND   \r
    .endr
    AES8_FINISH
    subq       $8, %rcx
    cmpq       $16, %rcx
    jb         .L_cge_after16

.p2align 5
.L_cge_loop16:
    STITCH8_KARA_HI %rsi, -128, .L_cge_hi_s, .L_cge_hi_d
    STITCH8_KARA_LO %rsi, -128, 0, .L_cge_lo_s, .L_cge_lo_d
    subq       $16, %rcx
    cmpq       $16, %rcx
    jae        .L_cge_loop16

.L_cge_after16:
    cmpq       $8, %rcx
    jb         .L_cge_fin8
    STITCH8_KARA_LO %rsi, -128, 1, .L_cge_t8_s, .L_cge_t8_d
    subq       $8, %rcx

.L_cge_fin8:
    GHASH_KARA_STEP %rsi, -128, 384, 128, 1
    GHASH_KARA_STEP %rsi, -112, 400, 144, 0
    GHASH_KARA_STEP %rsi,  -96, 416, 160, 0
    GHASH_KARA_STEP %rsi,  -80, 432, 176, 0
    GHASH_KARA_STEP %rsi,  -64, 448, 192, 0
    GHASH_KARA_STEP %rsi,  -48, 464, 208, 0
    GHASH_KARA_STEP %rsi,  -32, 480, 224, 0
    GHASH_KARA_STEP %rsi,  -16, 496, 240, 0
    vpxor      %xmm8, %xmm10, %xmm10
    vpxor      %xmm9, %xmm10, %xmm10
    vpslldq    $8, %xmm10, %xmm13
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm13, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    REDUCE_128 9, 8, 15, 13, 14
    jmp        .L_cge_tail17

.L_cge_lt16:
    cmpq       $8, %rcx
    jb         .L_cge_tail17
    /* Exactly 8..15 blocks: encrypt 8, GHASH8 schoolbook (no h_xor build). */
    CTR8_INIT  .L_cge_s8_s, .L_cge_s8_d
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    AES8_RND   \r
    .endr
    AES8_FINISH
    subq       $8, %rcx
    GHASH_SB_STEP %rsi, -128, 384, 1
    GHASH_SB_STEP %rsi, -112, 400, 0
    GHASH_SB_STEP %rsi,  -96, 416, 0
    GHASH_SB_STEP %rsi,  -80, 432, 0
    GHASH_SB_STEP %rsi,  -64, 448, 0
    GHASH_SB_STEP %rsi,  -48, 464, 0
    GHASH_SB_STEP %rsi,  -32, 480, 0
    GHASH_SB_STEP %rsi,  -16, 496, 0
    vpslldq    $8, %xmm10, %xmm13
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm13, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    REDUCE_128 9, 8, 15, 13, 14

.L_cge_tail17:
    testq      %rcx, %rcx
    jz         .L_cge_done
    /* 1..7 blocks: n blocks * H^n..H^1, reduced once at end. */
    movq       %rcx, %rax
    negq       %rax
    shlq       $4, %rax
    leaq       512(%rdi, %rax), %r11
    vpxor      %xmm8, %xmm8, %xmm8
    vpxor      %xmm9, %xmm9, %xmm9
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqa    .L_ctr_bswap(%rip), %xmm6
    vpshufb    %xmm6, %xmm11, %xmm11
.L_cge_t1_loop:
    vpshufb    %xmm6, %xmm11, %xmm0
    vpaddd     .L_inc1(%rip), %xmm11, %xmm11
    vpxor        0(%rdi), %xmm0, %xmm0
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vaesenc    (16 * \r)(%rdi), %xmm0, %xmm0
    .endr
    vaesenclast 224(%rdi), %xmm0, %xmm0
    vpxor      (%rdx), %xmm0, %xmm0
    vmovdqu    %xmm0, (%rsi)
    vpshufb    %xmm12, %xmm0, %xmm13
    vpxor      %xmm15, %xmm13, %xmm13
    vpxor      %xmm15, %xmm15, %xmm15
    vmovdqu    (%r11), %xmm14
    vpclmulqdq $0x00, %xmm14, %xmm13, %xmm0
    vpxor      %xmm0, %xmm8, %xmm8
    vpclmulqdq $0x11, %xmm14, %xmm13, %xmm0
    vpxor      %xmm0, %xmm9, %xmm9
    vpclmulqdq $0x01, %xmm14, %xmm13, %xmm0
    vpxor      %xmm0, %xmm10, %xmm10
    vpclmulqdq $0x10, %xmm14, %xmm13, %xmm0
    vpxor      %xmm0, %xmm10, %xmm10
    addq       $16, %rdx
    addq       $16, %rsi
    addq       $16, %r11
    decq       %rcx
    jnz        .L_cge_t1_loop
    vpshufb    %xmm6, %xmm11, %xmm11
    vpslldq    $8, %xmm10, %xmm13
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm13, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    REDUCE_128 9, 8, 15, 13, 14

.L_cge_done:
    vpshufb    %xmm12, %xmm15, %xmm15
    vmovdqu    %xmm15, (%r9)
    vmovdqu    %xmm11, (%r8)

    RESTORE_XMMS_WIN64 256
    vpxor      %xmm0, %xmm0, %xmm0
    .irp off,0,16,32,48,64,80,96,112,128,144,160,176,192,208,224,240
    vmovdqu    %xmm0, \off(%rsp)
    .endr
#if ABI_WIN64
    .irp off,256,272,288,304,320,336,352,368,384,400
    vmovdqu    %xmm0, \off(%rsp)
    .endr
#endif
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
    addq       $CTR_FRAME, %rsp
#if ABI_WIN64
    popq       %rsi
    popq       %rdi
#endif
.L_cge_ret_fast:
    ret
FUNC_END(turkey_aes256gcm_ctr_ghash_enc_aesni)

/* turkey_aes256gcm_ctr_ghash_dec_aesni(k, pt, ct, nblks, ctr_be, acc) */
FUNC_BEGIN(turkey_aes256gcm_ctr_ghash_dec_aesni)
    testq      ARG4, ARG4
    jz         .L_cgd_ret_fast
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
    subq       $CTR_FRAME, %rsp
    SAVE_XMMS_WIN64 256

    vmovdqa    .L_bswap(%rip), %xmm12
    vmovdqu    (%r9), %xmm15
    vpshufb    %xmm12, %xmm15, %xmm15
    movl       12(%r8), %r10d
    bswapl     %r10d
    vmovdqu    (%r8), %xmm11

    cmpq       $16, %rcx
    jb         .L_cgd_lt16

    PRECOMPUTE_HXOR16
.p2align 5
.L_cgd_loop16:
    STITCH8_KARA_HI %rdx, 0, .L_cgd_hi_s, .L_cgd_hi_d
    STITCH8_KARA_LO %rdx, 0, 0, .L_cgd_lo_s, .L_cgd_lo_d
    subq       $16, %rcx
    cmpq       $16, %rcx
    jae        .L_cgd_loop16

.L_cgd_lt16:
    cmpq       $8, %rcx
    jb         .L_cgd_tail17
    STITCH8_SB %rdx, 0, .L_cgd_s8_s, .L_cgd_s8_d
    subq       $8, %rcx

.L_cgd_tail17:
    testq      %rcx, %rcx
    jz         .L_cgd_done
    movq       %rcx, %rax
    negq       %rax
    shlq       $4, %rax
    leaq       512(%rdi, %rax), %r11
    vpxor      %xmm8, %xmm8, %xmm8
    vpxor      %xmm9, %xmm9, %xmm9
    vpxor      %xmm10, %xmm10, %xmm10
    vmovdqa    .L_ctr_bswap(%rip), %xmm6
    vpshufb    %xmm6, %xmm11, %xmm11
.L_cgd_t1_loop:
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
    vpshufb    %xmm12, %xmm1, %xmm13
    vpxor      %xmm15, %xmm13, %xmm13
    vpxor      %xmm15, %xmm15, %xmm15
    vmovdqu    (%r11), %xmm14
    vpclmulqdq $0x00, %xmm14, %xmm13, %xmm0
    vpxor      %xmm0, %xmm8, %xmm8
    vpclmulqdq $0x11, %xmm14, %xmm13, %xmm0
    vpxor      %xmm0, %xmm9, %xmm9
    vpclmulqdq $0x01, %xmm14, %xmm13, %xmm0
    vpxor      %xmm0, %xmm10, %xmm10
    vpclmulqdq $0x10, %xmm14, %xmm13, %xmm0
    vpxor      %xmm0, %xmm10, %xmm10
    addq       $16, %rdx
    addq       $16, %rsi
    addq       $16, %r11
    decq       %rcx
    jnz        .L_cgd_t1_loop
    vpshufb    %xmm6, %xmm11, %xmm11
    vpslldq    $8, %xmm10, %xmm13
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm13, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    REDUCE_128 9, 8, 15, 13, 14

.L_cgd_done:
    vpshufb    %xmm12, %xmm15, %xmm15
    vmovdqu    %xmm15, (%r9)
    vmovdqu    %xmm11, (%r8)

    RESTORE_XMMS_WIN64 256
    vpxor      %xmm0, %xmm0, %xmm0
    .irp off,0,16,32,48,64,80,96,112,128,144,160,176,192,208,224,240
    vmovdqu    %xmm0, \off(%rsp)
    .endr
#if ABI_WIN64
    .irp off,256,272,288,304,320,336,352,368,384,400
    vmovdqu    %xmm0, \off(%rsp)
    .endr
#endif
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
    addq       $CTR_FRAME, %rsp
#if ABI_WIN64
    popq       %rsi
    popq       %rdi
#endif
.L_cgd_ret_fast:
    ret
FUNC_END(turkey_aes256gcm_ctr_ghash_dec_aesni)

/*
 * Shared body of turkey_aes256gcm_seal_aesni / open_aesni.
 * Frame: 0..255 = h_xor[0..15], 256..271 = j0_mask, Win64: 272..431 = xmm6..15
 */
#if ABI_WIN64
#define OS_FRAME 440
#else
#define OS_FRAME 280
#endif

/*
 * GHASH arbitrary-length AAD at %r9 (length %rbx) into acc_ref (%xmm15).
 * Clobbers %r9, %rbx, %rax, %rcx, %r11, %xmm0..%xmm5.
 */
.macro GHASH_AAD_XMM pfx
    vpxor      %xmm15, %xmm15, %xmm15
    testq      %rbx, %rbx
    jz         \pfx\()_aad_done
    cmpq       $16, %rbx
    ja         \pfx\()_aad_gt16
    je         \pfx\()_aad_eq16
    LOAD_PARTIAL %r9, %rbx, 3, \pfx\()_a1p4, \pfx\()_a1p1, \pfx\()_a1pd
    jmp        \pfx\()_aad_m16
\pfx\()_aad_eq16:
    vmovdqu    (%r9), %xmm3
\pfx\()_aad_m16:
    vpshufb    %xmm12, %xmm3, %xmm3
    vmovdqu    496(%rdi), %xmm4
    GMUL_128   3, 4, 15, 0, 1, 2
    jmp        \pfx\()_aad_done
\pfx\()_aad_gt16:
    cmpq       $256, %rbx
    jb         \pfx\()_aad_tail
.p2align 5
\pfx\()_aad_l16:
    vmovdqu    0(%r9), %xmm3
    vpshufb    %xmm12, %xmm3, %xmm3
    vpxor      %xmm15, %xmm3, %xmm3
    vmovdqu    256(%rdi), %xmm4
    vpclmulqdq $0x00, %xmm4, %xmm3, %xmm0
    vpclmulqdq $0x11, %xmm4, %xmm3, %xmm1
    vpclmulqdq $0x01, %xmm4, %xmm3, %xmm2
    vpclmulqdq $0x10, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm2, %xmm2
    .irp idx,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    vmovdqu    (16 * \idx)(%r9), %xmm3
    vpshufb    %xmm12, %xmm3, %xmm3
    vmovdqu    (256 + 16 * \idx)(%rdi), %xmm4
    vpclmulqdq $0x00, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm0, %xmm0
    vpclmulqdq $0x11, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm1, %xmm1
    vpclmulqdq $0x01, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm2, %xmm2
    vpclmulqdq $0x10, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm2, %xmm2
    .endr
    vpslldq    $8, %xmm2, %xmm3
    vpsrldq    $8, %xmm2, %xmm4
    vpxor      %xmm3, %xmm0, %xmm0
    vpxor      %xmm4, %xmm1, %xmm1
    REDUCE_128 1, 0, 15, 3, 4
    addq       $256, %r9
    subq       $256, %rbx
    cmpq       $256, %rbx
    jae        \pfx\()_aad_l16

\pfx\()_aad_tail:
    testq      %rbx, %rbx
    jz         \pfx\()_aad_done
    leaq       15(%rbx), %rax
    shrq       $4, %rax
    negq       %rax
    shlq       $4, %rax
    leaq       512(%rdi, %rax), %r10
    vpxor      %xmm0, %xmm0, %xmm0
    vpxor      %xmm1, %xmm1, %xmm1
    vpxor      %xmm2, %xmm2, %xmm2
\pfx\()_aad_tloop:
    cmpq       $16, %rbx
    jb         \pfx\()_aad_part
    vmovdqu    (%r9), %xmm3
    vpshufb    %xmm12, %xmm3, %xmm3
    vpxor      %xmm15, %xmm3, %xmm3
    vpxor      %xmm15, %xmm15, %xmm15
    vmovdqu    (%r10), %xmm4
    vpclmulqdq $0x00, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm0, %xmm0
    vpclmulqdq $0x11, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm1, %xmm1
    vpclmulqdq $0x01, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm2, %xmm2
    vpclmulqdq $0x10, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm2, %xmm2
    addq       $16, %r9
    addq       $16, %r10
    subq       $16, %rbx
    jnz        \pfx\()_aad_tloop
    jmp        \pfx\()_aad_red
\pfx\()_aad_part:
    LOAD_PARTIAL %r9, %rbx, 3, \pfx\()_ap4, \pfx\()_ap1, \pfx\()_apd
    vpshufb    %xmm12, %xmm3, %xmm3
    vpxor      %xmm15, %xmm3, %xmm3
    vmovdqu    496(%rdi), %xmm4
    vpclmulqdq $0x00, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm0, %xmm0
    vpclmulqdq $0x11, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm1, %xmm1
    vpclmulqdq $0x01, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm2, %xmm2
    vpclmulqdq $0x10, %xmm4, %xmm3, %xmm5
    vpxor      %xmm5, %xmm2, %xmm2
\pfx\()_aad_red:
    vpslldq    $8, %xmm2, %xmm3
    vpsrldq    $8, %xmm2, %xmm4
    vpxor      %xmm3, %xmm0, %xmm0
    vpxor      %xmm4, %xmm1, %xmm1
    REDUCE_128 1, 0, 15, 3, 4
\pfx\()_aad_done:
.endm

/*
 * Process 1..128 bytes using parallel-encrypted keystreams in xmm0..xmm7
 * (pre-encrypted before this macro). Length in %r15 (1..128), acc_ref in xmm15.
 */
.macro ONESHOT_TAIL_128 pfx, is_open
    /* Compute h_ptr = k + 512 - 16 * ((len + 15) >> 4) in %r10. */
    leaq       15(%r15), %rax
    shrq       $4, %rax
    negq       %rax
    shlq       $4, %rax
    leaq       512(%rdi, %rax), %r10
    vpxor      %xmm8, %xmm8, %xmm8
    vpxor      %xmm9, %xmm9, %xmm9
    vpxor      %xmm10, %xmm10, %xmm10
    .irp idx,0,1,2,3,4,5,6,7
    cmpq       $16, %r15
    jb         \pfx\()_tpart_\idx
    vmovdqu    (%rdx), %xmm13
    vpxor      %xmm13, %xmm\idx, %xmm\idx
    vmovdqu    %xmm\idx, (%rsi)
.if \is_open
    vpshufb    %xmm12, %xmm13, %xmm13
.else
    vpshufb    %xmm12, %xmm\idx, %xmm13
.endif
    vpxor      %xmm15, %xmm13, %xmm13
    vpxor      %xmm15, %xmm15, %xmm15
    vmovdqu    (%r10), %xmm14
    vpclmulqdq $0x00, %xmm14, %xmm13, %xmm\idx
    vpxor      %xmm\idx, %xmm8, %xmm8
    vpclmulqdq $0x11, %xmm14, %xmm13, %xmm\idx
    vpxor      %xmm\idx, %xmm9, %xmm9
    vpclmulqdq $0x01, %xmm14, %xmm13, %xmm\idx
    vpxor      %xmm\idx, %xmm10, %xmm10
    vpclmulqdq $0x10, %xmm14, %xmm13, %xmm\idx
    vpxor      %xmm\idx, %xmm10, %xmm10
    addq       $16, %rdx
    addq       $16, %rsi
    addq       $16, %r10
    subq       $16, %r15
    jz         \pfx\()_tred
    .endr
    jmp        \pfx\()_tred
    .irp idx,0,1,2,3,4,5,6,7
\pfx\()_tpart_\idx:
    vmovdqa    %xmm\idx, %xmm0
    jmp        \pfx\()_do_part
    .endr
\pfx\()_do_part:
    /* %xmm0 holds keystream for the partial 1..15 byte tail; %r15 = 1..15. */
    LOAD_PARTIAL %rdx, %r15, 1, \pfx\()_pl4, \pfx\()_pl1, \pfx\()_pld
    vpxor      %xmm1, %xmm0, %xmm0
    leaq       .L_keep_mask(%rip), %r10
    movq       $16, %rax
    subq       %r15, %rax
    vpand      (%r10, %rax), %xmm0, %xmm0
    STORE_PARTIAL %rsi, %r15, 0, \pfx\()_ps4, \pfx\()_ps1, \pfx\()_psd
.if \is_open
    vpshufb    %xmm12, %xmm1, %xmm13
.else
    vpshufb    %xmm12, %xmm0, %xmm13
.endif
    vpxor      %xmm15, %xmm13, %xmm13
    vmovdqu    496(%rdi), %xmm14
    vpclmulqdq $0x00, %xmm14, %xmm13, %xmm0
    vpxor      %xmm0, %xmm8, %xmm8
    vpclmulqdq $0x11, %xmm14, %xmm13, %xmm0
    vpxor      %xmm0, %xmm9, %xmm9
    vpclmulqdq $0x01, %xmm14, %xmm13, %xmm0
    vpxor      %xmm0, %xmm10, %xmm10
    vpclmulqdq $0x10, %xmm14, %xmm13, %xmm0
    vpxor      %xmm0, %xmm10, %xmm10
\pfx\()_tred:
    vpslldq    $8, %xmm10, %xmm13
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm13, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    REDUCE_128 9, 8, 15, 13, 14
.endm

.macro DEFINE_ONESHOT_AESNI fn_name, pfx, is_open
FUNC_BEGIN(\fn_name)
    pushq      %rbx
    pushq      %r12
    pushq      %r13
    pushq      %r14
    pushq      %r15
#if ABI_WIN64
    pushq      %rdi
    pushq      %rsi
    /* 7 pushes = 56 bytes -> rsp == 0 mod 16. Stack args shifted by +56. */
    movq       %rcx, %rdi
    movq       %rdx, %rsi
    movq       %r8,  %r14
    movq       %r9,  %rax
    movq       96(%rsp),  %r9
    movq       104(%rsp), %r12
    movq       112(%rsp), %rdx
    movq       120(%rsp), %r13
    movq       %r14, %r8
    movq       %rax, %r14
#else
    /* 5 pushes = 40 bytes -> rsp == 0 mod 16. Stack args shifted by +40. */
    movq       %rdx, %r10
    movq       %rcx, %r14
    movq       %r8,  %rax
    movq       %r9,  %r12
    movq       48(%rsp), %rdx
    movq       56(%rsp), %r13
    movq       %r10, %r8
    movq       %rax, %r9
#endif
    /* rdi=k, rsi=out, rdx=in, r8=tag, r9=aad, r12=aad_len, r13=len, r14=nonce. */
    /* rsp is 16-byte aligned after the pushes, and OS_FRAME + 8 is a multiple of 16. */
    subq       $(OS_FRAME + 8), %rsp
    SAVE_XMMS_WIN64 272

    vmovdqa    .L_bswap(%rip), %xmm12
    movq       %r12, %rbx
    GHASH_AAD_XMM \pfx

    /* Build J0 = [nonce, BE(1)] in xmm11 (via xmm13). */
    vmovq      (%r14), %xmm11
    vpinsrd    $2, 8(%r14), %xmm11, %xmm11
    movl       $0x01000000, %eax
    vpinsrd    $3, %eax, %xmm11, %xmm11

    testq      %r13, %r13
    jz         \pfx\()_len0

    cmpq       $128, %r13
    ja         \pfx\()_bulk

    /* 1..128 B: encrypt J0 in parallel with the payload blocks. */
    vmovdqu    0(%rdi), %xmm14
    vpaddb     .L_be1(%rip), %xmm11, %xmm0
    vpaddb     .L_be2(%rip), %xmm11, %xmm1
    vpaddb     .L_be3(%rip), %xmm11, %xmm2
    vpaddb     .L_be4(%rip), %xmm11, %xmm3
    cmpq       $64, %r13
    ja         \pfx\()_sm8

    /* 1..64 bytes: 5 XMMs (xmm0..3 + xmm11=J0) in parallel. */
    vpxor      %xmm14, %xmm11, %xmm11
    vpxor      %xmm14, %xmm0, %xmm0
    vpxor      %xmm14, %xmm1, %xmm1
    vpxor      %xmm14, %xmm2, %xmm2
    vpxor      %xmm14, %xmm3, %xmm3
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vmovdqu    (16 * \r)(%rdi), %xmm14
    vaesenc    %xmm14, %xmm0, %xmm0
    vaesenc    %xmm14, %xmm1, %xmm1
    vaesenc    %xmm14, %xmm2, %xmm2
    vaesenc    %xmm14, %xmm3, %xmm3
    vaesenc    %xmm14, %xmm11, %xmm11
    .endr
    vmovdqu    224(%rdi), %xmm14
    vaesenclast %xmm14, %xmm0, %xmm0
    vaesenclast %xmm14, %xmm1, %xmm1
    vaesenclast %xmm14, %xmm2, %xmm2
    vaesenclast %xmm14, %xmm3, %xmm3
    vaesenclast %xmm14, %xmm11, %xmm11
    vmovdqu    %xmm11, 256(%rsp)
    movq       %r13, %r15
    jmp        \pfx\()_run_tail

\pfx\()_sm8:
    /* 65..128 bytes: 9 XMMs (xmm0..7 + xmm11=J0) in parallel. */
    vpaddb     .L_be5(%rip), %xmm11, %xmm4
    vpaddb     .L_be6(%rip), %xmm11, %xmm5
    vpaddb     .L_be7(%rip), %xmm11, %xmm6
    vpaddb     .L_be8(%rip), %xmm11, %xmm7
    vpxor      %xmm14, %xmm11, %xmm11
    vpxor      %xmm14, %xmm0, %xmm0
    vpxor      %xmm14, %xmm1, %xmm1
    vpxor      %xmm14, %xmm2, %xmm2
    vpxor      %xmm14, %xmm3, %xmm3
    vpxor      %xmm14, %xmm4, %xmm4
    vpxor      %xmm14, %xmm5, %xmm5
    vpxor      %xmm14, %xmm6, %xmm6
    vpxor      %xmm14, %xmm7, %xmm7
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vmovdqu    (16 * \r)(%rdi), %xmm14
    vaesenc    %xmm14, %xmm0, %xmm0
    vaesenc    %xmm14, %xmm1, %xmm1
    vaesenc    %xmm14, %xmm2, %xmm2
    vaesenc    %xmm14, %xmm3, %xmm3
    vaesenc    %xmm14, %xmm4, %xmm4
    vaesenc    %xmm14, %xmm5, %xmm5
    vaesenc    %xmm14, %xmm6, %xmm6
    vaesenc    %xmm14, %xmm7, %xmm7
    vaesenc    %xmm14, %xmm11, %xmm11
    .endr
    vmovdqu    224(%rdi), %xmm14
    vaesenclast %xmm14, %xmm0, %xmm0
    vaesenclast %xmm14, %xmm1, %xmm1
    vaesenclast %xmm14, %xmm2, %xmm2
    vaesenclast %xmm14, %xmm3, %xmm3
    vaesenclast %xmm14, %xmm4, %xmm4
    vaesenclast %xmm14, %xmm5, %xmm5
    vaesenclast %xmm14, %xmm6, %xmm6
    vaesenclast %xmm14, %xmm7, %xmm7
    vaesenclast %xmm14, %xmm11, %xmm11
    vmovdqu    %xmm11, 256(%rsp)
    movq       %r13, %r15
    jmp        \pfx\()_run_tail

\pfx\()_len0:
    vpxor      0(%rdi), %xmm11, %xmm0
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vaesenc    (16 * \r)(%rdi), %xmm0, %xmm0
    .endr
    vaesenclast 224(%rdi), %xmm0, %xmm0
    vmovdqu    %xmm0, 256(%rsp)
    jmp        \pfx\()_fin_tag

\pfx\()_bulk:
    /* Encrypt J0 and save j0_mask at 256(%rsp); set xmm11 = [nonce, BE(2)]. */
    vpxor      0(%rdi), %xmm11, %xmm0
    vpaddb     .L_be1(%rip), %xmm11, %xmm11
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    vaesenc    (16 * \r)(%rdi), %xmm0, %xmm0
    .endr
    vaesenclast 224(%rdi), %xmm0, %xmm0
    vmovdqu    %xmm0, 256(%rsp)

    movl       $2, %r10d
    movq       %r13, %rcx
    shrq       $4, %rcx
    cmpq       $16, %rcx
    jb         \pfx\()_blk_lt16

    PRECOMPUTE_HXOR16
.if \is_open
.p2align 5
\pfx\()_bl16:
    STITCH8_KARA_HI %rdx, 0, \pfx\()_hi_s, \pfx\()_hi_d
    STITCH8_KARA_LO %rdx, 0, 0, \pfx\()_lo_s, \pfx\()_lo_d
    subq       $16, %rcx
    cmpq       $16, %rcx
    jae        \pfx\()_bl16
.else
    CTR8_INIT  \pfx\()_bp_s, \pfx\()_bp_d
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    AES8_RND   \r
    .endr
    AES8_FINISH
    subq       $8, %rcx
    cmpq       $16, %rcx
    jb         \pfx\()_ba16
.p2align 5
\pfx\()_bl16:
    STITCH8_KARA_HI %rsi, -128, \pfx\()_hi_s, \pfx\()_hi_d
    STITCH8_KARA_LO %rsi, -128, 0, \pfx\()_lo_s, \pfx\()_lo_d
    subq       $16, %rcx
    cmpq       $16, %rcx
    jae        \pfx\()_bl16
\pfx\()_ba16:
    cmpq       $8, %rcx
    jb         \pfx\()_bf8
    STITCH8_KARA_LO %rsi, -128, 1, \pfx\()_bt8_s, \pfx\()_bt8_d
    subq       $8, %rcx
\pfx\()_bf8:
    GHASH_KARA_STEP %rsi, -128, 384, 128, 1
    GHASH_KARA_STEP %rsi, -112, 400, 144, 0
    GHASH_KARA_STEP %rsi,  -96, 416, 160, 0
    GHASH_KARA_STEP %rsi,  -80, 432, 176, 0
    GHASH_KARA_STEP %rsi,  -64, 448, 192, 0
    GHASH_KARA_STEP %rsi,  -48, 464, 208, 0
    GHASH_KARA_STEP %rsi,  -32, 480, 224, 0
    GHASH_KARA_STEP %rsi,  -16, 496, 240, 0
    vpxor      %xmm8, %xmm10, %xmm10
    vpxor      %xmm9, %xmm10, %xmm10
    vpslldq    $8, %xmm10, %xmm13
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm13, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    REDUCE_128 9, 8, 15, 13, 14
.endif

\pfx\()_blk_lt16:
    cmpq       $8, %rcx
    jb         \pfx\()_blk_rem
.if \is_open
    STITCH8_SB %rdx, 0, \pfx\()_bs8_s, \pfx\()_bs8_d
    subq       $8, %rcx
.else
    CTR8_INIT  \pfx\()_bs8_s, \pfx\()_bs8_d
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    AES8_RND   \r
    .endr
    AES8_FINISH
    subq       $8, %rcx
    GHASH_SB_STEP %rsi, -128, 384, 1
    GHASH_SB_STEP %rsi, -112, 400, 0
    GHASH_SB_STEP %rsi,  -96, 416, 0
    GHASH_SB_STEP %rsi,  -80, 432, 0
    GHASH_SB_STEP %rsi,  -64, 448, 0
    GHASH_SB_STEP %rsi,  -48, 464, 0
    GHASH_SB_STEP %rsi,  -32, 480, 0
    GHASH_SB_STEP %rsi,  -16, 496, 0
    vpslldq    $8, %xmm10, %xmm13
    vpsrldq    $8, %xmm10, %xmm14
    vpxor      %xmm13, %xmm8, %xmm8
    vpxor      %xmm14, %xmm9, %xmm9
    REDUCE_128 9, 8, 15, 13, 14
.endif

\pfx\()_blk_rem:
    /* Remaining bytes = (rcx << 4) + (r13 & 15) in 0..127. */
    movq       %r13, %r15
    andq       $15, %r15
    shlq       $4, %rcx
    addq       %rcx, %r15
    jz         \pfx\()_fin_tag
    /* Encrypt 8 keystream blocks from BE counter xmm11. */
    CTR8_INIT  \pfx\()_rt_s, \pfx\()_rt_d
    .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13
    AES8_RND   \r
    .endr
    vmovdqu    224(%rdi), %xmm14
    .irp i,0,1,2,3,4,5,6,7
    vaesenclast %xmm14, %xmm\i, %xmm\i
    .endr

\pfx\()_run_tail:
    ONESHOT_TAIL_128 \pfx, \is_open

\pfx\()_fin_tag:
    shlq       $3, %r13
    shlq       $3, %r12
    vmovq      %r13, %xmm13
    vpinsrq    $1, %r12, %xmm13, %xmm13
    vpxor      %xmm15, %xmm13, %xmm13
    vmovdqu    496(%rdi), %xmm14
    GMUL_128   13, 14, 15, 0, 1, 2
    vpshufb    %xmm12, %xmm15, %xmm15
    vpxor      256(%rsp), %xmm15, %xmm15
    vmovdqu    %xmm15, (%r8)

    RESTORE_XMMS_WIN64 272
    vpxor      %xmm0, %xmm0, %xmm0
    .irp off,0,16,32,48,64,80,96,112,128,144,160,176,192,208,224,240,256
    vmovdqu    %xmm0, \off(%rsp)
    .endr
#if ABI_WIN64
    .irp off,272,288,304,320,336,352,368,384,400,416
    vmovdqu    %xmm0, \off(%rsp)
    .endr
#endif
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
    addq       $(OS_FRAME + 8), %rsp
#if ABI_WIN64
    popq       %rsi
    popq       %rdi
#endif
    popq       %r15
    popq       %r14
    popq       %r13
    popq       %r12
    popq       %rbx
    ret
FUNC_END(\fn_name)
.endm

DEFINE_ONESHOT_AESNI turkey_aes256gcm_seal_aesni, .L_sa, 0
DEFINE_ONESHOT_AESNI turkey_aes256gcm_open_aesni, .L_oa, 1

NOTE_GNU_STACK
