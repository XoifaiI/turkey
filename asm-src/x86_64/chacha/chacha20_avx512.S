/*
 * chacha20_avx512.S - ChaCha20 and HChaCha20 with AVX-512 (MIT OR Apache-2.0).
 *
 * Exports:
 *   turkey_chacha20_block_avx512   (1 block, xmm16..xmm23)
 *   turkey_hchacha20_avx512        (xmm16..xmm19)
 *   turkey_chacha20_otk_xor_avx512 (OTK + 1..960 B XOR)
 *   turkey_chacha20_otk_ks_avx512  (OTK + 1..448 B keystream, ymm16..zmm28)
 *   turkey_chacha20_ks_avx512      (64..1024 B keystream in whole blocks)
 *   turkey_chacha20_xor_avx512     (XOR of any length: 1/2/4/6/8/16 blocks)
 *
 * Register maps:
 *   1 block   (xmm):  xmm16..19 state, xmm20..23 init
 *   2 blocks  (ymm):  ymm16..19 state, ymm20..23 init
 *   4 blocks  (2x2Y): ymm16..23 state (2 streams), ymm24..28 init
 *   6 blocks  (3x2Y): ymm16..27 state (3 streams), ymm28..30 d0..2
 *   8 blocks  (2x4Z): zmm16..23 state (2 streams), zmm24..28 init
 *   16 blocks (zmm):  zmm0..15 vertical state, zmm16..31 init
 *
 * Up to 8 blocks only registers 16..31 are used: no stack, no Win64 saves, no vzeroupper.
 * 16 blocks use the stack only for the Win64 xmm6..xmm15 saves (160 B), wiped before return.
 */

#include "x86_asm_abi.inc"

RODATA_SECTION
.p2align 6
.L_sigma:
    .long 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
.L_16:
    .long 16
.p2align 6
.L_seq16:
    .long 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
.p2align 6
.L_ctr_z4:
    .long 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0
.p2align 6
.L_ctr_z4_p4:
    .long 4, 0, 0, 0, 5, 0, 0, 0, 6, 0, 0, 0, 7, 0, 0, 0
.p2align 5
.L_ctr_y2_p2:
    .long 2, 0, 0, 0, 3, 0, 0, 0
.L_ctr_y2_p4:
    .long 4, 0, 0, 0, 5, 0, 0, 0

/* 1-block (xmm), 2-block (ymm), 4/6-block (ymm) and 8-block (zmm) macros */
.macro HROUND_1 reg, a, b, c, d
    vpaddd  %\reg\b, %\reg\a, %\reg\a
    vpxord  %\reg\a, %\reg\d, %\reg\d
    vprold  $16, %\reg\d, %\reg\d
    vpaddd  %\reg\d, %\reg\c, %\reg\c
    vpxord  %\reg\c, %\reg\b, %\reg\b
    vprold  $12, %\reg\b, %\reg\b
    vpaddd  %\reg\b, %\reg\a, %\reg\a
    vpxord  %\reg\a, %\reg\d, %\reg\d
    vprold  $8, %\reg\d, %\reg\d
    vpaddd  %\reg\d, %\reg\c, %\reg\c
    vpxord  %\reg\c, %\reg\b, %\reg\b
    vprold  $7, %\reg\b, %\reg\b
.endm

.macro HDROUND_1 reg, a, b, c, d
    HROUND_1 \reg, \a, \b, \c, \d
    vpshufd $0x39, %\reg\b, %\reg\b
    vpshufd $0x4e, %\reg\c, %\reg\c
    vpshufd $0x93, %\reg\d, %\reg\d
    HROUND_1 \reg, \a, \b, \c, \d
    vpshufd $0x93, %\reg\b, %\reg\b
    vpshufd $0x4e, %\reg\c, %\reg\c
    vpshufd $0x39, %\reg\d, %\reg\d
.endm

/* Interleaved 2-stream row double round in reg16..23 (reg = ymm for 4-blk, zmm for 8-blk). */
.macro HROUND_2 reg
    vpaddd  %\reg\()17, %\reg\()16, %\reg\()16; vpaddd  %\reg\()21, %\reg\()20, %\reg\()20
    vpxord  %\reg\()16, %\reg\()19, %\reg\()19; vpxord  %\reg\()20, %\reg\()23, %\reg\()23
    vprold  $16, %\reg\()19, %\reg\()19;        vprold  $16, %\reg\()23, %\reg\()23
    vpaddd  %\reg\()19, %\reg\()18, %\reg\()18; vpaddd  %\reg\()23, %\reg\()22, %\reg\()22
    vpxord  %\reg\()18, %\reg\()17, %\reg\()17; vpxord  %\reg\()22, %\reg\()21, %\reg\()21
    vprold  $12, %\reg\()17, %\reg\()17;        vprold  $12, %\reg\()21, %\reg\()21
    vpaddd  %\reg\()17, %\reg\()16, %\reg\()16; vpaddd  %\reg\()21, %\reg\()20, %\reg\()20
    vpxord  %\reg\()16, %\reg\()19, %\reg\()19; vpxord  %\reg\()20, %\reg\()23, %\reg\()23
    vprold  $8, %\reg\()19, %\reg\()19;         vprold  $8, %\reg\()23, %\reg\()23
    vpaddd  %\reg\()19, %\reg\()18, %\reg\()18; vpaddd  %\reg\()23, %\reg\()22, %\reg\()22
    vpxord  %\reg\()18, %\reg\()17, %\reg\()17; vpxord  %\reg\()22, %\reg\()21, %\reg\()21
    vprold  $7, %\reg\()17, %\reg\()17;         vprold  $7, %\reg\()21, %\reg\()21
.endm

.macro HDROUND_2 reg
    HROUND_2 \reg
    vpshufd $0x39, %\reg\()17, %\reg\()17; vpshufd $0x39, %\reg\()21, %\reg\()21
    vpshufd $0x4e, %\reg\()18, %\reg\()18; vpshufd $0x4e, %\reg\()22, %\reg\()22
    vpshufd $0x93, %\reg\()19, %\reg\()19; vpshufd $0x93, %\reg\()23, %\reg\()23
    HROUND_2 \reg
    vpshufd $0x93, %\reg\()17, %\reg\()17; vpshufd $0x93, %\reg\()21, %\reg\()21
    vpshufd $0x4e, %\reg\()18, %\reg\()18; vpshufd $0x4e, %\reg\()22, %\reg\()22
    vpshufd $0x39, %\reg\()19, %\reg\()19; vpshufd $0x39, %\reg\()23, %\reg\()23
.endm

/* Interleaved 3x2-block (6 blocks) YMM row double round in ymm16..27. */
.macro HROUND_3Y
    vpaddd %ymm17,%ymm16,%ymm16; vpaddd %ymm21,%ymm20,%ymm20; vpaddd %ymm25,%ymm24,%ymm24
    vpxord %ymm16,%ymm19,%ymm19; vpxord %ymm20,%ymm23,%ymm23; vpxord %ymm24,%ymm27,%ymm27
    vprold $(16),%ymm19,%ymm19;    vprold $(16),%ymm23,%ymm23;    vprold $(16),%ymm27,%ymm27
    vpaddd %ymm19,%ymm18,%ymm18; vpaddd %ymm23,%ymm22,%ymm22; vpaddd %ymm27,%ymm26,%ymm26
    vpxord %ymm18,%ymm17,%ymm17; vpxord %ymm22,%ymm21,%ymm21; vpxord %ymm26,%ymm25,%ymm25
    vprold $(12),%ymm17,%ymm17;    vprold $(12),%ymm21,%ymm21;    vprold $(12),%ymm25,%ymm25
    vpaddd %ymm17,%ymm16,%ymm16; vpaddd %ymm21,%ymm20,%ymm20; vpaddd %ymm25,%ymm24,%ymm24
    vpxord %ymm16,%ymm19,%ymm19; vpxord %ymm20,%ymm23,%ymm23; vpxord %ymm24,%ymm27,%ymm27
    vprold $(8),%ymm19,%ymm19;     vprold $(8),%ymm23,%ymm23;     vprold $(8),%ymm27,%ymm27
    vpaddd %ymm19,%ymm18,%ymm18; vpaddd %ymm23,%ymm22,%ymm22; vpaddd %ymm27,%ymm26,%ymm26
    vpxord %ymm18,%ymm17,%ymm17; vpxord %ymm22,%ymm21,%ymm21; vpxord %ymm26,%ymm25,%ymm25
    vprold $(7),%ymm17,%ymm17;     vprold $(7),%ymm21,%ymm21;     vprold $(7),%ymm25,%ymm25
.endm

.macro HDROUND_3Y
    HROUND_3Y
    vpshufd $(0x39),%ymm17,%ymm17; vpshufd $(0x4e),%ymm18,%ymm18; vpshufd $(0x93),%ymm19,%ymm19
    vpshufd $(0x39),%ymm21,%ymm21; vpshufd $(0x4e),%ymm22,%ymm22; vpshufd $(0x93),%ymm23,%ymm23
    vpshufd $(0x39),%ymm25,%ymm25; vpshufd $(0x4e),%ymm26,%ymm26; vpshufd $(0x93),%ymm27,%ymm27
    HROUND_3Y
    vpshufd $(0x93),%ymm17,%ymm17; vpshufd $(0x4e),%ymm18,%ymm18; vpshufd $(0x39),%ymm19,%ymm19
    vpshufd $(0x93),%ymm21,%ymm21; vpshufd $(0x4e),%ymm22,%ymm22; vpshufd $(0x39),%ymm23,%ymm23
    vpshufd $(0x93),%ymm25,%ymm25; vpshufd $(0x4e),%ymm26,%ymm26; vpshufd $(0x39),%ymm27,%ymm27
.endm

/* Build 4-word row 3 = [ctr, n0, n1, n2] in xmm\dst from ctr32 and nonce_ptr. */
.macro BUILD_ROW3 dst, ctr32, nptr
    vmovd   \ctr32, %xmm\dst
    vpinsrd $1, 0(\nptr), %xmm\dst, %xmm\dst
    vpinsrd $2, 4(\nptr), %xmm\dst, %xmm\dst
    vpinsrd $3, 8(\nptr), %xmm\dst, %xmm\dst
.endm

/* XOR 64 B full block from 4 xmm rows (low lanes of ymm r0..r3) src(%rdx) -> dst(%r11). */
.macro XOR_LO_64 r0, r1, r2, r3, off
    vpxord  (\off +  0)(%rdx), %xmm\r0, %xmm28; vmovdqu32 %xmm28, (\off +  0)(%r11)
    vpxord  (\off + 16)(%rdx), %xmm\r1, %xmm29; vmovdqu32 %xmm29, (\off + 16)(%r11)
    vpxord  (\off + 32)(%rdx), %xmm\r2, %xmm30; vmovdqu32 %xmm30, (\off + 32)(%r11)
    vpxord  (\off + 48)(%rdx), %xmm\r3, %xmm31; vmovdqu32 %xmm31, (\off + 48)(%r11)
.endm

/* XOR 64 B full block from high 128-bit lanes of ymm r0..r3. */
.macro XOR_HI_64 r0, r1, r2, r3, off
    vextracti32x4 $1, %ymm\r0, %xmm28; vpxord (\off +  0)(%rdx), %xmm28, %xmm28
    vmovdqu32 %xmm28, (\off +  0)(%r11)
    vextracti32x4 $1, %ymm\r1, %xmm29; vpxord (\off + 16)(%rdx), %xmm29, %xmm29
    vmovdqu32 %xmm29, (\off + 16)(%r11)
    vextracti32x4 $1, %ymm\r2, %xmm30; vpxord (\off + 32)(%rdx), %xmm30, %xmm30
    vmovdqu32 %xmm30, (\off + 32)(%r11)
    vextracti32x4 $1, %ymm\r3, %xmm31; vpxord (\off + 48)(%rdx), %xmm31, %xmm31
    vmovdqu32 %xmm31, (\off + 48)(%r11)
.endm

/* XOR bounded (1..64 B) from 4 xmm regs (r0..r3 low or high lane) using %rcx rem. */
.macro XOR_LO_REM r0, r1, r2, r3, done_lbl
    cmpq    $64, %rcx
    jb      95f
    XOR_LO_64 \r0, \r1, \r2, \r3, 0
    addq    $64, %rdx; addq $64, %r11; subq $64, %rcx
    jz      \done_lbl
    jmp     96f
95:
    vinserti32x4 $1, %xmm\r1, %ymm\r0, %ymm28
    vinserti32x4 $1, %xmm\r3, %ymm\r2, %ymm29
    vinserti64x4 $1, %ymm29, %zmm28, %zmm28
    movq    $-1, %rax; bzhiq %rcx, %rax, %rax; kmovq %rax, %k1
    vmovdqu8 (%rdx), %zmm29{%k1}{z}
    vpxord  %zmm29, %zmm28, %zmm28
    vmovdqu8 %zmm28, (%r11){%k1}
    jmp     \done_lbl
96:
.endm

.macro XOR_HI_REM r0, r1, r2, r3, done_lbl
    cmpq    $64, %rcx
    jb      97f
    XOR_HI_64 \r0, \r1, \r2, \r3, 0
    addq    $64, %rdx; addq $64, %r11; subq $64, %rcx
    jz      \done_lbl
    jmp     98f
97:
    vextracti32x4 $1, %ymm\r0, %xmm28; vextracti32x4 $1, %ymm\r1, %xmm29
    vextracti32x4 $1, %ymm\r2, %xmm30; vextracti32x4 $1, %ymm\r3, %xmm31
    vinserti32x4 $1, %xmm29, %ymm28, %ymm28
    vinserti32x4 $1, %xmm31, %ymm30, %ymm30
    vinserti64x4 $1, %ymm30, %zmm28, %zmm28
    movq    $-1, %rax; bzhiq %rcx, %rax, %rax; kmovq %rax, %k1
    vmovdqu8 (%rdx), %zmm29{%k1}{z}
    vpxord  %zmm29, %zmm28, %zmm28
    vmovdqu8 %zmm28, (%r11){%k1}
    jmp     \done_lbl
98:
.endm

/* Store 64 B full or partial block from low/high lanes of ymm r0..r3 -> (%r11). */
.macro STORE_LO_64 r0, r1, r2, r3, off
    vmovdqu32 %xmm\r0, (\off +  0)(%r11); vmovdqu32 %xmm\r1, (\off + 16)(%r11)
    vmovdqu32 %xmm\r2, (\off + 32)(%r11); vmovdqu32 %xmm\r3, (\off + 48)(%r11)
.endm

.macro STORE_HI_64 r0, r1, r2, r3, off
    vextracti32x4 $1, %ymm\r0, (\off +  0)(%r11)
    vextracti32x4 $1, %ymm\r1, (\off + 16)(%r11)
    vextracti32x4 $1, %ymm\r2, (\off + 32)(%r11)
    vextracti32x4 $1, %ymm\r3, (\off + 48)(%r11)
.endm

.macro STORE_LO_REM r0, r1, r2, r3, done_lbl
    cmpq    $64, %rcx
    jb      95f
    STORE_LO_64 \r0, \r1, \r2, \r3, 0
    addq    $64, %r11; subq $64, %rcx
    jz      \done_lbl
    jmp     96f
95:
    vinserti32x4 $1, %xmm\r1, %ymm\r0, %ymm28
    vinserti32x4 $1, %xmm\r3, %ymm\r2, %ymm29
    vinserti64x4 $1, %ymm29, %zmm28, %zmm28
    movq    $-1, %rax; bzhiq %rcx, %rax, %rax; kmovq %rax, %k1
    vmovdqu8 %zmm28, (%r11){%k1}
    jmp     \done_lbl
96:
.endm

.macro STORE_HI_REM r0, r1, r2, r3, done_lbl
    cmpq    $64, %rcx
    jb      97f
    STORE_HI_64 \r0, \r1, \r2, \r3, 0
    addq    $64, %r11; subq $64, %rcx
    jz      \done_lbl
    jmp     98f
97:
    vextracti32x4 $1, %ymm\r0, %xmm28; vextracti32x4 $1, %ymm\r1, %xmm29
    vextracti32x4 $1, %ymm\r2, %xmm30; vextracti32x4 $1, %ymm\r3, %xmm31
    vinserti32x4 $1, %xmm29, %ymm28, %ymm28
    vinserti32x4 $1, %xmm31, %ymm30, %ymm30
    vinserti64x4 $1, %ymm30, %zmm28, %zmm28
    movq    $-1, %rax; bzhiq %rcx, %rax, %rax; kmovq %rax, %k1
    vmovdqu8 %zmm28, (%r11){%k1}
    jmp     \done_lbl
98:
.endm

/* Transpose 4 horizontal ZMM rows (r0..r3) -> 4 contiguous 64 B blocks in r0..r3. */
.macro Z4_ROWS_TO_BLKS r0, r1, r2, r3, t0, t1, t2, t3
    vshufi32x4 $0x44, %zmm\r1, %zmm\r0, %zmm\t0
    vshufi32x4 $0xee, %zmm\r1, %zmm\r0, %zmm\t1
    vshufi32x4 $0x44, %zmm\r3, %zmm\r2, %zmm\t2
    vshufi32x4 $0xee, %zmm\r3, %zmm\r2, %zmm\t3
    vshufi32x4 $0x88, %zmm\t2, %zmm\t0, %zmm\r0
    vshufi32x4 $0xdd, %zmm\t2, %zmm\t0, %zmm\r1
    vshufi32x4 $0x88, %zmm\t3, %zmm\t1, %zmm\r2
    vshufi32x4 $0xdd, %zmm\t3, %zmm\t1, %zmm\r3
.endm

.macro XOR_ZBLK_REM blk, tmp, done_lbl
    cmpq    $64, %rcx
    jb      91f
    vpxord  (%rdx), %zmm\blk, %zmm\tmp
    vmovdqu8 %zmm\tmp, (%r11)
    addq    $64, %rdx; addq $64, %r11; subq $64, %rcx
    jz      \done_lbl
    jmp     92f
91:
    movq    $-1, %rax; bzhiq %rcx, %rax, %rax; kmovq %rax, %k1
    vmovdqu8 (%rdx), %zmm\tmp{%k1}{z}
    vpxord  %zmm\tmp, %zmm\blk, %zmm\tmp
    vmovdqu8 %zmm\tmp, (%r11){%k1}
    jmp     \done_lbl
92:
.endm

.macro STORE_ZBLK_REM blk, done_lbl
    cmpq    $64, %rcx
    jb      93f
    vmovdqu8 %zmm\blk, (%r11)
    addq    $64, %r11; subq $64, %rcx
    jz      \done_lbl
    jmp     94f
93:
    movq    $-1, %rax; bzhiq %rcx, %rax, %rax; kmovq %rax, %k1
    vmovdqu8 %zmm\blk, (%r11){%k1}
    jmp     \done_lbl
94:
.endm

/*
 * Run 6-block (3x2-blk YMM) core in ymm16..31.
 * Inputs: kptr, ctr32, nptr. Outputs: blocks 0..1 in ymm16..19, 2..3 in 20..23, 4..5 in 24..27.
 */
.macro Y6_CORE kptr, ctr32, nptr
    vbroadcasti32x4 .L_sigma(%rip), %ymm16
    vmovdqa32 %ymm16, %ymm20; vmovdqa32 %ymm16, %ymm24
    vbroadcasti32x4  0(\kptr), %ymm17
    vmovdqa32 %ymm17, %ymm21; vmovdqa32 %ymm17, %ymm25
    vbroadcasti32x4 16(\kptr), %ymm18
    vmovdqa32 %ymm18, %ymm22; vmovdqa32 %ymm18, %ymm26
    BUILD_ROW3 28, \ctr32, \nptr
    vinserti32x4 $1, %xmm28, %ymm28, %ymm28
    vpaddd  .L_ctr_y2_p2(%rip), %ymm28, %ymm29
    vpaddd  .L_ctr_y2_p4(%rip), %ymm28, %ymm30
    vpaddd  .L_ctr_z4(%rip),    %ymm28, %ymm28
    vmovdqa32 %ymm28, %ymm19; vmovdqa32 %ymm29, %ymm23; vmovdqa32 %ymm30, %ymm27
    movl    $10, %eax
.p2align 4
76:
    HDROUND_3Y
    decl    %eax
    jnz     76b
    vbroadcasti32x4 .L_sigma(%rip), %ymm31
    vpaddd  %ymm31, %ymm16, %ymm16; vpaddd %ymm31, %ymm20, %ymm20; vpaddd %ymm31, %ymm24, %ymm24
    vbroadcasti32x4  0(\kptr), %ymm31
    vpaddd  %ymm31, %ymm17, %ymm17; vpaddd %ymm31, %ymm21, %ymm21; vpaddd %ymm31, %ymm25, %ymm25
    vbroadcasti32x4 16(\kptr), %ymm31
    vpaddd  %ymm31, %ymm18, %ymm18; vpaddd %ymm31, %ymm22, %ymm22; vpaddd %ymm31, %ymm26, %ymm26
    vpaddd  %ymm28, %ymm19, %ymm19; vpaddd %ymm29, %ymm23, %ymm23; vpaddd %ymm30, %ymm27, %ymm27
.endm

/* Run 4-block (2x2-blk YMM) core in ymm16..28. */
.macro Y4_CORE kptr, ctr32, nptr
    vbroadcasti32x4 .L_sigma(%rip), %ymm24
    vbroadcasti32x4  0(\kptr), %ymm25
    vbroadcasti32x4 16(\kptr), %ymm26
    BUILD_ROW3 27, \ctr32, \nptr
    vinserti32x4 $1, %xmm27, %ymm27, %ymm27
    vpaddd  .L_ctr_y2_p2(%rip), %ymm27, %ymm28
    vpaddd  .L_ctr_z4(%rip),    %ymm27, %ymm27
    vmovdqa32 %ymm24, %ymm16; vmovdqa32 %ymm25, %ymm17
    vmovdqa32 %ymm26, %ymm18; vmovdqa32 %ymm27, %ymm19
    vmovdqa32 %ymm24, %ymm20; vmovdqa32 %ymm25, %ymm21
    vmovdqa32 %ymm26, %ymm22; vmovdqa32 %ymm28, %ymm23
    movl    $10, %eax
.p2align 4
74:
    HDROUND_2 ymm
    decl    %eax
    jnz     74b
    vpaddd  %ymm24, %ymm16, %ymm16; vpaddd %ymm25, %ymm17, %ymm17
    vpaddd  %ymm26, %ymm18, %ymm18; vpaddd %ymm27, %ymm19, %ymm19
    vpaddd  %ymm24, %ymm20, %ymm20; vpaddd %ymm25, %ymm21, %ymm21
    vpaddd  %ymm26, %ymm22, %ymm22; vpaddd %ymm28, %ymm23, %ymm23
.endm

/* 16-block vertical ZMM macros (zmm0..15 state, zmm16..31 init) */
.macro QR4_Z a0,a1,a2,a3, b0,b1,b2,b3, c0,c1,c2,c3, d0,d1,d2,d3
    vpaddd  %zmm\b0, %zmm\a0, %zmm\a0; vpaddd  %zmm\b1, %zmm\a1, %zmm\a1
    vpaddd  %zmm\b2, %zmm\a2, %zmm\a2; vpaddd  %zmm\b3, %zmm\a3, %zmm\a3
    vpxord  %zmm\a0, %zmm\d0, %zmm\d0; vpxord  %zmm\a1, %zmm\d1, %zmm\d1
    vpxord  %zmm\a2, %zmm\d2, %zmm\d2; vpxord  %zmm\a3, %zmm\d3, %zmm\d3
    vprold  $16, %zmm\d0, %zmm\d0;     vprold  $16, %zmm\d1, %zmm\d1
    vprold  $16, %zmm\d2, %zmm\d2;     vprold  $16, %zmm\d3, %zmm\d3
    vpaddd  %zmm\d0, %zmm\c0, %zmm\c0; vpaddd  %zmm\d1, %zmm\c1, %zmm\c1
    vpaddd  %zmm\d2, %zmm\c2, %zmm\c2; vpaddd  %zmm\d3, %zmm\c3, %zmm\c3
    vpxord  %zmm\c0, %zmm\b0, %zmm\b0; vpxord  %zmm\c1, %zmm\b1, %zmm\b1
    vpxord  %zmm\c2, %zmm\b2, %zmm\b2; vpxord  %zmm\c3, %zmm\b3, %zmm\b3
    vprold  $12, %zmm\b0, %zmm\b0;     vprold  $12, %zmm\b1, %zmm\b1
    vprold  $12, %zmm\b2, %zmm\b2;     vprold  $12, %zmm\b3, %zmm\b3
    vpaddd  %zmm\b0, %zmm\a0, %zmm\a0; vpaddd  %zmm\b1, %zmm\a1, %zmm\a1
    vpaddd  %zmm\b2, %zmm\a2, %zmm\a2; vpaddd  %zmm\b3, %zmm\a3, %zmm\a3
    vpxord  %zmm\a0, %zmm\d0, %zmm\d0; vpxord  %zmm\a1, %zmm\d1, %zmm\d1
    vpxord  %zmm\a2, %zmm\d2, %zmm\d2; vpxord  %zmm\a3, %zmm\d3, %zmm\d3
    vprold  $8, %zmm\d0, %zmm\d0;      vprold  $8, %zmm\d1, %zmm\d1
    vprold  $8, %zmm\d2, %zmm\d2;      vprold  $8, %zmm\d3, %zmm\d3
    vpaddd  %zmm\d0, %zmm\c0, %zmm\c0; vpaddd  %zmm\d1, %zmm\c1, %zmm\c1
    vpaddd  %zmm\d2, %zmm\c2, %zmm\c2; vpaddd  %zmm\d3, %zmm\c3, %zmm\c3
    vpxord  %zmm\c0, %zmm\b0, %zmm\b0; vpxord  %zmm\c1, %zmm\b1, %zmm\b1
    vpxord  %zmm\c2, %zmm\b2, %zmm\b2; vpxord  %zmm\c3, %zmm\b3, %zmm\b3
    vprold  $7, %zmm\b0, %zmm\b0;      vprold  $7, %zmm\b1, %zmm\b1
    vprold  $7, %zmm\b2, %zmm\b2;      vprold  $7, %zmm\b3, %zmm\b3
.endm

.macro Z16_INIT kptr, ctr32, nptr
    vpbroadcastd (.L_sigma + 0)(%rip),  %zmm16
    vpbroadcastd (.L_sigma + 4)(%rip),  %zmm17
    vpbroadcastd (.L_sigma + 8)(%rip),  %zmm18
    vpbroadcastd (.L_sigma + 12)(%rip), %zmm19
    vpbroadcastd  0(\kptr), %zmm20; vpbroadcastd  4(\kptr), %zmm21
    vpbroadcastd  8(\kptr), %zmm22; vpbroadcastd 12(\kptr), %zmm23
    vpbroadcastd 16(\kptr), %zmm24; vpbroadcastd 20(\kptr), %zmm25
    vpbroadcastd 24(\kptr), %zmm26; vpbroadcastd 28(\kptr), %zmm27
    vpbroadcastd \ctr32, %zmm28
    vpaddd       .L_seq16(%rip), %zmm28, %zmm28
    vpbroadcastd  0(\nptr), %zmm29
    vpbroadcastd  4(\nptr), %zmm30
    vpbroadcastd  8(\nptr), %zmm31
.endm

.macro Z16_CORE
    vmovdqa32 %zmm16, %zmm0;  vmovdqa32 %zmm17, %zmm1
    vmovdqa32 %zmm18, %zmm2;  vmovdqa32 %zmm19, %zmm3
    vmovdqa32 %zmm20, %zmm4;  vmovdqa32 %zmm21, %zmm5
    vmovdqa32 %zmm22, %zmm6;  vmovdqa32 %zmm23, %zmm7
    vmovdqa32 %zmm24, %zmm8;  vmovdqa32 %zmm25, %zmm9
    vmovdqa32 %zmm26, %zmm10; vmovdqa32 %zmm27, %zmm11
    vmovdqa32 %zmm28, %zmm12; vmovdqa32 %zmm29, %zmm13
    vmovdqa32 %zmm30, %zmm14; vmovdqa32 %zmm31, %zmm15
    movl    $(10), %eax
70:
    QR4_Z 0,1,2,3, 4,5,6,7, 8,9,10,11, 12,13,14,15
    QR4_Z 0,1,2,3, 5,6,7,4, 10,11,8,9, 15,12,13,14
    decl    %eax
    jnz     70b
    vpaddd  %zmm16, %zmm0,  %zmm0;  vpaddd  %zmm17, %zmm1,  %zmm1
    vpaddd  %zmm18, %zmm2,  %zmm2;  vpaddd  %zmm19, %zmm3,  %zmm3
    vpaddd  %zmm20, %zmm4,  %zmm4;  vpaddd  %zmm21, %zmm5,  %zmm5
    vpaddd  %zmm22, %zmm6,  %zmm6;  vpaddd  %zmm23, %zmm7,  %zmm7
    vpaddd  %zmm24, %zmm8,  %zmm8;  vpaddd  %zmm25, %zmm9,  %zmm9
    vpaddd  %zmm26, %zmm10, %zmm10; vpaddd  %zmm27, %zmm11, %zmm11
    vpaddd  %zmm28, %zmm12, %zmm12; vpaddd  %zmm29, %zmm13, %zmm13
    vpaddd  %zmm30, %zmm14, %zmm14; vpaddd  %zmm31, %zmm15, %zmm15
.endm

.macro T4X4_Z a, b, c, d
    vpunpckldq  %zmm\b, %zmm\a, %zmm16; vpunpckhdq  %zmm\b, %zmm\a, %zmm17
    vpunpckldq  %zmm\d, %zmm\c, %zmm18; vpunpckhdq  %zmm\d, %zmm\c, %zmm19
    vpunpcklqdq %zmm18, %zmm16, %zmm\a; vpunpckhqdq %zmm18, %zmm16, %zmm\b
    vpunpcklqdq %zmm19, %zmm17, %zmm\c; vpunpckhqdq %zmm19, %zmm17, %zmm\d
.endm

.macro Z16_TRANSPOSE
    T4X4_Z  0, 1, 2, 3
    T4X4_Z  4, 5, 6, 7
    T4X4_Z  8, 9,10,11
    T4X4_Z 12,13,14,15
    Z4_ROWS_TO_BLKS 0, 4,  8, 12, 16, 17, 18, 19
    Z4_ROWS_TO_BLKS 1, 5,  9, 13, 16, 17, 18, 19
    Z4_ROWS_TO_BLKS 2, 6, 10, 14, 16, 17, 18, 19
    Z4_ROWS_TO_BLKS 3, 7, 11, 15, 16, 17, 18, 19
.endm

.macro Z16_XOR_STORE_4 k, a, b, c, d, src, dst
    Z4_ROWS_TO_BLKS \a, \b, \c, \d, 16, 17, 18, 19
    vpxord  ((\k +  0) * 64)(\src), %zmm\a, %zmm\a
    vmovdqu32 %zmm\a, ((\k +  0) * 64)(\dst)
    vpxord  ((\k +  4) * 64)(\src), %zmm\b, %zmm\b
    vmovdqu32 %zmm\b, ((\k +  4) * 64)(\dst)
    vpxord  ((\k +  8) * 64)(\src), %zmm\c, %zmm\c
    vmovdqu32 %zmm\c, ((\k +  8) * 64)(\dst)
    vpxord  ((\k + 12) * 64)(\src), %zmm\d, %zmm\d
    vmovdqu32 %zmm\d, ((\k + 12) * 64)(\dst)
.endm

.macro WIN64_ENTER_ZMM16
#if ABI_WIN64
    subq    $(168), %rsp
    SAVE_XMMS_WIN64 0
#endif
.endm

.macro WIN64_EXIT_ZMM16
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    vpxor   %ymm0, %ymm0, %ymm0
    vmovdqu %ymm0,   0(%rsp)
    vmovdqu %ymm0,  32(%rsp)
    vmovdqu %ymm0,  64(%rsp)
    vmovdqu %ymm0,  96(%rsp)
    vmovdqu %ymm0, 128(%rsp)
    addq    $(168), %rsp
#endif
    vzeroupper
.endm

/* void turkey_chacha20_block_avx512(out[64], key[32], ctr, nonce[12]) */
FUNC_BEGIN(turkey_chacha20_block_avx512)
    vmovdqu32 .L_sigma(%rip), %xmm20
    vmovdqu32  0(ARG2), %xmm21
    vmovdqu32 16(ARG2), %xmm22
#if ABI_WIN64
    BUILD_ROW3 23, %r8d, %r9
#else
    BUILD_ROW3 23, %edx, %rcx
#endif
    vmovdqa32 %xmm20, %xmm16; vmovdqa32 %xmm21, %xmm17
    vmovdqa32 %xmm22, %xmm18; vmovdqa32 %xmm23, %xmm19
    movl    $10, %eax
.p2align 4
1:
    HDROUND_1 xmm, 16, 17, 18, 19
    decl    %eax
    jnz     1b
    vpaddd  %xmm20, %xmm16, %xmm16; vpaddd %xmm21, %xmm17, %xmm17
    vpaddd  %xmm22, %xmm18, %xmm18; vpaddd %xmm23, %xmm19, %xmm19
    vmovdqu32 %xmm16,  0(ARG1); vmovdqu32 %xmm17, 16(ARG1)
    vmovdqu32 %xmm18, 32(ARG1); vmovdqu32 %xmm19, 48(ARG1)
    ret
FUNC_END(turkey_chacha20_block_avx512)

/* void turkey_hchacha20_avx512(out[32], key[32], nonce16[16]) */
FUNC_BEGIN(turkey_hchacha20_avx512)
    vmovdqu32 .L_sigma(%rip), %xmm16
    vmovdqu32  0(ARG2), %xmm17
    vmovdqu32 16(ARG2), %xmm18
    vmovdqu32  0(ARG3), %xmm19
    movl    $10, %eax
.p2align 4
1:
    HDROUND_1 xmm, 16, 17, 18, 19
    decl    %eax
    jnz     1b
    vmovdqu32 %xmm16,  0(ARG1)
    vmovdqu32 %xmm19, 16(ARG1)
    ret
FUNC_END(turkey_hchacha20_avx512)

/*
 * void turkey_chacha20_otk_xor_avx512(otk[32], out, in, len, key[32], nonce[12])
 * Supports 1 <= len <= 960. No stack and no Win64 saves for len <= 448.
 */
FUNC_BEGIN(turkey_chacha20_otk_xor_avx512)
#if ABI_WIN64
    movq    %rcx, %r10              /* otk   */
    movq    %rdx, %r11              /* out   */
    movq    %r8,  %rdx              /* in    */
    movq    %r9,  %rcx              /* len   */
    movq    40(%rsp), %r8           /* key   */
    movq    48(%rsp), %r9           /* nonce */
#else
    movq    %rdi, %r10
    movq    %rsi, %r11
#endif
    cmpq    $448, %rcx
    ja      .L_otk_xor_16
    cmpq    $320, %rcx
    ja      .L_otk_xor_8
    cmpq    $192, %rcx
    ja      .L_otk_xor_6
    cmpq    $64, %rcx
    ja      .L_otk_xor_4

    /* 1..64 B: 2-block horizontal ymm16..23 (no ZMM for len == 64). */
    vbroadcasti32x4 .L_sigma(%rip), %ymm20
    vbroadcasti32x4  0(%r8), %ymm21
    vbroadcasti32x4 16(%r8), %ymm22
    xorl    %eax, %eax
    BUILD_ROW3 23, %eax, %r9
    vinserti32x4 $1, %xmm23, %ymm23, %ymm23
    vpaddd  .L_ctr_z4(%rip), %ymm23, %ymm23
    vmovdqa32 %ymm20, %ymm16; vmovdqa32 %ymm21, %ymm17
    vmovdqa32 %ymm22, %ymm18; vmovdqa32 %ymm23, %ymm19
    movl    $10, %eax
.p2align 4
1:
    HDROUND_1 ymm, 16, 17, 18, 19
    decl    %eax
    jnz     1b
    vpaddd  %ymm20, %ymm16, %ymm16; vpaddd %ymm21, %ymm17, %ymm17
    vpaddd  %ymm22, %ymm18, %ymm18; vpaddd %ymm23, %ymm19, %ymm19
    vmovdqu32 %xmm16,  0(%r10)
    vmovdqu32 %xmm17, 16(%r10)
    XOR_HI_REM 16, 17, 18, 19, .L_otk_xor_done
    ret

.p2align 4
.L_otk_xor_4:
    /* 65..192 B: 4-block (2x2-blk YMM). */
    xorl    %eax, %eax
    Y4_CORE %r8, %eax, %r9
    vmovdqu32 %xmm16,  0(%r10)
    vmovdqu32 %xmm17, 16(%r10)
    /* len > 64 -> block 1 (high lane of ymm16..19) is full. */
    XOR_HI_64 16, 17, 18, 19, 0
    addq    $64, %rdx; addq $64, %r11; subq $64, %rcx
    XOR_LO_REM 20, 21, 22, 23, .L_otk_xor_done
    XOR_HI_REM 20, 21, 22, 23, .L_otk_xor_done
    ret

.p2align 4
.L_otk_xor_6:
    /* 193..320 B: 6-block (3x2-blk YMM). */
    xorl    %eax, %eax
    Y6_CORE %r8, %eax, %r9
    vmovdqu32 %xmm16,  0(%r10)
    vmovdqu32 %xmm17, 16(%r10)
    /* len > 192 -> blocks 1, 2, 3 (192 B) are always full. */
    XOR_HI_64 16, 17, 18, 19,   0
    XOR_LO_64 20, 21, 22, 23,  64
    XOR_HI_64 20, 21, 22, 23, 128
    addq    $192, %rdx; addq $192, %r11; subq $192, %rcx
    XOR_LO_REM 24, 25, 26, 27, .L_otk_xor_done
    XOR_HI_REM 24, 25, 26, 27, .L_otk_xor_done
    ret

.p2align 4
.L_otk_xor_8:
    /* 321..448 B: 2x4-block horizontal ZMM. */
    vbroadcasti32x4 .L_sigma(%rip), %zmm24
    vbroadcasti32x4  0(%r8), %zmm25
    vbroadcasti32x4 16(%r8), %zmm26
    xorl    %eax, %eax
    BUILD_ROW3 27, %eax, %r9
    vshufi32x4 $0x00, %zmm27, %zmm27, %zmm27
    vpaddd  .L_ctr_z4_p4(%rip), %zmm27, %zmm28
    vpaddd  .L_ctr_z4(%rip),    %zmm27, %zmm27
    vmovdqa32 %zmm24, %zmm16; vmovdqa32 %zmm25, %zmm17
    vmovdqa32 %zmm26, %zmm18; vmovdqa32 %zmm27, %zmm19
    vmovdqa32 %zmm24, %zmm20; vmovdqa32 %zmm25, %zmm21
    vmovdqa32 %zmm26, %zmm22; vmovdqa32 %zmm28, %zmm23
    movl    $10, %eax
.p2align 4
3:
    HDROUND_2 zmm
    decl    %eax
    jnz     3b
    vpaddd  %zmm24, %zmm16, %zmm16; vpaddd %zmm25, %zmm17, %zmm17
    vpaddd  %zmm26, %zmm18, %zmm18; vpaddd %zmm27, %zmm19, %zmm19
    vpaddd  %zmm24, %zmm20, %zmm20; vpaddd %zmm25, %zmm21, %zmm21
    vpaddd  %zmm26, %zmm22, %zmm22; vpaddd %zmm28, %zmm23, %zmm23
    Z4_ROWS_TO_BLKS 16, 17, 18, 19, 24, 25, 26, 27
    Z4_ROWS_TO_BLKS 20, 21, 22, 23, 24, 25, 26, 27
    vmovdqu8 %ymm16, (%r10)
    /* len > 320 -> blocks 1..5 (320 B) are full. */
    vpxord   0(%rdx), %zmm17, %zmm24; vmovdqu8 %zmm24,   0(%r11)
    vpxord  64(%rdx), %zmm18, %zmm25; vmovdqu8 %zmm25,  64(%r11)
    vpxord 128(%rdx), %zmm19, %zmm26; vmovdqu8 %zmm26, 128(%r11)
    vpxord 192(%rdx), %zmm20, %zmm27; vmovdqu8 %zmm27, 192(%r11)
    vpxord 256(%rdx), %zmm21, %zmm24; vmovdqu8 %zmm24, 256(%r11)
    addq    $320, %rdx; addq $320, %r11; subq $320, %rcx
    XOR_ZBLK_REM 22, 24, .L_otk_xor_done
    XOR_ZBLK_REM 23, 24, .L_otk_xor_done
.L_otk_xor_done:
    ret

.p2align 4
.L_otk_xor_16:
    /* 449..960 B: 16-block vertical ZMM (block 0 = OTK, blocks 1..15 = msg). */
    WIN64_ENTER_ZMM16
    xorl    %eax, %eax
    Z16_INIT %r8, %eax, %r9
    Z16_CORE
    Z16_TRANSPOSE
    vmovdqu8 %ymm0, (%r10)
    vpxord   0(%rdx), %zmm1, %zmm16; vmovdqu8 %zmm16,   0(%r11)
    vpxord  64(%rdx), %zmm2, %zmm17; vmovdqu8 %zmm17,  64(%r11)
    vpxord 128(%rdx), %zmm3, %zmm18; vmovdqu8 %zmm18, 128(%r11)
    vpxord 192(%rdx), %zmm4, %zmm19; vmovdqu8 %zmm19, 192(%r11)
    vpxord 256(%rdx), %zmm5, %zmm16; vmovdqu8 %zmm16, 256(%r11)
    vpxord 320(%rdx), %zmm6, %zmm17; vmovdqu8 %zmm17, 320(%r11)
    vpxord 384(%rdx), %zmm7, %zmm18; vmovdqu8 %zmm18, 384(%r11)
    addq    $448, %rdx; addq $448, %r11; subq $448, %rcx
    XOR_ZBLK_REM  8, 16, .L_otk_xor_16_done
    XOR_ZBLK_REM  9, 16, .L_otk_xor_16_done
    XOR_ZBLK_REM 10, 16, .L_otk_xor_16_done
    XOR_ZBLK_REM 11, 16, .L_otk_xor_16_done
    XOR_ZBLK_REM 12, 16, .L_otk_xor_16_done
    XOR_ZBLK_REM 13, 16, .L_otk_xor_16_done
    XOR_ZBLK_REM 14, 16, .L_otk_xor_16_done
    XOR_ZBLK_REM 15, 16, .L_otk_xor_16_done
.L_otk_xor_16_done:
    WIN64_EXIT_ZMM16
    ret
FUNC_END(turkey_chacha20_otk_xor_avx512)

/*
 * void turkey_chacha20_otk_ks_avx512(otk[32], ks_out, len, key[32], nonce[12])
 * Supports 1 <= len <= 448. No stack and no Win64 saves.
 */
FUNC_BEGIN(turkey_chacha20_otk_ks_avx512)
#if ABI_WIN64
    movq    %rcx, %r10
    movq    %rdx, %r11
    movq    %r8,  %rcx
    movq    %r9,  %r8
    movq    40(%rsp), %r9
#else
    movq    %rdi, %r10
    movq    %rsi, %r11
    movq    %r8,  %r9
    movq    %rcx, %r8
    movq    %rdx, %rcx
#endif
    cmpq    $320, %rcx
    ja      .L_otk_ks_8
    cmpq    $192, %rcx
    ja      .L_otk_ks_6
    cmpq    $64, %rcx
    ja      .L_otk_ks_4

    /* 1..64 B: 2-block horizontal ymm16..23. */
    vbroadcasti32x4 .L_sigma(%rip), %ymm20
    vbroadcasti32x4  0(%r8), %ymm21
    vbroadcasti32x4 16(%r8), %ymm22
    xorl    %eax, %eax
    BUILD_ROW3 23, %eax, %r9
    vinserti32x4 $1, %xmm23, %ymm23, %ymm23
    vpaddd  .L_ctr_z4(%rip), %ymm23, %ymm23
    vmovdqa32 %ymm20, %ymm16; vmovdqa32 %ymm21, %ymm17
    vmovdqa32 %ymm22, %ymm18; vmovdqa32 %ymm23, %ymm19
    movl    $10, %eax
.p2align 4
1:
    HDROUND_1 ymm, 16, 17, 18, 19
    decl    %eax
    jnz     1b
    vpaddd  %ymm20, %ymm16, %ymm16; vpaddd %ymm21, %ymm17, %ymm17
    vpaddd  %ymm22, %ymm18, %ymm18; vpaddd %ymm23, %ymm19, %ymm19
    vmovdqu32 %xmm16,  0(%r10)
    vmovdqu32 %xmm17, 16(%r10)
    STORE_HI_REM 16, 17, 18, 19, .L_otk_ks_done
    ret

.p2align 4
.L_otk_ks_4:
    /* 65..192 B: 4-block (2x2-blk YMM). */
    xorl    %eax, %eax
    Y4_CORE %r8, %eax, %r9
    vmovdqu32 %xmm16,  0(%r10)
    vmovdqu32 %xmm17, 16(%r10)
    STORE_HI_64 16, 17, 18, 19, 0
    addq    $64, %r11; subq $64, %rcx
    STORE_LO_REM 20, 21, 22, 23, .L_otk_ks_done
    STORE_HI_REM 20, 21, 22, 23, .L_otk_ks_done
    ret

.p2align 4
.L_otk_ks_6:
    /* 193..320 B: 6-block (3x2-blk YMM). */
    xorl    %eax, %eax
    Y6_CORE %r8, %eax, %r9
    vmovdqu32 %xmm16,  0(%r10)
    vmovdqu32 %xmm17, 16(%r10)
    STORE_HI_64 16, 17, 18, 19,   0
    STORE_LO_64 20, 21, 22, 23,  64
    STORE_HI_64 20, 21, 22, 23, 128
    addq    $192, %r11; subq $192, %rcx
    STORE_LO_REM 24, 25, 26, 27, .L_otk_ks_done
    STORE_HI_REM 24, 25, 26, 27, .L_otk_ks_done
    ret

.p2align 4
.L_otk_ks_8:
    /* 321..448 B: 2x4-block horizontal ZMM. */
    vbroadcasti32x4 .L_sigma(%rip), %zmm24
    vbroadcasti32x4  0(%r8), %zmm25
    vbroadcasti32x4 16(%r8), %zmm26
    xorl    %eax, %eax
    BUILD_ROW3 27, %eax, %r9
    vshufi32x4 $0x00, %zmm27, %zmm27, %zmm27
    vpaddd  .L_ctr_z4_p4(%rip), %zmm27, %zmm28
    vpaddd  .L_ctr_z4(%rip),    %zmm27, %zmm27
    vmovdqa32 %zmm24, %zmm16; vmovdqa32 %zmm25, %zmm17
    vmovdqa32 %zmm26, %zmm18; vmovdqa32 %zmm27, %zmm19
    vmovdqa32 %zmm24, %zmm20; vmovdqa32 %zmm25, %zmm21
    vmovdqa32 %zmm26, %zmm22; vmovdqa32 %zmm28, %zmm23
    movl    $10, %eax
.p2align 4
3:
    HDROUND_2 zmm
    decl    %eax
    jnz     3b
    vpaddd  %zmm24, %zmm16, %zmm16; vpaddd %zmm25, %zmm17, %zmm17
    vpaddd  %zmm26, %zmm18, %zmm18; vpaddd %zmm27, %zmm19, %zmm19
    vpaddd  %zmm24, %zmm20, %zmm20; vpaddd %zmm25, %zmm21, %zmm21
    vpaddd  %zmm26, %zmm22, %zmm22; vpaddd %zmm28, %zmm23, %zmm23
    Z4_ROWS_TO_BLKS 16, 17, 18, 19, 24, 25, 26, 27
    Z4_ROWS_TO_BLKS 20, 21, 22, 23, 24, 25, 26, 27
    vmovdqu8 %ymm16, (%r10)
    vmovdqu8 %zmm17,   0(%r11); vmovdqu8 %zmm18,  64(%r11)
    vmovdqu8 %zmm19, 128(%r11); vmovdqu8 %zmm20, 192(%r11)
    vmovdqu8 %zmm21, 256(%r11)
    addq    $320, %r11; subq $320, %rcx
    STORE_ZBLK_REM 22, .L_otk_ks_done
    STORE_ZBLK_REM 23, .L_otk_ks_done
.L_otk_ks_done:
    ret
FUNC_END(turkey_chacha20_otk_ks_avx512)

/*
 * size_t turkey_chacha20_ks_avx512(ks, len, key[32], ctr, nonce[12])
 * Writes whole blocks (64/128/256/384/512/1024 B, at least min(len, 1024)).
 */
FUNC_BEGIN(turkey_chacha20_ks_avx512)
#if ABI_WIN64
    movq    %rcx, %r11
    movq    %rdx, %rcx
    movl    %r9d, %r10d
    movq    40(%rsp), %r9
#else
    movq    %rdi, %r11
    movl    %ecx, %r10d
    movq    %rsi, %rcx
    movq    %r8,  %r9
    movq    %rdx, %r8
#endif
    cmpq    $512, %rcx
    ja      .L_ks_16
    cmpq    $384, %rcx
    ja      .L_ks_8
    cmpq    $256, %rcx
    ja      .L_ks_6
    cmpq    $128, %rcx
    ja      .L_ks_4
    cmpq    $64, %rcx
    ja      .L_ks_2

    /* 1 block -> 64 B */
    vmovdqu32 .L_sigma(%rip), %xmm20
    vmovdqu32  0(%r8), %xmm21
    vmovdqu32 16(%r8), %xmm22
    BUILD_ROW3 23, %r10d, %r9
    vmovdqa32 %xmm20, %xmm16; vmovdqa32 %xmm21, %xmm17
    vmovdqa32 %xmm22, %xmm18; vmovdqa32 %xmm23, %xmm19
    movl    $10, %eax
.p2align 4
1:
    HDROUND_1 xmm, 16, 17, 18, 19
    decl    %eax
    jnz     1b
    vpaddd  %xmm20, %xmm16, %xmm16; vpaddd %xmm21, %xmm17, %xmm17
    vpaddd  %xmm22, %xmm18, %xmm18; vpaddd %xmm23, %xmm19, %xmm19
    STORE_LO_64 16, 17, 18, 19, 0
    movl    $64, %eax
    ret

.p2align 4
.L_ks_2:
    /* 2 blocks -> 128 B */
    vbroadcasti32x4 .L_sigma(%rip), %ymm20
    vbroadcasti32x4  0(%r8), %ymm21
    vbroadcasti32x4 16(%r8), %ymm22
    BUILD_ROW3 23, %r10d, %r9
    vinserti32x4 $1, %xmm23, %ymm23, %ymm23
    vpaddd  .L_ctr_z4(%rip), %ymm23, %ymm23
    vmovdqa32 %ymm20, %ymm16; vmovdqa32 %ymm21, %ymm17
    vmovdqa32 %ymm22, %ymm18; vmovdqa32 %ymm23, %ymm19
    movl    $10, %eax
.p2align 4
2:
    HDROUND_1 ymm, 16, 17, 18, 19
    decl    %eax
    jnz     2b
    vpaddd  %ymm20, %ymm16, %ymm16; vpaddd %ymm21, %ymm17, %ymm17
    vpaddd  %ymm22, %ymm18, %ymm18; vpaddd %ymm23, %ymm19, %ymm19
    STORE_LO_64 16, 17, 18, 19,  0
    STORE_HI_64 16, 17, 18, 19, 64
    movl    $128, %eax
    ret

.p2align 4
.L_ks_4:
    /* 4 blocks -> 256 B (2x2-blk YMM) */
    Y4_CORE %r8, %r10d, %r9
    STORE_LO_64 16, 17, 18, 19,   0
    STORE_HI_64 16, 17, 18, 19,  64
    STORE_LO_64 20, 21, 22, 23, 128
    STORE_HI_64 20, 21, 22, 23, 192
    movl    $256, %eax
    ret

.p2align 4
.L_ks_6:
    /* 6 blocks -> 384 B (3x2-blk YMM) */
    Y6_CORE %r8, %r10d, %r9
    STORE_LO_64 16, 17, 18, 19,   0
    STORE_HI_64 16, 17, 18, 19,  64
    STORE_LO_64 20, 21, 22, 23, 128
    STORE_HI_64 20, 21, 22, 23, 192
    STORE_LO_64 24, 25, 26, 27, 256
    STORE_HI_64 24, 25, 26, 27, 320
    movl    $384, %eax
    ret

.p2align 4
.L_ks_8:
    /* 8 blocks -> 512 B (2x4-blk ZMM) */
    vbroadcasti32x4 .L_sigma(%rip), %zmm24
    vbroadcasti32x4  0(%r8), %zmm25
    vbroadcasti32x4 16(%r8), %zmm26
    BUILD_ROW3 27, %r10d, %r9
    vshufi32x4 $0x00, %zmm27, %zmm27, %zmm27
    vpaddd  .L_ctr_z4_p4(%rip), %zmm27, %zmm28
    vpaddd  .L_ctr_z4(%rip),    %zmm27, %zmm27
    vmovdqa32 %zmm24, %zmm16; vmovdqa32 %zmm25, %zmm17
    vmovdqa32 %zmm26, %zmm18; vmovdqa32 %zmm27, %zmm19
    vmovdqa32 %zmm24, %zmm20; vmovdqa32 %zmm25, %zmm21
    vmovdqa32 %zmm26, %zmm22; vmovdqa32 %zmm28, %zmm23
    movl    $10, %eax
.p2align 4
4:
    HDROUND_2 zmm
    decl    %eax
    jnz     4b
    vpaddd  %zmm24, %zmm16, %zmm16; vpaddd %zmm25, %zmm17, %zmm17
    vpaddd  %zmm26, %zmm18, %zmm18; vpaddd %zmm27, %zmm19, %zmm19
    vpaddd  %zmm24, %zmm20, %zmm20; vpaddd %zmm25, %zmm21, %zmm21
    vpaddd  %zmm26, %zmm22, %zmm22; vpaddd %zmm28, %zmm23, %zmm23
    Z4_ROWS_TO_BLKS 16, 17, 18, 19, 24, 25, 26, 27
    Z4_ROWS_TO_BLKS 20, 21, 22, 23, 24, 25, 26, 27
    vmovdqu32 %zmm16,   0(%r11); vmovdqu32 %zmm17,  64(%r11)
    vmovdqu32 %zmm18, 128(%r11); vmovdqu32 %zmm19, 192(%r11)
    vmovdqu32 %zmm20, 256(%r11); vmovdqu32 %zmm21, 320(%r11)
    vmovdqu32 %zmm22, 384(%r11); vmovdqu32 %zmm23, 448(%r11)
    movl    $512, %eax
    ret

.p2align 4
.L_ks_16:
    /* 16 blocks -> 1024 B */
    WIN64_ENTER_ZMM16
    Z16_INIT %r8, %r10d, %r9
    Z16_CORE
    Z16_TRANSPOSE
    vmovdqu32 %zmm0,    0(%r11); vmovdqu32 %zmm1,   64(%r11)
    vmovdqu32 %zmm2,  128(%r11); vmovdqu32 %zmm3,  192(%r11)
    vmovdqu32 %zmm4,  256(%r11); vmovdqu32 %zmm5,  320(%r11)
    vmovdqu32 %zmm6,  384(%r11); vmovdqu32 %zmm7,  448(%r11)
    vmovdqu32 %zmm8,  512(%r11); vmovdqu32 %zmm9,  576(%r11)
    vmovdqu32 %zmm10, 640(%r11); vmovdqu32 %zmm11, 704(%r11)
    vmovdqu32 %zmm12, 768(%r11); vmovdqu32 %zmm13, 832(%r11)
    vmovdqu32 %zmm14, 896(%r11); vmovdqu32 %zmm15, 960(%r11)
    WIN64_EXIT_ZMM16
    movl    $1024, %eax
    ret
FUNC_END(turkey_chacha20_ks_avx512)

/* void turkey_chacha20_xor_avx512(out, in, len, key[32], ctr, nonce[12]) */
FUNC_BEGIN(turkey_chacha20_xor_avx512)
#if ABI_WIN64
    movq    %rcx, %r11
    movq    %r8,  %rcx
    movq    %r9,  %r10
    movl    40(%rsp), %r8d
    movq    48(%rsp), %r9
#else
    movq    %rdi, %r11
    movq    %rcx, %r10
    movq    %rdx, %rcx
    movq    %rsi, %rdx
#endif
    testq   %rcx, %rcx
    jz      .L_xor_ret
    cmpq    $512, %rcx
    ja      .L_xor_gt512

.L_xor_le512:
    cmpq    $384, %rcx
    ja      .L_xor_8
    cmpq    $256, %rcx
    ja      .L_xor_6
    cmpq    $128, %rcx
    ja      .L_xor_4
    cmpq    $64, %rcx
    ja      .L_xor_2

    /* 1..64 B: 1-block xmm16..23. */
    vmovdqu32 .L_sigma(%rip), %xmm20
    vmovdqu32  0(%r10), %xmm21
    vmovdqu32 16(%r10), %xmm22
    BUILD_ROW3 23, %r8d, %r9
    vmovdqa32 %xmm20, %xmm16; vmovdqa32 %xmm21, %xmm17
    vmovdqa32 %xmm22, %xmm18; vmovdqa32 %xmm23, %xmm19
    movl    $10, %eax
.p2align 4
1:
    HDROUND_1 xmm, 16, 17, 18, 19
    decl    %eax
    jnz     1b
    vpaddd  %xmm20, %xmm16, %xmm16; vpaddd %xmm21, %xmm17, %xmm17
    vpaddd  %xmm22, %xmm18, %xmm18; vpaddd %xmm23, %xmm19, %xmm19
    XOR_LO_REM 16, 17, 18, 19, .L_xor_ret
.L_xor_ret:
    ret

.p2align 4
.L_xor_2:
    /* 65..128 B: 2-block horizontal ymm16..23. */
    vbroadcasti32x4 .L_sigma(%rip), %ymm20
    vbroadcasti32x4  0(%r10), %ymm21
    vbroadcasti32x4 16(%r10), %ymm22
    BUILD_ROW3 23, %r8d, %r9
    vinserti32x4 $1, %xmm23, %ymm23, %ymm23
    vpaddd  .L_ctr_z4(%rip), %ymm23, %ymm23
    vmovdqa32 %ymm20, %ymm16; vmovdqa32 %ymm21, %ymm17
    vmovdqa32 %ymm22, %ymm18; vmovdqa32 %ymm23, %ymm19
    movl    $10, %eax
.p2align 4
2:
    HDROUND_1 ymm, 16, 17, 18, 19
    decl    %eax
    jnz     2b
    vpaddd  %ymm20, %ymm16, %ymm16; vpaddd %ymm21, %ymm17, %ymm17
    vpaddd  %ymm22, %ymm18, %ymm18; vpaddd %ymm23, %ymm19, %ymm19
    XOR_LO_64 16, 17, 18, 19, 0
    addq    $64, %rdx; addq $64, %r11; subq $64, %rcx
    XOR_HI_REM 16, 17, 18, 19, .L_xor_ret
    ret

.p2align 4
.L_xor_4:
    /* 129..256 B: 4-block (2x2-blk YMM). */
    Y4_CORE %r10, %r8d, %r9
    XOR_LO_64 16, 17, 18, 19,  0
    XOR_HI_64 16, 17, 18, 19, 64
    addq    $128, %rdx; addq $128, %r11; subq $128, %rcx
    XOR_LO_REM 20, 21, 22, 23, .L_xor_ret
    XOR_HI_REM 20, 21, 22, 23, .L_xor_ret
    ret

.p2align 4
.L_xor_6:
    /* 257..384 B: 6-block (3x2-blk YMM). */
    Y6_CORE %r10, %r8d, %r9
    XOR_LO_64 16, 17, 18, 19,   0
    XOR_HI_64 16, 17, 18, 19,  64
    XOR_LO_64 20, 21, 22, 23, 128
    XOR_HI_64 20, 21, 22, 23, 192
    addq    $256, %rdx; addq $256, %r11; subq $256, %rcx
    XOR_LO_REM 24, 25, 26, 27, .L_xor_ret
    XOR_HI_REM 24, 25, 26, 27, .L_xor_ret
    ret

.p2align 4
.L_xor_8:
    /* 385..512 B: 2x4-block horizontal ZMM. */
    vbroadcasti32x4 .L_sigma(%rip), %zmm24
    vbroadcasti32x4  0(%r10), %zmm25
    vbroadcasti32x4 16(%r10), %zmm26
    BUILD_ROW3 27, %r8d, %r9
    vshufi32x4 $0x00, %zmm27, %zmm27, %zmm27
    vpaddd  .L_ctr_z4_p4(%rip), %zmm27, %zmm28
    vpaddd  .L_ctr_z4(%rip),    %zmm27, %zmm27
    vmovdqa32 %zmm24, %zmm16; vmovdqa32 %zmm25, %zmm17
    vmovdqa32 %zmm26, %zmm18; vmovdqa32 %zmm27, %zmm19
    vmovdqa32 %zmm24, %zmm20; vmovdqa32 %zmm25, %zmm21
    vmovdqa32 %zmm26, %zmm22; vmovdqa32 %zmm28, %zmm23
    movl    $10, %eax
.p2align 4
4:
    HDROUND_2 zmm
    decl    %eax
    jnz     4b
    vpaddd  %zmm24, %zmm16, %zmm16; vpaddd %zmm25, %zmm17, %zmm17
    vpaddd  %zmm26, %zmm18, %zmm18; vpaddd %zmm27, %zmm19, %zmm19
    vpaddd  %zmm24, %zmm20, %zmm20; vpaddd %zmm25, %zmm21, %zmm21
    vpaddd  %zmm26, %zmm22, %zmm22; vpaddd %zmm28, %zmm23, %zmm23
    Z4_ROWS_TO_BLKS 16, 17, 18, 19, 24, 25, 26, 27
    Z4_ROWS_TO_BLKS 20, 21, 22, 23, 24, 25, 26, 27
    vpxord   0(%rdx), %zmm16, %zmm24; vmovdqu8 %zmm24,   0(%r11)
    vpxord  64(%rdx), %zmm17, %zmm25; vmovdqu8 %zmm25,  64(%r11)
    vpxord 128(%rdx), %zmm18, %zmm26; vmovdqu8 %zmm26, 128(%r11)
    vpxord 192(%rdx), %zmm19, %zmm27; vmovdqu8 %zmm27, 192(%r11)
    vpxord 256(%rdx), %zmm20, %zmm24; vmovdqu8 %zmm24, 256(%r11)
    vpxord 320(%rdx), %zmm21, %zmm25; vmovdqu8 %zmm25, 320(%r11)
    addq    $384, %rdx; addq $384, %r11; subq $384, %rcx
    XOR_ZBLK_REM 22, 24, .L_xor_ret
    XOR_ZBLK_REM 23, 24, .L_xor_ret
    ret

.p2align 5
.L_xor_gt512:
    WIN64_ENTER_ZMM16
    Z16_INIT %r10, %r8d, %r9
    cmpq    $1024, %rcx
    jb      .L_xor_tail_gt512

.p2align 5
.L_xor_loop16:
    Z16_CORE
    T4X4_Z  0, 1, 2, 3
    T4X4_Z  4, 5, 6, 7
    T4X4_Z  8, 9,10,11
    T4X4_Z 12,13,14,15
    Z16_XOR_STORE_4 0, 0, 4,  8, 12, %rdx, %r11
    Z16_XOR_STORE_4 1, 1, 5,  9, 13, %rdx, %r11
    Z16_XOR_STORE_4 2, 2, 6, 10, 14, %rdx, %r11
    Z16_XOR_STORE_4 3, 3, 7, 11, 15, %rdx, %r11
    addq    $1024, %rdx
    addq    $1024, %r11
    addl    $16, %r8d
    subq    $1024, %rcx
    cmpq    $512, %rcx
    jbe     .L_xor_loop16_end
    vpbroadcastd (.L_sigma + 0)(%rip),  %zmm16
    vpbroadcastd (.L_sigma + 4)(%rip),  %zmm17
    vpbroadcastd (.L_sigma + 8)(%rip),  %zmm18
    vpbroadcastd (.L_sigma + 12)(%rip), %zmm19
    vpaddd  .L_16(%rip){1to16}, %zmm28, %zmm28
    cmpq    $1024, %rcx
    jae     .L_xor_loop16

.L_xor_tail_gt512:
    Z16_CORE
    Z16_TRANSPOSE
    vpxord   0(%rdx), %zmm0, %zmm16; vmovdqu8 %zmm16,   0(%r11)
    vpxord  64(%rdx), %zmm1, %zmm17; vmovdqu8 %zmm17,  64(%r11)
    vpxord 128(%rdx), %zmm2, %zmm18; vmovdqu8 %zmm18, 128(%r11)
    vpxord 192(%rdx), %zmm3, %zmm19; vmovdqu8 %zmm19, 192(%r11)
    vpxord 256(%rdx), %zmm4, %zmm16; vmovdqu8 %zmm16, 256(%r11)
    vpxord 320(%rdx), %zmm5, %zmm17; vmovdqu8 %zmm17, 320(%r11)
    vpxord 384(%rdx), %zmm6, %zmm18; vmovdqu8 %zmm18, 384(%r11)
    vpxord 448(%rdx), %zmm7, %zmm19; vmovdqu8 %zmm19, 448(%r11)
    addq    $512, %rdx; addq $512, %r11; subq $512, %rcx
    XOR_ZBLK_REM  8, 16, .L_xor_16_done
    XOR_ZBLK_REM  9, 16, .L_xor_16_done
    XOR_ZBLK_REM 10, 16, .L_xor_16_done
    XOR_ZBLK_REM 11, 16, .L_xor_16_done
    XOR_ZBLK_REM 12, 16, .L_xor_16_done
    XOR_ZBLK_REM 13, 16, .L_xor_16_done
    XOR_ZBLK_REM 14, 16, .L_xor_16_done
    XOR_ZBLK_REM 15, 16, .L_xor_16_done
.L_xor_16_done:
    WIN64_EXIT_ZMM16
    ret

.L_xor_loop16_end:
    WIN64_EXIT_ZMM16
    testq   %rcx, %rcx
    jnz     .L_xor_le512
    ret
FUNC_END(turkey_chacha20_xor_avx512)

NOTE_GNU_STACK
