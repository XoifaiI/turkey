/*
 * sha512_neon.S - SHA-512 compression for AArch64 without FEAT_SHA512: scalar rounds with a 2-lane
 * NEON message schedule (MIT OR Apache-2.0).
 *
 * Frame 176 B: x19..x24 (48 B) and wk[16] (128 B, wiped before return).
 * Scalar and NEON instructions alternate for the dual-issue pipeline of Cortex-A55.
 *
 * Register map:
 *   x0       : uint64_t h[8] (state in/out)
 *   x1       : const uint8_t *blocks
 *   x2       : size_t nblocks
 *   x3       : K pointer for the current block
 *   x4..x11  : SHA-512 state words a..h, renamed each round
 *   x12, x21 : b ^ c carried to the next round for the 2-operation Maj, alternating
 *   x13, x14 : wk[r], wk[r+1] pair loaded from the 128 B ring
 *   x15..x17 : round scratch (Ch, S1)
 *   x19      : base pointer to K[0..79]
 *   w20      : 16-round outer loop counter (4..1)
 *   x22, x23 : round scratch (S0, Maj)
 *   x24      : t_base = h + wk[r]
 *   v0..v7   : 16-word message schedule ring (2 x u64 lanes each)
 *   v16..v19 : ext vectors of w7, reused as w15 two chunks later
 *   v20..v28 : NEON schedule scratch
 *   v29      : ROR-8 byte-permute mask {1..7,0, 9..15,8}
 *   v30, v31 : K load / W+K store pair
 *   [sp, #0..47]   : saved x19..x24
 *   [sp, #48..175] : wk[16] ring
 */

#include "arm64_asm_abi.inc"

/* One scalar round, used in the final 16 rounds. */
.macro SHA512_GPR_RND a, b, c, d, e, f, g, h, bcin, bcout, has_nxt, nxt_wk, ldp_off
    ror  x17, \e, #14
    ror  x22, \a, #28
    bic  x15, \g, \e
    and  x16, \f, \e
    eor  \bcout, \a, \b
    eor  x17, x17, \e, ror #18
    orr  x15, x16, x15
    eor  x22, x22, \a, ror #34
    and  x23, \bcin, \bcout
    add  x15, x24, x15
    eor  x17, x17, \e, ror #41
    eor  x23, x23, \b
    eor  x22, x22, \a, ror #39
.if \has_nxt
    add  x24, \g, \nxt_wk
.endif
.if \ldp_off >= 0
    ldp  x13, x14, [sp, #\ldp_off]
.endif
    add  x15, x15, x17
    add  x22, x22, x23
    add  \d, \d, x15
    add  \h, x15, x22
.endm

/*
 * 4 rounds, alternating scalar and NEON instructions.
 * Produces 4 schedule words (wa, wb) and stores (wa+K, wb+K) into [sp, #sp_c]
 * after rounds 0..3 have consumed that 32 B slot.
 */
.macro SHA512_CHUNK4 a, b, c, d, e, f, g, h, \
    wa, wb, wa1, wb1, wa4, wb4, wa5, wb5, wa7, \
    w15a, w15b, w7a, w7b, emit_w15, sp_c, sp_next
    /* Round 0 of chunk (bc_in=x12, bc_out=x21) */
    ror  x17, \e, #14
.if \emit_w15
    ext  \w15a\().16b, \wa\().16b, \wa1\().16b, #8
.endif
    ror  x22, \a, #28
    ext  \w7a\().16b, \wa4\().16b, \wa5\().16b, #8
    bic  x15, \g, \e
.if \emit_w15
    ext  \w15b\().16b, \wb\().16b, \wb1\().16b, #8
.endif
    and  x16, \f, \e
    ext  \w7b\().16b, \wb4\().16b, \wb5\().16b, #8
    eor  x21, \a, \b
    ldp  q30, q31, [x3], #32
    eor  x17, x17, \e, ror #18
    shl  v22.2d, \w15a\().2d, #63
    orr  x15, x16, x15
    shl  v25.2d, \wa7\().2d, #45
    eor  x22, x22, \a, ror #34
    shl  v26.2d, \wa7\().2d, #3
    and  x23, x12, x21
    ushr v24.2d, \w15a\().2d, #7
    add  x15, x24, x15
    ushr v27.2d, \wa7\().2d, #6
    eor  x17, x17, \e, ror #41
    eor  x23, x23, \b
    eor  x22, x22, \a, ror #39
    add  x24, \g, x14
    ldp  x13, x14, [sp, #(\sp_c + 16)]
    add  x15, x15, x17
    add  x22, x22, x23
    add  \d, \d, x15
    add  \h, x15, x22

    /* Round 1 of chunk (a..h = h,a,b,c,d,e,f,g; bc_in=x21, bc_out=x12) */
    ror  x17, \d, #14
    tbl  v23.16b, {\w15a\().16b}, v29.16b
    ror  x22, \h, #28
    sri  v22.2d, \w15a\().2d, #1
    bic  x15, \f, \d
    sri  v25.2d, \wa7\().2d, #19
    and  x16, \e, \d
    sri  v26.2d, \wa7\().2d, #61
    eor  x12, \h, \a
    add  \wa\().2d, \wa\().2d, \w7a\().2d
    eor  x17, x17, \d, ror #18
    shl  v28.2d, \w15b\().2d, #63
    orr  x15, x16, x15
    eor  v22.16b, v22.16b, v23.16b
    eor  x22, x22, \h, ror #34
    tbl  v23.16b, {\w15b\().16b}, v29.16b
    and  x23, x21, x12
    eor  v25.16b, v25.16b, v26.16b
    add  x15, x24, x15
    eor  v22.16b, v22.16b, v24.16b
    eor  x17, x17, \d, ror #41
    eor  x23, x23, \a
    eor  x22, x22, \h, ror #39
    add  x24, \f, x13
    add  x15, x15, x17
    add  x22, x22, x23
    add  \c, \c, x15
    add  \g, x15, x22

    /* Round 2 of chunk (a..h = g,h,a,b,c,d,e,f; bc_in=x12, bc_out=x21) */
    ror  x17, \c, #14
    ushr v24.2d, \w15b\().2d, #7
    ror  x22, \g, #28
    sri  v28.2d, \w15b\().2d, #1
    bic  x15, \e, \c
    eor  v25.16b, v25.16b, v27.16b
    and  x16, \d, \c
    add  \wb\().2d, \wb\().2d, \w7b\().2d
    eor  x21, \g, \h
    add  \wa\().2d, \wa\().2d, v22.2d
    eor  x17, x17, \c, ror #18
    eor  v28.16b, v28.16b, v23.16b
    orr  x15, x16, x15
    add  \wa\().2d, \wa\().2d, v25.2d
    eor  x22, x22, \g, ror #34
    eor  v28.16b, v28.16b, v24.16b
    and  x23, x12, x21
    shl  v25.2d, \wa\().2d, #45
    add  x15, x24, x15
    add  \wb\().2d, \wb\().2d, v28.2d
    eor  x17, x17, \c, ror #41
    eor  x23, x23, \h
    eor  x22, x22, \g, ror #39
    add  x24, \e, x14
    ldp  x13, x14, [sp, #\sp_next]
    add  x15, x15, x17
    add  x22, x22, x23
    add  \b, \b, x15
    add  \f, x15, x22

    /* Round 3 of chunk (a..h = f,g,h,a,b,c,d,e; bc_in=x21, bc_out=x12) */
    ror  x17, \b, #14
    shl  v26.2d, \wa\().2d, #3
    ror  x22, \f, #28
    ushr v27.2d, \wa\().2d, #6
    bic  x15, \d, \b
    add  v30.2d, \wa\().2d, v30.2d
    and  x16, \c, \b
    sri  v25.2d, \wa\().2d, #19
    eor  x12, \f, \g
    sri  v26.2d, \wa\().2d, #61
    eor  x17, x17, \b, ror #18
    eor  v25.16b, v25.16b, v26.16b
    orr  x15, x16, x15
    eor  v25.16b, v25.16b, v27.16b
    eor  x22, x22, \f, ror #34
    add  \wb\().2d, \wb\().2d, v25.2d
    and  x23, x21, x12
    add  v31.2d, \wb\().2d, v31.2d
    add  x15, x24, x15
    eor  x17, x17, \b, ror #41
    eor  x23, x23, \g
    eor  x22, x22, \f, ror #39
    add  x24, \d, x13
    add  x15, x15, x17
    add  x22, x22, x23
    add  \a, \a, x15
    add  \e, x15, x22
    stp  q30, q31, [sp, #\sp_c]
.endm

.text
.p2align 6
TURKEY_ASM_FUNC turkey_sha512_compress_neon
    cbz  x2, .Lsha512_ret
    stp  x19, x20, [sp, #-176]!
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]

    ldp  x4, x5, [x0, #0]
    ldp  x6, x7, [x0, #16]
    ldp  x8, x9, [x0, #32]
    ldp  x10, x11, [x0, #48]
    TURKEY_ASM_ADR_LOCAL x19, TURKEY_ASM_LOCAL(sha512_k)
    TURKEY_ASM_ADR_LOCAL x3, TURKEY_ASM_LOCAL(sha512_rot8)
    ldr  q29, [x3]

.p2align 4
.Lsha512_blk:
    /* Load 128 B message block, byte-swap, and populate wk[0..15] ring. */
    ldp  q0, q1, [x1, #0]
    ldp  q2, q3, [x1, #32]
    ldp  q4, q5, [x1, #64]
    ldp  q6, q7, [x1, #96]
    add  x1, x1, #128
    ldp  q20, q21, [x19, #0]
    ldp  q22, q23, [x19, #32]
    rev64 v0.16b, v0.16b
    rev64 v1.16b, v1.16b
    rev64 v2.16b, v2.16b
    rev64 v3.16b, v3.16b
    rev64 v4.16b, v4.16b
    rev64 v5.16b, v5.16b
    rev64 v6.16b, v6.16b
    rev64 v7.16b, v7.16b
    add  v20.2d, v0.2d, v20.2d
    add  v21.2d, v1.2d, v21.2d
    add  v22.2d, v2.2d, v22.2d
    add  v23.2d, v3.2d, v23.2d
    stp  q20, q21, [sp, #48]
    stp  q22, q23, [sp, #80]
    ldp  q24, q25, [x19, #64]
    ldp  q26, q27, [x19, #96]
    add  x3, x19, #128
    add  v24.2d, v4.2d, v24.2d
    add  v25.2d, v5.2d, v25.2d
    add  v26.2d, v6.2d, v26.2d
    add  v27.2d, v7.2d, v27.2d
    stp  q24, q25, [sp, #112]
    stp  q26, q27, [sp, #144]

    eor  x12, x5, x6
    mov  w20, #4
    ldp  x13, x14, [sp, #48]
    add  x24, x11, x13

.p2align 6
.Lsha512_loop:
    /* 4 iterations x 16 rounds = rounds 0..63, producing wk[16..79]. */
    SHA512_CHUNK4 x4,x5,x6,x7,x8,x9,x10,x11, \
        v0,v1, v1,v2, v4,v5, v5,v6, v7, v20,v21, v16,v17, 1, 48, 80
    SHA512_CHUNK4 x8,x9,x10,x11,x4,x5,x6,x7, \
        v2,v3, v3,v4, v6,v7, v7,v0, v1, v20,v21, v18,v19, 1, 80, 112
    SHA512_CHUNK4 x4,x5,x6,x7,x8,x9,x10,x11, \
        v4,v5, v5,v6, v0,v1, v1,v2, v3, v16,v17, v20,v21, 0, 112, 144
    SHA512_CHUNK4 x8,x9,x10,x11,x4,x5,x6,x7, \
        v6,v7, v7,v0, v2,v3, v3,v4, v5, v18,v19, v20,v21, 0, 144, 48
    subs w20, w20, #1
    b.ne .Lsha512_loop

    /* Final 16 rounds (64..79) consuming wk[64..79] from the ring. */
    SHA512_GPR_RND x4,  x5,  x6,  x7,  x8,  x9,  x10, x11, x12, x21, 1, x14, 64
    SHA512_GPR_RND x11, x4,  x5,  x6,  x7,  x8,  x9,  x10, x21, x12, 1, x13, -1
    SHA512_GPR_RND x10, x11, x4,  x5,  x6,  x7,  x8,  x9,  x12, x21, 1, x14, 80
    SHA512_GPR_RND x9,  x10, x11, x4,  x5,  x6,  x7,  x8,  x21, x12, 1, x13, -1

    SHA512_GPR_RND x8,  x9,  x10, x11, x4,  x5,  x6,  x7,  x12, x21, 1, x14, 96
    SHA512_GPR_RND x7,  x8,  x9,  x10, x11, x4,  x5,  x6,  x21, x12, 1, x13, -1
    SHA512_GPR_RND x6,  x7,  x8,  x9,  x10, x11, x4,  x5,  x12, x21, 1, x14, 112
    SHA512_GPR_RND x5,  x6,  x7,  x8,  x9,  x10, x11, x4,  x21, x12, 1, x13, -1

    SHA512_GPR_RND x4,  x5,  x6,  x7,  x8,  x9,  x10, x11, x12, x21, 1, x14, 128
    SHA512_GPR_RND x11, x4,  x5,  x6,  x7,  x8,  x9,  x10, x21, x12, 1, x13, -1
    SHA512_GPR_RND x10, x11, x4,  x5,  x6,  x7,  x8,  x9,  x12, x21, 1, x14, 144
    SHA512_GPR_RND x9,  x10, x11, x4,  x5,  x6,  x7,  x8,  x21, x12, 1, x13, -1

    SHA512_GPR_RND x8,  x9,  x10, x11, x4,  x5,  x6,  x7,  x12, x21, 1, x14, 160
    SHA512_GPR_RND x7,  x8,  x9,  x10, x11, x4,  x5,  x6,  x21, x12, 1, x13, -1
    SHA512_GPR_RND x6,  x7,  x8,  x9,  x10, x11, x4,  x5,  x12, x21, 1, x14, -1
    SHA512_GPR_RND x5,  x6,  x7,  x8,  x9,  x10, x11, x4,  x21, x12, 0, x13, -1

    /* Accumulate into h[0..7]. */
    ldp  x13, x14, [x0, #0]
    ldp  x15, x16, [x0, #16]
    add  x4, x4, x13
    add  x5, x5, x14
    add  x6, x6, x15
    add  x7, x7, x16
    ldp  x13, x14, [x0, #32]
    ldp  x15, x16, [x0, #48]
    add  x8, x8, x13
    add  x9, x9, x14
    add  x10, x10, x15
    add  x11, x11, x16
    stp  x4, x5, [x0, #0]
    stp  x6, x7, [x0, #16]
    stp  x8, x9, [x0, #32]
    stp  x10, x11, [x0, #48]

    subs x2, x2, #1
    b.ne .Lsha512_blk

    /* Wipe wk[16] before restoring the saved registers. */
    stp  xzr, xzr, [sp, #48]
    stp  xzr, xzr, [sp, #64]
    stp  xzr, xzr, [sp, #80]
    stp  xzr, xzr, [sp, #96]
    stp  xzr, xzr, [sp, #112]
    stp  xzr, xzr, [sp, #128]
    stp  xzr, xzr, [sp, #144]
    stp  xzr, xzr, [sp, #160]

    ldp  x23, x24, [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp, #0]
    stp  xzr, xzr, [sp, #32]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #0]
    add  sp, sp, #176
.Lsha512_ret:
    ret
TURKEY_ASM_END turkey_sha512_compress_neon

TURKEY_ASM_RODATA
.p2align 4
TURKEY_ASM_LOCAL(sha512_rot8):
    .byte 1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8

.p2align 4
TURKEY_ASM_LOCAL(sha512_k):
    .quad 0x428a2f98d728ae22, 0x7137449123ef65cd
    .quad 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc
    .quad 0x3956c25bf348b538, 0x59f111f1b605d019
    .quad 0x923f82a4af194f9b, 0xab1c5ed5da6d8118
    .quad 0xd807aa98a3030242, 0x12835b0145706fbe
    .quad 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2
    .quad 0x72be5d74f27b896f, 0x80deb1fe3b1696b1
    .quad 0x9bdc06a725c71235, 0xc19bf174cf692694
    .quad 0xe49b69c19ef14ad2, 0xefbe4786384f25e3
    .quad 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65
    .quad 0x2de92c6f592b0275, 0x4a7484aa6ea6e483
    .quad 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5
    .quad 0x983e5152ee66dfab, 0xa831c66d2db43210
    .quad 0xb00327c898fb213f, 0xbf597fc7beef0ee4
    .quad 0xc6e00bf33da88fc2, 0xd5a79147930aa725
    .quad 0x06ca6351e003826f, 0x142929670a0e6e70
    .quad 0x27b70a8546d22ffc, 0x2e1b21385c26c926
    .quad 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df
    .quad 0x650a73548baf63de, 0x766a0abb3c77b2a8
    .quad 0x81c2c92e47edaee6, 0x92722c851482353b
    .quad 0xa2bfe8a14cf10364, 0xa81a664bbc423001
    .quad 0xc24b8b70d0f89791, 0xc76c51a30654be30
    .quad 0xd192e819d6ef5218, 0xd69906245565a910
    .quad 0xf40e35855771202a, 0x106aa07032bbd1b8
    .quad 0x19a4c116b8d2d0c8, 0x1e376c085141ab53
    .quad 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8
    .quad 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb
    .quad 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3
    .quad 0x748f82ee5defb2fc, 0x78a5636f43172f60
    .quad 0x84c87814a1f0ab72, 0x8cc702081a6439ec
    .quad 0x90befffa23631e28, 0xa4506cebde82bde9
    .quad 0xbef9a3f7b2c67915, 0xc67178f2e372532b
    .quad 0xca273eceea26619c, 0xd186b8c721c0c207
    .quad 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178
    .quad 0x06f067aa72176fba, 0x0a637dc5a2c898a6
    .quad 0x113f9804bef90dae, 0x1b710b35131c471b
    .quad 0x28db77f523047d84, 0x32caab7b40c72493
    .quad 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c
    .quad 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a
    .quad 0x5fcb6fab3ad6faec, 0x6c44198c4a475817

TURKEY_ASM_NOTES
