/*
 * sha256_shani.S - SHA-256 compression with SHA-NI (MIT OR Apache-2.0).
 *
 * No secrets are written to the stack; it holds only the Win64 xmm6..xmm9 saves (64B).
 *
 * Register map:
 *   H_PTR   (%rdi / %rcx) : uint32_t h[8] state pointer
 *   BLK_PTR (%rsi / %rdx) : const uint8_t *blocks pointer
 *   NBLKS   (%rdx / %r8)  : size_t nblocks counter
 *   %rax                  : pointer to K_SHANI[64] round constants
 *   %xmm0                 : implicit W+K input to sha256rnds2
 *   %xmm1, %xmm2          : state0 = [A,B,E,F], state1 = [C,D,G,H] (lanes 3..0)
 *   %xmm3..%xmm6          : sliding message schedule m0..m3 (16 words)
 *   %xmm7                 : scratch for vpalignr
 *   %xmm8, %xmm9          : saved state0, state1 across each block
 */

#include "x86_asm_abi.inc"

#if ABI_WIN64
#define H_PTR   %rcx
#define BLK_PTR %rdx
#define NBLKS   %r8
#else
#define H_PTR   %rdi
#define BLK_PTR %rsi
#define NBLKS   %rdx
#endif

/* 4 rounds on cur while advancing next1 (alignr+add+msg2) and starting prev (msg1). */
.macro SHANI_STEP4 cur, next1, prev, k_off
    vpaddd      \k_off(%rax), \cur, %xmm0
    vpalignr    $4, \prev, \cur, %xmm7
    sha256rnds2 %xmm0, %xmm1, %xmm2
    vpaddd      %xmm7, \next1, \next1
    sha256msg1  \cur, \prev
    vpshufd     $0x0e, %xmm0, %xmm0
    sha256msg2  \cur, \next1
    sha256rnds2 %xmm0, %xmm2, %xmm1
.endm

/* 4 rounds on cur while finishing next1 (no further msg1 needed in rounds 52..59). */
.macro SHANI_STEP4_TAIL cur, next1, prev, k_off
    vpaddd      \k_off(%rax), \cur, %xmm0
    vpalignr    $4, \prev, \cur, %xmm7
    sha256rnds2 %xmm0, %xmm1, %xmm2
    vpaddd      %xmm7, \next1, \next1
    vpshufd     $0x0e, %xmm0, %xmm0
    sha256msg2  \cur, \next1
    sha256rnds2 %xmm0, %xmm2, %xmm1
.endm

RODATA_SECTION
.p2align 6
.L_k_shani:
    .long 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .long 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .long 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .long 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .long 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .long 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .long 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .long 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .long 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .long 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .long 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .long 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .long 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .long 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .long 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .long 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
.p2align 4
.L_bswap_shani:
    .byte 3, 2, 1, 0,  7, 6, 5, 4,  11, 10, 9, 8,  15, 14, 13, 12

/* void turkey_sha256_compress_shani(uint32_t h[8], const uint8_t *blocks, size_t nblocks) */
FUNC_BEGIN(turkey_sha256_compress_shani)
    xorl        %r10d, %r10d
    testq       NBLKS, NBLKS
    jnz         .L_shani_entry
    ret
FUNC_END(turkey_sha256_compress_shani)

/*
 * void turkey_sha256_compress_tail_shani(
 *     uint32_t h[8], const uint8_t *blocks, size_t nblocks,
 *     const uint8_t *tail, size_t ntail)
 */
FUNC_BEGIN(turkey_sha256_compress_tail_shani)
#if ABI_WIN64
    movq        40(%rsp), %r10
#else
    movq        %rcx, %r9
    movq        %r8,  %r10
#endif
    testq       NBLKS, NBLKS
    jnz         .L_shani_entry
    movq        %r9,  BLK_PTR
    movq        %r10, NBLKS
    xorl        %r10d, %r10d
    testq       NBLKS, NBLKS
    jz          .L_shani_ret

.L_shani_entry:

#if ABI_WIN64
    subq        $72, %rsp
    vmovdqa     %xmm6,  0(%rsp)
    vmovdqa     %xmm7, 16(%rsp)
    vmovdqa     %xmm8, 32(%rsp)
    vmovdqa     %xmm9, 48(%rsp)
#endif

    /* Pack h[0..7] into state0 = [A,B,E,F] (%xmm1) and state1 = [C,D,G,H] (%xmm2). */
    vpshufd     $0xb1,  0(H_PTR), %xmm0
    vpshufd     $0x1b, 16(H_PTR), %xmm2
    vpalignr    $8, %xmm2, %xmm0, %xmm1
    vpblendd    $0x0c, %xmm0, %xmm2, %xmm2

    leaq        .L_k_shani(%rip), %rax

.p2align 5
.L_shani_blk:
    vmovdqa     %xmm1, %xmm8
    vmovdqa     %xmm2, %xmm9

    /* Rounds 0..3 (overlap loading m1) */
    vmovdqu      0(BLK_PTR), %xmm3
    vpshufb     .L_bswap_shani(%rip), %xmm3, %xmm3
    vpaddd       0(%rax), %xmm3, %xmm0
    vmovdqu     16(BLK_PTR), %xmm4
    sha256rnds2 %xmm0, %xmm1, %xmm2
    vpshufb     .L_bswap_shani(%rip), %xmm4, %xmm4
    vpshufd     $0x0e, %xmm0, %xmm0
    sha256rnds2 %xmm0, %xmm2, %xmm1

    /* Rounds 4..7 (overlap msg1(m0,m1) and loading m2) */
    vpaddd      16(%rax), %xmm4, %xmm0
    vmovdqu     32(BLK_PTR), %xmm5
    sha256rnds2 %xmm0, %xmm1, %xmm2
    sha256msg1  %xmm4, %xmm3
    vpshufb     .L_bswap_shani(%rip), %xmm5, %xmm5
    vpshufd     $0x0e, %xmm0, %xmm0
    sha256rnds2 %xmm0, %xmm2, %xmm1

    /* Rounds 8..11 (overlap msg1(m1,m2) and loading m3) */
    vpaddd      32(%rax), %xmm5, %xmm0
    vmovdqu     48(BLK_PTR), %xmm6
    sha256rnds2 %xmm0, %xmm1, %xmm2
    sha256msg1  %xmm5, %xmm4
    vpshufb     .L_bswap_shani(%rip), %xmm6, %xmm6
    vpshufd     $0x0e, %xmm0, %xmm0
    sha256rnds2 %xmm0, %xmm2, %xmm1

    /* Rounds 12..15 (finish m0 for rounds 16..19 and start msg1(m2,m3)) */
    SHANI_STEP4 %xmm6, %xmm3, %xmm5,  48

    /* Rounds 16..51 */
    SHANI_STEP4 %xmm3, %xmm4, %xmm6,  64
    SHANI_STEP4 %xmm4, %xmm5, %xmm3,  80
    SHANI_STEP4 %xmm5, %xmm6, %xmm4,  96
    SHANI_STEP4 %xmm6, %xmm3, %xmm5, 112
    SHANI_STEP4 %xmm3, %xmm4, %xmm6, 128
    SHANI_STEP4 %xmm4, %xmm5, %xmm3, 144
    SHANI_STEP4 %xmm5, %xmm6, %xmm4, 160
    SHANI_STEP4 %xmm6, %xmm3, %xmm5, 176
    SHANI_STEP4 %xmm3, %xmm4, %xmm6, 192

    /* Rounds 52..59 */
    SHANI_STEP4_TAIL %xmm4, %xmm5, %xmm3, 208
    SHANI_STEP4_TAIL %xmm5, %xmm6, %xmm4, 224

    /* Rounds 60..63 */
    vpaddd      240(%rax), %xmm6, %xmm0
    sha256rnds2 %xmm0, %xmm1, %xmm2
    vpshufd     $0x0e, %xmm0, %xmm0
    sha256rnds2 %xmm0, %xmm2, %xmm1

    vpaddd      %xmm8, %xmm1, %xmm1
    vpaddd      %xmm9, %xmm2, %xmm2

    addq        $64, BLK_PTR
    decq        NBLKS
    jnz         .L_shani_blk

    testq       %r10, %r10
    jz          .L_shani_done
    movq        %r9,  BLK_PTR
    movq        %r10, NBLKS
    xorl        %r10d, %r10d
    jmp         .L_shani_blk

.L_shani_done:
    /* Unpack state0, state1 back to h[0..7]. */
    vpshufd     $0x1b, %xmm1, %xmm0
    vpshufd     $0xb1, %xmm2, %xmm2
    vpblendd    $0x0c, %xmm2, %xmm0, %xmm1
    vpalignr    $8, %xmm0, %xmm2, %xmm2
    vmovdqu     %xmm1,  0(H_PTR)
    vmovdqu     %xmm2, 16(H_PTR)

#if ABI_WIN64
    vmovdqa      0(%rsp), %xmm6
    vmovdqa     16(%rsp), %xmm7
    vmovdqa     32(%rsp), %xmm8
    vmovdqa     48(%rsp), %xmm9
    vpxor       %xmm0, %xmm0, %xmm0
    vmovdqa     %xmm0,  0(%rsp)
    vmovdqa     %xmm0, 16(%rsp)
    vmovdqa     %xmm0, 32(%rsp)
    vmovdqa     %xmm0, 48(%rsp)
    addq        $72, %rsp
#endif

.L_shani_ret:
    ret
FUNC_END(turkey_sha256_compress_tail_shani)

NOTE_GNU_STACK
