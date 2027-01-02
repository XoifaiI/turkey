/*
 * sha256_x2_shani.S - 2-way interleaved SHA-256 block compression with SHA-NI
 * (MIT OR Apache-2.0).
 *
 * Interleaves two independent SHA-NI streams to hide the 4-cycle sha256rnds2
 * dependency latency with zero message transpose.
 *
 * Signature:
 *   void turkey_sha256_compress_x2_shani(
 *       uint32_t *h_states,         // 2 * 8 uint32_t (lane 0 at +0, lane 1 at +32)
 *       const uint8_t *const *in,   // 2 block-stream pointers
 *       size_t nblocks
 *   );
 *
 * Register map:
 *   %r9          : h_states
 *   %r10, %r11   : stream 0 and stream 1 input pointers
 *   %r8          : nblocks counter
 *   %rax         : pointer to K256[64]
 *   %xmm0        : implicit W+K input to sha256rnds2
 *   %xmm1, %xmm2 : stream 0 state0 = [A,B,E,F], state1 = [C,D,G,H]
 *   %xmm3..%xmm6 : stream 0 sliding message schedule a_m0..a_m3
 *   %xmm7, %xmm8 : stream 1 state0 = [A,B,E,F], state1 = [C,D,G,H]
 *   %xmm9..%xmm12: stream 1 sliding message schedule b_m0..b_m3
 *   %xmm13,%xmm14: scratch for vpalignr and deferred W+K halves
 *   %xmm15       : 32-bit big-endian byte-swap mask
 *
 * Stack frame (16B-aligned; secret slots wiped before return):
 *   0..63(%rsp)   : saved block-entry states (4 x 16B)
 *   64..223(%rsp) : Win64 callee-saved xmm6..xmm15 (160B, wiped after restore)
 */

#include "x86_asm_abi.inc"

#if ABI_WIN64
#define FRAME_BYTES 232
#else
#define FRAME_BYTES 72
#endif

.macro SHANI_X2_STEP4 a_cur, a_nxt, a_prv, b_cur, b_nxt, b_prv, k_off
    vpaddd      \k_off(%rax), \a_cur, %xmm0
    vpalignr    $4, \a_prv, \a_cur, %xmm13
    sha256rnds2 %xmm0, %xmm1, %xmm2
    vpshufd     $0x0e, %xmm0, %xmm14
    vpaddd      %xmm13, \a_nxt, \a_nxt
    vpaddd      \k_off(%rax), \b_cur, %xmm0
    sha256msg1  \a_cur, \a_prv
    sha256rnds2 %xmm0, %xmm7, %xmm8
    sha256msg2  \a_cur, \a_nxt
    vpalignr    $4, \b_prv, \b_cur, %xmm13
    vpaddd      %xmm13, \b_nxt, \b_nxt
    vpshufd     $0x0e, %xmm0, %xmm13
    sha256msg1  \b_cur, \b_prv
    vmovdqa     %xmm14, %xmm0
    sha256rnds2 %xmm0, %xmm2, %xmm1
    sha256msg2  \b_cur, \b_nxt
    vmovdqa     %xmm13, %xmm0
    sha256rnds2 %xmm0, %xmm8, %xmm7
.endm

.macro SHANI_X2_STEP4_TAIL a_cur, a_nxt, a_prv, b_cur, b_nxt, b_prv, k_off
    vpaddd      \k_off(%rax), \a_cur, %xmm0
    vpalignr    $4, \a_prv, \a_cur, %xmm13
    sha256rnds2 %xmm0, %xmm1, %xmm2
    vpshufd     $0x0e, %xmm0, %xmm14
    vpaddd      %xmm13, \a_nxt, \a_nxt
    vpaddd      \k_off(%rax), \b_cur, %xmm0
    sha256rnds2 %xmm0, %xmm7, %xmm8
    sha256msg2  \a_cur, \a_nxt
    vpalignr    $4, \b_prv, \b_cur, %xmm13
    vpaddd      %xmm13, \b_nxt, \b_nxt
    vpshufd     $0x0e, %xmm0, %xmm13
    vmovdqa     %xmm14, %xmm0
    sha256rnds2 %xmm0, %xmm2, %xmm1
    sha256msg2  \b_cur, \b_nxt
    vmovdqa     %xmm13, %xmm0
    sha256rnds2 %xmm0, %xmm8, %xmm7
.endm

RODATA_SECTION
.p2align 4
.L_bswap_shani_x2:
    .byte 3, 2, 1, 0,  7, 6, 5, 4,  11, 10, 9, 8,  15, 14, 13, 12

FUNC_BEGIN(turkey_sha256_compress_x2_shani)
    testq       ARG3, ARG3
    jz          .L_shani2_ret

    subq        $FRAME_BYTES, %rsp
    SAVE_XMMS_WIN64 64

    movq        ARG1, %r9
    movq         0(ARG2), %r10
    movq         8(ARG2), %r11
#if !ABI_WIN64
    movq        ARG3, %r8
#endif

    /* Pack lane 0 h[0..7] -> xmm1=[A,B,E,F], xmm2=[C,D,G,H]. */
    vpshufd     $0xb1,  0(%r9), %xmm0
    vpshufd     $0x1b, 16(%r9), %xmm2
    vpalignr    $8, %xmm2, %xmm0, %xmm1
    vpblendd    $0x0c, %xmm0, %xmm2, %xmm2

    /* Pack lane 1 h[0..7] -> xmm7=[A,B,E,F], xmm8=[C,D,G,H]. */
    vpshufd     $0xb1, 32(%r9), %xmm0
    vpshufd     $0x1b, 48(%r9), %xmm8
    vpalignr    $8, %xmm8, %xmm0, %xmm7
    vpblendd    $0x0c, %xmm0, %xmm8, %xmm8

    leaq        SYM(turkey_sha256_k)(%rip), %rax
    vmovdqa     .L_bswap_shani_x2(%rip), %xmm15

.p2align 5
.L_shani2_blk:
    vmovdqa     %xmm1,  0(%rsp)
    vmovdqa     %xmm2, 16(%rsp)
    vmovdqa     %xmm7, 32(%rsp)
    vmovdqa     %xmm8, 48(%rsp)

    /* Rounds 0..3 */
    vmovdqu      0(%r10), %xmm3
    vmovdqu      0(%r11), %xmm9
    vpshufb     %xmm15, %xmm3, %xmm3
    vpshufb     %xmm15, %xmm9, %xmm9
    vpaddd       0(%rax), %xmm3, %xmm0
    vmovdqu     16(%r10), %xmm4
    sha256rnds2 %xmm0, %xmm1, %xmm2
    vpshufd     $0x0e, %xmm0, %xmm14
    vpaddd       0(%rax), %xmm9, %xmm0
    vmovdqu     16(%r11), %xmm10
    sha256rnds2 %xmm0, %xmm7, %xmm8
    vpshufd     $0x0e, %xmm0, %xmm13
    vpshufb     %xmm15, %xmm4, %xmm4
    vmovdqa     %xmm14, %xmm0
    sha256rnds2 %xmm0, %xmm2, %xmm1
    vpshufb     %xmm15, %xmm10, %xmm10
    vmovdqa     %xmm13, %xmm0
    sha256rnds2 %xmm0, %xmm8, %xmm7

    /* Rounds 4..7 */
    vpaddd      16(%rax), %xmm4, %xmm0
    vmovdqu     32(%r10), %xmm5
    sha256rnds2 %xmm0, %xmm1, %xmm2
    vpshufd     $0x0e, %xmm0, %xmm14
    sha256msg1  %xmm4, %xmm3
    vpaddd      16(%rax), %xmm10, %xmm0
    vmovdqu     32(%r11), %xmm11
    sha256rnds2 %xmm0, %xmm7, %xmm8
    vpshufd     $0x0e, %xmm0, %xmm13
    sha256msg1  %xmm10, %xmm9
    vpshufb     %xmm15, %xmm5, %xmm5
    vmovdqa     %xmm14, %xmm0
    sha256rnds2 %xmm0, %xmm2, %xmm1
    vpshufb     %xmm15, %xmm11, %xmm11
    vmovdqa     %xmm13, %xmm0
    sha256rnds2 %xmm0, %xmm8, %xmm7

    /* Rounds 8..11 */
    vpaddd      32(%rax), %xmm5, %xmm0
    vmovdqu     48(%r10), %xmm6
    sha256rnds2 %xmm0, %xmm1, %xmm2
    vpshufd     $0x0e, %xmm0, %xmm14
    sha256msg1  %xmm5, %xmm4
    vpaddd      32(%rax), %xmm11, %xmm0
    vmovdqu     48(%r11), %xmm12
    sha256rnds2 %xmm0, %xmm7, %xmm8
    vpshufd     $0x0e, %xmm0, %xmm13
    sha256msg1  %xmm11, %xmm10
    vpshufb     %xmm15, %xmm6, %xmm6
    vmovdqa     %xmm14, %xmm0
    sha256rnds2 %xmm0, %xmm2, %xmm1
    vpshufb     %xmm15, %xmm12, %xmm12
    vmovdqa     %xmm13, %xmm0
    sha256rnds2 %xmm0, %xmm8, %xmm7

    /* Rounds 12..51 */
    SHANI_X2_STEP4 %xmm6, %xmm3, %xmm5, %xmm12, %xmm9,  %xmm11,  48
    SHANI_X2_STEP4 %xmm3, %xmm4, %xmm6, %xmm9,  %xmm10, %xmm12,  64
    SHANI_X2_STEP4 %xmm4, %xmm5, %xmm3, %xmm10, %xmm11, %xmm9,   80
    SHANI_X2_STEP4 %xmm5, %xmm6, %xmm4, %xmm11, %xmm12, %xmm10,  96
    SHANI_X2_STEP4 %xmm6, %xmm3, %xmm5, %xmm12, %xmm9,  %xmm11, 112
    SHANI_X2_STEP4 %xmm3, %xmm4, %xmm6, %xmm9,  %xmm10, %xmm12, 128
    SHANI_X2_STEP4 %xmm4, %xmm5, %xmm3, %xmm10, %xmm11, %xmm9,  144
    SHANI_X2_STEP4 %xmm5, %xmm6, %xmm4, %xmm11, %xmm12, %xmm10, 160
    SHANI_X2_STEP4 %xmm6, %xmm3, %xmm5, %xmm12, %xmm9,  %xmm11, 176
    SHANI_X2_STEP4 %xmm3, %xmm4, %xmm6, %xmm9,  %xmm10, %xmm12, 192

    /* Rounds 52..59 */
    SHANI_X2_STEP4_TAIL %xmm4, %xmm5, %xmm3, %xmm10, %xmm11, %xmm9,  208
    SHANI_X2_STEP4_TAIL %xmm5, %xmm6, %xmm4, %xmm11, %xmm12, %xmm10, 224

    /* Rounds 60..63 */
    vpaddd      240(%rax), %xmm6, %xmm0
    sha256rnds2 %xmm0, %xmm1, %xmm2
    vpshufd     $0x0e, %xmm0, %xmm14
    vpaddd      240(%rax), %xmm12, %xmm0
    sha256rnds2 %xmm0, %xmm7, %xmm8
    vpshufd     $0x0e, %xmm0, %xmm13
    vmovdqa     %xmm14, %xmm0
    sha256rnds2 %xmm0, %xmm2, %xmm1
    vmovdqa     %xmm13, %xmm0
    sha256rnds2 %xmm0, %xmm8, %xmm7

    vpaddd       0(%rsp), %xmm1, %xmm1
    vpaddd      16(%rsp), %xmm2, %xmm2
    vpaddd      32(%rsp), %xmm7, %xmm7
    vpaddd      48(%rsp), %xmm8, %xmm8

    addq        $64, %r10
    addq        $64, %r11
    decq        %r8
    jnz         .L_shani2_blk

    /* Unpack lane 0 and lane 1 back to h_states[0..15]. */
    vpshufd     $0x1b, %xmm1, %xmm0
    vpshufd     $0xb1, %xmm2, %xmm2
    vpblendd    $0x0c, %xmm2, %xmm0, %xmm1
    vpalignr    $8, %xmm0, %xmm2, %xmm2
    vmovdqu     %xmm1,  0(%r9)
    vmovdqu     %xmm2, 16(%r9)

    vpshufd     $0x1b, %xmm7, %xmm0
    vpshufd     $0xb1, %xmm8, %xmm8
    vpblendd    $0x0c, %xmm8, %xmm0, %xmm7
    vpalignr    $8, %xmm0, %xmm8, %xmm8
    vmovdqu     %xmm7, 32(%r9)
    vmovdqu     %xmm8, 48(%r9)

    /* Wipe saved block states on stack, caller-saved xmm regs, and Win64 xmm save area. */
    vpxor       %xmm0,  %xmm0,  %xmm0
    vmovdqa     %xmm0,   0(%rsp)
    vmovdqa     %xmm0,  16(%rsp)
    vmovdqa     %xmm0,  32(%rsp)
    vmovdqa     %xmm0,  48(%rsp)

    vpxor       %xmm1,  %xmm1,  %xmm1
    vpxor       %xmm2,  %xmm2,  %xmm2
    vpxor       %xmm3,  %xmm3,  %xmm3
    vpxor       %xmm4,  %xmm4,  %xmm4
    vpxor       %xmm5,  %xmm5,  %xmm5
#if !ABI_WIN64
    vpxor       %xmm6,  %xmm6,  %xmm6
    vpxor       %xmm7,  %xmm7,  %xmm7
    vpxor       %xmm8,  %xmm8,  %xmm8
    vpxor       %xmm9,  %xmm9,  %xmm9
    vpxor       %xmm10, %xmm10, %xmm10
    vpxor       %xmm11, %xmm11, %xmm11
    vpxor       %xmm12, %xmm12, %xmm12
    vpxor       %xmm13, %xmm13, %xmm13
    vpxor       %xmm14, %xmm14, %xmm14
#endif

    RESTORE_XMMS_WIN64 64
    WIPE_XMMS_WIN64    64
    addq        $FRAME_BYTES, %rsp

.L_shani2_ret:
    ret
FUNC_END(turkey_sha256_compress_x2_shani)

NOTE_GNU_STACK
