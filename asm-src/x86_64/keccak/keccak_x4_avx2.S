/*
 * keccak_x4_avx2.S - 4-way Keccak-f[1600] with AVX2 (MIT OR Apache-2.0).
 *
 * State layout: 25 lanes x 4 interleaved uint64_t (800B, 32B aligned).
 * Rounds alternate between the state and a stack buffer. Only the 10 lanes that would be
 * overwritten before they are read go to the buffer; 12 stay in the state and 3 (a18, a22, a24)
 * in registers.
 *
 * Stack buffer slots (320B at %rsp):
 *   0:a1, 32:a2, 64:a3, 96:a4, 128:a5, 160:a7, 192:a8, 224:a11, 256:a14, 288:a15
 *
 * Register map:
 *   %rax                 : state pointer (turkey_keccak_x4_t *)
 *   %rsp                 : 32B-aligned 320B buffer (+160B Win64 xmm6..15 at 320)
 *   %rcx                 : pointer into turkey_keccak_rc[24]
 *   %edx                 : 2-round loop counter (12 -> 0)
 *   %ymm0..%ymm4         : column parities C0..C4 kept across rounds (computed in chi)
 *   %ymm5..%ymm9         : theta D0..D4
 *   %ymm15,%ymm14,%ymm12 : carry a18 (Row3->0), a24 (Row4->0), a22 (Row4->1)
 *   %ymm10..%ymm14       : current plane rotated lanes B0..B4 (B2 in ymm15 in Row 0)
 */

#include "x86_asm_abi.inc"

/* One 4-way round. phase=0 reads state & writes 10 lanes to rsp; phase=1 reverses. */
.macro KECCAK_X4_AVX2_ROUND phase, rc_off
    /* Theta: D0..D4 in ymm5..ymm9 using ymm10 as scratch; ymm12/14/15 unchanged. */
    vpaddq  %ymm1, %ymm1, %ymm5
    vpsrlq  $63, %ymm1, %ymm10
    vpxor   %ymm10, %ymm5, %ymm5
    vpxor   %ymm4, %ymm5, %ymm5

    vpaddq  %ymm2, %ymm2, %ymm6
    vpsrlq  $63, %ymm2, %ymm10
    vpxor   %ymm10, %ymm6, %ymm6
    vpxor   %ymm0, %ymm6, %ymm6

    vpaddq  %ymm3, %ymm3, %ymm7
    vpsrlq  $63, %ymm3, %ymm10
    vpxor   %ymm10, %ymm7, %ymm7
    vpxor   %ymm1, %ymm7, %ymm7

    vpaddq  %ymm4, %ymm4, %ymm8
    vpsrlq  $63, %ymm4, %ymm10
    vpxor   %ymm10, %ymm8, %ymm8
    vpxor   %ymm2, %ymm8, %ymm8

    vpaddq  %ymm0, %ymm0, %ymm9
    vpsrlq  $63, %ymm0, %ymm10
    vpxor   %ymm10, %ymm9, %ymm9
    vpxor   %ymm3, %ymm9, %ymm9

    /* Row 0: a0(0), a6(44), a12(43), a18(21, ymm15), a24(14, ymm14); ymm12(a22) unchanged */
    vpxor   %ymm8, %ymm15, %ymm15
    vpsllq  $21, %ymm15, %ymm13
    vpsrlq  $43, %ymm15, %ymm15
    vpxor   %ymm15, %ymm13, %ymm13
    vpxor   %ymm9, %ymm14, %ymm15
    vpsllq  $14, %ymm15, %ymm14
    vpsrlq  $50, %ymm15, %ymm15
    vpxor   %ymm15, %ymm14, %ymm14
    vpxor      0(%rax), %ymm5, %ymm10
    vpxor    192(%rax), %ymm6, %ymm0
    vpsllq  $44, %ymm0, %ymm11
    vpsrlq  $20, %ymm0, %ymm0
    vpxor   %ymm0, %ymm11, %ymm11
    vpxor    384(%rax), %ymm7, %ymm0
    vpsllq  $43, %ymm0, %ymm15
    vpsrlq  $21, %ymm0, %ymm0
    vpxor   %ymm0, %ymm15, %ymm15

    vpandn  %ymm15, %ymm11, %ymm0
    vpandn  %ymm13, %ymm15, %ymm1
    vpandn  %ymm14, %ymm13, %ymm2
    vpandn  %ymm10, %ymm14, %ymm3
    vpandn  %ymm11, %ymm10, %ymm4
    vpxor   %ymm10, %ymm0, %ymm0
    vpbroadcastq \rc_off(%rcx), %ymm10
    vpxor   %ymm10, %ymm0, %ymm0
    vpxor   %ymm11, %ymm1, %ymm1
    vpxor   %ymm15, %ymm2, %ymm2
    vpxor   %ymm13, %ymm3, %ymm3
    vpxor   %ymm14, %ymm4, %ymm4
    vmovdqa %ymm0,   0(%rax)
.if \phase == 0
    vmovdqa %ymm1,   0(%rsp)
    vmovdqa %ymm2,  32(%rsp)
    vmovdqa %ymm3,  64(%rsp)
    vmovdqa %ymm4,  96(%rsp)
.else
    vmovdqa %ymm1,  32(%rax)
    vmovdqa %ymm2,  64(%rax)
    vmovdqa %ymm3,  96(%rax)
    vmovdqa %ymm4, 128(%rax)
.endif

    /* Row 1: a3(28), a9(20), a10(3), a16(45), a22(61, in ymm12) */
    vpxor   %ymm7, %ymm12, %ymm15
    vpsllq  $61, %ymm15, %ymm14
    vpsrlq  $3,  %ymm15, %ymm15
    vpxor   %ymm15, %ymm14, %ymm14
.if \phase == 0
    vpxor     96(%rax), %ymm8, %ymm15
.else
    vpxor     64(%rsp), %ymm8, %ymm15
.endif
    vpsllq  $28, %ymm15, %ymm10
    vpsrlq  $36, %ymm15, %ymm15
    vpxor   %ymm15, %ymm10, %ymm10
    vpxor    288(%rax), %ymm9, %ymm15
    vpsllq  $20, %ymm15, %ymm11
    vpsrlq  $44, %ymm15, %ymm15
    vpxor   %ymm15, %ymm11, %ymm11
    vpxor    320(%rax), %ymm5, %ymm15
    vpsllq  $3,  %ymm15, %ymm12
    vpsrlq  $61, %ymm15, %ymm15
    vpxor   %ymm15, %ymm12, %ymm12
    vpxor    512(%rax), %ymm6, %ymm15
    vpsllq  $45, %ymm15, %ymm13
    vpsrlq  $19, %ymm15, %ymm15
    vpxor   %ymm15, %ymm13, %ymm13

    vpandn  %ymm12, %ymm11, %ymm15
    vpxor   %ymm10, %ymm15, %ymm15
.if \phase == 0
    vmovdqa %ymm15, 128(%rsp)
.else
    vmovdqa %ymm15, 160(%rax)
.endif
    vpxor   %ymm15, %ymm0, %ymm0
    vpandn  %ymm13, %ymm12, %ymm15
    vpxor   %ymm11, %ymm15, %ymm15
    vmovdqa %ymm15, 192(%rax)
    vpxor   %ymm15, %ymm1, %ymm1
    vpandn  %ymm14, %ymm13, %ymm15
    vpxor   %ymm12, %ymm15, %ymm15
.if \phase == 0
    vmovdqa %ymm15, 160(%rsp)
.else
    vmovdqa %ymm15, 224(%rax)
.endif
    vpxor   %ymm15, %ymm2, %ymm2
    vpandn  %ymm10, %ymm14, %ymm12
    vpxor   %ymm13, %ymm12, %ymm12
.if \phase == 0
    vmovdqa %ymm12, 192(%rsp)
.else
    vmovdqa %ymm12, 256(%rax)
.endif
    vpxor   %ymm12, %ymm3, %ymm3
    vpandn  %ymm11, %ymm10, %ymm13
    vpxor   %ymm14, %ymm13, %ymm13
    vmovdqa %ymm13, 288(%rax)
    vpxor   %ymm13, %ymm4, %ymm4

    /* Row 2: a1(1), a7(6), a13(25), a19(8, vpshufb), a20(18) */
.if \phase == 0
    vpxor     32(%rax), %ymm6, %ymm15
.else
    vpxor      0(%rsp), %ymm6, %ymm15
.endif
    vpaddq  %ymm15, %ymm15, %ymm10
    vpsrlq  $63, %ymm15, %ymm15
    vpxor   %ymm15, %ymm10, %ymm10
.if \phase == 0
    vpxor    224(%rax), %ymm7, %ymm15
.else
    vpxor    160(%rsp), %ymm7, %ymm15
.endif
    vpsllq  $6,  %ymm15, %ymm11
    vpsrlq  $58, %ymm15, %ymm15
    vpxor   %ymm15, %ymm11, %ymm11
    vpxor    416(%rax), %ymm8, %ymm15
    vpsllq  $25, %ymm15, %ymm12
    vpsrlq  $39, %ymm15, %ymm15
    vpxor   %ymm15, %ymm12, %ymm12
    vpxor    608(%rax), %ymm9, %ymm13
    vpshufb .Lrol8_mask(%rip), %ymm13, %ymm13
    vpxor    640(%rax), %ymm5, %ymm15
    vpsllq  $18, %ymm15, %ymm14
    vpsrlq  $46, %ymm15, %ymm15
    vpxor   %ymm15, %ymm14, %ymm14

    vpandn  %ymm12, %ymm11, %ymm15
    vpxor   %ymm10, %ymm15, %ymm15
    vmovdqa %ymm15, 320(%rax)
    vpxor   %ymm15, %ymm0, %ymm0
    vpandn  %ymm13, %ymm12, %ymm15
    vpxor   %ymm11, %ymm15, %ymm15
.if \phase == 0
    vmovdqa %ymm15, 224(%rsp)
.else
    vmovdqa %ymm15, 352(%rax)
.endif
    vpxor   %ymm15, %ymm1, %ymm1
    vpandn  %ymm14, %ymm13, %ymm15
    vpxor   %ymm12, %ymm15, %ymm15
    vmovdqa %ymm15, 384(%rax)
    vpxor   %ymm15, %ymm2, %ymm2
    vpandn  %ymm10, %ymm14, %ymm12
    vpxor   %ymm13, %ymm12, %ymm12
    vmovdqa %ymm12, 416(%rax)
    vpxor   %ymm12, %ymm3, %ymm3
    vpandn  %ymm11, %ymm10, %ymm13
    vpxor   %ymm14, %ymm13, %ymm13
.if \phase == 0
    vmovdqa %ymm13, 256(%rsp)
.else
    vmovdqa %ymm13, 448(%rax)
.endif
    vpxor   %ymm13, %ymm4, %ymm4

    /* Row 3: a4(27), a5(36), a11(10), a17(15), a23(56, vpshufb); keep a18 in ymm15 */
.if \phase == 0
    vpxor    128(%rax), %ymm9, %ymm15
.else
    vpxor     96(%rsp), %ymm9, %ymm15
.endif
    vpsllq  $27, %ymm15, %ymm10
    vpsrlq  $37, %ymm15, %ymm15
    vpxor   %ymm15, %ymm10, %ymm10
.if \phase == 0
    vpxor    160(%rax), %ymm5, %ymm15
.else
    vpxor    128(%rsp), %ymm5, %ymm15
.endif
    vpsllq  $36, %ymm15, %ymm11
    vpsrlq  $28, %ymm15, %ymm15
    vpxor   %ymm15, %ymm11, %ymm11
.if \phase == 0
    vpxor    352(%rax), %ymm6, %ymm15
.else
    vpxor    224(%rsp), %ymm6, %ymm15
.endif
    vpsllq  $10, %ymm15, %ymm12
    vpsrlq  $54, %ymm15, %ymm15
    vpxor   %ymm15, %ymm12, %ymm12
    vpxor    544(%rax), %ymm7, %ymm15
    vpsllq  $15, %ymm15, %ymm13
    vpsrlq  $49, %ymm15, %ymm15
    vpxor   %ymm15, %ymm13, %ymm13
    vpxor    736(%rax), %ymm8, %ymm14
    vpshufb .Lrol56_mask(%rip), %ymm14, %ymm14

    vpandn  %ymm12, %ymm11, %ymm15
    vpxor   %ymm10, %ymm15, %ymm15
.if \phase == 0
    vmovdqa %ymm15, 288(%rsp)
.else
    vmovdqa %ymm15, 480(%rax)
.endif
    vpxor   %ymm15, %ymm0, %ymm0
    vpandn  %ymm13, %ymm12, %ymm15
    vpxor   %ymm11, %ymm15, %ymm15
    vmovdqa %ymm15, 512(%rax)
    vpxor   %ymm15, %ymm1, %ymm1
    vpandn  %ymm14, %ymm13, %ymm15
    vpxor   %ymm12, %ymm15, %ymm15
    vmovdqa %ymm15, 544(%rax)
    vpxor   %ymm15, %ymm2, %ymm2
    vpandn  %ymm11, %ymm10, %ymm12
    vpxor   %ymm14, %ymm12, %ymm12
    vmovdqa %ymm12, 608(%rax)
    vpxor   %ymm12, %ymm4, %ymm4
    vpandn  %ymm10, %ymm14, %ymm15
    vpxor   %ymm13, %ymm15, %ymm15
    vpxor   %ymm15, %ymm3, %ymm3

    /* Row 4: a2(62), a8(55), a14(39), a15(41), a21(2); keep a18(15), a22(12), a24(14) */
.if \phase == 0
    vpxor     64(%rax), %ymm7, %ymm7
.else
    vpxor     32(%rsp), %ymm7, %ymm7
.endif
    vpsllq  $62, %ymm7, %ymm10
    vpsrlq  $2,  %ymm7, %ymm7
    vpxor   %ymm7, %ymm10, %ymm10
.if \phase == 0
    vpxor    256(%rax), %ymm8, %ymm8
.else
    vpxor    192(%rsp), %ymm8, %ymm8
.endif
    vpsllq  $55, %ymm8, %ymm11
    vpsrlq  $9,  %ymm8, %ymm8
    vpxor   %ymm8, %ymm11, %ymm11
.if \phase == 0
    vpxor    448(%rax), %ymm9, %ymm9
.else
    vpxor    256(%rsp), %ymm9, %ymm9
.endif
    vpsllq  $39, %ymm9, %ymm12
    vpsrlq  $25, %ymm9, %ymm9
    vpxor   %ymm9, %ymm12, %ymm12
.if \phase == 0
    vpxor    480(%rax), %ymm5, %ymm5
.else
    vpxor    288(%rsp), %ymm5, %ymm5
.endif
    vpsllq  $41, %ymm5, %ymm13
    vpsrlq  $23, %ymm5, %ymm5
    vpxor   %ymm5, %ymm13, %ymm13
    vpxor    672(%rax), %ymm6, %ymm6
    vpsllq  $2,  %ymm6, %ymm14
    vpsrlq  $62, %ymm6, %ymm6
    vpxor   %ymm6, %ymm14, %ymm14

    vpandn  %ymm12, %ymm11, %ymm5
    vpandn  %ymm13, %ymm12, %ymm6
    vpandn  %ymm14, %ymm13, %ymm7
    vpandn  %ymm10, %ymm14, %ymm8
    vpandn  %ymm11, %ymm10, %ymm9
    vpxor   %ymm10, %ymm5, %ymm5
    vpxor   %ymm11, %ymm6, %ymm6
    vpxor   %ymm12, %ymm7, %ymm12
    vpxor   %ymm13, %ymm8, %ymm8
    vpxor   %ymm14, %ymm9, %ymm14
    vmovdqa %ymm5, 640(%rax)
    vmovdqa %ymm6, 672(%rax)
    vmovdqa %ymm8, 736(%rax)
    vpxor   %ymm5,  %ymm0, %ymm0
    vpxor   %ymm6,  %ymm1, %ymm1
    vpxor   %ymm12, %ymm2, %ymm2
    vpxor   %ymm8,  %ymm3, %ymm3
    vpxor   %ymm14, %ymm4, %ymm4
.endm

RODATA_SECTION
.p2align 5
.Lrol8_mask:
    .byte 7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14
    .byte 7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14
.Lrol56_mask:
    .byte 1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8
    .byte 1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8

FUNC_BEGIN(turkey_keccak_x4_avx2_asm)
    pushq   %rbp
    movq    %rsp, %rbp
    andq    $-32, %rsp
#if ABI_WIN64
    subq    $480, %rsp
    SAVE_XMMS_WIN64 320
#else
    subq    $320, %rsp
#endif
    movq    ARG1, %rax
    leaq    SYM(turkey_keccak_rc)(%rip), %rcx
    movl    $12, %edx

    /* Initial C0..C4 in ymm0..4, plus carry a18->ymm15, a22->ymm12, a24->ymm14. */
    vmovdqa   0(%rax), %ymm0
    vmovdqa  32(%rax), %ymm1
    vmovdqa  64(%rax), %ymm2
    vmovdqa  96(%rax), %ymm3
    vmovdqa 128(%rax), %ymm4
    vpxor   160(%rax), %ymm0, %ymm0
    vpxor   192(%rax), %ymm1, %ymm1
    vpxor   224(%rax), %ymm2, %ymm2
    vpxor   256(%rax), %ymm3, %ymm3
    vpxor   288(%rax), %ymm4, %ymm4
    vpxor   320(%rax), %ymm0, %ymm0
    vpxor   352(%rax), %ymm1, %ymm1
    vpxor   384(%rax), %ymm2, %ymm2
    vpxor   416(%rax), %ymm3, %ymm3
    vpxor   448(%rax), %ymm4, %ymm4
    vpxor   480(%rax), %ymm0, %ymm0
    vpxor   512(%rax), %ymm1, %ymm1
    vpxor   544(%rax), %ymm2, %ymm2
    vmovdqa 576(%rax), %ymm15
    vpxor   %ymm15, %ymm3, %ymm3
    vpxor   608(%rax), %ymm4, %ymm4
    vpxor   640(%rax), %ymm0, %ymm0
    vpxor   672(%rax), %ymm1, %ymm1
    vmovdqa 704(%rax), %ymm12
    vpxor   %ymm12, %ymm2, %ymm2
    vpxor   736(%rax), %ymm3, %ymm3
    vmovdqa 768(%rax), %ymm14
    vpxor   %ymm14, %ymm4, %ymm4

.p2align 5
.Lx4_avx2_loop:
    KECCAK_X4_AVX2_ROUND 0, 0
    KECCAK_X4_AVX2_ROUND 1, 8
    addq    $16, %rcx
    decl    %edx
    jnz     .Lx4_avx2_loop

    /* Store final register-carried lanes a18, a22, a24 to state. */
    vmovdqa %ymm15, 576(%rax)
    vmovdqa %ymm12, 704(%rax)
    vmovdqa %ymm14, 768(%rax)

    /* Wipe the 320B stack buffer (10 YMMs). */
    vpxor   %xmm0, %xmm0, %xmm0
    vmovdqa %ymm0,   0(%rsp)
    vmovdqa %ymm0,  32(%rsp)
    vmovdqa %ymm0,  64(%rsp)
    vmovdqa %ymm0,  96(%rsp)
    vmovdqa %ymm0, 128(%rsp)
    vmovdqa %ymm0, 160(%rsp)
    vmovdqa %ymm0, 192(%rsp)
    vmovdqa %ymm0, 224(%rsp)
    vmovdqa %ymm0, 256(%rsp)
    vmovdqa %ymm0, 288(%rsp)

    RESTORE_XMMS_WIN64 320
    WIPE_XMMS_WIN64 320
    movq    %rbp, %rsp
    popq    %rbp
    vzeroupper
    ret
FUNC_END(turkey_keccak_x4_avx2_asm)

NOTE_GNU_STACK
