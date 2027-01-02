/*
 * keccak_x8_avx512.S - 8-way Keccak-f[1600] with AVX-512F, and the byte framing of the 8-way
 * state with AVX-512BW (MIT OR Apache-2.0).
 *
 * Permutation: two rounds per loop iteration, all 25 lanes in registers. The stack holds only
 * the Win64 xmm6..xmm15 saves (160B). Theta/Rho of the next row runs before Chi of the current
 * one to cover the latency of vprolq.
 *
 * Register map:
 *   %rax           : state pointer (uint64_t[200], 8-way lane-interleaved)
 *   %rcx           : pointer into turkey_keccak_rc[24]
 *   %edx           : 2-round loop counter (12 -> 0)
 *   %zmm0..%zmm31  : 25 state vectors + 7 scratch registers (pi is done by renaming)
 *
 * Framing: XOR len bytes of 8 inputs into the state, or store len bytes of the state to 8
 * outputs, starting at lane 0 of the state and at byte off of each stream. Each 64-byte chunk is
 * 8 lanes, moved with one 8x8 transpose; the last chunk uses byte-masked loads and stores, so
 * no byte past len is read or written. A chunk always covers 8 state lanes, so len <= 192.
 *
 * Register map:
 *   ARG1..ARG4     : state pointer, stream pointer array, off, len
 *   %r10           : bytes in this chunk, min(len, 64)
 *   %k1            : byte mask of this chunk
 *   %zmm16..%zmm31 : transpose input and output
 *
 * The framing functions use no stack and no zmm0..zmm15, so they need no Win64 saves and no
 * vzeroupper.
 */

#include "x86_asm_abi.inc"

/* One 8-way round. */
.macro KECCAK_X8_AVX512_ROUND a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, \
        a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, \
        a20, a21, a22, a23, a24, t0, t1, t2, t3, t4, t5, t6, rc_off
    /* Theta C: t0..t4 = C0..C4 via 3-way XOR (vpternlogq $0x96). */
    vmovdqa64  \a0, \t0
    vmovdqa64  \a1, \t1
    vmovdqa64  \a2, \t2
    vmovdqa64  \a3, \t3
    vmovdqa64  \a4, \t4
    vpternlogq $0x96, \a5,  \a10, \t0
    vpternlogq $0x96, \a6,  \a11, \t1
    vpternlogq $0x96, \a7,  \a12, \t2
    vpternlogq $0x96, \a8,  \a13, \t3
    vpternlogq $0x96, \a9,  \a14, \t4
    vpternlogq $0x96, \a15, \a20, \t0
    vpternlogq $0x96, \a16, \a21, \t1
    vpternlogq $0x96, \a17, \a22, \t2
    vpternlogq $0x96, \a18, \a23, \t3
    vpternlogq $0x96, \a19, \a24, \t4

    /* Theta D: D0=t6, D1=t2, D2=t3, D3=t4, D4=t5; frees t0, t1. */
    vprolq     $1, \t1, \t6
    vprolq     $1, \t0, \t5
    vpxorq     \t4, \t6, \t6
    vprolq     $1, \t4, \t4
    vpxorq     \t3, \t5, \t5
    vprolq     $1, \t3, \t3
    vpxorq     \t2, \t4, \t4
    vprolq     $1, \t2, \t2
    vpxorq     \t1, \t3, \t3
    vpxorq     \t0, \t2, \t2

    /* Row 0 Theta-apply + Rho: a0(0), a6(44), a12(43), a18(21), a24(14). */
    vpxorq     \t6, \a0,  \a0
    vpxorq     \t2, \a6,  \a6
    vpxorq     \t3, \a12, \a12
    vpxorq     \t4, \a18, \a18
    vpxorq     \t5, \a24, \a24
    vprolq     $44, \a6,  \a6
    vprolq     $43, \a12, \a12
    vprolq     $21, \a18, \a18
    vprolq     $14, \a24, \a24

    /* Row 1 Theta-apply + Rho (runs while Row 0 vprolq completes) -> Row 0 Chi + Iota. */
    vpxorq     \t4, \a3,  \a3
    vpxorq     \t5, \a9,  \a9
    vpxorq     \t6, \a10, \a10
    vpxorq     \t2, \a16, \a16
    vpxorq     \t3, \a22, \a22
    vprolq     $28, \a3,  \a3
    vprolq     $20, \a9,  \a9
    vprolq     $3,  \a10, \a10
    vprolq     $45, \a16, \a16
    vprolq     $61, \a22, \a22
    vmovdqa64  \a0, \t0
    vmovdqa64  \a6, \t1
    vpternlogq $0xD2, \a12, \a6,  \t0
    vpternlogq $0xD2, \a18, \a12, \t1
    vpternlogq $0xD2, \a24, \a18, \a12
    vpternlogq $0xD2, \a0,  \a24, \a18
    vpternlogq $0xD2, \a6,  \a0,  \a24
    vpxorq     \rc_off(%rcx){1to8}, \t0, \t0

    /* Row 2 Theta-apply + Rho -> Row 1 Chi (outputs in a0, a6, a10, a16, a22). */
    vpxorq     \t2, \a1,  \a1
    vpxorq     \t3, \a7,  \a7
    vpxorq     \t4, \a13, \a13
    vpxorq     \t5, \a19, \a19
    vpxorq     \t6, \a20, \a20
    vprolq     $1,  \a1,  \a1
    vprolq     $6,  \a7,  \a7
    vprolq     $25, \a13, \a13
    vprolq     $8,  \a19, \a19
    vprolq     $18, \a20, \a20
    vmovdqa64  \a3, \a0
    vmovdqa64  \a9, \a6
    vpternlogq $0xD2, \a10, \a9,  \a0
    vpternlogq $0xD2, \a16, \a10, \a6
    vpternlogq $0xD2, \a22, \a16, \a10
    vpternlogq $0xD2, \a3,  \a22, \a16
    vpternlogq $0xD2, \a9,  \a3,  \a22

    /* Row 3 Theta-apply + Rho -> Row 2 Chi (outputs in a3, a9, a13, a19, a20). */
    vpxorq     \t5, \a4,  \a4
    vpxorq     \t6, \a5,  \a5
    vpxorq     \t2, \a11, \a11
    vpxorq     \t3, \a17, \a17
    vpxorq     \t4, \a23, \a23
    vprolq     $27, \a4,  \a4
    vprolq     $36, \a5,  \a5
    vprolq     $10, \a11, \a11
    vprolq     $15, \a17, \a17
    vprolq     $56, \a23, \a23
    vmovdqa64  \a1, \a3
    vmovdqa64  \a7, \a9
    vpternlogq $0xD2, \a13, \a7,  \a3
    vpternlogq $0xD2, \a19, \a13, \a9
    vpternlogq $0xD2, \a20, \a19, \a13
    vpternlogq $0xD2, \a1,  \a20, \a19
    vpternlogq $0xD2, \a7,  \a1,  \a20

    /* Row 4 Theta-apply + Rho -> Row 3 Chi (outputs in a1, a7, a11, a17, a23). */
    vpxorq     \t3, \a2,  \a2
    vpxorq     \t4, \a8,  \a8
    vpxorq     \t5, \a14, \a14
    vpxorq     \t6, \a15, \a15
    vpxorq     \t2, \a21, \a21
    vprolq     $62, \a2,  \a2
    vprolq     $55, \a8,  \a8
    vprolq     $39, \a14, \a14
    vprolq     $41, \a15, \a15
    vprolq     $2,  \a21, \a21
    vmovdqa64  \a4, \a1
    vmovdqa64  \a5, \a7
    vpternlogq $0xD2, \a11, \a5,  \a1
    vpternlogq $0xD2, \a17, \a11, \a7
    vpternlogq $0xD2, \a23, \a17, \a11
    vpternlogq $0xD2, \a4,  \a23, \a17
    vpternlogq $0xD2, \a5,  \a4,  \a23

    /* Row 4 Chi (outputs in a4, a5, a14, a15, a21; frees a2, a8). */
    vmovdqa64  \a2, \a4
    vmovdqa64  \a8, \a5
    vpternlogq $0xD2, \a14, \a8,  \a4
    vpternlogq $0xD2, \a15, \a14, \a5
    vpternlogq $0xD2, \a21, \a15, \a14
    vpternlogq $0xD2, \a2,  \a21, \a15
    vpternlogq $0xD2, \a8,  \a2,  \a21
.endm

FUNC_BEGIN(turkey_keccak_x8_avx512_asm)
#if ABI_WIN64
    subq    $160, %rsp
    SAVE_XMMS_WIN64 0
#endif
    movq    ARG1, %rax
    leaq    SYM(turkey_keccak_rc)(%rip), %rcx
    movl    $12, %edx

    vmovdqu64     0(%rax), %zmm0
    vmovdqu64    64(%rax), %zmm1
    vmovdqu64   128(%rax), %zmm2
    vmovdqu64   192(%rax), %zmm3
    vmovdqu64   256(%rax), %zmm4
    vmovdqu64   320(%rax), %zmm5
    vmovdqu64   384(%rax), %zmm6
    vmovdqu64   448(%rax), %zmm7
    vmovdqu64   512(%rax), %zmm8
    vmovdqu64   576(%rax), %zmm9
    vmovdqu64   640(%rax), %zmm10
    vmovdqu64   704(%rax), %zmm11
    vmovdqu64   768(%rax), %zmm12
    vmovdqu64   832(%rax), %zmm13
    vmovdqu64   896(%rax), %zmm14
    vmovdqu64   960(%rax), %zmm15
    vmovdqu64  1024(%rax), %zmm16
    vmovdqu64  1088(%rax), %zmm17
    vmovdqu64  1152(%rax), %zmm18
    vmovdqu64  1216(%rax), %zmm19
    vmovdqu64  1280(%rax), %zmm20
    vmovdqu64  1344(%rax), %zmm21
    vmovdqu64  1408(%rax), %zmm22
    vmovdqu64  1472(%rax), %zmm23
    vmovdqu64  1536(%rax), %zmm24

.p2align 5
.Lx8_avx512_loop:
    KECCAK_X8_AVX512_ROUND %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, \
        %zmm8, %zmm9, %zmm10, %zmm11, %zmm12, %zmm13, %zmm14, %zmm15, \
        %zmm16, %zmm17, %zmm18, %zmm19, %zmm20, %zmm21, %zmm22, %zmm23, \
        %zmm24, %zmm25, %zmm26, %zmm27, %zmm28, %zmm29, %zmm30, %zmm31, 0
    KECCAK_X8_AVX512_ROUND %zmm25, %zmm26, %zmm12, %zmm18, %zmm24, %zmm0, %zmm6, %zmm10, \
        %zmm16, %zmm22, %zmm3, %zmm9, %zmm13, %zmm19, %zmm20, %zmm1, \
        %zmm7, %zmm11, %zmm17, %zmm23, %zmm4, %zmm5, %zmm14, %zmm15, \
        %zmm21, %zmm2, %zmm8, %zmm27, %zmm28, %zmm29, %zmm30, %zmm31, 8
    vmovdqa64 %zmm19, %zmm12
    vmovdqa64 %zmm10, %zmm16
    vmovdqa64 %zmm15, %zmm19
    vmovdqa64 %zmm18, %zmm10
    vmovdqa64 %zmm26, %zmm15
    vmovdqa64 %zmm11, %zmm18
    vmovdqa64 %zmm22, %zmm11
    vmovdqa64 %zmm20, %zmm22
    vmovdqa64 %zmm24, %zmm20
    vmovdqa64 %zmm5, %zmm24
    vmovdqa64 %zmm25, %zmm5
    vmovdqa64 %zmm2, %zmm25
    vmovdqa64 %zmm13, %zmm2
    vmovdqa64 %zmm23, %zmm13
    vmovdqa64 %zmm1, %zmm23
    vmovdqa64 %zmm8, %zmm1
    vmovdqa64 %zmm7, %zmm8
    vmovdqa64 %zmm3, %zmm7
    vmovdqa64 %zmm17, %zmm3
    vmovdqa64 %zmm9, %zmm17
    vmovdqa64 %zmm14, %zmm9
    vmovdqa64 %zmm4, %zmm14
    vmovdqa64 %zmm21, %zmm4
    vmovdqa64 %zmm0, %zmm21
    vmovdqa64 %zmm25, %zmm0
    addq    $16, %rcx
    decl    %edx
    jnz     .Lx8_avx512_loop

    vmovdqu64 %zmm0,     0(%rax)
    vmovdqu64 %zmm1,    64(%rax)
    vmovdqu64 %zmm2,   128(%rax)
    vmovdqu64 %zmm3,   192(%rax)
    vmovdqu64 %zmm4,   256(%rax)
    vmovdqu64 %zmm5,   320(%rax)
    vmovdqu64 %zmm6,   384(%rax)
    vmovdqu64 %zmm7,   448(%rax)
    vmovdqu64 %zmm8,   512(%rax)
    vmovdqu64 %zmm9,   576(%rax)
    vmovdqu64 %zmm10,  640(%rax)
    vmovdqu64 %zmm11,  704(%rax)
    vmovdqu64 %zmm12,  768(%rax)
    vmovdqu64 %zmm13,  832(%rax)
    vmovdqu64 %zmm14,  896(%rax)
    vmovdqu64 %zmm15,  960(%rax)
    vmovdqu64 %zmm16, 1024(%rax)
    vmovdqu64 %zmm17, 1088(%rax)
    vmovdqu64 %zmm18, 1152(%rax)
    vmovdqu64 %zmm19, 1216(%rax)
    vmovdqu64 %zmm20, 1280(%rax)
    vmovdqu64 %zmm21, 1344(%rax)
    vmovdqu64 %zmm22, 1408(%rax)
    vmovdqu64 %zmm23, 1472(%rax)
    vmovdqu64 %zmm24, 1536(%rax)

    vzeroupper
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $160, %rsp
#endif
    ret
FUNC_END(turkey_keccak_x8_avx512_asm)

/*
 * 8x8 transpose of 64-bit lanes: zmm16..23 in, zmm24+i = lane i of every input row. It is its
 * own inverse, so absorb and squeeze share it.
 */
.macro TRANSPOSE_8X8
    vpunpcklqdq %zmm17, %zmm16, %zmm24
    vpunpckhqdq %zmm17, %zmm16, %zmm25
    vpunpcklqdq %zmm19, %zmm18, %zmm26
    vpunpckhqdq %zmm19, %zmm18, %zmm27
    vpunpcklqdq %zmm21, %zmm20, %zmm28
    vpunpckhqdq %zmm21, %zmm20, %zmm29
    vpunpcklqdq %zmm23, %zmm22, %zmm30
    vpunpckhqdq %zmm23, %zmm22, %zmm31
    vshufi64x2  $(0x88), %zmm26, %zmm24, %zmm16
    vshufi64x2  $(0xdd), %zmm26, %zmm24, %zmm17
    vshufi64x2  $(0x88), %zmm27, %zmm25, %zmm18
    vshufi64x2  $(0xdd), %zmm27, %zmm25, %zmm19
    vshufi64x2  $(0x88), %zmm30, %zmm28, %zmm20
    vshufi64x2  $(0xdd), %zmm30, %zmm28, %zmm21
    vshufi64x2  $(0x88), %zmm31, %zmm29, %zmm22
    vshufi64x2  $(0xdd), %zmm31, %zmm29, %zmm23
    vshufi64x2  $(0x88), %zmm20, %zmm16, %zmm24
    vshufi64x2  $(0xdd), %zmm20, %zmm16, %zmm28
    vshufi64x2  $(0x88), %zmm21, %zmm17, %zmm26
    vshufi64x2  $(0xdd), %zmm21, %zmm17, %zmm30
    vshufi64x2  $(0x88), %zmm22, %zmm18, %zmm25
    vshufi64x2  $(0xdd), %zmm22, %zmm18, %zmm29
    vshufi64x2  $(0x88), %zmm23, %zmm19, %zmm27
    vshufi64x2  $(0xdd), %zmm23, %zmm19, %zmm31
.endm

/* r10 = min(len, 64) and k1 = its byte mask. bzhi takes only the low 8 bits of the count. */
.macro CHUNK_MASK
    movl    $(64), %r10d
    cmpq    %r10, ARG4
    cmovbq  ARG4, %r10
    movq    $(-1), %rax
    bzhiq   %r10, %rax, %rax
    kmovq   %rax, %k1
.endm

/* void turkey_keccak_x8_xor_bytes_avx512_asm(st, const uint8_t *const in[8], off, len) */
FUNC_BEGIN(turkey_keccak_x8_xor_bytes_avx512_asm)
    testq   ARG4, ARG4
    jz      .Lx8_xor_done
.Lx8_xor_chunk:
    CHUNK_MASK
    .irp r, 16, 17, 18, 19, 20, 21, 22, 23
    movq    (8 * (\r - 16))(ARG2), %rax
    vmovdqu8 (%rax, ARG3), %zmm\r {%k1}{z}
    .endr
    TRANSPOSE_8X8
    .irp r, 24, 25, 26, 27, 28, 29, 30, 31
    vpxorq  ((\r - 24) * 64)(ARG1), %zmm\r, %zmm\r
    vmovdqa64 %zmm\r, ((\r - 24) * 64)(ARG1)
    .endr
    addq    $512, ARG1
    addq    $64, ARG3
    subq    %r10, ARG4
    jnz     .Lx8_xor_chunk
.Lx8_xor_done:
    ret
FUNC_END(turkey_keccak_x8_xor_bytes_avx512_asm)

/* void turkey_keccak_x8_store_bytes_avx512_asm(st, uint8_t *const out[8], off, len) */
FUNC_BEGIN(turkey_keccak_x8_store_bytes_avx512_asm)
    testq   ARG4, ARG4
    jz      .Lx8_store_done
.Lx8_store_chunk:
    CHUNK_MASK
    .irp r, 16, 17, 18, 19, 20, 21, 22, 23
    vmovdqa64 ((\r - 16) * 64)(ARG1), %zmm\r
    .endr
    TRANSPOSE_8X8
    .irp r, 24, 25, 26, 27, 28, 29, 30, 31
    movq    (8 * (\r - 24))(ARG2), %rax
    vmovdqu8 %zmm\r, (%rax, ARG3) {%k1}
    .endr
    addq    $512, ARG1
    addq    $64, ARG3
    subq    %r10, ARG4
    jnz     .Lx8_store_chunk
.Lx8_store_done:
    ret
FUNC_END(turkey_keccak_x8_store_bytes_avx512_asm)

NOTE_GNU_STACK
