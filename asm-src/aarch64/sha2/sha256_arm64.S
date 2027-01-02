/*
 * sha256_arm64.S - SHA-256 compression with the ARMv8 SHA2 instructions (MIT OR Apache-2.0).
 *
 * Register map:
 *   x0       : uint32_t h[8] (state in/out)
 *   x1       : const uint8_t *blocks
 *   x2       : size_t nblocks
 *   x9       : round-constant table pointer
 *   v0, v1   : accumulated state h[0..3], h[4..7]
 *   v2, v3   : working state abcd, efgh
 *   v4..v7   : message schedule window m0..m3
 *   Multi-block (nblocks >= 2):
 *     v8, v10  : W+K for the next steps, alternating (d8..d10 saved)
 *     v9       : saved abcd for sha256h2
 *     v16..v31 : K[0..63], kept across blocks
 *     Block i+1 is loaded during steps 12..15 of block i, never past the end of the input.
 *   Single block (nblocks == 1):
 *     v16, v17 : K, loaded in pairs (no stack frame)
 *     v18, v19 : W+K for the next steps, alternating
 *     v20      : saved abcd for sha256h2
 */

.arch armv8-a+sha2
#include "arm64_asm_abi.inc"

.macro SHA256_STEP_MSG wk_cur, m0, m1, m2, m3, mn2, k_next
    sha256su0 \m0\().4s, \m1\().4s
    mov  v9.16b, v2.16b
    sha256h  q2, q3, \wk_cur\().4s
    sha256h2 q3, q9, \wk_cur\().4s
    sha256su1 \m0\().4s, \m2\().4s, \m3\().4s
    add  \wk_cur\().4s, \mn2\().4s, \k_next\().4s
.endm

.macro SHA256_STEP_ONE wk_cur, m0, m1, m2, m3, mn2, k_reg, next_k_off
    sha256su0 \m0\().4s, \m1\().4s
    mov  v20.16b, v2.16b
    sha256h  q2, q3, \wk_cur\().4s
    sha256h2 q3, q20, \wk_cur\().4s
    sha256su1 \m0\().4s, \m2\().4s, \m3\().4s
    add  \wk_cur\().4s, \mn2\().4s, \k_reg\().4s
.if \next_k_off >= 0
    ldp  q16, q17, [x9, #\next_k_off]
.endif
.endm

.macro SHA256_STEP_TAIL wk_cur, prev_v, prev_q
    mov  \prev_v\().16b, v2.16b
    sha256h  q2, q3, \wk_cur\().4s
    sha256h2 q3, \prev_q, \wk_cur\().4s
.endm

.text
.p2align 6
TURKEY_ASM_FUNC turkey_sha256_compress_tail_arm64
    cbnz x2, .Lsha256_multi
    mov  x1, x3
    mov  x2, x4
    mov  x4, #0
    cmp  x2, #1
    b.eq .Lsha256_single
    b    .Lsha256_multi
TURKEY_ASM_END turkey_sha256_compress_tail_arm64

.p2align 6
TURKEY_ASM_FUNC turkey_sha256_compress_arm64
    mov  x4, #0
    cmp  x2, #1
    b.ne .Lsha256_multi

.Lsha256_single:
    /* Single block: no stack frame, K loaded in pairs. */
    ldp  q0, q1, [x0]
    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(sha256_k)
    ldp  q4, q5, [x1, #0]
    ldp  q16, q17, [x9, #0]
    mov  v2.16b, v0.16b
    mov  v3.16b, v1.16b
    rev32 v4.16b, v4.16b
    rev32 v5.16b, v5.16b
    add  v18.4s, v4.4s, v16.4s
    sha256su0 v4.4s, v5.4s
    sha256h  q2, q1, v18.4s
    sha256h2 q3, q0, v18.4s
    ldp  q6, q7, [x1, #32]
    add  v19.4s, v5.4s, v17.4s
    ldp  q16, q17, [x9, #32]
    rev32 v6.16b, v6.16b
    rev32 v7.16b, v7.16b
    sha256su1 v4.4s, v6.4s, v7.4s
    add  v18.4s, v6.4s, v16.4s

    SHA256_STEP_ONE v19, v5, v6, v7, v4, v7, v17, 64
    SHA256_STEP_ONE v18, v6, v7, v4, v5, v4, v16, -1
    SHA256_STEP_ONE v19, v7, v4, v5, v6, v5, v17, 96
    SHA256_STEP_ONE v18, v4, v5, v6, v7, v6, v16, -1
    SHA256_STEP_ONE v19, v5, v6, v7, v4, v7, v17, 128
    SHA256_STEP_ONE v18, v6, v7, v4, v5, v4, v16, -1
    SHA256_STEP_ONE v19, v7, v4, v5, v6, v5, v17, 160
    SHA256_STEP_ONE v18, v4, v5, v6, v7, v6, v16, -1
    SHA256_STEP_ONE v19, v5, v6, v7, v4, v7, v17, 192
    SHA256_STEP_ONE v18, v6, v7, v4, v5, v4, v16, -1
    SHA256_STEP_ONE v19, v7, v4, v5, v6, v5, v17, 224

    SHA256_STEP_TAIL v18, v20, q20
    add  v18.4s, v6.4s, v16.4s
    SHA256_STEP_TAIL v19, v20, q20
    add  v19.4s, v7.4s, v17.4s
    SHA256_STEP_TAIL v18, v20, q20
    SHA256_STEP_TAIL v19, v20, q20

    add  v0.4s, v0.4s, v2.4s
    add  v1.4s, v1.4s, v3.4s
    stp  q0, q1, [x0]
    ret

.p2align 4
.Lsha256_multi:
    cbz  x2, .Lsha256_ret
    ldp  q0, q1, [x0]
    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(sha256_k)

    /* Multi-block path: saves the caller's d8..d10, no secrets on the stack. */
    stp  d8, d9, [sp, #-32]!
    str  d10, [sp, #16]
    ldp  q16, q17, [x9, #0]
    ldp  q18, q19, [x9, #32]
    ldp  q20, q21, [x9, #64]
    ldp  q22, q23, [x9, #96]
    ldp  q24, q25, [x9, #128]
    ldp  q26, q27, [x9, #160]
    ldp  q28, q29, [x9, #192]
    ldp  q30, q31, [x9, #224]

    /* Load block 0 and compute wk[0..1]. */
    ldp  q4, q5, [x1, #0]
    ldp  q6, q7, [x1, #32]
    add  x1, x1, #64
    rev32 v4.16b, v4.16b
    rev32 v5.16b, v5.16b
    add  v8.4s, v4.4s, v16.4s
    rev32 v6.16b, v6.16b
    rev32 v7.16b, v7.16b
    add  v10.4s, v5.4s, v17.4s
    b    .Lsha256_body

.p2align 6
.Lsha256_loop:
    /* Steps 12..15 overlapped with next-block load, byte-swap, and wk[0..1]. */
    ldp  q4, q5, [x1, #0]
    mov  v9.16b, v2.16b
    sha256h  q2, q3, v8.4s
    sha256h2 q3, q9, v8.4s
    add  v8.4s, v6.4s, v30.4s
    rev32 v4.16b, v4.16b

    mov  v9.16b, v2.16b
    sha256h  q2, q3, v10.4s
    sha256h2 q3, q9, v10.4s
    add  v10.4s, v7.4s, v31.4s
    ldp  q6, q7, [x1, #32]
    add  x1, x1, #64
    rev32 v5.16b, v5.16b

    mov  v9.16b, v2.16b
    sha256h  q2, q3, v8.4s
    sha256h2 q3, q9, v8.4s
    add  v8.4s, v4.4s, v16.4s
    rev32 v6.16b, v6.16b
    rev32 v7.16b, v7.16b

    mov  v9.16b, v2.16b
    sha256h  q2, q3, v10.4s
    sha256h2 q3, q9, v10.4s
    add  v10.4s, v5.4s, v17.4s
    add  v0.4s, v0.4s, v2.4s
    add  v1.4s, v1.4s, v3.4s

.Lsha256_body:
    /* Step 0 reads q1/q0 directly so mov v2/v3 never serializes with prev_abcd. */
    mov  v2.16b, v0.16b
    mov  v3.16b, v1.16b
    sha256su0 v4.4s, v5.4s
    sha256h  q2, q1, v8.4s
    sha256h2 q3, q0, v8.4s
    sha256su1 v4.4s, v6.4s, v7.4s
    add  v8.4s, v6.4s, v18.4s

    SHA256_STEP_MSG v10, v5, v6, v7, v4, v7, v19
    SHA256_STEP_MSG v8,  v6, v7, v4, v5, v4, v20
    SHA256_STEP_MSG v10, v7, v4, v5, v6, v5, v21
    SHA256_STEP_MSG v8,  v4, v5, v6, v7, v6, v22
    SHA256_STEP_MSG v10, v5, v6, v7, v4, v7, v23
    SHA256_STEP_MSG v8,  v6, v7, v4, v5, v4, v24
    SHA256_STEP_MSG v10, v7, v4, v5, v6, v5, v25
    SHA256_STEP_MSG v8,  v4, v5, v6, v7, v6, v26
    SHA256_STEP_MSG v10, v5, v6, v7, v4, v7, v27
    SHA256_STEP_MSG v8,  v6, v7, v4, v5, v4, v28
    SHA256_STEP_MSG v10, v7, v4, v5, v6, v5, v29

    subs x2, x2, #1
    b.ne .Lsha256_loop

    cbz  x4, .Lsha256_final_tail
    mov  x1, x3
    mov  x2, x4
    mov  x4, #0
    b    .Lsha256_loop

.Lsha256_final_tail:
    /* Final block steps 12..15 without reading past the input buffer. */
    SHA256_STEP_TAIL v8, v9, q9
    add  v8.4s, v6.4s, v30.4s
    SHA256_STEP_TAIL v10, v9, q9
    add  v10.4s, v7.4s, v31.4s
    SHA256_STEP_TAIL v8, v9, q9
    SHA256_STEP_TAIL v10, v9, q9

    add  v0.4s, v0.4s, v2.4s
    add  v1.4s, v1.4s, v3.4s
    ldr  d10, [sp, #16]
    ldp  d8, d9, [sp]
    stp  xzr, xzr, [sp]
    stp  xzr, xzr, [sp, #16]
    add  sp, sp, #32
    stp  q0, q1, [x0]
.Lsha256_ret:
    ret
TURKEY_ASM_END turkey_sha256_compress_arm64

TURKEY_ASM_RODATA
.p2align 4
TURKEY_ASM_LOCAL(sha256_k):
    .word 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .word 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .word 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .word 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .word 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .word 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .word 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .word 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .word 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .word 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .word 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .word 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .word 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .word 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .word 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .word 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

TURKEY_ASM_NOTES
