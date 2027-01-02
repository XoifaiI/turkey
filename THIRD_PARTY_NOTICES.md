# Third-party notices

Turkey is dual-licensed under MIT or Apache-2.0. The following third-party files are vendored unmodified with their original copyright and license headers intact.

## awslabs/s2n-bignum

- Repository: https://github.com/awslabs/s2n-bignum
- Commit: `59d970d6b7a74f285de47c4258327b0d6ce1d380`
- Copyright: Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
- License: `Apache-2.0 OR ISC OR MIT-0`

Vendored unmodified x86-64 files under `asm-src/x86_64/curve25519/s2n/`:

- `bignum_add_p25519.S`
- `bignum_sub_p25519.S`
- `bignum_mul_p25519.S`
- `bignum_neg_p25519.S`
- `bignum_inv_p25519.S`
- `bignum_mod_n25519.S`
- `bignum_madd_n25519.S`
- `curve25519_x25519.S`
- `edwards25519_scalarmulbase.S`
- `edwards25519_decode.S`
- `edwards25519_encode.S`
- `edwards25519_epadd.S`
- `edwards25519_epdouble.S`
- `edwards25519_pdouble.S`
- `edwards25519_pepadd.S`

Exported symbols are macro-prefixed (`turkey_s2n_*`) in `asm-src/x86_64/curve25519/s2n/_internal_s2n_bignum_x86.h` without modifying any `.S` file.

Vendored unmodified AArch64 files under `asm-src/aarch64/curve25519/s2n/`:

- `bignum_add_p25519.S`
- `bignum_sub_p25519.S`
- `bignum_mul_p25519.S`
- `bignum_neg_p25519.S`
- `bignum_inv_p25519.S`
- `bignum_mod_n25519.S`
- `bignum_madd_n25519.S`, `bignum_madd_n25519_alt.S`
- `curve25519_x25519_byte.S`
- `edwards25519_scalarmulbase.S`, `edwards25519_scalarmulbase_alt.S`
- `edwards25519_decode.S`, `edwards25519_decode_alt.S`
- `edwards25519_encode.S`
- `edwards25519_epadd.S`, `edwards25519_epadd_alt.S`
- `edwards25519_epdouble.S`, `edwards25519_epdouble_alt.S`
- `edwards25519_pdouble.S`, `edwards25519_pdouble_alt.S`
- `edwards25519_pepadd.S`, `edwards25519_pepadd_alt.S`

Exported symbols are macro-prefixed (`turkey_s2n_*`) in `asm-src/aarch64/curve25519/s2n/_internal_s2n_bignum_arm.h` without modifying any `.S` file.
