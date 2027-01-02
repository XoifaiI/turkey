<div align="center">

<a href="https://xoifaii.github.io/turkey-docs/"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg"><img alt="turkey: small Rust cryptography library for x86-64 and AArch64. MIT or Apache-2.0." src="assets/hero-light.svg" width="100%"></picture></a>
<a href="https://xoifaii.github.io/turkey-docs/"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/documentation-dark.svg"><img alt="Documentation" src="assets/documentation-light.svg" width="62.12%"></picture></a><a href="SECURITY.md"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/security-dark.svg"><img alt="Security" src="assets/security-light.svg" width="37.87%"></picture></a>
<a href="https://xoifaii.github.io/turkey-docs/docs/system/cpu-dispatch/"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/aarch64-dark.svg"><img alt="AArch64: NEON, AES, PMULL, SHA-2, SVE2" src="assets/aarch64-light.svg" width="37.87%"></picture></a><a href="https://xoifaii.github.io/turkey-docs/docs/system/cpu-dispatch/"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/x86-64-dark.svg"><img alt="x86-64: AVX2, BMI1/2, ADX, AES-NI, PCLMULQDQ" src="assets/x86-64-light.svg" width="62.12%"></picture></a>
<a href="https://xoifaii.github.io/turkey-docs/docs/"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/algorithms-dark.svg"><img alt="Modern algorithms: XChaCha20-Poly1305, ChaCha20-Poly1305, AES-256-GCM, AEGIS, BLAKE3, SHA-2, SHA-3, SHAKE, HMAC, HKDF, X-Wing, ML-KEM, X25519, Ed25519, ML-DSA, SLH-DSA." src="assets/algorithms-light.svg" width="100%"></picture></a>

</div>

<br>

## Example

```rust
use turkey::Error;
use turkey::chacha::XChaCha20Poly1305;
use turkey::rng::os_entropy;

// In-place; transmit the nonce and tag with the ciphertext.
fn encrypt(msg: &mut [u8], key: &[u8; 32]) -> Result<([u8; 24], [u8; 16]), Error> {
    let mut nonce = [0u8; 24];
    os_entropy(&mut nonce)?;
    let tag = XChaCha20Poly1305::seal_in_place(key, &nonce, &[], msg)?;
    Ok((nonce, tag))
}

fn decrypt(
    msg: &mut [u8],
    nonce: &[u8; 24],
    tag: &[u8; 16],
    key: &[u8; 32],
) -> Result<(), Error> {
    XChaCha20Poly1305::open_in_place(key, nonce, &[], msg, tag)
}
```

<br>

## Usage

Both `turkey` (`#![no_std]`, zero runtime dependencies) and `turkey-mem` (OS-hardened secret memory arena and isolated stack trampoline) live in this workspace:

```toml
[dependencies]
turkey = { git = "https://github.com/XoifaiI/turkey.git", rev = "<pin-commit>" }
turkey-mem = { git = "https://github.com/XoifaiI/turkey.git", rev = "<pin-commit>" }
```

<br>

## Building & Testing

Requires Rust 1.89+ (Edition 2024).

```sh
cargo test --release
cargo run -p xtask -- verify --quick
cargo run -p xtask -- dudect
cargo run -p xtask -- ct-trace
```

<br>

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Vendored code is listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
