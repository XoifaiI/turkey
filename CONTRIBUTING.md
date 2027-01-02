# Contributing

## Performance bar

Vector kernels live under `asm-src/{x86_64,aarch64}/`, except the SLH-DSA SHA-2 SIMD intrinsics in `crates/turkey/src/arch/x86_64/slhdsa_sha2/` and `crates/turkey/src/arch/aarch64/slhdsa_sha2.rs`. Everything else (API, input checks, dispatch, workspaces, zeroization) is `#![no_std]` Rust.

If a change adds complexity for speed, it needs at least a 5% end-to-end win on core-pinned `cargo bench -p turkey` runs on real hardware without slowing down small inputs or inflating stack use. Include before/after medians in the PR.

## Code and assembly rules

`crates/turkey` stays `#![no_std]` with zero runtime dependencies, no heap allocation, no panics on untrusted input, and no `.unwrap()` outside tests. OS memory hardening (`memfd_secret`, `mlock`, `VirtualLock`, isolated stack trampoline) goes in `crates/turkey-mem`.

Keep `#![deny(unsafe_code)]` across library crates; unsafe FFI, inline assembly, and SIMD intrinsics belong only under `crates/turkey/src/arch/` and `crates/turkey/src/runtime/`. Never emit higher-ISA instructions outside `#[target_feature(enable = "...")]` or runtime-dispatched `.S` kernels. Keep comments short and plain ASCII, explaining bounds, invariants, barriers, or ABI quirks.

For `.S` files:

- Use the macros in `asm-src/x86_64/x86_asm_abi.inc` and `asm-src/aarch64/arm64_asm_abi.inc` for symbols, sections, CET/BTI landing pads, and stack notes.
- Each x86-64 file must work on both SysV and Win64 (save `rdi`, `rsi`, and `xmm6`-`xmm15` on Win64; no red zone).
- On AArch64, preserve `d8`-`d15` and never touch `x18`.
- Wipe any assembly stack slots that held secrets before returning.
- Regenerate `crates/turkey/asm-gen/` with `cargo run -p xtask -- gen-asm` and verify Linux, Windows, and macOS outputs assemble.

## Constant time and zeroization

Secret-handling paths must not branch on secrets, index memory with secrets, or use hardware division (`/` or `%`). Route secret masks, selects, swaps, and comparisons through `value_barrier_*`, `ct_eq`, and `ct_cmp`, and enter `DitGuard` at secret-handling entry points for ARM64 `FEAT_DIT`.

Zeroize handles in `Drop`, scratch memory via `Workspace::secret_scope`, and failed outputs via `WipeOnErr`. On AEAD tag mismatch in `open*`, zeroize the plaintext buffer and keep the speculation barrier on the success path (`verify_tag_eq`).

## Verification

Before opening a PR, run:

```sh
cargo run -p xtask -- verify --quick
cargo run -p xtask -- dudect
cargo run -p xtask -- ct-trace
```

If you touch parsing, encoding, or SIMD code, also run the fuzzers (`fuzz/` with ASan + libFuzzer on x86-64 Linux, or `tools/sancov-fuzzer` on ARM64) and the Wycheproof/ACVP suite (`scripts/wycheproof.py`).

## License

Contributions are dual-licensed under MIT or Apache-2.0 ([`LICENSE-MIT`](LICENSE-MIT), [`LICENSE-APACHE`](LICENSE-APACHE)). Do not copy code from non-permissive or evaluation-only repositories.
