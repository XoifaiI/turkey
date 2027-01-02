# Security policy

## Reporting a vulnerability

Do not open a public GitHub issue for security bugs. Use GitHub's private vulnerability reporting ("Report a vulnerability" under the Security tab) or contact the maintainers directly.

Send enough to reproduce the issue: the affected function, target architecture or ISA, `rustc` version and build flags, and either a failing test or the inputs that trigger it. We aim to reply within 48 hours and ship a regression test alongside any fix.

## Supported versions

Security fixes apply to the latest release and `main`.

## Scope

### In scope

- Wrong outputs, missing input checks, or spec violations against FIPS 180-4/202/203/204/205, NIST SP 800-38D, RFC 2104/5869/7748/8032/8439/10032, BLAKE3, and X-Wing.
- Timing leaks in secret-handling code: secret-dependent branches, memory indexing, or hardware division.
- Memory-safety bugs, buffer overflows, and missing zeroization in handle `Drop` impls, secret `Workspace` scratch areas, decryption outputs on `BadTag`, partial outputs written before an error, consumed `Rng` keystream, or secret stack slots inside `.S` kernels.
- Broken runtime CPU probing, ARM64 `FEAT_DIT` leaks, or higher-ISA instructions running on baseline CPUs.

### Out of scope

- Physical power or electromagnetic side channels (DPA/EMA).
- Leftover bytes on the normal thread stack or in CPU registers, whether from assembly kernels, compiler spills, or Rust value moves (`self`, returned structs/`SecretBuf`, local temporaries). Safe Rust cannot stop the compiler from making stack copies; BoringSSL, AWS-LC, Graviola, and mlkem-native draw the same line.
- Weak caller-supplied entropy.
- Nonce reuse on stateless AEAD functions. Use `Aes256GcmSession` or `StreamPush`/`StreamPull` when you want managed nonces.
- Key commitment for AES-256-GCM, ChaCha20-Poly1305, and AEGIS. Those schemes are not key-committing; bind the key at the protocol layer if you need it.

## Clearing caller memory

Zeroize your own keys, seeds, shared secrets, and plaintexts with `turkey::SecretBuf` or `turkey::zeroize`. Public verification functions (such as ML-DSA and SLH-DSA verify) treat their `Workspace` as public scratch and skip wiping it on return; call `Workspace::clear()` if you verify confidential messages or signatures.

When you need the whole call stack erased after crypto runs (for example, in a mixed C/Rust process), run it through `turkey_mem::SecretArena::call_on_stack`. It switches to a separate guarded stack locked in RAM (`mlock`, `DONTDUMP`, `WIPEONFORK` where the OS supports them) and wipes the whole stack on return or unwind.
