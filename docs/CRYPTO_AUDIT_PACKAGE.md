# Isurus Cryptography Audit Package

**Target Repository:** `benthica/isurus`
**Scope:** C99 runtime cryptography, Post-Quantum Cryptography (PQC) built-ins, TLS 1.3 termination boundary, and ML-DSA-65 package registry signing.

## 1. Primitive & Provenance Inventory

| Primitive | Standard / Spec | Implementation | Constant-Time / Zeroization |
| --- | --- | --- | --- |
| **BLAKE2b (256 / 512 / keyed)** | RFC 7693 | Vendored Monocypher `4.0.2` (`runtime/vendor/monocypher.{h,c}`, commit `0d85f98c9d9b0227e42cf795cb527dff372b40a4`) via `runtime/isurus_crypto_audited.h` | `crypto_wipe` on internal state |
| **XChaCha20-Poly1305 AEAD** | `draft-irtf-cfrg-xchacha` | Vendored Monocypher `4.0.2` via `runtime/isurus_crypto_audited.h` | Tag verified constant-time; plaintext buffer wiped on auth failure (`ISURUS_CRYPTO_ERR_AUTH`) |
| **Argon2id (default) / Argon2i / Argon2d** | RFC 9106 / OWASP | Vendored Monocypher `4.0.2` (`ISURUS_ARGON2_DEFAULT_ALG = ISURUS_ARGON2_ID`, `65536 KiB`, `3 passes`, `1 lane`); optional `-DISURUS_USE_LIBSODIUM=1` fast path | Work area wiped via `crypto_wipe` before `free()`; constant-time verify |
| **ML-DSA-65 (Dilithium3)** | FIPS 204 | Pure-Rust host signer (`src/mldsa_host.rs`) + C99 runtime bridge (`runtime/isurus_pqc_bridge.h`) | Used for `benthica/registry` package signing (`isurus registry sign-body` / `verify --require-signature`) |
| **ML-KEM-768 & X-Wing Hybrid KEM** | FIPS 203 / `draft-connolly-cfrg-xwing-kem` | C99 runtime bridge (`runtime/isurus_pqc_bridge.h`) | Explicit key/shared-secret zeroization |
| **TLS 1.3 Server & Client** | RFC 8446 | Optional OpenSSL 3.0+ under `-DISURUS_TLS_OPENSSL` (`runtime/isurus_tls_server_live.h`, `runtime/isurus_tls_transport.h`) | Fail-closed stub when compiled without `-DISURUS_TLS_OPENSSL`; TLS 1.3 minimum enforced; mTLS, ALPN, SNI, atomic cert hot-reload |
| **Constant-Time Compare & Wipe** | — | `isurus_audited_ct_eq` (`crypto_verify16`/`32`/`64` + volatile accumulator) and `isurus_audited_zeroize` (`crypto_wipe`) | Compiler dead-store elimination prevented |

## 2. Threat Model & Trust Boundaries

1. **In-Scope Threats**
   - Timing side-channels on MAC/tag/password verification and secret equality (`secret[T]` redaction in debugger/DAP + constant-time `isurus_audited_ct_eq`).
   - Ciphertext/AAD/nonce tampering in AEAD (must fail closed and zeroize output buffer).
   - Memory-exhaustion / integer overflow in Argon2 `nb_blocks * 1024` allocation (bounded `< 4 GiB`, rejected with `ISURUS_CRYPTO_ERR_OVERFLOW`).
   - Supply-chain tampering on registry packages (enforced via FIPS-204 ML-DSA-65 detached signatures + lockfile SHA-256 checksums).
   - Downgrade attacks on TLS termination (TLS 1.3 minimum floor, fail-closed stub without OpenSSL).
2. **Out-of-Scope / Environmental Assumptions**
   - Physical power/EM side-channels against the host CPU.
   - Compromise of the OS CSPRNG (`/dev/urandom` / `getrandom` / `BCryptGenRandom`) or host OpenSSL shared library.

## 3. Audit Checklist & Verification Commands

Run all known-answer tests (RFC 7693 BLAKE2b, RFC 9106 Argon2i/Argon2id + OWASP default check, `draft-irtf-cfrg-xchacha` AEAD + tamper wipe, constant-time compare, zeroization) under strict ISO C99 and sanitizers:

```bash
# Strict ISO C99 (-O2 -Wall -Wextra -Werror)
cc -std=c99 -O2 -Wall -Wextra -Werror -pthread -Iruntime \
  tests/test_crypto_audited.c runtime/vendor/monocypher.c -o /tmp/test_crypto_audited
/tmp/test_crypto_audited

# ARM64 unsigned-char parity + ASan + UBSan
cc -std=c99 -O2 -Wall -Wextra -Werror -funsigned-char -fsanitize=address,undefined -pthread -Iruntime \
  tests/test_crypto_audited.c runtime/vendor/monocypher.c -o /tmp/test_crypto_audited_asan
/tmp/test_crypto_audited_asan

# Full 11-suite production runtime verification (includes TLS 1.3 + crypto + scheduler + heap profiler)
scripts/verify_prod_runtime.sh --asan
```

## 4. Key Review Files for Auditors

- `runtime/isurus_crypto_audited.h` — audited C99 API wrapper and parameter validation
- `runtime/vendor/monocypher.h`, `runtime/vendor/monocypher.c` — pinned Monocypher `4.0.2`
- `runtime/isurus_pqc_bridge.h`, `src/mldsa_host.rs` — PQC primitives and registry signing
- `runtime/isurus_tls_server_live.h`, `runtime/isurus_tls_transport.h` — TLS 1.3 OpenSSL 3.0 boundary
- `tests/test_crypto_audited.c` — RFC KAT suite (54 assertions)
