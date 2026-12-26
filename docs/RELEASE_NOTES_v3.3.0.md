# Isurus v3.3.0 Release Notes

- **Release Tag:** `v3.3.0` (`533c08d`)
- **Date:** 2026-12-26
- **Compiler Invariant:** Zero external Rust crates (`Cargo.toml` `[dependencies]` empty), strict ISO C99 + Pure-Rust WebAssembly 1.0/WASI

## Highlights

### 1. First-Class `extern "C"` C FFI Interop (PR #197)
- Added `extern "C" { ... }` blocks, `pub extern "C" fn` C-ABI exports, nominal `opaque type`, `#[repr(C)]`, `#[link(lib/header/framework)]`, `#[link_name]`, `#[export_name]`, variadic `...`, and typed pointers (`Ptr[T]`, `MutPtr[T]`, `c_str`, `c_char`, `c_int`, `c_size`, `c_void`).
- Enforces `uses [FFI("<lib>")]` capability gating and linker-flag injection validation.
- Upgraded `isurus bindgen` v2 (`--lib`, `--legacy`) and added zero-bridge pure-Isurus FFI packages: `isurus_ffi`, `isurus_zlib`, `isurus_sqlite3`, and `isurus_libsodium`.
- Verified `0.92x–0.97x` native C99 parity (`bench/WAVE16_FFI_BENCHMARK.md`) and `1,592/1,592` C99 ASan+UBSan runtime safety assertions. See [`docs/WAVE16_C_FFI_INTEROP.md`](WAVE16_C_FFI_INTEROP.md).

### 2. Async I/O C10K+ Reactor, Live HTTP/2 & TLS 1.3 (PR #194, #195, #196, #198)
- Non-blocking `epoll` / `kqueue` / `WSAPoll` / `poll` reactor (`56 B`/connection) with O(1) hashed timer wheel (`17,399` ASan+UBSan assertions).
- Live HTTP/2 server (`h2c`/TLS-ready), Live OpenSSL 3 TLS 1.3 server termination (ALPN, SNI, mTLS, atomic cert hot-reload, fail-closed stub without OpenSSL), Realtime WebSocket/SSE hub, and zero-drop graceful shutdown.
- Measured **`219,555.8 req/s`** HTTP/1.1 keep-alive while holding 10,000 idle loopback sockets (`+4 KiB` RSS), **`81,603.3 req/s`** live TLS 1.3 keep-alive (`bench/WAVE16_C10K_BENCHMARK.md`), **`244,757 OK / 0 errors`** live soak with 0 FD/RSS leaks (`bench/PRODUCTION_SOAK_REPORT.md`), and concurrent fault-injection resilience (`tests/soak_fault_injection_test.py`). See [`docs/WAVE16_C10K_PRODUCTION_NETWORKING.md`](WAVE16_C10K_PRODUCTION_NETWORKING.md).

### 3. Developer Experience, Native DAP Debugger & Pure-Rust WASM/WASI (PR #193)
- Standard CLI tooling: `isurus fmt` (`.isurusfmt.toml`, `--check`, `--diff`, recursive), `isurus doc` (offline HTML/Markdown/JSON + search index), and `isurus bench` (Welch's t-test, baseline comparison, regression gate).
- Native Debug Adapter Protocol (`isurus dap`, DAP 1.65 stdio) with VS Code F5 integration, `secret[T]` redaction, and GDB/LLDB Pretty Printers v2.
- Pure-Rust WebAssembly 1.0 backend (`--target wasm32-wasi`, `--target wasm32-browser`, `--emit wat`), zero-dep WASI host runner, Edge Worker example (`403 B` `.wasm`), and offline in-browser WASM Playground. See [`docs/WAVE16_DX_TOOLING_DAP_WASM.md`](WAVE16_DX_TOOLING_DAP_WASM.md).

### 4. Multi-Package Workspaces, Cross-Compilation & Core Packages (PR #192, #198)
- Completed multi-package workspace support with `isurus build --workspace` alongside `check --workspace` and `test --workspace` (`tests/workspace_e2e_test.py`).
- Single-command cross-compilation (`isurus targets`, `isurus toolchain`, `isurus build --targets ...`) across 9 target aliases with Managed Zig `0.13.0` auto-bootstrapping (`docs/CROSS_COMPILATION.md`).
- Shipped 6 ML-DSA-65 signed core packages in `benthica/registry`: `isurus_sql_migrate`, `isurus_sql_query`, `isurus_oauth2_oidc`, `isurus_otel_otlp`, `isurus_protobuf`, and `isurus_grpc`.

### 5. Crypto Audit Hardening & Cross-Language Performance (PR #198)
- Upgraded `ISURUS_ARGON2_DEFAULT_ALG` to RFC 9106 / OWASP-recommended **`ISURUS_ARGON2_ID`** (64 MiB, 3 passes, 1 lane; 54/54 KAT assertions under strict C99 & ASan+UBSan) and published [`docs/CRYPTO_AUDIT_PACKAGE.md`](CRYPTO_AUDIT_PACKAGE.md).
- Updated 5-workload cross-language benchmark (`bench/CROSS_LANG.md`, `-O2`): `str_len` **`0.69x` Rust / `0.12x` C99**, `str_concat` **`0.95x` Rust / `1.00x` C99**, `collatz` **`1.02x` C99 / `1.25x` Rust**, with `17–22 KiB` binaries.
