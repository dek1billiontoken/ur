# Wave 16 — Ecosystem & Single-Command Cross-Compilation

Wave 16 brings zero-setup cross-compilation (`go build` / `zig build --target` ergonomics) to the `isurus` CLI and expands the ML-DSA-65 signed `benthica/registry` core package ecosystem from 7 to 13 production packages.

## 1. Single-Command Cross-Compilation

Switch targets across Linux (glibc & musl), macOS, Windows, and ARM64 with friendly aliases or full LLVM/Rust triples:

```sh
# List all supported targets, aliases, and active compiler backends
isurus targets
isurus targets --json

# Inspect or install the pinned, SHA-256-verified managed Zig CC toolchain (~/.isr/toolchains/zig/0.13.0)
isurus toolchain status --json
isurus toolchain install zig --dry-run
isurus toolchain install zig

# Single-target cross-compile (or pass --auto-toolchain to bootstrap Zig automatically)
isurus build --target linux-arm64 src/main.isr -o app-arm64
isurus build --target macos-arm64 src/main.isr -o app-macos
isurus build --target windows-amd64 src/main.isr -o app-win

# Multi-target release matrix with SHA256SUMS + summary table
isurus build --targets linux-amd64,linux-arm64,macos-arm64,windows-amd64 src/main.isr -o dist
```

### Supported Target Aliases

| Alias | Canonical Triple | Zig Target | Output Ext | Default Link Libs |
| --- | --- | --- | --- | --- |
| `linux-amd64` | `x86_64-unknown-linux-gnu` | `x86_64-linux-gnu` | *(none)* | `-lpthread` |
| `linux-arm64` | `aarch64-unknown-linux-gnu` | `aarch64-linux-gnu` | *(none)* | `-lpthread` |
| `linux-musl-amd64` | `x86_64-unknown-linux-musl` | `x86_64-linux-musl` | *(none)* | `-lpthread` |
| `linux-musl-arm64` | `aarch64-unknown-linux-musl` | `aarch64-linux-musl` | *(none)* | `-lpthread` |
| `macos-arm64` | `aarch64-apple-darwin` | `aarch64-macos` | *(none)* | *(none)* |
| `macos-amd64` | `x86_64-apple-darwin` | `x86_64-macos` | *(none)* | *(none)* |
| `windows-amd64` | `x86_64-pc-windows-gnu` | `x86_64-windows-gnu` | `.exe` | `-lws2_32 -lbcrypt` |
| `windows-arm64` | `aarch64-pc-windows-gnu` | `aarch64-windows-gnu` | `.exe` | `-lws2_32 -lbcrypt` |
| `wasm32` | `wasm32-unknown-unknown` | `wasm32-freestanding` | `.wasm` | *(none)* |

### C99 Cross-OS / ARM64 Portability Layer
- `runtime/isurus_cross_compat.h` provides strict ISO C99 (`static inline`, zero `-lm`) target/arch/libc/endianness probes, overflow-safe monotonic clocks (`CLOCK_MONOTONIC` / `mach_absolute_time` / `QueryPerformanceCounter`), unaligned-safe LE/BE codecs, signed-char-safe ASCII helpers for ARM64 (`-funsigned-char`), and portable 64-bit format specifiers (`ISURUS_PRId64` / `ISURUS_PRIu64`).
- Verified in `tests/cross_c99_portability_test.c` under both `-fsigned-char` and `-funsigned-char` with `-std=c99 -O2 -Wall -Wextra -Werror -pthread`.

## 2. Six New Production Core Packages (Pure `.isr`, `uses []`, ML-DSA-65 Signed)

All six packages are zero-capability (`allow = []`), tested locally with `isurus 3.2.0`, and published with `schema = 2` FIPS-204 ML-DSA-65 signatures and `[provenance] proved = true` in `benthica/registry`:

1. **`isurus_sql_migrate`** (`packages/isurus_sql_migrate/lib.isr`) — SQLite & Postgres versioned schema migrations, deterministic checksum drift detection, advisory locks / `BEGIN IMMEDIATE` wrappers, up/down planning, and idempotent SQL script generation (10/10 tests).
2. **`isurus_sql_query`** (`packages/isurus_sql_query/lib.isr`) — Dialect-aware (`$1..$N` Postgres vs `?1..?N` SQLite) typed query builder supporting `SELECT`, `JOIN`, `WHERE`, `INSERT ... ON CONFLICT DO UPDATE ... RETURNING`, `UPDATE`, `DELETE`, `WITH` CTEs, and strict SQL-injection identifier validation (14/14 test groups).
3. **`isurus_oauth2_oidc`** (`packages/isurus_oauth2_oidc/lib.isr`) — RFC 7636 PKCE (`S256` with pure `.isr` FIPS 180-4 SHA-256 + RFC 4648 Base64URL), RFC 6749/8628/7009 grant/revocation builders, constant-time `state`/`nonce` checks, OIDC Discovery parser, strict JWT/ID Token claims validation (blocking `alg: "none"` and symmetric/asymmetric confusion), and JWKS `kid` rotation (18/18 test groups).
4. **`isurus_otel_otlp`** (`packages/isurus_otel_otlp/lib.isr`) — W3C TraceContext (`traceparent`/`tracestate`) & Baggage propagation, Spans, Metrics (Counter/Gauge/Histogram), correlated Logs, Samplers (`AlwaysOn`/`AlwaysOff`/`TraceIdRatio`/`ParentBased`), Batch partitioning, and OTLP/HTTP JSON encoders for `/v1/traces`, `/v1/metrics`, and `/v1/logs` (9/9 test suites).
5. **`isurus_protobuf`** (`packages/isurus_protobuf/lib.isr`) — Protocol Buffers v3 binary wire codec (LEB128 varint, ZigZag, fixed32/64 LE, length-delimited bytes/strings/submessages, packed repeated fields, unknown field skipping, `.proto` schema descriptors) verified against official Protobuf wire vectors (16/16 tests).
6. **`isurus_grpc`** (`packages/isurus_grpc/lib.isr`) — 5-byte gRPC Length-Prefixed-Message (LPM) single & streaming frame codec, all 17 canonical gRPC status codes + HTTP mapping, 6-unit `grpc-timeout` parser, metadata/trailers percent-encoding, `/package.Service/Method` router, and unary envelopes (14/14 tests).
