# Production Runtime & Live OpenSSL TLS 1.3 Soak Report

- **Date:** 2026-12-26
- **Base commit:** `e2eff81` (`benthica/isurus` `main`)
- **Platform:** Linux x86_64, OpenSSL `3.0.22-1~deb12u2` (`libssl-dev`)
- **Compiler:** strict ISO C99 (`-std=c99 -O2 -Wall -Wextra -Werror -pthread`)

## 1. Live OpenSSL TLS 1.3 Test Suites

| Test | Compile Flag | Result |
| --- | --- | --- |
| `tests/test_tls_server.c` | `-DISURUS_TLS_ENABLE_OPENSSL -lssl -lcrypto` | **PASS** (TLS 1.3, custom CA pass/fail, ALPN `h2`/`http/1.1`/none, server pref) |
| `tests/test_tls_transport.c` | `-DISURUS_TLS_OPENSSL -lssl -lcrypto` | **PASS** (`3/3`: `alpn_csv_encoding`, `bad_args_and_errors`, `openssl_tls13_mtls_alpn_sni_and_reload`) |

## 2. Live HTTP/1.1 Chunked + HTTP/2 Framing + Native TLS 1.3 Soak

Command:

```bash
python3 bench/soak/run_soak.py --target isurus-c99 --tls --duration 10 --concurrency 16 --fail-on-leak
```

- **Exit code:** `0`
- **Total requests:** **244,757 OK**, **0 errors** (`0.00%` error rate)
- **Security checks:**
  - `cl_te_smuggling_rejected_400`: `true`
  - `tls_cl_te_smuggling_rejected_400`: `true`
  - `ffi_tls_client_probe`: `60` ok, `0` errors, `816.27` RPS, p50 `1.137 ms`, p95 `1.343 ms`, p99 `1.882 ms`

| Phase | OK | Err | RPS | p50 (ms) | p95 (ms) | p99 (ms) | RSS Start→End (KiB) | FD Start→End | RSS Leak | FD Leak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| `http1_chunked_get` | 50,044 | 0 | 5,002.4 | 2.92 | 6.42 | 8.62 | 144→380 | 4→4 | `false` | `false` |
| `http1_chunked_post_echo` | 49,575 | 0 | 4,955.7 | 2.96 | 6.98 | 9.62 | 380→392 | 4→4 | `false` | `false` |
| `http2_h2c_framing` | 127,671 | 0 | 12,761.8 | 0.98 | 2.95 | 5.21 | 392→880 | 4→4 | `false` | `false` |
| `tls_http1_chunked_get` | 8,375 | 0 | 835.7 | 17.50 | 33.70 | 42.26 | 1,116→3,060 | 4→4 | `false` | `false` |
| `tls_h2_framing` | 9,092 | 0 | 907.1 | 15.87 | 26.55 | 33.09 | 3,060→3,772 | 4→4 | `false` | `false` |

## 3. Dogfooding Lockfile Fix

- Re-locked `examples/prod_mcp_gateway/isurus.lock` (4 stale dependency checksums: `health_probe`, `jwt_policy`, `rate_limit`, `structured_log` failed `E249_PKG_CHECKSUM_MISMATCH`).
- Verified `isurus check src/main.isr` now passes cleanly (`ok: src/main.isr`).
