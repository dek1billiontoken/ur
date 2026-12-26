# C FFI Interop Benchmark (Isurus `extern "C"` vs Native C99)

Measured on Linux x86_64 with `gcc 12.2.0 -std=c99 -O2 -Wall -Wextra -Werror` and `isurus build --release` (3 rounds each, median reported). Cross-TU helpers (`bench/ffi_bench_helper.c`) are compiled as a separate translation unit so the compiler cannot inline across the C ABI boundary.

## Results (Median of 3 Runs)

| Workload | Iterations | Native C99 (`-O2`) | Isurus `extern "C"` (`--release`) | Ratio | Verified Sink |
| --- | ---: | ---: | ---: | ---: | --- |
| `zlib` `crc32()` (64 B buffer) | 10,000,000 | 1636.40 ms (163.64 ns/call) | 1510.45 ms (151.04 ns/call) | 0.92x | `3762805923` (`0xe047dca3`) |
| `#[repr(C)] Vec2` by-value `vec2_dot()` | 10,000,000 | 26.09 ms (2.61 ns/call) | 24.50 ms (2.45 ns/call) | 0.94x | `1273719280.000` |
| `c_str` length/marshal (`cstr_from_str`) | 1,000,000 | 3.36 ms (3.36 ns/call) | 3.27 ms (3.27 ns/call) | 0.97x | `52000000` |

## Raw Runs (Isurus `--release`)
- Run 1: `zlib_crc32_10M` = 1510.45 ms, `vec2_dot_10M` = 24.81 ms, `cstr_len_1M` = 3.14 ms
- Run 2: `zlib_crc32_10M` = 1518.06 ms, `vec2_dot_10M` = 24.50 ms, `cstr_len_1M` = 3.27 ms
- Run 3: `zlib_crc32_10M` = 1493.07 ms, `vec2_dot_10M` = 23.85 ms, `cstr_len_1M` = 3.74 ms

## Reproducing

```bash
# Native C99 baseline
gcc -std=c99 -O2 -Wall -Wextra -Werror bench/ffi_interop_bench.c bench/ffi_bench_helper.c -lz -o /tmp/ffi_bench_c
/tmp/ffi_bench_c

# Isurus extern "C" (--release)
isurus build bench/ffi_interop_bench.isr --release --c-source bench/ffi_bench_helper.c --include-dir bench -o /tmp/ffi_bench_isr
/tmp/ffi_bench_isr
```
