# Cross-Language Benchmark: Isurus 3.2.0 vs C99 vs Rust (O2)

- **Date (UTC):** 2026-12-26T13:44:24Z
- **Host:** Linux-6.12.105+-x86_64-with-glibc2.36 | CPU: Intel(R) Xeon(R) Platinum 8481C (2 logical cores)
- **Config:** opt=`O2`, 1 warmup + 5 timed runs per workload
- **Isurus:** `isurus 3.2.0 (70a3173 2026-12-26)` (`/tmp/isurus_w17/target/release/isurus build --no-manifest --no-cache`)
- **C99:** `cc (Debian 12.2.0-14+deb12u1) 12.2.0` (`cc -std=c99 -O2 -Wall -Wextra`)
- **Rust:** `rustc 1.100.1 (20ddd0171 2026-11-25)` (`rustc -C opt-level=2`)
- **All Outputs Verified Identical:** PASS

## Runtime Comparison (Median Wall-Clock, ms)

| Workload | Output | Match | Isurus 3.2.0 (ms) | C99 `-O2` (ms) | Rust `-O2` (ms) | Isurus / C99 | Isurus / Rust |
| --- | --- | :---: | ---: | ---: | ---: | ---: | ---: |
| `hello` | `hello battle bench` | PASS | 0.710 | 0.685 | 0.698 | 1.04x | 1.02x |
| `collatz` | `22938602` | PASS | 38.120 | 37.542 | 30.383 | 1.02x | 1.25x |
| `dot2d` | `8448044314` | PASS | 9.385 | 7.915 | 6.818 | 1.19x | 1.38x |
| `str_concat` | `60000` | PASS | 0.665 | 0.663 | 0.702 | 1.00x | 0.95x |
| `str_len` | `1536000000` | PASS | 1.243 | 10.245 | 1.804 | 0.12x | 0.69x |

## Peak Memory (RSS), Compile Time & Binary Size

| Workload | Isurus RSS | C99 RSS | Rust RSS | Isurus compile (ms) | C99 compile (ms) | Rust compile (ms) | Isurus size | C99 size | Rust size |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `hello` | 8576.0 KiB | 8576.0 KiB | 8576.0 KiB | 62.055 | 33.219 | 66.029 | 17.1 KiB | 15.6 KiB | 4387.1 KiB |
| `collatz` | 8576.0 KiB | 8684.0 KiB | 8684.0 KiB | 99.631 | 39.787 | 72.364 | 17.5 KiB | 15.6 KiB | 4387.7 KiB |
| `dot2d` | 8684.0 KiB | 8684.0 KiB | 8684.0 KiB | 99.241 | 41.665 | 69.570 | 17.5 KiB | 15.6 KiB | 4387.8 KiB |
| `str_concat` | 8684.0 KiB | 8684.0 KiB | 8684.0 KiB | 109.336 | 39.431 | 78.177 | 21.6 KiB | 15.7 KiB | 4388.0 KiB |
| `str_len` | 8684.0 KiB | 8684.0 KiB | 8684.0 KiB | 114.612 | 41.947 | 96.945 | 21.7 KiB | 15.8 KiB | 4389.4 KiB |

## Spread (Min / Median / Max / Stdev, ms)

| Workload | Language | Min | Median | Mean | Max | Stdev |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `hello` | `isurus` | 0.670 | 0.710 | 0.713 | 0.774 | 0.039 |
| `hello` | `c99` | 0.678 | 0.685 | 0.688 | 0.697 | 0.008 |
| `hello` | `rust` | 0.686 | 0.698 | 0.827 | 1.254 | 0.243 |
| `collatz` | `isurus` | 36.366 | 38.120 | 37.968 | 39.320 | 1.064 |
| `collatz` | `c99` | 35.948 | 37.542 | 37.712 | 39.645 | 1.330 |
| `collatz` | `rust` | 29.905 | 30.383 | 30.422 | 30.991 | 0.477 |
| `dot2d` | `isurus` | 9.060 | 9.385 | 9.377 | 9.696 | 0.299 |
| `dot2d` | `c99` | 7.382 | 7.915 | 7.720 | 7.953 | 0.287 |
| `dot2d` | `rust` | 6.226 | 6.818 | 6.959 | 8.083 | 0.680 |
| `str_concat` | `isurus` | 0.659 | 0.665 | 0.668 | 0.680 | 0.009 |
| `str_concat` | `c99` | 0.650 | 0.663 | 0.665 | 0.681 | 0.011 |
| `str_concat` | `rust` | 0.682 | 0.702 | 0.910 | 1.247 | 0.303 |
| `str_len` | `isurus` | 1.239 | 1.243 | 1.259 | 1.324 | 0.036 |
| `str_len` | `c99` | 9.695 | 10.245 | 10.524 | 11.791 | 0.805 |
| `str_len` | `rust` | 1.766 | 1.804 | 1.799 | 1.817 | 0.020 |

## Notes

- Workload sources are loaded from `/tmp/isurus_w17/bench/workloads` (`<name>.isr`, `<name>.c`, `<name>.rs`).
- `str_len` constructs two heap strings (4096 bytes and 2048 bytes via repeated doubling) and sums `str_len`/`strlen`/`.len()` over 500,000 alternating iterations.
- Timings are end-to-end process wall-clock times (`perf_counter_ns`), which include process startup for tiny workloads (`hello`).
- Peak RSS is collected per child process via `os.wait4` (`ru_maxrss`, reported in KiB).
- Isurus compiles use `--no-manifest --no-cache` so compile times reflect clean builds; `--opt O3` passes `--release` (`-O3 -DNDEBUG`) to Isurus, `-O3 -DNDEBUG` to C99, and `-C opt-level=3` to Rust.
