# Cross-Compilation Guide

Isurus targets strict ISO C99 with zero `-lm` dependency, making cross-compilation across Linux, macOS, Windows, and ARM64 straightforward via a single toolchain driver (such as `zig cc`).

> **Note:** Check your installed CLI with `isurus targets` for the exact target triples supported by your build of Isurus.

## Quick Start

```sh
# 1. Inspect available cross-compilation targets
isurus targets

# 2. Install the Zig C/C++ cross-compiler toolchain (one-time)
isurus toolchain install zig

# 3. Cross-compile a single target
isurus build --target linux-arm64

# 4. Build multiple targets in a single matrix command
isurus build --targets linux-x86_64-musl,linux-arm64-musl,macos-arm64,windows-x86_64-mingw
```

## Target Matrix

| Target | OS / Arch | Libc / ABI | Data Model | Default `char` | Typical Use |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `linux-x86_64-glibc` | Linux x86_64 | glibc | LP64 | signed | Standard Debian/Ubuntu/RHEL hosts |
| `linux-x86_64-musl` | Linux x86_64 | musl | LP64 | signed | Fully static Linux containers (`scratch`/`alpine`) |
| `linux-arm64-glibc` | Linux ARM64 | glibc | LP64 | unsigned | Graviton / Ampere / Raspberry Pi OS (64-bit) |
| `linux-arm64-musl` | Linux ARM64 | musl | LP64 | unsigned | Static ARM64 containers and edge devices |
| `macos-x86_64` | macOS Intel | libSystem | LP64 | signed | Legacy Intel Macs |
| `macos-arm64` | macOS Apple Silicon | libSystem | LP64 | signed | M1/M2/M3/M4 Macs |
| `windows-x86_64-mingw` | Windows x86_64 | MinGW / UCRT | LLP64 | signed | Cross-compiling `.exe` from Linux/macOS |
| `windows-x86_64-msvc` | Windows x86_64 | MSVC / UCRT | LLP64 | signed | Native Windows builds (`cl.exe`) |
| `wasm32-wasi` | WebAssembly | WASI | ILP32 | signed | Sandboxed/edge Wasm runtimes |

## Static `musl` Builds

For portable, dependency-free Linux binaries that run on any kernel without matching host glibc versions:

```sh
isurus build --target linux-x86_64-musl
isurus build --target linux-arm64-musl
```

Because `musl` intentionally does not define a `__MUSL__` preprocessor macro, `isurus_cross_compat.h` detects Linux without `__GLIBC__`, `__ANDROID__`, `__BIONIC__`, or `__UCLIBC__` as `ISURUS_LIBC_MUSL=1`. Override explicitly with `-DISURUS_LIBC_MUSL=1` or `-DISURUS_LIBC_GLIBC=1` if using a custom libc.

## Platform Caveats

- **ARM64 (`-funsigned-char` & alignment):** Plain `char` is unsigned on Linux ARM64 (`aarch64`) and signed on x86_64. Always use `isurus_cross_signed_char_safe_*` helpers for ASCII checks and byte conversions, and use `isurus_cross_le16/le32/le64/be32/be64` instead of casting unaligned `unsigned char *` buffers to `uint32_t *` / `uint64_t *`.
- **Windows (LLP64 & `printf` format specifiers):** On Windows x64, `long` is **32-bit** while `size_t` and `int64_t` are **64-bit**. Never print `size_t` with `%lu` or `int64_t` with bare `%lld` on legacy MSVCRT/MinGW without `__USE_MINGW_ANSI_STDIO=1`. Use `ISURUS_PRId64`, `ISURUS_PRIu64`, and `ISURUS_PRIsz` from `runtime/isurus_cross_compat.h`.
- **macOS (timing & code signing):** `clock_gettime(CLOCK_MONOTONIC, ...)` is available on macOS 10.12+; `isurus_cross_monotonic_ns()` falls back to `mach_absolute_time()` with overflow-safe scaling when needed. Ad-hoc or Developer ID signing may be required when running cross-built `macos-arm64` binaries.
- **Compiler flag discipline:** Every runtime header and portability test is expected to compile cleanly with:
  ```sh
  cc -std=c99 -O2 -Wall -Wextra -Werror -pthread
  ```
  Test both `-fsigned-char` (x86_64 default) and `-funsigned-char` (ARM64 default) locally before shipping.

## Using `runtime/isurus_cross_compat.h`

Include `"isurus_cross_compat.h"` before platform-dependent code to get:

- **Detection macros:** `ISURUS_OS_LINUX`, `ISURUS_OS_MACOS`, `ISURUS_OS_WINDOWS`, `ISURUS_OS_WASM`, `ISURUS_OS_POSIX`, `ISURUS_ARCH_X86_64`, `ISURUS_ARCH_ARM64`, `ISURUS_LIBC_GLIBC`, `ISURUS_LIBC_MUSL`, `ISURUS_LIBC_MINGW`, `ISURUS_LIBC_MSVC`, `ISURUS_ENDIAN_LITTLE`, `ISURUS_ENDIAN_BIG`, `ISURUS_CHAR_IS_UNSIGNED`, `ISURUS_LP64`, `ISURUS_LLP64`, and `ISURUS_TARGET_SUMMARY`.
- **Compile-time invariants:** `ISURUS_STATIC_ASSERT` verifying `CHAR_BIT == 8`, exact widths for `int8_t`..`uint64_t`, `uintptr_t` pointer coverage, and two's-complement representation.
- **OS primitives (`static inline`):**
  - `isurus_cross_monotonic_ns(void)` — POSIX `CLOCK_MONOTONIC`, macOS `mach_absolute_time` fallback, Windows `QueryPerformanceCounter` (overflow-safe `sec`/`rem` math) with `GetTickCount64` fallback.
  - `isurus_cross_sleep_ms(uint32_t ms)` — POSIX `nanosleep` with `EINTR` retry loop vs Win32 `Sleep`.
  - `isurus_cross_cpu_count(void)` — POSIX `sysconf(_SC_NPROCESSORS_ONLN)` vs Win32 `GetSystemInfo`.
  - `isurus_cross_path_sep(void)` / `isurus_cross_is_path_sep(char c)`.
- **Unaligned-safe byte-order codecs:** `isurus_cross_le16/le32/le64/be32/be64` (plus `_read`/`_write` variants and `be16`).
- **Signed-char-safe & 64-bit format helpers:** `isurus_cross_signed_char_safe_*`, `ISURUS_PRId64`, `ISURUS_PRIu64`, `ISURUS_PRIsz`, `isurus_cross_fmt_i64`, `isurus_cross_fmt_u64`.
