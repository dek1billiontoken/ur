#ifndef ISURUS_CROSS_COMPAT_H
#define ISURUS_CROSS_COMPAT_H

/*
 * Isurus Wave 16 — Cross-Compilation Portability Header (runtime/isurus_cross_compat.h)
 *
 * Strict ISO C99, zero -lm dependency, header-only static inline helpers.
 * Targets: Linux (glibc / musl), macOS (x86_64 / arm64), Windows (MinGW / MSVC),
 *          and WebAssembly (wasm32/wasi).
 *
 * Include this header before platform-specific runtime headers when you need
 * unified OS/arch/libc/endianness macros, overflow-safe monotonic timing,
 * unaligned-safe byte-order codecs, portable int64_t format specifiers, or
 * signed-char/unsigned-char invariant ASCII helpers.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/* ============================================================================
 * 1. Compiler-portable static inline & static assertion macros
 * ============================================================================ */

#if defined(_MSC_VER) && !defined(__clang__)
#define ISURUS_CROSS_INLINE static __inline
#else
#define ISURUS_CROSS_INLINE static inline
#endif

#if defined(__clang__)
#define ISURUS_CC_CLANG 1
#else
#define ISURUS_CC_CLANG 0
#endif

#if defined(__GNUC__) && !defined(__clang__)
#define ISURUS_CC_GCC 1
#else
#define ISURUS_CC_GCC 0
#endif

#if defined(_MSC_VER)
#define ISURUS_CC_MSVC 1
#else
#define ISURUS_CC_MSVC 0
#endif

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define ISURUS_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#elif defined(__cplusplus) && __cplusplus >= 201103L
#define ISURUS_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define ISURUS_CROSS_PASTE_IMPL_(a, b) a##b
#define ISURUS_CROSS_PASTE_(a, b) ISURUS_CROSS_PASTE_IMPL_(a, b)
#define ISURUS_STATIC_ASSERT(cond, msg) \
    typedef char ISURUS_CROSS_PASTE_(isurus_static_assert_line_, __LINE__)[(cond) ? 1 : -1]
#endif

/* Suppress -Wunused-function for header-only static inline helpers on GCC/Clang */
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

/* ============================================================================
 * 2. OS, Architecture, Libc, Data-Model, Char-Signedness & Endianness Detection
 * ============================================================================ */

/* --- OS --- */
#if defined(_WIN32) || defined(_WIN64) || defined(__WIN32__) || defined(__MINGW32__) || defined(__MINGW64__)
#define ISURUS_OS_WINDOWS 1
#else
#define ISURUS_OS_WINDOWS 0
#endif

#if defined(__linux__) && !defined(__ANDROID__)
#define ISURUS_OS_LINUX 1
#else
#define ISURUS_OS_LINUX 0
#endif

#if defined(__APPLE__) && defined(__MACH__)
#define ISURUS_OS_MACOS 1
#else
#define ISURUS_OS_MACOS 0
#endif

#if defined(__wasm__) || defined(__wasm32__) || defined(__wasm64__) || defined(__EMSCRIPTEN__) || defined(__wasi__)
#define ISURUS_OS_WASM 1
#else
#define ISURUS_OS_WASM 0
#endif

#if !ISURUS_OS_WINDOWS && !ISURUS_OS_WASM && (defined(__unix__) || defined(__unix) || ISURUS_OS_LINUX || ISURUS_OS_MACOS || defined(__ANDROID__))
#define ISURUS_OS_POSIX 1
#else
#define ISURUS_OS_POSIX 0
#endif

/* --- Architecture --- */
#if defined(__x86_64__) || defined(_M_X64) || defined(__amd64__)
#define ISURUS_ARCH_X86_64 1
#else
#define ISURUS_ARCH_X86_64 0
#endif

#if defined(__aarch64__) || defined(_M_ARM64) || defined(__arm64__)
#define ISURUS_ARCH_ARM64 1
#else
#define ISURUS_ARCH_ARM64 0
#endif

#if defined(__i386__) || defined(_M_IX86)
#define ISURUS_ARCH_X86_32 1
#else
#define ISURUS_ARCH_X86_32 0
#endif

#if defined(__arm__) || defined(_M_ARM)
#define ISURUS_ARCH_ARM32 1
#else
#define ISURUS_ARCH_ARM32 0
#endif

#if defined(__wasm32__)
#define ISURUS_ARCH_WASM32 1
#else
#define ISURUS_ARCH_WASM32 0
#endif

/* --- Libc --- */
#ifndef ISURUS_LIBC_GLIBC
#if defined(__GLIBC__) || defined(__GNU_LIBRARY__)
#define ISURUS_LIBC_GLIBC 1
#else
#define ISURUS_LIBC_GLIBC 0
#endif
#endif

#ifndef ISURUS_LIBC_MUSL
/* Note: musl intentionally omits a __MUSL__ macro.
 * Treat Linux without glibc/bionic/uclibc as musl unless explicitly overridden. */
#if ISURUS_OS_LINUX && !ISURUS_LIBC_GLIBC && !defined(__ANDROID__) && !defined(__BIONIC__) && !defined(__UCLIBC__)
#define ISURUS_LIBC_MUSL 1
#else
#define ISURUS_LIBC_MUSL 0
#endif
#endif

#if defined(__MINGW32__) || defined(__MINGW64__)
#define ISURUS_LIBC_MINGW 1
#else
#define ISURUS_LIBC_MINGW 0
#endif

#if defined(_MSC_VER) && !ISURUS_LIBC_MINGW
#define ISURUS_LIBC_MSVC 1
#else
#define ISURUS_LIBC_MSVC 0
#endif

/* --- Endianness --- */
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define ISURUS_ENDIAN_LITTLE 1
#define ISURUS_ENDIAN_BIG    0
#elif defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define ISURUS_ENDIAN_LITTLE 0
#define ISURUS_ENDIAN_BIG    1
#elif defined(_WIN32) || ISURUS_ARCH_X86_64 || ISURUS_ARCH_X86_32 || ISURUS_ARCH_ARM64 || ISURUS_OS_WASM
#define ISURUS_ENDIAN_LITTLE 1
#define ISURUS_ENDIAN_BIG    0
#else
#define ISURUS_ENDIAN_LITTLE 0
#define ISURUS_ENDIAN_BIG    0
#endif

/* --- Data Model & char signedness --- */
#if CHAR_MIN == 0
#define ISURUS_CHAR_IS_UNSIGNED 1
#else
#define ISURUS_CHAR_IS_UNSIGNED 0
#endif

#if ISURUS_OS_WINDOWS && (ISURUS_ARCH_X86_64 || ISURUS_ARCH_ARM64)
#define ISURUS_LLP64 1
#define ISURUS_LP64  0
#elif !ISURUS_OS_WINDOWS && (ISURUS_ARCH_X86_64 || ISURUS_ARCH_ARM64)
#define ISURUS_LLP64 0
#define ISURUS_LP64  1
#else
#define ISURUS_LLP64 0
#define ISURUS_LP64  0
#endif

/* --- Target summary string --- */
#if ISURUS_OS_LINUX && ISURUS_ARCH_X86_64 && ISURUS_LIBC_MUSL
#define ISURUS_TARGET_SUMMARY "linux-x86_64-musl"
#elif ISURUS_OS_LINUX && ISURUS_ARCH_X86_64 && ISURUS_LIBC_GLIBC
#define ISURUS_TARGET_SUMMARY "linux-x86_64-glibc"
#elif ISURUS_OS_LINUX && ISURUS_ARCH_ARM64 && ISURUS_LIBC_MUSL
#define ISURUS_TARGET_SUMMARY "linux-arm64-musl"
#elif ISURUS_OS_LINUX && ISURUS_ARCH_ARM64 && ISURUS_LIBC_GLIBC
#define ISURUS_TARGET_SUMMARY "linux-arm64-glibc"
#elif ISURUS_OS_LINUX && ISURUS_ARCH_X86_64
#define ISURUS_TARGET_SUMMARY "linux-x86_64"
#elif ISURUS_OS_LINUX && ISURUS_ARCH_ARM64
#define ISURUS_TARGET_SUMMARY "linux-arm64"
#elif ISURUS_OS_MACOS && ISURUS_ARCH_ARM64
#define ISURUS_TARGET_SUMMARY "macos-arm64"
#elif ISURUS_OS_MACOS && ISURUS_ARCH_X86_64
#define ISURUS_TARGET_SUMMARY "macos-x86_64"
#elif ISURUS_OS_WINDOWS && ISURUS_ARCH_X86_64 && ISURUS_LIBC_MINGW
#define ISURUS_TARGET_SUMMARY "windows-x86_64-mingw"
#elif ISURUS_OS_WINDOWS && ISURUS_ARCH_X86_64 && ISURUS_LIBC_MSVC
#define ISURUS_TARGET_SUMMARY "windows-x86_64-msvc"
#elif ISURUS_OS_WINDOWS && ISURUS_ARCH_ARM64
#define ISURUS_TARGET_SUMMARY "windows-arm64"
#elif ISURUS_OS_WINDOWS
#define ISURUS_TARGET_SUMMARY "windows-x86"
#elif ISURUS_OS_WASM
#define ISURUS_TARGET_SUMMARY "wasm32-wasi"
#else
#define ISURUS_TARGET_SUMMARY "unknown-c99"
#endif

/* ============================================================================
 * 3. Compile-time Integer Width & Two's-Complement Invariants
 * ============================================================================ */

ISURUS_STATIC_ASSERT(CHAR_BIT == 8, "Isurus requires 8-bit bytes (CHAR_BIT == 8)");
ISURUS_STATIC_ASSERT(sizeof(int8_t) == 1 && sizeof(uint8_t) == 1, "int8_t/uint8_t must be 1 byte");
ISURUS_STATIC_ASSERT(sizeof(int16_t) == 2 && sizeof(uint16_t) == 2, "int16_t/uint16_t must be 2 bytes");
ISURUS_STATIC_ASSERT(sizeof(int32_t) == 4 && sizeof(uint32_t) == 4, "int32_t/uint32_t must be 4 bytes");
ISURUS_STATIC_ASSERT(sizeof(int64_t) == 8 && sizeof(uint64_t) == 8, "int64_t/uint64_t must be 8 bytes");
ISURUS_STATIC_ASSERT(sizeof(uintptr_t) >= sizeof(void *), "uintptr_t must hold any object pointer");
ISURUS_STATIC_ASSERT(INT32_MIN == (-INT32_MAX - 1), "int32_t must be two's complement");
ISURUS_STATIC_ASSERT(INT64_MIN == (-INT64_MAX - 1), "int64_t must be two's complement");
ISURUS_STATIC_ASSERT(((uint64_t)INT64_MAX + UINT64_C(1)) == (UINT64_C(1) << 63),
                     "int64_t range must be [-2^63, 2^63-1]");
ISURUS_STATIC_ASSERT((~(uint64_t)0) == UINT64_MAX, "uint64_t must be exact 64-bit unsigned");

/* ============================================================================
 * 4. Portable 64-bit & size_t Printf Format Macros (MinGW/MSVC safe)
 * ============================================================================ */

#if (ISURUS_LIBC_MINGW && (!defined(__USE_MINGW_ANSI_STDIO) || __USE_MINGW_ANSI_STDIO == 0)) || \
    (ISURUS_LIBC_MSVC && _MSC_VER < 1900)
#define ISURUS_PRId64 "I64d"
#define ISURUS_PRIu64 "I64u"
#define ISURUS_PRIx64 "I64x"
#define ISURUS_PRIX64 "I64X"
#else
#define ISURUS_PRId64 PRId64
#define ISURUS_PRIu64 PRIu64
#define ISURUS_PRIx64 PRIx64
#define ISURUS_PRIX64 PRIX64
#endif

#if ISURUS_LIBC_MSVC && _MSC_VER < 1900
#define ISURUS_PRIsz "Iu"
#else
#define ISURUS_PRIsz "zu"
#endif

ISURUS_CROSS_INLINE int isurus_cross_fmt_i64(char *buf, size_t cap, int64_t val) {
    if (!buf || cap == 0) return -1;
    return snprintf(buf, cap, "%" ISURUS_PRId64, val);
}

ISURUS_CROSS_INLINE int isurus_cross_fmt_u64(char *buf, size_t cap, uint64_t val) {
    if (!buf || cap == 0) return -1;
    return snprintf(buf, cap, "%" ISURUS_PRIu64, val);
}

/* ============================================================================
 * 5. Platform Headers for OS Primitives
 * ============================================================================ */

#if ISURUS_OS_WINDOWS
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#elif ISURUS_OS_POSIX
#include <errno.h>
#include <unistd.h>
#if ISURUS_OS_MACOS
#include <mach/mach_time.h>
#endif
#endif

/* ============================================================================
 * 6. Portable OS Primitives
 * ============================================================================ */

ISURUS_CROSS_INLINE int isurus_cross_is_little_endian(void) {
    const uint16_t v = UINT16_C(0x0102);
    unsigned char b[2];
    memcpy(b, &v, sizeof(b));
    return (b[0] == 0x02U) ? 1 : 0;
}

ISURUS_CROSS_INLINE int64_t isurus_cross_monotonic_ns(void) {
#if ISURUS_OS_WINDOWS
    LARGE_INTEGER freq, qpc;
    if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0 && QueryPerformanceCounter(&qpc)) {
        int64_t sec = (int64_t)(qpc.QuadPart / freq.QuadPart);
        int64_t rem = (int64_t)(qpc.QuadPart % freq.QuadPart);
        return sec * INT64_C(1000000000) + (rem * INT64_C(1000000000)) / (int64_t)freq.QuadPart;
    }
    return (int64_t)GetTickCount64() * INT64_C(1000000);
#elif ISURUS_OS_POSIX
#if defined(CLOCK_MONOTONIC)
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * INT64_C(1000000000) + (int64_t)ts.tv_nsec;
    }
#endif
#if ISURUS_OS_MACOS
    mach_timebase_info_data_t info;
    if (mach_timebase_info(&info) == KERN_SUCCESS && info.denom != 0) {
        uint64_t ticks = mach_absolute_time();
        uint64_t q = ticks / info.denom;
        uint64_t r = ticks % info.denom;
        return (int64_t)(q * info.numer + (r * info.numer) / info.denom);
    }
#endif
    return 0;
#else
    return 0;
#endif
}

ISURUS_CROSS_INLINE void isurus_cross_sleep_ms(uint32_t ms) {
#if ISURUS_OS_WINDOWS
    Sleep((DWORD)ms);
#elif ISURUS_OS_POSIX
    struct timespec req;
    struct timespec rem;
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    while (nanosleep(&req, &rem) == -1 && errno == EINTR) {
        req = rem;
    }
#else
    (void)ms;
#endif
}

ISURUS_CROSS_INLINE int isurus_cross_cpu_count(void) {
#if ISURUS_OS_WINDOWS
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return (si.dwNumberOfProcessors > 0) ? (int)si.dwNumberOfProcessors : 1;
#elif ISURUS_OS_POSIX && defined(_SC_NPROCESSORS_ONLN)
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return (n > 0) ? (int)n : 1;
#else
    return 1;
#endif
}

ISURUS_CROSS_INLINE char isurus_cross_path_sep(void) {
#if ISURUS_OS_WINDOWS
    return '\\';
#else
    return '/';
#endif
}

ISURUS_CROSS_INLINE int isurus_cross_is_path_sep(char c) {
#if ISURUS_OS_WINDOWS
    return (c == '/' || c == '\\') ? 1 : 0;
#else
    return (c == '/') ? 1 : 0;
#endif
}

/* ============================================================================
 * 7. Unaligned-Safe Portable Byte-Order Codecs (ARM64 & wire-protocol safe)
 * ============================================================================ */

ISURUS_CROSS_INLINE uint16_t isurus_cross_le16_read(const void *p) {
    const unsigned char *b = (const unsigned char *)p;
    return (uint16_t)((uint16_t)b[0] | ((uint16_t)b[1] << 8));
}

ISURUS_CROSS_INLINE void isurus_cross_le16_write(void *p, uint16_t v) {
    unsigned char *b = (unsigned char *)p;
    b[0] = (unsigned char)(v & 0xFFU);
    b[1] = (unsigned char)((v >> 8) & 0xFFU);
}

ISURUS_CROSS_INLINE uint32_t isurus_cross_le32_read(const void *p) {
    const unsigned char *b = (const unsigned char *)p;
    return ((uint32_t)b[0]) |
           ((uint32_t)b[1] << 8) |
           ((uint32_t)b[2] << 16) |
           ((uint32_t)b[3] << 24);
}

ISURUS_CROSS_INLINE void isurus_cross_le32_write(void *p, uint32_t v) {
    unsigned char *b = (unsigned char *)p;
    b[0] = (unsigned char)(v & 0xFFU);
    b[1] = (unsigned char)((v >> 8) & 0xFFU);
    b[2] = (unsigned char)((v >> 16) & 0xFFU);
    b[3] = (unsigned char)((v >> 24) & 0xFFU);
}

ISURUS_CROSS_INLINE uint64_t isurus_cross_le64_read(const void *p) {
    const unsigned char *b = (const unsigned char *)p;
    return ((uint64_t)b[0]) |
           ((uint64_t)b[1] << 8) |
           ((uint64_t)b[2] << 16) |
           ((uint64_t)b[3] << 24) |
           ((uint64_t)b[4] << 32) |
           ((uint64_t)b[5] << 40) |
           ((uint64_t)b[6] << 48) |
           ((uint64_t)b[7] << 56);
}

ISURUS_CROSS_INLINE void isurus_cross_le64_write(void *p, uint64_t v) {
    unsigned char *b = (unsigned char *)p;
    b[0] = (unsigned char)(v & 0xFFU);
    b[1] = (unsigned char)((v >> 8) & 0xFFU);
    b[2] = (unsigned char)((v >> 16) & 0xFFU);
    b[3] = (unsigned char)((v >> 24) & 0xFFU);
    b[4] = (unsigned char)((v >> 32) & 0xFFU);
    b[5] = (unsigned char)((v >> 40) & 0xFFU);
    b[6] = (unsigned char)((v >> 48) & 0xFFU);
    b[7] = (unsigned char)((v >> 56) & 0xFFU);
}

ISURUS_CROSS_INLINE uint16_t isurus_cross_be16_read(const void *p) {
    const unsigned char *b = (const unsigned char *)p;
    return (uint16_t)(((uint16_t)b[0] << 8) | (uint16_t)b[1]);
}

ISURUS_CROSS_INLINE void isurus_cross_be16_write(void *p, uint16_t v) {
    unsigned char *b = (unsigned char *)p;
    b[0] = (unsigned char)((v >> 8) & 0xFFU);
    b[1] = (unsigned char)(v & 0xFFU);
}

ISURUS_CROSS_INLINE uint32_t isurus_cross_be32_read(const void *p) {
    const unsigned char *b = (const unsigned char *)p;
    return ((uint32_t)b[0] << 24) |
           ((uint32_t)b[1] << 16) |
           ((uint32_t)b[2] << 8) |
           ((uint32_t)b[3]);
}

ISURUS_CROSS_INLINE void isurus_cross_be32_write(void *p, uint32_t v) {
    unsigned char *b = (unsigned char *)p;
    b[0] = (unsigned char)((v >> 24) & 0xFFU);
    b[1] = (unsigned char)((v >> 16) & 0xFFU);
    b[2] = (unsigned char)((v >> 8) & 0xFFU);
    b[3] = (unsigned char)(v & 0xFFU);
}

ISURUS_CROSS_INLINE uint64_t isurus_cross_be64_read(const void *p) {
    const unsigned char *b = (const unsigned char *)p;
    return ((uint64_t)b[0] << 56) |
           ((uint64_t)b[1] << 48) |
           ((uint64_t)b[2] << 40) |
           ((uint64_t)b[3] << 32) |
           ((uint64_t)b[4] << 24) |
           ((uint64_t)b[5] << 16) |
           ((uint64_t)b[6] << 8) |
           ((uint64_t)b[7]);
}

ISURUS_CROSS_INLINE void isurus_cross_be64_write(void *p, uint64_t v) {
    unsigned char *b = (unsigned char *)p;
    b[0] = (unsigned char)((v >> 56) & 0xFFU);
    b[1] = (unsigned char)((v >> 48) & 0xFFU);
    b[2] = (unsigned char)((v >> 40) & 0xFFU);
    b[3] = (unsigned char)((v >> 32) & 0xFFU);
    b[4] = (unsigned char)((v >> 24) & 0xFFU);
    b[5] = (unsigned char)((v >> 16) & 0xFFU);
    b[6] = (unsigned char)((v >> 8) & 0xFFU);
    b[7] = (unsigned char)(v & 0xFFU);
}

/* Short aliases matching common wire-protocol naming */
ISURUS_CROSS_INLINE uint16_t isurus_cross_le16(const void *p) { return isurus_cross_le16_read(p); }
ISURUS_CROSS_INLINE uint32_t isurus_cross_le32(const void *p) { return isurus_cross_le32_read(p); }
ISURUS_CROSS_INLINE uint64_t isurus_cross_le64(const void *p) { return isurus_cross_le64_read(p); }
ISURUS_CROSS_INLINE uint32_t isurus_cross_be32(const void *p) { return isurus_cross_be32_read(p); }
ISURUS_CROSS_INLINE uint64_t isurus_cross_be64(const void *p) { return isurus_cross_be64_read(p); }

/* ============================================================================
 * 8. Signed-Char / Unsigned-Char Invariant ASCII Helpers
 *    (Identical behavior under x86_64 -fsigned-char and ARM64 -funsigned-char)
 * ============================================================================ */

ISURUS_CROSS_INLINE unsigned char isurus_cross_signed_char_safe_u8(char c) {
    return (unsigned char)c;
}

ISURUS_CROSS_INLINE int isurus_cross_signed_char_safe_is_ascii(char c) {
    return ((unsigned char)c <= 0x7FU) ? 1 : 0;
}

ISURUS_CROSS_INLINE int isurus_cross_signed_char_safe_isspace(char c) {
    unsigned char u = (unsigned char)c;
    return (u == ' ' || u == '\t' || u == '\n' || u == '\r' || u == '\v' || u == '\f') ? 1 : 0;
}

ISURUS_CROSS_INLINE int isurus_cross_signed_char_safe_isdigit(char c) {
    unsigned char u = (unsigned char)c;
    return (u >= '0' && u <= '9') ? 1 : 0;
}

ISURUS_CROSS_INLINE int isurus_cross_signed_char_safe_isalpha(char c) {
    unsigned char u = (unsigned char)c;
    return ((u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z')) ? 1 : 0;
}

ISURUS_CROSS_INLINE unsigned char isurus_cross_signed_char_safe_tolower(char c) {
    unsigned char u = (unsigned char)c;
    if (u >= 'A' && u <= 'Z') return (unsigned char)(u + ('a' - 'A'));
    return u;
}

ISURUS_CROSS_INLINE unsigned char isurus_cross_signed_char_safe_toupper(char c) {
    unsigned char u = (unsigned char)c;
    if (u >= 'a' && u <= 'z') return (unsigned char)(u - ('a' - 'A'));
    return u;
}

ISURUS_CROSS_INLINE int isurus_cross_signed_char_safe_ieq_n(const char *a, const char *b, size_t n) {
    size_t i;
    if (!a || !b) return 0;
    for (i = 0; i < n; i++) {
        unsigned char ca = isurus_cross_signed_char_safe_tolower(a[i]);
        unsigned char cb = isurus_cross_signed_char_safe_tolower(b[i]);
        if (ca != cb) return 0;
        if (ca == 0U) return 1;
    }
    return 1;
}

ISURUS_CROSS_INLINE int8_t isurus_cross_signed_char_safe_to_i8(char c) {
    int8_t v;
    memcpy(&v, &c, 1);
    return v;
}

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#endif /* ISURUS_CROSS_COMPAT_H */
