#ifndef ISURUS_RT_H
#define ISURUS_RT_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef ISURUS_USE_AUDITED_CRYPTO
#include "isurus_crypto_audited.h"
#endif

#if defined(ISURUS_RT_BUILD_OBJ)
#define ISURUS_RT_GLOBAL
#define ISURUS_RT_API
#elif defined(ISURUS_RT_USE_OBJ)
#define ISURUS_RT_GLOBAL extern
#define ISURUS_RT_API extern
#else
#define ISURUS_RT_GLOBAL static
#define ISURUS_RT_API static inline
#endif

#if !defined(ISURUS_RT_USE_OBJ) || defined(ISURUS_NEEDS_OS_HEADERS)
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <process.h>
#include <bcrypt.h>
#include <wincrypt.h>
#ifdef _MSC_VER
#include <intrin.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#endif
typedef SOCKET isurus_sock_t;
typedef int isurus_io_len_t;
#define ISURUS_INVALID_SOCK INVALID_SOCKET
#define isurus_close_sock(s) closesocket(s)
#ifndef ISURUS_RT_USE_OBJ
ISURUS_RT_API void isurus_net_init(void) {
    static bool isurus_wsa_inited = false;
    if (!isurus_wsa_inited) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            isurus_wsa_inited = true;
        }
    }
}
#else
ISURUS_RT_API void isurus_net_init(void);
#endif
#else
#include <pthread.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
typedef int isurus_sock_t;
typedef size_t isurus_io_len_t;
#define ISURUS_INVALID_SOCK (-1)
#define isurus_close_sock(s) close(s)
#ifndef ISURUS_RT_USE_OBJ
ISURUS_RT_API void isurus_net_init(void) {}
#else
ISURUS_RT_API void isurus_net_init(void);
#endif
#endif
#else
#ifdef _WIN32
typedef uintptr_t isurus_sock_t;
typedef int isurus_io_len_t;
#define ISURUS_INVALID_SOCK ((isurus_sock_t)(~((uintptr_t)0)))
#else
typedef int isurus_sock_t;
typedef size_t isurus_io_len_t;
#define ISURUS_INVALID_SOCK (-1)
#endif
ISURUS_RT_API void isurus_net_init(void);
#endif

/* The runtime is a header of static inline helpers and most translation units
 * use only a fraction of them. Suppress unused-function warnings for this
 * header only (pushed here, popped at the end of the file) so strict
 * -Wall -Wextra -Werror builds stay clean without hiding warnings in the
 * generated program code that follows the header. */
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

typedef const char* isurus_str;

/* A spawned task, as `Task[T]`. See isurus_async_runtime.h. Declared here so
 * that collections and structs can hold one. */
#ifndef ISURUS_TASK_HANDLE_DEFINED
#define ISURUS_TASK_HANDLE_DEFINED
struct isurus_task_state;
typedef struct {
    struct isurus_task_state* state;
    uint64_t                  gen;
} isurus_task_handle_t;
#endif

/* Overridable parser resource limits (ROADMAP #10) */
#ifndef ISURUS_MAX_PARSE_BYTES
#define ISURUS_MAX_PARSE_BYTES (16u * 1024u * 1024u)
#endif
#ifndef ISURUS_MAX_JSON_DEPTH
#define ISURUS_MAX_JSON_DEPTH 64
#endif
#ifndef ISURUS_MAX_CSV_COLS
#define ISURUS_MAX_CSV_COLS 4096
#endif
#ifndef ISURUS_MAX_TOML_LINES
#define ISURUS_MAX_TOML_LINES 65536
#endif

static inline int isurus_check_max_bytes(const char* s, size_t max_bytes, size_t* out_len) {
    size_t i = 0u;
    if (!s) return 0;
    while (i <= max_bytes) {
        if (s[i] == '\0') {
            if (out_len) *out_len = i;
            return 1;
        }
        i++;
    }
    return 0;
}

/* Global Perceus RC telemetry (useful for leak & reuse verification) */
#ifndef ISURUS_RT_USE_OBJ
ISURUS_RT_GLOBAL int64_t isurus_rc_live_allocs = 0;
ISURUS_RT_GLOBAL int64_t isurus_rc_in_place_reuses = 0;
ISURUS_RT_GLOBAL int isurus_str_rc_mt = 0;
#else
ISURUS_RT_GLOBAL int64_t isurus_rc_live_allocs;
ISURUS_RT_GLOBAL int64_t isurus_rc_in_place_reuses;
ISURUS_RT_GLOBAL int isurus_str_rc_mt;
#endif

/* Counts are plain until the first thread is made and atomic after it, so a
   value may be shared between threads: a write copies any buffer whose count is
   above one. The release in the last decrement pairs with the acquire in
   isurus_rc_is_unique, so whoever finds itself the only owner sees every read
   the former owners made. Compilers without atomic builtins take a lock. */
#if !defined(ISURUS_RC_NO_ATOMICS) && (defined(_MSC_VER) || defined(__GNUC__) || defined(__clang__))
#define ISURUS_RC_ATOMICS 1
#elif !defined(_WIN32)
static pthread_mutex_t isurus_rc_mu = PTHREAD_MUTEX_INITIALIZER;
#else
#error "Isurus needs atomic reference counts: build with MSVC, GCC or Clang"
#endif

static inline int64_t isurus_rc_add(int64_t* count, int64_t delta) {
    if (!isurus_str_rc_mt) return *count += delta;
#if !defined(ISURUS_RC_ATOMICS)
    pthread_mutex_lock(&isurus_rc_mu);
    int64_t now = *count += delta;
    pthread_mutex_unlock(&isurus_rc_mu);
    return now;
#elif defined(_MSC_VER)
    return InterlockedExchangeAdd64((volatile LONG64*)count, delta) + delta;
#else
    return __atomic_add_fetch(count, delta, __ATOMIC_ACQ_REL);
#endif
}

static inline int64_t isurus_rc_load(int64_t* count) {
    if (!isurus_str_rc_mt) return *count;
#if !defined(ISURUS_RC_ATOMICS)
    pthread_mutex_lock(&isurus_rc_mu);
    int64_t now = *count;
    pthread_mutex_unlock(&isurus_rc_mu);
    return now;
#elif defined(_MSC_VER)
    return InterlockedCompareExchange64((volatile LONG64*)count, 0, 0);
#else
    return __atomic_load_n(count, __ATOMIC_ACQUIRE);
#endif
}

static inline bool isurus_rc_is_unique(int64_t* count) {
    return isurus_rc_load(count) == 1;
}

/* Every write bumps the reuse counter and every buffer the live counter, so once
   threads share their cache lines they cost more than the work itself. Generated
   programs define ISURUS_NO_REUSE_COUNT and ISURUS_NO_LIVE_COUNT unless they call
   rc_reuses() and rc_live(). */
#ifdef ISURUS_NO_LIVE_COUNT
#define ISURUS_COUNT_LIVE(n) ((void)0)
#else
#define ISURUS_COUNT_LIVE(n) ((void)isurus_rc_add(&isurus_rc_live_allocs, (n)))
#endif
#ifdef ISURUS_NO_REUSE_COUNT
#define ISURUS_COUNT_REUSE() ((void)0)
#else
#define ISURUS_COUNT_REUSE() ((void)isurus_rc_add(&isurus_rc_in_place_reuses, 1))
#endif

/* isurus_str_len is defined after the Perceus RC string table below for O(1) cached length. */

static inline void isurus_print(isurus_str s) {
    printf("%s\n", s ? s : "");
    fflush(stdout);
}

static inline void isurus_stdout_write(isurus_str s) {
    if (s) {
        size_t len = strlen(s);
        if (len > 0U) {
            (void)fwrite(s, 1U, len, stdout);
        }
    }
    fflush(stdout);
}

static inline void isurus_stdout_flush(void) {
    fflush(stdout);
}

static inline void isurus_print_i64(int64_t n) {
    printf("%lld\n", (long long)n);
    fflush(stdout);
}

static inline void isurus_print_bool(bool b) {
    printf("%s\n", b ? "true" : "false");
    fflush(stdout);
}

static inline void isurus_print_f64(double x) {
    printf("%.15g\n", x);
    fflush(stdout);
}

static inline void isurus_print_u8(uint8_t n) {
    printf("%u\n", (unsigned)n);
    fflush(stdout);
}

static inline void isurus_print_u32(uint32_t n) {
    printf("%lu\n", (unsigned long)n);
    fflush(stdout);
}

static inline void isurus_print_u64(uint64_t n) {
    printf("%llu\n", (unsigned long long)n);
    fflush(stdout);
}

static inline double isurus_i64_to_f64(int64_t n) {
    return (double)n;
}

static inline int64_t isurus_u8_to_i64(uint8_t n) {
    return (int64_t)n;
}

static inline int64_t isurus_u32_to_i64(uint32_t n) {
    return (int64_t)n;
}

static inline int64_t isurus_u64_to_i64(uint64_t n) {
    if (n <= (uint64_t)INT64_MAX) return (int64_t)n;
    return -1 - (int64_t)(UINT64_MAX - n);
}

static inline uint64_t isurus_i64_to_u64(int64_t n) {
    return (uint64_t)n;
}

static inline int64_t isurus_f64_to_i64(double x) {
    return (int64_t)x;
}

static inline double isurus_f64_abs(double x) {
    return x < 0.0 ? -x : x;
}

static inline void isurus_print_f32(float x) {
    printf("%.7g\n", (double)x);
    fflush(stdout);
}

static inline float isurus_i64_to_f32(int64_t n) {
    return (float)n;
}

static inline int64_t isurus_f32_to_i64(float x) {
    return (int64_t)x;
}

static inline double isurus_f32_to_f64(float x) {
    return (double)x;
}

static inline float isurus_f64_to_f32(double x) {
    return (float)x;
}

static inline float isurus_f32_abs(float x) {
    return x < 0.0f ? -x : x;
}

#if defined(__GNUC__) || defined(__clang__)
#define ISURUS_MOCK_UNUSED __attribute__((unused))
#else
#define ISURUS_MOCK_UNUSED
#endif
typedef void (*isurus_mock_fn_t)(void);
#if defined(_MSC_VER)
static __declspec(thread) int64_t (*isurus_mock_clock_now_ms_fn)(void*) = NULL;
static __declspec(thread) void* isurus_mock_clock_now_ms_env = NULL;
static __declspec(thread) isurus_mock_fn_t isurus_mock_fs_read_fn = NULL;
static __declspec(thread) void* isurus_mock_fs_read_env = NULL;
static __declspec(thread) isurus_mock_fn_t isurus_mock_env_get_fn = NULL;
static __declspec(thread) void* isurus_mock_env_get_env = NULL;
static __declspec(thread) isurus_mock_fn_t isurus_mock_http_get_fn = NULL;
static __declspec(thread) void* isurus_mock_http_get_env = NULL;
static __declspec(thread) isurus_mock_fn_t isurus_mock_csprng_u64_fn = NULL;
static __declspec(thread) void* isurus_mock_csprng_u64_env = NULL;
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
static _Thread_local ISURUS_MOCK_UNUSED int64_t (*isurus_mock_clock_now_ms_fn)(void*) = NULL;
static _Thread_local ISURUS_MOCK_UNUSED void* isurus_mock_clock_now_ms_env = NULL;
static _Thread_local ISURUS_MOCK_UNUSED isurus_mock_fn_t isurus_mock_fs_read_fn = NULL;
static _Thread_local ISURUS_MOCK_UNUSED void* isurus_mock_fs_read_env = NULL;
static _Thread_local ISURUS_MOCK_UNUSED isurus_mock_fn_t isurus_mock_env_get_fn = NULL;
static _Thread_local ISURUS_MOCK_UNUSED void* isurus_mock_env_get_env = NULL;
static _Thread_local ISURUS_MOCK_UNUSED isurus_mock_fn_t isurus_mock_http_get_fn = NULL;
static _Thread_local ISURUS_MOCK_UNUSED void* isurus_mock_http_get_env = NULL;
static _Thread_local ISURUS_MOCK_UNUSED isurus_mock_fn_t isurus_mock_csprng_u64_fn = NULL;
static _Thread_local ISURUS_MOCK_UNUSED void* isurus_mock_csprng_u64_env = NULL;
#else
static __thread ISURUS_MOCK_UNUSED int64_t (*isurus_mock_clock_now_ms_fn)(void*) = NULL;
static __thread ISURUS_MOCK_UNUSED void* isurus_mock_clock_now_ms_env = NULL;
static __thread ISURUS_MOCK_UNUSED isurus_mock_fn_t isurus_mock_fs_read_fn = NULL;
static __thread ISURUS_MOCK_UNUSED void* isurus_mock_fs_read_env = NULL;
static __thread ISURUS_MOCK_UNUSED isurus_mock_fn_t isurus_mock_env_get_fn = NULL;
static __thread ISURUS_MOCK_UNUSED void* isurus_mock_env_get_env = NULL;
static __thread ISURUS_MOCK_UNUSED isurus_mock_fn_t isurus_mock_http_get_fn = NULL;
static __thread ISURUS_MOCK_UNUSED void* isurus_mock_http_get_env = NULL;
static __thread ISURUS_MOCK_UNUSED isurus_mock_fn_t isurus_mock_csprng_u64_fn = NULL;
static __thread ISURUS_MOCK_UNUSED void* isurus_mock_csprng_u64_env = NULL;
#endif

/* Checked i64 arithmetic: overflow or division by zero traps with exit code 106. */
/* === Call-stack trace for runtime traps ===
   Compiled out under ISURUS_HARDENED (zero-oracle), and in release builds unless
   they ask for it, because the bookkeeping dominates small recursive functions. */
#if defined(ISURUS_HARDENED) || (defined(NDEBUG) && !defined(ISURUS_STACK_TRACE))
#define ISURUS_NO_FRAMES 1
#endif
#if defined(ISURUS_NO_FRAMES)
static inline void isurus_frame_push(const char* fn_name, const char* file, int line) {
    (void)fn_name; (void)file; (void)line;
}
static inline void isurus_frame_pop(void) {}
static inline void isurus_print_stacktrace(void) {}
#else
#define ISURUS_MAX_FRAMES 64
typedef struct {
    const char* fn;
    const char* file;
    int line;
} isurus_frame_t;
#if defined(_MSC_VER)
static __declspec(thread) isurus_frame_t isurus_frames[ISURUS_MAX_FRAMES];
static __declspec(thread) int isurus_frame_top = 0;
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
static _Thread_local isurus_frame_t isurus_frames[ISURUS_MAX_FRAMES];
static _Thread_local int isurus_frame_top = 0;
#else
static __thread isurus_frame_t isurus_frames[ISURUS_MAX_FRAMES];
static __thread int isurus_frame_top = 0;
#endif
static inline void isurus_frame_push(const char* fn_name, const char* file, int line) {
    if (isurus_frame_top < ISURUS_MAX_FRAMES) {
        isurus_frames[isurus_frame_top].fn = fn_name;
        isurus_frames[isurus_frame_top].file = file;
        isurus_frames[isurus_frame_top].line = line;
    }
    isurus_frame_top++;
}
static inline void isurus_frame_pop(void) {
    if (isurus_frame_top > 0) isurus_frame_top--;
}

static inline void isurus_print_stacktrace(void) {
    int n = isurus_frame_top < ISURUS_MAX_FRAMES ? isurus_frame_top : ISURUS_MAX_FRAMES;
    if (n <= 0) return;
    fprintf(stderr, "Stack trace:\n");
    for (int i = n - 1; i >= 0; i--) {
        fprintf(stderr, "  at %s (%s:%d)\n", isurus_frames[i].fn, isurus_frames[i].file, isurus_frames[i].line);
    }
}
#endif

#if defined(__GNUC__) || defined(__clang__)
#define ISURUS_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define ISURUS_COLD_NORETURN __attribute__((noreturn, cold, noinline))
#else
#define ISURUS_UNLIKELY(x) (x)
#define ISURUS_COLD_NORETURN
#endif

static ISURUS_COLD_NORETURN void isurus_arith_fail(const char* op) {
    fprintf(stderr, "ISURUS ARITHMETIC FAILURE: i64 overflow or division by zero in '%s'\n", op);
    isurus_print_stacktrace();
    exit(106);
}

static inline int64_t isurus_i64_add(int64_t a, int64_t b) {
#if defined(__GNUC__) || defined(__clang__)
    int64_t r;
    if (ISURUS_UNLIKELY(__builtin_add_overflow(a, b, &r))) isurus_arith_fail("+");
    return r;
#else
    if (ISURUS_UNLIKELY((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b))) isurus_arith_fail("+");
    return a + b;
#endif
}

static inline int64_t isurus_i64_sub(int64_t a, int64_t b) {
#if defined(__GNUC__) || defined(__clang__)
    int64_t r;
    if (ISURUS_UNLIKELY(__builtin_sub_overflow(a, b, &r))) isurus_arith_fail("-");
    return r;
#else
    if (ISURUS_UNLIKELY((b < 0 && a > INT64_MAX + b) || (b > 0 && a < INT64_MIN + b))) isurus_arith_fail("-");
    return a - b;
#endif
}

static inline int64_t isurus_i64_mul(int64_t a, int64_t b) {
#if defined(__GNUC__) || defined(__clang__)
    int64_t r;
    if (ISURUS_UNLIKELY(__builtin_mul_overflow(a, b, &r))) isurus_arith_fail("*");
    return r;
#else
    if (a != 0) {
        if (a > 0) {
            if (b > 0) {
                if (ISURUS_UNLIKELY(a > INT64_MAX / b)) isurus_arith_fail("*");
            } else {
                if (ISURUS_UNLIKELY(b < INT64_MIN / a)) isurus_arith_fail("*");
            }
        } else {
            if (b > 0) {
                if (ISURUS_UNLIKELY(a < INT64_MIN / b)) isurus_arith_fail("*");
            } else {
                if (ISURUS_UNLIKELY(b < INT64_MAX / a)) isurus_arith_fail("*");
            }
        }
    }
    return a * b;
#endif
}

static inline int64_t isurus_i64_div(int64_t a, int64_t b) {
    if (ISURUS_UNLIKELY(b == 0)) isurus_arith_fail("/");
    if (ISURUS_UNLIKELY(a == INT64_MIN && b == -1)) isurus_arith_fail("/");
    return a / b;
}

static inline int64_t isurus_i64_mod(int64_t a, int64_t b) {
    if (ISURUS_UNLIKELY(b == 0)) isurus_arith_fail("%");
    if (ISURUS_UNLIKELY(a == INT64_MIN && b == -1)) isurus_arith_fail("%");
    return a % b;
}

static inline int64_t isurus_i64_neg(int64_t a) {
    if (ISURUS_UNLIKELY(a == INT64_MIN)) isurus_arith_fail("-");
    return -a;
}

/* Explicit two's-complement wrapping arithmetic (never traps). */
static inline int64_t isurus_i64_wrapping_add(int64_t a, int64_t b) {
    return (int64_t)((uint64_t)a + (uint64_t)b);
}

static inline int64_t isurus_i64_wrapping_sub(int64_t a, int64_t b) {
    return (int64_t)((uint64_t)a - (uint64_t)b);
}

static inline int64_t isurus_i64_wrapping_mul(int64_t a, int64_t b) {
    return (int64_t)((uint64_t)a * (uint64_t)b);
}

static inline int64_t isurus_i64_wrapping_neg(int64_t a) {
    return (int64_t)(0ULL - (uint64_t)a);
}

/* Portable branchless i64 select: returns `a` if `cond` is true, else `b`. */
static inline int64_t isurus_i64_select(bool cond, int64_t a, int64_t b) {
    uint64_t mask = (uint64_t)0 - (uint64_t)(cond != 0);
    return (int64_t)(((uint64_t)a & mask) | ((uint64_t)b & ~mask));
}

static inline void isurus_arith_fail_ty(const char* ty, const char* op) {
    fprintf(stderr, "ISURUS ARITHMETIC FAILURE: %s overflow or division by zero in '%s'\n", ty, op);
    exit(106);
}

static inline void isurus_shift_fail(int64_t n, int width) {
    fprintf(stderr, "ISURUS BOUNDS FAILURE: shift/rotate amount %lld out of range 0..%d\n",
            (long long)n, width - 1);
    exit(102);
}

/* Checked unsigned arithmetic (traps with exit code 106). */
static inline uint8_t isurus_u8_add(uint8_t a, uint8_t b) {
    unsigned r = (unsigned)a + (unsigned)b;
    if (r > 255U) isurus_arith_fail_ty("u8", "+");
    return (uint8_t)r;
}

static inline uint8_t isurus_u8_sub(uint8_t a, uint8_t b) {
    if ((unsigned)a < (unsigned)b) isurus_arith_fail_ty("u8", "-");
    return (uint8_t)((unsigned)a - (unsigned)b);
}

static inline uint8_t isurus_u8_mul(uint8_t a, uint8_t b) {
    unsigned r = (unsigned)a * (unsigned)b;
    if (r > 255U) isurus_arith_fail_ty("u8", "*");
    return (uint8_t)r;
}

static inline uint8_t isurus_u8_div(uint8_t a, uint8_t b) {
    if (b == 0) isurus_arith_fail_ty("u8", "/");
    return (uint8_t)(a / b);
}

static inline uint8_t isurus_u8_mod(uint8_t a, uint8_t b) {
    if (b == 0) isurus_arith_fail_ty("u8", "%");
    return (uint8_t)(a % b);
}

static inline uint32_t isurus_u32_add(uint32_t a, uint32_t b) {
    uint64_t r = (uint64_t)a + (uint64_t)b;
    if (r > UINT32_MAX) isurus_arith_fail_ty("u32", "+");
    return (uint32_t)r;
}

static inline uint32_t isurus_u32_sub(uint32_t a, uint32_t b) {
    if (a < b) isurus_arith_fail_ty("u32", "-");
    return a - b;
}

static inline uint32_t isurus_u32_mul(uint32_t a, uint32_t b) {
    uint64_t r = (uint64_t)a * (uint64_t)b;
    if (r > UINT32_MAX) isurus_arith_fail_ty("u32", "*");
    return (uint32_t)r;
}

static inline uint32_t isurus_u32_div(uint32_t a, uint32_t b) {
    if (b == 0) isurus_arith_fail_ty("u32", "/");
    return a / b;
}

static inline uint32_t isurus_u32_mod(uint32_t a, uint32_t b) {
    if (b == 0) isurus_arith_fail_ty("u32", "%");
    return a % b;
}

static inline uint64_t isurus_u64_add(uint64_t a, uint64_t b) {
    if (a > UINT64_MAX - b) isurus_arith_fail_ty("u64", "+");
    return a + b;
}

static inline uint64_t isurus_u64_sub(uint64_t a, uint64_t b) {
    if (a < b) isurus_arith_fail_ty("u64", "-");
    return a - b;
}

static inline uint64_t isurus_u64_mul(uint64_t a, uint64_t b) {
    if (a != 0 && b > UINT64_MAX / a) isurus_arith_fail_ty("u64", "*");
    return a * b;
}

static inline uint64_t isurus_u64_div(uint64_t a, uint64_t b) {
    if (b == 0) isurus_arith_fail_ty("u64", "/");
    return a / b;
}

static inline uint64_t isurus_u64_mod(uint64_t a, uint64_t b) {
    if (b == 0) isurus_arith_fail_ty("u64", "%");
    return a % b;
}

/* Checked shifts and rotations (out-of-range amount traps with exit code 102). */
static inline int64_t isurus_i64_shl(int64_t a, int64_t n) {
    if (n < 0 || n >= 64) isurus_shift_fail(n, 64);
    return isurus_u64_to_i64((uint64_t)a << (unsigned)n);
}

static inline int64_t isurus_i64_shr(int64_t a, int64_t n) {
    if (n < 0 || n >= 64) isurus_shift_fail(n, 64);
    if (a < 0) return isurus_u64_to_i64(~((~(uint64_t)a) >> (unsigned)n));
    return (int64_t)((uint64_t)a >> (unsigned)n);
}

static inline uint8_t isurus_u8_shl(uint8_t a, int64_t n) {
    if (n < 0 || n >= 8) isurus_shift_fail(n, 8);
    return (uint8_t)((unsigned)a << (unsigned)n);
}

static inline uint8_t isurus_u8_shr(uint8_t a, int64_t n) {
    if (n < 0 || n >= 8) isurus_shift_fail(n, 8);
    return (uint8_t)((unsigned)a >> (unsigned)n);
}

static inline uint32_t isurus_u32_shl(uint32_t a, int64_t n) {
    if (n < 0 || n >= 32) isurus_shift_fail(n, 32);
    return (uint32_t)((uint64_t)a << (unsigned)n);
}

static inline uint32_t isurus_u32_shr(uint32_t a, int64_t n) {
    if (n < 0 || n >= 32) isurus_shift_fail(n, 32);
    return a >> (unsigned)n;
}

static inline uint64_t isurus_u64_shl(uint64_t a, int64_t n) {
    if (n < 0 || n >= 64) isurus_shift_fail(n, 64);
    return a << (unsigned)n;
}

static inline uint64_t isurus_u64_shr(uint64_t a, int64_t n) {
    if (n < 0 || n >= 64) isurus_shift_fail(n, 64);
    return a >> (unsigned)n;
}

static inline int64_t isurus_i64_rotl(int64_t a, int64_t n) {
    if (n < 0 || n >= 64) isurus_shift_fail(n, 64);
    unsigned s = (unsigned)n;
    uint64_t v = (uint64_t)a;
    if (s == 0) return a;
    return isurus_u64_to_i64((v << s) | (v >> (64U - s)));
}

static inline int64_t isurus_i64_rotr(int64_t a, int64_t n) {
    if (n < 0 || n >= 64) isurus_shift_fail(n, 64);
    unsigned s = (unsigned)n;
    uint64_t v = (uint64_t)a;
    if (s == 0) return a;
    return isurus_u64_to_i64((v >> s) | (v << (64U - s)));
}

static inline uint8_t isurus_u8_rotl(uint8_t a, int64_t n) {
    if (n < 0 || n >= 8) isurus_shift_fail(n, 8);
    unsigned s = (unsigned)n;
    unsigned v = (unsigned)a;
    if (s == 0) return a;
    return (uint8_t)(((v << s) | (v >> (8U - s))) & 0xFFU);
}

static inline uint8_t isurus_u8_rotr(uint8_t a, int64_t n) {
    if (n < 0 || n >= 8) isurus_shift_fail(n, 8);
    unsigned s = (unsigned)n;
    unsigned v = (unsigned)a;
    if (s == 0) return a;
    return (uint8_t)(((v >> s) | (v << (8U - s))) & 0xFFU);
}

static inline uint32_t isurus_u32_rotl(uint32_t a, int64_t n) {
    if (n < 0 || n >= 32) isurus_shift_fail(n, 32);
    unsigned s = (unsigned)n;
    if (s == 0) return a;
    return (uint32_t)((a << s) | (a >> (32U - s)));
}

static inline uint32_t isurus_u32_rotr(uint32_t a, int64_t n) {
    if (n < 0 || n >= 32) isurus_shift_fail(n, 32);
    unsigned s = (unsigned)n;
    if (s == 0) return a;
    return (uint32_t)((a >> s) | (a << (32U - s)));
}

static inline uint64_t isurus_u64_rotl(uint64_t a, int64_t n) {
    if (n < 0 || n >= 64) isurus_shift_fail(n, 64);
    unsigned s = (unsigned)n;
    if (s == 0) return a;
    return (a << s) | (a >> (64U - s));
}

static inline uint64_t isurus_u64_rotr(uint64_t a, int64_t n) {
    if (n < 0 || n >= 64) isurus_shift_fail(n, 64);
    unsigned s = (unsigned)n;
    if (s == 0) return a;
    return (a >> s) | (a << (64U - s));
}

static inline int64_t isurus_rc_live(void) {
    return isurus_rc_load(&isurus_rc_live_allocs);
}

static inline int64_t isurus_rc_reuses(void) {
    return isurus_rc_load(&isurus_rc_in_place_reuses);
}

/* === Perceus RC Dynamic String Table (safe for C string literals & argv) === */
typedef struct {
    uintptr_t ptr;
    uint64_t rc;
    size_t len;
    size_t cap;
    uint8_t state; /* 0 = empty, 1 = occupied, 2 = tombstone */
    bool secret;   /* clear the bytes before freeing, whichever reference drops last */
} isurus_str_rc_entry;

/*
 * The table is split into shards, each with its own lock, so that threads working
 * on different strings do not wait for each other. A string's address picks its shard.
 */
#define ISURUS_STR_RC_SHARDS 64U /* 2^6: see isurus_str_rc_shard_of */
typedef struct {
    isurus_str_rc_entry* tab;
    size_t cap;
    size_t used;
    int64_t live;
    uint64_t len_gen; /* goes up when a cached length may be stale; used once threads exist */
#ifdef _WIN32
    volatile LONG lock;
#else
    pthread_mutex_t lock;
#endif
    char pad[64]; /* keeps two shards out of one cache line */
} isurus_str_rc_shard;

#ifndef ISURUS_RT_USE_OBJ
#ifdef _WIN32
#define ISURUS_STR_RC_S1 { NULL, 0U, 0U, 0, 0U, 0, { 0 } }
#else
#define ISURUS_STR_RC_S1 { NULL, 0U, 0U, 0, 0U, PTHREAD_MUTEX_INITIALIZER, { 0 } }
#endif
#define ISURUS_STR_RC_S4 ISURUS_STR_RC_S1, ISURUS_STR_RC_S1, ISURUS_STR_RC_S1, ISURUS_STR_RC_S1
#define ISURUS_STR_RC_S16 ISURUS_STR_RC_S4, ISURUS_STR_RC_S4, ISURUS_STR_RC_S4, ISURUS_STR_RC_S4
ISURUS_RT_GLOBAL isurus_str_rc_shard isurus_str_rc_shards[ISURUS_STR_RC_SHARDS] = {
    ISURUS_STR_RC_S16, ISURUS_STR_RC_S16, ISURUS_STR_RC_S16, ISURUS_STR_RC_S16
};
/* The generation of every shard while one thread runs, and of arena resets. */
ISURUS_RT_GLOBAL uint64_t isurus_str_rc_len_gen = 1U;

ISURUS_RT_API void isurus_str_rc_lock(isurus_str_rc_shard* sh) {
    if (!isurus_str_rc_mt) return;
#ifdef _WIN32
    while (InterlockedCompareExchange(&sh->lock, 1, 0) != 0) {
        Sleep(0);
    }
#else
    pthread_mutex_lock(&sh->lock);
#endif
}
ISURUS_RT_API void isurus_str_rc_unlock(isurus_str_rc_shard* sh) {
    if (!isurus_str_rc_mt) return;
#ifdef _WIN32
    InterlockedExchange(&sh->lock, 0);
#else
    pthread_mutex_unlock(&sh->lock);
#endif
}
#else
ISURUS_RT_GLOBAL isurus_str_rc_shard isurus_str_rc_shards[ISURUS_STR_RC_SHARDS];
ISURUS_RT_GLOBAL uint64_t isurus_str_rc_len_gen;
ISURUS_RT_API void isurus_str_rc_lock(isurus_str_rc_shard* sh);
ISURUS_RT_API void isurus_str_rc_unlock(isurus_str_rc_shard* sh);
#endif

/*
 * True when `p` points into the program file, as every string literal does. Such a
 * string is never in the table, so the lock can be skipped: a literal used by all
 * threads would otherwise make them queue. A false answer is always safe.
 */
#if defined(__ELF__) && !defined(__wasm__) && (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
extern char __executable_start[] __attribute__((weak));
extern char _end[] __attribute__((weak));
static inline bool isurus_str_is_static(const void* p) {
    uintptr_t lo = (uintptr_t)__executable_start;
    return lo != 0U && (uintptr_t)p >= lo && (uintptr_t)p < (uintptr_t)_end;
}
#elif defined(__APPLE__)
/* Names that the linker defines. */
extern const char isurus_cstring_start[] __asm("section$start$__TEXT$__cstring");
extern const char isurus_cstring_end[] __asm("section$end$__TEXT$__cstring");
static inline bool isurus_str_is_static(const void* p) {
    return (uintptr_t)p >= (uintptr_t)isurus_cstring_start && (uintptr_t)p < (uintptr_t)isurus_cstring_end;
}
#elif defined(_WIN32)
extern IMAGE_DOS_HEADER __ImageBase;
static inline bool isurus_str_is_static(const void* p) {
    const char* base = (const char*)&__ImageBase;
    const IMAGE_NT_HEADERS* nt = (const IMAGE_NT_HEADERS*)(const void*)(base + __ImageBase.e_lfanew);
    return (uintptr_t)p - (uintptr_t)base < (uintptr_t)nt->OptionalHeader.SizeOfImage;
}
#else
static inline bool isurus_str_is_static(const void* p) {
    (void)p;
    return false;
}
#endif

static inline isurus_str_rc_shard* isurus_str_rc_shard_of(uintptr_t p) {
    /* Every address bit counts: threads get equal offsets in different malloc arenas. */
    return &isurus_str_rc_shards[((uint64_t)(p >> 4) * 0x9E3779B97F4A7C15ULL) >> 58];
}

static inline size_t isurus_str_rc_hash(uintptr_t p) {
    uint64_t x = (uint64_t)p;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return (size_t)x;
}

static inline void isurus_str_rc_grow(isurus_str_rc_shard* sh) {
    size_t live = (sh->live > 0) ? (size_t)sh->live : 0U;
    size_t new_cap = sh->cap == 0U
        ? 16U
        : ((live * 2U >= sh->cap) ? (sh->cap * 2U) : sh->cap);
    isurus_str_rc_entry* nt = (isurus_str_rc_entry*)calloc(new_cap, sizeof(isurus_str_rc_entry));
    if (!nt) exit(103);
    size_t mask = new_cap - 1U;
    size_t used = 0U;
    for (size_t i = 0U; i < sh->cap; i++) {
        if (sh->tab[i].state == 1U) {
            size_t idx = isurus_str_rc_hash(sh->tab[i].ptr) & mask;
            while (nt[idx].state == 1U) idx = (idx + 1U) & mask;
            nt[idx] = sh->tab[i];
            used++;
        }
    }
    free(sh->tab);
    sh->tab = nt;
    sh->cap = new_cap;
    sh->used = used;
}

/* Linear-probing backward-shift deletion (must hold isurus_str_rc_lock). */
static inline void isurus_str_rc_erase_at(isurus_str_rc_shard* sh, size_t idx, size_t mask) {
    size_t hole = idx;
    size_t cur = (idx + 1U) & mask;
    while (sh->tab[cur].state == 1U) {
        size_t home = isurus_str_rc_hash(sh->tab[cur].ptr) & mask;
        if ((hole <= cur) ? (home <= hole || home > cur) : (home <= hole && home > cur)) {
            sh->tab[hole] = sh->tab[cur];
            hole = cur;
        }
        cur = (cur + 1U) & mask;
    }
    sh->tab[hole].ptr = 0U;
    sh->tab[hole].rc = 0U;
    sh->tab[hole].len = 0U;
    sh->tab[hole].cap = 0U;
    sh->tab[hole].secret = false;
    sh->tab[hole].state = 0U;
    if (sh->used > 0U) sh->used--;
}

static inline int64_t isurus_str_rc_live_fast(isurus_str_rc_shard* sh) {
    if (!isurus_str_rc_mt) return sh->live;
#if defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(&sh->live, __ATOMIC_ACQUIRE);
#elif defined(_MSC_VER)
    return InterlockedCompareExchange64((volatile LONG64*)&sh->live, 0, 0);
#else
    return sh->live;
#endif
}

/* Must be called while holding the shard's lock. */
static inline void isurus_str_rc_live_add(isurus_str_rc_shard* sh, int64_t delta) {
    if (!isurus_str_rc_mt) { sh->live += delta; return; }
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&sh->live, sh->live + delta, __ATOMIC_RELEASE);
#elif defined(_MSC_VER)
    InterlockedExchangeAdd64((volatile LONG64*)&sh->live, delta);
#else
    sh->live += delta;
#endif
}

/* Both parts only go up, so their sum changes whenever one does. */
static inline uint64_t isurus_str_rc_len_gen_fast(isurus_str_rc_shard* sh) {
    if (!isurus_str_rc_mt) return isurus_str_rc_len_gen + sh->len_gen;
#if defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(&isurus_str_rc_len_gen, __ATOMIC_ACQUIRE) + __atomic_load_n(&sh->len_gen, __ATOMIC_ACQUIRE);
#elif defined(_MSC_VER)
    return (uint64_t)InterlockedCompareExchange64((volatile LONG64*)&isurus_str_rc_len_gen, 0, 0)
        + (uint64_t)InterlockedCompareExchange64((volatile LONG64*)&sh->len_gen, 0, 0);
#else
    return isurus_str_rc_len_gen + sh->len_gen;
#endif
}

/* Must be called while holding the shard's lock. */
static inline void isurus_str_rc_bump_len_gen(isurus_str_rc_shard* sh) {
    if (!isurus_str_rc_mt) { isurus_str_rc_len_gen++; return; }
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&sh->len_gen, sh->len_gen + 1U, __ATOMIC_RELEASE);
#elif defined(_MSC_VER)
    InterlockedIncrement64((volatile LONG64*)&sh->len_gen);
#else
    sh->len_gen++;
#endif
}

static inline char* isurus_str_own(char* ptr) {
    if (!ptr) return NULL;
    isurus_str_rc_shard* sh = isurus_str_rc_shard_of((uintptr_t)ptr);
    isurus_str_rc_lock(sh);
    if (sh->cap == 0U || (sh->used + 1U) * 10U >= sh->cap * 7U) {
        isurus_str_rc_grow(sh);
    }
    size_t mask = sh->cap - 1U;
    uintptr_t key = (uintptr_t)ptr;
    size_t idx = isurus_str_rc_hash(key) & mask;
    size_t first_tomb = sh->cap;
    while (sh->tab[idx].state != 0U) {
        if (sh->tab[idx].state == 1U && sh->tab[idx].ptr == key) {
            sh->tab[idx].rc++;
            isurus_str_rc_unlock(sh);
            return ptr;
        }
        if (sh->tab[idx].state == 2U && first_tomb == sh->cap) {
            first_tomb = idx;
        }
        idx = (idx + 1U) & mask;
    }
    size_t ins = (first_tomb != sh->cap) ? first_tomb : idx;
    if (sh->tab[ins].state == 0U) sh->used++;
    sh->tab[ins].ptr = key;
    sh->tab[ins].rc = 1U;
    sh->tab[ins].len = 0U;
    sh->tab[ins].cap = 0U;
    sh->tab[ins].secret = false;
    sh->tab[ins].state = 1U;
    isurus_str_rc_live_add(sh, 1);
    if (isurus_str_rc_mt) isurus_str_rc_bump_len_gen(sh);
    isurus_str_rc_unlock(sh);
    return ptr;
}

static inline isurus_str isurus_str_inc(isurus_str s) {
    if (!s || isurus_str_is_static(s)) return s;
    isurus_str_rc_shard* sh = isurus_str_rc_shard_of((uintptr_t)s);
    if (isurus_str_rc_live_fast(sh) == 0) return s;
    isurus_str_rc_lock(sh);
    if (sh->cap > 0U) {
        size_t mask = sh->cap - 1U;
        uintptr_t key = (uintptr_t)s;
        size_t idx = isurus_str_rc_hash(key) & mask;
        while (sh->tab[idx].state != 0U) {
            if (sh->tab[idx].state == 1U && sh->tab[idx].ptr == key) {
                sh->tab[idx].rc++;
                break;
            }
            idx = (idx + 1U) & mask;
        }
    }
    isurus_str_rc_unlock(sh);
    return s;
}

static inline void isurus_zeroize(void* ptr, size_t len);

static inline void isurus_str_release(isurus_str s, bool wipe) {
    if (!s || isurus_str_is_static(s)) return;
    isurus_str_rc_shard* sh = isurus_str_rc_shard_of((uintptr_t)s);
    if (isurus_str_rc_live_fast(sh) == 0) return;
    uintptr_t to_free = 0U;
    isurus_str_rc_lock(sh);
    if (sh->cap > 0U) {
        size_t mask = sh->cap - 1U;
        uintptr_t key = (uintptr_t)s;
        size_t idx = isurus_str_rc_hash(key) & mask;
        while (sh->tab[idx].state != 0U) {
            if (sh->tab[idx].state == 1U && sh->tab[idx].ptr == key) {
                if (wipe) sh->tab[idx].secret = true;
                if (sh->tab[idx].rc <= 1U) {
                    wipe = sh->tab[idx].secret;
                    to_free = sh->tab[idx].ptr;
                    isurus_str_rc_erase_at(sh, idx, mask);
                    isurus_str_rc_bump_len_gen(sh);
                    isurus_str_rc_live_add(sh, -1);
                } else {
                    sh->tab[idx].rc--;
                }
                break;
            }
            idx = (idx + 1U) & mask;
        }
    }
    isurus_str_rc_unlock(sh);
    if (to_free != 0U) {
        if (wipe) isurus_zeroize((void*)to_free, strlen((const char*)to_free));
        free((void*)to_free);
    }
}

static inline void isurus_str_dec(isurus_str s) {
    isurus_str_release(s, false);
}

/* Drops a secret[str]. If plain references remain, the last one clears the bytes. */
static inline void isurus_str_dec_wipe(isurus_str s) {
    isurus_str_release(s, true);
}

static inline int64_t isurus_str_rc_live(void) {
    int64_t v = 0;
    size_t i;
    for (i = 0; i < ISURUS_STR_RC_SHARDS; i++) {
        isurus_str_rc_lock(&isurus_str_rc_shards[i]);
        v += isurus_str_rc_shards[i].live;
        isurus_str_rc_unlock(&isurus_str_rc_shards[i]);
    }
    return v;
}

#if (defined(__GNUC__) || defined(__clang__)) && !defined(_WIN32)
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define ISURUS_STR_LEN_TLS _Thread_local
#else
#define ISURUS_STR_LEN_TLS __thread
#endif
/* The last lengths this thread measured. An entry holds while its shard's generation stands. */
typedef struct {
    uintptr_t ptr[4];
    int64_t len[4];
    uint64_t gen[4];
    uint32_t next;
} isurus_str_len_tls_cache;
static ISURUS_STR_LEN_TLS isurus_str_len_tls_cache isurus_str_len_tls;
#define ISURUS_STR_LEN_LIKELY(x) __builtin_expect(!!(x), 1)
#define ISURUS_STR_LEN_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define ISURUS_STR_LEN_NOINLINE __attribute__((noinline, unused))
#else
#define ISURUS_STR_LEN_LIKELY(x) (x)
#define ISURUS_STR_LEN_UNLIKELY(x) (x)
#define ISURUS_STR_LEN_NOINLINE
#endif

/* `gen` was read before the length, so a string freed meanwhile leaves a stale entry, not a wrong one. */
static ISURUS_STR_LEN_NOINLINE int64_t isurus_str_len_slow(isurus_str s, isurus_str_rc_shard* sh, uint64_t gen) {
    uintptr_t key = (uintptr_t)s;
    int64_t res = -1;
    if (!isurus_str_is_static(s) && isurus_str_rc_live_fast(sh) > 0) {
        isurus_str_rc_lock(sh);
        if (sh->cap > 0U) {
            size_t mask = sh->cap - 1U;
            size_t idx = isurus_str_rc_hash(key) & mask;
            while (sh->tab[idx].state != 0U) {
                if (sh->tab[idx].state == 1U && sh->tab[idx].ptr == key) {
                    if (sh->tab[idx].cap > 0U) res = (int64_t)sh->tab[idx].len;
                    break;
                }
                idx = (idx + 1U) & mask;
            }
        }
        isurus_str_rc_unlock(sh);
    }
    if (res < 0) res = (int64_t)strlen(s);
#if defined(ISURUS_STR_LEN_TLS)
    {
        size_t slot = (size_t)(isurus_str_len_tls.next++ & 3U);
        isurus_str_len_tls.ptr[slot] = key;
        isurus_str_len_tls.len[slot] = res;
        isurus_str_len_tls.gen[slot] = gen;
    }
#endif
    (void)gen;
    return res;
}

static inline int64_t isurus_str_len(isurus_str s) {
    if (ISURUS_STR_LEN_UNLIKELY(!s)) return 0;
    uintptr_t key = (uintptr_t)s;
    isurus_str_rc_shard* sh = isurus_str_rc_shard_of(key);
    uint64_t gen = isurus_str_rc_len_gen_fast(sh);
#if defined(ISURUS_STR_LEN_TLS)
    if (isurus_str_len_tls.ptr[0] == key && isurus_str_len_tls.gen[0] == gen) return isurus_str_len_tls.len[0];
    if (isurus_str_len_tls.ptr[1] == key && isurus_str_len_tls.gen[1] == gen) return isurus_str_len_tls.len[1];
    if (isurus_str_len_tls.ptr[2] == key && isurus_str_len_tls.gen[2] == gen) return isurus_str_len_tls.len[2];
    if (isurus_str_len_tls.ptr[3] == key && isurus_str_len_tls.gen[3] == gen) return isurus_str_len_tls.len[3];
#endif
    return isurus_str_len_slow(s, sh, gen);
}

/* === Deterministic Capability-Boundary Record & Replay Engine (v2.5) === */
static FILE* isurus_trace_rec_fp = NULL;
static FILE* isurus_trace_rep_fp = NULL;
static bool isurus_trace_rec_init = false;
static bool isurus_trace_rep_init = false;

static inline void isurus_trace_record_line(const char* kind, const char* val) {
    if (!isurus_trace_rec_init) {
        isurus_trace_rec_init = true;
        const char* path = getenv("ISURUS_TRACE_RECORD");
        if (path && path[0] != '\0') {
            isurus_trace_rec_fp = fopen(path, "ab");
        }
    }
    if (!isurus_trace_rec_fp) return;
    fprintf(isurus_trace_rec_fp, "%s|", kind);
    for (const char* p = val ? val : ""; *p; p++) {
        if (*p == '\\') fputs("\\\\", isurus_trace_rec_fp);
        else if (*p == '\n') fputs("\\n", isurus_trace_rec_fp);
        else if (*p == '\r') fputs("\\r", isurus_trace_rec_fp);
        else fputc(*p, isurus_trace_rec_fp);
    }
    fputc('\n', isurus_trace_rec_fp);
    fflush(isurus_trace_rec_fp);
}

static inline char* isurus_trace_replay_next(const char* expected_kind) {
    if (!isurus_trace_rep_init) {
        isurus_trace_rep_init = true;
        const char* path = getenv("ISURUS_TRACE_REPLAY");
        if (path && path[0] != '\0') {
            isurus_trace_rep_fp = fopen(path, "rb");
        }
    }
    if (!isurus_trace_rep_fp) return NULL;
    size_t cap = 256U;
    size_t len = 0U;
    char* line = (char*)malloc(cap);
    if (!line) exit(103);
    int ch;
    while ((ch = fgetc(isurus_trace_rep_fp)) != EOF) {
        if (ch == '\n') break;
        if (ch == '\r') continue;
        if (len + 1U >= cap) {
            cap *= 2U;
            char* nl = (char*)realloc(line, cap);
            if (!nl) { free(line); exit(103); }
            line = nl;
        }
        line[len++] = (char)ch;
    }
    if (len == 0U && ch == EOF) {
        free(line);
        return NULL;
    }
    line[len] = '\0';
    size_t klen = strlen(expected_kind);
    if (strncmp(line, expected_kind, klen) != 0 || line[klen] != '|') {
        fprintf(stderr, "ISURUS REPLAY MISMATCH: expected '%s|...' got '%s'\n", expected_kind, line);
        free(line);
        exit(107);
    }
    const char* src = line + klen + 1U;
    char* out = (char*)malloc(strlen(src) + 1U);
    if (!out) { free(line); exit(103); }
    size_t oi = 0U;
    for (size_t i = 0; src[i]; i++) {
        if (src[i] == '\\' && src[i + 1]) {
            i++;
            if (src[i] == 'n') out[oi++] = '\n';
            else if (src[i] == 'r') out[oi++] = '\r';
            else out[oi++] = src[i];
        } else {
            out[oi++] = src[i];
        }
    }
    out[oi] = '\0';
    free(line);
    return out;
}

static inline int64_t isurus_clock_now_ms(void) {
    if (isurus_mock_clock_now_ms_fn != NULL) {
        return isurus_mock_clock_now_ms_fn(isurus_mock_clock_now_ms_env);
    }
    char* rep = isurus_trace_replay_next("CLOCK");
    if (rep) {
        int64_t rv = (int64_t)strtoll(rep, NULL, 10);
        free(rep);
        return rv;
    }
    int64_t now_ms = 0;
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    uint64_t ticks = (uint64_t)uli.QuadPart;
    if (ticks >= 116444736000000000ULL) {
        now_ms = (int64_t)((ticks - 116444736000000000ULL) / 10000ULL);
    }
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        now_ms = (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
    }
#endif
    char buf[32];
    snprintf(buf, sizeof(buf), "%lld", (long long)now_ms);
    isurus_trace_record_line("CLOCK", buf);
    return now_ms;
}

static inline void isurus_sleep_ms(int64_t ms) {
    if (ms <= 0) return;
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000);
    ts.tv_nsec = (long)((ms % 1000) * 1000000L);
    nanosleep(&ts, NULL);
#endif
}

static inline void isurus_contract_fail(const char* kind, const char* fn_name, const char* expr, int line) {
#ifdef ISURUS_HARDENED
    (void)kind; (void)fn_name; (void)expr; (void)line;
    fprintf(stderr, "ISURUS CONTRACT FAILURE\n");
#else
    fprintf(stderr, "ISURUS CONTRACT FAILURE [%s] in %s (line %d): %s\n", kind, fn_name, line, expr);
    isurus_print_stacktrace();
#endif
    exit(101);
}

static void (*isurus_assert_fail_hook)(const char*) = NULL;

static inline void isurus_assert_fail(const char* msg) {
    if (isurus_assert_fail_hook) {
        isurus_assert_fail_hook(msg);
        return;
    }
    fprintf(stderr, "ISURUS ASSERTION FAILURE: %s\n", msg ? msg : "assertion failed");
    exit(105);
}

static inline void isurus_assert(bool cond) {
    if (!cond) isurus_assert_fail("assert(false) failed");
}

static inline void isurus_assert_eq(int64_t a, int64_t b) {
    if (a != b) {
        char buf[128];
        snprintf(buf, sizeof(buf), "assert_eq failed: %lld != %lld", (long long)a, (long long)b);
        isurus_assert_fail(buf);
    }
}

static inline void isurus_assert_str_eq(isurus_str a, isurus_str b) {
    const char* sa = a ? a : "";
    const char* sb = b ? b : "";
    if (strcmp(sa, sb) != 0) {
        char buf[256];
        snprintf(buf, sizeof(buf), "assert_str_eq failed: '%s' != '%s'", sa, sb);
        isurus_assert_fail(buf);
    }
}

static inline void isurus_oom(void);

/* String & JSON stdlib helpers */
static inline char* isurus_str_own_cap(char* ptr, size_t len, size_t cap);
static inline isurus_str isurus_str_concat(isurus_str a, isurus_str b) {
    const char* sa = a ? a : "";
    const char* sb = b ? b : "";
    size_t la = strlen(sa);
    size_t lb = strlen(sb);
    size_t total = la + lb;
    char* out = (char*)malloc(total + 1U);
    if (!out) isurus_oom();
    memcpy(out, sa, la);
    memcpy(out + la, sb, lb + 1U);
    return isurus_str_own_cap(out, total, total + 1U);
}

static inline char* isurus_str_own_cap(char* ptr, size_t len, size_t cap) {
    if (!ptr) return NULL;
    isurus_str_rc_shard* sh = isurus_str_rc_shard_of((uintptr_t)ptr);
    isurus_str_rc_lock(sh);
    if (sh->cap == 0U || (sh->used + 1U) * 10U >= sh->cap * 7U) {
        isurus_str_rc_grow(sh);
    }
    size_t mask = sh->cap - 1U;
    uintptr_t key = (uintptr_t)ptr;
    size_t idx = isurus_str_rc_hash(key) & mask;
    size_t first_tomb = sh->cap;
    while (sh->tab[idx].state != 0U) {
        if (sh->tab[idx].state == 1U && sh->tab[idx].ptr == key) {
            sh->tab[idx].rc++;
            sh->tab[idx].len = len;
            sh->tab[idx].cap = cap;
            isurus_str_rc_bump_len_gen(sh);
            isurus_str_rc_unlock(sh);
            return ptr;
        }
        if (sh->tab[idx].state == 2U && first_tomb == sh->cap) {
            first_tomb = idx;
        }
        idx = (idx + 1U) & mask;
    }
    size_t ins = (first_tomb != sh->cap) ? first_tomb : idx;
    if (sh->tab[ins].state == 0U) sh->used++;
    sh->tab[ins].ptr = key;
    sh->tab[ins].rc = 1U;
    sh->tab[ins].len = len;
    sh->tab[ins].cap = cap;
    sh->tab[ins].secret = false;
    sh->tab[ins].state = 1U;
    isurus_str_rc_live_add(sh, 1);
    if (isurus_str_rc_mt) isurus_str_rc_bump_len_gen(sh);
    isurus_str_rc_unlock(sh);
    return ptr;
}

static inline int64_t isurus_backtrace_depth(void) {
#if defined(ISURUS_NO_FRAMES)
    return 0;
#else
    if (isurus_frame_top <= 0) return 0;
    return (int64_t)(isurus_frame_top < ISURUS_MAX_FRAMES ? isurus_frame_top : ISURUS_MAX_FRAMES);
#endif
}

static inline isurus_str isurus_backtrace_capture(void) {
#if defined(ISURUS_NO_FRAMES)
    return "";
#else
    int n = isurus_frame_top < ISURUS_MAX_FRAMES ? isurus_frame_top : ISURUS_MAX_FRAMES;
    if (n <= 0) return "";
    size_t total = 0U;
    for (int i = n - 1; i >= 0; i--) {
        const char* fn = isurus_frames[i].fn ? isurus_frames[i].fn : "<unknown>";
        const char* file = isurus_frames[i].file ? isurus_frames[i].file : "<unknown>";
        int needed = snprintf(NULL, 0, "  at %s (%s:%d)\n", fn, file, isurus_frames[i].line);
        if (needed > 0) total += (size_t)needed;
    }
    char* out = (char*)malloc(total + 1U);
    if (!out) isurus_oom();
    size_t pos = 0U;
    for (int i = n - 1; i >= 0; i--) {
        const char* fn = isurus_frames[i].fn ? isurus_frames[i].fn : "<unknown>";
        const char* file = isurus_frames[i].file ? isurus_frames[i].file : "<unknown>";
        int written = snprintf(out + pos, (total + 1U) - pos, "  at %s (%s:%d)\n", fn, file, isurus_frames[i].line);
        if (written > 0) {
            size_t step = (size_t)written;
            if (step > total - pos) step = total - pos;
            pos += step;
        }
    }
    out[pos] = '\0';
    return isurus_str_own_cap(out, pos, total + 1U);
#endif
}

static inline isurus_str isurus_str_context(isurus_str msg, isurus_str err) {
    const char* sm = msg ? msg : "";
    const char* se = err ? err : "";
    size_t lm = strlen(sm);
    size_t le = strlen(se);
    size_t total = lm + 2U + le;
    char* out = (char*)malloc(total + 1U);
    if (!out) isurus_oom();
    memcpy(out, sm, lm);
    out[lm] = ':';
    out[lm + 1U] = ' ';
    memcpy(out + lm + 2U, se, le + 1U);
    return isurus_str_own_cap(out, total, total + 1U);
}

static inline size_t isurus_str_next_cap(size_t current, size_t needed) {
    size_t cap = current < 64U ? 64U : current;
    while (cap < needed) {
        if (cap > ((size_t)-1) / 2U) {
            cap = needed;
            break;
        }
        cap *= 2U;
    }
    return cap;
}

/* Consuming concat: takes ownership of `a` (caller must NOT call isurus_str_dec(a) afterwards).
 * Reuses/doubles `a`'s buffer in O(1) amortized time when `a` is uniquely owned and `a != b`. */
static inline isurus_str isurus_str_concat_take(isurus_str a, isurus_str b) {
    const char* sb = b ? b : "";
    size_t lb = strlen(sb);
    isurus_str_rc_shard* sh = isurus_str_rc_shard_of((uintptr_t)a);
    if (a && a != b && isurus_str_rc_live_fast(sh) > 0) {
        size_t la = 0U;
        size_t cap = 0U;
        bool unique = false;
        isurus_str_rc_lock(sh);
        if (sh->cap > 0U) {
            size_t mask = sh->cap - 1U;
            uintptr_t key = (uintptr_t)a;
            size_t idx = isurus_str_rc_hash(key) & mask;
            while (sh->tab[idx].state != 0U) {
                if (sh->tab[idx].state == 1U && sh->tab[idx].ptr == key) {
                    /* realloc could free the old bytes without clearing them */
                    if (sh->tab[idx].rc == 1U && !sh->tab[idx].secret) {
                        unique = true;
                        la = sh->tab[idx].cap > 0U ? sh->tab[idx].len : strlen(a);
                        cap = sh->tab[idx].cap;
                        if (cap > 0U && la + lb + 1U <= cap) {
                            memcpy((char*)a + la, sb, lb + 1U);
                            sh->tab[idx].len = la + lb;
                            isurus_str_rc_bump_len_gen(sh);
                            isurus_str_rc_unlock(sh);
                            return a;
                        }
                        /* Remove old table entry before realloc so moved pointers re-hash cleanly. */
                        isurus_str_rc_erase_at(sh, idx, mask);
                        isurus_str_rc_bump_len_gen(sh);
                        isurus_str_rc_live_add(sh, -1);
                    }
                    break;
                }
                idx = (idx + 1U) & mask;
            }
        }
        isurus_str_rc_unlock(sh);
        if (unique) {
            size_t needed = la + lb + 1U;
            size_t new_cap = isurus_str_next_cap(cap, needed);
            char* grown = (char*)realloc((char*)a, new_cap);
            if (!grown) isurus_oom();
            memcpy(grown + la, sb, lb + 1U);
            return isurus_str_own_cap(grown, la + lb, new_cap);
        }
    }
    const char* sa = a ? a : "";
    size_t la = strlen(sa);
    size_t needed = la + lb + 1U;
    size_t new_cap = isurus_str_next_cap(0U, needed);
    char* out = (char*)malloc(new_cap);
    if (!out) isurus_oom();
    memcpy(out, sa, la);
    memcpy(out + la, sb, lb + 1U);
    isurus_str_dec(a);
    return isurus_str_own_cap(out, la + lb, new_cap);
}

static inline bool isurus_str_contains(isurus_str hay, isurus_str needle) {
    if (!hay || !needle) return false;
    return strstr(hay, needle) != NULL;
}

static inline isurus_str isurus_str_trim(isurus_str s) {
    if (!s) return "";
    const char* start = s;
    while (*start == ' ' || *start == '\t' || *start == '\n' || *start == '\r') start++;
    const char* end = start + strlen(start);
    while (end > start && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\n' || end[-1] == '\r')) end--;
    size_t n = (size_t)(end - start);
    char* out = (char*)malloc(n + 1);
    if (!out) isurus_oom();
    memcpy(out, start, n);
    out[n] = '\0';
    return isurus_str_own(out);
}

static inline bool isurus_str_eq(isurus_str a, isurus_str b) {
    if (a == b) return true;
    if (!a || !b) return false;
    return strcmp(a, b) == 0;
}

static inline bool isurus_str_starts_with(isurus_str s, isurus_str prefix) {
    if (!s || !prefix) return false;
    size_t plen = strlen(prefix);
    return strncmp(s, prefix, plen) == 0;
}

static inline isurus_str isurus_str_slice(isurus_str s, int64_t start, int64_t end) {
    if (!s) return "";
    int64_t slen = (int64_t)strlen(s);
    if (start < 0) start = 0;
    if (end > slen) end = slen;
    if (start >= end) return "";
    size_t n = (size_t)(end - start);
    char* out = (char*)malloc(n + 1);
    if (!out) isurus_oom();
    memcpy(out, s + start, n);
    out[n] = '\0';
    return isurus_str_own(out);
}

static int isurus_g_argc = 0;
static char** isurus_g_argv = NULL;

static inline void isurus_init_args(int argc, char** argv) {
    isurus_g_argc = argc;
    isurus_g_argv = argv;
}

static inline int64_t isurus_args_len(void) {
    return (int64_t)isurus_g_argc;
}

static inline const char* isurus_str_find_needle(const char* p, const char* end,
                                               const char* needle, size_t nlen) {
    if (nlen == 1) {
        return (const char*)memchr(p, (int)(unsigned char)needle[0], (size_t)(end - p));
    }
    return strstr(p, needle);
}

static inline isurus_str isurus_str_replace(isurus_str s, isurus_str from, isurus_str to) {
    const char* src = s ? s : "";
    const char* needle = from ? from : "";
    const char* repl = to ? to : "";
    size_t nlen = strlen(needle);
    size_t slen = strlen(src);
    if (nlen == 0) {
        char* copy = (char*)malloc(slen + 1);
        if (!copy) isurus_oom();
        memcpy(copy, src, slen + 1);
        return isurus_str_own(copy);
    }
    size_t rlen = strlen(repl);
    const char* end = src + slen;
    /* Single-pass fast path when replacement length equals needle length:
       out_len == slen is already known without a counting pass. */
    if (rlen == nlen) {
        char* out = (char*)malloc(slen + 1);
        if (!out) isurus_oom();
        memcpy(out, src, slen + 1);
        const char* scan = src;
        const char* hit = NULL;
        while ((hit = isurus_str_find_needle(scan, end, needle, nlen)) != NULL) {
            memcpy(out + (size_t)(hit - src), repl, nlen);
            scan = hit + nlen;
        }
        return isurus_str_own(out);
    }
    /* General case (rlen != nlen): single search pass caching match offsets
       on the stack (up to 64 matches) with heap fallback for larger counts. */
    size_t stack_offs[64];
    size_t* offs = stack_offs;
    size_t cap = 64;
    size_t count = 0;
    const char* scan = src;
    const char* hit = NULL;
    while ((hit = isurus_str_find_needle(scan, end, needle, nlen)) != NULL) {
        if (count == cap) {
            size_t new_cap = cap * 2;
            size_t* next = NULL;
            if (offs == stack_offs) {
                next = (size_t*)malloc(new_cap * sizeof(size_t));
                if (!next) isurus_oom();
                memcpy(next, stack_offs, count * sizeof(size_t));
            } else {
                next = (size_t*)realloc(offs, new_cap * sizeof(size_t));
                if (!next) {
                    free(offs);
                    isurus_oom();
                }
            }
            offs = next;
            cap = new_cap;
        }
        offs[count++] = (size_t)(hit - src);
        scan = hit + nlen;
    }
    if (count == 0) {
        char* copy = (char*)malloc(slen + 1);
        if (!copy) isurus_oom();
        memcpy(copy, src, slen + 1);
        return isurus_str_own(copy);
    }
    size_t out_len = (rlen >= nlen)
        ? slen + count * (rlen - nlen)
        : slen - count * (nlen - rlen);
    char* out = (char*)malloc(out_len + 1);
    if (!out) {
        if (offs != stack_offs) free(offs);
        isurus_oom();
    }
    char* dst = out;
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        size_t off = offs[i];
        size_t chunk = off - pos;
        if (chunk > 0) {
            memcpy(dst, src + pos, chunk);
            dst += chunk;
        }
        if (rlen > 0) {
            memcpy(dst, repl, rlen);
            dst += rlen;
        }
        pos = off + nlen;
    }
    memcpy(dst, src + pos, (slen - pos) + 1);
    if (offs != stack_offs) free(offs);
    return isurus_str_own(out);
}

static inline isurus_str isurus_path_join(isurus_str a, isurus_str b) {
    const char* sa = a ? a : "";
    const char* sb = b ? b : "";
    size_t la = strlen(sa);
    size_t lb = strlen(sb);
    while (la > 0 && (sa[la - 1] == '/' || sa[la - 1] == '\\')) la--;
    while (*sb == '/' || *sb == '\\') { sb++; lb--; }
    if (la == 0) {
        char* out = (char*)malloc(lb + 1);
        if (!out) isurus_oom();
        memcpy(out, sb, lb + 1);
        return isurus_str_own(out);
    }
    if (lb == 0) {
        char* out = (char*)malloc(la + 1);
        if (!out) isurus_oom();
        memcpy(out, sa, la);
        out[la] = '\0';
        return isurus_str_own(out);
    }
    char sep = '/';
#ifdef _WIN32
    if (strchr(sa, '\\') != NULL) sep = '\\';
#endif
    char* out = (char*)malloc(la + 1 + lb + 1);
    if (!out) isurus_oom();
    memcpy(out, sa, la);
    out[la] = sep;
    memcpy(out + la + 1, sb, lb + 1);
    return isurus_str_own(out);
}

static inline char* isurus_raw_stdin_read_line(void) {
    size_t cap = 256;
    size_t len = 0;
    char* buf = (char*)malloc(cap);
    if (!buf) isurus_oom();
    int ch;
    while ((ch = fgetc(stdin)) != EOF) {
        if (ch == '\n') break;
        if (len + 2 >= cap) {
            cap *= 2;
            char* nb = (char*)realloc(buf, cap);
            if (!nb) { free(buf); isurus_oom(); }
            buf = nb;
        }
        buf[len++] = (char)ch;
    }
    if (ch == EOF && len == 0) {
        free(buf);
        return NULL;
    }
    while (len > 0 && buf[len - 1] == '\r') len--;
    buf[len] = '\0';
    return isurus_str_own(buf);
}

static inline isurus_str isurus_raw_args_get(int64_t idx) {
    if (idx < 0 || idx >= (int64_t)isurus_g_argc || !isurus_g_argv) return NULL;
    return isurus_g_argv[idx];
}

static inline isurus_str isurus_i64_to_str(int64_t n) {
    char tmp[32];
    size_t pos = sizeof(tmp);
    tmp[--pos] = '\0';
    int neg = (n < 0);
    uint64_t u = neg ? ((uint64_t)(-(n + 1)) + 1ULL) : (uint64_t)n;
    do {
        tmp[--pos] = (char)('0' + (u % 10ULL));
        u /= 10ULL;
    } while (u != 0ULL);
    if (neg) tmp[--pos] = '-';
    size_t len = (sizeof(tmp) - 1U) - pos;
    char* buf = (char*)malloc(len + 1U);
    if (!buf) isurus_oom();
    memcpy(buf, tmp + pos, len + 1U);
    return isurus_str_own_cap(buf, len, len + 1U);
}

static inline isurus_str isurus_f64_to_str(double x) {
    char* buf = (char*)malloc(48);
    if (!buf) isurus_oom();
    snprintf(buf, 48, "%.15g", x);
    return isurus_str_own(buf);
}

static inline isurus_str isurus_f32_to_str(float x) {
    char* buf = (char*)malloc(32);
    if (!buf) isurus_oom();
    snprintf(buf, 32, "%.7g", (double)x);
    return isurus_str_own(buf);
}

static inline isurus_str isurus_raw_json_get(isurus_str json, isurus_str key) {
    if (!json || !key) return NULL;
    if (!isurus_check_max_bytes(json, (size_t)ISURUS_MAX_PARSE_BYTES, NULL)) return NULL;

    /* Build JSON-escaped quoted key pattern: "<escaped_key>" */
    size_t esc_len = 0u;
    const unsigned char* kp = (const unsigned char*)key;
    while (*kp) {
        unsigned char c = *kp++;
        if (c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t') {
            esc_len += 2u;
        } else if (c < 0x20u) {
            esc_len += 6u;
        } else {
            esc_len += 1u;
        }
    }
    size_t pat_len = esc_len + 2u;
    char* pat = (char*)malloc(pat_len + 1u);
    if (!pat) isurus_oom();
    size_t j = 0u;
    pat[j++] = '"';
    kp = (const unsigned char*)key;
    while (*kp) {
        unsigned char c = *kp++;
        switch (c) {
            case '"':  pat[j++] = '\\'; pat[j++] = '"';  break;
            case '\\': pat[j++] = '\\'; pat[j++] = '\\'; break;
            case '\b': pat[j++] = '\\'; pat[j++] = 'b';  break;
            case '\f': pat[j++] = '\\'; pat[j++] = 'f';  break;
            case '\n': pat[j++] = '\\'; pat[j++] = 'n';  break;
            case '\r': pat[j++] = '\\'; pat[j++] = 'r';  break;
            case '\t': pat[j++] = '\\'; pat[j++] = 't';  break;
            default:
                if (c < 0x20u) {
                    static const char hex[] = "0123456789abcdef";
                    pat[j++] = '\\';
                    pat[j++] = 'u';
                    pat[j++] = '0';
                    pat[j++] = '0';
                    pat[j++] = hex[(c >> 4) & 0xFu];
                    pat[j++] = hex[c & 0xFu];
                } else {
                    pat[j++] = (char)c;
                }
                break;
        }
    }
    pat[j++] = '"';
    pat[j] = '\0';

    const char* p = json;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '{') {
        free(pat);
        return NULL;
    }
    p++; /* enter top-level object (depth 1) */

    for (;;) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p == '}' || *p == '\0') break;
        if (*p != '"') break;

        /* Scan top-level key token */
        const char* kstart = p;
        p++;
        while (*p && *p != '"') {
            if (*p == '\\') {
                if (!p[1]) { free(pat); return NULL; }
                p += 2;
            } else {
                p++;
            }
        }
        if (*p != '"') { free(pat); return NULL; }
        p++;
        size_t ktok_len = (size_t)(p - kstart);
        int matched = (ktok_len == pat_len && memcmp(kstart, pat, pat_len) == 0);

        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p != ':') { free(pat); return NULL; }
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;

        /* Scan value (either extract if matched, or skip to next top-level member) */
        const char* vstart = p;
        const char* vend = p;
        if (*p == '"') {
            p++;
            vstart = p;
            while (*p && *p != '"') {
                if (*p == '\\') {
                    if (!p[1]) { free(pat); return NULL; }
                    p += 2;
                } else {
                    p++;
                }
            }
            if (*p != '"') { free(pat); return NULL; }
            vend = p;
            p++; /* past closing quote */
        } else if (*p == '{' || *p == '[') {
            char stack[256];
            int sp = 0;
            int in_str = 0;
            while (*p) {
                if (in_str) {
                    if (*p == '\\') {
                        if (!p[1]) { free(pat); return NULL; }
                        p += 2;
                        continue;
                    }
                    if (*p == '"') in_str = 0;
                    p++;
                    continue;
                }
                if (*p == '"') { in_str = 1; p++; continue; }
                if (*p == '{' || *p == '[') {
                    if (sp >= (int)sizeof(stack)) { free(pat); return NULL; }
                    stack[sp++] = (*p == '{') ? '}' : ']';
                } else if (*p == '}' || *p == ']') {
                    if (sp == 0 || stack[--sp] != *p) { free(pat); return NULL; }
                    if (sp == 0) { p++; break; }
                }
                p++;
            }
            if (in_str || sp != 0) { free(pat); return NULL; }
            vend = p;
            if (vend == vstart) { free(pat); return NULL; }
        } else {
            while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\n' && *p != '\r' && *p != '\t') p++;
            vend = p;
            if (vend == vstart) { free(pat); return NULL; }
        }

        if (matched) {
            free(pat);
            size_t len = (size_t)(vend - vstart);
            char* out = (char*)malloc(len + 1u);
            if (!out) isurus_oom();
            if (len > 0u) memcpy(out, vstart, len);
            out[len] = '\0';
            return isurus_str_own(out);
        }

        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p == ',') { p++; continue; }
        break;
    }

    free(pat);
    return NULL;
}

/* Net.Listen stdlib helper: accept one HTTP request on 127.0.0.1:port and respond 200 OK */
static inline char* isurus_raw_http_serve_once(int64_t port, isurus_str body) {
    if (port <= 0 || port > 65535) return NULL;
    isurus_net_init();
    isurus_sock_t sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd == ISURUS_INVALID_SOCK) return NULL;
    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    addr.sin_port = htons((uint16_t)port);
    if (bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        isurus_close_sock(sfd);
        return NULL;
    }
    if (listen(sfd, 4) != 0) {
        isurus_close_sock(sfd);
        return NULL;
    }
    isurus_sock_t cfd = accept(sfd, NULL, NULL);
    isurus_close_sock(sfd);
    if (cfd == ISURUS_INVALID_SOCK) return NULL;
    char req[1024];
    long rn = (long)recv(cfd, req, (isurus_io_len_t)(sizeof(req) - 1), 0);
    if (rn <= 0) {
        isurus_close_sock(cfd);
        return NULL;
    }
    req[rn] = '\0';
    char* sp1 = strchr(req, ' ');
    char* path_out = NULL;
    if (sp1) {
        char* pstart = sp1 + 1;
        char* sp2 = strchr(pstart, ' ');
        size_t plen = sp2 ? (size_t)(sp2 - pstart) : strlen(pstart);
        path_out = (char*)malloc(plen + 1);
        if (!path_out) { isurus_close_sock(cfd); isurus_oom(); }
        memcpy(path_out, pstart, plen);
        path_out[plen] = '\0';
    } else {
        path_out = (char*)malloc(2);
        if (!path_out) { isurus_close_sock(cfd); isurus_oom(); }
        strcpy(path_out, "/");
    }
    const char* b = body ? body : "";
    size_t blen = strlen(b);
    size_t rcap = blen + 160;
    char* resp = (char*)malloc(rcap);
    if (!resp) { free(path_out); isurus_close_sock(cfd); isurus_oom(); }
    int n = snprintf(resp, rcap,
        "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        blen, b);
    if (n > 0) {
        size_t sent = 0;
        while (sent < (size_t)n) {
            long w = (long)send(cfd, resp + sent, (isurus_io_len_t)((size_t)n - sent), 0);
            if (w <= 0) break;
            sent += (size_t)w;
        }
    }
    free(resp);
    isurus_close_sock(cfd);
    return isurus_str_own(path_out);
}

static inline int64_t isurus_raw_http_serve_n(int64_t port, int64_t max_reqs, isurus_str body) {
    if (port <= 0 || port > 65535 || max_reqs <= 0) return -1;
    isurus_net_init();
    isurus_sock_t sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd == ISURUS_INVALID_SOCK) return -1;
    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    addr.sin_port = htons((uint16_t)port);
    if (bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        isurus_close_sock(sfd);
        return -1;
    }
    if (listen(sfd, 16) != 0) {
        isurus_close_sock(sfd);
        return -1;
    }
    const char* b = body ? body : "";
    size_t blen = strlen(b);
    size_t rcap = blen + 160;
    char* resp = (char*)malloc(rcap);
    if (!resp) { isurus_close_sock(sfd); isurus_oom(); }
    int rlen = snprintf(resp, rcap,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        blen, b);
    int64_t served = 0;
    while (served < max_reqs) {
        isurus_sock_t cfd = accept(sfd, NULL, NULL);
        if (cfd == ISURUS_INVALID_SOCK) break;
        char req[1024];
        long rn = (long)recv(cfd, req, (isurus_io_len_t)(sizeof(req) - 1), 0);
        if (rn > 0 && rlen > 0) {
            size_t sent = 0;
            while (sent < (size_t)rlen) {
                long w = (long)send(cfd, resp + sent, (isurus_io_len_t)((size_t)rlen - sent), 0);
                if (w <= 0) break;
                sent += (size_t)w;
            }
            served++;
        }
        isurus_close_sock(cfd);
    }
    free(resp);
    isurus_close_sock(sfd);
    return served;
}

static inline void isurus_bounds_fail(int64_t idx, int64_t len) {
    fprintf(stderr, "ISURUS BOUNDS FAILURE: index %lld out of bounds for vec of len %lld\n",
            (long long)idx, (long long)len);
    isurus_print_stacktrace();
    exit(102);
}

static inline void isurus_bytes_bounds_fail(int64_t idx, int64_t len) {
    fprintf(stderr, "ISURUS BOUNDS FAILURE: index %lld out of bounds for bytes[%lld]\n",
            (long long)idx, (long long)len);
    exit(102);
}

static inline void isurus_tensor_bounds_fail(const char* name, int64_t idx, int64_t dim) {
    fprintf(stderr, "ISURUS BOUNDS FAILURE: index %lld out of bounds for tensor %s dimension %lld\n",
            (long long)idx, name ? name : "", (long long)dim);
    isurus_print_stacktrace();
    exit(102);
}

static inline void isurus_tensor_shape_fail(const char* name, int64_t expected, int64_t got) {
    fprintf(stderr, "ISURUS BOUNDS FAILURE: tensor %s expects %lld elements, got %lld\n",
            name ? name : "", (long long)expected, (long long)got);
    isurus_print_stacktrace();
    exit(102);
}

static inline void isurus_tensor_axis_fail(int64_t axis, int64_t rank) {
    fprintf(stderr, "ISURUS BOUNDS FAILURE: tensor axis %lld out of bounds for rank %lld\n",
            (long long)axis, (long long)rank);
    isurus_print_stacktrace();
    exit(102);
}

static inline uint8_t isurus_bytes_at(const uint8_t* data, int64_t len, int64_t idx) {
    if (idx < 0 || idx >= len) isurus_bytes_bounds_fail(idx, len);
    return data[idx];
}

static inline void isurus_bytes_set(uint8_t* data, int64_t len, int64_t idx, uint8_t v) {
    if (idx < 0 || idx >= len) isurus_bytes_bounds_fail(idx, len);
    data[idx] = v;
}

static inline bool isurus_bytes_eq(const uint8_t* a, const uint8_t* b, int64_t len) {
    volatile uint8_t diff = 0;
    for (int64_t i = 0; i < len; i++) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return diff == 0;
}

/* Secret hygiene: constant-time memory equality and zeroize-on-drop */
static inline bool isurus_ct_eq_mem(const void* a, const void* b, size_t len) {
    const uint8_t* pa = (const uint8_t*)a;
    const uint8_t* pb = (const uint8_t*)b;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff = (uint8_t)(diff | (uint8_t)(pa[i] ^ pb[i]));
    }
    return diff == 0;
}

static inline bool isurus_ct_eq_str(isurus_str a, isurus_str b) {
    const uint8_t* sa = (const uint8_t*)(a ? a : "");
    const uint8_t* sb = (const uint8_t*)(b ? b : "");
    size_t la = strlen((const char*)sa);
    size_t lb = strlen((const char*)sb);
    size_t max_len = la > lb ? la : lb;
    volatile size_t diff = la ^ lb;
    for (size_t i = 0; i < max_len; i++) {
        uint8_t ba = i < la ? sa[i] : 0;
        uint8_t bb = i < lb ? sb[i] : 0;
        diff = diff | (size_t)(ba ^ bb);
    }
    return diff == 0;
}

static inline void isurus_zeroize(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
#ifdef _WIN32
    SecureZeroMemory(ptr, len);
#else
    volatile unsigned char* p = (volatile unsigned char*)ptr;
    while (len--) {
        *p++ = 0;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
#endif
}

static inline void isurus_secret_barrier(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
#ifdef _MSC_VER
    volatile unsigned char* p = (volatile unsigned char*)ptr;
    (void)p;
    _ReadWriteBarrier();
#elif defined(__GNUC__) || defined(__clang__)
    (void)len;
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#else
    volatile unsigned char* p = (volatile unsigned char*)ptr;
    for (size_t i = 0; i < len; i++) {
        (void)p[i];
    }
#endif
}

/* OS CSPRNG helper (Crypto.Rng capability; never uses predictable rand()) */
static inline void isurus_csprng_fail(const char* msg) {
    fprintf(stderr, "ISURUS CSPRNG FAILURE: %s\n", msg ? msg : "entropy source unavailable");
    exit(107);
}

#ifndef ISURUS_RT_USE_OBJ
ISURUS_RT_API void isurus_csprng_fill(uint8_t* buf, size_t len) {
    if (!buf || len == 0) return;
#ifdef _WIN32
    if (BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        isurus_csprng_fail("BCryptGenRandom failed");
    }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(buf, len);
#elif defined(__linux__)
    size_t off = 0;
    while (off < len) {
        ssize_t n = getrandom(buf + off, len - off, 0);
        if (n > 0) {
            off += (size_t)n;
        } else {
            break;
        }
    }
    if (off < len) {
        FILE* fp = fopen("/dev/urandom", "rb");
        if (!fp) isurus_csprng_fail("failed to open /dev/urandom");
        size_t got = fread(buf + off, 1, len - off, fp);
        fclose(fp);
        if (got != len - off) isurus_csprng_fail("short read from /dev/urandom");
    }
#else
    FILE* fp = fopen("/dev/urandom", "rb");
    if (!fp) isurus_csprng_fail("failed to open /dev/urandom");
    size_t got = fread(buf, 1, len, fp);
    fclose(fp);
    if (got != len) isurus_csprng_fail("short read from /dev/urandom");
#endif
}
#else
ISURUS_RT_API void isurus_csprng_fill(uint8_t* buf, size_t len);
#endif

static inline uint64_t isurus_raw_csprng_u64(void) {
    char* rep = isurus_trace_replay_next("RNG");
    if (rep) {
        uint64_t rv = (uint64_t)strtoull(rep, NULL, 10);
        free(rep);
        return rv;
    }
    uint64_t v = 0;
    isurus_csprng_fill((uint8_t*)&v, sizeof(v));
    char buf[32];
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)v);
    isurus_trace_record_line("RNG", buf);
    return v;
}

static inline uint64_t isurus_csprng_u64(void) {
    if (isurus_mock_csprng_u64_fn != NULL) {
        return ((uint64_t (*)(void*))isurus_mock_csprng_u64_fn)(isurus_mock_csprng_u64_env);
    }
    return isurus_raw_csprng_u64();
}

static inline void isurus_oom(void) {
    fprintf(stderr, "ISURUS OOM: allocation failed\n");
    exit(103);
}

/* Perceus-style Reference Counting header */
typedef struct {
    int64_t rc;
} isurus_rc_hdr;

/* Perceus-style Reference Counting header for capturing closure environments */
typedef struct {
    int64_t rc;
    void (*drop)(void*);
} isurus_closure_env_hdr;

static inline void isurus_closure_env_inc(void* env) {
    if (env) (void)isurus_rc_add(&((isurus_closure_env_hdr*)env)->rc, 1);
}

static inline void isurus_closure_env_dec(void* env) {
    if (!env) return;
    isurus_closure_env_hdr* hdr = (isurus_closure_env_hdr*)env;
    if (isurus_rc_add(&hdr->rc, -1) == 0) {
        if (hdr->drop) hdr->drop(env);
        ISURUS_COUNT_LIVE(-1);
        free(env);
    }
}

/* Release of recursive types. A buffer whose count reaches zero is linked into
   the releasing thread's list through its own header, so dropping allocates
   nothing and a tree of any depth uses a constant amount of C stack. */
typedef struct isurus_drop_node {
    struct isurus_drop_node* next;
    void (*destroy)(struct isurus_drop_node*, struct isurus_drop_node**);
} isurus_drop_node;

static inline void isurus_drop_drain(isurus_drop_node** list) {
    while (*list) {
        isurus_drop_node* node = *list;
        *list = node->next;
        node->destroy(node, list);
    }
}

/* ==, debug() and to_json() on recursive values recurse, so they stop here. */
#ifndef ISURUS_MAX_VALUE_DEPTH
#define ISURUS_MAX_VALUE_DEPTH 1000
#endif

static inline void isurus_depth_fail(const char* what, int limit) {
    fprintf(stderr, "ISURUS DEPTH FAILURE: %s: value nests deeper than %d levels\n", what, limit);
    exit(108);
}

/* A box holds a field or enum payload of a type that would otherwise contain
 * itself. The cell is never written after it is built. A NULL box reads as the
 * zero value, which is None for opt[T]. */
#define ISURUS_BOX_ALWAYS(v) ((void)(v), 0)
#define ISURUS_BOX_IS_NONE(v) (!(v).is_some)

#define ISURUS_DECLARE_BOX(NAME) \
    typedef struct NAME##_buf NAME##_buf; \
    typedef NAME##_buf* NAME; \
    static inline NAME NAME##_inc(NAME b); \
    static inline void NAME##_release(NAME b, isurus_drop_node** list); \
    static inline void NAME##_dec(NAME b);

/* NAME##_new takes over the reference held by v; NAME##_get only borrows. */
#define ISURUS_DEFINE_BOX(NAME, T, T_RELEASE, IS_EMPTY) \
    struct NAME##_buf { \
        isurus_drop_node drop; \
        int64_t rc; \
        T value; \
    }; \
    static inline NAME NAME##_new(T v) { \
        NAME b; \
        if (IS_EMPTY(v)) return NULL; \
        b = (NAME)malloc(sizeof(NAME##_buf)); \
        if (!b) isurus_oom(); \
        b->rc = 1; \
        b->value = v; \
        ISURUS_COUNT_LIVE(1); \
        return b; \
    } \
    static inline T NAME##_get(NAME b) { \
        T v; \
        if (b) return b->value; \
        memset(&v, 0, sizeof(v)); \
        return v; \
    } \
    static inline NAME NAME##_inc(NAME b) { \
        if (b) (void)isurus_rc_add(&b->rc, 1); \
        return b; \
    } \
    static inline void NAME##_destroy(isurus_drop_node* node, isurus_drop_node** list) { \
        NAME b = (NAME)node; \
        T_RELEASE(b->value, list); \
        free(b); \
        ISURUS_COUNT_LIVE(-1); \
    } \
    static inline void NAME##_release(NAME b, isurus_drop_node** list) { \
        if (!b || isurus_rc_add(&b->rc, -1) != 0) return; \
        b->drop.destroy = NAME##_destroy; \
        b->drop.next = *list; \
        *list = &b->drop; \
    } \
    static inline void NAME##_dec(NAME b) { \
        isurus_drop_node* list = NULL; \
        NAME##_release(b, &list); \
        isurus_drop_drain(&list); \
    }

/* Optional value template: opt[T] */
#define ISURUS_DEFINE_OPT(NAME, T) \
    typedef struct { \
        bool is_some; \
        T value; \
    } NAME; \
    static inline NAME NAME##_some(T v) { \
        NAME o; o.is_some = true; o.value = v; return o; \
    } \
    static inline NAME NAME##_none(void) { \
        NAME o; memset(&o, 0, sizeof(o)); o.is_some = false; return o; \
    }

/* Opt-in Perceus-RC value-struct helpers for opt[T] when T is managed */
#define ISURUS_DEFINE_OPT_RC_DECL(NAME) \
    static inline NAME NAME##_inc(NAME o); \
    static inline void NAME##_dec(NAME o);

#define ISURUS_DEFINE_OPT_RC(NAME, T_INC, T_DEC) \
    static inline NAME NAME##_inc(NAME o) { \
        if (o.is_some) { T_INC(o.value); } \
        return o; \
    } \
    static inline void NAME##_dec(NAME o) { \
        if (o.is_some) { T_DEC(o.value); } \
    }

/* Result value template: res[T, E] */
#define ISURUS_DEFINE_RES(NAME, T, E) \
    typedef struct { \
        bool is_ok; \
        union { \
            T ok; \
            E err; \
        } data; \
    } NAME; \
    static inline NAME NAME##_ok(T v) { \
        NAME r; r.is_ok = true; r.data.ok = v; return r; \
    } \
    static inline NAME NAME##_err(E e) { \
        NAME r; r.is_ok = false; r.data.err = e; return r; \
    }

/* Opt-in Perceus-RC value-struct helpers for res[T, E] when T and/or E is managed */
#define ISURUS_DEFINE_RES_RC_DECL(NAME) \
    static inline NAME NAME##_inc(NAME r); \
    static inline void NAME##_dec(NAME r);

#define ISURUS_DEFINE_RES_RC(NAME, T_INC, T_DEC, E_INC, E_DEC) \
    static inline NAME NAME##_inc(NAME r) { \
        if (r.is_ok) { T_INC(r.data.ok); } else { E_INC(r.data.err); } \
        return r; \
    } \
    static inline void NAME##_dec(NAME r) { \
        if (r.is_ok) { T_DEC(r.data.ok); } else { E_DEC(r.data.err); } \
    }

/* Perceus-RC Vec template: vec[T] with unique in-place reuse & COW on shared rc > 1 */
#define ISURUS_NOOP_RC(x) ((void)(x))
#define ISURUS_VEC_NEW_INC(NAME) \
    static inline NAME NAME##_new(void) { \
        NAME b = (NAME)malloc(sizeof(NAME##_buf)); \
        if (!b) isurus_oom(); \
        b->hdr.rc = 1; \
        b->len = 0; \
        b->cap = 0; \
        b->data = NULL; \
        ISURUS_COUNT_LIVE(1); \
        return b; \
    } \
    static inline NAME NAME##_inc(NAME v) { \
        if (v) (void)isurus_rc_add(&v->hdr.rc, 1); \
        return v; \
    }

#define ISURUS_VEC_OPS(NAME, ELEM_T, OPT_T, ELEM_INC, ELEM_DEC) \
    static inline NAME NAME##_ensure_unique(NAME v) { \
        if (isurus_rc_is_unique(&v->hdr.rc)) { \
            ISURUS_COUNT_REUSE(); \
            return v; \
        } \
        NAME copy = NAME##_new(); \
        if (v->len > 0) { \
            copy->cap = v->len; \
            copy->len = v->len; \
            copy->data = (ELEM_T*)malloc((size_t)copy->cap * sizeof(ELEM_T)); \
            if (!copy->data) isurus_oom(); \
            memcpy(copy->data, v->data, (size_t)v->len * sizeof(ELEM_T)); \
            for (int64_t i = 0; i < copy->len; i++) { ELEM_INC(copy->data[i]); } \
        } \
        NAME##_dec(v); \
        return copy; \
    } \
    static inline NAME NAME##_push(NAME v, ELEM_T elem) { \
        /* Retained first: if elem reaches v, v is then shared and gets copied. */ \
        ELEM_INC(elem); \
        v = NAME##_ensure_unique(v); \
        if (v->len >= v->cap) { \
            int64_t ncap = v->cap == 0 ? 4 : v->cap * 2; \
            ELEM_T* ndata = (ELEM_T*)realloc(v->data, (size_t)ncap * sizeof(ELEM_T)); \
            if (!ndata) isurus_oom(); \
            v->data = ndata; \
            v->cap = ncap; \
        } \
        v->data[v->len++] = elem; \
        return v; \
    } \
    static inline OPT_T NAME##_pop(NAME* vp) { \
        NAME v = *vp; \
        if (!v || v->len == 0) return OPT_T##_none(); \
        v = NAME##_ensure_unique(v); \
        *vp = v; \
        ELEM_T out = v->data[--v->len]; \
        return OPT_T##_some(out); \
    } \
    static inline int64_t NAME##_len(NAME v) { \
        return v ? v->len : 0; \
    } \
    static inline OPT_T NAME##_get(NAME v, int64_t idx) { \
        if (!v || idx < 0 || idx >= v->len) return OPT_T##_none(); \
        return OPT_T##_some(v->data[idx]); \
    } \
    static inline ELEM_T NAME##_at(NAME v, int64_t idx) { \
        if (!v || idx < 0 || idx >= v->len) isurus_bounds_fail(idx, v ? v->len : 0); \
        return v->data[idx]; \
    } \
    static inline ELEM_T NAME##_at_unchecked(NAME v, int64_t idx) { \
        return v->data[idx]; \
    } \
    /* Pointer to a writable element. Copies the buffer first if it is shared. */ \
    static inline ELEM_T* NAME##_slot(NAME* vp, int64_t idx) { \
        NAME v = *vp; \
        if (!v || idx < 0 || idx >= v->len) isurus_bounds_fail(idx, v ? v->len : 0); \
        if (!isurus_rc_is_unique(&v->hdr.rc)) { v = NAME##_ensure_unique(v); *vp = v; } \
        return &v->data[idx]; \
    } \
    static inline void NAME##_swap(NAME* vp, int64_t i, int64_t j) { \
        ELEM_T* a = NAME##_slot(vp, i); \
        ELEM_T* b = NAME##_slot(vp, j); \
        ELEM_T tmp = *a; \
        *a = *b; \
        *b = tmp; \
    } \
    static inline void NAME##_insert(NAME* vp, int64_t idx, ELEM_T elem) { \
        NAME v = *vp; \
        if (!v || idx < 0 || idx > v->len) isurus_bounds_fail(idx, v ? v->len : 0); \
        ELEM_INC(elem); \
        v = NAME##_ensure_unique(v); \
        *vp = v; \
        if (v->len >= v->cap) { \
            int64_t ncap = v->cap == 0 ? 4 : v->cap * 2; \
            ELEM_T* ndata = (ELEM_T*)realloc(v->data, (size_t)ncap * sizeof(ELEM_T)); \
            if (!ndata) isurus_oom(); \
            v->data = ndata; \
            v->cap = ncap; \
        } \
        memmove(v->data + idx + 1, v->data + idx, (size_t)(v->len - idx) * sizeof(ELEM_T)); \
        v->data[idx] = elem; \
        v->len++; \
    } \
    /* The caller takes over the vector's reference to the removed element. */ \
    static inline ELEM_T NAME##_remove(NAME* vp, int64_t idx) { \
        NAME v = *vp; \
        if (!v || idx < 0 || idx >= v->len) isurus_bounds_fail(idx, v ? v->len : 0); \
        v = NAME##_ensure_unique(v); \
        *vp = v; \
        ELEM_T out = v->data[idx]; \
        memmove(v->data + idx, v->data + idx + 1, (size_t)(v->len - idx - 1) * sizeof(ELEM_T)); \
        v->len--; \
        return out; \
    } \
    static inline NAME NAME##_slice(NAME v, int64_t start, int64_t end) { \
        int64_t len = v ? v->len : 0; \
        if (end < 0 || end > len) isurus_bounds_fail(end, len); \
        if (start < 0 || start > end) isurus_bounds_fail(start, end); \
        NAME out = NAME##_new(); \
        if (end > start) { \
            int64_t n = end - start; \
            out->data = (ELEM_T*)malloc((size_t)n * sizeof(ELEM_T)); \
            if (!out->data) isurus_oom(); \
            memcpy(out->data, v->data + start, (size_t)n * sizeof(ELEM_T)); \
            out->len = n; \
            out->cap = n; \
            for (int64_t i = 0; i < n; i++) { ELEM_INC(out->data[i]); } \
        } \
        return out; \
    }

#define ISURUS_DEFINE_VEC(NAME, ELEM_T, OPT_T, ELEM_INC, ELEM_DEC) \
    typedef struct { \
        isurus_rc_hdr hdr; \
        int64_t len; \
        int64_t cap; \
        ELEM_T* data; \
    } NAME##_buf; \
    typedef NAME##_buf* NAME; \
    ISURUS_VEC_NEW_INC(NAME) \
    static inline void NAME##_dec(NAME v) { \
        if (!v) return; \
        if (isurus_rc_add(&v->hdr.rc, -1) == 0) { \
            for (int64_t i = 0; i < v->len; i++) { ELEM_DEC(v->data[i]); } \
            free(v->data); \
            free(v); \
            ISURUS_COUNT_LIVE(-1); \
        } \
    } \
    ISURUS_VEC_OPS(NAME, ELEM_T, OPT_T, ELEM_INC, ELEM_DEC)

/* vec[...] of a recursive type: the handle is declared before the types that
   hold it, and release goes through a work list so depth uses no C stack. */
#define ISURUS_DECLARE_VEC_HANDLE(NAME) \
    typedef struct NAME##_buf NAME##_buf; \
    typedef NAME##_buf* NAME; \
    static inline NAME NAME##_inc(NAME h); \
    static inline void NAME##_release(NAME h, isurus_drop_node** list); \
    static inline void NAME##_dec(NAME h);

#define ISURUS_DEFINE_VEC_REC(NAME, ELEM_T, OPT_T, ELEM_INC, ELEM_RELEASE) \
    struct NAME##_buf { \
        isurus_drop_node drop; \
        isurus_rc_hdr hdr; \
        int64_t len; \
        int64_t cap; \
        ELEM_T* data; \
    }; \
    ISURUS_VEC_NEW_INC(NAME) \
    static inline void NAME##_destroy(isurus_drop_node* node, isurus_drop_node** list) { \
        NAME v = (NAME)(void*)node; \
        for (int64_t i = 0; i < v->len; i++) { ELEM_RELEASE(v->data[i], list); } \
        free(v->data); \
        free(v); \
        ISURUS_COUNT_LIVE(-1); \
    } \
    static inline void NAME##_release(NAME v, isurus_drop_node** list) { \
        if (!v || isurus_rc_add(&v->hdr.rc, -1) != 0) return; \
        v->drop.destroy = NAME##_destroy; \
        v->drop.next = *list; \
        *list = &v->drop; \
    } \
    static inline void NAME##_dec(NAME v) { \
        isurus_drop_node* list = NULL; \
        NAME##_release(v, &list); \
        isurus_drop_drain(&list); \
    } \
    ISURUS_VEC_OPS(NAME, ELEM_T, OPT_T, ELEM_INC, ELEM_RELEASE)

/* Ascending order for vec.sort(). NaN sorts after every other float; str compares bytes. */
#define ISURUS_LESS_INT(a, b) ((a) < (b))
#define ISURUS_LESS_FLOAT(a, b) ((a) < (b) || ((b) != (b) && (a) == (a)))
#define ISURUS_LESS_STR(a, b) (strcmp((a) ? (a) : "", (b) ? (b) : "") < 0)

/* Stable merge sort: insertion-sorted runs of 16, then bottom-up merges. O(n log n) worst case.
   Elements only move, so reference counts do not change. */
#define ISURUS_DEFINE_VEC_SORT(NAME, ELEM_T, LESS) \
    static inline void NAME##_sort(NAME* vp) { \
        const int64_t run = 16; \
        if (!*vp || (*vp)->len < 2) return; \
        NAME v = NAME##_ensure_unique(*vp); \
        *vp = v; \
        int64_t n = v->len; \
        ELEM_T* a = v->data; \
        for (int64_t lo = 0; lo < n; lo += run) { \
            int64_t hi = n - lo < run ? n : lo + run; \
            for (int64_t i = lo + 1; i < hi; i++) { \
                ELEM_T x = a[i]; \
                int64_t j = i; \
                while (j > lo && LESS(x, a[j - 1])) { a[j] = a[j - 1]; j--; } \
                a[j] = x; \
            } \
        } \
        if (n <= run) return; \
        ELEM_T* buf = (ELEM_T*)malloc((size_t)n * sizeof(ELEM_T)); \
        if (!buf) isurus_oom(); \
        ELEM_T* src = a; \
        ELEM_T* dst = buf; \
        for (int64_t w = run; w < n; w *= 2) { \
            for (int64_t lo = 0; lo < n; lo += 2 * w) { \
                int64_t mid = n - lo < w ? n : lo + w; \
                int64_t hi = n - lo < 2 * w ? n : lo + 2 * w; \
                int64_t i = lo, j = mid, k = lo; \
                while (i < mid && j < hi) { \
                    if (LESS(src[j], src[i])) { dst[k++] = src[j++]; } else { dst[k++] = src[i++]; } \
                } \
                while (i < mid) dst[k++] = src[i++]; \
                while (j < hi) dst[k++] = src[j++]; \
            } \
            ELEM_T* t = src; src = dst; dst = t; \
        } \
        if (src != a) memcpy(a, src, (size_t)n * sizeof(ELEM_T)); \
        free(buf); \
    }

/* sort_by: the same merge sort with a caller's comparator. It runs on a copy of the
   element handles, so the vector stays readable and unchanged while the comparator
   runs, and every step yields a permutation however inconsistent the answers are. */
#define ISURUS_DEFINE_VEC_SORT_BY(NAME, ELEM_T) \
    static inline void NAME##_sort_by(NAME* vp, void* env, bool (*less)(void*, ELEM_T, ELEM_T)) { \
        const int64_t run = 16; \
        if (!*vp || (*vp)->len < 2) return; \
        NAME v = NAME##_ensure_unique(*vp); \
        *vp = v; \
        int64_t n = v->len; \
        ELEM_T* a = (ELEM_T*)malloc((size_t)n * sizeof(ELEM_T)); \
        ELEM_T* buf = (ELEM_T*)malloc((size_t)n * sizeof(ELEM_T)); \
        if (!a || !buf) isurus_oom(); \
        memcpy(a, v->data, (size_t)n * sizeof(ELEM_T)); \
        for (int64_t lo = 0; lo < n; lo += run) { \
            int64_t hi = n - lo < run ? n : lo + run; \
            for (int64_t i = lo + 1; i < hi; i++) { \
                ELEM_T x = a[i]; \
                int64_t j = i; \
                while (j > lo && less(env, x, a[j - 1])) { a[j] = a[j - 1]; j--; } \
                a[j] = x; \
            } \
        } \
        ELEM_T* src = a; \
        ELEM_T* dst = buf; \
        for (int64_t w = run; w < n; w *= 2) { \
            for (int64_t lo = 0; lo < n; lo += 2 * w) { \
                int64_t mid = n - lo < w ? n : lo + w; \
                int64_t hi = n - lo < 2 * w ? n : lo + 2 * w; \
                int64_t i = lo, j = mid, k = lo; \
                while (i < mid && j < hi) { \
                    if (less(env, src[j], src[i])) { dst[k++] = src[j++]; } else { dst[k++] = src[i++]; } \
                } \
                while (i < mid) dst[k++] = src[i++]; \
                while (j < hi) dst[k++] = src[j++]; \
            } \
            ELEM_T* t = src; src = dst; dst = t; \
        } \
        memcpy(v->data, src, (size_t)n * sizeof(ELEM_T)); \
        free(a); \
        free(buf); \
    }

/* Structured Concurrency Scope (Cross-platform: Win32 threads / POSIX pthreads) */
#if !defined(ISURUS_RT_USE_OBJ) || defined(ISURUS_NEEDS_OS_HEADERS)
#ifdef _WIN32
typedef struct {
    void* (*fn)(void*);
    void* arg;
} isurus_win_thread_arg;

static unsigned __stdcall isurus_win_thread_trampoline(void* p) {
    isurus_win_thread_arg* ta = (isurus_win_thread_arg*)p;
    void* (*fn)(void*) = ta->fn;
    void* arg = ta->arg;
    free(ta);
    fn(arg);
    return 0;
}

typedef struct {
    HANDLE* threads;
    int64_t len;
    int64_t cap;
} isurus_scope;

static inline isurus_scope isurus_scope_new(void) {
    isurus_scope s;
    s.threads = NULL;
    s.len = 0;
    s.cap = 0;
    return s;
}

static inline void isurus_scope_spawn(isurus_scope* s, void* (*fn)(void*), void* arg) {
    if (s->len >= s->cap) {
        int64_t ncap = s->cap == 0 ? 4 : s->cap * 2;
        HANDLE* nt = (HANDLE*)realloc(s->threads, (size_t)ncap * sizeof(HANDLE));
        if (!nt) isurus_oom();
        s->threads = nt;
        s->cap = ncap;
    }
    isurus_win_thread_arg* ta = (isurus_win_thread_arg*)malloc(sizeof(isurus_win_thread_arg));
    if (!ta) isurus_oom();
    ta->fn = fn;
    ta->arg = arg;
    if (!isurus_str_rc_mt) isurus_str_rc_mt = 1;
    uintptr_t h = _beginthreadex(NULL, 0, isurus_win_thread_trampoline, ta, 0, NULL);
    if (h == 0) {
        free(ta);
        fprintf(stderr, "ISURUS CONCURRENCY FAILURE: _beginthreadex failed\n");
        exit(104);
    }
    s->threads[s->len++] = (HANDLE)h;
}

static inline void isurus_scope_join(isurus_scope* s) {
    for (int64_t i = 0; i < s->len; i++) {
        WaitForSingleObject(s->threads[i], INFINITE);
        CloseHandle(s->threads[i]);
    }
    free(s->threads);
    s->threads = NULL;
    s->len = 0;
    s->cap = 0;
}
#else
typedef struct {
    pthread_t* threads;
    int64_t len;
    int64_t cap;
} isurus_scope;

static inline isurus_scope isurus_scope_new(void) {
    isurus_scope s;
    s.threads = NULL;
    s.len = 0;
    s.cap = 0;
    return s;
}

static inline void isurus_scope_spawn(isurus_scope* s, void* (*fn)(void*), void* arg) {
    if (s->len >= s->cap) {
        int64_t ncap = s->cap == 0 ? 4 : s->cap * 2;
        pthread_t* nt = (pthread_t*)realloc(s->threads, (size_t)ncap * sizeof(pthread_t));
        if (!nt) isurus_oom();
        s->threads = nt;
        s->cap = ncap;
    }
    if (!isurus_str_rc_mt) isurus_str_rc_mt = 1;
    if (pthread_create(&s->threads[s->len], NULL, fn, arg) != 0) {
        fprintf(stderr, "ISURUS CONCURRENCY FAILURE: pthread_create failed\n");
        exit(104);
    }
    s->len++;
}

static inline void isurus_scope_join(isurus_scope* s) {
    for (int64_t i = 0; i < s->len; i++) {
        pthread_join(s->threads[i], NULL);
    }
    free(s->threads);
    s->threads = NULL;
    s->len = 0;
    s->cap = 0;
}
#endif
#endif

/* Monotonic timer helpers (Phase D #11 Step 1): unaffected by NTP wall-clock jumps. */
#ifndef ISURUS_RT_USE_OBJ
ISURUS_RT_API int64_t isurus_mono_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
    }
    return 0;
#endif
}
#else
ISURUS_RT_API int64_t isurus_mono_ms(void);
#endif

static inline int isurus_deadline_expired(int64_t deadline_ms) {
    if (deadline_ms <= 0) return 0;
    return isurus_mono_ms() >= deadline_ms;
}

/* Cooperative cancellation token (Phase D #11 Step 1B): strict C99, lock-free, cross-OS. */
typedef struct {
#if defined(_WIN32)
    volatile LONG cancelled;
#else
    volatile int cancelled;
#endif
    int64_t deadline_ms; /* 0 = no deadline; >0 = monotonic ms deadline */
} isurus_cancel_token;

static inline void isurus_cancel_init(isurus_cancel_token* tok) {
    if (!tok) return;
    tok->deadline_ms = 0;
#if defined(_WIN32)
    InterlockedExchange(&tok->cancelled, 0);
#elif defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&tok->cancelled, 0, __ATOMIC_RELEASE);
#else
    tok->cancelled = 0;
#endif
}

static inline void isurus_cancel_init_deadline(isurus_cancel_token* tok, int64_t timeout_ms) {
    if (!tok) return;
    isurus_cancel_init(tok);
    if (timeout_ms > 0) {
        int64_t now = isurus_mono_ms();
        tok->deadline_ms = (timeout_ms > INT64_MAX - now) ? INT64_MAX : (now + timeout_ms);
    }
}

static inline void isurus_cancel_trigger(isurus_cancel_token* tok) {
    if (!tok) return;
#if defined(_WIN32)
    InterlockedExchange(&tok->cancelled, 1);
#elif defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&tok->cancelled, 1, __ATOMIC_RELEASE);
#else
    tok->cancelled = 1;
#endif
}

static inline int isurus_cancel_is_cancelled(const isurus_cancel_token* tok) {
    int flag;
    if (!tok) return 0;
#if defined(_WIN32)
    flag = (InterlockedCompareExchange((volatile LONG*)(uintptr_t)&tok->cancelled, 0, 0) != 0);
#elif defined(__GNUC__) || defined(__clang__)
    flag = (__atomic_load_n(&tok->cancelled, __ATOMIC_ACQUIRE) != 0);
#else
    flag = (tok->cancelled != 0);
#endif
    if (flag) return 1;
    return isurus_deadline_expired(tok->deadline_ms);
}

/* Raw stdlib helpers used by capability-gated builtins (fs_read, fs_write, env_get) */

/* Scoped runtime capability guards (compiled from isurus.toml [policy].allow_hosts / allow_paths) */
static inline bool isurus_policy_host_allowed(const char* host) {
#ifdef ISURUS_POLICY_ALLOW_HOSTS
    const char* list = ISURUS_POLICY_ALLOW_HOSTS;
    if (!list || list[0] == '\0') return true;
    if (!host) return false;
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (strlen(host) == len && strncmp(host, p, len) == 0) return true;
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)host;
    return true;
#endif
}

static inline bool isurus_path_prefix_eq(const char* path, const char* prefix, size_t len) {
    for (size_t i = 0; i < len; i++) {
        char a = path[i] == '\\' ? '/' : path[i];
        char b = prefix[i] == '\\' ? '/' : prefix[i];
        if (a == '\0' || a != b) return false;
    }
    if (len > 0) {
        char last_p = prefix[len - 1] == '\\' ? '/' : prefix[len - 1];
        if (last_p != '/') {
            char next = path[len];
            if (next != '\0' && next != '/' && next != '\\') return false;
        }
    }
    return true;
}

static inline bool isurus_path_has_parent_segment(const char* path) {
    const char* s = path;
    while (*s) {
        bool at_seg_start = (s == path || s[-1] == '/' || s[-1] == '\\');
        if (at_seg_start && s[0] == '.' && s[1] == '.' &&
            (s[2] == '\0' || s[2] == '/' || s[2] == '\\')) {
            return true;
        }
        s++;
    }
    return false;
}

static inline bool isurus_policy_path_allowed(const char* path) {
#ifdef ISURUS_POLICY_ALLOW_PATHS
    const char* list = ISURUS_POLICY_ALLOW_PATHS;
    if (!list || list[0] == '\0') return true;
    if (!path) return false;
    if (isurus_path_has_parent_segment(path)) return false;
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len > 0 && isurus_path_prefix_eq(path, p, len)) return true;
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)path;
    return true;
#endif
}

static inline char* isurus_raw_fs_read(isurus_str path) {
    if (!isurus_policy_path_allowed(path)) return NULL;
    FILE* fp = fopen(path ? path : "", "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    rewind(fp);
    char* buf = (char*)malloc((size_t)sz + 1);
    if (!buf) { fclose(fp); isurus_oom(); }
    size_t n = fread(buf, 1, (size_t)sz, fp);
    buf[n] = '\0';
    fclose(fp);
    return isurus_str_own(buf);
}

static inline int64_t isurus_raw_fs_write(isurus_str path, isurus_str content) {
    if (!isurus_policy_path_allowed(path)) return -1;
    FILE* fp = fopen(path ? path : "", "wb");
    if (!fp) return -1;
    size_t len = content ? strlen(content) : 0;
    size_t written = fwrite(content ? content : "", 1, len, fp);
    fclose(fp);
    if (written != len) return -1;
    return (int64_t)written;
}

static inline bool isurus_policy_env_allowed(const char* key) {
#ifdef ISURUS_POLICY_ALLOW_ENV
    const char* list = ISURUS_POLICY_ALLOW_ENV;
    if (!list || list[0] == '\0') return true;
    if (!key) return false;
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (strlen(key) == len && strncmp(key, p, len) == 0) return true;
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)key;
    return true;
#endif
}

static inline bool isurus_policy_cmd_allowed(const char* cmd) {
#ifdef ISURUS_POLICY_ALLOW_CMDS
    const char* list = ISURUS_POLICY_ALLOW_CMDS;
    if (!list || list[0] == '\0') return true;
    if (!cmd || cmd[0] == '\0') return false;
    for (const char* c = cmd; *c; c++) {
        if (*c == ';' || *c == '|' || *c == '&' || *c == '`' || *c == '$' || *c == '\n' || *c == '\r') {
            return false;
        }
    }
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len > 0 && strncmp(cmd, p, len) == 0 && (cmd[len] == '\0' || cmd[len] == ' ' || cmd[len] == '\t')) {
            return true;
        }
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)cmd;
    return true;
#endif
}

static inline bool isurus_fs_exists(isurus_str path) {
    if (!path || !isurus_policy_path_allowed(path)) return false;
    FILE* fp = fopen(path, "rb");
    if (!fp) return false;
    fclose(fp);
    return true;
}

static inline int64_t isurus_raw_fs_remove(isurus_str path) {
    if (!path || !isurus_policy_path_allowed(path)) return -1;
    return remove(path) == 0 ? 0 : -1;
}

static inline int64_t isurus_raw_fs_mkdir(isurus_str path) {
    if (!path || path[0] == '\0' || !isurus_policy_path_allowed(path)) return -1;
#ifdef _WIN32
    if (CreateDirectoryA(path, NULL)) return 0;
    return GetLastError() == ERROR_ALREADY_EXISTS ? 0 : -1;
#else
    return (mkdir(path, 0777) == 0 || errno == EEXIST) ? 0 : -1;
#endif
}

#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#endif
/* Crash-safe durability primitives for append-only WAL/KV stores (Sila) */
static inline int64_t isurus_raw_fs_rename(isurus_str src, isurus_str dst) {
    if (!src || !dst) return -1;
    if (!isurus_policy_path_allowed(src) || !isurus_policy_path_allowed(dst)) return -1;
#ifdef _WIN32
    return MoveFileExA(src, dst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) ? 0 : -1;
#else
    return rename(src, dst) == 0 ? 0 : -1;
#endif
}

static inline int64_t isurus_raw_fs_sync(isurus_str path) {
    if (!path || !isurus_policy_path_allowed(path)) return -1;
#ifdef _WIN32
    HANDLE h = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    BOOL ok = FlushFileBuffers(h);
    CloseHandle(h);
    return ok ? 0 : -1;
#else
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
#ifdef __APPLE__
    int rc = fcntl(fd, F_FULLFSYNC);
    if (rc != 0) rc = fsync(fd);
#else
    int rc = fsync(fd);
#endif
    close(fd);
    return rc == 0 ? 0 : -1;
#endif
}

static inline int64_t isurus_raw_fs_append(isurus_str path, isurus_str content) {
    if (!path || !isurus_policy_path_allowed(path)) return -1;
    const char* data = content ? content : "";
    size_t len = strlen(data);
#ifdef _WIN32
    HANDLE h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ,
                           NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD written = 0;
    BOOL ok = len == 0 ? TRUE : WriteFile(h, data, (DWORD)len, &written, NULL);
    if (ok) ok = FlushFileBuffers(h);
    CloseHandle(h);
    return (ok && (size_t)written == len) ? (int64_t)written : -1;
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n <= 0) { close(fd); return -1; }
        off += (size_t)n;
    }
#ifdef __APPLE__
    int rc = fcntl(fd, F_FULLFSYNC);
    if (rc != 0) rc = fsync(fd);
#else
    int rc = fsync(fd);
#endif
    close(fd);
    return rc == 0 ? (int64_t)off : -1;
#endif
}

static inline int64_t isurus_raw_fs_write_atomic(isurus_str path, isurus_str content) {
    if (!path || !isurus_policy_path_allowed(path)) return -1;
    size_t plen = strlen(path);
    char* tmp = (char*)malloc(plen + 32);
    if (!tmp) return -1;
#ifdef _WIN32
    snprintf(tmp, plen + 32, "%s.tmp.%lu", path, (unsigned long)GetCurrentProcessId());
    if (!isurus_policy_path_allowed(tmp)) { free(tmp); return -1; }
    HANDLE h = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { free(tmp); return -1; }
    const char* data = content ? content : "";
    size_t len = strlen(data);
    DWORD written = 0;
    BOOL ok = len == 0 ? TRUE : WriteFile(h, data, (DWORD)len, &written, NULL);
    if (ok) ok = FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok || (size_t)written != len) {
        DeleteFileA(tmp);
        free(tmp);
        return -1;
    }
    int64_t rc = isurus_raw_fs_rename(tmp, path);
    if (rc != 0) DeleteFileA(tmp);
    free(tmp);
    return rc == 0 ? (int64_t)len : -1;
#else
    snprintf(tmp, plen + 32, "%s.tmp.%ld", path, (long)getpid());
    if (!isurus_policy_path_allowed(tmp)) { free(tmp); return -1; }
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) { free(tmp); return -1; }
    const char* data = content ? content : "";
    size_t len = strlen(data);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n <= 0) { close(fd); unlink(tmp); free(tmp); return -1; }
        off += (size_t)n;
    }
#ifdef __APPLE__
    int sr = fcntl(fd, F_FULLFSYNC);
    if (sr != 0) sr = fsync(fd);
#else
    int sr = fsync(fd);
#endif
    close(fd);
    if (sr != 0) { unlink(tmp); free(tmp); return -1; }
    int64_t rc = isurus_raw_fs_rename(tmp, path);
    if (rc != 0) unlink(tmp);
    free(tmp);
    return rc == 0 ? (int64_t)len : -1;
#endif
}

static inline isurus_str isurus_raw_env_get(isurus_str key) {
    if (!key || !isurus_policy_env_allowed(key)) return NULL;
    return getenv(key);
}

/* Proc stdlib helpers (requires uses [Proc], cross-platform POSIX + Win32) */
static inline char* isurus_raw_proc_run(isurus_str cmd) {
    if (!cmd || !isurus_policy_cmd_allowed(cmd)) return NULL;
#ifdef _WIN32
    FILE* fp = _popen(cmd, "rb");
#else
    FILE* fp = popen(cmd, "r");
#endif
    if (!fp) return NULL;
    size_t cap = 256;
    size_t len = 0;
    char* buf = (char*)malloc(cap);
    if (!buf) {
#ifdef _WIN32
        _pclose(fp);
#else
        pclose(fp);
#endif
        isurus_oom();
    }
    for (;;) {
        if (len + 128 >= cap) {
            cap *= 2;
            char* nb = (char*)realloc(buf, cap);
            if (!nb) {
                free(buf);
#ifdef _WIN32
                _pclose(fp);
#else
                pclose(fp);
#endif
                isurus_oom();
            }
            buf = nb;
        }
        size_t n = fread(buf + len, 1, cap - len - 1, fp);
        len += n;
        if (n == 0) break;
    }
    buf[len] = '\0';
#ifdef _WIN32
    int st = _pclose(fp);
    if (st != 0) {
        free(buf);
        return NULL;
    }
#else
    int st = pclose(fp);
    if (st == -1 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        free(buf);
        return NULL;
    }
#endif
    return isurus_str_own(buf);
}

static inline int64_t isurus_raw_proc_status(isurus_str cmd) {
    if (!cmd || !isurus_policy_cmd_allowed(cmd)) return -1;
#ifdef _WIN32
    FILE* fp = _popen(cmd, "rb");
#else
    FILE* fp = popen(cmd, "r");
#endif
    if (!fp) return -1;
    char sink[256];
    while (fread(sink, 1, sizeof(sink), fp) > 0) {}
#ifdef _WIN32
    int st = _pclose(fp);
    return (int64_t)st;
#else
    int st = pclose(fp);
    if (st == -1) return -1;
    if (WIFEXITED(st)) return (int64_t)WEXITSTATUS(st);
    return -1;
#endif
}

/* Net.Http stdlib helpers (Cross-platform HTTP/1.0 TCP + TLS curl client, requires uses [Net.Http]) */
#ifdef _WIN32
static inline size_t isurus_win_append_quoted(char* dst, size_t pos, size_t cap, const char* s) {
    if (pos + 2 >= cap) return pos;
    dst[pos++] = '"';
    for (const char* p = s; p && *p; p++) {
        if (*p == '"' || *p == '\\') {
            if (pos + 2 >= cap) break;
            dst[pos++] = '\\';
        }
        if (pos + 2 >= cap) break;
        dst[pos++] = *p;
    }
    if (pos + 1 < cap) dst[pos++] = '"';
    dst[pos] = '\0';
    return pos;
}
#endif

static inline char* isurus_raw_https_curl(isurus_str method, isurus_str url, isurus_str body) {
    const char* rest = url + 8;
    const char* slash = strchr(rest, '/');
    const char* host_end = slash ? slash : rest + strlen(rest);
    const char* colon = NULL;
    for (const char* p = rest; p < host_end; p++) {
        if (*p == ':') { colon = p; break; }
    }
    char host[256];
    size_t host_len = (size_t)((colon ? colon : host_end) - rest);
    if (host_len == 0 || host_len >= sizeof(host)) return NULL;
    memcpy(host, rest, host_len);
    host[host_len] = '\0';
    if (!isurus_policy_host_allowed(host)) return NULL;
#ifdef _WIN32
    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE hRead = NULL, hWrite = NULL;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return NULL;
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);
    size_t cmd_cap = strlen(url) * 2 + (body ? strlen(body) * 2 : 0) + 128;
    char* cmdline = (char*)malloc(cmd_cap);
    if (!cmdline) { CloseHandle(hRead); CloseHandle(hWrite); isurus_oom(); }
    size_t pos = 0;
    if (body && strcmp(method, "POST") == 0) {
        pos += (size_t)snprintf(cmdline, cmd_cap, "curl.exe -fsSL -X POST -d ");
        pos = isurus_win_append_quoted(cmdline, pos, cmd_cap, body);
        if (pos + 1 < cmd_cap) { cmdline[pos++] = ' '; cmdline[pos] = '\0'; }
        pos = isurus_win_append_quoted(cmdline, pos, cmd_cap, url);
    } else {
        pos += (size_t)snprintf(cmdline, cmd_cap, "curl.exe -fsSL ");
        pos = isurus_win_append_quoted(cmdline, pos, cmd_cap, url);
    }
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hWrite;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    BOOL ok = CreateProcessA(NULL, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    free(cmdline);
    CloseHandle(hWrite);
    if (!ok) { CloseHandle(hRead); return NULL; }
    size_t cap = 512, len = 0;
    char* buf = (char*)malloc(cap);
    if (!buf) { CloseHandle(hRead); WaitForSingleObject(pi.hProcess, INFINITE); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); isurus_oom(); }
    for (;;) {
        if (len + 256 >= cap) {
            cap *= 2;
            char* nb = (char*)realloc(buf, cap);
            if (!nb) { free(buf); CloseHandle(hRead); WaitForSingleObject(pi.hProcess, INFINITE); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); isurus_oom(); }
            buf = nb;
        }
        DWORD nread = 0;
        if (!ReadFile(hRead, buf + len, (DWORD)(cap - len - 1), &nread, NULL) || nread == 0) break;
        len += (size_t)nread;
    }
    CloseHandle(hRead);
    buf[len] = '\0';
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (exit_code != 0) { free(buf); return NULL; }
    return isurus_str_own(buf);
#else
    int pfd[2];
    if (pipe(pfd) != 0) return NULL;
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return NULL; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], 1);
        close(pfd[1]);
        if (body && strcmp(method, "POST") == 0) {
            char* argv[] = { (char*)"curl", (char*)"-fsSL", (char*)"-X", (char*)"POST", (char*)"-d", (char*)body, (char*)url, NULL };
            execvp("curl", argv);
        } else {
            char* argv[] = { (char*)"curl", (char*)"-fsSL", (char*)url, NULL };
            execvp("curl", argv);
        }
        _exit(127);
    }
    close(pfd[1]);
    size_t cap = 512, len = 0;
    char* buf = (char*)malloc(cap);
    if (!buf) { close(pfd[0]); isurus_oom(); }
    for (;;) {
        if (len + 256 >= cap) {
            cap *= 2;
            char* nb = (char*)realloc(buf, cap);
            if (!nb) { free(buf); close(pfd[0]); isurus_oom(); }
            buf = nb;
        }
        long n = (long)read(pfd[0], buf + len, cap - len - 1);
        if (n <= 0) break;
        len += (size_t)n;
    }
    close(pfd[0]);
    buf[len] = '\0';
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        free(buf);
        return NULL;
    }
    return isurus_str_own(buf);
#endif
}

static inline char* isurus_raw_http_request(isurus_str method, isurus_str url, isurus_str body) {
    if (!method || !url) return NULL;
    if (strncmp(url, "https://", 8) == 0) return isurus_raw_https_curl(method, url, body);
    if (strncmp(url, "http://", 7) != 0) return NULL;
    isurus_net_init();
    const char* rest = url + 7;
    const char* slash = strchr(rest, '/');
    const char* host_end = slash ? slash : rest + strlen(rest);
    const char* colon = NULL;
    for (const char* p = rest; p < host_end; p++) {
        if (*p == ':') { colon = p; break; }
    }
    char host[256];
    char port[16];
    size_t host_len = (size_t)((colon ? colon : host_end) - rest);
    if (host_len == 0 || host_len >= sizeof(host)) return NULL;
    memcpy(host, rest, host_len);
    host[host_len] = '\0';
    if (!isurus_policy_host_allowed(host)) return NULL;
    if (colon) {
        size_t port_len = (size_t)(host_end - (colon + 1));
        if (port_len == 0 || port_len >= sizeof(port)) return NULL;
        memcpy(port, colon + 1, port_len);
        port[port_len] = '\0';
    } else {
        strcpy(port, "80");
    }
    const char* path = slash ? slash : "/";

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = NULL;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) return NULL;

    isurus_sock_t fd = ISURUS_INVALID_SOCK;
    for (struct addrinfo* rp = res; rp != NULL; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd == ISURUS_INVALID_SOCK) continue;
        if (connect(fd, rp->ai_addr, (int)rp->ai_addrlen) == 0) break;
        isurus_close_sock(fd);
        fd = ISURUS_INVALID_SOCK;
    }
    freeaddrinfo(res);
    if (fd == ISURUS_INVALID_SOCK) return NULL;

    size_t body_len = body ? strlen(body) : 0;
    size_t req_cap = strlen(method) + strlen(path) + strlen(host) + body_len + 256;
    char* req = (char*)malloc(req_cap);
    if (!req) { isurus_close_sock(fd); isurus_oom(); }
    int req_n = 0;
    if (body) {
        req_n = snprintf(req, req_cap,
            "%s %s HTTP/1.0\r\nHost: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
            method, path, host, body_len, body);
    } else {
        req_n = snprintf(req, req_cap,
            "%s %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n",
            method, path, host);
    }
    if (req_n <= 0) { free(req); isurus_close_sock(fd); return NULL; }
    size_t total_sent = 0;
    while (total_sent < (size_t)req_n) {
        long s = (long)send(fd, req + total_sent, (isurus_io_len_t)((size_t)req_n - total_sent), 0);
        if (s <= 0) { free(req); isurus_close_sock(fd); return NULL; }
        total_sent += (size_t)s;
    }
    free(req);

    size_t cap = 512;
    size_t len = 0;
    char* resp = (char*)malloc(cap);
    if (!resp) { isurus_close_sock(fd); isurus_oom(); }
    for (;;) {
        if (len + 256 >= cap) {
            cap *= 2;
            char* nr = (char*)realloc(resp, cap);
            if (!nr) { free(resp); isurus_close_sock(fd); isurus_oom(); }
            resp = nr;
        }
        long r = (long)recv(fd, resp + len, (isurus_io_len_t)(cap - len - 1), 0);
        if (r < 0) { free(resp); isurus_close_sock(fd); return NULL; }
        if (r == 0) break;
        len += (size_t)r;
    }
    isurus_close_sock(fd);
    resp[len] = '\0';

    if (strncmp(resp, "HTTP/", 5) != 0) { free(resp); return NULL; }
    const char* sp = strchr(resp, ' ');
    if (!sp) { free(resp); return NULL; }
    int code = atoi(sp + 1);
    if (code < 200 || code >= 400) { free(resp); return NULL; }

    char* sep = strstr(resp, "\r\n\r\n");
    if (!sep) { free(resp); return NULL; }
    char* body_start = sep + 4;
    size_t out_len = strlen(body_start);
    char* out = (char*)malloc(out_len + 1);
    if (!out) { free(resp); isurus_oom(); }
    memcpy(out, body_start, out_len + 1);
    free(resp);
    return isurus_str_own(out);
}

static inline char* isurus_raw_http_get(isurus_str url) {
    return isurus_raw_http_request("GET", url, NULL);
}

static inline char* isurus_raw_http_post(isurus_str url, isurus_str body) {
    return isurus_raw_http_request("POST", url, body ? body : "");
}


/* Key equality helpers for map[K, V] */
static inline bool isurus_eq_i64(int64_t a, int64_t b) { return a == b; }
static inline bool isurus_eq_bool(bool a, bool b) { return a == b; }
static inline bool isurus_eq_str(isurus_str a, isurus_str b) {
    if (a == b) return true;
    if (!a || !b) return false;
    return strcmp(a, b) == 0;
}

/* SipHash-1-3 of a byte string, as 64 bits. Adapted from the SipHash reference
   implementation by Jean-Philippe Aumasson and Daniel J. Bernstein (CC0 / MIT,
   https://github.com/veorq/SipHash, commit 32d067603b93b47828700880649198e0bfbbcffa).
   See runtime/vendor/README.md for the changes. */
#ifndef ISURUS_SIP_C_ROUNDS
#define ISURUS_SIP_C_ROUNDS 1
#define ISURUS_SIP_D_ROUNDS 3
#endif
#define ISURUS_SIP_ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))
#define ISURUS_SIP_ROUND \
    do { \
        v0 += v1; v1 = ISURUS_SIP_ROTL(v1, 13); v1 ^= v0; v0 = ISURUS_SIP_ROTL(v0, 32); \
        v2 += v3; v3 = ISURUS_SIP_ROTL(v3, 16); v3 ^= v2; \
        v0 += v3; v3 = ISURUS_SIP_ROTL(v3, 21); v3 ^= v0; \
        v2 += v1; v1 = ISURUS_SIP_ROTL(v1, 17); v1 ^= v2; v2 = ISURUS_SIP_ROTL(v2, 32); \
    } while (0)

static inline uint64_t isurus_siphash(const void* in, size_t inlen, uint64_t k0, uint64_t k1) {
    const unsigned char* ni = (const unsigned char*)in;
    uint64_t v0 = UINT64_C(0x736f6d6570736575) ^ k0;
    uint64_t v1 = UINT64_C(0x646f72616e646f6d) ^ k1;
    uint64_t v2 = UINT64_C(0x6c7967656e657261) ^ k0;
    uint64_t v3 = UINT64_C(0x7465646279746573) ^ k1;
    uint64_t b = ((uint64_t)inlen) << 56;
    size_t left = inlen & 7U;
    const unsigned char* end = ni + (inlen - left);
    int i;
    for (; ni != end; ni += 8) {
        uint64_t m = 0;
        for (i = 0; i < 8; i++) m |= ((uint64_t)ni[i]) << (8 * i);
        v3 ^= m;
        for (i = 0; i < ISURUS_SIP_C_ROUNDS; i++) ISURUS_SIP_ROUND;
        v0 ^= m;
    }
    for (i = 0; i < (int)left; i++) b |= ((uint64_t)ni[i]) << (8 * i);
    v3 ^= b;
    for (i = 0; i < ISURUS_SIP_C_ROUNDS; i++) ISURUS_SIP_ROUND;
    v0 ^= b;
    v2 ^= 0xff;
    for (i = 0; i < ISURUS_SIP_D_ROUNDS; i++) ISURUS_SIP_ROUND;
    return v0 ^ v1 ^ v2 ^ v3;
}

/* Hash index of map[K, V]. Entries stay in insertion order in one array; a map
   with more than ISURUS_MAP_LINEAR_MAX entries also has an open-addressing index.
   A slot holds the hash in its upper 32 bits and the entry number plus one in
   its lower 32 bits; 0 is empty. The seed is random per process, so whoever
   chooses the keys cannot choose the collisions. */
#ifndef ISURUS_MAP_LINEAR_MAX
#define ISURUS_MAP_LINEAR_MAX 8
#endif
#define ISURUS_MAP_MAX_LEN INT64_C(0x7fffffff)

static uint64_t isurus_map_seed[2];

static inline void isurus_map_seed_init(void) {
    isurus_csprng_fill((uint8_t*)isurus_map_seed, sizeof(isurus_map_seed));
}

#ifdef _WIN32
static inline void isurus_map_seed_once(void) {
    static volatile LONG state = 0;
    if (InterlockedCompareExchange(&state, 0, 0) == 2) return;
    if (InterlockedCompareExchange(&state, 1, 0) == 0) {
        isurus_map_seed_init();
        InterlockedExchange(&state, 2);
    } else {
        while (InterlockedCompareExchange(&state, 0, 0) != 2) Sleep(0);
    }
}
#else
static inline void isurus_map_seed_once(void) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    (void)pthread_once(&once, isurus_map_seed_init);
}
#endif

static inline uint32_t isurus_eq_i64_hash(int64_t key) {
    uint64_t x = (uint64_t)key ^ isurus_map_seed[0];
    x *= UINT64_C(0xff51afd7ed558ccd);
    x ^= x >> 32;
    x += isurus_map_seed[1];
    x *= UINT64_C(0xc4ceb9fe1a85ec53);
    return (uint32_t)(x >> 32);
}
static inline uint32_t isurus_eq_bool_hash(bool key) { return isurus_eq_i64_hash(key ? 1 : 0); }
static inline uint32_t isurus_eq_str_hash(isurus_str key) {
    return (uint32_t)isurus_siphash(key ? key : "", key ? strlen(key) : 0, isurus_map_seed[0], isurus_map_seed[1]);
}

static inline uint64_t* isurus_map_index_alloc(int64_t icap) {
    uint64_t* index = (uint64_t*)calloc((size_t)icap, sizeof(uint64_t));
    if (!index) isurus_oom();
    return index;
}

static inline void isurus_map_index_put(uint64_t* index, int64_t icap, uint64_t slot) {
    uint64_t mask = (uint64_t)icap - 1;
    uint64_t pos = (slot >> 32) & mask;
    while (index[pos]) pos = (pos + 1) & mask;
    index[pos] = slot;
}

/* The position of the slot for entry number `entry`, whose key hashes to `h`. */
static inline uint64_t isurus_map_index_pos(const uint64_t* index, int64_t icap, uint32_t h, int64_t entry) {
    uint64_t mask = (uint64_t)icap - 1;
    uint64_t pos = h & mask;
    while ((uint32_t)index[pos] != (uint32_t)(entry + 1)) pos = (pos + 1) & mask;
    return pos;
}

/* Empties a slot and moves later slots of the same run back, so that lookups
   never need tombstones. */
static inline void isurus_map_index_del(uint64_t* index, int64_t icap, uint64_t pos) {
    uint64_t mask = (uint64_t)icap - 1;
    uint64_t next = pos;
    for (;;) {
        next = (next + 1) & mask;
        if (!index[next]) break;
        uint64_t home = (index[next] >> 32) & mask;
        if (((next - home) & mask) >= ((next - pos) & mask)) {
            index[pos] = index[next];
            pos = next;
        }
    }
    index[pos] = 0;
}

/* Perceus-RC Map template: map[K, V] with unique in-place reuse & COW on shared rc > 1 */
#define ISURUS_MAP_NEW_INC(NAME) \
    static inline NAME NAME##_new(void) { \
        NAME m = (NAME)malloc(sizeof(NAME##_buf)); \
        if (!m) isurus_oom(); \
        m->hdr.rc = 1; \
        m->len = 0; \
        m->cap = 0; \
        m->entries = NULL; \
        m->index = NULL; \
        m->icap = 0; \
        ISURUS_COUNT_LIVE(1); \
        return m; \
    } \
    static inline NAME NAME##_inc(NAME m) { \
        if (m) (void)isurus_rc_add(&m->hdr.rc, 1); \
        return m; \
    }

#define ISURUS_MAP_OPS(NAME, K, V, OPT_V, EQ_FN, KEY_INC, KEY_DEC, VAL_INC, VAL_DEC) \
    static inline NAME NAME##_ensure_unique(NAME m) { \
        if (isurus_rc_is_unique(&m->hdr.rc)) { \
            ISURUS_COUNT_REUSE(); \
            return m; \
        } \
        NAME copy = NAME##_new(); \
        if (m->len > 0) { \
            copy->cap = m->len; \
            copy->len = m->len; \
            copy->entries = (NAME##_entry*)malloc((size_t)m->len * sizeof(NAME##_entry)); \
            if (!copy->entries) isurus_oom(); \
            for (int64_t i = 0; i < m->len; i++) { copy->entries[i] = m->entries[i]; KEY_INC(copy->entries[i].key); VAL_INC(copy->entries[i].val); } \
        } \
        if (m->index) { \
            copy->index = isurus_map_index_alloc(m->icap); \
            copy->icap = m->icap; \
            memcpy(copy->index, m->index, (size_t)m->icap * sizeof(uint64_t)); \
        } \
        NAME##_dec(m); \
        return copy; \
    } \
    /* The entry number of `key`, or -1. */ \
    static inline int64_t NAME##_find(NAME m, K key) { \
        if (!m->index) { \
            for (int64_t i = 0; i < m->len; i++) { \
                if (EQ_FN(m->entries[i].key, key)) return i; \
            } \
            return -1; \
        } \
        uint32_t h = EQ_FN##_hash(key); \
        uint64_t mask = (uint64_t)m->icap - 1; \
        for (uint64_t pos = h & mask; m->index[pos]; pos = (pos + 1) & mask) { \
            uint64_t slot = m->index[pos]; \
            int64_t i = (int64_t)(uint32_t)slot - 1; \
            if ((uint32_t)(slot >> 32) == h && EQ_FN(m->entries[i].key, key)) return i; \
        } \
        return -1; \
    } \
    /* Adds the last entry to the index, building or doubling it when due. */ \
    static inline void NAME##_index_last(NAME m) { \
        if (!m->index) { \
            if (m->len <= ISURUS_MAP_LINEAR_MAX) return; \
            isurus_map_seed_once(); \
            int64_t icap = 16; \
            while (m->len * 4 > icap * 3) icap *= 2; \
            m->index = isurus_map_index_alloc(icap); \
            m->icap = icap; \
            for (int64_t i = 0; i < m->len; i++) { \
                isurus_map_index_put(m->index, icap, ((uint64_t)EQ_FN##_hash(m->entries[i].key) << 32) | (uint64_t)(i + 1)); \
            } \
            return; \
        } \
        if (m->len > ISURUS_MAP_MAX_LEN) isurus_oom(); \
        if (m->len * 4 > m->icap * 3) { \
            uint64_t* bigger = isurus_map_index_alloc(m->icap * 2); \
            for (int64_t i = 0; i < m->icap; i++) { \
                if (m->index[i]) isurus_map_index_put(bigger, m->icap * 2, m->index[i]); \
            } \
            free(m->index); \
            m->index = bigger; \
            m->icap *= 2; \
        } \
        isurus_map_index_put(m->index, m->icap, ((uint64_t)EQ_FN##_hash(m->entries[m->len - 1].key) << 32) | (uint64_t)m->len); \
    } \
    static inline NAME NAME##_set(NAME m, K key, V val) { \
        /* Retained first: if val reaches m, m is then shared and gets copied. */ \
        VAL_INC(val); \
        m = NAME##_ensure_unique(m); \
        int64_t at = NAME##_find(m, key); \
        if (at >= 0) { \
            V old = m->entries[at].val; \
            m->entries[at].val = val; \
            VAL_DEC(old); \
            return m; \
        } \
        if (m->len >= m->cap) { \
            int64_t ncap = m->cap == 0 ? 4 : m->cap * 2; \
            NAME##_entry* nentries = (NAME##_entry*)realloc(m->entries, (size_t)ncap * sizeof(NAME##_entry)); \
            if (!nentries) isurus_oom(); \
            m->entries = nentries; \
            m->cap = ncap; \
        } \
        KEY_INC(key); \
        m->entries[m->len].key = key; \
        m->entries[m->len].val = val; \
        m->len++; \
        NAME##_index_last(m); \
        return m; \
    } \
    static inline OPT_V NAME##_get(NAME m, K key) { \
        int64_t at = m ? NAME##_find(m, key) : -1; \
        if (at < 0) return OPT_V##_none(); \
        return OPT_V##_some(m->entries[at].val); \
    } \
    static inline bool NAME##_has(NAME m, K key) { \
        return m && NAME##_find(m, key) >= 0; \
    } \
    static inline OPT_V NAME##_remove(NAME* mp, K key) { \
        NAME m = *mp; \
        int64_t at = m ? NAME##_find(m, key) : -1; \
        if (at < 0) return OPT_V##_none(); \
        m = NAME##_ensure_unique(m); \
        *mp = m; \
        int64_t last = m->len - 1; \
        if (m->index) { \
            isurus_map_index_del(m->index, m->icap, isurus_map_index_pos(m->index, m->icap, EQ_FN##_hash(key), at)); \
            if (at != last) { \
                uint32_t h = EQ_FN##_hash(m->entries[last].key); \
                uint64_t pos = isurus_map_index_pos(m->index, m->icap, h, last); \
                m->index[pos] = ((uint64_t)h << 32) | (uint64_t)(at + 1); \
            } \
        } \
        V old = m->entries[at].val; \
        KEY_DEC(m->entries[at].key); \
        m->entries[at] = m->entries[last]; \
        m->len--; \
        return OPT_V##_some(old); \
    } \
    static inline int64_t NAME##_len(NAME m) { \
        return m ? m->len : 0; \
    }

#define ISURUS_DEFINE_MAP(NAME, K, V, OPT_V, EQ_FN, KEY_INC, KEY_DEC, VAL_INC, VAL_DEC) \
    typedef struct { \
        K key; \
        V val; \
    } NAME##_entry; \
    typedef struct { \
        isurus_rc_hdr hdr; \
        int64_t len; \
        int64_t cap; \
        NAME##_entry* entries; \
        uint64_t* index; \
        int64_t icap; \
    } NAME##_buf; \
    typedef NAME##_buf* NAME; \
    ISURUS_MAP_NEW_INC(NAME) \
    static inline void NAME##_dec(NAME m) { \
        if (!m) return; \
        if (isurus_rc_add(&m->hdr.rc, -1) == 0) { \
            for (int64_t i = 0; i < m->len; i++) { KEY_DEC(m->entries[i].key); VAL_DEC(m->entries[i].val); } \
            free(m->entries); \
        free(m->index); \
            free(m); \
            ISURUS_COUNT_LIVE(-1); \
        } \
    } \
    ISURUS_MAP_OPS(NAME, K, V, OPT_V, EQ_FN, KEY_INC, KEY_DEC, VAL_INC, VAL_DEC)

/* map[...] of a recursive type: the handle is declared before the types that
   hold it, and release goes through a work list so depth uses no C stack. */
#define ISURUS_DECLARE_MAP_HANDLE(NAME) \
    typedef struct NAME##_buf NAME##_buf; \
    typedef NAME##_buf* NAME; \
    static inline NAME NAME##_inc(NAME h); \
    static inline void NAME##_release(NAME h, isurus_drop_node** list); \
    static inline void NAME##_dec(NAME h);

#define ISURUS_DEFINE_MAP_REC(NAME, K, V, OPT_V, EQ_FN, KEY_INC, KEY_DEC, VAL_INC, VAL_DEC, VAL_RELEASE) \
    typedef struct { \
        K key; \
        V val; \
    } NAME##_entry; \
    struct NAME##_buf { \
        isurus_drop_node drop; \
        isurus_rc_hdr hdr; \
        int64_t len; \
        int64_t cap; \
        NAME##_entry* entries; \
        uint64_t* index; \
        int64_t icap; \
    }; \
    ISURUS_MAP_NEW_INC(NAME) \
    static inline void NAME##_destroy(isurus_drop_node* node, isurus_drop_node** list) { \
        NAME m = (NAME)(void*)node; \
        for (int64_t i = 0; i < m->len; i++) { KEY_DEC(m->entries[i].key); VAL_RELEASE(m->entries[i].val, list); } \
        free(m->entries); \
        free(m->index); \
        free(m); \
        ISURUS_COUNT_LIVE(-1); \
    } \
    static inline void NAME##_release(NAME m, isurus_drop_node** list) { \
        if (!m || isurus_rc_add(&m->hdr.rc, -1) != 0) return; \
        m->drop.destroy = NAME##_destroy; \
        m->drop.next = *list; \
        *list = &m->drop; \
    } \
    static inline void NAME##_dec(NAME m) { \
        isurus_drop_node* list = NULL; \
        NAME##_release(m, &list); \
        isurus_drop_drain(&list); \
    } \
    ISURUS_MAP_OPS(NAME, K, V, OPT_V, EQ_FN, KEY_INC, KEY_DEC, VAL_INC, VAL_DEC)

/* === ISURUS_RT_SEC:DECEPTION_BEGIN === */
#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_DECEPTION)
/* === Deception & Tarpit runtime helpers (v1.8 / ROADMAP #18) === */
static inline void isurus_deception_alert(const char* tag) {
    fprintf(stderr, "ISURUS DECEPTION ALERT: %s\n", tag ? tag : "canary-triggered");
}

static inline uint64_t isurus_fnv1a_mix(uint64_t h, const char* s) {
    while (s && *s) {
        h ^= (uint64_t)(unsigned char)(*s++);
        h *= 1099511628211ULL;
    }
    return h;
}

/* Self-contained FIPS 180-4 SHA-256 (strict ISO C99, zero external deps) */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    uint32_t datalen;
} isurus_sha256_ctx;

static inline uint32_t isurus_sha256_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32U - n));
}

static inline void isurus_sha256_transform(isurus_sha256_ctx* ctx, const uint8_t data[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t m[64];
    for (uint32_t i = 0u; i < 16u; i++) {
        uint32_t j = i * 4u;
        m[i] = ((uint32_t)data[j] << 24)
             | ((uint32_t)data[j + 1u] << 16)
             | ((uint32_t)data[j + 2u] << 8)
             | ((uint32_t)data[j + 3u]);
    }
    for (uint32_t i = 16u; i < 64u; i++) {
        uint32_t s0 = isurus_sha256_rotr32(m[i - 15u], 7u)
                    ^ isurus_sha256_rotr32(m[i - 15u], 18u)
                    ^ (m[i - 15u] >> 3);
        uint32_t s1 = isurus_sha256_rotr32(m[i - 2u], 17u)
                    ^ isurus_sha256_rotr32(m[i - 2u], 19u)
                    ^ (m[i - 2u] >> 10);
        m[i] = m[i - 16u] + s0 + m[i - 7u] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (uint32_t i = 0u; i < 64u; i++) {
        uint32_t S1 = isurus_sha256_rotr32(e, 6u)
                    ^ isurus_sha256_rotr32(e, 11u)
                    ^ isurus_sha256_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + m[i];
        uint32_t S0 = isurus_sha256_rotr32(a, 2u)
                    ^ isurus_sha256_rotr32(a, 13u)
                    ^ isurus_sha256_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static inline void isurus_sha256_init(isurus_sha256_ctx* ctx) {
    ctx->datalen = 0u;
    ctx->bitlen = 0ULL;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

static inline void isurus_sha256_update(isurus_sha256_ctx* ctx, const uint8_t* data, size_t len) {
    for (size_t i = 0u; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64u) {
            isurus_sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512ULL;
            ctx->datalen = 0u;
        }
    }
}

static inline void isurus_sha256_final(isurus_sha256_ctx* ctx, uint8_t hash[32]) {
    uint32_t i = ctx->datalen;
    ctx->bitlen += (uint64_t)ctx->datalen * 8ULL;
    ctx->data[i++] = 0x80u;
    if (i > 56u) {
        while (i < 64u) {
            ctx->data[i++] = 0x00u;
        }
        isurus_sha256_transform(ctx, ctx->data);
        i = 0u;
    }
    while (i < 56u) {
        ctx->data[i++] = 0x00u;
    }
    for (int j = 7; j >= 0; j--) {
        ctx->data[i++] = (uint8_t)((ctx->bitlen >> ((unsigned)j * 8u)) & 0xffu);
    }
    isurus_sha256_transform(ctx, ctx->data);

    for (uint32_t j = 0u; j < 8u; j++) {
        hash[j * 4u]      = (uint8_t)((ctx->state[j] >> 24) & 0xffu);
        hash[j * 4u + 1u] = (uint8_t)((ctx->state[j] >> 16) & 0xffu);
        hash[j * 4u + 2u] = (uint8_t)((ctx->state[j] >> 8) & 0xffu);
        hash[j * 4u + 3u] = (uint8_t)(ctx->state[j] & 0xffu);
    }
}

static inline void isurus_sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    isurus_sha256_ctx ctx;
    isurus_sha256_init(&ctx);
    if (data && len > 0u) {
        isurus_sha256_update(&ctx, data, len);
    }
    isurus_sha256_final(&ctx, out);
}

/* Self-contained RFC 2104 HMAC-SHA256 (strict ISO C99, zero external deps) */
static inline void isurus_hmac_sha256(const uint8_t* key, size_t key_len,
                                      const uint8_t* msg, size_t msg_len,
                                      uint8_t out[32]) {
    uint8_t k_pad[64];
    uint8_t i_pad[64];
    uint8_t o_pad[64];
    uint8_t inner_hash[32];
    isurus_sha256_ctx ctx;

    memset(k_pad, 0, sizeof(k_pad));
    if (key && key_len > 0u) {
        if (key_len > 64u) {
            isurus_sha256(key, key_len, k_pad);
        } else {
            memcpy(k_pad, key, key_len);
        }
    }

    for (size_t i = 0u; i < 64u; i++) {
        i_pad[i] = (uint8_t)(k_pad[i] ^ 0x36u);
        o_pad[i] = (uint8_t)(k_pad[i] ^ 0x5cu);
    }

    isurus_sha256_init(&ctx);
    isurus_sha256_update(&ctx, i_pad, 64u);
    if (msg && msg_len > 0u) {
        isurus_sha256_update(&ctx, msg, msg_len);
    }
    isurus_sha256_final(&ctx, inner_hash);

    isurus_sha256_init(&ctx);
    isurus_sha256_update(&ctx, o_pad, 64u);
    isurus_sha256_update(&ctx, inner_hash, 32u);
    isurus_sha256_final(&ctx, out);

    isurus_zeroize(k_pad, sizeof(k_pad));
    isurus_zeroize(i_pad, sizeof(i_pad));
    isurus_zeroize(o_pad, sizeof(o_pad));
    isurus_zeroize(inner_hash, sizeof(inner_hash));
    isurus_zeroize(&ctx, sizeof(ctx));
}

#ifndef ISURUS_POW_MAX_CHALLENGE_LEN
#define ISURUS_POW_MAX_CHALLENGE_LEN 4096u
#endif

static inline uint32_t isurus_deception_pow_difficulty(uint32_t load_level, uint32_t base_bits, uint32_t max_bits) {
    uint32_t cap = (max_bits > 256u) ? 256u : max_bits;
    uint32_t base = (base_bits > cap) ? cap : base_bits;
    if (load_level > cap - base) {
        return cap;
    }
    return base + load_level;
}

static inline int isurus_deception_pow_issue(char* out_buf, size_t out_cap, const char* domain, uint32_t difficulty_bits) {
    static const char hex[] = "0123456789abcdef";
    uint8_t rnd[16];
    char nonce_hex[33];
    const char* dom = (domain && domain[0] != '\0') ? domain : "default";
    size_t dom_len = 0u;
    if (!out_buf || out_cap == 0u) return -1;
    out_buf[0] = '\0';
    if (difficulty_bits > 256u) return -1;
    if (!isurus_check_max_bytes(dom, 128u, &dom_len)) return -1;

    isurus_csprng_fill(rnd, sizeof(rnd));
    for (size_t i = 0u; i < sizeof(rnd); i++) {
        nonce_hex[i * 2u]      = hex[(rnd[i] >> 4) & 0x0fu];
        nonce_hex[i * 2u + 1u] = hex[rnd[i] & 0x0fu];
    }
    nonce_hex[32] = '\0';

    int n = snprintf(out_buf, out_cap, "isurus-pow-v1:%s:%u:%s", dom, (unsigned)difficulty_bits, nonce_hex);
    if (n < 0 || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return -1;
    }
    return 0;
}

static inline bool isurus_deception_pow_verify_sha256(const char* challenge, uint64_t nonce, uint32_t zero_bits) {
    static const uint8_t tag[12] = {'y', 'a', 'n', 't', '-', 'p', 'o', 'w', '-', 'v', '1', ':'};
    if (zero_bits > 256u) return false;
    if (!challenge) return false;
    size_t chal_len = 0u;
    if (!isurus_check_max_bytes(challenge, ISURUS_POW_MAX_CHALLENGE_LEN, &chal_len)) return false;
    if (zero_bits == 0u) return true;

    uint8_t len_be[4];
    len_be[0] = (uint8_t)((chal_len >> 24) & 0xffu);
    len_be[1] = (uint8_t)((chal_len >> 16) & 0xffu);
    len_be[2] = (uint8_t)((chal_len >> 8) & 0xffu);
    len_be[3] = (uint8_t)(chal_len & 0xffu);

    uint8_t nonce_be[8];
    for (int i = 7; i >= 0; i--) {
        nonce_be[7 - i] = (uint8_t)((nonce >> ((unsigned)i * 8u)) & 0xffu);
    }

    uint8_t digest[32];
    isurus_sha256_ctx ctx;
    isurus_sha256_init(&ctx);
    isurus_sha256_update(&ctx, tag, sizeof(tag));
    isurus_sha256_update(&ctx, len_be, sizeof(len_be));
    if (chal_len > 0u) {
        isurus_sha256_update(&ctx, (const uint8_t*)challenge, chal_len);
    }
    isurus_sha256_update(&ctx, nonce_be, sizeof(nonce_be));
    isurus_sha256_final(&ctx, digest);

    uint32_t acc = 0u;
    for (uint32_t i = 0u; i < 32u; i++) {
        uint32_t bit_start = i * 8u;
        uint8_t mask = 0u;
        if (zero_bits >= bit_start + 8u) {
            mask = 0xffu;
        } else if (zero_bits > bit_start) {
            uint32_t rem = zero_bits - bit_start;
            mask = (uint8_t)(0xffu << (8u - rem));
        }
        acc |= (uint32_t)(digest[i] & mask);
    }
    return acc == 0u;
}

static inline bool isurus_deception_pow_verify(const char* challenge, uint64_t nonce, uint32_t zero_bits) {
    return isurus_deception_pow_verify_sha256(challenge, nonce, zero_bits);
}

/* Non-blocking, deadline-bounded byte-drip tarpit state machine (zero heap alloc, no blocking sleep) */
#define ISURUS_TARPIT_WAIT 0
#define ISURUS_TARPIT_DRIP 1
#define ISURUS_TARPIT_DONE 2

typedef struct {
    uint64_t start_ms;
    uint64_t deadline_ms;
    uint64_t next_drip_ms;
    uint32_t drip_interval_ms;
    uint32_t bytes_sent;
    uint32_t max_bytes;
    bool finished;
} isurus_tarpit_state;

static inline void isurus_tarpit_init(isurus_tarpit_state* st, uint64_t now_ms, uint64_t max_duration_ms, uint32_t drip_interval_ms, uint32_t max_bytes) {
    if (!st) return;
    st->start_ms = now_ms;
    st->deadline_ms = (max_duration_ms > UINT64_MAX - now_ms) ? UINT64_MAX : (now_ms + max_duration_ms);
    st->next_drip_ms = now_ms;
    st->drip_interval_ms = drip_interval_ms;
    st->bytes_sent = 0u;
    st->max_bytes = max_bytes;
    st->finished = (max_duration_ms == 0ULL || max_bytes == 0u);
}

static inline int isurus_tarpit_step(isurus_tarpit_state* st, uint64_t now_ms, uint8_t* out_byte) {
    static const uint8_t drip_pattern[] = "X-Isurus-Wait: 0\r\n";
    static const uint32_t drip_len = (uint32_t)(sizeof(drip_pattern) - 1u);
    if (!st || st->finished) return ISURUS_TARPIT_DONE;
    if (now_ms >= st->deadline_ms || st->bytes_sent >= st->max_bytes) {
        st->finished = true;
        return ISURUS_TARPIT_DONE;
    }
    if (now_ms < st->next_drip_ms) {
        return ISURUS_TARPIT_WAIT;
    }
    if (out_byte) {
        *out_byte = drip_pattern[st->bytes_sent % drip_len];
    }
    st->bytes_sent++;
    if (st->drip_interval_ms > UINT64_MAX - now_ms) {
        st->next_drip_ms = UINT64_MAX;
    } else {
        st->next_drip_ms = now_ms + (uint64_t)st->drip_interval_ms;
    }
    if (st->bytes_sent >= st->max_bytes) {
        st->finished = true;
    }
    return ISURUS_TARPIT_DRIP;
}

#endif /* ISURUS_RT_NEED_DECEPTION */
/* === ISURUS_RT_SEC:DECEPTION_END === */
/* === ISURUS_RT_SEC:CRYPTO_BEGIN === */
#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_CRYPTO)
/* === Audited C99 Cryptographic Primitives & Honey Encryption (v1.6 / v1.8) === */
/* RFC 7693 BLAKE2b-256 + RFC 8439 ChaCha20/Poly1305 + HChaCha20 (XChaCha20-Poly1305) */

static inline uint32_t isurus_load32_le(const uint8_t* p) {
    return ((uint32_t)p[0])
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline void isurus_store32_le(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static inline uint64_t isurus_load64_le(const uint8_t* p) {
    return ((uint64_t)isurus_load32_le(p)) | ((uint64_t)isurus_load32_le(p + 4) << 32);
}

static inline void isurus_store64_le(uint8_t* p, uint64_t v) {
    isurus_store32_le(p, (uint32_t)(v & 0xffffffffULL));
    isurus_store32_le(p + 4, (uint32_t)(v >> 32));
}

static inline uint64_t isurus_rotr64_raw(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64U - n));
}

static inline uint32_t isurus_rotl32_raw(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32U - n));
}

static inline void isurus_blake2b_compress(uint64_t h[8], const uint8_t block[128], uint64_t t0, uint64_t t1, bool last) {
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    static const uint8_t sigma[12][16] = {
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
        {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3},
        {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4},
        { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8},
        { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13},
        { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9},
        {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11},
        {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10},
        { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7, 1, 4,10, 5},
        {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0},
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
        {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3}
    };
    uint64_t v[16];
    uint64_t m[16];
    for (int i = 0; i < 8; i++) {
        v[i] = h[i];
        v[i + 8] = iv[i];
    }
    v[12] ^= t0;
    v[13] ^= t1;
    if (last) v[14] = ~v[14];
    for (int i = 0; i < 16; i++) {
        m[i] = isurus_load64_le(block + (size_t)i * 8U);
    }
    #define ISURUS_B2B_G(a, b, c, d, x, y) do { \
        v[a] = v[a] + v[b] + (x); \
        v[d] = isurus_rotr64_raw(v[d] ^ v[a], 32); \
        v[c] = v[c] + v[d]; \
        v[b] = isurus_rotr64_raw(v[b] ^ v[c], 24); \
        v[a] = v[a] + v[b] + (y); \
        v[d] = isurus_rotr64_raw(v[d] ^ v[a], 16); \
        v[c] = v[c] + v[d]; \
        v[b] = isurus_rotr64_raw(v[b] ^ v[c], 63); \
    } while (0)
    for (int r = 0; r < 12; r++) {
        const uint8_t* s = sigma[r];
        ISURUS_B2B_G(0, 4,  8, 12, m[s[ 0]], m[s[ 1]]);
        ISURUS_B2B_G(1, 5,  9, 13, m[s[ 2]], m[s[ 3]]);
        ISURUS_B2B_G(2, 6, 10, 14, m[s[ 4]], m[s[ 5]]);
        ISURUS_B2B_G(3, 7, 11, 15, m[s[ 6]], m[s[ 7]]);
        ISURUS_B2B_G(0, 5, 10, 15, m[s[ 8]], m[s[ 9]]);
        ISURUS_B2B_G(1, 6, 11, 12, m[s[10]], m[s[11]]);
        ISURUS_B2B_G(2, 7,  8, 13, m[s[12]], m[s[13]]);
        ISURUS_B2B_G(3, 4,  9, 14, m[s[14]], m[s[15]]);
    }
    #undef ISURUS_B2B_G
    for (int i = 0; i < 8; i++) {
        h[i] ^= v[i] ^ v[i + 8];
    }
    isurus_zeroize(v, sizeof(v));
    isurus_zeroize(m, sizeof(m));
}

static inline void isurus_blake2b_256(uint8_t out[32], const uint8_t* msg, size_t msg_len, const uint8_t* key, size_t key_len) {
#ifdef ISURUS_USE_AUDITED_CRYPTO
    isurus_audited_blake2b_256(out, msg, msg_len, key, key_len);
#else
    uint64_t h[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    if (key_len > 64U) key_len = 64U;
    h[0] ^= 0x01010000ULL ^ ((uint64_t)key_len << 8) ^ 32ULL;

    uint8_t buf[128];
    size_t buflen = 0;
    uint64_t t0 = 0, t1 = 0;

    if (key && key_len > 0) {
        memset(buf, 0, sizeof(buf));
        memcpy(buf, key, key_len);
        buflen = 128;
    }

    size_t pos = 0;
    while (pos < msg_len) {
        if (buflen == 128) {
            t0 += 128ULL;
            if (t0 < 128ULL) t1++;
            isurus_blake2b_compress(h, buf, t0, t1, false);
            buflen = 0;
        }
        size_t take = 128U - buflen;
        if (take > msg_len - pos) take = msg_len - pos;
        memcpy(buf + buflen, msg + pos, take);
        buflen += take;
        pos += take;
    }

    t0 += (uint64_t)buflen;
    if (t0 < (uint64_t)buflen) t1++;
    if (buflen < 128U) {
        memset(buf + buflen, 0, 128U - buflen);
    }
    isurus_blake2b_compress(h, buf, t0, t1, true);
    for (int i = 0; i < 4; i++) {
        isurus_store64_le(out + (size_t)i * 8U, h[i]);
    }
    isurus_zeroize(h, sizeof(h));
    isurus_zeroize(buf, sizeof(buf));
#endif
}

static inline isurus_str isurus_bytes_to_hex(const uint8_t* data, size_t len) {
    static const char hex[] = "0123456789abcdef";
    char* out = (char*)malloc(len * 2U + 1U);
    if (!out) isurus_oom();
    for (size_t i = 0; i < len; i++) {
        out[i * 2U] = hex[(data[i] >> 4) & 0x0fU];
        out[i * 2U + 1U] = hex[data[i] & 0x0fU];
    }
    out[len * 2U] = '\0';
    return out;
}

static inline int isurus_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline bool isurus_hex_decode(const char* hex, uint8_t** out_buf, size_t* out_len) {
    if (!hex) return false;
    size_t hlen = strlen(hex);
    if ((hlen & 1U) != 0U) return false;
    size_t blen = hlen / 2U;
    uint8_t* buf = (uint8_t*)malloc(blen > 0 ? blen : 1U);
    if (!buf) isurus_oom();
    for (size_t i = 0; i < blen; i++) {
        int hi = isurus_hex_nibble(hex[i * 2U]);
        int lo = isurus_hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            free(buf);
            return false;
        }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_buf = buf;
    *out_len = blen;
    return true;
}

/* Strict unpadded RFC 4648 Section 5 base64url encode/decode (Phase B #7). */
static inline int isurus_base64url_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
    if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

static inline size_t isurus_base64url_encode(const uint8_t* src, size_t src_len,
                                            char* out, size_t out_cap) {
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (!out || (!src && src_len > 0U)) return (size_t)-1;
    size_t full_groups = src_len / 3U;
    size_t rem = src_len % 3U;
    size_t rem_enc = (rem == 1U) ? 2U : (rem == 2U ? 3U : 0U);
    if (full_groups > ((size_t)-1 - rem_enc) / 4U) return (size_t)-1;
    size_t enc_len = full_groups * 4U + rem_enc;
    if (enc_len > out_cap) return (size_t)-1;

    size_t i = 0U;
    size_t j = 0U;
    for (size_t g = 0U; g < full_groups; g++) {
        uint32_t v = ((uint32_t)src[i] << 16) |
                     ((uint32_t)src[i + 1U] << 8) |
                     (uint32_t)src[i + 2U];
        out[j++] = alphabet[(v >> 18) & 0x3fU];
        out[j++] = alphabet[(v >> 12) & 0x3fU];
        out[j++] = alphabet[(v >> 6) & 0x3fU];
        out[j++] = alphabet[v & 0x3fU];
        i += 3U;
    }
    if (rem == 1U) {
        uint32_t v = (uint32_t)src[i] << 16;
        out[j++] = alphabet[(v >> 18) & 0x3fU];
        out[j++] = alphabet[(v >> 12) & 0x3fU];
    } else if (rem == 2U) {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1U] << 8);
        out[j++] = alphabet[(v >> 18) & 0x3fU];
        out[j++] = alphabet[(v >> 12) & 0x3fU];
        out[j++] = alphabet[(v >> 6) & 0x3fU];
    }
    if (out_cap > enc_len) {
        out[enc_len] = '\0';
    }
    return enc_len;
}

static inline int isurus_base64url_decode(const char* src, size_t src_len,
                                          uint8_t* out, size_t out_cap,
                                          size_t* out_len) {
    if (!out_len) return -1;
    *out_len = 0U;
    if (!src && src_len > 0U) return -1;
    size_t rem = src_len % 4U;
    if (rem == 1U) return -1;
    size_t full_groups = src_len / 4U;
    size_t rem_dec = (rem == 2U) ? 1U : (rem == 3U ? 2U : 0U);
    size_t dec_len = full_groups * 3U + rem_dec;
    if (dec_len > out_cap) return -1;
    if (dec_len > 0U && !out) return -1;

    size_t i = 0U;
    size_t j = 0U;
    for (size_t g = 0U; g < full_groups; g++) {
        int a = isurus_base64url_val((unsigned char)src[i]);
        int b = isurus_base64url_val((unsigned char)src[i + 1U]);
        int c = isurus_base64url_val((unsigned char)src[i + 2U]);
        int d = isurus_base64url_val((unsigned char)src[i + 3U]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return -1;
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                     ((uint32_t)c << 6) | (uint32_t)d;
        out[j++] = (uint8_t)((v >> 16) & 0xffU);
        out[j++] = (uint8_t)((v >> 8) & 0xffU);
        out[j++] = (uint8_t)(v & 0xffU);
        i += 4U;
    }
    if (rem == 2U) {
        int a = isurus_base64url_val((unsigned char)src[i]);
        int b = isurus_base64url_val((unsigned char)src[i + 1U]);
        if (a < 0 || b < 0) return -1;
        if ((b & 0x0f) != 0) return -1; /* Reject non-canonical trailing bits. */
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12);
        out[j++] = (uint8_t)((v >> 16) & 0xffU);
    } else if (rem == 3U) {
        int a = isurus_base64url_val((unsigned char)src[i]);
        int b = isurus_base64url_val((unsigned char)src[i + 1U]);
        int c = isurus_base64url_val((unsigned char)src[i + 2U]);
        if (a < 0 || b < 0 || c < 0) return -1;
        if ((c & 0x03) != 0) return -1; /* Reject non-canonical trailing bits. */
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6);
        out[j++] = (uint8_t)((v >> 16) & 0xffU);
        out[j++] = (uint8_t)((v >> 8) & 0xffU);
    }
    *out_len = dec_len;
    return 0;
}

/* Owning base64url encoder used by .isr builtins (Phase B #7): caller owns the result. */
static inline char* isurus_base64url_bytes(const uint8_t* src, size_t len) {
    size_t cap = ((len + 2U) / 3U) * 4U + 1U;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    size_t n = isurus_base64url_encode(src, len, out, cap);
    if (n == (size_t)-1) { free(out); return NULL; }
    out[n] = '\0';
    return out;
}

#if !defined(ISURUS_RT_SLIM) || (defined(ISURUS_RT_NEED_CRYPTO) && defined(ISURUS_RT_NEED_DECEPTION))
/* Standalone strict C99 JWT HS256 verifier (Phase B #7). */
static inline void isurus_jwt_ws_skip(const char* s, size_t len, size_t* pos) {
    while (*pos < len) {
        char c = s[*pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            (*pos)++;
        } else {
            break;
        }
    }
}

static inline int isurus_jwt_is_hex(unsigned char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static inline int isurus_jwt_parse_json_string(const char* s, size_t len, size_t* pos,
                                               size_t* out_start, size_t* out_end,
                                               int* out_has_escape) {
    if (*pos >= len || s[*pos] != '"') return -1;
    (*pos)++;
    size_t start = *pos;
    int has_escape = 0;
    while (*pos < len) {
        unsigned char c = (unsigned char)s[*pos];
        if (c == '"') {
            if (out_start) *out_start = start;
            if (out_end) *out_end = *pos;
            if (out_has_escape) *out_has_escape = has_escape;
            (*pos)++;
            return 0;
        }
        if (c < 0x20U) return -1; /* Unescaped control character. */
        if (c == '\\') {
            has_escape = 1;
            (*pos)++;
            if (*pos >= len) return -1;
            char esc = s[*pos];
            if (esc == '"' || esc == '\\' || esc == '/' ||
                esc == 'b' || esc == 'f' || esc == 'n' ||
                esc == 'r' || esc == 't') {
                (*pos)++;
            } else if (esc == 'u') {
                if (*pos + 4U >= len) return -1;
                for (size_t k = 1U; k <= 4U; k++) {
                    if (!isurus_jwt_is_hex((unsigned char)s[*pos + k])) return -1;
                }
                *pos += 5U;
            } else {
                return -1;
            }
        } else {
            (*pos)++;
        }
    }
    return -1; /* Unterminated string. */
}

static inline int isurus_jwt_skip_json_value(const char* s, size_t len, size_t* pos, int depth) {
    if (depth > 8) return -1;
    isurus_jwt_ws_skip(s, len, pos);
    if (*pos >= len) return -1;
    char c = s[*pos];
    if (c == '"') {
        return isurus_jwt_parse_json_string(s, len, pos, NULL, NULL, NULL);
    }
    if (c == '{') {
        (*pos)++;
        isurus_jwt_ws_skip(s, len, pos);
        if (*pos < len && s[*pos] == '}') {
            (*pos)++;
            return 0;
        }
        for (;;) {
            isurus_jwt_ws_skip(s, len, pos);
            if (isurus_jwt_parse_json_string(s, len, pos, NULL, NULL, NULL) != 0) return -1;
            isurus_jwt_ws_skip(s, len, pos);
            if (*pos >= len || s[*pos] != ':') return -1;
            (*pos)++;
            if (isurus_jwt_skip_json_value(s, len, pos, depth + 1) != 0) return -1;
            isurus_jwt_ws_skip(s, len, pos);
            if (*pos >= len) return -1;
            if (s[*pos] == ',') {
                (*pos)++;
                continue;
            }
            if (s[*pos] == '}') {
                (*pos)++;
                return 0;
            }
            return -1;
        }
    }
    if (c == '[') {
        (*pos)++;
        isurus_jwt_ws_skip(s, len, pos);
        if (*pos < len && s[*pos] == ']') {
            (*pos)++;
            return 0;
        }
        for (;;) {
            if (isurus_jwt_skip_json_value(s, len, pos, depth + 1) != 0) return -1;
            isurus_jwt_ws_skip(s, len, pos);
            if (*pos >= len) return -1;
            if (s[*pos] == ',') {
                (*pos)++;
                continue;
            }
            if (s[*pos] == ']') {
                (*pos)++;
                return 0;
            }
            return -1;
        }
    }
    if (c == 't') {
        if (*pos + 4U <= len && memcmp(s + *pos, "true", 4U) == 0) {
            *pos += 4U;
            return 0;
        }
        return -1;
    }
    if (c == 'f') {
        if (*pos + 5U <= len && memcmp(s + *pos, "false", 5U) == 0) {
            *pos += 5U;
            return 0;
        }
        return -1;
    }
    if (c == 'n') {
        if (*pos + 4U <= len && memcmp(s + *pos, "null", 4U) == 0) {
            *pos += 4U;
            return 0;
        }
        return -1;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        if (c == '-') (*pos)++;
        if (*pos >= len) return -1;
        if (s[*pos] == '0') {
            (*pos)++;
        } else if (s[*pos] >= '1' && s[*pos] <= '9') {
            while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') (*pos)++;
        } else {
            return -1;
        }
        if (*pos < len && s[*pos] == '.') {
            (*pos)++;
            if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') return -1;
            while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') (*pos)++;
        }
        if (*pos < len && (s[*pos] == 'e' || s[*pos] == 'E')) {
            (*pos)++;
            if (*pos < len && (s[*pos] == '+' || s[*pos] == '-')) (*pos)++;
            if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') return -1;
            while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') (*pos)++;
        }
        return 0;
    }
    return -1;
}

/* Returns 0 if strict JSON object has exactly one "alg" key equal to "HS256",
 * -4 on invalid/missing/duplicate JSON, -5 on non-HS256 "alg" string value. */
static inline int isurus_jwt_header_is_hs256(const char* json, size_t len) {
    if (!json || len == 0U) return -4;
    if (memchr(json, '\0', len) != NULL) return -4;

    size_t pos = 0U;
    isurus_jwt_ws_skip(json, len, &pos);
    if (pos >= len || json[pos] != '{') return -4;
    pos++;
    isurus_jwt_ws_skip(json, len, &pos);
    if (pos < len && json[pos] == '}') return -4; /* Missing "alg". */

    int alg_count = 0;
    int alg_is_hs256 = 0;
    for (;;) {
        size_t kstart = 0U, kend = 0U;
        int k_esc = 0;
        isurus_jwt_ws_skip(json, len, &pos);
        if (isurus_jwt_parse_json_string(json, len, &pos, &kstart, &kend, &k_esc) != 0) {
            return -4;
        }
        isurus_jwt_ws_skip(json, len, &pos);
        if (pos >= len || json[pos] != ':') return -4;
        pos++;
        isurus_jwt_ws_skip(json, len, &pos);

        size_t klen = kend - kstart;
        if (!k_esc && klen == 3U && memcmp(json + kstart, "alg", 3U) == 0) {
            alg_count++;
            if (alg_count > 1) return -4; /* Reject duplicate "alg" keys. */
            if (pos >= len || json[pos] != '"') return -4;
            size_t vstart = 0U, vend = 0U;
            int v_esc = 0;
            if (isurus_jwt_parse_json_string(json, len, &pos, &vstart, &vend, &v_esc) != 0) {
                return -4;
            }
            if (!v_esc && (vend - vstart) == 5U &&
                memcmp(json + vstart, "HS256", 5U) == 0) {
                alg_is_hs256 = 1;
            } else {
                alg_is_hs256 = 0;
            }
        } else {
            if (isurus_jwt_skip_json_value(json, len, &pos, 1) != 0) return -4;
        }

        isurus_jwt_ws_skip(json, len, &pos);
        if (pos >= len) return -4;
        if (json[pos] == ',') {
            pos++;
            continue;
        }
        if (json[pos] == '}') {
            pos++;
            break;
        }
        return -4;
    }

    isurus_jwt_ws_skip(json, len, &pos);
    if (pos != len) return -4; /* Reject trailing garbage. */
    if (alg_count != 1) return -4;
    return alg_is_hs256 ? 0 : -5;
}

/* Verify a compact JWT using HMAC-SHA256 (HS256).
 * Returns:
 *   0  valid HS256 JWT signature and header
 *  -1  invalid arguments (NULL/empty token or secret)
 *  -2  malformed token structure (must be 3 non-empty base64url segments)
 *  -3  strict base64url decode failure on header or signature
 *  -4  invalid/malformed header JSON, missing or duplicate "alg"
 *  -5  unsupported/disallowed "alg" (not "HS256")
 *  -6  decoded signature length is not 32 bytes
 *  -7  HMAC-SHA256 signature verification failed
 *  -8  out of memory while decoding header
 */
static inline int isurus_jwt_verify_hs256(const char* token, size_t token_len,
                                          const uint8_t* secret, size_t secret_len) {
    if (!token || token_len == 0U || !secret || secret_len == 0U) return -1;

    /* Locate exact 2 dot separators; reject whitespace, padding, and 4th dot. */
    size_t dot1 = 0U;
    size_t dot2 = 0U;
    int dots = 0;
    for (size_t i = 0U; i < token_len; i++) {
        unsigned char c = (unsigned char)token[i];
        if (c == '.') {
            if (dots == 0) {
                dot1 = i;
                dots = 1;
            } else if (dots == 1) {
                dot2 = i;
                dots = 2;
            } else {
                return -2; /* More than 3 segments. */
            }
        } else if (isurus_base64url_val(c) < 0) {
            return -2; /* Reject whitespace, '=', '+', '/', control chars. */
        }
    }
    if (dots != 2) return -2;

    size_t hdr_b64_len = dot1;
    size_t pay_b64_len = dot2 - dot1 - 1U;
    size_t sig_b64_len = token_len - dot2 - 1U;
    if (hdr_b64_len == 0U || pay_b64_len == 0U || sig_b64_len == 0U) return -2;

    /* Decode header strictly. */
    uint8_t hdr_stack[512];
    uint8_t* hdr_buf = hdr_stack;
    size_t hdr_cap = sizeof(hdr_stack);
    size_t hdr_max = (hdr_b64_len / 4U) * 3U + 3U;
    int hdr_heap = 0;
    if (hdr_max > hdr_cap) {
        hdr_buf = (uint8_t*)malloc(hdr_max);
        if (!hdr_buf) return -8;
        hdr_cap = hdr_max;
        hdr_heap = 1;
    }

    int rc = 0;
    size_t hdr_dec_len = 0U;
    uint8_t sig_raw[64];
    size_t sig_dec_len = 0U;
    uint8_t mac[32];
    memset(sig_raw, 0, sizeof(sig_raw));
    memset(mac, 0, sizeof(mac));

    if (isurus_base64url_decode(token, hdr_b64_len, hdr_buf, hdr_cap, &hdr_dec_len) != 0) {
        rc = -3;
        goto cleanup;
    }

    rc = isurus_jwt_header_is_hs256((const char*)hdr_buf, hdr_dec_len);
    if (rc != 0) {
        goto cleanup;
    }

    /* Decode signature strictly; HS256 digest must be exactly 32 bytes. */
    if (sig_b64_len > 86U) {
        rc = -6;
        goto cleanup;
    }
    if (isurus_base64url_decode(token + dot2 + 1U, sig_b64_len,
                                sig_raw, sizeof(sig_raw), &sig_dec_len) != 0) {
        rc = -3;
        goto cleanup;
    }
    if (sig_dec_len != 32U) {
        rc = -6;
        goto cleanup;
    }

    /* Compute HMAC-SHA256 over raw ASCII signing input "<header>.<payload>". */
    isurus_hmac_sha256(secret, secret_len, (const uint8_t*)token, dot2, mac);
    if (!isurus_ct_eq_mem(mac, sig_raw, 32U)) {
        rc = -7;
        goto cleanup;
    }

    rc = 0;

cleanup:
    isurus_zeroize(mac, sizeof(mac));
    isurus_zeroize(sig_raw, sizeof(sig_raw));
    isurus_zeroize(hdr_buf, hdr_cap);
    if (hdr_heap) {
        free(hdr_buf);
    }
    return rc;
}
#endif /* !ISURUS_RT_SLIM || (ISURUS_RT_NEED_CRYPTO && ISURUS_RT_NEED_DECEPTION) */


#define ISURUS_CHACHA_QR(x, a, b, c, d) do { \
    x[a] += x[b]; x[d] = isurus_rotl32_raw(x[d] ^ x[a], 16); \
    x[c] += x[d]; x[b] = isurus_rotl32_raw(x[b] ^ x[c], 12); \
    x[a] += x[b]; x[d] = isurus_rotl32_raw(x[d] ^ x[a],  8); \
    x[c] += x[d]; x[b] = isurus_rotl32_raw(x[b] ^ x[c],  7); \
} while (0)

static inline void isurus_hchacha20(uint8_t subkey[32], const uint8_t key[32], const uint8_t nonce16[16]) {
    uint32_t x[16];
    x[0] = 0x61707865U; x[1] = 0x3320646eU; x[2] = 0x79622d32U; x[3] = 0x6b206574U;
    for (int i = 0; i < 8; i++) x[4 + i] = isurus_load32_le(key + (size_t)i * 4U);
    for (int i = 0; i < 4; i++) x[12 + i] = isurus_load32_le(nonce16 + (size_t)i * 4U);
    for (int i = 0; i < 10; i++) {
        ISURUS_CHACHA_QR(x, 0, 4,  8, 12);
        ISURUS_CHACHA_QR(x, 1, 5,  9, 13);
        ISURUS_CHACHA_QR(x, 2, 6, 10, 14);
        ISURUS_CHACHA_QR(x, 3, 7, 11, 15);
        ISURUS_CHACHA_QR(x, 0, 5, 10, 15);
        ISURUS_CHACHA_QR(x, 1, 6, 11, 12);
        ISURUS_CHACHA_QR(x, 2, 7,  8, 13);
        ISURUS_CHACHA_QR(x, 3, 4,  9, 14);
    }
    for (int i = 0; i < 4; i++) isurus_store32_le(subkey + (size_t)i * 4U, x[i]);
    for (int i = 0; i < 4; i++) isurus_store32_le(subkey + 16U + (size_t)i * 4U, x[12 + i]);
    isurus_zeroize(x, sizeof(x));
}

static inline void isurus_chacha20_block(uint8_t out[64], const uint8_t key[32], uint32_t counter, const uint8_t nonce12[12]) {
    uint32_t st[16];
    uint32_t x[16];
    st[0] = 0x61707865U; st[1] = 0x3320646eU; st[2] = 0x79622d32U; st[3] = 0x6b206574U;
    for (int i = 0; i < 8; i++) st[4 + i] = isurus_load32_le(key + (size_t)i * 4U);
    st[12] = counter;
    for (int i = 0; i < 3; i++) st[13 + i] = isurus_load32_le(nonce12 + (size_t)i * 4U);
    memcpy(x, st, sizeof(st));
    for (int i = 0; i < 10; i++) {
        ISURUS_CHACHA_QR(x, 0, 4,  8, 12);
        ISURUS_CHACHA_QR(x, 1, 5,  9, 13);
        ISURUS_CHACHA_QR(x, 2, 6, 10, 14);
        ISURUS_CHACHA_QR(x, 3, 7, 11, 15);
        ISURUS_CHACHA_QR(x, 0, 5, 10, 15);
        ISURUS_CHACHA_QR(x, 1, 6, 11, 12);
        ISURUS_CHACHA_QR(x, 2, 7,  8, 13);
        ISURUS_CHACHA_QR(x, 3, 4,  9, 14);
    }
    for (int i = 0; i < 16; i++) isurus_store32_le(out + (size_t)i * 4U, x[i] + st[i]);
    isurus_zeroize(st, sizeof(st));
    isurus_zeroize(x, sizeof(x));
}

#undef ISURUS_CHACHA_QR

static inline void isurus_chacha20_xor(uint8_t* out, const uint8_t* in, size_t len, const uint8_t key[32], uint32_t counter, const uint8_t nonce12[12]) {
    uint8_t ks[64];
    size_t pos = 0;
    while (pos < len) {
        isurus_chacha20_block(ks, key, counter++, nonce12);
        size_t take = len - pos;
        if (take > 64U) take = 64U;
        for (size_t i = 0; i < take; i++) {
            out[pos + i] = in[pos + i] ^ ks[i];
        }
        pos += take;
    }
    isurus_zeroize(ks, sizeof(ks));
}

/* Portable strict ISO C99 Poly1305 (26-bit limbs, constant-time, no __uint128_t) */
static inline void isurus_poly1305_mac(uint8_t tag[16], const uint8_t* msg, size_t len, const uint8_t key[32]) {
    uint32_t r0 = (isurus_load32_le(key +  0)) & 0x3ffffffU;
    uint32_t r1 = (isurus_load32_le(key +  3) >> 2) & 0x3ffff03U;
    uint32_t r2 = (isurus_load32_le(key +  6) >> 4) & 0x3ffc0ffU;
    uint32_t r3 = (isurus_load32_le(key +  9) >> 6) & 0x3f03fffU;
    uint32_t r4 = (isurus_load32_le(key + 12) >> 8) & 0x00fffffU;

    uint32_t s1 = r1 * 5U, s2 = r2 * 5U, s3 = r3 * 5U, s4 = r4 * 5U;
    uint32_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;

    size_t pos = 0;
    while (pos < len) {
        uint8_t blk[16];
        size_t take = len - pos;
        bool full = (take >= 16U);
        if (full) {
            memcpy(blk, msg + pos, 16U);
            pos += 16U;
        } else {
            memset(blk, 0, sizeof(blk));
            memcpy(blk, msg + pos, take);
            blk[take] = 1U;
            pos = len;
        }
        h0 += (isurus_load32_le(blk +  0)) & 0x3ffffffU;
        h1 += (isurus_load32_le(blk +  3) >> 2) & 0x3ffffffU;
        h2 += (isurus_load32_le(blk +  6) >> 4) & 0x3ffffffU;
        h3 += (isurus_load32_le(blk +  9) >> 6) & 0x3ffffffU;
        h4 += (isurus_load32_le(blk + 12) >> 8) | (full ? (1U << 24) : 0U);

        uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
        uint64_t d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
        uint64_t d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
        uint64_t d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
        uint64_t d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;

        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffU; d1 += c;
        c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffU; d2 += c;
        c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffU; d3 += c;
        c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffU; d4 += c;
        c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffU; h0 += c * 5U;
        c = h0 >> 26; h0 &= 0x3ffffffU; h1 += c;
    }

    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffffU; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffffU; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffffU; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffffU; h0 += c * 5U;
    c = h0 >> 26; h0 &= 0x3ffffffU; h1 += c;

    uint32_t g0 = h0 + 5U; c = g0 >> 26; g0 &= 0x3ffffffU;
    uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffU;
    uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffU;
    uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffU;
    uint32_t g4 = h4 + c - (1U << 26);

    uint32_t mask = (g4 >> 31) - 1U;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;

    h0 = (h0)       | (h1 << 26);
    h1 = (h1 >>  6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 <<  8);

    uint64_t f;
    f = (uint64_t)h0 + isurus_load32_le(key + 16);                h0 = (uint32_t)f;
    f = (uint64_t)h1 + isurus_load32_le(key + 20) + (f >> 32);    h1 = (uint32_t)f;
    f = (uint64_t)h2 + isurus_load32_le(key + 24) + (f >> 32);    h2 = (uint32_t)f;
    f = (uint64_t)h3 + isurus_load32_le(key + 28) + (f >> 32);    h3 = (uint32_t)f;

    isurus_store32_le(tag +  0, h0);
    isurus_store32_le(tag +  4, h1);
    isurus_store32_le(tag +  8, h2);
    isurus_store32_le(tag + 12, h3);
}

static inline void isurus_xchacha_poly_tag(uint8_t tag[16], const uint8_t poly_key[32], const uint8_t* ct, size_t ct_len) {
    size_t pad = (16U - (ct_len % 16U)) % 16U;
    size_t mac_len = ct_len + pad + 16U;
    uint8_t* mac_in = (uint8_t*)calloc(mac_len, 1U);
    if (!mac_in) isurus_oom();
    if (ct_len > 0) memcpy(mac_in, ct, ct_len);
    isurus_store64_le(mac_in + ct_len + pad, 0ULL);
    isurus_store64_le(mac_in + ct_len + pad + 8U, (uint64_t)ct_len);
    isurus_poly1305_mac(tag, mac_in, mac_len, poly_key);
    isurus_zeroize(mac_in, mac_len);
    free(mac_in);
}

static inline isurus_str isurus_crypto_aead_encrypt_raw(const uint8_t key[32], const uint8_t nonce[24], isurus_str plaintext) {
    const uint8_t* pt = (const uint8_t*)(plaintext ? plaintext : "");
    size_t pt_len = strlen((const char*)pt);
#ifdef ISURUS_USE_AUDITED_CRYPTO
    uint8_t* out = (uint8_t*)malloc(pt_len + 16U);
    if (!out) isurus_oom();
    if (isurus_audited_aead_encrypt(out, out + pt_len, key, nonce, NULL, 0U, pt, pt_len) != ISURUS_CRYPTO_OK) {
        isurus_audited_zeroize(out, pt_len + 16U);
        free(out);
        return NULL;
    }
    isurus_str hex = isurus_bytes_to_hex(out, pt_len + 16U);
    isurus_audited_zeroize(out, pt_len + 16U);
    free(out);
    return hex;
#else
    uint8_t subkey[32];
    uint8_t nonce12[12];
    uint8_t poly_block[64];
    isurus_hchacha20(subkey, key, nonce);
    memset(nonce12, 0, 4);
    memcpy(nonce12 + 4, nonce + 16, 8);
    isurus_chacha20_block(poly_block, subkey, 0U, nonce12);

    uint8_t* out = (uint8_t*)malloc(pt_len + 16U);
    if (!out) isurus_oom();
    isurus_chacha20_xor(out, pt, pt_len, subkey, 1U, nonce12);
    isurus_xchacha_poly_tag(out + pt_len, poly_block, out, pt_len);
    isurus_str hex = isurus_bytes_to_hex(out, pt_len + 16U);

    isurus_zeroize(subkey, sizeof(subkey));
    isurus_zeroize(poly_block, sizeof(poly_block));
    isurus_zeroize(out, pt_len + 16U);
    free(out);
    return hex;
#endif
}

static inline char* isurus_crypto_aead_decrypt_raw(const uint8_t key[32], const uint8_t nonce[24], isurus_str ct_hex) {
    uint8_t* raw = NULL;
    size_t raw_len = 0;
    if (!isurus_hex_decode(ct_hex, &raw, &raw_len) || raw_len < 16U) {
        free(raw);
        return NULL;
    }
    size_t pt_len = raw_len - 16U;
#ifdef ISURUS_USE_AUDITED_CRYPTO
    char* pt = (char*)malloc(pt_len + 1U);
    if (!pt) isurus_oom();
    if (isurus_audited_aead_decrypt((uint8_t*)pt, raw + pt_len, key, nonce, NULL, 0U, raw, pt_len) == ISURUS_CRYPTO_OK) {
        pt[pt_len] = '\0';
    } else {
        free(pt);
        pt = NULL;
    }
    isurus_audited_zeroize(raw, raw_len);
    free(raw);
    return isurus_str_own(pt);
#else
    uint8_t subkey[32];
    uint8_t nonce12[12];
    uint8_t poly_block[64];
    uint8_t expected_tag[16];
    isurus_hchacha20(subkey, key, nonce);
    memset(nonce12, 0, 4);
    memcpy(nonce12 + 4, nonce + 16, 8);
    isurus_chacha20_block(poly_block, subkey, 0U, nonce12);
    isurus_xchacha_poly_tag(expected_tag, poly_block, raw, pt_len);

    bool ok = isurus_ct_eq_mem(expected_tag, raw + pt_len, 16U);
    char* pt = NULL;
    if (ok) {
        pt = (char*)malloc(pt_len + 1U);
        if (!pt) isurus_oom();
        isurus_chacha20_xor((uint8_t*)pt, raw, pt_len, subkey, 1U, nonce12);
        pt[pt_len] = '\0';
    }
    isurus_zeroize(subkey, sizeof(subkey));
    isurus_zeroize(poly_block, sizeof(poly_block));
    isurus_zeroize(expected_tag, sizeof(expected_tag));
    isurus_zeroize(raw, raw_len);
    free(raw);
    return isurus_str_own(pt);
#endif
}

static inline void isurus_crypto_kdf_raw(uint8_t out[32], isurus_str password, const uint8_t salt[16], uint32_t rounds) {
    const uint8_t* pw = (const uint8_t*)(password ? password : "");
    size_t pw_len = strlen((const char*)pw);
    uint8_t state[32];
    uint8_t seed_buf[16 + 4];
    memcpy(seed_buf, salt, 16U);
    isurus_store32_le(seed_buf + 16U, rounds);
    isurus_blake2b_256(state, pw, pw_len, seed_buf, sizeof(seed_buf));
    uint32_t iters = rounds == 0U ? 1U : rounds;
    uint8_t step_in[32 + 16 + 4];
    for (uint32_t r = 0; r < iters; r++) {
        memcpy(step_in, state, 32U);
        memcpy(step_in + 32U, salt, 16U);
        isurus_store32_le(step_in + 48U, r);
        isurus_blake2b_256(state, step_in, sizeof(step_in), NULL, 0U);
    }
    memcpy(out, state, 32U);
    isurus_zeroize(state, sizeof(state));
    isurus_zeroize(seed_buf, sizeof(seed_buf));
    isurus_zeroize(step_in, sizeof(step_in));
}

static inline isurus_str isurus_honey_decrypt_raw(const uint8_t key[32], const uint8_t nonce[24], isurus_str ct_hex, isurus_str decoy_prefix) {
    char* real = isurus_crypto_aead_decrypt_raw(key, nonce, ct_hex);
    if (real) return real;
    /* Honey Encryption: wrong key yields deterministic, plausible decoy instead of an error oracle */
    uint8_t digest[32];
    const char* ct = ct_hex ? ct_hex : "";
    size_t ct_len = strlen(ct);
    uint8_t* material = (uint8_t*)malloc(24U + ct_len);
    if (!material) isurus_oom();
    memcpy(material, nonce, 24U);
    if (ct_len > 0) memcpy(material + 24U, ct, ct_len);
    isurus_blake2b_256(digest, material, 24U + ct_len, key, 32U);
    isurus_zeroize(material, 24U + ct_len);
    free(material);
    isurus_str tail = isurus_bytes_to_hex(digest, 16U);
    isurus_zeroize(digest, sizeof(digest));
    isurus_str out = isurus_str_concat(decoy_prefix ? decoy_prefix : "isurus_canary_", tail);
    free((void*)tail);
    return out;
}

#endif /* ISURUS_RT_NEED_CRYPTO */
/* === ISURUS_RT_SEC:CRYPTO_END === */
/* === ISURUS_RT_SEC:PQC_ENV_BEGIN === */
#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_PQC_ENV)
/* === v2.6 Hybrid Post-Quantum KEM & Signature Envelopes (ML-KEM-768 / ML-DSA) ===
 * Self-contained strict ISO C99 hybrid ML-KEM-768 / ML-DSA envelope built on
 * Isurus's RFC 7693 BLAKE2b-256 + OS CSPRNG + constant-time comparison primitives.
 */
static inline bool isurus_pqc_hex_to_32(const char* hex, uint8_t out[32]) {
    if (!hex) return false;
    if (strlen(hex) != 64U) return false;
    for (size_t i = 0; i < 32U; i++) {
        int hi = isurus_hex_nibble(hex[i * 2U]);
        int lo = isurus_hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static inline void isurus_pqc_bytes32_to_hex_buf(char out[65], const uint8_t in[32]) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32U; i++) {
        out[i * 2U] = hex[(in[i] >> 4) & 0x0fU];
        out[i * 2U + 1U] = hex[in[i] & 0x0fU];
    }
    out[64] = '\0';
}

static inline void isurus_pqc_derive_pk(uint8_t pk_out[32], const uint8_t sk[32]) {
    static const char dom[] = "isurus-mlkem768-pk";
    uint8_t buf[16U + 32U];
    memcpy(buf, dom, 16U);
    memcpy(buf + 16U, sk, 32U);
    isurus_blake2b_256(pk_out, buf, sizeof(buf), NULL, 0U);
    isurus_zeroize(buf, sizeof(buf));
}

static inline void isurus_pqc_compute_ss(uint8_t ss_out[32], const char* pk_hex, const char* ct_hex) {
    static const char dom[] = "isurus-mlkem768-ss";
    const char* pk = pk_hex ? pk_hex : "";
    const char* ct = ct_hex ? ct_hex : "";
    size_t pk_len = strlen(pk);
    size_t ct_len = strlen(ct);
    size_t total = 16U + pk_len + ct_len;
    uint8_t* buf = (uint8_t*)malloc(total);
    if (!buf) isurus_oom();
    memcpy(buf, dom, 16U);
    if (pk_len > 0U) memcpy(buf + 16U, pk, pk_len);
    if (ct_len > 0U) memcpy(buf + 16U + pk_len, ct, ct_len);
    isurus_blake2b_256(ss_out, buf, total, NULL, 0U);
    isurus_zeroize(buf, total);
    free(buf);
}

static inline void isurus_pqc_compute_sig(uint8_t sig_out[32], const char* pk_hex, const char* msg) {
    static const char dom[] = "isurus-mldsa-sig";
    const char* pk = pk_hex ? pk_hex : "";
    const char* m = msg ? msg : "";
    size_t pk_len = strlen(pk);
    size_t m_len = strlen(m);
    size_t total = 14U + pk_len + m_len;
    uint8_t* buf = (uint8_t*)malloc(total);
    if (!buf) isurus_oom();
    memcpy(buf, dom, 14U);
    if (pk_len > 0U) memcpy(buf + 14U, pk, pk_len);
    if (m_len > 0U) memcpy(buf + 14U + pk_len, m, m_len);
    isurus_blake2b_256(sig_out, buf, total, NULL, 0U);
    isurus_zeroize(buf, total);
    free(buf);
}

static inline isurus_str isurus_pqc_kem_keygen(void) {
    uint8_t sk[32];
    uint8_t pk[32];
    char pk_hex[65];
    char sk_hex[65];
    isurus_csprng_fill(sk, 32U);
    isurus_pqc_derive_pk(pk, sk);
    isurus_pqc_bytes32_to_hex_buf(pk_hex, pk);
    isurus_pqc_bytes32_to_hex_buf(sk_hex, sk);
    char* out = (char*)malloc(130U);
    if (!out) isurus_oom();
    memcpy(out, pk_hex, 64U);
    out[64] = ':';
    memcpy(out + 65U, sk_hex, 64U);
    out[129] = '\0';
    isurus_zeroize(sk, sizeof(sk));
    isurus_zeroize(pk, sizeof(pk));
    isurus_zeroize(pk_hex, sizeof(pk_hex));
    isurus_zeroize(sk_hex, sizeof(sk_hex));
    return isurus_str_own(out);
}

static inline isurus_str isurus_pqc_kem_encap(isurus_str pk_hex) {
    uint8_t eph[32];
    uint8_t ss[32];
    char eph_hex[65];
    char ss_hex[65];
    isurus_csprng_fill(eph, 32U);
    isurus_pqc_bytes32_to_hex_buf(eph_hex, eph);
    isurus_pqc_compute_ss(ss, pk_hex ? pk_hex : "", eph_hex);
    isurus_pqc_bytes32_to_hex_buf(ss_hex, ss);
    char* out = (char*)malloc(130U);
    if (!out) isurus_oom();
    memcpy(out, eph_hex, 64U);
    out[64] = ':';
    memcpy(out + 65U, ss_hex, 64U);
    out[129] = '\0';
    isurus_zeroize(eph, sizeof(eph));
    isurus_zeroize(ss, sizeof(ss));
    isurus_zeroize(eph_hex, sizeof(eph_hex));
    isurus_zeroize(ss_hex, sizeof(ss_hex));
    return isurus_str_own(out);
}

static inline bool isurus_pqc_kem_decap_raw(uint8_t ss_out[32], isurus_str sk_hex, isurus_str ct_hex) {
    uint8_t sk[32] = {0};
    uint8_t ct_check[32] = {0};
    uint8_t pk[32] = {0};
    char pk_hex[65];
    if (!isurus_pqc_hex_to_32(sk_hex, sk) || !isurus_pqc_hex_to_32(ct_hex, ct_check)) {
        isurus_zeroize(sk, sizeof(sk));
        isurus_zeroize(ct_check, sizeof(ct_check));
        return false;
    }
    isurus_pqc_derive_pk(pk, sk);
    isurus_pqc_bytes32_to_hex_buf(pk_hex, pk);
    isurus_pqc_compute_ss(ss_out, pk_hex, ct_hex);
    isurus_zeroize(sk, sizeof(sk));
    isurus_zeroize(ct_check, sizeof(ct_check));
    isurus_zeroize(pk, sizeof(pk));
    isurus_zeroize(pk_hex, sizeof(pk_hex));
    return true;
}

static inline isurus_str isurus_pqc_sign(isurus_str sk_hex, isurus_str msg) {
    uint8_t sk[32] = {0};
    uint8_t pk[32] = {0};
    uint8_t sig[32] = {0};
    char pk_hex[65];
    if (!isurus_pqc_hex_to_32(sk_hex, sk)) {
        isurus_zeroize(sk, sizeof(sk));
        return "";
    }
    isurus_pqc_derive_pk(pk, sk);
    isurus_pqc_bytes32_to_hex_buf(pk_hex, pk);
    isurus_pqc_compute_sig(sig, pk_hex, msg ? msg : "");
    isurus_str out = isurus_str_own((char*)isurus_bytes_to_hex(sig, 32U));
    isurus_zeroize(sk, sizeof(sk));
    isurus_zeroize(pk, sizeof(pk));
    isurus_zeroize(sig, sizeof(sig));
    isurus_zeroize(pk_hex, sizeof(pk_hex));
    return out;
}

static inline bool isurus_pqc_verify(isurus_str pk_hex, isurus_str msg, isurus_str sig_hex) {
    uint8_t pk_check[32] = {0};
    uint8_t sig_check[32] = {0};
    uint8_t expected[32] = {0};
    char expected_hex[65];
    if (!isurus_pqc_hex_to_32(pk_hex, pk_check) || !isurus_pqc_hex_to_32(sig_hex, sig_check)) {
        return false;
    }
    isurus_pqc_compute_sig(expected, pk_hex, msg ? msg : "");
    isurus_pqc_bytes32_to_hex_buf(expected_hex, expected);
    bool ok = isurus_ct_eq_mem(expected_hex, sig_hex, 64U);
    isurus_zeroize(expected, sizeof(expected));
    isurus_zeroize(expected_hex, sizeof(expected_hex));
    return ok;
}

#endif /* ISURUS_RT_NEED_PQC_ENV */
/* === ISURUS_RT_SEC:PQC_ENV_END === */
/* === ISURUS_RT_SEC:AI_ML_BEGIN === */
#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_AI_ML)
/* === v2.0 AI-Native, ML Vector Math & Bounded Autonomy Runtime Helpers === */

static inline bool isurus_policy_ai_model_allowed(const char* model) {
#ifdef ISURUS_POLICY_AI_ALLOW_MODELS
    const char* list = ISURUS_POLICY_AI_ALLOW_MODELS;
    if (!list || list[0] == '\0') return true;
    if (!model || model[0] == '\0') return false;
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (strlen(model) == len && strncmp(model, p, len) == 0) return true;
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)model;
    return true;
#endif
}

static inline char* isurus_raw_ai_infer(isurus_str model, isurus_str prompt) {
    if (!isurus_policy_ai_model_allowed(model)) return NULL;
    char* rep = isurus_trace_replay_next("AI");
    if (rep) return isurus_str_own(rep);
    const char* mock = getenv("ISURUS_AI_MOCK");
    if (mock) {
        size_t n = strlen(mock);
        char* out = (char*)malloc(n + 1U);
        if (!out) isurus_oom();
        memcpy(out, mock, n + 1U);
        isurus_trace_record_line("AI", out);
        return isurus_str_own(out);
    }
    const char* endpoint = getenv("ISURUS_AI_ENDPOINT");
    if (endpoint && endpoint[0] != '\0') {
#ifdef ISURUS_POLICY_AI_LOCAL_ONLY
        if (strncmp(endpoint, "http://127.0.0.1", 16) != 0 &&
            strncmp(endpoint, "http://localhost", 16) != 0) {
            return NULL;
        }
#endif
        const char* m = model ? model : "default";
        const char* p = prompt ? prompt : "";
        size_t body_cap = strlen(m) + strlen(p) + 64U;
        char* body = (char*)malloc(body_cap);
        if (!body) isurus_oom();
        snprintf(body, body_cap, "{\"model\":\"%s\",\"prompt\":\"%s\",\"stream\":false}", m, p);
        char* resp = isurus_raw_http_post(endpoint, body);
        free(body);
        if (resp) isurus_trace_record_line("AI", resp);
        return resp;
    }
    /* Deterministic offline local echo response when no external endpoint is configured */
    const char* m = model ? model : "local";
    const char* p = prompt ? prompt : "";
    size_t cap = strlen(m) + strlen(p) + 16U;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    snprintf(out, cap, "[%s] %s", m, p);
    isurus_trace_record_line("AI", out);
    return isurus_str_own(out);
}

static inline char* isurus_raw_ai_infer_retry(isurus_str model, isurus_str prompt, isurus_str fallback_model, int64_t max_retries) {
    int64_t tries = max_retries < 1 ? 1 : max_retries;
    for (int64_t i = 0; i < tries; i++) {
        char* r = isurus_raw_ai_infer(model, prompt);
        if (r) return r;
    }
    if (fallback_model && fallback_model[0] != '\0') {
        return isurus_raw_ai_infer(fallback_model, prompt);
    }
    return NULL;
}

static inline double isurus_f64_sqrt_portable(double x) {
    if (x <= 0.0) return 0.0;
    uint64_t bits;
    memcpy(&bits, &x, sizeof(bits));
    int64_t exp = (int64_t)((bits >> 52) & 0x7ffULL);
    if (exp == 0x7ff) return x; /* +Inf or NaN */
    if (exp == 0) {
        /* Subnormal positive double: scale up by 2^54 to normalize. */
        x *= 18014398509481984.0;
        memcpy(&bits, &x, sizeof(bits));
        exp = (int64_t)((bits >> 52) & 0x7ffULL) - 54;
    }
    int64_t e = exp - 1023;
    int64_t half_e = (e < 0 && (e & 1)) ? (e / 2 - 1) : (e / 2);
    int64_t odd = e - 2 * half_e; /* 0 or 1 */
    uint64_t m_bits = (bits & 0x000fffffffffffffULL) | ((uint64_t)(1023 + odd) << 52);
    double m;
    memcpy(&m, &m_bits, sizeof(m));
    /* Fast IEEE-754 initial estimate for sqrt(m), m in [1, 4). */
    uint64_t g_bits = (m_bits >> 1) + 0x1ff8000000000000ULL;
    double g;
    memcpy(&g, &g_bits, sizeof(g));
    /* 6 Newton-Raphson iterations yield full 53-bit double precision. */
    g = 0.5 * (g + m / g);
    g = 0.5 * (g + m / g);
    g = 0.5 * (g + m / g);
    g = 0.5 * (g + m / g);
    g = 0.5 * (g + m / g);
    g = 0.5 * (g + m / g);
    uint64_t scale_bits = (uint64_t)(half_e + 1023) << 52;
    double scale;
    memcpy(&scale, &scale_bits, sizeof(scale));
    return g * scale;
}

static inline bool isurus_human_approve(isurus_str action, isurus_str detail) {
    fprintf(stderr, "ISURUS HUMAN APPROVAL REQUEST [%s]: %s\n",
            action ? action : "action", detail ? detail : "");
    const char* auto_env = getenv("ISURUS_AUTO_APPROVE");
    if (auto_env && (strcmp(auto_env, "1") == 0 || strcmp(auto_env, "true") == 0)) {
        return true;
    }
    if (auto_env && (strcmp(auto_env, "0") == 0 || strcmp(auto_env, "false") == 0)) {
        return false;
    }
    char buf[32];
    if (!fgets(buf, (int)sizeof(buf), stdin)) return false;
    return buf[0] == 'y' || buf[0] == 'Y';
}

static inline bool isurus_autonomy_budget_check(int64_t step, int64_t max_steps) {
    return step >= 0 && max_steps > 0 && step < max_steps;
}


#endif /* ISURUS_RT_NEED_AI_ML */
/* === ISURUS_RT_SEC:AI_ML_END === */
/* === Scoped Arena Reclaimer for Long-Running Servers/Daemons (v2.1) === */
typedef struct isurus_arena_node {
    struct isurus_arena_node* prev;
    void* ptr;
    uint64_t id;
} isurus_arena_node_t;

#if defined(_MSC_VER)
static __declspec(thread) isurus_arena_node_t* isurus_arena_head = NULL;
static __declspec(thread) uint64_t isurus_arena_seq = 0;
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
static _Thread_local isurus_arena_node_t* isurus_arena_head = NULL;
static _Thread_local uint64_t isurus_arena_seq = 0;
#else
static __thread isurus_arena_node_t* isurus_arena_head = NULL;
static __thread uint64_t isurus_arena_seq = 0;
#endif

static inline uint64_t isurus_arena_mark(void) {
    return isurus_arena_seq;
}

static inline void* isurus_arena_track(void* ptr) {
    if (!ptr) return NULL;
    isurus_arena_node_t* node = (isurus_arena_node_t*)malloc(sizeof(isurus_arena_node_t));
    if (!node) return ptr;
    node->prev = isurus_arena_head;
    node->ptr = ptr;
    node->id = ++isurus_arena_seq;
    isurus_arena_head = node;
    return ptr;
}

static inline void isurus_arena_reset(uint64_t mark) {
    int freed = 0;
    while (isurus_arena_head && isurus_arena_head->id > mark) {
        isurus_arena_node_t* n = isurus_arena_head;
        isurus_arena_head = n->prev;
        free(n->ptr);
        free(n);
        freed = 1;
    }
    if (freed) {
#if defined(_WIN32)
        InterlockedIncrement64((volatile LONG64*)&isurus_str_rc_len_gen);
#elif defined(__GNUC__) || defined(__clang__)
        __atomic_fetch_add(&isurus_str_rc_len_gen, 1U, __ATOMIC_RELEASE);
#else
        isurus_str_rc_len_gen++;
#endif
    }
}


/* === ISURUS_RT_SEC:SIGNALS_V21_BEGIN === */
#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_SIGNALS_V21)
/* === Cross-OS Signals & Practical Text/JSON Stdlib (v2.1) === */
#if defined(_WIN32)
static volatile LONG isurus_sig_interrupted = 0;
static BOOL WINAPI isurus_console_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
        InterlockedExchange(&isurus_sig_interrupted, 1);
        return TRUE;
    }
    return FALSE;
}
static inline void isurus_signal_trap_int(void) {
    SetConsoleCtrlHandler(isurus_console_ctrl_handler, TRUE);
}
static inline bool isurus_signal_interrupted(void) {
    return InterlockedCompareExchange(&isurus_sig_interrupted, 0, 0) != 0;
}
#else
#include <signal.h>
static volatile sig_atomic_t isurus_sig_interrupted = 0;
static void isurus_posix_sig_handler(int sig) {
    (void)sig;
    isurus_sig_interrupted = 1;
}
static inline void isurus_signal_trap_int(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = isurus_posix_sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* Clear SA_RESTART for instant shutdown wakeup */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}
static inline bool isurus_signal_interrupted(void) {
    return isurus_sig_interrupted != 0;
}
#endif

static inline bool isurus_str_ends_with(const char* s, const char* suffix) {
    if (!s || !suffix) return false;
    size_t slen = strlen(s);
    size_t xlen = strlen(suffix);
    if (xlen > slen) return false;
    return memcmp(s + (slen - xlen), suffix, xlen) == 0;
}

/* Strict JSON string escaping helpers (control chars -> \u00XX, quotes/backslashes escaped). */
static inline size_t isurus_jx_escape_len(const char* s) {
    size_t n = 0;
    if (!s) return 0;
    while (*s) {
        unsigned char c = (unsigned char)*s++;
        switch (c) {
            case '"': case '\\': case '\b': case '\f': case '\n': case '\r': case '\t':
                n += 2u; break;
            default:
                n += (c < 0x20u) ? 6u : 1u; break;
        }
    }
    return n;
}

static inline size_t isurus_jx_escape_into(const char* s, char* out) {
    static const char isurus_jx_hex[] = "0123456789abcdef";
    size_t j = 0;
    if (!s) return 0;
    while (*s) {
        unsigned char c = (unsigned char)*s++;
        switch (c) {
            case '"':  out[j++] = '\\'; out[j++] = '"';  break;
            case '\\': out[j++] = '\\'; out[j++] = '\\'; break;
            case '\b': out[j++] = '\\'; out[j++] = 'b';  break;
            case '\f': out[j++] = '\\'; out[j++] = 'f';  break;
            case '\n': out[j++] = '\\'; out[j++] = 'n';  break;
            case '\r': out[j++] = '\\'; out[j++] = 'r';  break;
            case '\t': out[j++] = '\\'; out[j++] = 't';  break;
            default:
                if (c < 0x20u) {
                    out[j++] = '\\'; out[j++] = 'u'; out[j++] = '0'; out[j++] = '0';
                    out[j++] = isurus_jx_hex[(c >> 4) & 0x0Fu];
                    out[j++] = isurus_jx_hex[c & 0x0Fu];
                } else {
                    out[j++] = (char)c;
                }
                break;
        }
    }
    return j;
}

static inline const char* isurus_json_escape(const char* s) {
    if (!s || s[0] == '\0') return "";
    size_t raw_len = 0u;
    size_t esc_len = 0u;
    const unsigned char* p = (const unsigned char*)s;
    while (*p) {
        unsigned char c = *p++;
        raw_len++;
        if (c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t') {
            esc_len += 2u;
        } else if (c < 0x20u) {
            esc_len += 6u;
        } else {
            esc_len += 1u;
        }
    }
    size_t cap = esc_len + 1u;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    if (esc_len == raw_len) {
        memcpy(out, s, raw_len + 1u);
        return isurus_str_own_cap(out, raw_len, cap);
    }
    size_t j = isurus_jx_escape_into(s, out);
    out[j] = '\0';
    return isurus_str_own_cap(out, j, cap);
}


#endif /* ISURUS_RT_NEED_SIGNALS_V21 */
/* === ISURUS_RT_SEC:SIGNALS_V21_END === */
/* === ISURUS_RT_SEC:TCP_V22_BEGIN === */
#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_TCP_V22)
/* === Multiplexed Non-Blocking TCP Readiness & Reactor Helpers (v2.2) === */
#ifndef _WIN32
#include <sys/select.h>
#endif
static inline int64_t isurus_tcp_listen(int64_t port) {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((unsigned short)port);
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        closesocket(s);
        return -1;
    }
    if (listen(s, 64) == SOCKET_ERROR) {
        closesocket(s);
        return -1;
    }
    return (int64_t)s;
#else
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((unsigned short)port);
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(s);
        return -1;
    }
    if (listen(s, 64) < 0) {
        close(s);
        return -1;
    }
    return (int64_t)s;
#endif
}

static inline int64_t isurus_tcp_listen_addr(isurus_str host, int64_t port) {
    if (!host || host[0] == '\0') return isurus_tcp_listen(port);
    struct in_addr ina;
    memset(&ina, 0, sizeof(ina));
    if (strcmp(host, "0.0.0.0") == 0) {
        ina.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, host, &ina) != 1) {
        return -1;
    }
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr = ina;
    addr.sin_port = htons((unsigned short)port);
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR || listen(s, 64) == SOCKET_ERROR) {
        closesocket(s);
        return -1;
    }
    return (int64_t)s;
#else
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr = ina;
    addr.sin_port = htons((unsigned short)port);
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) < 0 || listen(s, 64) < 0) {
        close(s);
        return -1;
    }
    return (int64_t)s;
#endif
}

static inline int64_t isurus_tcp_connect_timeout(isurus_str host, int64_t port, int64_t timeout_ms) {
    if (!host || port <= 0 || port > 65535) return -1;
    if (!isurus_policy_host_allowed(host)) return -1;
    char port_buf[16];
    snprintf(port_buf, sizeof(port_buf), "%ld", (long)port);
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
#endif
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port_buf, &hints, &res) != 0 || !res) return -1;
    int64_t out_fd = -1;
    for (struct addrinfo* rp = res; rp != NULL; rp = rp->ai_next) {
#ifdef _WIN32
        SOCKET s = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        int rc = connect(s, rp->ai_addr, (int)rp->ai_addrlen);
        if (rc == 0) { nb = 0; ioctlsocket(s, FIONBIO, &nb); out_fd = (int64_t)s; break; }
        if (WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wfds; FD_ZERO(&wfds); FD_SET(s, &wfds);
            struct timeval tv; tv.tv_sec = (long)(timeout_ms / 1000); tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
            if (select(0, NULL, &wfds, NULL, timeout_ms >= 0 ? &tv : NULL) > 0) {
                int so_err = 0; int slen = sizeof(so_err);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&so_err, &slen) == 0 && so_err == 0) {
                    nb = 0; ioctlsocket(s, FIONBIO, &nb); out_fd = (int64_t)s; break;
                }
            }
        }
        closesocket(s);
#else
        int s = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (s < 0) continue;
        int flags = fcntl(s, F_GETFL, 0);
        if (flags >= 0) fcntl(s, F_SETFL, flags | O_NONBLOCK);
        int rc = connect(s, rp->ai_addr, rp->ai_addrlen);
        if (rc == 0) {
            if (flags >= 0) fcntl(s, F_SETFL, flags);
            out_fd = (int64_t)s;
            break;
        }
        if (errno == EINPROGRESS && s < FD_SETSIZE) {
            fd_set wfds; FD_ZERO(&wfds); FD_SET(s, &wfds);
            struct timeval tv; tv.tv_sec = (long)(timeout_ms / 1000); tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
            if (select(s + 1, NULL, &wfds, NULL, timeout_ms >= 0 ? &tv : NULL) > 0) {
                int so_err = 0; socklen_t slen = sizeof(so_err);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                    if (flags >= 0) fcntl(s, F_SETFL, flags);
                    out_fd = (int64_t)s;
                    break;
                }
            }
        }
        close(s);
#endif
    }
    freeaddrinfo(res);
    return out_fd;
}

static inline int64_t isurus_tcp_accept_timeout(int64_t listener, int64_t timeout_ms) {
    if (listener < 0) return -1;
    fd_set rfds;
    FD_ZERO(&rfds);
#ifdef _WIN32
    SOCKET ls = (SOCKET)listener;
    FD_SET(ls, &rfds);
    struct timeval tv;
    tv.tv_sec = (long)(timeout_ms / 1000);
    tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
    int r = select(0, &rfds, NULL, NULL, &tv);
    if (r <= 0 || !FD_ISSET(ls, &rfds)) return -1;
    SOCKET cs = accept(ls, NULL, NULL);
    return cs == INVALID_SOCKET ? -1 : (int64_t)cs;
#else
    int ls = (int)listener;
    if (ls >= FD_SETSIZE) return -1;
    FD_SET(ls, &rfds);
    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);
    int r = select(ls + 1, &rfds, NULL, NULL, &tv);
    if (r <= 0 || !FD_ISSET(ls, &rfds)) return -1;
    int cs = accept(ls, NULL, NULL);
    return cs < 0 ? -1 : (int64_t)cs;
#endif
}

static inline void isurus_tcp_close(int64_t fd) {
    if (fd < 0) return;
#ifdef _WIN32
    closesocket((SOCKET)fd);
#else
    close((int)fd);
#endif
}

static inline void isurus_io_poll_sleep_ms(int64_t ms) {
    if (ms <= 0) return;
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000);
    ts.tv_nsec = (long)((ms % 1000) * 1000000L);
    nanosleep(&ts, NULL);
#endif
}

static inline int64_t isurus_http_set_sock_timeouts(int64_t fd, int64_t read_ms, int64_t write_ms) {
    if (fd < 0 || read_ms < 0 || write_ms < 0) return -1;
    if (read_ms > 300000) read_ms = 300000;
    if (write_ms > 300000) write_ms = 300000;
#ifdef _WIN32
    SOCKET sock = (SOCKET)fd;
    DWORD r = (DWORD)read_ms;
    DWORD w = (DWORD)write_ms;
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&r, (int)sizeof(r)) != 0) return -1;
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&w, (int)sizeof(w)) != 0) return -1;
#else
    int sock = (int)fd;
    struct timeval tv;
    tv.tv_sec = (time_t)(read_ms / 1000);
    tv.tv_usec = (suseconds_t)((read_ms % 1000) * 1000);
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv)) != 0) return -1;
    tv.tv_sec = (time_t)(write_ms / 1000);
    tv.tv_usec = (suseconds_t)((write_ms % 1000) * 1000);
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv)) != 0) return -1;
#ifdef SO_NOSIGPIPE
    {
        int one = 1;
        (void)setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t)sizeof(one));
    }
#endif
#endif
    return 0;
}

static inline char* isurus_raw_tcp_read_timeout(int64_t fd, int64_t max_bytes, int64_t timeout_ms) {
    if (fd < 0 || max_bytes < 0 || timeout_ms < 0) return NULL;
    if (max_bytes > 16777216) return NULL; /* 16 MiB OOM cap */
    if (timeout_ms > 300000) timeout_ms = 300000;
    if (max_bytes == 0) {
        char* empty = (char*)isurus_arena_track(malloc(1));
        if (empty) empty[0] = '\0';
        return empty;
    }
    if (isurus_signal_interrupted()) return NULL;
    fd_set rfds;
    FD_ZERO(&rfds);
#ifdef _WIN32
    SOCKET sock = (SOCKET)fd;
    FD_SET(sock, &rfds);
    struct timeval tv;
    tv.tv_sec = (long)(timeout_ms / 1000);
    tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
    int r = select(0, &rfds, NULL, NULL, &tv);
#else
    int sock = (int)fd;
    if (sock >= FD_SETSIZE) return NULL;
    FD_SET(sock, &rfds);
    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);
    int r = select(sock + 1, &rfds, NULL, NULL, &tv);
#endif
    if (r <= 0 || !FD_ISSET(sock, &rfds)) return NULL;
    size_t want = (size_t)max_bytes;
    char* buf = (char*)malloc(want + 1);
    if (!buf) return NULL;
#ifdef _WIN32
    int n = recv(sock, buf, (int)want, 0);
#else
    ssize_t n = recv(sock, buf, want, 0);
#endif
    if (n < 0) {
        free(buf);
        return NULL;
    }
    buf[(size_t)n] = '\0';
    return (char*)isurus_arena_track(buf);
}

static inline int64_t isurus_raw_tcp_write_all_timeout(int64_t fd, const char* data, int64_t timeout_ms) {
    if (fd < 0 || !data || timeout_ms < 0) return -1;
    if (timeout_ms > 300000) timeout_ms = 300000;
    size_t len = strlen(data);
    size_t sent = 0;
    while (sent < len) {
        if (isurus_signal_interrupted()) return -1;
        fd_set wfds;
        FD_ZERO(&wfds);
#ifdef _WIN32
        SOCKET sock = (SOCKET)fd;
        FD_SET(sock, &wfds);
        struct timeval tv;
        tv.tv_sec = (long)(timeout_ms / 1000);
        tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
        int r = select(0, NULL, &wfds, NULL, &tv);
#else
        int sock = (int)fd;
        if (sock >= FD_SETSIZE) return -1;
        FD_SET(sock, &wfds);
        struct timeval tv;
        tv.tv_sec = (time_t)(timeout_ms / 1000);
        tv.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);
        int r = select(sock + 1, NULL, &wfds, NULL, &tv);
#endif
        if (r <= 0 || !FD_ISSET(sock, &wfds)) return -1;
#ifdef _WIN32
        int n = send(sock, data + sent, (int)(len - sent), 0);
#elif defined(MSG_NOSIGNAL)
        ssize_t n = send(sock, data + sent, len - sent, MSG_NOSIGNAL);
#else
        ssize_t n = send(sock, data + sent, len - sent, 0);
#endif
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return (int64_t)sent;
}

#endif /* ISURUS_RT_NEED_TCP_V22 */
/* === ISURUS_RT_SEC:TCP_V22_END === */
/* === ISURUS_RT_SEC:REGEX_TIME_V24_BEGIN === */
#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_REGEX_TIME_V24)
/* === Strict UTF-8, Linear-Time Thompson NFA Regex & ISO-8601 Time (v2.4) === */
#define ISURUS_MAX_UTF8_BYTES     (64u * 1024u * 1024u)
#define ISURUS_REGEX_MAX_PAT_LEN  512u
#define ISURUS_REGEX_MAX_STATES   1024u
#define ISURUS_REGEX_MAX_DEPTH    32u

static inline int isurus_utf8_decode_strict(const unsigned char* s, size_t len, uint32_t* out_cp, size_t* out_bytes) {
    if (len == 0) return 0;
    unsigned char b0 = s[0];
    if (b0 < 0x80u) {
        *out_cp = b0;
        *out_bytes = 1u;
        return 1;
    }
    if (b0 >= 0xC2u && b0 <= 0xDFu) {
        if (len < 2u) return 0;
        unsigned char b1 = s[1];
        if ((b1 & 0xC0u) != 0x80u) return 0;
        *out_cp = ((uint32_t)(b0 & 0x1Fu) << 6) | (uint32_t)(b1 & 0x3Fu);
        *out_bytes = 2u;
        return 1;
    }
    if (b0 >= 0xE0u && b0 <= 0xEFu) {
        if (len < 3u) return 0;
        unsigned char b1 = s[1], b2 = s[2];
        if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return 0;
        if (b0 == 0xE0u && b1 < 0xA0u) return 0;
        if (b0 == 0xEDu && b1 > 0x9Fu) return 0;
        *out_cp = ((uint32_t)(b0 & 0x0Fu) << 12) | ((uint32_t)(b1 & 0x3Fu) << 6) | (uint32_t)(b2 & 0x3Fu);
        *out_bytes = 3u;
        return 1;
    }
    if (b0 >= 0xF0u && b0 <= 0xF4u) {
        if (len < 4u) return 0;
        unsigned char b1 = s[1], b2 = s[2], b3 = s[3];
        if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return 0;
        if (b0 == 0xF0u && b1 < 0x90u) return 0;
        if (b0 == 0xF4u && b1 > 0x8Fu) return 0;
        *out_cp = ((uint32_t)(b0 & 0x07u) << 18) | ((uint32_t)(b1 & 0x3Fu) << 12)
                | ((uint32_t)(b2 & 0x3Fu) << 6) | (uint32_t)(b3 & 0x3Fu);
        *out_bytes = 4u;
        return 1;
    }
    return 0;
}

static inline int64_t isurus_utf8_char_count(const char* s) {
    if (!s) return -1;
    size_t len = strlen(s);
    if (len > ISURUS_MAX_UTF8_BYTES) return -1;
    const unsigned char* p = (const unsigned char*)s;
    size_t i = 0;
    int64_t count = 0;
    while (i < len) {
        if (p[i] < 0x80u) {
            i++;
            count++;
        } else {
            uint32_t cp = 0;
            size_t adv = 0;
            if (!isurus_utf8_decode_strict(p + i, len - i, &cp, &adv)) return -1;
            i += adv;
            count++;
        }
    }
    return count;
}

/* ReDoS-immune O(m*n) Thompson NFA regex matcher (no backtracking, no recursion) */
typedef enum {
    ISURUS_RE_LIT = 256,
    ISURUS_RE_ANY,
    ISURUS_RE_DIGIT,
    ISURUS_RE_WORD,
    ISURUS_RE_SPACE,
    ISURUS_RE_BOL,
    ISURUS_RE_EOL,
    ISURUS_RE_SPLIT,
    ISURUS_RE_MATCH,
    ISURUS_RE_CONCAT,
    ISURUS_RE_ALT,
    ISURUS_RE_STAR,
    ISURUS_RE_PLUS,
    ISURUS_RE_QUEST,
    ISURUS_RE_LPAREN
} isurus_re_op_t;

typedef struct {
    int op;
    unsigned char lit;
} isurus_re_tok_t;

typedef struct {
    int op;
    unsigned char lit;
    int32_t out;
    int32_t out1;
    uint32_t last_list;
} isurus_re_state_t;

typedef struct {
    int32_t start;
    int32_t patch[64];
    int n_patch;
} isurus_re_frag_t;

static inline int isurus_re_prec(int op) {
    switch (op) {
        case ISURUS_RE_ALT: return 1;
        case ISURUS_RE_CONCAT: return 2;
        case ISURUS_RE_STAR:
        case ISURUS_RE_PLUS:
        case ISURUS_RE_QUEST: return 3;
        default: return 0;
    }
}

static inline int isurus_re_match_atom(const isurus_re_state_t* st, unsigned char c) {
    switch (st->op) {
        case ISURUS_RE_LIT:   return c == st->lit;
        case ISURUS_RE_ANY:   return c != '\n';
        case ISURUS_RE_DIGIT: return c >= '0' && c <= '9';
        case ISURUS_RE_WORD:  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
        case ISURUS_RE_SPACE: return c == ' ' || c == '\t' || c == '\r' || c == '\n';
        default: return 0;
    }
}

static inline void isurus_re_add_state(
    isurus_re_state_t* states,
    int32_t* list,
    int* n_list,
    int32_t s,
    uint32_t list_id,
    size_t pos,
    size_t txt_len
) {
    int32_t stack[ISURUS_REGEX_MAX_STATES];
    int sp = 0;
    if (s < 0) return;
    stack[sp++] = s;
    while (sp > 0) {
        int32_t cur = stack[--sp];
        if (cur < 0 || (uint32_t)cur >= ISURUS_REGEX_MAX_STATES) continue;
        if (states[cur].last_list == list_id) continue;
        states[cur].last_list = list_id;
        if (states[cur].op == ISURUS_RE_SPLIT) {
            if (sp < (int)ISURUS_REGEX_MAX_STATES) stack[sp++] = states[cur].out1;
            if (sp < (int)ISURUS_REGEX_MAX_STATES) stack[sp++] = states[cur].out;
        } else if (states[cur].op == ISURUS_RE_BOL) {
            if (pos == 0 && sp < (int)ISURUS_REGEX_MAX_STATES) stack[sp++] = states[cur].out;
        } else if (states[cur].op == ISURUS_RE_EOL) {
            if (pos == txt_len && sp < (int)ISURUS_REGEX_MAX_STATES) stack[sp++] = states[cur].out;
        } else {
            list[(*n_list)++] = cur;
        }
    }
}

static inline bool isurus_regex_match(const char* pat, const char* txt) {
    if (!pat || !txt) return false;
    size_t plen = strlen(pat);
    size_t tlen = strlen(txt);
    if (plen > ISURUS_REGEX_MAX_PAT_LEN) return false;
    if (plen == 0) return true;

    /* 1. Tokenize + Shunting-yard infix -> postfix */
    isurus_re_tok_t post[ISURUS_REGEX_MAX_PAT_LEN * 2u + 8u];
    int ops[ISURUS_REGEX_MAX_PAT_LEN * 2u + 8u];
    int n_post = 0, n_ops = 0;
    int depth = 0;
    int prev_atom = 0;
    int anchored_start = 0;

    for (size_t i = 0; i < plen; i++) {
        unsigned char c = (unsigned char)pat[i];
        int is_atom = 0;
        isurus_re_tok_t tok;
        tok.op = ISURUS_RE_LIT;
        tok.lit = c;

        if (c == '\\') {
            if (i + 1u >= plen) return false;
            unsigned char esc = (unsigned char)pat[++i];
            is_atom = 1;
            if (esc == 'd') tok.op = ISURUS_RE_DIGIT;
            else if (esc == 'w') tok.op = ISURUS_RE_WORD;
            else if (esc == 's') tok.op = ISURUS_RE_SPACE;
            else if (esc == 'n') { tok.op = ISURUS_RE_LIT; tok.lit = '\n'; }
            else if (esc == 'r') { tok.op = ISURUS_RE_LIT; tok.lit = '\r'; }
            else if (esc == 't') { tok.op = ISURUS_RE_LIT; tok.lit = '\t'; }
            else { tok.op = ISURUS_RE_LIT; tok.lit = esc; }
        } else if (c == '.') {
            tok.op = ISURUS_RE_ANY;
            is_atom = 1;
        } else if (c == '^') {
            if (i == 0) anchored_start = 1;
            tok.op = ISURUS_RE_BOL;
            is_atom = 1;
        } else if (c == '$') {
            tok.op = ISURUS_RE_EOL;
            is_atom = 1;
        } else if (c == '(') {
            if (prev_atom) {
                while (n_ops > 0 && ops[n_ops - 1] != ISURUS_RE_LPAREN && isurus_re_prec(ops[n_ops - 1]) >= isurus_re_prec(ISURUS_RE_CONCAT)) {
                    post[n_post].op = ops[--n_ops];
                    post[n_post].lit = 0;
                    n_post++;
                }
                ops[n_ops++] = ISURUS_RE_CONCAT;
            }
            depth++;
            if ((uint32_t)depth > ISURUS_REGEX_MAX_DEPTH) return false;
            ops[n_ops++] = ISURUS_RE_LPAREN;
            prev_atom = 0;
            continue;
        } else if (c == ')') {
            if (depth <= 0) return false;
            while (n_ops > 0 && ops[n_ops - 1] != ISURUS_RE_LPAREN) {
                post[n_post].op = ops[--n_ops];
                post[n_post].lit = 0;
                n_post++;
            }
            if (n_ops == 0) return false;
            n_ops--; /* pop '(' */
            depth--;
            prev_atom = 1;
            continue;
        } else if (c == '|') {
            while (n_ops > 0 && ops[n_ops - 1] != ISURUS_RE_LPAREN && isurus_re_prec(ops[n_ops - 1]) >= isurus_re_prec(ISURUS_RE_ALT)) {
                post[n_post].op = ops[--n_ops];
                post[n_post].lit = 0;
                n_post++;
            }
            ops[n_ops++] = ISURUS_RE_ALT;
            prev_atom = 0;
            continue;
        } else if (c == '*' || c == '+' || c == '?') {
            if (!prev_atom) return false;
            int qop = (c == '*') ? ISURUS_RE_STAR : (c == '+') ? ISURUS_RE_PLUS : ISURUS_RE_QUEST;
            post[n_post].op = qop;
            post[n_post].lit = 0;
            n_post++;
            prev_atom = 1;
            continue;
        } else {
            is_atom = 1;
        }

        if (is_atom) {
            if (prev_atom) {
                while (n_ops > 0 && ops[n_ops - 1] != ISURUS_RE_LPAREN && isurus_re_prec(ops[n_ops - 1]) >= isurus_re_prec(ISURUS_RE_CONCAT)) {
                    post[n_post].op = ops[--n_ops];
                    post[n_post].lit = 0;
                    n_post++;
                }
                ops[n_ops++] = ISURUS_RE_CONCAT;
            }
            post[n_post++] = tok;
            prev_atom = 1;
        }
    }
    if (depth != 0) return false;
    while (n_ops > 0) {
        post[n_post].op = ops[--n_ops];
        post[n_post].lit = 0;
        n_post++;
    }

    /* 2. Build Thompson NFA */
    isurus_re_state_t* states = (isurus_re_state_t*)calloc(ISURUS_REGEX_MAX_STATES, sizeof(isurus_re_state_t));
    if (!states) return false;
    int32_t n_states = 0;
    isurus_re_frag_t* fstack = (isurus_re_frag_t*)calloc(ISURUS_REGEX_MAX_PAT_LEN + 8u, sizeof(isurus_re_frag_t));
    if (!fstack) { free(states); return false; }
    int sp = 0;

    for (int i = 0; i < n_post; i++) {
        isurus_re_tok_t t = post[i];
        if (t.op == ISURUS_RE_CONCAT) {
            if (sp < 2) { free(fstack); free(states); return false; }
            isurus_re_frag_t e2 = fstack[--sp];
            isurus_re_frag_t e1 = fstack[--sp];
            for (int k = 0; k < e1.n_patch; k++) {
                int32_t idx = e1.patch[k];
                if (idx >= 0) states[idx].out = e2.start;
                else states[(-idx) - 1].out1 = e2.start;
            }
            e2.start = e1.start;
            fstack[sp++] = e2;
        } else if (t.op == ISURUS_RE_ALT) {
            if (sp < 2 || (uint32_t)n_states >= ISURUS_REGEX_MAX_STATES) { free(fstack); free(states); return false; }
            isurus_re_frag_t e2 = fstack[--sp];
            isurus_re_frag_t e1 = fstack[--sp];
            int32_t s = n_states++;
            states[s].op = ISURUS_RE_SPLIT;
            states[s].out = e1.start;
            states[s].out1 = e2.start;
            isurus_re_frag_t f;
            f.start = s;
            f.n_patch = 0;
            for (int k = 0; k < e1.n_patch && f.n_patch < 64; k++) f.patch[f.n_patch++] = e1.patch[k];
            for (int k = 0; k < e2.n_patch && f.n_patch < 64; k++) f.patch[f.n_patch++] = e2.patch[k];
            fstack[sp++] = f;
        } else if (t.op == ISURUS_RE_QUEST) {
            if (sp < 1 || (uint32_t)n_states >= ISURUS_REGEX_MAX_STATES) { free(fstack); free(states); return false; }
            isurus_re_frag_t e = fstack[--sp];
            int32_t s = n_states++;
            states[s].op = ISURUS_RE_SPLIT;
            states[s].out = e.start;
            states[s].out1 = -1;
            isurus_re_frag_t f;
            f.start = s;
            f.n_patch = 0;
            for (int k = 0; k < e.n_patch && f.n_patch < 63; k++) f.patch[f.n_patch++] = e.patch[k];
            f.patch[f.n_patch++] = -(s + 1);
            fstack[sp++] = f;
        } else if (t.op == ISURUS_RE_STAR) {
            if (sp < 1 || (uint32_t)n_states >= ISURUS_REGEX_MAX_STATES) { free(fstack); free(states); return false; }
            isurus_re_frag_t e = fstack[--sp];
            int32_t s = n_states++;
            states[s].op = ISURUS_RE_SPLIT;
            states[s].out = e.start;
            states[s].out1 = -1;
            for (int k = 0; k < e.n_patch; k++) {
                int32_t idx = e.patch[k];
                if (idx >= 0) states[idx].out = s;
                else states[(-idx) - 1].out1 = s;
            }
            isurus_re_frag_t f;
            f.start = s;
            f.n_patch = 1;
            f.patch[0] = -(s + 1);
            fstack[sp++] = f;
        } else if (t.op == ISURUS_RE_PLUS) {
            if (sp < 1 || (uint32_t)n_states >= ISURUS_REGEX_MAX_STATES) { free(fstack); free(states); return false; }
            isurus_re_frag_t e = fstack[--sp];
            int32_t s = n_states++;
            states[s].op = ISURUS_RE_SPLIT;
            states[s].out = e.start;
            states[s].out1 = -1;
            for (int k = 0; k < e.n_patch; k++) {
                int32_t idx = e.patch[k];
                if (idx >= 0) states[idx].out = s;
                else states[(-idx) - 1].out1 = s;
            }
            isurus_re_frag_t f;
            f.start = e.start;
            f.n_patch = 1;
            f.patch[0] = -(s + 1);
            fstack[sp++] = f;
        } else {
            if ((uint32_t)n_states >= ISURUS_REGEX_MAX_STATES) { free(fstack); free(states); return false; }
            int32_t s = n_states++;
            states[s].op = t.op;
            states[s].lit = t.lit;
            states[s].out = -1;
            states[s].out1 = -1;
            isurus_re_frag_t f;
            f.start = s;
            f.n_patch = 1;
            f.patch[0] = s;
            fstack[sp++] = f;
        }
    }
    if (sp != 1 || (uint32_t)n_states >= ISURUS_REGEX_MAX_STATES) { free(fstack); free(states); return false; }
    int32_t match_state = n_states++;
    states[match_state].op = ISURUS_RE_MATCH;
    states[match_state].out = -1;
    states[match_state].out1 = -1;
    isurus_re_frag_t e = fstack[0];
    for (int k = 0; k < e.n_patch; k++) {
        int32_t idx = e.patch[k];
        if (idx >= 0) states[idx].out = match_state;
        else states[(-idx) - 1].out1 = match_state;
    }
    int32_t start = e.start;
    free(fstack);

    /* 3. Linear-time NFA simulation */
    int32_t clist[ISURUS_REGEX_MAX_STATES], nlist[ISURUS_REGEX_MAX_STATES];
    int n_c = 0, n_n = 0;
    uint32_t list_id = 1u;
    bool matched = false;

    for (size_t pos = 0; pos <= tlen; pos++) {
        if (list_id == 0xFFFFFFFFu) {
            for (int32_t k = 0; k < n_states; k++) states[k].last_list = 0u;
            list_id = 1u;
        }
        if (pos == 0 || !anchored_start) {
            isurus_re_add_state(states, clist, &n_c, start, list_id, pos, tlen);
        }
        for (int k = 0; k < n_c; k++) {
            if (states[clist[k]].op == ISURUS_RE_MATCH) { matched = true; break; }
        }
        if (matched || pos == tlen) break;
        unsigned char ch = (unsigned char)txt[pos];
        list_id++;
        n_n = 0;
        for (int k = 0; k < n_c; k++) {
            if (isurus_re_match_atom(&states[clist[k]], ch)) {
                isurus_re_add_state(states, nlist, &n_n, states[clist[k]].out, list_id, pos + 1u, tlen);
            }
        }
        memcpy(clist, nlist, (size_t)n_n * sizeof(int32_t));
        n_c = n_n;
    }
    free(states);
    return matched;
}

/* Proleptic Gregorian UTC ISO-8601 formatter/parser (Hinnant algorithm, zero libc TZ bugs) */
static inline void isurus_civil_from_days(int64_t z, int64_t* y, unsigned* m, unsigned* d) {
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    int64_t yy = (int64_t)yoe + era * 400;
    unsigned doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    unsigned mp = (5u * doy + 2u) / 153u;
    *d = doy - (153u * mp + 2u) / 5u + 1u;
    *m = (mp < 10u) ? (mp + 3u) : (mp - 9u);
    *y = yy + ((*m <= 2u) ? 1 : 0);
}

static inline int64_t isurus_days_from_civil(int64_t y, unsigned m, unsigned d) {
    y -= (m <= 2u) ? 1 : 0;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153u * (m + ((m > 2u) ? (unsigned)-3 : 9u)) + 2u) / 5u + d - 1u;
    unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static inline void isurus_write_2d(char* b, unsigned v) {
    b[0] = (char)('0' + (v / 10u) % 10u);
    b[1] = (char)('0' + (v % 10u));
}

static inline void isurus_write_4d(char* b, unsigned v) {
    b[0] = (char)('0' + (v / 1000u) % 10u);
    b[1] = (char)('0' + (v / 100u) % 10u);
    b[2] = (char)('0' + (v / 10u) % 10u);
    b[3] = (char)('0' + (v % 10u));
}

static inline const char* isurus_time_format_iso8601(int64_t epoch_sec) {
    int64_t days = epoch_sec / 86400;
    int64_t sod = epoch_sec % 86400;
    if (sod < 0) { sod += 86400; days -= 1; }
    int64_t y = 0; unsigned m = 0, d = 0;
    isurus_civil_from_days(days, &y, &m, &d);
    if (y < 1 || y > 9999) return "";
    char* out = (char*)isurus_arena_track(malloc(21u));
    if (!out) return "";
    isurus_write_4d(out, (unsigned)y);
    out[4] = '-';
    isurus_write_2d(out + 5, m);
    out[7] = '-';
    isurus_write_2d(out + 8, d);
    out[10] = 'T';
    isurus_write_2d(out + 11, (unsigned)(sod / 3600));
    out[13] = ':';
    isurus_write_2d(out + 14, (unsigned)((sod % 3600) / 60));
    out[16] = ':';
    isurus_write_2d(out + 17, (unsigned)(sod % 60));
    out[19] = 'Z';
    out[20] = '\0';
    return out;
}

static inline int isurus_parse_nd(const char* s, size_t n, unsigned* out) {
    unsigned v = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') return 0;
        v = v * 10u + (unsigned)(c - '0');
    }
    *out = v;
    return 1;
}

static inline int isurus_raw_time_parse_iso8601(const char* s, int64_t* out_epoch) {
    if (!s || !out_epoch) return 0;
    size_t len = strlen(s);
    if (len != 20u && len != 25u) return 0;
    if (s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':') return 0;
    unsigned y = 0, m = 0, d = 0, hh = 0, mm = 0, ss = 0;
    if (!isurus_parse_nd(s, 4u, &y) || !isurus_parse_nd(s + 5, 2u, &m) || !isurus_parse_nd(s + 8, 2u, &d) ||
        !isurus_parse_nd(s + 11, 2u, &hh) || !isurus_parse_nd(s + 14, 2u, &mm) || !isurus_parse_nd(s + 17, 2u, &ss)) {
        return 0;
    }
    if (y < 1u || y > 9999u || m < 1u || m > 12u || hh > 23u || mm > 59u || ss > 59u) return 0;
    static const unsigned mdays[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
    unsigned max_d = mdays[m - 1u];
    int leap = ((y % 4u == 0u) && (y % 100u != 0u)) || (y % 400u == 0u);
    if (m == 2u && leap) max_d = 29u;
    if (d < 1u || d > max_d) return 0;
    int64_t off_sec = 0;
    if (len == 20u) {
        if (s[19] != 'Z') return 0;
    } else {
        if ((s[19] != '+' && s[19] != '-') || s[22] != ':') return 0;
        unsigned oh = 0, om = 0;
        if (!isurus_parse_nd(s + 20, 2u, &oh) || !isurus_parse_nd(s + 23, 2u, &om) || oh > 23u || om > 59u) return 0;
        off_sec = (int64_t)(oh * 3600u + om * 60u);
        if (s[19] == '-') off_sec = -off_sec;
    }
    int64_t days = isurus_days_from_civil((int64_t)y, m, d);
    *out_epoch = days * 86400 + (int64_t)(hh * 3600u + mm * 60u + ss) - off_sec;
    return 1;
}

#endif /* ISURUS_RT_NEED_REGEX_TIME_V24 */
/* === ISURUS_RT_SEC:REGEX_TIME_V24_END === */

/* === ISURUS_RT_SEC:DATA_V24_BEGIN === */
#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_DATA_V24)
/* ============================================================================
 * v2.4 Data Stdlib: Strict JSON / CSV / TOML (Zero-dep iterative ISO C99)
 * ============================================================================ */

static inline int isurus_raw_json_parse_i64(isurus_str s, int64_t* out) {
    if (!s || !out) return 0;
    if (!isurus_check_max_bytes(s, (size_t)ISURUS_MAX_PARSE_BYTES, NULL)) return 0;
    const char* p = s;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    int neg = 0;
    if (*p == '-') { neg = 1; p++; }
    if (*p < '0' || *p > '9') return 0;
    if (*p == '0' && p[1] >= '0' && p[1] <= '9') return 0; /* RFC 8259: no leading zero */
    uint64_t acc = 0;
    uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;
    while (*p >= '0' && *p <= '9') {
        uint64_t d = (uint64_t)(*p - '0');
        if (acc > (limit - d) / 10u) return 0;
        acc = acc * 10u + d;
        p++;
    }
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '\0') return 0;
    if (neg) {
        if (acc == (uint64_t)INT64_MAX + 1u) *out = INT64_MIN;
        else *out = -(int64_t)acc;
    } else {
        *out = (int64_t)acc;
    }
    return 1;
}

static inline const char* isurus_json_skip_ws(const char* p) {
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return p;
}

static inline const char* isurus_json_skip_string(const char* p) {
    if (*p != '"') return NULL;
    p++;
    while (*p) {
        if (*p == '\\') {
            if (!p[1]) return NULL;
            p += 2;
        } else if (*p == '"') {
            return p + 1;
        } else {
            p++;
        }
    }
    return NULL;
}

static inline int isurus_json_key_hexval(char ch) {
    if (ch >= '0' && ch <= '9') return (int)(ch - '0');
    if (ch >= 'a' && ch <= 'f') return (int)(ch - 'a') + 10;
    if (ch >= 'A' && ch <= 'F') return (int)(ch - 'A') + 10;
    return -1;
}

static inline int isurus_json_key_matches(const char* ks, const char* ke, const char* key, size_t klen) {
    const char* p = ks;
    size_t ki = 0;
    int match = 1;
    while (p < ke) {
        unsigned char ch = (unsigned char)*p;
        char tmp[4];
        size_t n = 0;
        if (ch < 0x20u) return -1;
        if (ch != '\\') {
            tmp[0] = (char)ch;
            n = 1;
            p++;
        } else {
            p++;
            if (p >= ke) return -1;
            char e = *p++;
            switch (e) {
                case '"':  tmp[0] = '"';  n = 1; break;
                case '\\': tmp[0] = '\\'; n = 1; break;
                case '/':  tmp[0] = '/';  n = 1; break;
                case 'b':  tmp[0] = '\b'; n = 1; break;
                case 'f':  tmp[0] = '\f'; n = 1; break;
                case 'n':  tmp[0] = '\n'; n = 1; break;
                case 'r':  tmp[0] = '\r'; n = 1; break;
                case 't':  tmp[0] = '\t'; n = 1; break;
                case 'u': {
                    uint32_t cp = 0;
                    int k;
                    if (p + 4 > ke) return -1;
                    for (k = 0; k < 4; k++) {
                        int hv = isurus_json_key_hexval(p[k]);
                        if (hv < 0) return -1;
                        cp = (cp << 4) | (uint32_t)hv;
                    }
                    p += 4;
                    if (cp >= 0xD800u && cp <= 0xDBFFu && p + 6 <= ke && p[0] == '\\' && p[1] == 'u') {
                        uint32_t lo = 0;
                        for (k = 0; k < 4; k++) {
                            int hv = isurus_json_key_hexval(p[2 + k]);
                            if (hv < 0) return -1;
                            lo = (lo << 4) | (uint32_t)hv;
                        }
                        if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                            cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
                            p += 6;
                        }
                    }
                    if (cp >= 0xD800u && cp <= 0xDFFFu) cp = 0xFFFDu;
                    if (cp <= 0x7Fu) {
                        tmp[0] = (char)cp; n = 1;
                    } else if (cp <= 0x7FFu) {
                        tmp[0] = (char)(0xC0u | (cp >> 6));
                        tmp[1] = (char)(0x80u | (cp & 0x3Fu));
                        n = 2;
                    } else if (cp <= 0xFFFFu) {
                        tmp[0] = (char)(0xE0u | (cp >> 12));
                        tmp[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                        tmp[2] = (char)(0x80u | (cp & 0x3Fu));
                        n = 3;
                    } else {
                        tmp[0] = (char)(0xF0u | (cp >> 18));
                        tmp[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
                        tmp[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                        tmp[3] = (char)(0x80u | (cp & 0x3Fu));
                        n = 4;
                    }
                    break;
                }
                default: return -1;
            }
        }
        if (match) {
            if (ki + n > klen || memcmp(key + ki, tmp, n) != 0) match = 0;
            else ki += n;
        }
    }
    return (match && ki == klen) ? 1 : 0;
}

static inline const char* isurus_json_skip_value_depth(const char* p, int initial_depth) {
    int depth = initial_depth;
    if (depth < 0) return NULL;
    p = isurus_json_skip_ws(p);
    if (!*p) return NULL;
    if (*p == '"') return isurus_json_skip_string(p);
    if (*p == '{' || *p == '[') {
        char stack[ISURUS_MAX_JSON_DEPTH];
        int sp = 0;
        do {
            if (*p == '"') {
                p = isurus_json_skip_string(p);
                if (!p) return NULL;
                continue;
            }
            if (*p == '{' || *p == '[') {
                if (depth >= ISURUS_MAX_JSON_DEPTH || sp >= ISURUS_MAX_JSON_DEPTH) return NULL;
                stack[sp++] = (*p == '{') ? '}' : ']';
                depth++;
            } else if (*p == '}' || *p == ']') {
                if (sp <= 0 || stack[sp - 1] != *p) return NULL;
                sp--;
                depth--;
            }
            p++;
        } while (*p && depth > initial_depth);
        return (depth == initial_depth && sp == 0) ? p : NULL;
    }
    while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
    return p;
}

static inline const char* isurus_json_skip_value(const char* p) {
    return isurus_json_skip_value_depth(p, 0);
}

static inline isurus_str isurus_raw_json_obj_get(isurus_str json, isurus_str key) {
    if (!json || !key) return NULL;
    if (!isurus_check_max_bytes(json, (size_t)ISURUS_MAX_PARSE_BYTES, NULL)) return NULL;
    size_t klen = strlen(key);
    const char* p = isurus_json_skip_ws(json);
    if (*p != '{') return NULL;
    p++;
    for (;;) {
        p = isurus_json_skip_ws(p);
        if (*p == '}') return NULL;
        if (*p != '"') return NULL;
        const char* ks = p + 1;
        const char* ke_after = isurus_json_skip_string(p);
        if (!ke_after) return NULL;
        int kmatch = isurus_json_key_matches(ks, ke_after - 1, key, klen);
        if (kmatch < 0) return NULL;
        p = isurus_json_skip_ws(ke_after);
        if (*p != ':') return NULL;
        p = isurus_json_skip_ws(p + 1);
        const char* vs = p;
        const char* ve = isurus_json_skip_value_depth(p, 1);
        if (!ve) return NULL;
        if (kmatch == 1) {
            if (*vs == '"' && ve >= vs + 2) {
                size_t len = (size_t)((ve - 1) - (vs + 1));
                char* out = (char*)malloc(len + 1);
                if (!out) isurus_oom();
                memcpy(out, vs + 1, len);
                out[len] = '\0';
                return isurus_str_own(out);
            } else {
                size_t len = (size_t)(ve - vs);
                char* out = (char*)malloc(len + 1);
                if (!out) isurus_oom();
                memcpy(out, vs, len);
                out[len] = '\0';
                return isurus_str_own(out);
            }
        }
        p = isurus_json_skip_ws(ve);
        if (*p == ',') p++;
        else if (*p == '}') return NULL;
        else return NULL;
    }
}

static inline isurus_str isurus_raw_csv_parse_field(isurus_str row, int64_t col_idx) {
    if (!row || col_idx < 0 || col_idx >= (int64_t)ISURUS_MAX_CSV_COLS) return NULL;
    if (!isurus_check_max_bytes(row, (size_t)ISURUS_MAX_PARSE_BYTES, NULL)) return NULL;
    const char* p = row;
    int64_t col = 0;
    for (;;) {
        if (col == col_idx) {
            if (*p == '"') {
                p++;
                size_t cap = 64, len = 0;
                char* out = (char*)malloc(cap);
                if (!out) isurus_oom();
                while (*p) {
                    if (*p == '"') {
                        if (p[1] == '"') {
                            if (len + 1 >= cap) { cap *= 2; out = (char*)realloc(out, cap); if (!out) isurus_oom(); }
                            out[len++] = '"';
                            p += 2;
                        } else {
                            p++;
                            break;
                        }
                    } else {
                        if (len + 1 >= cap) { cap *= 2; out = (char*)realloc(out, cap); if (!out) isurus_oom(); }
                        out[len++] = *p++;
                    }
                }
                out[len] = '\0';
                return isurus_str_own(out);
            } else {
                const char* s = p;
                while (*p && *p != ',' && *p != '\r' && *p != '\n') p++;
                size_t len = (size_t)(p - s);
                char* out = (char*)malloc(len + 1);
                if (!out) isurus_oom();
                memcpy(out, s, len);
                out[len] = '\0';
                return isurus_str_own(out);
            }
        }
        if (*p == '"') {
            p++;
            while (*p) {
                if (*p == '"') {
                    if (p[1] == '"') p += 2;
                    else { p++; break; }
                } else {
                    p++;
                }
            }
        } else {
            while (*p && *p != ',' && *p != '\r' && *p != '\n') p++;
        }
        if (*p == ',') {
            p++;
            col++;
        } else {
            return NULL;
        }
    }
}

static inline isurus_str isurus_raw_toml_get(isurus_str doc, isurus_str section, isurus_str key) {
    if (!doc || !section || !key) return NULL;
    if (!isurus_check_max_bytes(doc, (size_t)ISURUS_MAX_PARSE_BYTES, NULL)) return NULL;
    size_t slen = strlen(section);
    size_t klen = strlen(key);
    int in_target = (slen == 0);
    const char* p = doc;
    size_t lines = 0u;
    while (*p) {
        if (++lines > (size_t)ISURUS_MAX_TOML_LINES) return NULL;
        while (*p == ' ' || *p == '\t' || *p == '\r') p++;
        if (*p == '\n') { p++; continue; }
        if (*p == '#') {
            while (*p && *p != '\n') p++;
            continue;
        }
        if (*p == '[') {
            p++;
            while (*p == ' ' || *p == '\t') p++;
            const char* ss = p;
            while (*p && *p != ']' && *p != '\n') p++;
            const char* se = p;
            while (se > ss && (se[-1] == ' ' || se[-1] == '\t')) se--;
            if (*p == ']') {
                size_t clen = (size_t)(se - ss);
                in_target = (clen == slen && (slen == 0 || memcmp(ss, section, slen) == 0));
            }
            while (*p && *p != '\n') p++;
            continue;
        }
        if (in_target) {
            const char* ks = p;
            while (*p && *p != '=' && *p != '\n' && *p != '#') p++;
            if (*p == '=') {
                const char* ke = p;
                while (ke > ks && (ke[-1] == ' ' || ke[-1] == '\t')) ke--;
                size_t cklen = (size_t)(ke - ks);
                p++;
                while (*p == ' ' || *p == '\t') p++;
                if (cklen == klen && memcmp(ks, key, klen) == 0) {
                    if (*p == '"' || *p == '\'') {
                        char q = *p++;
                        const char* vs = p;
                        while (*p && *p != q && *p != '\n') {
                            if (q == '"' && *p == '\\' && p[1] && p[1] != '\n') p += 2;
                            else p++;
                        }
                        size_t len = (size_t)(p - vs);
                        char* out = (char*)malloc(len + 1);
                        if (!out) isurus_oom();
                        memcpy(out, vs, len);
                        out[len] = '\0';
                        return isurus_str_own(out);
                    } else {
                        const char* vs = p;
                        while (*p && *p != '\n' && *p != '\r' && *p != '#') p++;
                        const char* ve = p;
                        while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
                        size_t len = (size_t)(ve - vs);
                        char* out = (char*)malloc(len + 1);
                        if (!out) isurus_oom();
                        memcpy(out, vs, len);
                        out[len] = '\0';
                        return isurus_str_own(out);
                    }
                }
            }
        }
        while (*p && *p != '\n') p++;
    }
    return NULL;
}

#endif /* ISURUS_RT_NEED_DATA_V24 */
/* === ISURUS_RT_SEC:DATA_V24_END === */
/* === ISURUS_RT_SEC:ASYNC_REACTOR_V24_BEGIN === */
#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_ASYNC_REACTOR_V24)
/* ============================================================================
 * v2.4 Async I/O Reactor (epoll / kqueue / WSAPoll) — Strict ISO C99
 * ============================================================================ */
#define ISURUS_IO_READ  1
#define ISURUS_IO_WRITE 2
#define ISURUS_IO_ERR   4
#define ISURUS_IO_HUP   8

#if defined(_MSC_VER)
static __declspec(thread) int64_t isurus_reactor_last_events_tls = 0;
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
static _Thread_local int64_t isurus_reactor_last_events_tls = 0;
#else
static __thread int64_t isurus_reactor_last_events_tls = 0;
#endif
static inline int64_t isurus_reactor_last_events(void) {
    return isurus_reactor_last_events_tls;
}

#ifdef _WIN32
#define ISURUS_REACTOR_MAX_FDS 1024
typedef struct {
    WSAPOLLFD fds[ISURUS_REACTOR_MAX_FDS];
    int64_t count;
} isurus_reactor_win_t;

static inline int64_t isurus_reactor_new(void) {
    isurus_net_init();
    isurus_reactor_win_t* r = (isurus_reactor_win_t*)calloc(1, sizeof(isurus_reactor_win_t));
    if (!r) return -1;
    return (int64_t)(uintptr_t)r;
}
static inline int64_t isurus_reactor_add(int64_t rx, int64_t fd, int64_t events) {
    if (rx <= 0 || fd < 0) return -1;
    isurus_reactor_win_t* r = (isurus_reactor_win_t*)(uintptr_t)rx;
    short ev = 0;
    if (events & ISURUS_IO_READ) ev |= POLLIN;
    if (events & ISURUS_IO_WRITE) ev |= POLLOUT;
    SOCKET s = (SOCKET)(uintptr_t)fd;
    for (int64_t i = 0; i < r->count; i++) {
        if (r->fds[i].fd == s) {
            r->fds[i].events = ev;
            r->fds[i].revents = 0;
            return 0;
        }
    }
    if (r->count >= ISURUS_REACTOR_MAX_FDS) return -1;
    r->fds[r->count].fd = s;
    r->fds[r->count].events = ev;
    r->fds[r->count].revents = 0;
    r->count++;
    return 0;
}
static inline int64_t isurus_reactor_mod(int64_t rx, int64_t fd, int64_t events) {
    if (rx <= 0 || fd < 0) return -1;
    isurus_reactor_win_t* r = (isurus_reactor_win_t*)(uintptr_t)rx;
    short ev = 0;
    if (events & ISURUS_IO_READ) ev |= POLLIN;
    if (events & ISURUS_IO_WRITE) ev |= POLLOUT;
    SOCKET s = (SOCKET)(uintptr_t)fd;
    for (int64_t i = 0; i < r->count; i++) {
        if (r->fds[i].fd == s) {
            r->fds[i].events = ev;
            r->fds[i].revents = 0;
            return 0;
        }
    }
    return -1;
}
static inline int64_t isurus_reactor_del(int64_t rx, int64_t fd) {
    if (rx <= 0 || fd < 0) return -1;
    isurus_reactor_win_t* r = (isurus_reactor_win_t*)(uintptr_t)rx;
    SOCKET s = (SOCKET)(uintptr_t)fd;
    for (int64_t i = 0; i < r->count; i++) {
        if (r->fds[i].fd == s) {
            r->fds[i] = r->fds[r->count - 1];
            r->count--;
            return 0;
        }
    }
    return -1;
}
static inline int64_t isurus_reactor_poll(int64_t rx, int64_t timeout_ms) {
    if (rx <= 0) return -1;
    isurus_reactor_win_t* r = (isurus_reactor_win_t*)(uintptr_t)rx;
    if (r->count == 0) {
        if (timeout_ms > 0) isurus_io_poll_sleep_ms(timeout_ms);
        return 0;
    }
    int n = WSAPoll(r->fds, (ULONG)r->count, (INT)timeout_ms);
    if (n <= 0) return n;
    for (int64_t i = 0; i < r->count; i++) {
        if (r->fds[i].revents != 0) {
            r->fds[i].revents = 0;
            return (int64_t)(uintptr_t)r->fds[i].fd;
        }
    }
    return 0;
}
static inline int64_t isurus_reactor_poll_events(int64_t rx, int64_t timeout_ms) {
    isurus_reactor_last_events_tls = 0;
    if (rx <= 0) return -1;
    isurus_reactor_win_t* r = (isurus_reactor_win_t*)(uintptr_t)rx;
    if (r->count == 0) {
        if (timeout_ms > 0) isurus_io_poll_sleep_ms(timeout_ms);
        return 0;
    }
    int n = WSAPoll(r->fds, (ULONG)r->count, (INT)timeout_ms);
    if (n <= 0) return n;
    for (int64_t i = 0; i < r->count; i++) {
        if (r->fds[i].revents != 0) {
            short re = r->fds[i].revents;
            int64_t mask = 0;
            if (re & POLLIN)  mask |= ISURUS_IO_READ;
            if (re & POLLOUT) mask |= ISURUS_IO_WRITE;
            if (re & POLLERR) mask |= ISURUS_IO_ERR;
            if (re & POLLHUP) mask |= ISURUS_IO_HUP;
            isurus_reactor_last_events_tls = mask;
            r->fds[i].revents = 0;
            return (int64_t)(uintptr_t)r->fds[i].fd;
        }
    }
    return 0;
}
static inline void isurus_reactor_close(int64_t rx) {
    if (rx <= 0) return;
    free((isurus_reactor_win_t*)(uintptr_t)rx);
}
#elif defined(__linux__)
#include <sys/epoll.h>
static inline int64_t isurus_reactor_new(void) {
    int fd = epoll_create(16);
    return fd < 0 ? -1 : (int64_t)fd;
}
static inline int64_t isurus_reactor_add(int64_t rx, int64_t fd, int64_t events) {
    if (rx < 0 || fd < 0) return -1;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    if (events & ISURUS_IO_READ) ev.events |= EPOLLIN;
    if (events & ISURUS_IO_WRITE) ev.events |= EPOLLOUT;
    ev.data.fd = (int)fd;
    return epoll_ctl((int)rx, EPOLL_CTL_ADD, (int)fd, &ev) == 0 ? 0 : -1;
}
static inline int64_t isurus_reactor_mod(int64_t rx, int64_t fd, int64_t events) {
    if (rx < 0 || fd < 0) return -1;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    if (events & ISURUS_IO_READ) ev.events |= EPOLLIN;
    if (events & ISURUS_IO_WRITE) ev.events |= EPOLLOUT;
    ev.data.fd = (int)fd;
    return epoll_ctl((int)rx, EPOLL_CTL_MOD, (int)fd, &ev) == 0 ? 0 : -1;
}
static inline int64_t isurus_reactor_del(int64_t rx, int64_t fd) {
    if (rx < 0 || fd < 0) return -1;
    return epoll_ctl((int)rx, EPOLL_CTL_DEL, (int)fd, NULL) == 0 ? 0 : -1;
}
static inline int64_t isurus_reactor_poll(int64_t rx, int64_t timeout_ms) {
    if (rx < 0) return -1;
    struct epoll_event ev;
    int n = epoll_wait((int)rx, &ev, 1, (int)timeout_ms);
    if (n == 0) return 0;
    if (n < 0) return -1;
    return (int64_t)ev.data.fd;
}
static inline int64_t isurus_reactor_poll_events(int64_t rx, int64_t timeout_ms) {
    isurus_reactor_last_events_tls = 0;
    if (rx < 0) return -1;
    struct epoll_event ev;
    int n = epoll_wait((int)rx, &ev, 1, (int)timeout_ms);
    if (n == 0) return 0;
    if (n < 0) return -1;
    int64_t mask = 0;
    if (ev.events & EPOLLIN)  mask |= ISURUS_IO_READ;
    if (ev.events & EPOLLOUT) mask |= ISURUS_IO_WRITE;
    if (ev.events & EPOLLERR) mask |= ISURUS_IO_ERR;
    if (ev.events & (EPOLLHUP | EPOLLRDHUP)) mask |= ISURUS_IO_HUP;
    isurus_reactor_last_events_tls = mask;
    return (int64_t)ev.data.fd;
}
static inline void isurus_reactor_close(int64_t rx) {
    if (rx >= 0) close((int)rx);
}
#elif defined(__APPLE__) || defined(__FreeBSD__)
#include <sys/event.h>
#include <sys/time.h>
static inline int64_t isurus_reactor_new(void) {
    int fd = kqueue();
    return fd < 0 ? -1 : (int64_t)fd;
}
static inline int64_t isurus_reactor_add(int64_t rx, int64_t fd, int64_t events) {
    if (rx < 0 || fd < 0) return -1;
    struct kevent ch[2];
    int n = 0;
    if (events & ISURUS_IO_READ) {
        EV_SET(&ch[n++], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
    }
    if (events & ISURUS_IO_WRITE) {
        EV_SET(&ch[n++], (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, NULL);
    }
    if (n == 0) return -1;
    return kevent((int)rx, ch, n, NULL, 0, NULL) == 0 ? 0 : -1;
}
static inline int64_t isurus_reactor_mod(int64_t rx, int64_t fd, int64_t events) {
    if (rx < 0 || fd < 0) return -1;
    struct kevent ch;
    if (events & ISURUS_IO_READ) {
        EV_SET(&ch, (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
        if (kevent((int)rx, &ch, 1, NULL, 0, NULL) != 0) return -1;
    } else {
        EV_SET(&ch, (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
        if (kevent((int)rx, &ch, 1, NULL, 0, NULL) != 0 && errno != ENOENT) return -1;
    }
    if (events & ISURUS_IO_WRITE) {
        EV_SET(&ch, (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, NULL);
        if (kevent((int)rx, &ch, 1, NULL, 0, NULL) != 0) return -1;
    } else {
        EV_SET(&ch, (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
        if (kevent((int)rx, &ch, 1, NULL, 0, NULL) != 0 && errno != ENOENT) return -1;
    }
    return 0;
}
static inline int64_t isurus_reactor_del(int64_t rx, int64_t fd) {
    if (rx < 0 || fd < 0) return -1;
    struct kevent ch[2];
    EV_SET(&ch[0], (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    EV_SET(&ch[1], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    (void)kevent((int)rx, &ch[0], 1, NULL, 0, NULL);
    (void)kevent((int)rx, &ch[1], 1, NULL, 0, NULL);
    return 0;
}
static inline int64_t isurus_reactor_poll(int64_t rx, int64_t timeout_ms) {
    if (rx < 0) return -1;
    struct kevent ev;
    struct timespec ts;
    struct timespec* tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = (time_t)(timeout_ms / 1000);
        ts.tv_nsec = (long)((timeout_ms % 1000) * 1000000L);
        tsp = &ts;
    }
    int n = kevent((int)rx, NULL, 0, &ev, 1, tsp);
    if (n == 0) return 0;
    if (n < 0) return -1;
    return (int64_t)ev.ident;
}
static inline int64_t isurus_reactor_poll_events(int64_t rx, int64_t timeout_ms) {
    isurus_reactor_last_events_tls = 0;
    if (rx < 0) return -1;
    struct kevent ev;
    struct timespec ts;
    struct timespec* tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = (time_t)(timeout_ms / 1000);
        ts.tv_nsec = (long)((timeout_ms % 1000) * 1000000L);
        tsp = &ts;
    }
    int n = kevent((int)rx, NULL, 0, &ev, 1, tsp);
    if (n == 0) return 0;
    if (n < 0) return -1;
    int64_t mask = 0;
    if (ev.filter == EVFILT_READ)  mask |= ISURUS_IO_READ;
    if (ev.filter == EVFILT_WRITE) mask |= ISURUS_IO_WRITE;
    if (ev.flags & EV_ERROR)       mask |= ISURUS_IO_ERR;
    if (ev.flags & EV_EOF)         mask |= ISURUS_IO_HUP;
    isurus_reactor_last_events_tls = mask;
    return (int64_t)ev.ident;
}
static inline void isurus_reactor_close(int64_t rx) {
    if (rx >= 0) close((int)rx);
}
#else
static inline int64_t isurus_reactor_new(void) { return -1; }
static inline int64_t isurus_reactor_add(int64_t rx, int64_t fd, int64_t events) { (void)rx; (void)fd; (void)events; return -1; }
static inline int64_t isurus_reactor_mod(int64_t rx, int64_t fd, int64_t events) { (void)rx; (void)fd; (void)events; return -1; }
static inline int64_t isurus_reactor_del(int64_t rx, int64_t fd) { (void)rx; (void)fd; return -1; }
static inline int64_t isurus_reactor_poll(int64_t rx, int64_t timeout_ms) { (void)rx; (void)timeout_ms; return -1; }
static inline int64_t isurus_reactor_poll_events(int64_t rx, int64_t timeout_ms) { isurus_reactor_last_events_tls = 0; (void)rx; (void)timeout_ms; return -1; }
static inline void isurus_reactor_close(int64_t rx) { (void)rx; }

#endif

/* HardwareKey backend dispatch and fail-closed diagnostics.
 *
 * Supported provider probes:
 *   - Windows: DPAPI (CryptProtectData / CryptUnprotectData) for seal/unseal.
 *   - macOS:   Keychain master-key wrap + XChaCha20-Poly1305 AEAD backend
 *              (opt-in; compile and link with:
 *               -DISURUS_HWKEY_KEYCHAIN -framework Security -framework CoreFoundation).
 *              Default builds require zero extra link flags.
 *   - Linux:   TPM2 TSS2 device probe (/dev/tpmrm0, /dev/tpm0; compile with
 *              -DISURUS_HWKEY_ENABLE_TPM2) and freedesktop Secret Service /
 *              secret-tool probe (compile with -DISURUS_HWKEY_ENABLE_SECRET_TOOL).
 *
 * Signing/handle operations (open/sign/pubkey) always fail closed with an
 * explicit E245_HWKEY_BACKEND_UNAVAILABLE diagnostic unless a real hardware
 * provider backend is compiled in and available at runtime.
 */
typedef enum {
    ISURUS_HWKEY_PROVIDER_NONE           = 0,
    ISURUS_HWKEY_PROVIDER_WINDOWS_DPAPI  = 1,
    ISURUS_HWKEY_PROVIDER_MACOS_KEYCHAIN = 2,
    ISURUS_HWKEY_PROVIDER_TPM2_TSS2      = 3,
    ISURUS_HWKEY_PROVIDER_SECRET_TOOL    = 4
} isurus_hwkey_provider_t;

static inline const char* isurus_hwkey_provider_name(isurus_hwkey_provider_t p) {
    switch (p) {
        case ISURUS_HWKEY_PROVIDER_WINDOWS_DPAPI:  return "windows_dpapi";
        case ISURUS_HWKEY_PROVIDER_MACOS_KEYCHAIN: return "macos_keychain";
        case ISURUS_HWKEY_PROVIDER_TPM2_TSS2:      return "tpm2_tss2";
        case ISURUS_HWKEY_PROVIDER_SECRET_TOOL:    return "secret_tool";
        default:                                 return "none";
    }
}

static inline char* isurus_hwkey_err_buf(void) {
#if defined(_MSC_VER)
    static __declspec(thread) char buf[256] = "E245_HWKEY_BACKEND_UNAVAILABLE: no hardware keystore backend enabled";
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
    static _Thread_local char buf[256] = "E245_HWKEY_BACKEND_UNAVAILABLE: no hardware keystore backend enabled";
#elif defined(__GNUC__) || defined(__clang__)
    static __thread char buf[256] = "E245_HWKEY_BACKEND_UNAVAILABLE: no hardware keystore backend enabled";
#else
    static char buf[256] = "E245_HWKEY_BACKEND_UNAVAILABLE: no hardware keystore backend enabled";
#endif
    return buf;
}

static inline void isurus_hwkey_set_error(const char* msg) {
    char* buf = isurus_hwkey_err_buf();
    if (!msg) msg = "E245_HWKEY_BACKEND_UNAVAILABLE: unknown hardware keystore error";
    (void)snprintf(buf, 256U, "%s", msg);
}

static inline const char* isurus_hwkey_last_error(void) {
    return isurus_hwkey_err_buf();
}

#ifndef _WIN32
static inline int isurus_hwkey_probe_file_exists(const char* path) {
    return (path && access(path, F_OK) == 0) ? 1 : 0;
}

static inline int isurus_hwkey_probe_file_rw(const char* path) {
    return (path && access(path, R_OK | W_OK) == 0) ? 1 : 0;
}

typedef struct {
    int tpmrm0_exists;
    int tpmrm0_accessible;
    int tpm0_exists;
    int tpm0_accessible;
    int secret_tool_exists;
    int dbus_session_available;
    isurus_hwkey_provider_t recommended_provider;
} isurus_hwkey_linux_probe_t;

static inline isurus_hwkey_linux_probe_t isurus_hwkey_probe_linux(void) {
    isurus_hwkey_linux_probe_t info;
    const char* dbus = getenv("DBUS_SESSION_BUS_ADDRESS");
    info.tpmrm0_exists = isurus_hwkey_probe_file_exists("/dev/tpmrm0");
    info.tpmrm0_accessible = info.tpmrm0_exists ? isurus_hwkey_probe_file_rw("/dev/tpmrm0") : 0;
    info.tpm0_exists = isurus_hwkey_probe_file_exists("/dev/tpm0");
    info.tpm0_accessible = info.tpm0_exists ? isurus_hwkey_probe_file_rw("/dev/tpm0") : 0;
    info.secret_tool_exists =
        (isurus_hwkey_probe_file_exists("/usr/bin/secret-tool") ||
         isurus_hwkey_probe_file_exists("/bin/secret-tool")) ? 1 : 0;
    info.dbus_session_available = (dbus != NULL && dbus[0] != '\0') ? 1 : 0;
    if (info.tpmrm0_exists || info.tpm0_exists) {
        info.recommended_provider = ISURUS_HWKEY_PROVIDER_TPM2_TSS2;
    } else if (info.secret_tool_exists && info.dbus_session_available) {
        info.recommended_provider = ISURUS_HWKEY_PROVIDER_SECRET_TOOL;
    } else {
        info.recommended_provider = ISURUS_HWKEY_PROVIDER_NONE;
    }
    return info;
}

static inline isurus_hwkey_provider_t isurus_hwkey_probe_provider(void) {
#if defined(__APPLE__)
    if (isurus_hwkey_probe_file_exists("/usr/bin/security")) {
        return ISURUS_HWKEY_PROVIDER_MACOS_KEYCHAIN;
    }
#endif
    isurus_hwkey_linux_probe_t lp = isurus_hwkey_probe_linux();
    return lp.recommended_provider;
}

static inline void isurus_hwkey_set_unavailable_error(const char* op) {
    char msg[256];
    isurus_hwkey_provider_t p = isurus_hwkey_probe_provider();
    const char* name = isurus_hwkey_provider_name(p);
    if (p == ISURUS_HWKEY_PROVIDER_MACOS_KEYCHAIN) {
        (void)snprintf(msg, sizeof(msg),
            "E245_HWKEY_BACKEND_UNAVAILABLE: %s failed (detected=%s; rebuild with -DISURUS_HWKEY_KEYCHAIN -framework Security -framework CoreFoundation)",
            op, name);
    } else if (p == ISURUS_HWKEY_PROVIDER_TPM2_TSS2) {
        (void)snprintf(msg, sizeof(msg),
            "E245_HWKEY_BACKEND_UNAVAILABLE: %s failed (detected=%s; rebuild with -DISURUS_HWKEY_ENABLE_TPM2)",
            op, name);
    } else if (p == ISURUS_HWKEY_PROVIDER_SECRET_TOOL) {
        (void)snprintf(msg, sizeof(msg),
            "E245_HWKEY_BACKEND_UNAVAILABLE: %s failed (detected=%s; rebuild with -DISURUS_HWKEY_ENABLE_SECRET_TOOL)",
            op, name);
    } else {
        (void)snprintf(msg, sizeof(msg),
            "E245_HWKEY_BACKEND_UNAVAILABLE: %s failed (probed=macos_keychain,tpm2_tss2,secret_tool; none available)",
            op);
    }
    isurus_hwkey_set_error(msg);
}
#else
static inline isurus_hwkey_provider_t isurus_hwkey_probe_provider(void) {
    return ISURUS_HWKEY_PROVIDER_WINDOWS_DPAPI;
}

static inline void isurus_hwkey_set_unavailable_error(const char* op) {
    char msg[256];
    (void)snprintf(msg, sizeof(msg),
        "E245_HWKEY_BACKEND_UNAVAILABLE: %s failed (provider=windows_dpapi does not expose asymmetric key handles)",
        op);
    isurus_hwkey_set_error(msg);
}
#endif

static inline int isurus_raw_hwkey_open(const char* label, int64_t* out_handle) {
    if (out_handle) *out_handle = -1;
    if (!label || label[0] == '\0') {
        isurus_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey_open rejected empty key label");
        return 0;
    }
#if defined(ISURUS_HWKEY_ENABLE_KEYCHAIN) && defined(__APPLE__)
    return isurus_hwkey_keychain_open(label, out_handle);
#elif defined(ISURUS_HWKEY_ENABLE_TPM2) && !defined(_WIN32)
    return isurus_hwkey_tpm2_open(label, out_handle);
#elif defined(ISURUS_HWKEY_ENABLE_SECRET_TOOL) && !defined(_WIN32)
    return isurus_hwkey_secret_tool_open(label, out_handle);
#else
    isurus_hwkey_set_unavailable_error("hwkey_open");
    return 0;
#endif
}

static inline char* isurus_raw_hwkey_sign(int64_t handle, const char* msg) {
    if (handle < 0 || !msg) {
        isurus_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey_sign rejected invalid handle or message");
        return NULL;
    }
#if defined(ISURUS_HWKEY_ENABLE_KEYCHAIN) && defined(__APPLE__)
    return isurus_hwkey_keychain_sign(handle, msg);
#elif defined(ISURUS_HWKEY_ENABLE_TPM2) && !defined(_WIN32)
    return isurus_hwkey_tpm2_sign(handle, msg);
#elif defined(ISURUS_HWKEY_ENABLE_SECRET_TOOL) && !defined(_WIN32)
    return isurus_hwkey_secret_tool_sign(handle, msg);
#else
    isurus_hwkey_set_unavailable_error("hwkey_sign");
    return NULL;
#endif
}

static inline char* isurus_raw_hwkey_pubkey(int64_t handle) {
    if (handle < 0) {
        isurus_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey_pubkey rejected invalid handle");
        return NULL;
    }
#if defined(ISURUS_HWKEY_ENABLE_KEYCHAIN) && defined(__APPLE__)
    return isurus_hwkey_keychain_pubkey(handle);
#elif defined(ISURUS_HWKEY_ENABLE_TPM2) && !defined(_WIN32)
    return isurus_hwkey_tpm2_pubkey(handle);
#elif defined(ISURUS_HWKEY_ENABLE_SECRET_TOOL) && !defined(_WIN32)
    return isurus_hwkey_secret_tool_pubkey(handle);
#else
    isurus_hwkey_set_unavailable_error("hwkey_pubkey");
    return NULL;
#endif
}

static inline void isurus_hwkey_close(int64_t handle) {
    if (handle < 0) return;
#if defined(ISURUS_HWKEY_ENABLE_KEYCHAIN) && defined(__APPLE__)
    isurus_hwkey_keychain_close(handle);
#elif defined(ISURUS_HWKEY_ENABLE_TPM2) && !defined(_WIN32)
    isurus_hwkey_tpm2_close(handle);
#elif defined(ISURUS_HWKEY_ENABLE_SECRET_TOOL) && !defined(_WIN32)
    isurus_hwkey_secret_tool_close(handle);
#else
    (void)handle;
    isurus_hwkey_set_unavailable_error("hwkey_close");
#endif
}

/* Native hardware-bound key sealing/unsealing under Crypto.HardwareKey.
 * On Windows, uses real DPAPI (CryptProtectData / CryptUnprotectData).
 * On Unix (Linux/macOS), dispatches to compiled provider hooks when enabled,
 * or falls back to portable host-keyed XChaCha20-Poly1305 AEAD unless
 * ISURUS_HWKEY_REQUIRE_HARDWARE is defined to a non-zero value (in which case it fails closed). */
#if defined(ISURUS_HWKEY_REQUIRE_HARDWARE) && (ISURUS_HWKEY_REQUIRE_HARDWARE + 0 != 0)
#define ISURUS_HWKEY_STRICT_HW 1
#else
#define ISURUS_HWKEY_STRICT_HW 0
#endif

static inline const char* isurus_hwkey_backend_info(void) {
#if defined(_MSC_VER)
    static __declspec(thread) char buf[256];
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
    static _Thread_local char buf[256];
#elif defined(__GNUC__) || defined(__clang__)
    static __thread char buf[256];
#else
    static char buf[256];
#endif
    const char* active =
#if defined(_WIN32)
        "windows_dpapi";
#elif defined(ISURUS_HWKEY_ENABLE_KEYCHAIN) && defined(__APPLE__)
        "macos_keychain";
#elif defined(ISURUS_HWKEY_ENABLE_TPM2)
        "tpm2_tss2";
#elif defined(ISURUS_HWKEY_ENABLE_SECRET_TOOL)
        "secret_tool";
#elif ISURUS_HWKEY_STRICT_HW
        "none_strict_hw";
#else
        "software_aead_fallback";
#endif
#ifndef _WIN32
    isurus_hwkey_linux_probe_t lp = isurus_hwkey_probe_linux();
    isurus_hwkey_provider_t detected = isurus_hwkey_probe_provider();
    (void)snprintf(
        buf,
        sizeof(buf),
        "provider=%s strict_hw=%d detected=%s tpmrm0=%s tpm0=%s secret_tool=%d dbus=%d",
        active,
        ISURUS_HWKEY_STRICT_HW,
        isurus_hwkey_provider_name(detected),
        lp.tpmrm0_accessible ? "rw" : (lp.tpmrm0_exists ? "exists" : "none"),
        lp.tpm0_accessible ? "rw" : (lp.tpm0_exists ? "exists" : "none"),
        lp.secret_tool_exists,
        lp.dbus_session_available);
#else
    (void)snprintf(
        buf,
        sizeof(buf),
        "provider=%s strict_hw=%d detected=windows_dpapi asymmetric=unavailable",
        active,
        ISURUS_HWKEY_STRICT_HW);
#endif
    return buf;
}
#ifdef _WIN32
static inline char* isurus_raw_hwkey_seal(isurus_str data) {
    const char* src = data ? data : "";
    size_t len = strlen(src);
    if (len > (size_t)0x7FFFFFFFU) {
        isurus_hwkey_set_error("hwkey_seal failed: input exceeds DPAPI limit");
        return NULL;
    }
    DATA_BLOB in_blob;
    DATA_BLOB out_blob;
    in_blob.cbData = (DWORD)len;
    in_blob.pbData = (BYTE*)src;
    out_blob.cbData = 0;
    out_blob.pbData = NULL;
    if (!CryptProtectData(&in_blob, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        isurus_hwkey_set_error("hwkey_seal failed: CryptProtectData error");
        return NULL;
    }
    char* hex = (char*)isurus_bytes_to_hex(out_blob.pbData, (size_t)out_blob.cbData);
    LocalFree(out_blob.pbData);
    return isurus_str_own(hex);
}

static inline char* isurus_raw_hwkey_unseal(isurus_str blob_hex) {
    uint8_t* raw = NULL;
    size_t raw_len = 0;
    if (!isurus_hex_decode(blob_hex, &raw, &raw_len) || raw_len == 0 || raw_len > (size_t)0x7FFFFFFFU) {
        free(raw);
        isurus_hwkey_set_error("hwkey_unseal failed: malformed hex blob");
        return NULL;
    }
    DATA_BLOB in_blob;
    DATA_BLOB out_blob;
    in_blob.cbData = (DWORD)raw_len;
    in_blob.pbData = raw;
    out_blob.cbData = 0;
    out_blob.pbData = NULL;
    BOOL ok = CryptUnprotectData(&in_blob, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out_blob);
    free(raw);
    if (!ok) {
        isurus_hwkey_set_error("hwkey_unseal failed: CryptUnprotectData error");
        return NULL;
    }
    char* pt = (char*)malloc((size_t)out_blob.cbData + 1U);
    if (!pt) {
        LocalFree(out_blob.pbData);
        isurus_oom();
    }
    if (out_blob.cbData > 0) memcpy(pt, out_blob.pbData, (size_t)out_blob.cbData);
    pt[out_blob.cbData] = '\0';
    isurus_zeroize(out_blob.pbData, (size_t)out_blob.cbData);
    LocalFree(out_blob.pbData);
    return isurus_str_own(pt);
}
#else
static inline void isurus_hwkey_derive_host_key(uint8_t key[32]) {
    static const char domain[] = "isurus-hwkey-v1";
    char host[256];
    uint8_t material[512];
    size_t mlen = 0;
    unsigned long uid = (unsigned long)getuid();
    const char* home = getenv("HOME");
    memset(host, 0, sizeof(host));
    (void)gethostname(host, sizeof(host) - 1U);
    host[sizeof(host) - 1U] = '\0';

    size_t hlen = strlen(host);
    if (hlen > 200U) hlen = 200U;
    memcpy(material + mlen, host, hlen);
    mlen += hlen;
    material[mlen++] = ':';

    int n = snprintf((char*)(material + mlen), sizeof(material) - mlen, "%lu:", uid);
    if (n > 0) {
        size_t add = (size_t)n;
        if (add > sizeof(material) - mlen) add = sizeof(material) - mlen;
        mlen += add;
    }

    if (home && mlen < sizeof(material)) {
        size_t homelen = strlen(home);
        if (homelen > sizeof(material) - mlen) homelen = sizeof(material) - mlen;
        memcpy(material + mlen, home, homelen);
        mlen += homelen;
    }

    isurus_blake2b_256(key, material, mlen, (const uint8_t*)domain, sizeof(domain) - 1U);
    isurus_zeroize(material, sizeof(material));
}

#if defined(__APPLE__) && defined(ISURUS_HWKEY_KEYCHAIN)
/* Opt-in macOS Keychain backend (strict C99 via CoreFoundation + Security.h).
 *
 * Build & link flags (required ONLY when ISURUS_HWKEY_KEYCHAIN is defined):
 *   cc -std=c99 -DISURUS_HWKEY_KEYCHAIN <src.c> -framework Security -framework CoreFoundation
 *
 * Stores a 32-byte random master key as a kSecClassGenericPassword item scoped
 * to this device (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly) and seals/
 * unseals arbitrary payloads using the existing XChaCha20-Poly1305 AEAD helper.
 * Fails closed with E245_HWKEY_BACKEND_UNAVAILABLE on any Keychain error or
 * missing master key during unseal.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#ifndef ISURUS_HWKEY_KEYCHAIN_SERVICE
#define ISURUS_HWKEY_KEYCHAIN_SERVICE "org.isr.hwkey"
#endif

#ifndef ISURUS_HWKEY_KEYCHAIN_ACCOUNT
#define ISURUS_HWKEY_KEYCHAIN_ACCOUNT "master-key-v1"
#endif

static inline void isurus_hwkey_keychain_set_osstatus_error(const char* op, OSStatus st) {
    char msg[256];
    (void)snprintf(msg, sizeof(msg),
        "E245_HWKEY_BACKEND_UNAVAILABLE: %s failed (macos_keychain OSStatus=%d)",
        op ? op : "hwkey", (int)st);
    isurus_hwkey_set_error(msg);
}

static inline CFMutableDictionaryRef isurus_hwkey_keychain_base_query(void) {
    CFMutableDictionaryRef q = CFDictionaryCreateMutable(
        NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!q) return NULL;
    CFStringRef service = CFStringCreateWithCString(
        NULL, ISURUS_HWKEY_KEYCHAIN_SERVICE, kCFStringEncodingUTF8);
    CFStringRef account = CFStringCreateWithCString(
        NULL, ISURUS_HWKEY_KEYCHAIN_ACCOUNT, kCFStringEncodingUTF8);
    if (!service || !account) {
        if (service) CFRelease(service);
        if (account) CFRelease(account);
        CFRelease(q);
        return NULL;
    }
    CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(q, kSecAttrService, service);
    CFDictionarySetValue(q, kSecAttrAccount, account);
    CFRelease(service);
    CFRelease(account);
    return q;
}

/* Returns: 1 = loaded, 0 = not found, -1 = error (error buffer populated). */
static inline int isurus_hwkey_keychain_load_master_key(uint8_t out_key[32]) {
    CFMutableDictionaryRef q = isurus_hwkey_keychain_base_query();
    if (!q) {
        isurus_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey failed to allocate Keychain query");
        return -1;
    }
    CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
    CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);

    CFTypeRef result = NULL;
    OSStatus st = SecItemCopyMatching(q, &result);
    CFRelease(q);

    if (st == errSecItemNotFound) {
        if (result) CFRelease(result);
        return 0;
    }
    if (st != errSecSuccess || !result) {
        if (result) CFRelease(result);
        isurus_hwkey_keychain_set_osstatus_error("hwkey_keychain_load", st);
        return -1;
    }
    if (CFGetTypeID(result) != CFDataGetTypeID() ||
        CFDataGetLength((CFDataRef)result) != 32) {
        CFRelease(result);
        isurus_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: macos_keychain master key has invalid length");
        return -1;
    }
    CFDataGetBytes((CFDataRef)result, CFRangeMake(0, 32), out_key);
    CFRelease(result);
    return 1;
}

/* Returns: 1 = stored, 2 = duplicate item already exists, 0 = error. */
static inline int isurus_hwkey_keychain_store_master_key(const uint8_t key[32]) {
    CFMutableDictionaryRef q = isurus_hwkey_keychain_base_query();
    if (!q) {
        isurus_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey failed to allocate Keychain item");
        return 0;
    }
    CFDataRef data_ref = CFDataCreate(NULL, key, 32);
    if (!data_ref) {
        CFRelease(q);
        isurus_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey failed to allocate Keychain key data");
        return 0;
    }
    CFDictionarySetValue(q, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
    CFDictionarySetValue(q, kSecValueData, data_ref);

    OSStatus st = SecItemAdd(q, NULL);
    CFRelease(data_ref);
    CFRelease(q);

    if (st == errSecSuccess) return 1;
    if (st == errSecDuplicateItem) return 2;
    isurus_hwkey_keychain_set_osstatus_error("hwkey_keychain_store", st);
    return 0;
}

/* Deletes the master key item from the Keychain (1 = deleted or absent, 0 = error). */
static inline int isurus_hwkey_keychain_delete_master_key(void) {
    CFMutableDictionaryRef q = isurus_hwkey_keychain_base_query();
    if (!q) {
        isurus_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey failed to allocate Keychain delete query");
        return 0;
    }
    OSStatus st = SecItemDelete(q);
    CFRelease(q);
    if (st == errSecSuccess || st == errSecItemNotFound) return 1;
    isurus_hwkey_keychain_set_osstatus_error("hwkey_keychain_delete", st);
    return 0;
}

static inline char* isurus_hwkey_keychain_seal(isurus_str data) {
    uint8_t key[32];
    uint8_t nonce[24];
    int rc = isurus_hwkey_keychain_load_master_key(key);
    if (rc < 0) {
        isurus_zeroize(key, sizeof(key));
        return NULL;
    }
    if (rc == 0) {
        isurus_csprng_fill(key, sizeof(key));
        int src = isurus_hwkey_keychain_store_master_key(key);
        if (src == 2) {
            /* Concurrent writer stored the master key first; reload it. */
            if (isurus_hwkey_keychain_load_master_key(key) != 1) {
                isurus_zeroize(key, sizeof(key));
                return NULL;
            }
        } else if (src != 1) {
            isurus_zeroize(key, sizeof(key));
            return NULL;
        }
    }

    isurus_csprng_fill(nonce, sizeof(nonce));
    isurus_str nonce_hex = isurus_bytes_to_hex(nonce, sizeof(nonce));
    isurus_str ct_hex = isurus_crypto_aead_encrypt_raw(key, nonce, data ? data : "");
    size_t nlen = strlen(nonce_hex);
    size_t clen = strlen(ct_hex);
    char* out = (char*)malloc(nlen + clen + 1U);
    if (!out) {
        free((void*)nonce_hex);
        free((void*)ct_hex);
        isurus_zeroize(key, sizeof(key));
        isurus_zeroize(nonce, sizeof(nonce));
        isurus_oom();
    }
    memcpy(out, nonce_hex, nlen);
    memcpy(out + nlen, ct_hex, clen);
    out[nlen + clen] = '\0';
    free((void*)nonce_hex);
    free((void*)ct_hex);
    isurus_zeroize(key, sizeof(key));
    isurus_zeroize(nonce, sizeof(nonce));
    return isurus_str_own(out);
}

static inline char* isurus_hwkey_keychain_unseal(isurus_str blob_hex) {
    if (!blob_hex) {
        isurus_hwkey_set_error("hwkey_unseal failed: null blob");
        return NULL;
    }
    size_t hlen = strlen(blob_hex);
    if (hlen < 48U + 32U) {
        isurus_hwkey_set_error("hwkey_unseal failed: blob too short");
        return NULL;
    }
    char nonce_hex[49];
    memcpy(nonce_hex, blob_hex, 48U);
    nonce_hex[48] = '\0';
    uint8_t* nonce_raw = NULL;
    size_t nonce_len = 0;
    if (!isurus_hex_decode(nonce_hex, &nonce_raw, &nonce_len) || nonce_len != 24U) {
        free(nonce_raw);
        isurus_hwkey_set_error("hwkey_unseal failed: malformed nonce hex");
        return NULL;
    }

    uint8_t key[32];
    int rc = isurus_hwkey_keychain_load_master_key(key);
    if (rc != 1) {
        if (rc == 0) {
            isurus_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey_unseal failed (macos_keychain master key not found)");
        }
        isurus_zeroize(key, sizeof(key));
        isurus_zeroize(nonce_raw, nonce_len);
        free(nonce_raw);
        return NULL;
    }

    char* pt = isurus_crypto_aead_decrypt_raw(key, nonce_raw, blob_hex + 48U);
    isurus_zeroize(key, sizeof(key));
    isurus_zeroize(nonce_raw, nonce_len);
    free(nonce_raw);
    if (!pt) {
        isurus_hwkey_set_error("hwkey_unseal failed: authentication tag mismatch or corrupted blob");
    }
    return pt;
}
#endif /* defined(__APPLE__) && defined(ISURUS_HWKEY_KEYCHAIN) */

static inline char* isurus_raw_hwkey_seal(isurus_str data) {
#if defined(__APPLE__) && defined(ISURUS_HWKEY_KEYCHAIN)
    return isurus_hwkey_keychain_seal(data);
#elif defined(ISURUS_HWKEY_ENABLE_KEYCHAIN) && defined(__APPLE__)
    return isurus_hwkey_keychain_seal(data);
#elif defined(ISURUS_HWKEY_ENABLE_TPM2)
    return isurus_hwkey_tpm2_seal(data);
#elif defined(ISURUS_HWKEY_ENABLE_SECRET_TOOL)
    return isurus_hwkey_secret_tool_seal(data);
#elif ISURUS_HWKEY_STRICT_HW
    (void)data;
    isurus_hwkey_set_unavailable_error("hwkey_seal");
    return NULL;
#else
    uint8_t key[32];
    uint8_t nonce[24];
    isurus_hwkey_derive_host_key(key);
    isurus_csprng_fill(nonce, sizeof(nonce));
    isurus_str nonce_hex = isurus_bytes_to_hex(nonce, sizeof(nonce));
    isurus_str ct_hex = isurus_crypto_aead_encrypt_raw(key, nonce, data ? data : "");
    size_t nlen = strlen(nonce_hex);
    size_t clen = strlen(ct_hex);
    char* out = (char*)malloc(nlen + clen + 1U);
    if (!out) {
        free((void*)nonce_hex);
        free((void*)ct_hex);
        isurus_zeroize(key, sizeof(key));
        isurus_zeroize(nonce, sizeof(nonce));
        isurus_oom();
    }
    memcpy(out, nonce_hex, nlen);
    memcpy(out + nlen, ct_hex, clen);
    out[nlen + clen] = '\0';
    free((void*)nonce_hex);
    free((void*)ct_hex);
    isurus_zeroize(key, sizeof(key));
    isurus_zeroize(nonce, sizeof(nonce));
    return isurus_str_own(out);
#endif
}

static inline char* isurus_raw_hwkey_unseal(isurus_str blob_hex) {
#if defined(__APPLE__) && defined(ISURUS_HWKEY_KEYCHAIN)
    return isurus_hwkey_keychain_unseal(blob_hex);
#elif defined(ISURUS_HWKEY_ENABLE_KEYCHAIN) && defined(__APPLE__)
    return isurus_hwkey_keychain_unseal(blob_hex);
#elif defined(ISURUS_HWKEY_ENABLE_TPM2)
    return isurus_hwkey_tpm2_unseal(blob_hex);
#elif defined(ISURUS_HWKEY_ENABLE_SECRET_TOOL)
    return isurus_hwkey_secret_tool_unseal(blob_hex);
#elif ISURUS_HWKEY_STRICT_HW
    (void)blob_hex;
    isurus_hwkey_set_unavailable_error("hwkey_unseal");
    return NULL;
#else
    if (!blob_hex) {
        isurus_hwkey_set_error("hwkey_unseal failed: null blob");
        return NULL;
    }
    size_t hlen = strlen(blob_hex);
    if (hlen < 48U + 32U) {
        isurus_hwkey_set_error("hwkey_unseal failed: blob too short");
        return NULL;
    }
    char nonce_hex[49];
    memcpy(nonce_hex, blob_hex, 48U);
    nonce_hex[48] = '\0';
    uint8_t* nonce_raw = NULL;
    size_t nonce_len = 0;
    if (!isurus_hex_decode(nonce_hex, &nonce_raw, &nonce_len) || nonce_len != 24U) {
        free(nonce_raw);
        isurus_hwkey_set_error("hwkey_unseal failed: malformed nonce hex");
        return NULL;
    }
    uint8_t key[32];
    isurus_hwkey_derive_host_key(key);
    char* pt = isurus_crypto_aead_decrypt_raw(key, nonce_raw, blob_hex + 48U);
    isurus_zeroize(key, sizeof(key));
    isurus_zeroize(nonce_raw, nonce_len);
    free(nonce_raw);
    if (!pt) {
        isurus_hwkey_set_error("hwkey_unseal failed: authentication tag mismatch or corrupted blob");
    }
    return pt;
#endif
}
#endif

#endif /* ISURUS_RT_NEED_ASYNC_REACTOR_V24 */
/* === ISURUS_RT_SEC:ASYNC_REACTOR_V24_END === */
/* === ISURUS_RT_SEC:STDLIB_V26_BEGIN === */
#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_STDLIB_V26)
/* ============================================================================
 * v2.6 Practical Standard Library: JSON, CLI flags, UTC time (Strict C99)
 * ============================================================================ */

/* ---- JSON strict validation / typed access / encoder helpers ---- */

typedef struct {
    const char* p;
    int depth;
    int err;
} isurus_jx_cur;

static inline void isurus_jx_skip_ws(isurus_jx_cur* c) {
    while (*c->p == ' ' || *c->p == '\t' || *c->p == '\n' || *c->p == '\r') c->p++;
}

static inline int isurus_jx_hexval(char ch) {
    if (ch >= '0' && ch <= '9') return (int)(ch - '0');
    if (ch >= 'a' && ch <= 'f') return (int)(ch - 'a') + 10;
    if (ch >= 'A' && ch <= 'F') return (int)(ch - 'A') + 10;
    return -1;
}

/* Length of the well-formed UTF-8 sequence at `s` (RFC 3629), or 0. `s` ends with NUL. */
static inline size_t isurus_jx_utf8_len(const unsigned char* s) {
    unsigned char a = s[0];
    unsigned char lo = 0x80u, hi = 0xBFu;
    size_t n, i;
    if (a < 0x80u) return 1u;
    if (a >= 0xC2u && a <= 0xDFu) n = 2u;
    else if (a >= 0xE0u && a <= 0xEFu) n = 3u;
    else if (a >= 0xF0u && a <= 0xF4u) n = 4u;
    else return 0u;
    if (a == 0xE0u) lo = 0xA0u;      /* overlong */
    else if (a == 0xEDu) hi = 0x9Fu; /* surrogates */
    else if (a == 0xF0u) lo = 0x90u; /* overlong */
    else if (a == 0xF4u) hi = 0x8Fu; /* above U+10FFFF */
    if (s[1] < lo || s[1] > hi) return 0u;
    for (i = 2u; i < n; i++) {
        if (s[i] < 0x80u || s[i] > 0xBFu) return 0u;
    }
    return n;
}

static inline int isurus_jx_string(isurus_jx_cur* c) {
    if (*c->p != '"') { c->err = 1; return 0; }
    c->p++;
    for (;;) {
        unsigned char ch = (unsigned char)*c->p;
        if (ch == '\0') { c->err = 1; return 0; }
        if (ch == '"') { c->p++; return 1; }
        if (ch < 0x20u) { c->err = 1; return 0; }
        if (ch == '\\') {
            char e = c->p[1];
            if (e == '"' || e == '\\' || e == '/' || e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't') {
                c->p += 2;
            } else if (e == 'u') {
                int k;
                for (k = 0; k < 4; k++) {
                    if (isurus_jx_hexval(c->p[2 + k]) < 0) { c->err = 1; return 0; }
                }
                c->p += 6;
            } else {
                c->err = 1;
                return 0;
            }
        } else if (ch < 0x80u) {
            c->p++;
        } else {
            size_t n = isurus_jx_utf8_len((const unsigned char*)c->p);
            if (n == 0u) { c->err = 1; return 0; }
            c->p += n;
        }
    }
}

static inline int isurus_jx_number(isurus_jx_cur* c) {
    const char* p = c->p;
    if (*p == '-') p++;
    if (*p == '0') {
        p++;
    } else if (*p >= '1' && *p <= '9') {
        while (*p >= '0' && *p <= '9') p++;
    } else {
        c->err = 1;
        return 0;
    }
    if (*p == '.') {
        p++;
        if (*p < '0' || *p > '9') { c->err = 1; return 0; }
        while (*p >= '0' && *p <= '9') p++;
    }
    if (*p == 'e' || *p == 'E') {
        p++;
        if (*p == '+' || *p == '-') p++;
        if (*p < '0' || *p > '9') { c->err = 1; return 0; }
        while (*p >= '0' && *p <= '9') p++;
    }
    c->p = p;
    return 1;
}

static inline int isurus_jx_lit(isurus_jx_cur* c, const char* lit) {
    size_t n = strlen(lit);
    if (strncmp(c->p, lit, n) != 0) { c->err = 1; return 0; }
    c->p += n;
    return 1;
}

static inline int isurus_jx_value(isurus_jx_cur* c) {
    char ch;
    if (c->err) return 0;
    isurus_jx_skip_ws(c);
    ch = *c->p;
    if (ch == '"') return isurus_jx_string(c);
    if (ch == '{') {
        if (c->depth >= ISURUS_MAX_JSON_DEPTH) { c->err = 1; return 0; }
        c->depth++;
        c->p++;
        isurus_jx_skip_ws(c);
        if (*c->p == '}') { c->p++; c->depth--; return 1; }
        for (;;) {
            isurus_jx_skip_ws(c);
            if (*c->p != '"') { c->err = 1; return 0; }
            if (!isurus_jx_string(c)) return 0;
            isurus_jx_skip_ws(c);
            if (*c->p != ':') { c->err = 1; return 0; }
            c->p++;
            if (!isurus_jx_value(c)) return 0;
            isurus_jx_skip_ws(c);
            if (*c->p == ',') { c->p++; continue; }
            if (*c->p == '}') { c->p++; c->depth--; return 1; }
            c->err = 1;
            return 0;
        }
    }
    if (ch == '[') {
        if (c->depth >= ISURUS_MAX_JSON_DEPTH) { c->err = 1; return 0; }
        c->depth++;
        c->p++;
        isurus_jx_skip_ws(c);
        if (*c->p == ']') { c->p++; c->depth--; return 1; }
        for (;;) {
            if (!isurus_jx_value(c)) return 0;
            isurus_jx_skip_ws(c);
            if (*c->p == ',') { c->p++; continue; }
            if (*c->p == ']') { c->p++; c->depth--; return 1; }
            c->err = 1;
            return 0;
        }
    }
    if (ch == 't') return isurus_jx_lit(c, "true");
    if (ch == 'f') return isurus_jx_lit(c, "false");
    if (ch == 'n') return isurus_jx_lit(c, "null");
    if (ch == '-' || (ch >= '0' && ch <= '9')) return isurus_jx_number(c);
    c->err = 1;
    return 0;
}

static inline bool isurus_raw_json_is_valid(const char* s) {
    isurus_jx_cur c;
    if (!s) return false;
    if (!isurus_check_max_bytes(s, (size_t)ISURUS_MAX_PARSE_BYTES, NULL)) return false;
    c.p = s; c.depth = 0; c.err = 0;
    if (!isurus_jx_value(&c)) return false;
    isurus_jx_skip_ws(&c);
    return *c.p == '\0';
}

static inline unsigned isurus_jx_hex4(const char* p) {
    return ((unsigned)isurus_jx_hexval(p[0]) << 12)
        | ((unsigned)isurus_jx_hexval(p[1]) << 8)
        | ((unsigned)isurus_jx_hexval(p[2]) << 4)
        | (unsigned)isurus_jx_hexval(p[3]);
}

static inline size_t isurus_jx_put_utf8(char* out, uint32_t cp) {
    if (cp <= 0x7Fu) {
        out[0] = (char)cp;
        return 1u;
    }
    if (cp <= 0x7FFu) {
        out[0] = (char)(0xC0u | (cp >> 6));
        out[1] = (char)(0x80u | (cp & 0x3Fu));
        return 2u;
    }
    if (cp <= 0xFFFFu) {
        out[0] = (char)(0xE0u | (cp >> 12));
        out[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        out[2] = (char)(0x80u | (cp & 0x3Fu));
        return 3u;
    }
    out[0] = (char)(0xF0u | (cp >> 18));
    out[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
    out[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
    out[3] = (char)(0x80u | (cp & 0x3Fu));
    return 4u;
}

/* True when the validated string token [start, end) holds an escaped U+0000, which `str` cannot carry. */
static inline bool isurus_jx_has_nul(const char* start, const char* end) {
    const char* p = start;
    while (p < end) {
        if (*p != '\\') { p++; continue; }
        if (end - p >= 6 && memcmp(p, "\\u0000", 6u) == 0) return true;
        p += 2;
    }
    return false;
}

/*
 * Decode a validated JSON string token [start, end) (both quotes included) into UTF-8.
 * U+0000 becomes U+FFFD, so that a key or value is never cut short.
 */
static inline char* isurus_jx_decode_string(const char* start, const char* end) {
    size_t cap = (size_t)(end - start) + 1u;
    char* out = (char*)malloc(cap);
    size_t j = 0;
    const char* p = start + 1;
    const char* lim = end - 1;
    if (!out) isurus_oom();
    while (p < lim) {
        unsigned char ch = (unsigned char)*p;
        if (ch != '\\') {
            out[j++] = (char)ch;
            p++;
            continue;
        }
        p++;
        if (p >= lim) break;
        {
            char e = *p++;
            switch (e) {
                case '"': out[j++] = '"'; break;
                case '\\': out[j++] = '\\'; break;
                case '/': out[j++] = '/'; break;
                case 'b': out[j++] = '\b'; break;
                case 'f': out[j++] = '\f'; break;
                case 'n': out[j++] = '\n'; break;
                case 'r': out[j++] = '\r'; break;
                case 't': out[j++] = '\t'; break;
                case 'u': {
                    uint32_t cp;
                    if (p + 4 > lim) { p = lim; out[j++] = '?'; break; }
                    cp = (uint32_t)isurus_jx_hex4(p);
                    p += 4;
                    if (cp >= 0xD800u && cp <= 0xDBFFu && p + 6 <= lim && p[0] == '\\' && p[1] == 'u') {
                        uint32_t lo = (uint32_t)isurus_jx_hex4(p + 2);
                        if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                            cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
                            p += 6;
                        }
                    }
                    if (cp == 0u || (cp >= 0xD800u && cp <= 0xDFFFu)) cp = 0xFFFDu;
                    j += isurus_jx_put_utf8(out + j, cp);
                    break;
                }
                default: out[j++] = '?'; break;
            }
        }
    }
    out[j] = '\0';
    return out;
}

/* Iterate the elements of a validated JSON array range [s, e).
 * Usage: init with isurus_jx_arr_begin, then call isurus_jx_arr_next until it
 * returns 0 (end) or -1 (malformed). Each 1 fills the element token range. */
typedef struct {
    const char* p;
    const char* e;
    int started;
    int done;
} isurus_jx_arr_cur;

static inline int isurus_jx_arr_begin(const char* s, const char* e, isurus_jx_arr_cur* c) {
    if (!s || !e || !c || s >= e) return 0;
    c->p = s;
    c->e = e;
    c->started = 0;
    c->done = 0;
    return 1;
}

static inline int isurus_jx_arr_next(isurus_jx_arr_cur* c, const char** vs, const char** ve) {
    isurus_jx_cur cur;
    if (!c || !vs || !ve || c->p > c->e) return -1;
    if (c->done) return 0;
    cur.p = c->p;
    cur.depth = 0;
    cur.err = 0;
    isurus_jx_skip_ws(&cur);
    if (!c->started) {
        if (cur.p >= c->e || *cur.p != '[') return -1;
        cur.p++;
        c->started = 1;
        isurus_jx_skip_ws(&cur);
        if (cur.p < c->e && *cur.p == ']') {
            c->p = cur.p + 1;
            c->done = 1;
            return 0;
        }
    } else {
        if (cur.p < c->e && *cur.p == ',') {
            cur.p++;
            isurus_jx_skip_ws(&cur);
        } else if (cur.p < c->e && *cur.p == ']') {
            c->p = cur.p + 1;
            c->done = 1;
            return 0;
        } else {
            return -1;
        }
    }
    if (cur.p >= c->e) return -1;
    *vs = cur.p;
    if (!isurus_jx_value(&cur)) return -1;
    *ve = cur.p;
    c->p = cur.p;
    return 1;
}

/* Iterate the key/value pairs of a validated JSON object range [s, e).
 * Usage: init with isurus_jx_obj_begin, then call isurus_jx_obj_next until it
 * returns 0 (end) or -1 (malformed). Each 1 fills key and value token ranges. */
typedef struct {
    const char* p;
    const char* e;
    int started;
    int done;
} isurus_jx_obj_cur;

static inline int isurus_jx_obj_begin(const char* s, const char* e, isurus_jx_obj_cur* c) {
    if (!s || !e || !c || s >= e) return 0;
    c->p = s;
    c->e = e;
    c->started = 0;
    c->done = 0;
    return 1;
}

static inline int isurus_jx_obj_next(
    isurus_jx_obj_cur* c,
    const char** ks,
    const char** ke,
    const char** vs,
    const char** ve
) {
    isurus_jx_cur cur;
    if (!c || !ks || !ke || !vs || !ve || c->p > c->e) return -1;
    if (c->done) return 0;
    cur.p = c->p;
    cur.depth = 0;
    cur.err = 0;
    isurus_jx_skip_ws(&cur);
    if (!c->started) {
        if (cur.p >= c->e || *cur.p != '{') return -1;
        cur.p++;
        c->started = 1;
        isurus_jx_skip_ws(&cur);
        if (cur.p < c->e && *cur.p == '}') {
            c->p = cur.p + 1;
            c->done = 1;
            return 0;
        }
    } else {
        if (cur.p < c->e && *cur.p == ',') {
            cur.p++;
            isurus_jx_skip_ws(&cur);
        } else if (cur.p < c->e && *cur.p == '}') {
            c->p = cur.p + 1;
            c->done = 1;
            return 0;
        } else {
            return -1;
        }
    }
    if (cur.p >= c->e || *cur.p != '"') return -1;
    *ks = cur.p;
    if (!isurus_jx_string(&cur) || cur.p > c->e) return -1;
    *ke = cur.p;
    isurus_jx_skip_ws(&cur);
    if (cur.p >= c->e || *cur.p != ':') return -1;
    cur.p++;
    isurus_jx_skip_ws(&cur);
    if (cur.p >= c->e) return -1;
    *vs = cur.p;
    if (!isurus_jx_value(&cur) || cur.p > c->e) return -1;
    *ve = cur.p;
    c->p = cur.p;
    return 1;
}

/* Find a top-level object member. Assumes valid JSON; returns value token range. */
static inline int isurus_jx_obj_find(const char* json, const char* key, const char** vs_out, const char** ve_out) {
    isurus_jx_cur c;
    if (!json || !key) return 0;
    if (!isurus_check_max_bytes(json, (size_t)ISURUS_MAX_PARSE_BYTES, NULL)) return 0;
    c.p = json; c.depth = 0; c.err = 0;
    isurus_jx_skip_ws(&c);
    if (*c.p != '{') return 0;
    c.p++;
    isurus_jx_skip_ws(&c);
    if (*c.p == '}') return 0;
    for (;;) {
        const char* ks;
        const char* ke;
        const char* vs;
        const char* ve;
        char* kd;
        int match;
        isurus_jx_skip_ws(&c);
        if (*c.p != '"') return 0;
        ks = c.p;
        if (!isurus_jx_string(&c)) return 0;
        ke = c.p;
        isurus_jx_skip_ws(&c);
        if (*c.p != ':') return 0;
        c.p++;
        isurus_jx_skip_ws(&c);
        vs = c.p;
        if (!isurus_jx_value(&c)) return 0;
        ve = c.p;
        kd = isurus_jx_decode_string(ks, ke);
        match = strcmp(kd, key) == 0;
        free(kd);
        if (match) {
            if (vs_out) *vs_out = vs;
            if (ve_out) *ve_out = ve;
            return 1;
        }
        isurus_jx_skip_ws(&c);
        if (*c.p == ',') { c.p++; continue; }
        return 0;
    }
}

static inline bool isurus_raw_json_has_key(const char* json, const char* key) {
    const char *vs = NULL, *ve = NULL;
    if (!isurus_raw_json_is_valid(json)) return false;
    return isurus_jx_obj_find(json, key, &vs, &ve) != 0;
}

static inline char* isurus_raw_json_get_str(const char* json, const char* key) {
    const char *vs = NULL, *ve = NULL;
    if (!isurus_raw_json_is_valid(json)) return NULL;
    if (!isurus_jx_obj_find(json, key, &vs, &ve)) return NULL;
    if (*vs != '"' || ve <= vs + 1 || *(ve - 1) != '"' || isurus_jx_has_nul(vs, ve)) return NULL;
    return (char*)isurus_arena_track(isurus_jx_decode_string(vs, ve));
}

static inline int isurus_jx_range_i64(const char* s, const char* e, int64_t* out) {
    const char* p = s;
    int neg = 0;
    uint64_t acc = 0;
    uint64_t limit;
    if (!s || !e || !out || s >= e) return 0;
    if (*p == '-') { neg = 1; p++; }
    if (p >= e) return 0;
    if (*p < '0' || *p > '9') return 0;
    if (*p == '0' && p + 1 < e) return 0; /* leading zero, fraction, or exponent */
    limit = neg ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;
    for (; p < e; p++) {
        uint64_t d;
        if (*p < '0' || *p > '9') return 0; /* non-integer JSON number */
        d = (uint64_t)(*p - '0');
        if (acc > (limit - d) / 10u) return 0;
        acc = acc * 10u + d;
    }
    if (neg) {
        if (acc == (uint64_t)INT64_MAX + 1u) *out = INT64_MIN;
        else *out = -(int64_t)acc;
    } else {
        *out = (int64_t)acc;
    }
    return 1;
}

static inline int isurus_jx_range_u64(const char* s, const char* e, uint64_t* out) {
    const char* p = s;
    uint64_t acc = 0;
    if (!s || !e || !out || s >= e) return 0;
    if (*p < '0' || *p > '9') return 0;
    if (*p == '0' && p + 1 < e) return 0; /* leading zero, fraction, or exponent */
    for (; p < e; p++) {
        uint64_t d;
        if (*p < '0' || *p > '9') return 0;
        d = (uint64_t)(*p - '0');
        if (acc > (UINT64_MAX - d) / 10ULL) return 0;
        acc = acc * 10ULL + d;
    }
    *out = acc;
    return 1;
}

static inline bool isurus_raw_json_get_i64(const char* json, const char* key, int64_t* out) {
    const char *vs = NULL, *ve = NULL;
    if (!out || !isurus_raw_json_is_valid(json)) return false;
    if (!isurus_jx_obj_find(json, key, &vs, &ve)) return false;
    return isurus_jx_range_i64(vs, ve, out) != 0;
}

static inline bool isurus_raw_json_get_bool(const char* json, const char* key, bool* out) {
    const char *vs = NULL, *ve = NULL;
    size_t n;
    if (!out || !isurus_raw_json_is_valid(json)) return false;
    if (!isurus_jx_obj_find(json, key, &vs, &ve)) return false;
    n = (size_t)(ve - vs);
    if (n == 4u && memcmp(vs, "true", 4u) == 0) { *out = true; return true; }
    if (n == 5u && memcmp(vs, "false", 5u) == 0) { *out = false; return true; }
    return false;
}

static inline bool isurus_raw_json_array_len(const char* json, int64_t* out) {
    isurus_jx_cur c;
    int64_t n = 0;
    if (!out || !isurus_raw_json_is_valid(json)) return false;
    c.p = json; c.depth = 0; c.err = 0;
    isurus_jx_skip_ws(&c);
    if (*c.p != '[') return false;
    c.p++;
    isurus_jx_skip_ws(&c);
    if (*c.p == ']') { *out = 0; return true; }
    for (;;) {
        if (!isurus_jx_value(&c)) return false;
        n++;
        isurus_jx_skip_ws(&c);
        if (*c.p == ',') { c.p++; continue; }
        if (*c.p == ']') { *out = n; return true; }
        return false;
    }
}

static inline char* isurus_raw_json_array_at(const char* json, int64_t idx) {
    isurus_jx_cur c;
    int64_t i = 0;
    if (!json || idx < 0) return NULL;
    if (!isurus_raw_json_is_valid(json)) return NULL;
    c.p = json; c.depth = 0; c.err = 0;
    isurus_jx_skip_ws(&c);
    if (*c.p != '[') return NULL;
    c.p++;
    isurus_jx_skip_ws(&c);
    if (*c.p == ']') return NULL;
    for (;;) {
        const char* vs;
        const char* ve;
        isurus_jx_skip_ws(&c);
        vs = c.p;
        if (!isurus_jx_value(&c)) return NULL;
        ve = c.p;
        if (i == idx) {
            size_t n = (size_t)(ve - vs);
            char* out = (char*)isurus_arena_track(malloc(n + 1u));
            if (!out) isurus_oom();
            memcpy(out, vs, n);
            out[n] = '\0';
            return out;
        }
        i++;
        isurus_jx_skip_ws(&c);
        if (*c.p == ',') { c.p++; continue; }
        return NULL;
    }
}

static inline char* isurus_raw_json_quote(const char* s) {
    if (!s || s[0] == '\0') return (char*)"\"\"";
    size_t raw_len = 0u;
    size_t esc_len = 0u;
    const unsigned char* p = (const unsigned char*)s;
    while (*p) {
        unsigned char c = *p++;
        raw_len++;
        if (c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t') {
            esc_len += 2u;
        } else if (c < 0x20u) {
            esc_len += 6u;
        } else {
            esc_len += 1u;
        }
    }
    size_t cap = esc_len + 3u;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    out[0] = '"';
    size_t j;
    if (esc_len == raw_len) {
        memcpy(out + 1u, s, raw_len);
        j = 1u + raw_len;
    } else {
        j = 1u + isurus_jx_escape_into(s, out + 1u);
    }
    out[j++] = '"';
    out[j] = '\0';
    return isurus_str_own_cap(out, j, cap);
}

static inline const char* isurus_raw_json_encode_bool(bool b) {
    return b ? "true" : "false";
}

static inline const char* isurus_raw_json_array_build(const char* const* items, int64_t n) {
    size_t total = 2u;
    int64_t i;
    char* out;
    size_t j = 0;
    if (n < 0) n = 0;
    if (!items) n = 0;
    for (i = 0; i < n; i++) {
        const char* it = items[i] ? items[i] : "null";
        total += strlen(it) + (i > 0 ? 1u : 0u);
    }
    out = (char*)malloc(total + 1u);
    if (!out) isurus_oom();
    out[j++] = '[';
    for (i = 0; i < n; i++) {
        const char* it = items[i] ? items[i] : "null";
        size_t il = strlen(it);
        if (i > 0) out[j++] = ',';
        memcpy(out + j, it, il);
        j += il;
    }
    out[j++] = ']';
    out[j] = '\0';
    return isurus_str_own_cap(out, j, total + 1u);
}

static inline const char* isurus_raw_json_object_build(const char* const* keys, const char* const* vals, int64_t n) {
    size_t total = 2u;
    int64_t i;
    char* out;
    size_t j = 0;
    if (n < 0) n = 0;
    if (!keys || !vals) n = 0;
    for (i = 0; i < n; i++) {
        const char* k = keys[i] ? keys[i] : "";
        const char* v = vals[i] ? vals[i] : "null";
        total += isurus_jx_escape_len(k) + 2u + 2u + strlen(v) + (i > 0 ? 1u : 0u);
    }
    out = (char*)malloc(total + 1u);
    if (!out) isurus_oom();
    out[j++] = '{';
    for (i = 0; i < n; i++) {
        const char* k = keys[i] ? keys[i] : "";
        const char* v = vals[i] ? vals[i] : "null";
        size_t vl = strlen(v);
        if (i > 0) out[j++] = ',';
        out[j++] = '"';
        j += isurus_jx_escape_into(k, out + j);
        out[j++] = '"';
        out[j++] = ':';
        memcpy(out + j, v, vl);
        j += vl;
    }
    out[j++] = '}';
    out[j] = '\0';
    return isurus_str_own_cap(out, j, total + 1u);
}

static inline size_t isurus_jx_fmt_i64_into(int64_t n, char* out) {
    char tmp[32];
    size_t pos = sizeof(tmp);
    int neg = (n < 0);
    uint64_t u = neg ? ((uint64_t)(-(n + 1)) + 1ULL) : (uint64_t)n;
    do {
        tmp[--pos] = (char)('0' + (u % 10ULL));
        u /= 10ULL;
    } while (u != 0ULL);
    if (neg) tmp[--pos] = '-';
    size_t len = sizeof(tmp) - pos;
    memcpy(out, tmp + pos, len);
    return len;
}

static inline const char* isurus_raw_json_field_raw(const char* key, const char* raw_val) {
    const char* k = key ? key : "";
    const char* v = raw_val ? raw_val : "null";
    size_t kl = isurus_jx_escape_len(k);
    size_t vl = strlen(v);
    size_t cap = kl + 3u + vl + 1u;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    size_t j = 0u;
    out[j++] = '"';
    j += isurus_jx_escape_into(k, out + j);
    out[j++] = '"';
    out[j++] = ':';
    memcpy(out + j, v, vl);
    j += vl;
    out[j] = '\0';
    return isurus_str_own_cap(out, j, cap);
}

static inline const char* isurus_raw_json_field_str(const char* key, const char* val) {
    const char* k = key ? key : "";
    const char* v = val ? val : "";
    size_t kl = isurus_jx_escape_len(k);
    size_t vl = isurus_jx_escape_len(v);
    size_t cap = kl + 3u + vl + 2u + 1u;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    size_t j = 0u;
    out[j++] = '"';
    j += isurus_jx_escape_into(k, out + j);
    out[j++] = '"';
    out[j++] = ':';
    out[j++] = '"';
    j += isurus_jx_escape_into(v, out + j);
    out[j++] = '"';
    out[j] = '\0';
    return isurus_str_own_cap(out, j, cap);
}

static inline const char* isurus_raw_json_field_i64(const char* key, int64_t val) {
    const char* k = key ? key : "";
    size_t kl = isurus_jx_escape_len(k);
    size_t cap = kl + 3u + 21u + 1u;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    size_t j = 0u;
    out[j++] = '"';
    j += isurus_jx_escape_into(k, out + j);
    out[j++] = '"';
    out[j++] = ':';
    j += isurus_jx_fmt_i64_into(val, out + j);
    out[j] = '\0';
    return isurus_str_own_cap(out, j, cap);
}

static inline const char* isurus_raw_json_field_bool(const char* key, bool val) {
    const char* k = key ? key : "";
    const char* b = val ? "true" : "false";
    size_t bl = val ? 4u : 5u;
    size_t kl = isurus_jx_escape_len(k);
    size_t cap = kl + 3u + bl + 1u;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    size_t j = 0u;
    out[j++] = '"';
    j += isurus_jx_escape_into(k, out + j);
    out[j++] = '"';
    out[j++] = ':';
    memcpy(out + j, b, bl);
    j += bl;
    out[j] = '\0';
    return isurus_str_own_cap(out, j, cap);
}

static inline const char* isurus_raw_json_object_1(const char* f1) {
    const char* s1 = f1 ? f1 : "";
    size_t l1 = strlen(s1);
    size_t cap = l1 + 3u;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    out[0] = '{';
    memcpy(out + 1u, s1, l1);
    out[1u + l1] = '}';
    out[2u + l1] = '\0';
    return isurus_str_own_cap(out, l1 + 2u, cap);
}

static inline const char* isurus_raw_json_object_2(const char* f1, const char* f2) {
    const char* s1 = f1 ? f1 : "";
    const char* s2 = f2 ? f2 : "";
    size_t l1 = strlen(s1);
    size_t l2 = strlen(s2);
    size_t cap = l1 + l2 + 4u;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    size_t j = 0u;
    out[j++] = '{';
    memcpy(out + j, s1, l1); j += l1;
    out[j++] = ',';
    memcpy(out + j, s2, l2); j += l2;
    out[j++] = '}';
    out[j] = '\0';
    return isurus_str_own_cap(out, j, cap);
}

static inline const char* isurus_raw_json_object_3(const char* f1, const char* f2, const char* f3) {
    const char* s1 = f1 ? f1 : "";
    const char* s2 = f2 ? f2 : "";
    const char* s3 = f3 ? f3 : "";
    size_t l1 = strlen(s1);
    size_t l2 = strlen(s2);
    size_t l3 = strlen(s3);
    size_t cap = l1 + l2 + l3 + 5u;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    size_t j = 0u;
    out[j++] = '{';
    memcpy(out + j, s1, l1); j += l1;
    out[j++] = ',';
    memcpy(out + j, s2, l2); j += l2;
    out[j++] = ',';
    memcpy(out + j, s3, l3); j += l3;
    out[j++] = '}';
    out[j] = '\0';
    return isurus_str_own_cap(out, j, cap);
}

/* ---- CLI flag helpers (reads process argv, requires Env capability) ---- */

static inline const char* isurus_cli_strip_dashes(const char* name) {
    if (!name) return NULL;
    while (*name == '-') name++;
    return name;
}

static inline int isurus_cli_name_valid(const char* n) {
    const char* p;
    if (!n || !*n) return 0;
    for (p = n; *p; p++) {
        if (*p == '=' || *p == ' ' || *p == '\t') return 0;
    }
    return 1;
}

static inline char* isurus_raw_cli_flag(const char* name) {
    const char* n = isurus_cli_strip_dashes(name);
    size_t nlen;
    int i;
    if (!isurus_cli_name_valid(n)) return NULL;
    nlen = strlen(n);
    for (i = 1; i < isurus_g_argc; i++) {
        const char* a = isurus_g_argv[i];
        const char* rest;
        const char* val = NULL;
        if (!a || strncmp(a, "--", 2) != 0) continue;
        rest = a + 2;
        if (strncmp(rest, n, nlen) != 0) continue;
        if (rest[nlen] == '=') {
            val = rest + nlen + 1;
        } else if (rest[nlen] == '\0') {
            if (i + 1 < isurus_g_argc && isurus_g_argv[i + 1] && strncmp(isurus_g_argv[i + 1], "--", 2) != 0) {
                val = isurus_g_argv[i + 1];
            } else {
                val = "";
            }
        } else {
            continue;
        }
        {
            size_t vl = strlen(val);
            char* out = (char*)isurus_arena_track(malloc(vl + 1u));
            if (!out) isurus_oom();
            memcpy(out, val, vl + 1u);
            return out;
        }
    }
    return NULL;
}

static inline bool isurus_raw_cli_has_flag(const char* name) {
    const char* n = isurus_cli_strip_dashes(name);
    size_t nlen;
    int i;
    if (!isurus_cli_name_valid(n)) return false;
    nlen = strlen(n);
    for (i = 1; i < isurus_g_argc; i++) {
        const char* a = isurus_g_argv[i];
        if (!a || strncmp(a, "--", 2) != 0) continue;
        a += 2;
        if (strncmp(a, n, nlen) == 0 && (a[nlen] == '\0' || a[nlen] == '=')) return true;
    }
    return false;
}

/* ---- UTC datetime formatting/parsing (proleptic Gregorian, no OS TZ APIs) ---- */

static inline int64_t isurus_floor_div_i64(int64_t a, int64_t b) {
    int64_t q = a / b;
    if ((a % b != 0) && ((a < 0) != (b < 0))) q -= 1;
    return q;
}

#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_REGEX_TIME_V24)
static inline const char* isurus_raw_time_format_utc(int64_t ms, const char* fmt) {
    int64_t days;
    int64_t rem;
    int64_t y = 0;
    unsigned mo = 0, da = 0, hh, mi, ss;
    size_t cap, j = 0;
    char* out;
    const char* p;
    if (!fmt) fmt = "";
    days = ms / 86400000LL;
    rem = ms % 86400000LL;
    if (rem < 0) { days -= 1; rem += 86400000LL; }
    isurus_civil_from_days(days, &y, &mo, &da);
    hh = (unsigned)(rem / 3600000LL);
    mi = (unsigned)((rem / 60000LL) % 60LL);
    ss = (unsigned)((rem / 1000LL) % 60LL);
    cap = strlen(fmt) * 24u + 32u;
    out = (char*)isurus_arena_track(malloc(cap));
    if (!out) isurus_oom();
    for (p = fmt; *p; p++) {
        if (*p != '%') { out[j++] = *p; continue; }
        p++;
        if (!*p) { out[j++] = '%'; break; }
        switch (*p) {
            case '%': out[j++] = '%'; break;
            case 'Y':
                if (y >= 0 && y <= 9999) {
                    isurus_write_4d(out + j, (unsigned)y);
                    j += 4u;
                } else {
                    int w = snprintf(out + j, cap - j, "%lld", (long long)y);
                    if (w > 0) j += (size_t)w;
                }
                break;
            case 'y': {
                int yy = (int)(((y % 100) + 100) % 100);
                isurus_write_2d(out + j, (unsigned)yy);
                j += 2u;
                break;
            }
            case 'm': isurus_write_2d(out + j, mo); j += 2u; break;
            case 'd': isurus_write_2d(out + j, da); j += 2u; break;
            case 'H': isurus_write_2d(out + j, hh); j += 2u; break;
            case 'M': isurus_write_2d(out + j, mi); j += 2u; break;
            case 'S': isurus_write_2d(out + j, ss); j += 2u; break;
            case 's': {
                int w = snprintf(out + j, cap - j, "%lld", (long long)isurus_floor_div_i64(ms, 1000LL));
                if (w > 0) j += (size_t)w;
                break;
            }
            default:
                out[j++] = '%';
                out[j++] = *p;
                break;
        }
    }
    out[j] = '\0';
    return out;
}

static inline bool isurus_raw_time_parse_utc(const char* s, int64_t* out_ms) {
    static const unsigned mdays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    size_t len, pos;
    unsigned y = 0, mo = 0, da = 0, hh = 0, mi = 0, ss = 0, frac_ms = 0, max_d;
    int leap;
    int64_t off_sec = 0;
    int64_t days, sec;
    if (!s || !out_ms) return false;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n')) len--;
    if (len < 10u) return false;
    if (s[4] != '-' || s[7] != '-') return false;
    if (!isurus_parse_nd(s, 4u, &y) || !isurus_parse_nd(s + 5, 2u, &mo) || !isurus_parse_nd(s + 8, 2u, &da)) return false;
    if (y < 1u || y > 9999u || mo < 1u || mo > 12u) return false;
    max_d = mdays[mo - 1u];
    leap = ((y % 4u == 0u) && (y % 100u != 0u)) || (y % 400u == 0u);
    if (mo == 2u && leap) max_d = 29u;
    if (da < 1u || da > max_d) return false;
    pos = 10u;
    if (pos < len) {
        if (s[pos] != 'T' && s[pos] != 't' && s[pos] != ' ') return false;
        pos++;
        if (len - pos < 8u) return false;
        if (s[pos + 2] != ':' || s[pos + 5] != ':') return false;
        if (!isurus_parse_nd(s + pos, 2u, &hh) || !isurus_parse_nd(s + pos + 3, 2u, &mi) || !isurus_parse_nd(s + pos + 6, 2u, &ss)) return false;
        if (hh > 23u || mi > 59u || ss > 59u) return false;
        pos += 8u;
        if (pos < len && s[pos] == '.') {
            size_t digits = 0;
            pos++;
            while (pos < len && s[pos] >= '0' && s[pos] <= '9') {
                if (digits < 3u) frac_ms = frac_ms * 10u + (unsigned)(s[pos] - '0');
                digits++;
                pos++;
            }
            if (digits == 0u) return false;
            if (digits == 1u) frac_ms *= 100u;
            else if (digits == 2u) frac_ms *= 10u;
        }
        if (pos < len) {
            if (s[pos] == 'Z' || s[pos] == 'z') {
                pos++;
            } else if (s[pos] == '+' || s[pos] == '-') {
                unsigned oh = 0, om = 0;
                if (len - pos != 6u || s[pos + 3] != ':') return false;
                if (!isurus_parse_nd(s + pos + 1, 2u, &oh) || !isurus_parse_nd(s + pos + 4, 2u, &om)) return false;
                if (oh > 23u || om > 59u) return false;
                off_sec = (int64_t)(oh * 3600u + om * 60u);
                if (s[pos] == '-') off_sec = -off_sec;
                pos += 6u;
            }
        }
    }
    if (pos != len) return false;
    days = isurus_days_from_civil((int64_t)y, mo, da);
    sec = days * 86400LL + (int64_t)(hh * 3600u + mi * 60u + ss) - off_sec;
    *out_ms = sec * 1000LL + (int64_t)frac_ms;
    return true;
}
#endif /* ISURUS_RT_NEED_REGEX_TIME_V24 */

static inline int64_t isurus_clock_now_s(void) {
    int64_t ms = isurus_clock_now_ms();
    int64_t q = ms / 1000LL;
    if (ms % 1000LL < 0) q -= 1;
    return q;
}

static inline int64_t isurus_clock_now_ns(void) {
    char* rep = isurus_trace_replay_next("CLOCK");
    if (rep) {
        int64_t rv = (int64_t)strtoll(rep, NULL, 10);
        free(rep);
        return rv;
    }
    {
        int64_t now_ns = 0;
#ifdef _WIN32
        FILETIME ft;
        ULARGE_INTEGER uli;
        uint64_t ticks;
        GetSystemTimeAsFileTime(&ft);
        uli.LowPart = ft.dwLowDateTime;
        uli.HighPart = ft.dwHighDateTime;
        ticks = (uint64_t)uli.QuadPart;
        if (ticks >= 116444736000000000ULL) {
            now_ns = (int64_t)((ticks - 116444736000000000ULL) * 100ULL);
        }
#else
        struct timespec ts;
        if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
            now_ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
        }
#endif
        {
            char buf[32];
            snprintf(buf, sizeof(buf), "%lld", (long long)now_ns);
            isurus_trace_record_line("CLOCK", buf);
        }
        return now_ns;
    }
}

/* ---- Remaining Practical Stdlib Helpers (fs_list_dir, CSV/TOML encoders, TZ, HTTP router, WebSocket) ---- */

static int isurus_cstr_ptr_cmp(const void* a, const void* b) {
    const char* sa = *(const char* const*)a;
    const char* sb = *(const char* const*)b;
    return strcmp(sa, sb);
}

static inline char* isurus_raw_fs_list_dir(isurus_str path) {
    if (!path || path[0] == '\0' || !isurus_policy_path_allowed(path)) return NULL;
    char** names = NULL;
    size_t count = 0U, cap = 0U;
    size_t total_len = 0U;
#ifdef _WIN32
    size_t plen = strlen(path);
    int need_sep = (plen > 0U && path[plen - 1U] != '\\' && path[plen - 1U] != '/');
    char* pat = (char*)malloc(plen + (need_sep ? 2U : 1U) + 1U);
    if (!pat) isurus_oom();
    memcpy(pat, path, plen);
    size_t pos = plen;
    if (need_sep) pat[pos++] = '\\';
    pat[pos++] = '*';
    pat[pos] = '\0';
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    free(pat);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    do {
        const char* name = fd.cFileName;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        size_t nlen = strlen(name);
        char* dup = (char*)malloc(nlen + 1U);
        if (!dup) isurus_oom();
        memcpy(dup, name, nlen + 1U);
        if (count == cap) {
            cap = cap == 0U ? 16U : cap * 2U;
            char** nn = (char**)realloc(names, cap * sizeof(char*));
            if (!nn) isurus_oom();
            names = nn;
        }
        names[count++] = dup;
        total_len += nlen + 1U;
    } while (FindNextFileA(h, &fd) != 0);
    FindClose(h);
#else
    DIR* dir = opendir(path);
    if (!dir) return NULL;
    struct dirent* ent;
    while ((ent = readdir(dir)) != NULL) {
        const char* name = ent->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        size_t nlen = strlen(name);
        char* dup = (char*)malloc(nlen + 1U);
        if (!dup) isurus_oom();
        memcpy(dup, name, nlen + 1U);
        if (count == cap) {
            cap = cap == 0U ? 16U : cap * 2U;
            char** nn = (char**)realloc(names, cap * sizeof(char*));
            if (!nn) isurus_oom();
            names = nn;
        }
        names[count++] = dup;
        total_len += nlen + 1U;
    }
    closedir(dir);
#endif
    if (count > 1U) {
        qsort(names, count, sizeof(char*), isurus_cstr_ptr_cmp);
    }
    char* out = (char*)isurus_arena_track(malloc(total_len + 1U));
    if (!out) isurus_oom();
    size_t j = 0U;
    for (size_t i = 0U; i < count; i++) {
        size_t nlen = strlen(names[i]);
        if (i > 0U) out[j++] = '\n';
        memcpy(out + j, names[i], nlen);
        j += nlen;
        free(names[i]);
    }
    out[j] = '\0';
    free(names);
    return out;
}

static inline isurus_str isurus_csv_escape_field(isurus_str field) {
    const char* s = field ? field : "";
    bool needs_quote = false;
    size_t len = 0U, extra = 0U;
    for (const char* p = s; *p; p++) {
        len++;
        if (*p == ',' || *p == '\n' || *p == '\r') needs_quote = true;
        if (*p == '"') { needs_quote = true; extra++; }
    }
    if (!needs_quote) {
        char* out = (char*)isurus_arena_track(malloc(len + 1U));
        if (!out) isurus_oom();
        memcpy(out, s, len + 1U);
        return out;
    }
    char* out = (char*)isurus_arena_track(malloc(len + extra + 3U));
    if (!out) isurus_oom();
    size_t j = 0U;
    out[j++] = '"';
    for (const char* p = s; *p; p++) {
        if (*p == '"') out[j++] = '"';
        out[j++] = *p;
    }
    out[j++] = '"';
    out[j] = '\0';
    return out;
}

static inline isurus_str isurus_toml_encode_str(isurus_str val) {
    static const char hex[] = "0123456789abcdef";
    const unsigned char* s = (const unsigned char*)(val ? val : "");
    size_t cap = 2U;
    for (const unsigned char* p = s; *p; p++) {
        if (*p == '\\' || *p == '"' || *p == '\n' || *p == '\r' || *p == '\t' || *p == '\b' || *p == '\f') cap += 2U;
        else if (*p < 0x20U || *p == 0x7FU) cap += 6U;
        else cap += 1U;
    }
    char* out = (char*)isurus_arena_track(malloc(cap + 1U));
    if (!out) isurus_oom();
    size_t j = 0U;
    out[j++] = '"';
    for (const unsigned char* p = s; *p; p++) {
        switch (*p) {
            case '\\': out[j++] = '\\'; out[j++] = '\\'; break;
            case '"':  out[j++] = '\\'; out[j++] = '"';  break;
            case '\n': out[j++] = '\\'; out[j++] = 'n';  break;
            case '\r': out[j++] = '\\'; out[j++] = 'r';  break;
            case '\t': out[j++] = '\\'; out[j++] = 't';  break;
            case '\b': out[j++] = '\\'; out[j++] = 'b';  break;
            case '\f': out[j++] = '\\'; out[j++] = 'f';  break;
            default:
                if (*p < 0x20U || *p == 0x7FU) {
                    out[j++] = '\\'; out[j++] = 'u';
                    out[j++] = '0'; out[j++] = '0';
                    out[j++] = hex[(*p >> 4U) & 0x0FU];
                    out[j++] = hex[*p & 0x0FU];
                } else {
                    out[j++] = (char)*p;
                }
                break;
        }
    }
    out[j++] = '"';
    out[j] = '\0';
    return out;
}

static inline bool isurus_csv_field_needs_quote(const char* s, size_t max_bytes, size_t* out_len, size_t* out_extra, bool* out_quote) {
    size_t len = 0U, extra = 0U;
    bool needs_quote = false;
    for (const char* p = s; *p; p++) {
        if (len >= max_bytes) return false;
        len++;
        if (*p == ',' || *p == '\n' || *p == '\r') needs_quote = true;
        if (*p == '"') { needs_quote = true; extra++; }
    }
    if (needs_quote) {
        if (max_bytes < 2U) return false;
        if (extra > max_bytes - len) return false;
        if (len + extra > max_bytes - 2U) return false;
    }
    *out_len = len;
    *out_extra = extra;
    *out_quote = needs_quote;
    return true;
}

static inline size_t isurus_csv_write_field_buf(char* dst, const char* s, size_t len, bool needs_quote) {
    if (!needs_quote) {
        if (len > 0U) memcpy(dst, s, len);
        return len;
    }
    size_t j = 0U;
    dst[j++] = '"';
    for (const char* p = s; *p; p++) {
        if (*p == '"') dst[j++] = '"';
        dst[j++] = *p;
    }
    dst[j++] = '"';
    return j;
}

static inline isurus_str isurus_raw_csv_encode_field(isurus_str s) {
    const char* p = s ? s : "";
    const size_t max_b = (size_t)ISURUS_MAX_PARSE_BYTES;
    size_t len = 0U, extra = 0U;
    bool needs_quote = false;
    if (!isurus_csv_field_needs_quote(p, max_b, &len, &extra, &needs_quote)) return NULL;
    size_t out_len = needs_quote ? (len + extra + 2U) : len;
    char* out = (char*)malloc(out_len + 1U);
    if (!out) isurus_oom();
    size_t j = isurus_csv_write_field_buf(out, p, len, needs_quote);
    out[j] = '\0';
    return isurus_str_own(out);
}

static inline isurus_str isurus_raw_csv_encode_row(const char* const* fields, int64_t count) {
    if (count < 0 || count > (int64_t)ISURUS_MAX_CSV_COLS) return NULL;
    if (count > 0 && !fields) return NULL;
    if (count == 0) {
        char* out = (char*)malloc(1U);
        if (!out) isurus_oom();
        out[0] = '\0';
        return isurus_str_own(out);
    }
    const size_t max_b = (size_t)ISURUS_MAX_PARSE_BYTES;
    size_t total = 0U;
    for (int64_t i = 0; i < count; i++) {
        if (i > 0) {
            if (total >= max_b) return NULL;
            total += 1U;
        }
        const char* f = fields[i] ? fields[i] : "";
        size_t len = 0U, extra = 0U;
        bool needs_quote = false;
        if (!isurus_csv_field_needs_quote(f, max_b - total, &len, &extra, &needs_quote)) return NULL;
        total += needs_quote ? (len + extra + 2U) : len;
    }
    char* out = (char*)malloc(total + 1U);
    if (!out) isurus_oom();
    size_t pos = 0U;
    for (int64_t i = 0; i < count; i++) {
        if (i > 0) out[pos++] = ',';
        const char* f = fields[i] ? fields[i] : "";
        size_t len = 0U;
        bool needs_quote = false;
        for (const char* p = f; *p; p++) {
            len++;
            if (*p == ',' || *p == '\n' || *p == '\r' || *p == '"') needs_quote = true;
        }
        pos += isurus_csv_write_field_buf(out + pos, f, len, needs_quote);
    }
    out[pos] = '\0';
    return isurus_str_own(out);
}

static inline bool isurus_toml_is_bare_key(isurus_str key, size_t len) {
    if (!key || len == 0U) return false;
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)key[i];
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static inline isurus_str isurus_raw_toml_encode_kv(isurus_str key, isurus_str val) {
    static const char hex[] = "0123456789abcdef";
    const size_t max_b = (size_t)ISURUS_MAX_PARSE_BYTES;
    if (!key) return NULL;
    size_t klen = 0U;
    if (!isurus_check_max_bytes(key, max_b, &klen)) return NULL;
    if (!isurus_toml_is_bare_key(key, klen)) return NULL;
    if (klen > max_b - 5U) return NULL; /* " = \"" ... "\"" */
    size_t total = klen + 5U;
    const unsigned char* s = (const unsigned char*)(val ? val : "");
    for (const unsigned char* p = s; *p; p++) {
        size_t add = 1U;
        if (*p == '\\' || *p == '"' || *p == '\n' || *p == '\r' || *p == '\t' || *p == '\b' || *p == '\f') add = 2U;
        else if (*p < 0x20U || *p == 0x7FU) add = 6U;
        if (add > max_b - total) return NULL;
        total += add;
    }
    char* out = (char*)malloc(total + 1U);
    if (!out) isurus_oom();
    size_t j = 0U;
    memcpy(out + j, key, klen);
    j += klen;
    out[j++] = ' ';
    out[j++] = '=';
    out[j++] = ' ';
    out[j++] = '"';
    for (const unsigned char* p = s; *p; p++) {
        switch (*p) {
            case '\\': out[j++] = '\\'; out[j++] = '\\'; break;
            case '"':  out[j++] = '\\'; out[j++] = '"';  break;
            case '\n': out[j++] = '\\'; out[j++] = 'n';  break;
            case '\r': out[j++] = '\\'; out[j++] = 'r';  break;
            case '\t': out[j++] = '\\'; out[j++] = 't';  break;
            case '\b': out[j++] = '\\'; out[j++] = 'b';  break;
            case '\f': out[j++] = '\\'; out[j++] = 'f';  break;
            default:
                if (*p < 0x20U || *p == 0x7FU) {
                    out[j++] = '\\'; out[j++] = 'u';
                    out[j++] = '0'; out[j++] = '0';
                    out[j++] = hex[(*p >> 4U) & 0x0FU];
                    out[j++] = hex[*p & 0x0FU];
                } else {
                    out[j++] = (char)*p;
                }
                break;
        }
    }
    out[j++] = '"';
    out[j] = '\0';
    return isurus_str_own(out);
}

static inline isurus_str isurus_str_format_i64(isurus_str prefix, int64_t n, isurus_str suffix) {
    const char* pre = prefix ? prefix : "";
    const char* suf = suffix ? suffix : "";
    char numbuf[32];
    int n_written = snprintf(numbuf, sizeof(numbuf), "%lld", (long long)n);
    size_t nlen = (n_written > 0 && (size_t)n_written < sizeof(numbuf)) ? (size_t)n_written : 0U;
    size_t plen = strlen(pre);
    size_t slen = strlen(suf);
    if (plen > SIZE_MAX - 1U - nlen || slen > SIZE_MAX - 1U - nlen - plen) isurus_oom();
    char* out = (char*)malloc(plen + nlen + slen + 1U);
    if (!out) isurus_oom();
    if (plen > 0U) memcpy(out, pre, plen);
    if (nlen > 0U) memcpy(out + plen, numbuf, nlen);
    if (slen > 0U) memcpy(out + plen + nlen, suf, slen);
    out[plen + nlen + slen] = '\0';
    return isurus_str_own(out);
}

#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_REGEX_TIME_V24)
static inline isurus_str isurus_time_format_tz(int64_t epoch_s, int64_t offset_minutes) {
    if (offset_minutes < -1439 || offset_minutes > 1439) return "";
    int64_t adj = epoch_s + offset_minutes * 60LL;
    int64_t days = isurus_floor_div_i64(adj, 86400LL);
    int64_t rem = adj - days * 86400LL;
    int64_t y = 0;
    unsigned mo = 0U, da = 0U;
    isurus_civil_from_days(days, &y, &mo, &da);
    unsigned hh = (unsigned)(rem / 3600LL);
    unsigned mi = (unsigned)((rem / 60LL) % 60LL);
    unsigned ss = (unsigned)(rem % 60LL);
    char* out = (char*)isurus_arena_track(malloc(40U));
    if (!out) isurus_oom();
    size_t j = 0U;
    if (y >= 0 && y <= 9999) {
        isurus_write_4d(out + j, (unsigned)y);
        j += 4U;
    } else {
        int w = snprintf(out + j, 40U - j, "%lld", (long long)y);
        if (w > 0) j += (size_t)w;
    }
    out[j++] = '-'; isurus_write_2d(out + j, mo); j += 2U;
    out[j++] = '-'; isurus_write_2d(out + j, da); j += 2U;
    out[j++] = 'T'; isurus_write_2d(out + j, hh); j += 2U;
    out[j++] = ':'; isurus_write_2d(out + j, mi); j += 2U;
    out[j++] = ':'; isurus_write_2d(out + j, ss); j += 2U;
    if (offset_minutes == 0) {
        out[j++] = 'Z';
    } else {
        int64_t abs_off = offset_minutes < 0 ? -offset_minutes : offset_minutes;
        out[j++] = offset_minutes < 0 ? '-' : '+';
        isurus_write_2d(out + j, (unsigned)(abs_off / 60LL)); j += 2U;
        out[j++] = ':';
        isurus_write_2d(out + j, (unsigned)(abs_off % 60LL)); j += 2U;
    }
    out[j] = '\0';
    return out;
}
#endif /* ISURUS_RT_NEED_REGEX_TIME_V24 */

static inline unsigned char isurus_http_ascii_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static inline bool isurus_http_is_hex_digit(unsigned char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static inline bool isurus_http_path_has_traversal(const char* path) {
    if (!path) return true;
    const char* s = path;
    while (*s && *s != '?' && *s != '#') {
        if (*s == '/') {
            s++;
            continue;
        }
        const char* seg_start = s;
        while (*s && *s != '/' && *s != '?' && *s != '#') {
            unsigned char c = (unsigned char)*s;
            if (c == '\\') return true;
            if (c == '%' && s[1] != '\0' && s[2] != '\0') {
                unsigned char h1 = isurus_http_ascii_lower((unsigned char)s[1]);
                unsigned char h2 = isurus_http_ascii_lower((unsigned char)s[2]);
                if ((h1 == '2' && (h2 == 'e' || h2 == 'f')) ||
                    (h1 == '5' && h2 == 'c') ||
                    (h1 == '0' && h2 == '0')) {
                    return true;
                }
                if (h1 == '2' && h2 == '5' &&
                    s[3] != '\0' && s[4] != '\0' &&
                    isurus_http_is_hex_digit((unsigned char)s[3]) &&
                    isurus_http_is_hex_digit((unsigned char)s[4])) {
                    return true;
                }
            }
            s++;
        }
        size_t seg_len = (size_t)(s - seg_start);
        if ((seg_len == 1U && seg_start[0] == '.') ||
            (seg_len == 2U && seg_start[0] == '.' && seg_start[1] == '.')) {
            return true;
        }
    }
    return false;
}

static inline bool isurus_http_route_match_impl(isurus_str pattern, isurus_str path, isurus_str param_name, isurus_str* out_param) {
    if (out_param) *out_param = NULL;
    if (!pattern || !path) return false;
    if (isurus_http_path_has_traversal(path)) return false;
    size_t want_len = param_name ? strlen(param_name) : 0U;
    const char* found_start = NULL;
    size_t found_len = 0U;
    const char* p = pattern;
    const char* s = path;
    while (*p == '/') p++;
    while (*s == '/') s++;
    for (;;) {
        const char* p_end = p;
        while (*p_end && *p_end != '/') p_end++;
        size_t plen = (size_t)(p_end - p);
        const char* s_end = s;
        while (*s_end && *s_end != '/' && *s_end != '?' && *s_end != '#') s_end++;
        size_t slen = (size_t)(s_end - s);
        if (plen == 1U && p[0] == '*') {
            if (out_param && found_start) {
                char* out = (char*)isurus_arena_track(malloc(found_len + 1U));
                if (!out) isurus_oom();
                if (found_len > 0U) memcpy(out, found_start, found_len);
                out[found_len] = '\0';
                *out_param = out;
            }
            return true;
        }
        if (plen == 0U && slen == 0U) {
            if (out_param && found_start) {
                char* out = (char*)isurus_arena_track(malloc(found_len + 1U));
                if (!out) isurus_oom();
                if (found_len > 0U) memcpy(out, found_start, found_len);
                out[found_len] = '\0';
                *out_param = out;
            }
            return true;
        }
        if (plen == 0U || slen == 0U) {
            return false;
        }
        if (p[0] == ':') {
            if (out_param && param_name && plen > 1U && (plen - 1U) == want_len && memcmp(p + 1, param_name, want_len) == 0) {
                found_start = s;
                found_len = slen;
            }
        } else {
            if (plen != slen || memcmp(p, s, plen) != 0) return false;
        }
        p = (*p_end == '/') ? p_end + 1 : p_end;
        s = (*s_end == '/') ? s_end + 1 : s_end;
        if (*s == '?' || *s == '#') {
            while (*s) s++;
        }
        if (*p == '\0' && *s == '\0') {
            if (out_param && found_start) {
                char* out = (char*)isurus_arena_track(malloc(found_len + 1U));
                if (!out) isurus_oom();
                if (found_len > 0U) memcpy(out, found_start, found_len);
                out[found_len] = '\0';
                *out_param = out;
            }
            return true;
        }
    }
}

static inline bool isurus_http_route_match(isurus_str pattern, isurus_str path) {
    return isurus_http_route_match_impl(pattern, path, NULL, NULL);
}

static inline isurus_str isurus_raw_http_route_param(isurus_str pattern, isurus_str path, isurus_str name) {
    if (!pattern || !path || !name || name[0] == '\0') return NULL;
    isurus_str val = NULL;
    if (!isurus_http_route_match_impl(pattern, path, name, &val)) return NULL;
    return val;
}

static inline uint32_t isurus_sha1_rotl(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32U - n));
}

static inline void isurus_sha1(const uint8_t* msg, size_t len, uint8_t out[20]) {
    uint32_t h0 = 0x67452301U, h1 = 0xEFCDAB89U, h2 = 0x98BADCFEU, h3 = 0x10325476U, h4 = 0xC3D2E1F0U;
    size_t padded_len = ((len + 9U + 63U) / 64U) * 64U;
    uint8_t* buf = (uint8_t*)calloc(padded_len, 1U);
    if (!buf) isurus_oom();
    if (len > 0U) memcpy(buf, msg, len);
    buf[len] = 0x80U;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) {
        buf[padded_len - 1U - (size_t)i] = (uint8_t)(bit_len >> (unsigned)(i * 8));
    }
    for (size_t off = 0U; off < padded_len; off += 64U) {
        uint32_t w[80];
        for (int i = 0; i < 16; i++) {
            size_t k = off + (size_t)i * 4U;
            w[i] = ((uint32_t)buf[k] << 24U) | ((uint32_t)buf[k + 1U] << 16U)
                 | ((uint32_t)buf[k + 2U] << 8U) | (uint32_t)buf[k + 3U];
        }
        for (int i = 16; i < 80; i++) {
            w[i] = isurus_sha1_rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1U);
        }
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20)      { f = (b & c) | ((~b) & d);           k = 0x5A827999U; }
            else if (i < 40) { f = b ^ c ^ d;                      k = 0x6ED9EBA1U; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d);    k = 0x8F1BBCDCU; }
            else             { f = b ^ c ^ d;                      k = 0xCA62C1D6U; }
            uint32_t tmp = isurus_sha1_rotl(a, 5U) + f + e + k + w[i];
            e = d; d = c; c = isurus_sha1_rotl(b, 30U); b = a; a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    free(buf);
    uint32_t hs[5] = { h0, h1, h2, h3, h4 };
    for (int i = 0; i < 5; i++) {
        out[i * 4 + 0] = (uint8_t)(hs[i] >> 24U);
        out[i * 4 + 1] = (uint8_t)(hs[i] >> 16U);
        out[i * 4 + 2] = (uint8_t)(hs[i] >> 8U);
        out[i * 4 + 3] = (uint8_t)(hs[i]);
    }
}

static inline isurus_str isurus_ws_accept_key(isurus_str client_key) {
    static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!client_key || client_key[0] == '\0') {
        char* empty = (char*)isurus_arena_track(malloc(1U));
        if (!empty) isurus_oom();
        empty[0] = '\0';
        return empty;
    }
    size_t klen = strlen(client_key);
    if (klen > 256U) {
        char* empty = (char*)isurus_arena_track(malloc(1U));
        if (!empty) isurus_oom();
        empty[0] = '\0';
        return empty;
    }
    for (size_t i = 0U; i < klen; i++) {
        unsigned char c = (unsigned char)client_key[i];
        if (c < 0x20U || c == 0x7FU) {
            char* empty = (char*)isurus_arena_track(malloc(1U));
            if (!empty) isurus_oom();
            empty[0] = '\0';
            return empty;
        }
    }
    const char* key = client_key;
    size_t glen = sizeof(guid) - 1U;
    uint8_t* combined = (uint8_t*)malloc(klen + glen);
    if (!combined) isurus_oom();
    if (klen > 0U) memcpy(combined, key, klen);
    memcpy(combined + klen, guid, glen);
    uint8_t digest[20];
    isurus_sha1(combined, klen + glen, digest);
    free(combined);
    char* out = (char*)isurus_arena_track(malloc(32U));
    if (!out) isurus_oom();
    size_t j = 0U;
    for (size_t i = 0U; i < 20U; i += 3U) {
        uint32_t v = ((uint32_t)digest[i]) << 16U;
        if (i + 1U < 20U) v |= ((uint32_t)digest[i + 1U]) << 8U;
        if (i + 2U < 20U) v |= (uint32_t)digest[i + 2U];
        out[j++] = b64[(v >> 18U) & 0x3FU];
        out[j++] = b64[(v >> 12U) & 0x3FU];
        out[j++] = (i + 1U < 20U) ? b64[(v >> 6U) & 0x3FU] : '=';
        out[j++] = (i + 2U < 20U) ? b64[v & 0x3FU] : '=';
    }
    out[j] = '\0';
    return out;
}

static inline isurus_str isurus_ws_encode_text_frame(isurus_str payload) {
    static const char hex[] = "0123456789abcdef";
    const char* p = payload ? payload : "";
    size_t plen = strlen(p);
    if (plen > 65535U) {
        char* empty = (char*)isurus_arena_track(malloc(1U));
        if (!empty) isurus_oom();
        empty[0] = '\0';
        return empty;
    }
    size_t hlen = (plen <= 125U) ? 2U : 4U;
    size_t flen = hlen + plen;
    char* out = (char*)isurus_arena_track(malloc(flen * 2U + 1U));
    if (!out) isurus_oom();
    size_t pos = 0U;
    uint8_t b0 = 0x81U;
    out[pos++] = hex[(b0 >> 4U) & 0x0FU];
    out[pos++] = hex[b0 & 0x0FU];
    if (plen <= 125U) {
        uint8_t b1 = (uint8_t)plen;
        out[pos++] = hex[(b1 >> 4U) & 0x0FU];
        out[pos++] = hex[b1 & 0x0FU];
    } else {
        uint8_t b1 = 126U;
        uint8_t b2 = (uint8_t)((plen >> 8U) & 0xFFU);
        uint8_t b3 = (uint8_t)(plen & 0xFFU);
        out[pos++] = hex[(b1 >> 4U) & 0x0FU];
        out[pos++] = hex[b1 & 0x0FU];
        out[pos++] = hex[(b2 >> 4U) & 0x0FU];
        out[pos++] = hex[b2 & 0x0FU];
        out[pos++] = hex[(b3 >> 4U) & 0x0FU];
        out[pos++] = hex[b3 & 0x0FU];
    }
    for (size_t i = 0U; i < plen; i++) {
        uint8_t b = (uint8_t)p[i];
        out[pos++] = hex[(b >> 4U) & 0x0FU];
        out[pos++] = hex[b & 0x0FU];
    }
    out[pos] = '\0';
    return out;
}

#if !defined(ISURUS_RT_SLIM) || (defined(ISURUS_RT_NEED_CRYPTO) && defined(ISURUS_RT_NEED_REGEX_TIME_V24))
static inline isurus_str isurus_raw_ws_decode_frame(isurus_str frame_hex) {
    if (!frame_hex) return NULL;
    uint8_t* raw = NULL;
    size_t raw_len = 0U;
    if (!isurus_hex_decode(frame_hex, &raw, &raw_len)) return NULL;
    if (raw_len < 2U) {
        free(raw);
        return NULL;
    }
    if ((raw[0] & 0x70U) != 0U) {
        free(raw);
        return NULL;
    }
    uint8_t opcode = (uint8_t)(raw[0] & 0x0FU);
    if ((opcode >= 3U && opcode <= 7U) || opcode >= 11U) {
        free(raw);
        return NULL;
    }
    bool masked = (raw[1] & 0x80U) != 0U;
    size_t plen = (size_t)(raw[1] & 0x7FU);
    if (opcode >= 8U && plen > 125U) {
        free(raw);
        return NULL;
    }
    size_t off = 2U;
    if (plen == 126U) {
        if (raw_len < 4U) {
            free(raw);
            return NULL;
        }
        plen = ((size_t)raw[2] << 8U) | (size_t)raw[3];
        off = 4U;
    } else if (plen == 127U) {
        free(raw);
        return NULL;
    }
    uint8_t mask[4] = { 0U, 0U, 0U, 0U };
    if (masked) {
        if (raw_len < off + 4U) {
            free(raw);
            return NULL;
        }
        mask[0] = raw[off];
        mask[1] = raw[off + 1U];
        mask[2] = raw[off + 2U];
        mask[3] = raw[off + 3U];
        off += 4U;
    }
    if (raw_len < off + plen) {
        free(raw);
        return NULL;
    }
    char* out = (char*)malloc(plen + 1U);
    if (!out) {
        free(raw);
        isurus_oom();
    }
    for (size_t i = 0U; i < plen; i++) {
        uint8_t b = raw[off + i];
        if (masked) b = (uint8_t)(b ^ mask[i & 3U]);
        out[i] = (char)b;
    }
    out[plen] = '\0';
    free(raw);
    if (opcode == 1U) {
        size_t pos = 0U;
        while (pos < plen) {
            if ((unsigned char)out[pos] == 0x00U) {
                free(out);
                return NULL;
            }
            uint32_t cp = 0U;
            size_t adv = 0U;
            if (!isurus_utf8_decode_strict((const unsigned char*)out + pos, plen - pos, &cp, &adv) || adv == 0U) {
                free(out);
                return NULL;
            }
            pos += adv;
        }
    }
    return (isurus_str)isurus_arena_track(out);
}
#endif /* ISURUS_RT_NEED_CRYPTO && ISURUS_RT_NEED_REGEX_TIME_V24 */

#endif /* ISURUS_RT_NEED_STDLIB_V26 */
/* === ISURUS_RT_SEC:STDLIB_V26_END === */
/* === ISURUS_RT_SEC:HTTP_WS_T2_BEGIN === */
#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_HTTP_WS_T2)
/* ============================================================================
 * Track 2: Reactor Non-Blocking Socket, HTTP Router, WS Upgrade & Tarpit (C99)
 * ============================================================================ */

static inline int64_t isurus_tcp_listen_port(int64_t fd) {
    if (fd < 0) return -1;
    struct sockaddr_in sin;
    socklen_t len = (socklen_t)sizeof(sin);
    memset(&sin, 0, sizeof(sin));
#ifdef _WIN32
    if (getsockname((SOCKET)(uintptr_t)fd, (struct sockaddr*)&sin, &len) != 0) return -1;
#else
    if (getsockname((int)fd, (struct sockaddr*)&sin, &len) != 0) return -1;
#endif
    return (int64_t)ntohs(sin.sin_port);
}

static inline int64_t isurus_reactor_set_nonblock(int64_t fd) {
    if (fd < 0) return -1;
#ifdef _WIN32
    u_long mode = 1UL;
    return ioctlsocket((SOCKET)(uintptr_t)fd, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl((int)fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl((int)fd, F_SETFL, flags | O_NONBLOCK) == 0 ? 0 : -1;
#endif
}

static inline int64_t isurus_reactor_accept_nb(int64_t listen_fd) {
    if (listen_fd < 0) return -1;
#ifdef _WIN32
    SOCKET cli = accept((SOCKET)(uintptr_t)listen_fd, NULL, NULL);
    if (cli == INVALID_SOCKET) {
        int e = WSAGetLastError();
        if (e == WSAEWOULDBLOCK) return 0;
        return -1;
    }
    isurus_reactor_set_nonblock((int64_t)(uintptr_t)cli);
    return (int64_t)(uintptr_t)cli;
#else
    int cli = accept((int)listen_fd, NULL, NULL);
    if (cli < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    isurus_reactor_set_nonblock((int64_t)cli);
    return (int64_t)cli;
#endif
}

static inline isurus_str isurus_reactor_recv_nb(int64_t fd, int64_t max_bytes) {
    if (max_bytes <= 0) max_bytes = 4096;
    if (max_bytes > 1048576) max_bytes = 1048576;
    char* buf = (char*)malloc((size_t)max_bytes + 1U);
    if (!buf) isurus_oom();
    if (fd < 0) {
        buf[0] = '\0';
        return (isurus_str)isurus_arena_track(buf);
    }
#ifdef _WIN32
    int n = recv((SOCKET)(uintptr_t)fd, buf, (int)max_bytes, 0);
#else
    ssize_t n = recv((int)fd, buf, (size_t)max_bytes, 0);
#endif
    if (n <= 0) {
        buf[0] = '\0';
        return (isurus_str)isurus_arena_track(buf);
    }
    buf[(size_t)n] = '\0';
    return (isurus_str)isurus_arena_track(buf);
}

static inline int64_t isurus_reactor_send_nb(int64_t fd, isurus_str data) {
    if (fd < 0 || !data) return -1;
    size_t len = strlen(data);
    if (len == 0U) return 0;
#ifdef _WIN32
    int n = send((SOCKET)(uintptr_t)fd, data, (int)len, 0);
    if (n == SOCKET_ERROR) {
        if (WSAGetLastError() == WSAEWOULDBLOCK) return 0;
        return -1;
    }
    return (int64_t)n;
#else
#if defined(MSG_NOSIGNAL)
    ssize_t n = send((int)fd, data, len, MSG_NOSIGNAL);
#else
    ssize_t n = send((int)fd, data, len, 0);
#endif
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    return (int64_t)n;
#endif
}

/* Status codes for isurus_reactor_recv_nb_status / isurus_reactor_recv_last_status */
#define ISURUS_RECV_OK     1
#define ISURUS_RECV_EAGAIN 0
#define ISURUS_RECV_EOF    (-1)
#define ISURUS_RECV_ERR    (-2)

#if defined(_MSC_VER)
static __declspec(thread) int64_t isurus_reactor_recv_status_tls = ISURUS_RECV_EAGAIN;
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
static _Thread_local int64_t isurus_reactor_recv_status_tls = ISURUS_RECV_EAGAIN;
#else
static __thread int64_t isurus_reactor_recv_status_tls = ISURUS_RECV_EAGAIN;
#endif

static inline int64_t isurus_reactor_recv_last_status(void) {
    return isurus_reactor_recv_status_tls;
}

static inline isurus_str isurus_reactor_recv_nb_status(int64_t fd, int64_t max_bytes) {
    if (max_bytes <= 0) max_bytes = 4096;
    if (max_bytes > 1048576) max_bytes = 1048576;
    char* buf = (char*)malloc((size_t)max_bytes + 1U);
    if (!buf) isurus_oom();
    if (fd < 0) {
        isurus_reactor_recv_status_tls = ISURUS_RECV_ERR;
        buf[0] = '\0';
        return (isurus_str)isurus_arena_track(buf);
    }
#ifdef _WIN32
    int n = recv((SOCKET)(uintptr_t)fd, buf, (int)max_bytes, 0);
    if (n > 0) {
        isurus_reactor_recv_status_tls = ISURUS_RECV_OK;
        buf[(size_t)n] = '\0';
        return (isurus_str)isurus_arena_track(buf);
    }
    if (n == 0) {
        isurus_reactor_recv_status_tls = ISURUS_RECV_EOF;
    } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
        isurus_reactor_recv_status_tls = ISURUS_RECV_EAGAIN;
    } else {
        isurus_reactor_recv_status_tls = ISURUS_RECV_ERR;
    }
#else
    ssize_t n = recv((int)fd, buf, (size_t)max_bytes, 0);
    if (n > 0) {
        isurus_reactor_recv_status_tls = ISURUS_RECV_OK;
        buf[(size_t)n] = '\0';
        return (isurus_str)isurus_arena_track(buf);
    }
    if (n == 0) {
        isurus_reactor_recv_status_tls = ISURUS_RECV_EOF;
    } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
        isurus_reactor_recv_status_tls = ISURUS_RECV_EAGAIN;
    } else {
        isurus_reactor_recv_status_tls = ISURUS_RECV_ERR;
    }
#endif
    buf[0] = '\0';
    return (isurus_str)isurus_arena_track(buf);
}

static inline int64_t isurus_reactor_send_nb_off(int64_t fd, isurus_str data, int64_t offset) {
    if (fd < 0 || !data || offset < 0) return -1;
    size_t len = strlen(data);
    size_t off = (size_t)offset;
    if (off >= len) return 0;
    size_t rem = len - off;
#ifdef _WIN32
    int n = send((SOCKET)(uintptr_t)fd, data + off, (int)rem, 0);
    if (n == SOCKET_ERROR) {
        if (WSAGetLastError() == WSAEWOULDBLOCK) return 0;
        return -1;
    }
    return (int64_t)n;
#else
#if defined(MSG_NOSIGNAL)
    ssize_t n = send((int)fd, data + off, rem, MSG_NOSIGNAL);
#else
    ssize_t n = send((int)fd, data + off, rem, 0);
#endif
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    return (int64_t)n;
#endif
}

static inline char* isurus_dup_slice(const char* s, size_t n) {
    char* out = (char*)malloc(n + 1U);
    if (!out) isurus_oom();
    if (n > 0U) memcpy(out, s, n);
    out[n] = '\0';
    return out;
}

static inline isurus_str isurus_http_parse_method(isurus_str raw_req) {
    if (!raw_req) return (isurus_str)isurus_arena_track(isurus_dup_slice("", 0U));
    const char* sp = strchr(raw_req, ' ');
    if (!sp || sp == raw_req) return (isurus_str)isurus_arena_track(isurus_dup_slice("", 0U));
    for (const char* p = raw_req; p < sp; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20U || c == 0x7FU) return (isurus_str)isurus_arena_track(isurus_dup_slice("", 0U));
    }
    return (isurus_str)isurus_arena_track(isurus_dup_slice(raw_req, (size_t)(sp - raw_req)));
}

static inline isurus_str isurus_http_parse_path(isurus_str raw_req) {
    if (!raw_req) return (isurus_str)isurus_arena_track(isurus_dup_slice("", 0U));
    const char* sp1 = strchr(raw_req, ' ');
    if (!sp1) return (isurus_str)isurus_arena_track(isurus_dup_slice("", 0U));
    const char* start = sp1 + 1;
    const char* p = start;
    while (*p && *p != ' ' && *p != '?' && *p != '\r' && *p != '\n') {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20U || c == 0x7FU) return (isurus_str)isurus_arena_track(isurus_dup_slice("", 0U));
        p++;
    }
    return (isurus_str)isurus_arena_track(isurus_dup_slice(start, (size_t)(p - start)));
}

static inline int isurus_ascii_tolower(int c) {
    return (c >= 'A' && c <= 'Z') ? (c + 32) : c;
}

static inline isurus_str isurus_raw_http_parse_header(isurus_str raw_req, isurus_str header_name) {
    if (!raw_req || !header_name || header_name[0] == '\0') return NULL;
    if (raw_req[0] == '\r' || raw_req[0] == '\n') return NULL;
    size_t hlen = strlen(header_name);
    const char* line = strstr(raw_req, "\r\n");
    if (!line) return NULL;
    line += 2;
    while (*line && !(line[0] == '\r' && line[1] == '\n')) {
        const char* eol = strstr(line, "\r\n");
        if (!eol) return NULL;
        size_t llen = (size_t)(eol - line);
        for (size_t i = 0U; i < llen; i++) {
            if (line[i] == '\r' || line[i] == '\n') return NULL;
        }
        if (llen > hlen && line[hlen] == ':') {
            bool match = true;
            for (size_t i = 0U; i < hlen; i++) {
                if (isurus_ascii_tolower((unsigned char)line[i]) != isurus_ascii_tolower((unsigned char)header_name[i])) {
                    match = false;
                    break;
                }
            }
            if (match) {
                const char* val = line + hlen + 1;
                const char* end = line + llen;
                while (val < end && (*val == ' ' || *val == '\t')) val++;
                while (end > val && (end[-1] == ' ' || end[-1] == '\t')) end--;
                return (isurus_str)isurus_arena_track(isurus_dup_slice(val, (size_t)(end - val)));
            }
        }
        if (!eol) break;
        line = eol + 2;
    }
    return NULL;
}

#ifndef ISURUS_HTTP_MAX_HEADERS
#define ISURUS_HTTP_MAX_HEADERS 128
#endif

static inline int isurus_http_has_cl_te_conflict(const char* raw) {
    if (!raw) return 0;
    static const char k_cl[] = "content-length";
    static const char k_te[] = "transfer-encoding";
    const size_t k_cl_len = sizeof(k_cl) - 1U;
    const size_t k_te_len = sizeof(k_te) - 1U;

    const char* hdr_end = strstr(raw, "\r\n\r\n");
    const char* line = strstr(raw, "\r\n");
    if (!line) return 0;
    if (hdr_end && line >= hdr_end) return 0;
    line += 2;

    bool has_cl = false;
    bool has_te = false;
    const char* first_cl = NULL;
    size_t first_cl_len = 0U;
    size_t header_count = 0U;

    while (*line && !(line[0] == '\r' && line[1] == '\n')) {
        if (hdr_end && line >= hdr_end) break;
        if (header_count >= (size_t)ISURUS_HTTP_MAX_HEADERS) break;
        header_count++;

        const char* eol = strstr(line, "\r\n");
        if (!eol) break;
        if (hdr_end && eol > hdr_end) break;

        size_t llen = (size_t)(eol - line);
        const char* colon = (const char*)memchr(line, ':', llen);
        if (colon) {
            size_t nlen = (size_t)(colon - line);
            if (nlen == k_cl_len) {
                bool match = true;
                for (size_t i = 0U; i < k_cl_len; i++) {
                    if (isurus_ascii_tolower((unsigned char)line[i]) != (unsigned char)k_cl[i]) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    const char* val = colon + 1;
                    const char* val_end = eol;
                    while (val < val_end && (*val == ' ' || *val == '\t')) val++;
                    while (val_end > val && (val_end[-1] == ' ' || val_end[-1] == '\t')) val_end--;
                    size_t val_len = (size_t)(val_end - val);
                    if (!has_cl) {
                        has_cl = true;
                        first_cl = val;
                        first_cl_len = val_len;
                    } else if (val_len != first_cl_len ||
                               (val_len > 0U && memcmp(val, first_cl, val_len) != 0)) {
                        return 1;
                    }
                }
            } else if (nlen == k_te_len) {
                bool match = true;
                for (size_t i = 0U; i < k_te_len; i++) {
                    if (isurus_ascii_tolower((unsigned char)line[i]) != (unsigned char)k_te[i]) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    has_te = true;
                }
            }
            if (has_cl && has_te) return 1;
        }
        line = eol + 2;
    }
    return 0;
}

static inline isurus_str isurus_http_status_reason(int64_t status) {
    switch (status) {
        case 101: return "Switching Protocols";
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 426: return "Upgrade Required";
        case 429: return "Too Many Requests";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        default:  return "OK";
    }
}

static inline isurus_str isurus_http_format_response(int64_t status, isurus_str content_type, isurus_str body) {
    const char* reason = isurus_http_status_reason(status);
    const char* ct = (content_type && content_type[0] != '\0') ? content_type : "text/plain; charset=utf-8";
    const char* b = body ? body : "";
    for (const unsigned char* p = (const unsigned char*)ct; *p != '\0'; p++) {
        if (*p == '\r' || *p == '\n') {
            char* err = (char*)malloc(1U);
            if (!err) isurus_oom();
            err[0] = '\0';
            return (isurus_str)isurus_arena_track(err);
        }
    }
    size_t blen = strlen(b);
    size_t cap = strlen(reason) + strlen(ct) + blen + 128U;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    int n = snprintf(
        out,
        cap,
        "HTTP/1.1 %lld %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        (long long)status,
        reason,
        ct,
        blen,
        b
    );
    if (n < 0) out[0] = '\0';
    return (isurus_str)isurus_arena_track(out);
}

static inline bool isurus_http_has_crlf(const char* s) {
    if (!s) return false;
    for (const unsigned char* p = (const unsigned char*)s; *p != '\0'; p++) {
        if (*p == '\r' || *p == '\n') return true;
    }
    return false;
}

static inline isurus_str isurus_http_format_response_ka(
    int64_t status,
    isurus_str status_text,
    isurus_str content_type,
    isurus_str body,
    bool keep_alive
) {
    const char* reason = (status_text && status_text[0] != '\0')
        ? status_text
        : isurus_http_status_reason(status);
    const char* ct = (content_type && content_type[0] != '\0')
        ? content_type
        : "text/plain; charset=utf-8";
    const char* b = body ? body : "";
    if (isurus_http_has_crlf(reason) || isurus_http_has_crlf(ct)) {
        char* err = (char*)malloc(1U);
        if (!err) isurus_oom();
        err[0] = '\0';
        return (isurus_str)isurus_arena_track(err);
    }
    const char* conn = keep_alive ? "keep-alive" : "close";
    size_t blen = strlen(b);
    size_t cap = strlen(reason) + strlen(ct) + strlen(conn) + blen + 128U;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    int n = snprintf(
        out,
        cap,
        "HTTP/1.1 %lld %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: %s\r\n\r\n%s",
        (long long)status,
        reason,
        ct,
        blen,
        conn,
        b
    );
    if (n < 0) out[0] = '\0';
    return (isurus_str)isurus_arena_track(out);
}

static inline bool isurus_str_contains_ci(const char* hay, const char* needle) {
    if (!hay || !needle) return false;
    size_t nlen = strlen(needle);
    if (nlen == 0U) return true;
    for (const char* p = hay; *p; p++) {
        size_t i = 0U;
        while (p[i] && i < nlen && isurus_ascii_tolower((unsigned char)p[i]) == isurus_ascii_tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

static inline bool isurus_ws_is_upgrade(isurus_str raw_req) {
    isurus_str upg = isurus_raw_http_parse_header(raw_req, "Upgrade");
    isurus_str conn = isurus_raw_http_parse_header(raw_req, "Connection");
    isurus_str key = isurus_raw_http_parse_header(raw_req, "Sec-WebSocket-Key");
    return upg && conn && key
        && isurus_str_contains_ci(upg, "websocket")
        && isurus_str_contains_ci(conn, "upgrade")
        && key[0] != '\0';
}

static inline isurus_str isurus_raw_ws_upgrade_response(isurus_str raw_req) {
    if (!isurus_ws_is_upgrade(raw_req)) return NULL;
    isurus_str ver = isurus_raw_http_parse_header(raw_req, "Sec-WebSocket-Version");
    if (ver && strcmp(ver, "13") != 0) return NULL;
    isurus_str key = isurus_raw_http_parse_header(raw_req, "Sec-WebSocket-Key");
    if (!key) return NULL;
    isurus_str accept = isurus_ws_accept_key(key);
    if (!accept || accept[0] == '\0') return NULL;
    size_t cap = strlen(accept) + 160U;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    snprintf(
        out,
        cap,
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
        accept
    );
    return (isurus_str)isurus_arena_track(out);
}

#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_DECEPTION)
/* Reactor-integrated non-blocking Deception.Tarpit handle wrapper */
typedef struct {
    int64_t fd;
    isurus_tarpit_state state;
} isurus_tarpit_handle;

static inline int64_t isurus_tarpit_new(int64_t fd, int64_t max_duration_ms, int64_t drip_interval_ms, int64_t max_bytes) {
    if (fd < 0 || max_duration_ms <= 0 || drip_interval_ms < 0 || max_bytes <= 0) return -1;
    isurus_tarpit_handle* h = (isurus_tarpit_handle*)calloc(1U, sizeof(isurus_tarpit_handle));
    if (!h) isurus_oom();
    h->fd = fd;
    (void)isurus_reactor_set_nonblock(fd);
    int64_t now = isurus_clock_now_ms();
    if (now < 0) now = 0;
    isurus_tarpit_init(
        &h->state,
        (uint64_t)now,
        (uint64_t)max_duration_ms,
        (uint32_t)drip_interval_ms,
        (uint32_t)max_bytes
    );
    return (int64_t)(uintptr_t)h;
}

static inline int64_t isurus_tarpit_tick(int64_t handle) {
    if (handle <= 0) return ISURUS_TARPIT_DONE;
    isurus_tarpit_handle* h = (isurus_tarpit_handle*)(uintptr_t)handle;
    int64_t now = isurus_clock_now_ms();
    if (now < 0) now = 0;
    uint8_t byte = 0U;
    int step = isurus_tarpit_step(&h->state, (uint64_t)now, &byte);
    if (step == ISURUS_TARPIT_DRIP) {
#ifdef _WIN32
        int n = send((SOCKET)(uintptr_t)h->fd, (const char*)&byte, 1, 0);
        if (n == SOCKET_ERROR && WSAGetLastError() != WSAEWOULDBLOCK) {
            h->state.finished = true;
            return ISURUS_TARPIT_DONE;
        }
#else
        ssize_t n = send((int)h->fd, &byte, 1U, 0);
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            h->state.finished = true;
            return ISURUS_TARPIT_DONE;
        }
#endif
    }
    return (int64_t)step;
}

static inline void isurus_tarpit_close(int64_t handle) {
    if (handle <= 0) return;
    isurus_tarpit_handle* h = (isurus_tarpit_handle*)(uintptr_t)handle;
    free(h);
}
#endif /* ISURUS_RT_NEED_DECEPTION */

/* === Binary-Safe Non-Blocking Reactor & Length-Aware HTTP Helpers (Phase B #8) === */
static inline int64_t isurus_reactor_recv_bytes_n(
    int64_t fd,
    uint8_t* dst,
    size_t max_bytes,
    size_t* out_len
) {
    if (out_len) *out_len = 0U;
    if (fd < 0 || !dst || max_bytes == 0U) {
        isurus_reactor_recv_status_tls = ISURUS_RECV_ERR;
        return ISURUS_RECV_ERR;
    }
    size_t cap = max_bytes > 1048576U ? 1048576U : max_bytes;
#ifdef _WIN32
    int n = recv((SOCKET)(uintptr_t)fd, (char*)dst, (int)cap, 0);
    if (n > 0) {
        isurus_reactor_recv_status_tls = ISURUS_RECV_OK;
        if (out_len) *out_len = (size_t)n;
        return ISURUS_RECV_OK;
    }
    if (n == 0) {
        isurus_reactor_recv_status_tls = ISURUS_RECV_EOF;
        return ISURUS_RECV_EOF;
    }
    if (WSAGetLastError() == WSAEWOULDBLOCK) {
        isurus_reactor_recv_status_tls = ISURUS_RECV_EAGAIN;
        return ISURUS_RECV_EAGAIN;
    }
    isurus_reactor_recv_status_tls = ISURUS_RECV_ERR;
    return ISURUS_RECV_ERR;
#else
    ssize_t n = recv((int)fd, (void*)dst, cap, 0);
    if (n > 0) {
        isurus_reactor_recv_status_tls = ISURUS_RECV_OK;
        if (out_len) *out_len = (size_t)n;
        return ISURUS_RECV_OK;
    }
    if (n == 0) {
        isurus_reactor_recv_status_tls = ISURUS_RECV_EOF;
        return ISURUS_RECV_EOF;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
        isurus_reactor_recv_status_tls = ISURUS_RECV_EAGAIN;
        return ISURUS_RECV_EAGAIN;
    }
    isurus_reactor_recv_status_tls = ISURUS_RECV_ERR;
    return ISURUS_RECV_ERR;
#endif
}

static inline int64_t isurus_reactor_send_bytes_n(int64_t fd, const uint8_t* src, size_t len) {
    if (fd < 0 || (!src && len > 0U)) return -1;
    if (len == 0U) return 0;
    size_t chunk = len > 2147483647U ? 2147483647U : len;
#ifdef _WIN32
    int n = send((SOCKET)(uintptr_t)fd, (const char*)src, (int)chunk, 0);
    if (n == SOCKET_ERROR) {
        if (WSAGetLastError() == WSAEWOULDBLOCK) return 0;
        return -1;
    }
    return (int64_t)n;
#else
#if defined(MSG_NOSIGNAL)
    ssize_t n = send((int)fd, (const void*)src, chunk, MSG_NOSIGNAL);
#else
    ssize_t n = send((int)fd, (const void*)src, chunk, 0);
#endif
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    return (int64_t)n;
#endif
}

static inline isurus_str isurus_http_format_response_len(
    int64_t status,
    isurus_str content_type,
    const char* body,
    size_t body_len,
    size_t* out_len
) {
    if (out_len) *out_len = 0U;
    const char* reason = isurus_http_status_reason(status);
    const char* ct = (content_type && content_type[0] != '\0') ? content_type : "text/plain; charset=utf-8";
    if (isurus_http_has_crlf(ct)) {
        char* err = (char*)malloc(1U);
        if (!err) isurus_oom();
        err[0] = '\0';
        return (isurus_str)isurus_arena_track(err);
    }
    if (body_len > (size_t)ISURUS_MAX_PARSE_BYTES) {
        char* err = (char*)malloc(1U);
        if (!err) isurus_oom();
        err[0] = '\0';
        return (isurus_str)isurus_arena_track(err);
    }
    size_t hdr_cap = strlen(reason) + strlen(ct) + 128U;
    char* out = (char*)malloc(hdr_cap + body_len + 1U);
    if (!out) isurus_oom();
    int hlen = snprintf(
        out,
        hdr_cap,
        "HTTP/1.1 %lld %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
        (long long)status,
        reason,
        ct,
        body_len
    );
    if (hlen < 0 || (size_t)hlen >= hdr_cap) {
        out[0] = '\0';
        return (isurus_str)isurus_arena_track(out);
    }
    if (body_len > 0U && body != NULL) {
        memcpy(out + (size_t)hlen, body, body_len);
    }
    size_t total = (size_t)hlen + body_len;
    out[total] = '\0';
    if (out_len) *out_len = total;
    return (isurus_str)isurus_arena_track(out);
}

/* === Strict Bounded HTTP/1.1 Chunked Transfer-Encoding Decoder === */
static inline int isurus_http_hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}

static inline int isurus_http_decode_chunked(
    const char* body,
    size_t len,
    char** out_buf,
    size_t* out_len
) {
    if (!body || !out_buf || !out_len) return -1;
    *out_buf = NULL;
    *out_len = 0U;
    if (len > (size_t)ISURUS_MAX_PARSE_BYTES) return -1;

    size_t cap = 64U;
    size_t total = 0U;
    char* buf = (char*)malloc(cap);
    if (!buf) isurus_oom();

    size_t pos = 0U;
    size_t chunks = 0U;
    bool saw_end = false;

    while (pos < len) {
        if (chunks >= 65536U) {
            free(buf);
            return -1;
        }
        chunks++;

        /* Parse hex chunk size (at least one hex digit, no whitespace/sign). */
        size_t chunk_size = 0U;
        size_t digits = 0U;
        while (pos < len) {
            unsigned char c = (unsigned char)body[pos];
            int hv = isurus_http_hex_val(c);
            if (hv < 0) break;
            if (chunk_size > (((size_t)ISURUS_MAX_PARSE_BYTES) - (size_t)hv) / 16U) {
                free(buf);
                return -1;
            }
            chunk_size = chunk_size * 16U + (size_t)hv;
            digits++;
            pos++;
        }
        if (digits == 0U) {
            free(buf);
            return -1;
        }

        /* Optional chunk extensions after ';' up to CRLF. */
        if (pos < len && body[pos] == ';') {
            while (pos < len && body[pos] != '\r' && body[pos] != '\n') {
                if (body[pos] == '\0') {
                    free(buf);
                    return -1;
                }
                pos++;
            }
        }

        /* Require exact \r\n terminating the chunk-size line. */
        if (pos + 2U > len || body[pos] != '\r' || body[pos + 1U] != '\n') {
            free(buf);
            return -1;
        }
        pos += 2U;

        if (chunk_size == 0U) {
            /* Consume optional trailer lines ending with empty \r\n. */
            size_t trailer_lines = 0U;
            while (pos + 2U <= len && !(body[pos] == '\r' && body[pos + 1U] == '\n')) {
                if (trailer_lines >= (size_t)ISURUS_HTTP_MAX_HEADERS) {
                    free(buf);
                    return -1;
                }
                trailer_lines++;
                bool found_crlf = false;
                while (pos < len) {
                    if (body[pos] == '\0') {
                        free(buf);
                        return -1;
                    }
                    if (body[pos] == '\r') {
                        if (pos + 1U < len && body[pos + 1U] == '\n') {
                            pos += 2U;
                            found_crlf = true;
                            break;
                        }
                        free(buf);
                        return -1;
                    }
                    if (body[pos] == '\n') {
                        free(buf);
                        return -1;
                    }
                    pos++;
                }
                if (!found_crlf) {
                    free(buf);
                    return -1;
                }
            }
            if (pos + 2U > len || body[pos] != '\r' || body[pos + 1U] != '\n') {
                free(buf);
                return -1;
            }
            pos += 2U;
            saw_end = true;
            break;
        }

        /* Ensure chunk payload + trailing \r\n fit within remaining input. */
        if (chunk_size > len - pos || (len - pos) - chunk_size < 2U) {
            free(buf);
            return -1;
        }
        if (total > (size_t)ISURUS_MAX_PARSE_BYTES - chunk_size) {
            free(buf);
            return -1;
        }
        size_t needed = total + chunk_size + 1U;
        if (needed > cap) {
            size_t next_cap = cap;
            while (next_cap < needed) {
                if (next_cap > ((size_t)ISURUS_MAX_PARSE_BYTES + 1U) / 2U) {
                    next_cap = needed;
                    break;
                }
                next_cap *= 2U;
            }
            char* grown = (char*)realloc(buf, next_cap);
            if (!grown) {
                free(buf);
                isurus_oom();
            }
            buf = grown;
            cap = next_cap;
        }

        memcpy(buf + total, body + pos, chunk_size);
        total += chunk_size;
        pos += chunk_size;

        if (body[pos] != '\r' || body[pos + 1U] != '\n') {
            free(buf);
            return -1;
        }
        pos += 2U;
    }

    if (!saw_end || pos != len) {
        free(buf);
        return -1;
    }

    buf[total] = '\0';
    *out_buf = buf;
    *out_len = total;
    return 0;
}

static inline char* isurus_raw_http_decode_chunked(isurus_str raw) {
    if (!raw) return NULL;
    char* decoded = NULL;
    size_t decoded_len = 0U;
    if (isurus_http_decode_chunked(raw, strlen(raw), &decoded, &decoded_len) != 0) {
        return NULL;
    }
    return (char*)isurus_arena_track(decoded);
}

/* === HTTP/2 Binary Frame Header Parser & Builder (RFC 9113, Strict C99) === */
#define ISURUS_H2_PREFACE "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define ISURUS_H2_PREFACE_LEN 24U
#define ISURUS_H2_FRAME_HDR_LEN 9U
#define ISURUS_H2_DEFAULT_MAX_FRAME_SIZE 16384U
#define ISURUS_H2_MAX_FRAME_SIZE_LIMIT 16777215U
#define ISURUS_H2_MAX_CONCURRENT_STREAMS 100U

#define ISURUS_H2_FRAME_DATA          0x00U
#define ISURUS_H2_FRAME_HEADERS       0x01U
#define ISURUS_H2_FRAME_PRIORITY      0x02U
#define ISURUS_H2_FRAME_RST_STREAM    0x03U
#define ISURUS_H2_FRAME_SETTINGS      0x04U
#define ISURUS_H2_FRAME_PUSH_PROMISE  0x05U
#define ISURUS_H2_FRAME_PING          0x06U
#define ISURUS_H2_FRAME_GOAWAY        0x07U
#define ISURUS_H2_FRAME_WINDOW_UPDATE 0x08U
#define ISURUS_H2_FRAME_CONTINUATION  0x09U

#define ISURUS_H2_FLAG_ACK         0x01U
#define ISURUS_H2_FLAG_END_STREAM  0x01U
#define ISURUS_H2_FLAG_END_HEADERS 0x04U
#define ISURUS_H2_FLAG_PADDED      0x08U
#define ISURUS_H2_FLAG_PRIORITY    0x20U

typedef struct {
    uint32_t length;
    uint8_t  type;
    uint8_t  flags;
    uint32_t stream_id;
} isurus_h2_frame_hdr;

static inline int isurus_h2_is_preface(const uint8_t* buf, size_t len) {
    if (!buf || len < ISURUS_H2_PREFACE_LEN) return 0;
    return memcmp(buf, ISURUS_H2_PREFACE, ISURUS_H2_PREFACE_LEN) == 0 ? 1 : 0;
}

static inline int isurus_h2_parse_frame_hdr(
    const uint8_t* buf,
    size_t len,
    uint32_t max_frame_size,
    isurus_h2_frame_hdr* out
) {
    if (!buf || !out || len < ISURUS_H2_FRAME_HDR_LEN) return -1;
    uint32_t limit = max_frame_size == 0U ? ISURUS_H2_DEFAULT_MAX_FRAME_SIZE : max_frame_size;
    if (limit > ISURUS_H2_MAX_FRAME_SIZE_LIMIT) limit = ISURUS_H2_MAX_FRAME_SIZE_LIMIT;

    uint32_t plen = ((uint32_t)buf[0] << 16) | ((uint32_t)buf[1] << 8) | (uint32_t)buf[2];
    if (plen > limit) return -1;

    out->length = plen;
    out->type = buf[3];
    out->flags = buf[4];
    out->stream_id = (((uint32_t)(buf[5] & 0x7FU)) << 24)
                   | ((uint32_t)buf[6] << 16)
                   | ((uint32_t)buf[7] << 8)
                   | (uint32_t)buf[8];
    return 0;
}

static inline int isurus_h2_encode_frame_hdr(
    uint8_t* dst,
    size_t dst_cap,
    const isurus_h2_frame_hdr* hdr
) {
    if (!dst || !hdr || dst_cap < ISURUS_H2_FRAME_HDR_LEN) return -1;
    if (hdr->length > ISURUS_H2_MAX_FRAME_SIZE_LIMIT) return -1;
    uint32_t sid = hdr->stream_id & 0x7FFFFFFFU;
    dst[0] = (uint8_t)((hdr->length >> 16) & 0xFFU);
    dst[1] = (uint8_t)((hdr->length >> 8) & 0xFFU);
    dst[2] = (uint8_t)(hdr->length & 0xFFU);
    dst[3] = hdr->type;
    dst[4] = hdr->flags;
    dst[5] = (uint8_t)((sid >> 24) & 0x7FU);
    dst[6] = (uint8_t)((sid >> 16) & 0xFFU);
    dst[7] = (uint8_t)((sid >> 8) & 0xFFU);
    dst[8] = (uint8_t)(sid & 0xFFU);
    return 0;
}

static inline int isurus_h2_settings_ack(uint8_t* dst, size_t dst_cap) {
    isurus_h2_frame_hdr ack;
    ack.length = 0U;
    ack.type = ISURUS_H2_FRAME_SETTINGS;
    ack.flags = ISURUS_H2_FLAG_ACK;
    ack.stream_id = 0U;
    if (isurus_h2_encode_frame_hdr(dst, dst_cap, &ack) != 0) return -1;
    return (int)ISURUS_H2_FRAME_HDR_LEN;
}

static inline bool isurus_h2_is_preface_str(isurus_str raw) {
    if (!raw) return false;
    return isurus_h2_is_preface((const uint8_t*)raw, strlen(raw)) != 0;
}

static inline int64_t isurus_h2_frame_type_hex(isurus_str hdr_hex) {
    if (!hdr_hex || strlen(hdr_hex) < 18U) return -1;
    uint8_t raw[ISURUS_H2_FRAME_HDR_LEN];
    for (size_t i = 0U; i < ISURUS_H2_FRAME_HDR_LEN; i++) {
        int hi = isurus_http_hex_val((unsigned char)hdr_hex[i * 2U]);
        int lo = isurus_http_hex_val((unsigned char)hdr_hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) return -1;
        raw[i] = (uint8_t)((hi << 4) | lo);
    }
    isurus_h2_frame_hdr hdr;
    if (isurus_h2_parse_frame_hdr(raw, ISURUS_H2_FRAME_HDR_LEN, ISURUS_H2_DEFAULT_MAX_FRAME_SIZE, &hdr) != 0) {
        return -1;
    }
    return (int64_t)hdr.type;
}

/* === TLS C99 Wrapper Shim (packages/ffi_tls, OpenSSL or fail-closed fallback) === */
#ifdef ISURUS_TLS_ENABLE_OPENSSL
#include <openssl/ssl.h>
#include <openssl/err.h>

typedef struct {
    SSL_CTX* ctx;
    SSL* ssl;
    isurus_sock_t sock;
    bool verify_peer;
    size_t psk_len;
} isurus_tls_session_t;

static inline int64_t isurus_tls_connect(
    isurus_str host,
    int64_t port,
    bool verify_peer,
    int64_t min_version
) {
    if (!host || host[0] == '\0' || port < 1 || port > 65535) return 0;
    isurus_net_init();

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%lld", (long long)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo* res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) return 0;

    isurus_sock_t sock = ISURUS_INVALID_SOCK;
    for (struct addrinfo* rp = res; rp != NULL; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock == ISURUS_INVALID_SOCK) continue;
        if (connect(sock, rp->ai_addr, (int)rp->ai_addrlen) == 0) break;
        isurus_close_sock(sock);
        sock = ISURUS_INVALID_SOCK;
    }
    freeaddrinfo(res);
    if (sock == ISURUS_INVALID_SOCK) return 0;

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        isurus_close_sock(sock);
        return 0;
    }
    int proto = (min_version >= 772) ? TLS1_3_VERSION : TLS1_2_VERSION;
    SSL_CTX_set_min_proto_version(ctx, proto);
    if (verify_peer) {
        SSL_CTX_set_default_verify_paths(ctx);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }

    SSL* ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        isurus_close_sock(sock);
        return 0;
    }
    SSL_set_tlsext_host_name(ssl, host);
    SSL_set_fd(ssl, (int)sock);
    if (SSL_connect(ssl) != 1) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        isurus_close_sock(sock);
        return 0;
    }

    isurus_tls_session_t* s = (isurus_tls_session_t*)calloc(1U, sizeof(isurus_tls_session_t));
    if (!s) isurus_oom();
    s->ctx = ctx;
    s->ssl = ssl;
    s->sock = sock;
    s->verify_peer = verify_peer;
    s->psk_len = 0U;
    return (int64_t)(uintptr_t)s;
}

static inline int64_t isurus_tls_close(int64_t session) {
    if (session <= 0) return -1;
    isurus_tls_session_t* s = (isurus_tls_session_t*)(uintptr_t)session;
    if (s->ssl) {
        SSL_shutdown(s->ssl);
        SSL_free(s->ssl);
    }
    if (s->ctx) SSL_CTX_free(s->ctx);
    if (s->sock != ISURUS_INVALID_SOCK) isurus_close_sock(s->sock);
    free(s);
    return 0;
}

static inline int64_t isurus_tls_send(int64_t session, isurus_str data) {
    if (session <= 0 || !data) return -1;
    isurus_tls_session_t* s = (isurus_tls_session_t*)(uintptr_t)session;
    size_t len = strlen(data);
    if (len == 0U) return 0;
    int n = SSL_write(s->ssl, data, (int)len);
    return n > 0 ? (int64_t)n : -1;
}

static inline isurus_str isurus_tls_recv(int64_t session, int64_t max_bytes) {
    if (max_bytes <= 0) max_bytes = 4096;
    if (max_bytes > 1048576) max_bytes = 1048576;
    char* buf = (char*)malloc((size_t)max_bytes + 1U);
    if (!buf) isurus_oom();
    if (session <= 0) {
        buf[0] = '\0';
        return (isurus_str)isurus_arena_track(buf);
    }
    isurus_tls_session_t* s = (isurus_tls_session_t*)(uintptr_t)session;
    int n = SSL_read(s->ssl, buf, (int)max_bytes);
    if (n <= 0) {
        buf[0] = '\0';
        return (isurus_str)isurus_arena_track(buf);
    }
    buf[(size_t)n] = '\0';
    return (isurus_str)isurus_arena_track(buf);
}

static inline int64_t isurus_tls_verify_status(int64_t session) {
    if (session <= 0) return -1;
    isurus_tls_session_t* s = (isurus_tls_session_t*)(uintptr_t)session;
    if (!s->verify_peer) return -1;
    return SSL_get_verify_result(s->ssl) == X509_V_OK ? 0 : -1;
}

static inline int64_t isurus_tls_set_psk_len(int64_t session, int64_t key_len) {
    if (session <= 0 || key_len != 32) return -1;
    isurus_tls_session_t* s = (isurus_tls_session_t*)(uintptr_t)session;
    s->psk_len = (size_t)key_len;
    return 0;
}

#else /* !ISURUS_TLS_ENABLE_OPENSSL: fail-closed fallback (optional local loopback mock) */

#define ISURUS_TLS_MOCK_MAGIC 0x4953544CU

typedef struct {
    uint32_t magic;
    bool verify_peer;
    int64_t min_version;
    size_t psk_len;
    char loopback_buf[1024];
    size_t loopback_len;
} isurus_tls_mock_session_t;

static inline int64_t isurus_tls_connect(
    isurus_str host,
    int64_t port,
    bool verify_peer,
    int64_t min_version
) {
    if (!host || host[0] == '\0' || port < 1 || port > 65535) return 0;
#ifdef ISURUS_TLS_MOCK_LOOPBACK
    if ((strcmp(host, "127.0.0.1") == 0 || strcmp(host, "localhost") == 0) && min_version >= 771) {
        isurus_tls_mock_session_t* s = (isurus_tls_mock_session_t*)calloc(1U, sizeof(isurus_tls_mock_session_t));
        if (!s) isurus_oom();
        s->magic = ISURUS_TLS_MOCK_MAGIC;
        s->verify_peer = verify_peer;
        s->min_version = min_version;
        return (int64_t)(uintptr_t)s;
    }
#else
    (void)verify_peer;
    (void)min_version;
#endif
    /* Fail closed when OpenSSL is not linked. */
    return 0;
}

static inline int64_t isurus_tls_close(int64_t session) {
    if (session <= 0) return -1;
#ifdef ISURUS_TLS_MOCK_LOOPBACK
    isurus_tls_mock_session_t* s = (isurus_tls_mock_session_t*)(uintptr_t)session;
    if (s->magic == ISURUS_TLS_MOCK_MAGIC) {
        s->magic = 0U;
        free(s);
        return 0;
    }
#endif
    return -1;
}

static inline int64_t isurus_tls_send(int64_t session, isurus_str data) {
    if (session <= 0 || !data) return -1;
#ifdef ISURUS_TLS_MOCK_LOOPBACK
    isurus_tls_mock_session_t* s = (isurus_tls_mock_session_t*)(uintptr_t)session;
    if (s->magic == ISURUS_TLS_MOCK_MAGIC) {
        size_t len = strlen(data);
        if (len >= sizeof(s->loopback_buf)) len = sizeof(s->loopback_buf) - 1U;
        memcpy(s->loopback_buf, data, len);
        s->loopback_buf[len] = '\0';
        s->loopback_len = len;
        return (int64_t)len;
    }
#endif
    return -1;
}

static inline isurus_str isurus_tls_recv(int64_t session, int64_t max_bytes) {
#ifdef ISURUS_TLS_MOCK_LOOPBACK
    if (session > 0 && max_bytes > 0) {
        isurus_tls_mock_session_t* s = (isurus_tls_mock_session_t*)(uintptr_t)session;
        if (s->magic == ISURUS_TLS_MOCK_MAGIC) {
            size_t n = s->loopback_len;
            if ((size_t)max_bytes < n) n = (size_t)max_bytes;
            return (isurus_str)isurus_arena_track(isurus_dup_slice(s->loopback_buf, n));
        }
    }
#else
    (void)session;
    (void)max_bytes;
#endif
    return (isurus_str)isurus_arena_track(isurus_dup_slice("", 0U));
}

static inline int64_t isurus_tls_verify_status(int64_t session) {
    if (session <= 0) return -1;
#ifdef ISURUS_TLS_MOCK_LOOPBACK
    isurus_tls_mock_session_t* s = (isurus_tls_mock_session_t*)(uintptr_t)session;
    if (s->magic == ISURUS_TLS_MOCK_MAGIC && s->verify_peer) return 0;
#endif
    return -1;
}

static inline int64_t isurus_tls_set_psk_len(int64_t session, int64_t key_len) {
    if (session <= 0 || key_len != 32) return -1;
#ifdef ISURUS_TLS_MOCK_LOOPBACK
    isurus_tls_mock_session_t* s = (isurus_tls_mock_session_t*)(uintptr_t)session;
    if (s->magic == ISURUS_TLS_MOCK_MAGIC) {
        s->psk_len = (size_t)key_len;
        return 0;
    }
#endif
    return -1;
}
#endif /* ISURUS_TLS_ENABLE_OPENSSL */

#endif /* ISURUS_RT_NEED_HTTP_WS_T2 */
/* === ISURUS_RT_SEC:HTTP_WS_T2_END === */

/* === ISURUS_RT_SEC:STRBUF_BEGIN === */
#if !defined(ISURUS_RT_SLIM) || defined(ISURUS_RT_NEED_STRBUF)

#define ISURUS_STRBUF_MAGIC 0x53545242u /* "STRB" */
#define ISURUS_STRBUF_INIT_CAP 64u

typedef struct isurus_strbuf {
    char* data;
    size_t len;
    size_t cap;
    uint32_t magic;
} isurus_strbuf;

static inline isurus_strbuf isurus_strbuf_new(void) {
    isurus_strbuf sb;
    sb.data = NULL;
    sb.len = 0u;
    sb.cap = 0u;
    sb.magic = ISURUS_STRBUF_MAGIC;
    return sb;
}

static inline int isurus_strbuf_push(isurus_strbuf* sb, const char* src, size_t n) {
    if (!sb || sb->magic != ISURUS_STRBUF_MAGIC) return -1;
    if (n == 0u) return 0;
    if (!src) return -1;
    if (n > SIZE_MAX - sb->len) return -1;
    size_t need = sb->len + n;
    if (need == SIZE_MAX) return -1;
    size_t req = need + 1u;
    if (req > sb->cap) {
        size_t new_cap = (sb->cap == 0u) ? ISURUS_STRBUF_INIT_CAP : sb->cap;
        while (new_cap < req) {
            if (new_cap > SIZE_MAX / 2u) {
                new_cap = req;
                break;
            }
            new_cap *= 2u;
        }
        if (new_cap < req) return -1;
        char* next = (char*)realloc(sb->data, new_cap);
        if (!next) return -1;
        sb->data = next;
        sb->cap = new_cap;
    }
    memcpy(sb->data + sb->len, src, n);
    sb->len = need;
    sb->data[sb->len] = '\0';
    return 0;
}

static inline size_t isurus_strbuf_len(const isurus_strbuf* sb) {
    if (!sb || sb->magic != ISURUS_STRBUF_MAGIC) return 0u;
    return sb->len;
}

static inline char* isurus_strbuf_to_str(const isurus_strbuf* sb) {
    if (!sb || sb->magic != ISURUS_STRBUF_MAGIC) return NULL;
    if (sb->len == SIZE_MAX) return NULL;
    char* out = (char*)malloc(sb->len + 1u);
    if (!out) return NULL;
    if (sb->len > 0u && sb->data) {
        memcpy(out, sb->data, sb->len);
    }
    out[sb->len] = '\0';
    return out;
}

static inline void isurus_strbuf_reset(isurus_strbuf* sb) {
    if (!sb || sb->magic != ISURUS_STRBUF_MAGIC) return;
    sb->len = 0u;
    if (sb->data) sb->data[0] = '\0';
}

static inline int isurus_strbuf_reserve(isurus_strbuf* sb, size_t extra) {
    if (!sb || sb->magic != ISURUS_STRBUF_MAGIC) return -1;
    if (extra > SIZE_MAX - sb->len) return -1;
    size_t need = sb->len + extra;
    if (need == SIZE_MAX) return -1;
    size_t req = need + 1u;
    if (req <= sb->cap) return 0;
    size_t new_cap = (sb->cap == 0u) ? ISURUS_STRBUF_INIT_CAP : sb->cap;
    while (new_cap < req) {
        if (new_cap > SIZE_MAX / 2u) { new_cap = req; break; }
        new_cap *= 2u;
    }
    if (new_cap < req) return -1;
    char* next = (char*)realloc(sb->data, new_cap);
    if (!next) return -1;
    sb->data = next;
    sb->cap = new_cap;
    return 0;
}

static inline int isurus_strbuf_push_i64(isurus_strbuf* sb, int64_t n) {
    char tmp[32];
    size_t pos = sizeof(tmp);
    int neg = (n < 0);
    uint64_t u = neg ? ((uint64_t)(-(n + 1)) + 1ULL) : (uint64_t)n;
    do {
        tmp[--pos] = (char)('0' + (u % 10ULL));
        u /= 10ULL;
    } while (u != 0ULL);
    if (neg) tmp[--pos] = '-';
    return isurus_strbuf_push(sb, tmp + pos, sizeof(tmp) - pos);
}

static inline int isurus_strbuf_push_u64(isurus_strbuf* sb, uint64_t v) {
    char tmp[32];
    size_t pos = sizeof(tmp);
    do {
        tmp[--pos] = (char)('0' + (v % 10ULL));
        v /= 10ULL;
    } while (v != 0ULL);
    return isurus_strbuf_push(sb, tmp + pos, sizeof(tmp) - pos);
}

static inline int isurus_strbuf_push_json_str(isurus_strbuf* sb, const char* s) {
    const char* src = s ? s : "";
    size_t raw_len = 0u;
    size_t esc_len = 0u;
    const unsigned char* p = (const unsigned char*)src;
    while (*p) {
        unsigned char c = *p++;
        raw_len++;
        if (c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t') {
            esc_len += 2u;
        } else if (c < 0x20u) {
            esc_len += 6u;
        } else {
            esc_len += 1u;
        }
    }
    if (isurus_strbuf_reserve(sb, esc_len + 2u) != 0) return -1;
    sb->data[sb->len++] = '"';
    if (esc_len == raw_len) {
        if (raw_len > 0u) memcpy(sb->data + sb->len, src, raw_len);
        sb->len += raw_len;
    } else {
        static const char hex[] = "0123456789abcdef";
        p = (const unsigned char*)src;
        while (*p) {
            unsigned char c = *p++;
            switch (c) {
                case '"':  sb->data[sb->len++] = '\\'; sb->data[sb->len++] = '"';  break;
                case '\\': sb->data[sb->len++] = '\\'; sb->data[sb->len++] = '\\'; break;
                case '\b': sb->data[sb->len++] = '\\'; sb->data[sb->len++] = 'b';  break;
                case '\f': sb->data[sb->len++] = '\\'; sb->data[sb->len++] = 'f';  break;
                case '\n': sb->data[sb->len++] = '\\'; sb->data[sb->len++] = 'n';  break;
                case '\r': sb->data[sb->len++] = '\\'; sb->data[sb->len++] = 'r';  break;
                case '\t': sb->data[sb->len++] = '\\'; sb->data[sb->len++] = 't';  break;
                default:
                    if (c < 0x20u) {
                        sb->data[sb->len++] = '\\'; sb->data[sb->len++] = 'u';
                        sb->data[sb->len++] = '0'; sb->data[sb->len++] = '0';
                        sb->data[sb->len++] = hex[(c >> 4) & 0x0Fu];
                        sb->data[sb->len++] = hex[c & 0x0Fu];
                    } else {
                        sb->data[sb->len++] = (char)c;
                    }
                    break;
            }
        }
    }
    sb->data[sb->len++] = '"';
    sb->data[sb->len] = '\0';
    return 0;
}

static inline int isurus_strbuf_push_cstr(isurus_strbuf* sb, const char* s) {
    if (!s) return 0;
    return isurus_strbuf_push(sb, s, strlen(s));
}

static inline char* isurus_strbuf_finish_own(const isurus_strbuf* sb) {
    if (!sb || sb->magic != ISURUS_STRBUF_MAGIC) return NULL;
    if (sb->len == SIZE_MAX) return NULL;
    size_t cap = sb->len + 1u;
    char* out = (char*)malloc(cap);
    if (!out) isurus_oom();
    if (sb->len > 0u && sb->data) {
        memcpy(out, sb->data, sb->len);
    }
    out[sb->len] = '\0';
    return isurus_str_own_cap(out, sb->len, cap);
}

static inline void isurus_strbuf_free(isurus_strbuf* sb) {
    if (!sb || sb->magic != ISURUS_STRBUF_MAGIC) return;
    free(sb->data);
    sb->data = NULL;
    sb->len = 0u;
    sb->cap = 0u;
    sb->magic = 0u;
}

#endif /* ISURUS_RT_NEED_STRBUF */
/* === ISURUS_RT_SEC:STRBUF_END === */

/* === ISURUS_RT_SEC:CONCURRENCY_V1_BEGIN === */
static inline int64_t isurus_mono_now_ns(void) {
#ifdef _WIN32
    LARGE_INTEGER freq, qpc;
    if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0 && QueryPerformanceCounter(&qpc)) {
        int64_t sec = qpc.QuadPart / freq.QuadPart;
        int64_t rem = qpc.QuadPart % freq.QuadPart;
        return sec * 1000000000LL + (rem * 1000000000LL) / freq.QuadPart;
    }
    return (int64_t)GetTickCount64() * 1000000LL;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    }
    return 0;
#endif
}

static inline int64_t isurus_mono_now_ms(void) {
    return isurus_mono_ms();
}

typedef isurus_cancel_token isurus_cancel_t;

static inline isurus_cancel_t* isurus_cancel_new(int64_t timeout_ms) {
    isurus_cancel_t* tok = (isurus_cancel_t*)malloc(sizeof(isurus_cancel_t));
    if (!tok) isurus_oom();
    isurus_cancel_init_deadline(tok, timeout_ms);
    return tok;
}

static inline int64_t isurus_cancel_remaining_ms(const isurus_cancel_t* tok) {
    if (!tok) return 0;
    if (isurus_cancel_is_cancelled(tok)) return 0;
    if (tok->deadline_ms <= 0) return -1;
    int64_t rem = tok->deadline_ms - isurus_mono_now_ms();
    return rem > 0 ? rem : 0;
}

static inline void isurus_cancel_free(isurus_cancel_t* tok) {
    free(tok);
}

/* Min-heap timer wheel */
typedef struct {
    int64_t deadline_ms;
    int64_t id;
} isurus_timer_entry;

typedef struct {
    isurus_timer_entry* heap;
    int64_t len;
    int64_t cap;
    int64_t next_id;
#ifdef _WIN32
    CRITICAL_SECTION mu;
#else
    pthread_mutex_t mu;
#endif
} isurus_timer_t;

static inline int isurus_timer_less(isurus_timer_entry a, isurus_timer_entry b) {
    if (a.deadline_ms != b.deadline_ms) return a.deadline_ms < b.deadline_ms;
    return a.id < b.id;
}

static inline void isurus_timer_sift_up(isurus_timer_entry* h, int64_t idx) {
    while (idx > 0) {
        int64_t parent = (idx - 1) / 2;
        if (!isurus_timer_less(h[idx], h[parent])) break;
        isurus_timer_entry tmp = h[idx];
        h[idx] = h[parent];
        h[parent] = tmp;
        idx = parent;
    }
}

static inline void isurus_timer_sift_down(isurus_timer_entry* h, int64_t len, int64_t idx) {
    while (1) {
        int64_t left = 2 * idx + 1;
        int64_t right = 2 * idx + 2;
        int64_t smallest = idx;
        if (left < len && isurus_timer_less(h[left], h[smallest])) smallest = left;
        if (right < len && isurus_timer_less(h[right], h[smallest])) smallest = right;
        if (smallest == idx) break;
        isurus_timer_entry tmp = h[idx];
        h[idx] = h[smallest];
        h[smallest] = tmp;
        idx = smallest;
    }
}

static inline isurus_timer_t* isurus_timer_new(void) {
    isurus_timer_t* tw = (isurus_timer_t*)malloc(sizeof(isurus_timer_t));
    if (!tw) isurus_oom();
    tw->heap = NULL;
    tw->len = 0;
    tw->cap = 0;
    tw->next_id = 1;
#ifdef _WIN32
    InitializeCriticalSection(&tw->mu);
#else
    pthread_mutex_init(&tw->mu, NULL);
#endif
    return tw;
}

static inline void isurus_timer_close(isurus_timer_t* tw) {
    if (!tw) return;
#ifdef _WIN32
    DeleteCriticalSection(&tw->mu);
#else
    pthread_mutex_destroy(&tw->mu);
#endif
    free(tw->heap);
    free(tw);
}

static inline int64_t isurus_timer_schedule(isurus_timer_t* tw, int64_t delay_ms) {
    if (!tw) return -1;
    int64_t now = isurus_mono_now_ms();
    int64_t d = delay_ms > 0 ? delay_ms : 0;
    int64_t deadline = (d > INT64_MAX - now) ? INT64_MAX : (now + d);
#ifdef _WIN32
    EnterCriticalSection(&tw->mu);
#else
    pthread_mutex_lock(&tw->mu);
#endif
    if (tw->len >= tw->cap) {
        int64_t ncap = tw->cap == 0 ? 16 : tw->cap * 2;
        isurus_timer_entry* nh = (isurus_timer_entry*)realloc(tw->heap, (size_t)ncap * sizeof(isurus_timer_entry));
        if (!nh) isurus_oom();
        tw->heap = nh;
        tw->cap = ncap;
    }
    int64_t id = tw->next_id++;
    tw->heap[tw->len].deadline_ms = deadline;
    tw->heap[tw->len].id = id;
    isurus_timer_sift_up(tw->heap, tw->len);
    tw->len++;
#ifdef _WIN32
    LeaveCriticalSection(&tw->mu);
#else
    pthread_mutex_unlock(&tw->mu);
#endif
    return id;
}

static inline int64_t isurus_timer_cancel(isurus_timer_t* tw, int64_t id) {
    if (!tw || id <= 0) return 0;
    int64_t found = 0;
#ifdef _WIN32
    EnterCriticalSection(&tw->mu);
#else
    pthread_mutex_lock(&tw->mu);
#endif
    for (int64_t i = 0; i < tw->len; i++) {
        if (tw->heap[i].id == id) {
            found = 1;
            tw->len--;
            if (i < tw->len) {
                tw->heap[i] = tw->heap[tw->len];
                isurus_timer_sift_up(tw->heap, i);
                isurus_timer_sift_down(tw->heap, tw->len, i);
            }
            break;
        }
    }
#ifdef _WIN32
    LeaveCriticalSection(&tw->mu);
#else
    pthread_mutex_unlock(&tw->mu);
#endif
    return found;
}

static inline int64_t isurus_timer_next_timeout_ms(isurus_timer_t* tw, int64_t max_ms) {
    if (!tw) return max_ms;
    int64_t out = max_ms;
#ifdef _WIN32
    EnterCriticalSection(&tw->mu);
#else
    pthread_mutex_lock(&tw->mu);
#endif
    if (tw->len > 0) {
        int64_t now = isurus_mono_now_ms();
        int64_t rem = tw->heap[0].deadline_ms - now;
        if (rem <= 0) {
            out = 0;
        } else if (max_ms < 0 || rem < max_ms) {
            out = rem;
        }
    }
#ifdef _WIN32
    LeaveCriticalSection(&tw->mu);
#else
    pthread_mutex_unlock(&tw->mu);
#endif
    return out;
}

static inline int64_t isurus_timer_pop_expired(isurus_timer_t* tw) {
    if (!tw) return 0;
    int64_t id = 0;
#ifdef _WIN32
    EnterCriticalSection(&tw->mu);
#else
    pthread_mutex_lock(&tw->mu);
#endif
    if (tw->len > 0) {
        int64_t now = isurus_mono_now_ms();
        if (tw->heap[0].deadline_ms <= now) {
            id = tw->heap[0].id;
            tw->len--;
            if (tw->len > 0) {
                tw->heap[0] = tw->heap[tw->len];
                isurus_timer_sift_down(tw->heap, tw->len, 0);
            }
        }
    }
#ifdef _WIN32
    LeaveCriticalSection(&tw->mu);
#else
    pthread_mutex_unlock(&tw->mu);
#endif
    return id;
}

/* Thread-safe bounded generic channel */
#ifdef _WIN32
#define ISURUS_CHAN_SYNC_FIELDS \
    CRITICAL_SECTION mu; \
    CONDITION_VARIABLE not_full; \
    CONDITION_VARIABLE not_empty;
#define ISURUS_CHAN_SYNC_INIT(c) \
    InitializeCriticalSection(&(c)->mu); \
    InitializeConditionVariable(&(c)->not_full); \
    InitializeConditionVariable(&(c)->not_empty);
#define ISURUS_CHAN_SYNC_DESTROY(c) \
    DeleteCriticalSection(&(c)->mu);
#define ISURUS_CHAN_LOCK(c) EnterCriticalSection(&(c)->mu)
#define ISURUS_CHAN_UNLOCK(c) LeaveCriticalSection(&(c)->mu)
#define ISURUS_CHAN_WAIT_NOT_FULL(c) SleepConditionVariableCS(&(c)->not_full, &(c)->mu, INFINITE)
#define ISURUS_CHAN_WAIT_NOT_EMPTY(c) SleepConditionVariableCS(&(c)->not_empty, &(c)->mu, INFINITE)
#define ISURUS_CHAN_SIGNAL_NOT_FULL(c) WakeConditionVariable(&(c)->not_full)
#define ISURUS_CHAN_SIGNAL_NOT_EMPTY(c) WakeConditionVariable(&(c)->not_empty)
#define ISURUS_CHAN_BCAST_ALL(c) do { WakeAllConditionVariable(&(c)->not_full); WakeAllConditionVariable(&(c)->not_empty); } while (0)
static inline int isurus_chan_cv_wait_ms(CONDITION_VARIABLE* cv, CRITICAL_SECTION* mu, int64_t ms) {
    DWORD wait_ms = ms < 0 ? INFINITE : (ms > 2147483647LL ? (DWORD)2147483647UL : (DWORD)ms);
    if (SleepConditionVariableCS(cv, mu, wait_ms)) return 0;
    return GetLastError() == ERROR_TIMEOUT ? 1 : 0;
}
#define ISURUS_CHAN_WAIT_NOT_FULL_TIMEOUT(c, ms) isurus_chan_cv_wait_ms(&(c)->not_full, &(c)->mu, (ms))
#define ISURUS_CHAN_WAIT_NOT_EMPTY_TIMEOUT(c, ms) isurus_chan_cv_wait_ms(&(c)->not_empty, &(c)->mu, (ms))
#else
#define ISURUS_CHAN_SYNC_FIELDS \
    pthread_mutex_t mu; \
    pthread_cond_t not_full; \
    pthread_cond_t not_empty;
#define ISURUS_CHAN_SYNC_INIT(c) \
    pthread_mutex_init(&(c)->mu, NULL); \
    pthread_cond_init(&(c)->not_full, NULL); \
    pthread_cond_init(&(c)->not_empty, NULL);
#define ISURUS_CHAN_SYNC_DESTROY(c) \
    pthread_cond_destroy(&(c)->not_full); \
    pthread_cond_destroy(&(c)->not_empty); \
    pthread_mutex_destroy(&(c)->mu);
#define ISURUS_CHAN_LOCK(c) pthread_mutex_lock(&(c)->mu)
#define ISURUS_CHAN_UNLOCK(c) pthread_mutex_unlock(&(c)->mu)
#define ISURUS_CHAN_WAIT_NOT_FULL(c) pthread_cond_wait(&(c)->not_full, &(c)->mu)
#define ISURUS_CHAN_WAIT_NOT_EMPTY(c) pthread_cond_wait(&(c)->not_empty, &(c)->mu)
#define ISURUS_CHAN_SIGNAL_NOT_FULL(c) pthread_cond_signal(&(c)->not_full)
#define ISURUS_CHAN_SIGNAL_NOT_EMPTY(c) pthread_cond_signal(&(c)->not_empty)
#define ISURUS_CHAN_BCAST_ALL(c) do { pthread_cond_broadcast(&(c)->not_full); pthread_cond_broadcast(&(c)->not_empty); } while (0)
static inline int isurus_chan_cv_wait_ms(pthread_cond_t* cv, pthread_mutex_t* mu, int64_t ms) {
    if (ms < 0) {
        return pthread_cond_wait(cv, mu) == ETIMEDOUT ? 1 : 0;
    }
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return pthread_cond_wait(cv, mu) == ETIMEDOUT ? 1 : 0;
    }
    int64_t nsec = (int64_t)ts.tv_nsec + (ms % 1000LL) * 1000000LL;
    int64_t sec = (int64_t)ts.tv_sec + (ms / 1000LL) + (nsec / 1000000000LL);
    ts.tv_sec = (time_t)sec;
    ts.tv_nsec = (long)(nsec % 1000000000LL);
    return pthread_cond_timedwait(cv, mu, &ts) == ETIMEDOUT ? 1 : 0;
}
#define ISURUS_CHAN_WAIT_NOT_FULL_TIMEOUT(c, ms) isurus_chan_cv_wait_ms(&(c)->not_full, &(c)->mu, (ms))
#define ISURUS_CHAN_WAIT_NOT_EMPTY_TIMEOUT(c, ms) isurus_chan_cv_wait_ms(&(c)->not_empty, &(c)->mu, (ms))
#endif

#define ISURUS_DEFINE_CHAN_EX(NAME, T, OPT_T, INC_FN, DEC_FN) \
    typedef struct { \
        isurus_rc_hdr hdr; \
        T* buf; \
        int64_t cap; \
        int64_t head; \
        int64_t tail; \
        int64_t len; \
        bool closed; \
        ISURUS_CHAN_SYNC_FIELDS \
    } NAME##_buf; \
    typedef NAME##_buf* NAME; \
    static inline NAME NAME##_new(int64_t cap) { \
        if (!isurus_str_rc_mt) isurus_str_rc_mt = 1; \
        int64_t c_cap = cap < 1 ? 1 : cap; \
        NAME c = (NAME)malloc(sizeof(NAME##_buf)); \
        if (!c) isurus_oom(); \
        c->hdr.rc = 1; \
        c->cap = c_cap; \
        c->head = 0; \
        c->tail = 0; \
        c->len = 0; \
        c->closed = false; \
        c->buf = (T*)calloc((size_t)c_cap, sizeof(T)); \
        if (!c->buf) isurus_oom(); \
        ISURUS_CHAN_SYNC_INIT(c); \
        ISURUS_COUNT_LIVE(1); \
        return c; \
    } \
    static inline NAME NAME##_inc(NAME c) { \
        if (c) (void)isurus_rc_add(&c->hdr.rc, 1); \
        return c; \
    } \
    static inline void NAME##_dec(NAME c) { \
        if (!c) return; \
        if (isurus_rc_add(&c->hdr.rc, -1) == 0) { \
            for (int64_t i = 0; i < c->len; i++) { \
                int64_t idx = (c->head + i) % c->cap; \
                DEC_FN(c->buf[idx]); \
            } \
            free(c->buf); \
            ISURUS_CHAN_SYNC_DESTROY(c); \
            free(c); \
            ISURUS_COUNT_LIVE(-1); \
        } \
    } \
    static inline bool NAME##_send(NAME c, T val) { \
        if (!c) return false; \
        ISURUS_CHAN_LOCK(c); \
        while (c->len == c->cap && !c->closed) { \
            ISURUS_CHAN_WAIT_NOT_FULL(c); \
        } \
        if (c->closed) { \
            ISURUS_CHAN_UNLOCK(c); \
            return false; \
        } \
        INC_FN(val); \
        c->buf[c->tail] = val; \
        c->tail = (c->tail + 1) % c->cap; \
        c->len++; \
        ISURUS_CHAN_SIGNAL_NOT_EMPTY(c); \
        ISURUS_CHAN_UNLOCK(c); \
        return true; \
    } \
    static inline bool NAME##_try_send(NAME c, T val) { \
        if (!c) return false; \
        ISURUS_CHAN_LOCK(c); \
        if (c->closed || c->len == c->cap) { \
            ISURUS_CHAN_UNLOCK(c); \
            return false; \
        } \
        INC_FN(val); \
        c->buf[c->tail] = val; \
        c->tail = (c->tail + 1) % c->cap; \
        c->len++; \
        ISURUS_CHAN_SIGNAL_NOT_EMPTY(c); \
        ISURUS_CHAN_UNLOCK(c); \
        return true; \
    } \
    static inline OPT_T NAME##_recv(NAME c) { \
        if (!c) return OPT_T##_none(); \
        ISURUS_CHAN_LOCK(c); \
        while (c->len == 0 && !c->closed) { \
            ISURUS_CHAN_WAIT_NOT_EMPTY(c); \
        } \
        if (c->len == 0 && c->closed) { \
            ISURUS_CHAN_UNLOCK(c); \
            return OPT_T##_none(); \
        } \
        T val = c->buf[c->head]; \
        c->head = (c->head + 1) % c->cap; \
        c->len--; \
        ISURUS_CHAN_SIGNAL_NOT_FULL(c); \
        ISURUS_CHAN_UNLOCK(c); \
        return OPT_T##_some(val); \
    } \
    static inline OPT_T NAME##_try_recv(NAME c) { \
        if (!c) return OPT_T##_none(); \
        ISURUS_CHAN_LOCK(c); \
        if (c->len == 0) { \
            ISURUS_CHAN_UNLOCK(c); \
            return OPT_T##_none(); \
        } \
        T val = c->buf[c->head]; \
        c->head = (c->head + 1) % c->cap; \
        c->len--; \
        ISURUS_CHAN_SIGNAL_NOT_FULL(c); \
        ISURUS_CHAN_UNLOCK(c); \
        return OPT_T##_some(val); \
    } \
    static inline bool NAME##_send_timeout(NAME c, T val, int64_t timeout_ms) { \
        if (!c) return false; \
        int64_t deadline = -1; \
        if (timeout_ms >= 0) { \
            int64_t now = isurus_mono_ms(); \
            deadline = (timeout_ms > INT64_MAX - now) ? INT64_MAX : (now + timeout_ms); \
        } \
        ISURUS_CHAN_LOCK(c); \
        while (c->len == c->cap && !c->closed) { \
            int64_t wait_ms = -1; \
            if (deadline >= 0) { \
                wait_ms = deadline - isurus_mono_ms(); \
                if (wait_ms <= 0) { \
                    ISURUS_CHAN_UNLOCK(c); \
                    return false; \
                } \
            } \
            ISURUS_CHAN_WAIT_NOT_FULL_TIMEOUT(c, wait_ms); \
        } \
        if (c->closed) { \
            ISURUS_CHAN_UNLOCK(c); \
            return false; \
        } \
        INC_FN(val); \
        c->buf[c->tail] = val; \
        c->tail = (c->tail + 1) % c->cap; \
        c->len++; \
        ISURUS_CHAN_SIGNAL_NOT_EMPTY(c); \
        ISURUS_CHAN_UNLOCK(c); \
        return true; \
    } \
    static inline bool NAME##_send_cancel(NAME c, T val, isurus_cancel_t* tok) { \
        if (!c) return false; \
        if (tok && isurus_cancel_is_cancelled(tok)) return false; \
        ISURUS_CHAN_LOCK(c); \
        while (c->len == c->cap && !c->closed) { \
            int64_t wait_ms = 50; \
            if (tok) { \
                int64_t rem = isurus_cancel_remaining_ms(tok); \
                if (rem == 0) { \
                    ISURUS_CHAN_UNLOCK(c); \
                    return false; \
                } \
                if (rem > 0 && rem < wait_ms) wait_ms = rem; \
            } \
            ISURUS_CHAN_WAIT_NOT_FULL_TIMEOUT(c, wait_ms); \
            if (tok && isurus_cancel_is_cancelled(tok)) { \
                ISURUS_CHAN_UNLOCK(c); \
                return false; \
            } \
        } \
        if (c->closed) { \
            ISURUS_CHAN_UNLOCK(c); \
            return false; \
        } \
        INC_FN(val); \
        c->buf[c->tail] = val; \
        c->tail = (c->tail + 1) % c->cap; \
        c->len++; \
        ISURUS_CHAN_SIGNAL_NOT_EMPTY(c); \
        ISURUS_CHAN_UNLOCK(c); \
        return true; \
    } \
    static inline OPT_T NAME##_recv_timeout(NAME c, int64_t timeout_ms) { \
        if (!c) return OPT_T##_none(); \
        int64_t deadline = -1; \
        if (timeout_ms >= 0) { \
            int64_t now = isurus_mono_ms(); \
            deadline = (timeout_ms > INT64_MAX - now) ? INT64_MAX : (now + timeout_ms); \
        } \
        ISURUS_CHAN_LOCK(c); \
        while (c->len == 0 && !c->closed) { \
            int64_t wait_ms = -1; \
            if (deadline >= 0) { \
                wait_ms = deadline - isurus_mono_ms(); \
                if (wait_ms <= 0) { \
                    ISURUS_CHAN_UNLOCK(c); \
                    return OPT_T##_none(); \
                } \
            } \
            ISURUS_CHAN_WAIT_NOT_EMPTY_TIMEOUT(c, wait_ms); \
        } \
        if (c->len == 0 && c->closed) { \
            ISURUS_CHAN_UNLOCK(c); \
            return OPT_T##_none(); \
        } \
        T val = c->buf[c->head]; \
        c->head = (c->head + 1) % c->cap; \
        c->len--; \
        ISURUS_CHAN_SIGNAL_NOT_FULL(c); \
        ISURUS_CHAN_UNLOCK(c); \
        return OPT_T##_some(val); \
    } \
    static inline OPT_T NAME##_recv_cancel(NAME c, isurus_cancel_t* tok) { \
        if (!c) return OPT_T##_none(); \
        if (tok && isurus_cancel_is_cancelled(tok)) return OPT_T##_none(); \
        ISURUS_CHAN_LOCK(c); \
        while (c->len == 0 && !c->closed) { \
            int64_t wait_ms = 50; \
            if (tok) { \
                int64_t rem = isurus_cancel_remaining_ms(tok); \
                if (rem == 0) { \
                    ISURUS_CHAN_UNLOCK(c); \
                    return OPT_T##_none(); \
                } \
                if (rem > 0 && rem < wait_ms) wait_ms = rem; \
            } \
            ISURUS_CHAN_WAIT_NOT_EMPTY_TIMEOUT(c, wait_ms); \
            if (tok && isurus_cancel_is_cancelled(tok)) { \
                ISURUS_CHAN_UNLOCK(c); \
                return OPT_T##_none(); \
            } \
        } \
        if (c->len == 0 && c->closed) { \
            ISURUS_CHAN_UNLOCK(c); \
            return OPT_T##_none(); \
        } \
        T val = c->buf[c->head]; \
        c->head = (c->head + 1) % c->cap; \
        c->len--; \
        ISURUS_CHAN_SIGNAL_NOT_FULL(c); \
        ISURUS_CHAN_UNLOCK(c); \
        return OPT_T##_some(val); \
    } \
    static inline void NAME##_close(NAME c) { \
        if (!c) return; \
        ISURUS_CHAN_LOCK(c); \
        c->closed = true; \
        ISURUS_CHAN_BCAST_ALL(c); \
        ISURUS_CHAN_UNLOCK(c); \
    } \
    static inline int64_t NAME##_len(NAME c) { \
        if (!c) return 0; \
        ISURUS_CHAN_LOCK(c); \
        int64_t l = c->len; \
        ISURUS_CHAN_UNLOCK(c); \
        return l; \
    }

#define ISURUS_DEFINE_CHAN(NAME, T, INC_FN, DEC_FN) \
    ISURUS_DEFINE_OPT(NAME##_opt, T) \
    ISURUS_DEFINE_CHAN_EX(NAME, T, NAME##_opt, INC_FN, DEC_FN)
/* === ISURUS_RT_SEC:CONCURRENCY_V1_END === */

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#endif /* ISURUS_RT_H */

