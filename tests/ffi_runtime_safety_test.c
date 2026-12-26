#include "isurus_ffi_runtime.h"

#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            ++g_pass;                                                          \
        } else {                                                               \
            ++g_fail;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

/* -------------------------------------------------------------------------
 * Repr(C) ABI round-trip & callback structs
 * ------------------------------------------------------------------------- */
typedef struct TestVec2 {
    double x;
    double y;
} TestVec2;

typedef struct TestStats {
    int64_t count;
    int64_t sum;
    int64_t min_v;
    int64_t max_v;
    double mean;
} TestStats;

typedef int (*TestCmpFn)(int64_t a, int64_t b);
typedef int64_t (*TestTransformFn)(int64_t v);

static TestVec2 test_vec2_add(TestVec2 a, TestVec2 b) {
    TestVec2 out;
    out.x = a.x + b.x;
    out.y = a.y + b.y;
    return out;
}

static double test_vec2_dot(TestVec2 a, TestVec2 b) {
    return (a.x * b.x) + (a.y * b.y);
}

static int test_compute_stats(const int64_t *items, size_t n, TestStats *out) {
    size_t i;
    int64_t sum = 0;
    int64_t mn, mx;
    if (out == NULL || (items == NULL && n > 0u)) {
        return -1;
    }
    if (n == 0u) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    mn = items[0];
    mx = items[0];
    for (i = 0u; i < n; ++i) {
        sum += items[i];
        if (items[i] < mn) mn = items[i];
        if (items[i] > mx) mx = items[i];
    }
    out->count = (int64_t)n;
    out->sum = sum;
    out->min_v = mn;
    out->max_v = mx;
    out->mean = (double)sum / (double)n;
    return 0;
}

static int cmp_asc(int64_t a, int64_t b) {
    return (a > b) - (a < b);
}

static int cmp_desc(int64_t a, int64_t b) {
    return (a < b) - (a > b);
}

static int64_t triple_plus_one(int64_t v) {
    return v * 3 + 1;
}

static void apply_sort(int64_t *arr, size_t n, TestCmpFn cmp) {
    size_t i, j;
    for (i = 1u; i < n; ++i) {
        int64_t key = arr[i];
        j = i;
        while (j > 0u && cmp(arr[j - 1u], key) > 0) {
            arr[j] = arr[j - 1u];
            --j;
        }
        arr[j] = key;
    }
}

static void apply_transform(int64_t *arr, size_t n, TestTransformFn fn) {
    size_t i;
    for (i = 0u; i < n; ++i) {
        arr[i] = fn(arr[i]);
    }
}

/* -------------------------------------------------------------------------
 * 1. Interior NUL & cstr_from_buf tests
 * ------------------------------------------------------------------------- */
static void test_cstr_helpers(void) {
    char *out = (char *)0x1;
    char buf[64];
    size_t pos;
    int rc;

    CHECK(isurus_cstr_has_interior_nul(NULL, 0u) == 0, "null zero len");
    CHECK(isurus_cstr_has_interior_nul(NULL, 10u) == 0, "null nonzero len");
    CHECK(isurus_cstr_has_interior_nul("hello", 0u) == 0, "valid zero len");
    CHECK(isurus_cstr_has_interior_nul("hello", 5u) == 0, "valid no nul");
    CHECK(isurus_cstr_has_interior_nul("hello", 6u) == 1, "includes trailing nul");
    CHECK(isurus_cstr_has_interior_nul("\0abc", 4u) == 1, "leading nul");
    CHECK(isurus_cstr_has_interior_nul("ab\0cd", 5u) == 1, "middle nul");

    rc = isurus_cstr_from_buf("abc", 3u, NULL);
    CHECK(rc == ISURUS_FFI_ERR_NULL, "null out_cstr rejected");

    rc = isurus_cstr_from_buf(NULL, 5u, &out);
    CHECK(rc == ISURUS_FFI_ERR_NULL, "null data nonzero len rejected");
    CHECK(out == NULL, "out reset to NULL on error");

    rc = isurus_cstr_from_buf("abc", SIZE_MAX, &out);
    CHECK(rc == ISURUS_FFI_ERR_OVERFLOW, "SIZE_MAX overflow rejected");
    CHECK(out == NULL, "out NULL on overflow");

    rc = isurus_cstr_from_buf(NULL, 0u, &out);
    CHECK(rc == ISURUS_FFI_OK, "null data zero len allowed");
    CHECK(out != NULL && out[0] == '\0', "empty cstr allocated");
    isurus_cstr_free(out);

    rc = isurus_cstr_from_buf("isurus-ffi", 10u, &out);
    CHECK(rc == ISURUS_FFI_OK, "normal copy ok");
    CHECK(out != NULL && strcmp(out, "isurus-ffi") == 0, "normal copy matches");
    isurus_cstr_free(out);

    rc = isurus_cstr_from_buf("safe\0evil", 9u, &out);
    CHECK(rc == ISURUS_FFI_ERR_INTERIOR_NUL, "interior nul rejected");
    CHECK(out == NULL, "out NULL on interior nul");

    /* Sweep interior NUL across all 32 positions */
    for (pos = 0u; pos < 32u; ++pos) {
        memset(buf, 'A', 32u);
        buf[pos] = '\0';
        CHECK(isurus_cstr_has_interior_nul(buf, 32u) == 1, "sweep detects nul");
        rc = isurus_cstr_from_buf(buf, 32u, &out);
        CHECK(rc == ISURUS_FFI_ERR_INTERIOR_NUL && out == NULL, "sweep rejects nul");
    }

    isurus_cstr_free(NULL);
    CHECK(1, "isurus_cstr_free(NULL) safe");
}

/* -------------------------------------------------------------------------
 * 2. Bounded cstr_len tests
 * ------------------------------------------------------------------------- */
static void test_cstr_len_bounded(void) {
    char no_nul[16];
    size_t i;

    CHECK(isurus_cstr_len_bounded(NULL, 0u) == 0u, "null 0");
    CHECK(isurus_cstr_len_bounded(NULL, 100u) == 0u, "null 100");
    CHECK(isurus_cstr_len_bounded("hello", 0u) == 0u, "nonnull 0");
    CHECK(isurus_cstr_len_bounded("", 10u) == 0u, "empty str");
    CHECK(isurus_cstr_len_bounded("hello", 3u) == 3u, "capped at max_len");
    CHECK(isurus_cstr_len_bounded("hello", 5u) == 5u, "exact max_len");
    CHECK(isurus_cstr_len_bounded("hello", 100u) == 5u, "shorter than max_len");

    memset(no_nul, 'Z', sizeof(no_nul));
    for (i = 0u; i <= sizeof(no_nul); ++i) {
        CHECK(isurus_cstr_len_bounded(no_nul, i) == i, "unterminated bounded");
    }
}

/* -------------------------------------------------------------------------
 * 3. errno helpers tests
 * ------------------------------------------------------------------------- */
static void test_errno_helpers(void) {
    isurus_ffi_errno_clear();
    CHECK(isurus_ffi_errno_get() == 0, "errno cleared to 0");
    errno = EINVAL;
    CHECK(isurus_ffi_errno_get() == EINVAL, "errno reflects EINVAL");
    errno = ERANGE;
    CHECK(isurus_ffi_errno_get() == ERANGE, "errno reflects ERANGE");
    isurus_ffi_errno_clear();
    CHECK(isurus_ffi_errno_get() == 0, "errno re-cleared");
}

/* -------------------------------------------------------------------------
 * 4. Aligned buffer & volatile zeroization tests
 * ------------------------------------------------------------------------- */
static void test_aligned_buffers(void) {
    static const size_t aligns[] = { 0u, 1u, 2u, 4u, 8u, 16u, 32u, 64u, 128u };
    size_t i, k;
    void *p;

    CHECK(isurus_ffi_buf_alloc(64u, 3u) == NULL, "reject align=3");
    CHECK(isurus_ffi_buf_alloc(64u, 6u) == NULL, "reject align=6");
    CHECK(isurus_ffi_buf_alloc(64u, 12u) == NULL, "reject align=12");
    CHECK(isurus_ffi_buf_alloc(SIZE_MAX, 16u) == NULL, "reject SIZE_MAX");
    CHECK(isurus_ffi_buf_alloc(SIZE_MAX - 8u, 64u) == NULL, "reject near SIZE_MAX");
    CHECK(isurus_ffi_buf_size(NULL) == 0u, "size(NULL) == 0");

    isurus_ffi_buf_free(NULL);
    isurus_ffi_buf_zero_free(NULL);
    isurus_ffi_zero_bytes(NULL, 16u);
    CHECK(1, "NULL buf free/zero safe");

    for (i = 0u; i < sizeof(aligns) / sizeof(aligns[0]); ++i) {
        size_t a = aligns[i];
        size_t eff = (a < sizeof(void *)) ? sizeof(void *) : a;
        size_t sz = 128u + i * 7u;
        unsigned char *bytes;
        p = isurus_ffi_buf_alloc(sz, a);
        CHECK(p != NULL, "aligned alloc succeeds");
        CHECK(((uintptr_t)p % (uintptr_t)eff) == 0u, "pointer alignment satisfied");
        CHECK(isurus_ffi_buf_size(p) == sz, "recorded size matches");
        bytes = (unsigned char *)p;
        for (k = 0u; k < sz; ++k) {
            CHECK(bytes[k] == 0u, "buffer zero-initialized");
        }
        memset(bytes, 0xA5, sz);
        isurus_ffi_buf_zero_free(p);
    }

    p = isurus_ffi_buf_alloc(0u, 16u);
    CHECK(p != NULL, "zero-size alloc safe");
    CHECK(isurus_ffi_buf_size(p) == 0u, "zero-size recorded");
    isurus_ffi_buf_free(p);
}

/* -------------------------------------------------------------------------
 * 5. repr(C) struct ABI & callback tests
 * ------------------------------------------------------------------------- */
static void test_abi_and_callbacks(void) {
    TestVec2 a = { 3.0, 4.0 };
    TestVec2 b = { 1.0, 2.0 };
    TestVec2 s = test_vec2_add(a, b);
    int64_t xs[6] = { 19, -4, 42, 0, 7, 13 };
    TestStats st;

    CHECK(s.x == 4.0 && s.y == 6.0, "vec2 add");
    CHECK(test_vec2_dot(a, b) == 11.0, "vec2 dot");
    CHECK(test_compute_stats(xs, 6u, &st) == 0, "compute_stats ok");
    CHECK(st.count == 6 && st.sum == 77 && st.min_v == -4 && st.max_v == 42, "stats values");
    CHECK(test_compute_stats(NULL, 3u, &st) == -1, "stats null items");
    CHECK(test_compute_stats(xs, 6u, NULL) == -1, "stats null out");

    apply_sort(xs, 6u, cmp_asc);
    CHECK(xs[0] == -4 && xs[1] == 0 && xs[2] == 7 && xs[3] == 13 && xs[4] == 19 && xs[5] == 42, "callback sort asc");

    apply_transform(xs, 6u, triple_plus_one);
    CHECK(xs[0] == -11 && xs[1] == 1 && xs[5] == 127, "callback transform");

    apply_sort(xs, 6u, cmp_desc);
    CHECK(xs[0] == 127 && xs[5] == -11, "callback sort desc");
}

/* -------------------------------------------------------------------------
 * 6. Dynamic loader safety & real libz / libsqlite3 / libsodium tests
 * ------------------------------------------------------------------------- */
static void test_dlopen_real_libs(void) {
    void *h;
    void *sym;

    /* NULL & invalid inputs */
    CHECK(isurus_ffi_dlopen(NULL) == NULL, "dlopen(NULL) returns NULL");
    CHECK(isurus_ffi_dlopen("") == NULL, "dlopen(\"\") returns NULL");
    CHECK(isurus_ffi_dlsym(NULL, "foo") == NULL, "dlsym(NULL, ...) returns NULL");
    CHECK(isurus_ffi_dlclose(NULL) == ISURUS_FFI_ERR_NULL, "dlclose(NULL) returns ERR_NULL");
    CHECK(isurus_ffi_dlopen("libdoes_not_exist_isurus_999.so") == NULL, "dlopen missing lib");

    /* libz.so.1 */
    h = isurus_ffi_dlopen("libz.so.1");
    CHECK(h != NULL, "dlopen libz.so.1");
    if (h != NULL) {
        const char *(*fn_zlib_version)(void) = NULL;
        unsigned long (*fn_crc32)(unsigned long, const unsigned char *, unsigned int) = NULL;

        CHECK(isurus_ffi_dlsym(h, NULL) == NULL, "dlsym NULL symbol");
        CHECK(isurus_ffi_dlsym(h, "") == NULL, "dlsym empty symbol");

        sym = isurus_ffi_dlsym(h, "zlibVersion");
        CHECK(sym != NULL, "dlsym zlibVersion");
        memcpy(&fn_zlib_version, &sym, sizeof(fn_zlib_version));
        if (fn_zlib_version != NULL) {
            const char *ver = fn_zlib_version();
            CHECK(ver != NULL && isurus_cstr_len_bounded(ver, 64u) > 0u, "zlibVersion non-empty");
        }

        sym = isurus_ffi_dlsym(h, "crc32");
        CHECK(sym != NULL, "dlsym crc32");
        memcpy(&fn_crc32, &sym, sizeof(fn_crc32));
        if (fn_crc32 != NULL) {
            const unsigned char data[] = "123456789";
            unsigned long c = fn_crc32(0UL, NULL, 0u);
            c = fn_crc32(c, data, 9u);
            CHECK(c == 0xCBF43926UL, "libz crc32 IEEE test vector");
        }

        CHECK(isurus_ffi_dlclose(h) == ISURUS_FFI_OK, "dlclose libz.so.1");
    }

    /* libsqlite3.so.0 */
    h = isurus_ffi_dlopen("libsqlite3.so.0");
    CHECK(h != NULL, "dlopen libsqlite3.so.0");
    if (h != NULL) {
        const char *(*fn_ver)(void) = NULL;
        int (*fn_open)(const char *, void **) = NULL;
        int (*fn_exec)(void *, const char *, void *, void *, char **) = NULL;
        int (*fn_close)(void *) = NULL;
        void *db = NULL;

        sym = isurus_ffi_dlsym(h, "sqlite3_libversion");
        CHECK(sym != NULL, "dlsym sqlite3_libversion");
        memcpy(&fn_ver, &sym, sizeof(fn_ver));
        if (fn_ver != NULL) {
            const char *ver = fn_ver();
            CHECK(ver != NULL && isurus_cstr_len_bounded(ver, 64u) > 0u, "sqlite3_libversion non-empty");
        }

        sym = isurus_ffi_dlsym(h, "sqlite3_open");
        CHECK(sym != NULL, "dlsym sqlite3_open");
        memcpy(&fn_open, &sym, sizeof(fn_open));

        sym = isurus_ffi_dlsym(h, "sqlite3_exec");
        CHECK(sym != NULL, "dlsym sqlite3_exec");
        memcpy(&fn_exec, &sym, sizeof(fn_exec));

        sym = isurus_ffi_dlsym(h, "sqlite3_close");
        CHECK(sym != NULL, "dlsym sqlite3_close");
        memcpy(&fn_close, &sym, sizeof(fn_close));

        if (fn_open != NULL && fn_exec != NULL && fn_close != NULL) {
            CHECK(fn_open(":memory:", &db) == 0 && db != NULL, "sqlite3_open :memory:");
            CHECK(fn_exec(db, "CREATE TABLE t(x INT); INSERT INTO t VALUES(42);", NULL, NULL, NULL) == 0, "sqlite3_exec");
            CHECK(fn_close(db) == 0, "sqlite3_close");
        }

        CHECK(isurus_ffi_dlclose(h) == ISURUS_FFI_OK, "dlclose libsqlite3.so.0");
    }

    /* libsodium.so.23 */
    h = isurus_ffi_dlopen("libsodium.so.23");
    CHECK(h != NULL, "dlopen libsodium.so.23");
    if (h != NULL) {
        int (*fn_init)(void) = NULL;
        const char *(*fn_ver)(void) = NULL;
        void (*fn_rand)(void *, size_t) = NULL;

        sym = isurus_ffi_dlsym(h, "sodium_init");
        CHECK(sym != NULL, "dlsym sodium_init");
        memcpy(&fn_init, &sym, sizeof(fn_init));
        if (fn_init != NULL) {
            CHECK(fn_init() >= 0, "sodium_init >= 0");
        }

        sym = isurus_ffi_dlsym(h, "sodium_version_string");
        CHECK(sym != NULL, "dlsym sodium_version_string");
        memcpy(&fn_ver, &sym, sizeof(fn_ver));
        if (fn_ver != NULL) {
            const char *ver = fn_ver();
            CHECK(ver != NULL && isurus_cstr_len_bounded(ver, 64u) > 0u, "sodium_version_string non-empty");
        }

        sym = isurus_ffi_dlsym(h, "randombytes_buf");
        CHECK(sym != NULL, "dlsym randombytes_buf");
        memcpy(&fn_rand, &sym, sizeof(fn_rand));
        if (fn_rand != NULL) {
            unsigned char *key = (unsigned char *)isurus_ffi_buf_alloc(32u, 32u);
            unsigned char nonzero = 0u;
            size_t i;
            CHECK(key != NULL, "aligned key buf alloc");
            if (key != NULL) {
                fn_rand(key, 32u);
                for (i = 0u; i < 32u; ++i) {
                    nonzero |= key[i];
                }
                CHECK(nonzero != 0u, "randombytes_buf produced entropy");
                isurus_ffi_buf_zero_free(key);
            }
        }

        CHECK(isurus_ffi_dlclose(h) == ISURUS_FFI_OK, "dlclose libsodium.so.23");
    }
}

int main(void) {
    test_cstr_helpers();
    test_cstr_len_bounded();
    test_errno_helpers();
    test_aligned_buffers();
    test_abi_and_callbacks();
    test_dlopen_real_libs();

    printf("FFI_RUNTIME_SAFETY: passed=%d failed=%d total=%d\n",
           g_pass, g_fail, g_pass + g_fail);
    return (g_fail == 0) ? 0 : 1;
}
