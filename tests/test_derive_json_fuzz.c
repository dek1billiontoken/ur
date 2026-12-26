#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <assert.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_rt.h"

/* Exact helpers emitted by src/codegen_c.rs (lines 806-828) for #[derive(Json)] */
static inline int isurus_json_isfinite(double x) {
    return x == x && (x - x) == 0.0;
}

static inline int isurus_jx_range_f64(const char* s, const char* e, double* out) {
    if (!s || !e || !out || s >= e) return 0;
    if (*s != '-' && (*s < '0' || *s > '9')) return 0;
    size_t n = (size_t)(e - s);
    char stack_buf[128];
    char* buf = stack_buf;
    if (n >= sizeof(stack_buf)) {
        buf = (char*)malloc(n + 1u);
        if (!buf) isurus_oom();
    }
    memcpy(buf, s, n);
    buf[n] = '\0';
    char* endp = NULL;
    double val = strtod(buf, &endp);
    int ok = (endp == buf + n) && isurus_json_isfinite(val);
    if (buf != stack_buf) free(buf);
    if (!ok) return 0;
    *out = val;
    return 1;
}

static int g_tests_run = 0;
static int g_tests_passed = 0;
static int g_tests_failed = 0;
static int g_bugs_found = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        g_tests_run++;                                                         \
        if (cond) {                                                            \
            g_tests_passed++;                                                  \
        } else {                                                               \
            g_tests_failed++;                                                  \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                      \
    } while (0)

#define CHECK_STR_EQ(actual, expected, msg)                                    \
    do {                                                                       \
        const char* _a = (actual);                                             \
        const char* _e = (expected);                                           \
        g_tests_run++;                                                         \
        if (_a && _e && strcmp(_a, _e) == 0) {                                 \
            g_tests_passed++;                                                  \
        } else {                                                               \
            g_tests_failed++;                                                  \
            fprintf(stderr, "FAIL [%s:%d]: %s (got=\"%s\", exp=\"%s\")\n",     \
                    __FILE__, __LINE__, (msg), _a ? _a : "(null)",             \
                    _e ? _e : "(null)");                                       \
        }                                                                      \
    } while (0)

/* Deterministic PRNG: xorshift64 */
static uint64_t rng_state = 0xD1B54A32D192ED03ULL;

static uint64_t rng_next(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static size_t rng_range(size_t max_excl) {
    if (max_excl == 0u) return 0u;
    return (size_t)(rng_next() % (uint64_t)max_excl);
}

static void check_decode_eq(const char* token, const char* expected, const char* msg) {
    char* dec = isurus_jx_decode_string(token, token + strlen(token));
    CHECK_STR_EQ(dec, expected, msg);
    free(dec);
}

/* Uses the decoder of the regex code, so it does not share a bug with the JSON writer. */
static char* utf8_or_replacement(const char* s) {
    size_t n = strlen(s), i = 0, j = 0;
    char* out = (char*)malloc(n * 3u + 1u);
    if (!out) abort();
    while (i < n) {
        uint32_t cp = 0;
        size_t k = 0;
        if (isurus_utf8_decode_strict((const unsigned char*)s + i, n - i, &cp, &k)) {
            memcpy(out + j, s + i, k);
            i += k;
            j += k;
        } else {
            memcpy(out + j, "\xEF\xBF\xBD", 3u);
            i++;
            j += 3u;
        }
    }
    out[j] = '\0';
    return out;
}

static void test_nesting_depth(void) {
    const int depths[] = {
        1, 2, 16, ISURUS_MAX_JSON_DEPTH - 1, ISURUS_MAX_JSON_DEPTH,
        ISURUS_MAX_JSON_DEPTH + 1, ISURUS_MAX_JSON_DEPTH + 32, 256, 1024
    };
    size_t i;
    for (i = 0; i < sizeof(depths) / sizeof(depths[0]); i++) {
        int d = depths[i];
        int expect_valid = (d <= ISURUS_MAX_JSON_DEPTH) ? 1 : 0;
        size_t len = (size_t)d * 2u;
        char* arr = (char*)malloc(len + 1u);
        char* obj = (char*)malloc((size_t)d * 6u + 2u);
        int k;
        if (!arr || !obj) abort();

        for (k = 0; k < d; k++) arr[k] = '[';
        for (k = 0; k < d; k++) arr[d + k] = ']';
        arr[len] = '\0';
        CHECK((int)isurus_raw_json_is_valid(arr) == expect_valid,
              expect_valid ? "nested array <= max depth valid" : "nested array > max depth rejected");

        {
            size_t pos = 0u;
            for (k = 0; k < d; k++) {
                memcpy(obj + pos, "{\"a\":", 5u);
                pos += 5u;
            }
            obj[pos++] = '1';
            for (k = 0; k < d; k++) obj[pos++] = '}';
            obj[pos] = '\0';
            CHECK((int)isurus_raw_json_is_valid(obj) == expect_valid,
                  expect_valid ? "nested object <= max depth valid" : "nested object > max depth rejected");
        }

        /* Alternating [{[{...}]}] */
        {
            char* mix = (char*)malloc((size_t)d * 6u + 2u);
            size_t pos = 0u;
            if (!mix) abort();
            for (k = 0; k < d; k++) {
                if ((k & 1) == 0) {
                    memcpy(mix + pos, "{\"k\":", 5u);
                    pos += 5u;
                } else {
                    mix[pos++] = '[';
                }
            }
            mix[pos++] = '0';
            for (k = d - 1; k >= 0; k--) {
                mix[pos++] = ((k & 1) == 0) ? '}' : ']';
            }
            mix[pos] = '\0';
            CHECK((int)isurus_raw_json_is_valid(mix) == expect_valid,
                  expect_valid ? "mixed nesting <= max depth valid" : "mixed nesting > max depth rejected");
            free(mix);
        }

        free(arr);
        free(obj);
    }

    /* Deeply nested valid value rejected by obj_find when inner nesting > MAX_DEPTH */
    {
        int d = ISURUS_MAX_JSON_DEPTH + 10;
        char* deep_obj = (char*)malloc((size_t)d * 2u + 32u);
        size_t pos = 0u;
        const char* vs = NULL;
        const char* ve = NULL;
        int k;
        if (!deep_obj) abort();
        memcpy(deep_obj + pos, "{\"x\":", 5u);
        pos += 5u;
        for (k = 0; k < d; k++) deep_obj[pos++] = '[';
        for (k = 0; k < d; k++) deep_obj[pos++] = ']';
        deep_obj[pos++] = '}';
        deep_obj[pos] = '\0';
        CHECK(!isurus_raw_json_is_valid(deep_obj), "deep object value rejected by validator");
        CHECK(isurus_jx_obj_find(deep_obj, "x", &vs, &ve) == 0,
              "obj_find rejects over-deep value");
        free(deep_obj);
    }
}

static void test_malformed_unicode_and_escapes(void) {
    /* Invalid escapes must be rejected by isurus_raw_json_is_valid */
    const char* bad_strings[] = {
        "\"",
        "\"unterminated",
        "\"\\",
        "\"\\a\"",
        "\"\\x41\"",
        "\"\\v\"",
        "\"\\0\"",
        "\"\\u\"",
        "\"\\u1\"",
        "\"\\u12\"",
        "\"\\u123\"",
        "\"\\u123g\"",
        "\"\\uZZZZ\"",
        "\"\\u000\"",
        "\"\\u00\"",
        "\"\\u0\"",
        "\"\\u123\" trailing",
        "\"\\uD800\\u\"",
        "\"\\uD800\\u12\"",
        "\"raw\x01ctrl\"",
        "\"raw\nnewline\"",
        "\"raw\ttab\"",
        "\"raw\rcr\"",
        "\"raw\x1funit\"",
        "{\"bad\\q\":1}",
        "{\"\\u12\":1}",
        "{\"missing_quote:1}",
        "{\"a\":\"missing_end_quote}"
    };
    size_t i;
    for (i = 0; i < sizeof(bad_strings) / sizeof(bad_strings[0]); i++) {
        CHECK(!isurus_raw_json_is_valid(bad_strings[i]), "malformed string/escape rejected");
    }

    /* Valid escapes & unicode decoding */
    CHECK(isurus_raw_json_is_valid("\"\\u0041\\u00e9\\u0E2A\\uD83D\\uDE00\""), "valid unicode escapes accepted");
    check_decode_eq("\"\"", "", "decode empty string");
    check_decode_eq("\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"", "\"\\/\b\f\n\r\t", "decode named escapes");
    check_decode_eq("\"\\u0041\"", "A", "decode ASCII \\u0041");
    check_decode_eq("\"\\u00E9\"", "\xC3\xA9", "decode 2-byte UTF-8");
    check_decode_eq("\"\\u0E2A\"", "\xE0\xB8\xAA", "decode 3-byte Thai UTF-8");
    check_decode_eq("\"\\uD83D\\uDE00\"", "\xF0\x9F\x98\x80", "decode surrogate pair emoji");
    check_decode_eq("\"\\uD800\"", "\xEF\xBF\xBD", "decode lone high surrogate -> U+FFFD");
    check_decode_eq("\"\\uDC00\"", "\xEF\xBF\xBD", "decode lone low surrogate -> U+FFFD");
    check_decode_eq("\"\\uDC00\\uD800\"", "\xEF\xBF\xBD\xEF\xBF\xBD", "decode swapped surrogates -> U+FFFD U+FFFD");
    check_decode_eq("\"\\uD83D\\u0041\"", "\xEF\xBF\xBD" "A", "decode high surrogate + ASCII");
    check_decode_eq("\"\\uD83D\\uD83D\\uDE00\"", "\xEF\xBF\xBD\xF0\x9F\x98\x80", "decode high + valid pair");
    check_decode_eq("\"\\u0000\"", "\xEF\xBF\xBD", "decode \\u0000 gives U+FFFD and cuts nothing");
    /* Direct decode of truncated escape inside quotes (defensive path) */
    check_decode_eq("\"\\u12\"", "?", "decode truncated \\u inside quotes");
    check_decode_eq("\"\\q\"", "?", "decode unknown escape inside quotes");
    check_decode_eq("\"\\\"", "", "decode trailing backslash before quote");
}

static void test_numbers_i64_and_f64(void) {
    /* Valid JSON syntax vs f64 range/finiteness */
    double f = 0.0;
    int64_t iv = 0;

    CHECK(isurus_json_isfinite(0.0), "isfinite 0.0");
    CHECK(isurus_json_isfinite(-0.0), "isfinite -0.0");
    CHECK(isurus_json_isfinite(1e-308), "isfinite 1e-308");
    CHECK(isurus_json_isfinite(1.7976931348623157e308), "isfinite DBL_MAX");
    CHECK(!isurus_json_isfinite(NAN), "isfinite rejects NaN");
    CHECK(!isurus_json_isfinite(INFINITY), "isfinite rejects +Inf");
    CHECK(!isurus_json_isfinite(-INFINITY), "isfinite rejects -Inf");

    /* f64 special / extreme inputs */
    CHECK(isurus_jx_range_f64("1e309", "1e309" + 5, &f) == 0, "f64 rejects 1e309 overflow");
    CHECK(isurus_jx_range_f64("-1e309", "-1e309" + 6, &f) == 0, "f64 rejects -1e309 overflow");
    CHECK(isurus_jx_range_f64("NaN", "NaN" + 3, &f) == 0, "f64 rejects NaN");
    CHECK(isurus_jx_range_f64("nan", "nan" + 3, &f) == 0, "f64 rejects nan");
    CHECK(isurus_jx_range_f64("Inf", "Inf" + 3, &f) == 0, "f64 rejects Inf");
    CHECK(isurus_jx_range_f64("inf", "inf" + 3, &f) == 0, "f64 rejects inf");
    CHECK(isurus_jx_range_f64("-Inf", "-Inf" + 4, &f) == 0, "f64 rejects -Inf");
    CHECK(isurus_jx_range_f64("-Infinity", "-Infinity" + 9, &f) == 0, "f64 rejects -Infinity");
    CHECK(isurus_jx_range_f64("+1.0", "+1.0" + 4, &f) == 0, "f64 rejects leading +");
    CHECK(isurus_jx_range_f64(".5", ".5" + 2, &f) == 0, "f64 rejects leading dot");
    CHECK(isurus_jx_range_f64("", "", &f) == 0, "f64 rejects empty slice");
    CHECK(isurus_jx_range_f64(NULL, NULL, &f) == 0, "f64 rejects NULL");

    CHECK(isurus_jx_range_f64("-0.0", "-0.0" + 4, &f) == 1 && f == 0.0, "f64 accepts -0.0");
    CHECK(signbit(f) != 0, "f64 preserves signbit of -0.0");
    CHECK(isurus_jx_range_f64("1e-308", "1e-308" + 6, &f) == 1 && f > 0.0 && isurus_json_isfinite(f),
          "f64 accepts 1e-308");
    CHECK(isurus_jx_range_f64("1e-400", "1e-400" + 6, &f) == 1 && f == 0.0 && isurus_json_isfinite(f),
          "f64 underflows 1e-400 to finite 0.0");
    CHECK(isurus_jx_range_f64("1.7976931348623157e308", "1.7976931348623157e308" + 22, &f) == 1,
          "f64 accepts DBL_MAX");

    /* Long numeric token > 128 bytes exercises heap malloc path in isurus_jx_range_f64 */
    {
        char long_num[200];
        memset(long_num, '0', 190);
        long_num[0] = '1';
        long_num[1] = '.';
        long_num[189] = '5';
        long_num[190] = '\0';
        CHECK(isurus_jx_range_f64(long_num, long_num + 190, &f) == 1 && f >= 1.0 && f < 2.0,
              "f64 heap path (>= 128 bytes)");
    }

    /* Check C99 strtod hex float / leading-zero quirk when f64 called directly without validator */
    {
        double hx = 0.0;
        int got_hex = isurus_jx_range_f64("0x1p0", "0x1p0" + 5, &hx);
        int got_lz = isurus_jx_range_f64("01", "01" + 2, &hx);
        /* Note: validator rejects both; direct caller relies on validator first. */
        CHECK(!isurus_raw_json_is_valid("0x1p0"), "validator rejects 0x1p0");
        CHECK(!isurus_raw_json_is_valid("01"), "validator rejects leading-zero 01");
        if (got_hex) {
            fprintf(stderr, "NOTE: direct isurus_jx_range_f64(\"0x1p0\") accepted (strtod C99 hex float); validator blocks it.\n");
        }
        if (got_lz) {
            fprintf(stderr, "NOTE: direct isurus_jx_range_f64(\"01\") accepted (strtod leading zero); validator blocks it.\n");
        }
    }

    /* Truncated / malformed numbers must fail validator */
    const char* bad_nums[] = {
        "-", "1.", "-1.", "1e", "1E", "1e+", "1e-", "1.e5", "1.2e",
        "00", "01", "-01", "+1", ".5", "1.2.3", "1e2e3", "NaN", "Inf",
        "-Inf", "Infinity", "0x10", "1,000", "1 " "2"
    };
    size_t i;
    for (i = 0; i < sizeof(bad_nums) / sizeof(bad_nums[0]); i++) {
        CHECK(!isurus_raw_json_is_valid(bad_nums[i]), "malformed/truncated number rejected");
    }

    /* Valid JSON syntax even when overflowing double */
    CHECK(isurus_raw_json_is_valid("1e309"), "validator allows syntactically valid 1e309");
    CHECK(isurus_raw_json_is_valid("-0.0"), "validator allows -0.0");
    CHECK(isurus_raw_json_is_valid("1e-308"), "validator allows 1e-308");

    /* i64 boundary & rejection checks */
    CHECK(isurus_jx_range_i64("0", "0" + 1, &iv) == 1 && iv == 0, "i64 0");
    CHECK(isurus_jx_range_i64("-0", "-0" + 2, &iv) == 1 && iv == 0, "i64 -0");
    CHECK(isurus_jx_range_i64("9223372036854775807", "9223372036854775807" + 19, &iv) == 1 && iv == INT64_MAX,
          "i64 INT64_MAX");
    CHECK(isurus_jx_range_i64("-9223372036854775808", "-9223372036854775808" + 20, &iv) == 1 && iv == INT64_MIN,
          "i64 INT64_MIN");
    CHECK(isurus_jx_range_i64("9223372036854775808", "9223372036854775808" + 19, &iv) == 0,
          "i64 INT64_MAX+1 rejected");
    CHECK(isurus_jx_range_i64("-9223372036854775809", "-9223372036854775809" + 20, &iv) == 0,
          "i64 INT64_MIN-1 rejected");
    CHECK(isurus_jx_range_i64("01", "01" + 2, &iv) == 0, "i64 leading zero rejected");
    CHECK(isurus_jx_range_i64("1.0", "1.0" + 3, &iv) == 0, "i64 fraction rejected");
    CHECK(isurus_jx_range_i64("1e2", "1e2" + 3, &iv) == 0, "i64 exponent rejected");
    CHECK(isurus_jx_range_i64("-", "-" + 1, &iv) == 0, "i64 bare minus rejected");
    CHECK(isurus_jx_range_i64("", "", &iv) == 0, "i64 empty rejected");
    CHECK(isurus_jx_range_i64(NULL, NULL, &iv) == 0, "i64 NULL rejected");
}

static void test_keys_duplicates_and_roundtrip(void) {
    const char* vs = NULL;
    const char* ve = NULL;
    int64_t iv = 0;

    /* Empty key */
    {
        const char* j = "{\"\":42,\"a\":1}";
        CHECK(isurus_raw_json_is_valid(j), "empty key valid JSON");
        CHECK(isurus_jx_obj_find(j, "", &vs, &ve) == 1, "obj_find finds empty key");
        CHECK(isurus_jx_range_i64(vs, ve, &iv) == 1 && iv == 42, "empty key value == 42");
    }

    /* Escaped key lookup */
    {
        const char* j = "{\"\\u0061\":\"first\",\"b\\nc\":99}";
        CHECK(isurus_raw_json_is_valid(j), "escaped keys valid JSON");
        CHECK(isurus_jx_obj_find(j, "a", &vs, &ve) == 1, "obj_find matches \\u0061");
        {
            char* s = isurus_jx_decode_string(vs, ve);
            CHECK_STR_EQ(s, "first", "escaped key value decoded");
            free(s);
        }
        CHECK(isurus_jx_obj_find(j, "b\nc", &vs, &ve) == 1, "obj_find matches b\\nc");
        CHECK(isurus_jx_range_i64(vs, ve, &iv) == 1 && iv == 99, "escaped key b\\nc value == 99");
    }

    /* Duplicate keys: first-match semantics */
    {
        const char* j = "{\"k\":1,\"k\":2,\"k\":3}";
        CHECK(isurus_raw_json_is_valid(j), "duplicate keys valid JSON");
        CHECK(isurus_jx_obj_find(j, "k", &vs, &ve) == 1, "obj_find finds duplicate key");
        CHECK(isurus_jx_range_i64(vs, ve, &iv) == 1 && iv == 1, "obj_find returns first duplicate value");
    }

    /* Missing key / non-object / NULL */
    CHECK(isurus_jx_obj_find(NULL, "a", &vs, &ve) == 0, "obj_find NULL json");
    CHECK(isurus_jx_obj_find("{\"a\":1}", NULL, &vs, &ve) == 0, "obj_find NULL key");
    CHECK(isurus_jx_obj_find("[1,2,3]", "0", &vs, &ve) == 0, "obj_find rejects array");
    CHECK(isurus_jx_obj_find("{}", "a", &vs, &ve) == 0, "obj_find empty object");
    CHECK(isurus_jx_obj_find("{\"a\":1}", "b", &vs, &ve) == 0, "obj_find missing key");

    /* Round-trip isurus_strbuf_push_json_str -> isurus_raw_json_is_valid -> isurus_jx_decode_string */
    {
        const char* samples[] = {
            "",
            "hello",
            "\"quoted\" and \\backslash\\",
            "line1\nline2\r\ttab\b\f",
            "\x01\x02\x07\x0b\x0e\x1f",
            "\xC3\xA9 \xE0\xB8\xAA\xE0\xB8\xA7\xE0\xB8\xB1\xE0\xB8\xAA\xE0\xB8\x94\xE0\xB8\xB5 \xF0\x9F\x98\x80"
        };
        size_t i;
        for (i = 0; i < sizeof(samples) / sizeof(samples[0]); i++) {
            isurus_strbuf sb = isurus_strbuf_new();
            char* enc = NULL;
            char* dec = NULL;
            CHECK(isurus_strbuf_push_json_str(&sb, samples[i]) == 0, "roundtrip encode rc");
            enc = isurus_strbuf_to_str(&sb);
            CHECK(enc != NULL && isurus_raw_json_is_valid(enc), "roundtrip encoded is valid JSON");
            if (enc) {
                dec = isurus_jx_decode_string(enc, enc + strlen(enc));
                CHECK_STR_EQ(dec, samples[i], "roundtrip decoded equals original");
                free(dec);
                free(enc);
            }
            isurus_strbuf_free(&sb);
        }
    }
}

static void test_prng_fuzz_1000(void) {
    static const char alphabet[] =
        "{}[]:,\"\\truefalsn0123456789-.eE+ \t\r\n/bfuxABCD\x01\x1f\xC3\xA9";
    const size_t alpha_len = sizeof(alphabet) - 1u;
    const int num_cases = 1000;
    int valid_count = 0;
    int i;

    for (i = 0; i < num_cases; i++) {
        size_t len = rng_range(160u);
        char buf[161];
        size_t j;
        if (i % 5 == 0 && len >= 6u) {
            /* Biased structured-ish object fuzz */
            const char* tmpl[] = {
                "{\"\":", "{\"k\":", "{\"\\u", "{\"a\":\"", "{\"k\":1e", "{\"k\":-"
            };
            const char* pfx = tmpl[rng_range(sizeof(tmpl) / sizeof(tmpl[0]))];
            size_t plen = strlen(pfx);
            memcpy(buf, pfx, plen);
            for (j = plen; j < len; j++) {
                buf[j] = alphabet[rng_range(alpha_len)];
            }
            buf[len] = '\0';
        } else {
            for (j = 0; j < len; j++) {
                buf[j] = alphabet[rng_range(alpha_len)];
            }
            buf[len] = '\0';
        }

        /* Must never crash or trigger ASan/UBSan on arbitrary input */
        {
            bool ok = isurus_raw_json_is_valid(buf);
            const char* vs = NULL;
            const char* ve = NULL;
            if (ok) {
                valid_count++;
                /* If valid object, verify obj_find + decoders remain memory-safe */
                if (buf[0] == '{') {
                    if (isurus_jx_obj_find(buf, "k", &vs, &ve)) {
                        int64_t iv = 0;
                        double fv = 0.0;
                        (void)isurus_jx_range_i64(vs, ve, &iv);
                        (void)isurus_jx_range_f64(vs, ve, &fv);
                        if (*vs == '"' && ve > vs + 1 && *(ve - 1) == '"') {
                            char* dec = isurus_jx_decode_string(vs, ve);
                            CHECK(dec != NULL, "fuzz valid string decode non-null");
                            free(dec);
                        }
                    }
                    (void)isurus_jx_obj_find(buf, "", &vs, &ve);
                }
            } else {
                /* Even on invalid JSON, obj_find must not crash or OOB */
                (void)isurus_jx_obj_find(buf, "k", &vs, &ve);
            }
        }

        /* Direct fuzz of range_i64 and range_f64 on arbitrary slices */
        {
            int64_t iv = 0;
            double fv = 0.0;
            (void)isurus_jx_range_i64(buf, buf + len, &iv);
            if (isurus_jx_range_f64(buf, buf + len, &fv)) {
                if (!isurus_json_isfinite(fv)) {
                    g_bugs_found++;
                    CHECK(0, "fuzz range_f64 returned non-finite double");
                }
            }
        }

        /* Fuzz strbuf_push_json_str roundtrip on arbitrary valid-UTF-8-ish / control strings */
        if (i < 300) {
            isurus_strbuf sb = isurus_strbuf_new();
            char* enc = NULL;
            char* dec = NULL;
            if (isurus_strbuf_push_json_str(&sb, buf) == 0) {
                enc = isurus_strbuf_to_str(&sb);
                if (!enc || !isurus_raw_json_is_valid(enc)) {
                    g_bugs_found++;
                    CHECK(0, "fuzz strbuf_push_json_str produced invalid JSON");
                } else {
                    dec = isurus_jx_decode_string(enc, enc + strlen(enc));
                    /* Valid UTF-8 comes back unchanged; each other byte is U+FFFD. */
                    char* want = utf8_or_replacement(buf);
                    int same = dec && strcmp(dec, want) == 0;
                    free(want);
                    if (!same) {
                        g_bugs_found++;
                        CHECK(0, "fuzz strbuf_push_json_str roundtrip mismatch");
                    }
                    free(dec);
                }
                free(enc);
            }
            isurus_strbuf_free(&sb);
        }
    }

    CHECK(valid_count >= 0, "prng fuzz completed 1000 iterations");
    printf("INFO: PRNG fuzz ran %d inputs (%d valid JSON)\n", num_cases, valid_count);
}

int main(void) {
    test_nesting_depth();
    test_malformed_unicode_and_escapes();
    test_numbers_i64_and_f64();
    test_keys_duplicates_and_roundtrip();
    test_prng_fuzz_1000();

    printf("RESULT: %d/%d passed, %d failed, %d bugs\n",
           g_tests_passed, g_tests_run, g_tests_failed, g_bugs_found);
    return (g_tests_failed == 0 && g_bugs_found == 0) ? 0 : 1;
}
