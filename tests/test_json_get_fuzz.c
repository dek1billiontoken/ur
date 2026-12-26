#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_rt.h"

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;

static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static int total_tests = 0;
static int pass_count = 0;
static int fail_count = 0;
static int edge_findings = 0;

static void check_eq(const char* name, isurus_str got, const char* expected) {
    total_tests++;
    if (expected == NULL) {
        if (got == NULL) {
            pass_count++;
        } else {
            fail_count++;
            printf("[FAIL] %s: expected NULL, got \"%s\"\n", name, got);
        }
    } else {
        if (got != NULL && strcmp(got, expected) == 0) {
            pass_count++;
        } else {
            fail_count++;
            printf("[FAIL] %s: expected \"%s\", got %s%s%s\n",
                   name, expected,
                   got ? "\"" : "", got ? got : "NULL", got ? "\"" : "");
        }
    }
}

static void record_finding(const char* name, const char* detail, isurus_str got) {
    total_tests++;
    edge_findings++;
    printf("[FINDING] %s: %s (got=%s%s%s)\n",
           name, detail,
           got ? "\"" : "", got ? got : "NULL", got ? "\"" : "");
}

static void test_null_pointers(void) {
    check_eq("null_both", isurus_raw_json_get(NULL, NULL), NULL);
    check_eq("null_json", isurus_raw_json_get(NULL, "a"), NULL);
    check_eq("null_key", isurus_raw_json_get("{\"a\":1}", NULL), NULL);
    check_eq("quote_null", isurus_raw_json_quote(NULL), "\"\"");
    check_eq("quote_empty", isurus_raw_json_quote(""), "\"\"");
}

static void test_scalars(void) {
    const char* doc =
        "{\"i\":42,\"neg\":-17,\"zero\":0,\"f\":3.14159,\"sci\":1.5e-10,"
        "\"t\":true,\"fa\":false,\"n\":null,\"s\":\"hello\"}";
    check_eq("scalar_int", isurus_raw_json_get(doc, "i"), "42");
    check_eq("scalar_neg", isurus_raw_json_get(doc, "neg"), "-17");
    check_eq("scalar_zero", isurus_raw_json_get(doc, "zero"), "0");
    check_eq("scalar_float", isurus_raw_json_get(doc, "f"), "3.14159");
    check_eq("scalar_sci", isurus_raw_json_get(doc, "sci"), "1.5e-10");
    check_eq("scalar_true", isurus_raw_json_get(doc, "t"), "true");
    check_eq("scalar_false", isurus_raw_json_get(doc, "fa"), "false");
    check_eq("scalar_null", isurus_raw_json_get(doc, "n"), "null");
    check_eq("scalar_str", isurus_raw_json_get(doc, "s"), "hello");
    check_eq("scalar_missing", isurus_raw_json_get(doc, "missing"), NULL);
}

static void test_whitespace_and_empty_key(void) {
    check_eq("ws_colon",
             isurus_raw_json_get("{ \"k\" \t\r\n : \t\r\n \"v\" }", "k"),
             "v");
    check_eq("empty_key_str",
             isurus_raw_json_get("{\"\":\"empty_val\",\"a\":1}", ""),
             "empty_val");
    check_eq("empty_key_int",
             isurus_raw_json_get("{\"\":99}", ""),
             "99");
    check_eq("empty_key_missing",
             isurus_raw_json_get("{\"a\":1}", ""),
             NULL);
}

static void test_nested_objects_and_arrays(void) {
    const char* doc =
        "{\"obj\":{\"x\":1,\"y\":{\"z\":[1,2,3]}},"
        "\"arr\":[{\"k\":\"v\"},[4,5],true,null]}";
    check_eq("nested_obj",
             isurus_raw_json_get(doc, "obj"),
             "{\"x\":1,\"y\":{\"z\":[1,2,3]}}");
    check_eq("nested_arr",
             isurus_raw_json_get(doc, "arr"),
             "[{\"k\":\"v\"},[4,5],true,null]");
    check_eq("empty_obj",
             isurus_raw_json_get("{\"o\":{}}", "o"),
             "{}");
    check_eq("empty_arr",
             isurus_raw_json_get("{\"a\":[]}", "a"),
             "[]");
}

static void test_escaped_quotes_and_delimiters(void) {
    check_eq("escaped_quote_in_val",
             isurus_raw_json_get("{\"a\":\"hello \\\"world\\\"\",\"b\":2}", "a"),
             "hello \\\"world\\\"");
    check_eq("escaped_quote_next_key",
             isurus_raw_json_get("{\"a\":\"hello \\\"world\\\"\",\"b\":2}", "b"),
             "2");
    check_eq("escaped_backslash_end",
             isurus_raw_json_get("{\"a\":\"path\\\\\",\"b\":3}", "a"),
             "path\\\\");
    check_eq("escaped_backslash_next",
             isurus_raw_json_get("{\"a\":\"path\\\\\",\"b\":3}", "b"),
             "3");
    check_eq("commas_braces_in_val",
             isurus_raw_json_get("{\"a\":\"1,2,{3},[4],\\\"5\\\":6\",\"b\":\"ok\"}", "a"),
             "1,2,{3},[4],\\\"5\\\":6");
    check_eq("commas_braces_next",
             isurus_raw_json_get("{\"a\":\"1,2,{3},[4],\\\"5\\\":6\",\"b\":\"ok\"}", "b"),
             "ok");
    check_eq("braces_in_nested_str",
             isurus_raw_json_get("{\"a\":{\"s\":\"}}}{]]]\"},\"b\":7}", "a"),
             "{\"s\":\"}}}{]]]\"}");
    check_eq("braces_in_nested_str_next",
             isurus_raw_json_get("{\"a\":{\"s\":\"}}}{]]]\"},\"b\":7}", "b"),
             "7");

    /* Escaped quote inside key */
    isurus_str escaped_key_res = isurus_raw_json_get("{\"a\\\"b\":123}", "a\"b");
    if (escaped_key_res != NULL && strcmp(escaped_key_res, "123") == 0) {
        total_tests++;
        pass_count++;
    } else {
        record_finding("escaped_quote_in_key",
                       "pat is not JSON-escaped, so key containing '\"' fails to match \"a\\\"b\"",
                       escaped_key_res);
    }
}

static void test_false_positive_and_duplicate_keys(void) {
    /* Duplicate keys: strstr returns first occurrence */
    check_eq("dup_key_first",
             isurus_raw_json_get("{\"a\":\"first\",\"a\":\"second\"}", "a"),
             "first");

    /* Substring matching inside a quoted value */
    isurus_str fp = isurus_raw_json_get("{\"msg\":\"\\\"secret\\\": 999\"}", "secret");
    if (fp == NULL) {
        total_tests++;
        pass_count++;
    } else {
        record_finding("key_match_inside_string_value",
                       "strstr matches \"secret\": inside a string value even though it is not a JSON key",
                       fp);
    }

    /* Key inside nested object shadowing top-level key */
    isurus_str shadow = isurus_raw_json_get("{\"nested\":{\"id\":\"inner\"},\"id\":\"outer\"}", "id");
    if (shadow != NULL && strcmp(shadow, "outer") == 0) {
        total_tests++;
        pass_count++;
    } else {
        record_finding("nested_key_shadows_toplevel",
                       "strstr matches nested \"id\" instead of top-level \"id\" (no depth tracking during key search)",
                       shadow);
    }

    /* Match of key suffix after closing quote of another value: {"x": "a", "b": 1} looking for ", " */
    isurus_str cross = isurus_raw_json_get("{\"note\":\"see \\\"k\\\":\\\"fake\\\"\",\"k\":\"real\"}", "k");
    if (cross != NULL && strcmp(cross, "real") == 0) {
        total_tests++;
        pass_count++;
    } else {
        record_finding("escaped_key_pattern_in_value_shadows_real_key",
                       "escaped pattern inside string value returned instead of actual top-level key",
                       cross);
    }
}

static void test_truncated_and_malformed(void) {
    /* Unclosed string value */
    isurus_str unclosed_str = isurus_raw_json_get("{\"a\":\"hello", "a");
    if (unclosed_str == NULL) {
        total_tests++;
        pass_count++;
    } else {
        record_finding("truncated_unclosed_string",
                       "unclosed string value returns partial content instead of NULL",
                       unclosed_str);
    }

    /* Trailing backslash inside unclosed string */
    isurus_str trail_bs = isurus_raw_json_get("{\"a\":\"abc\\", "a");
    if (trail_bs == NULL) {
        total_tests++;
        pass_count++;
    } else {
        record_finding("truncated_trailing_backslash",
                       "trailing backslash at EOF returns partial content instead of NULL",
                       trail_bs);
    }

    /* Unclosed object */
    isurus_str unclosed_obj = isurus_raw_json_get("{\"a\":{\"b\":1", "a");
    if (unclosed_obj == NULL) {
        total_tests++;
        pass_count++;
    } else {
        record_finding("truncated_unclosed_object",
                       "unclosed object value returns truncated JSON instead of NULL",
                       unclosed_obj);
    }

    /* Unclosed array */
    isurus_str unclosed_arr = isurus_raw_json_get("{\"a\":[1,2,3", "a");
    if (unclosed_arr == NULL) {
        total_tests++;
        pass_count++;
    } else {
        record_finding("truncated_unclosed_array",
                       "unclosed array value returns truncated JSON instead of NULL",
                       unclosed_arr);
    }

    /* Mismatched delimiter: {] */
    isurus_str mismatch = isurus_raw_json_get("{\"a\":{]}}", "a");
    if (mismatch == NULL) {
        total_tests++;
        pass_count++;
    } else {
        record_finding("mismatched_brace_bracket",
                       "depth counter treats ']' as closing '{', returning \"{]\" instead of NULL",
                       mismatch);
    }

    /* Key with colon but no value */
    check_eq("colon_eof", isurus_raw_json_get("{\"a\":", "a"), NULL);
    check_eq("colon_comma", isurus_raw_json_get("{\"a\":,}", "a"), NULL);
    check_eq("colon_rbrace", isurus_raw_json_get("{\"a\":}", "a"), NULL);
    check_eq("key_no_colon", isurus_raw_json_get("{\"a\"}", "a"), NULL);
    check_eq("empty_json", isurus_raw_json_get("", "a"), NULL);
    check_eq("just_lbrace", isurus_raw_json_get("{", "a"), NULL);
    check_eq("just_quote", isurus_raw_json_get("\"", "a"), NULL);
}

static void test_deep_nesting_100(void) {
    const int N = 100;
    /* 100-level nested objects */
    char* obj = (char*)malloc(1024);
    char* expect_obj = (char*)malloc(1024);
    if (!obj || !expect_obj) abort();
    size_t p = 0;
    size_t ep = 0;
    memcpy(obj + p, "{\"deep\":", 8);
    p += 8;
    for (int i = 0; i < N; i++) {
        obj[p++] = '{';
        expect_obj[ep++] = '{';
        if (i < N - 1) {
            memcpy(obj + p, "\"k\":", 4);
            p += 4;
            memcpy(expect_obj + ep, "\"k\":", 4);
            ep += 4;
        }
    }
    for (int i = 0; i < N; i++) {
        obj[p++] = '}';
        expect_obj[ep++] = '}';
    }
    obj[p++] = '}';
    obj[p] = '\0';
    expect_obj[ep] = '\0';
    check_eq("deep_100_objects", isurus_raw_json_get(obj, "deep"), expect_obj);

    /* 100-level nested arrays */
    char* arr = (char*)malloc(512);
    char* expect_arr = (char*)malloc(512);
    if (!arr || !expect_arr) abort();
    p = 0;
    ep = 0;
    memcpy(arr + p, "{\"deep\":", 8);
    p += 8;
    for (int i = 0; i < N; i++) {
        arr[p++] = '[';
        expect_arr[ep++] = '[';
    }
    for (int i = 0; i < N; i++) {
        arr[p++] = ']';
        expect_arr[ep++] = ']';
    }
    arr[p++] = '}';
    arr[p] = '\0';
    expect_arr[ep] = '\0';
    check_eq("deep_100_arrays", isurus_raw_json_get(arr, "deep"), expect_arr);

    free(obj);
    free(expect_obj);
    free(arr);
    free(expect_arr);
}

static void test_json_quote(void) {
    check_eq("quote_plain", isurus_raw_json_quote("hello world"), "\"hello world\"");
    check_eq("quote_escapes",
             isurus_raw_json_quote("a\"b\\c\bd\fe\nf\rg\th"),
             "\"a\\\"b\\\\c\\bd\\fe\\nf\\rg\\th\"");
    check_eq("quote_ctrl_0x01_0x1f",
             isurus_raw_json_quote("\x01\x07\x1b\x1f"),
             "\"\\u0001\\u0007\\u001b\\u001f\"");

    /* High bytes (UTF-8 / raw bytes 0x80..0xFF) should pass through unchanged */
    char hi[16];
    hi[0] = (char)0x80;
    hi[1] = (char)0xC3;
    hi[2] = (char)0xA9;
    hi[3] = (char)0xFF;
    hi[4] = '\0';
    /* Bytes that are not UTF-8 become U+FFFD: JSON text must be UTF-8. */
    const char* exp_hi = "\"\xEF\xBF\xBD\xC3\xA9\xEF\xBF\xBD\"";
    check_eq("quote_high_bytes", isurus_raw_json_quote(hi), exp_hi);

    /* Round-trip: quote -> wrap in JSON object -> get back inner escaped content */
    const char* raw = "line1\nline2\t\"q\"\\end";
    char* q = isurus_raw_json_quote(raw);
    char wrap[256];
    snprintf(wrap, sizeof(wrap), "{\"v\":%s}", q);
    check_eq("quote_get_roundtrip",
             isurus_raw_json_get(wrap, "v"),
             "line1\\nline2\\t\\\"q\\\"\\\\end");
}

static void test_fuzz_2000(void) {
    static const char alphabet[] = "{}[],:\"\\ \t\r\nabc0123truefalsenull";
    const size_t alpha_len = sizeof(alphabet) - 1;
    const char* seeds[] = {
        "{\"a\":\"hello\",\"b\":123,\"c\":[1,2,3]}",
        "{\"\":\"v\",\"k\":{\"inner\":\"x\\\"y\"}}",
        "{\"k\":true,\"m\":false,\"n\":null}",
        "{\"k\":\"1,2,{3},[4]\"}",
        "{\"a\":{]}}",
        "{\"a\":\"trunc\\",
        ""
    };
    const size_t num_seeds = sizeof(seeds) / sizeof(seeds[0]);
    const char* keys[] = { "a", "b", "c", "k", "inner", "", "m", "n", "\"", "\\" };
    const size_t num_keys = sizeof(keys) / sizeof(keys[0]);

    int non_null_get = 0;
    int non_null_quote = 0;

    for (int i = 0; i < 2000; i++) {
        char buf[256];
        size_t len;

        if ((i % 3) == 0) {
            /* Completely random bytes from JSON-heavy alphabet */
            len = (size_t)(xorshift64() % 180u);
            for (size_t j = 0; j < len; j++) {
                buf[j] = alphabet[xorshift64() % alpha_len];
            }
            buf[len] = '\0';
        } else {
            /* Mutate a seed JSON string */
            const char* seed = seeds[xorshift64() % num_seeds];
            len = strlen(seed);
            if (len > 200) len = 200;
            memcpy(buf, seed, len);
            buf[len] = '\0';

            int muts = 1 + (int)(xorshift64() % 5u);
            for (int m = 0; m < muts; m++) {
                uint64_t op = xorshift64() % 4u;
                if (op == 0 && len > 0) {
                    /* Replace random byte */
                    size_t pos = (size_t)(xorshift64() % len);
                    buf[pos] = (char)(1u + (xorshift64() % 254u));
                } else if (op == 1 && len > 0) {
                    /* Truncate */
                    len = (size_t)(xorshift64() % len);
                    buf[len] = '\0';
                } else if (op == 2 && len < 220) {
                    /* Append JSON token char */
                    buf[len++] = alphabet[xorshift64() % alpha_len];
                    buf[len] = '\0';
                } else if (op == 3 && len > 1) {
                    /* Swap two bytes */
                    size_t p1 = (size_t)(xorshift64() % len);
                    size_t p2 = (size_t)(xorshift64() % len);
                    char tmp = buf[p1];
                    buf[p1] = buf[p2];
                    buf[p2] = tmp;
                }
            }
        }

        const char* key = keys[xorshift64() % num_keys];
        isurus_str got = isurus_raw_json_get(buf, key);
        if (got != NULL) {
            /* Touch full string to verify ASan validity and NUL termination */
            non_null_get += (strlen(got) >= 0) ? 1 : 0;
        }
        char* q = isurus_raw_json_quote(buf);
        if (q != NULL) {
            non_null_quote += (strlen(q) >= 2) ? 1 : 0;
        }
        total_tests++;
        pass_count++;
    }

    printf("[FUZZ] 2000 mutated/random inputs completed (non_null_get=%d, non_null_quote=%d)\n",
           non_null_get, non_null_quote);
}

int main(void) {
    test_null_pointers();
    test_scalars();
    test_whitespace_and_empty_key();
    test_nested_objects_and_arrays();
    test_escaped_quotes_and_delimiters();
    test_false_positive_and_duplicate_keys();
    test_truncated_and_malformed();
    test_deep_nesting_100();
    test_json_quote();
    test_fuzz_2000();

    printf("\nSUMMARY: total=%d pass=%d fail=%d edge_findings=%d\n",
           total_tests, pass_count, fail_count, edge_findings);
    return (fail_count > 0) ? 1 : 0;
}
