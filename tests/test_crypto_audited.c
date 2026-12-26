/* Strict ISO C99 ASan+UBSan test suite for runtime/isurus_crypto_audited.h
 *
 * Verifies:
 *   1. BLAKE2b (RFC 7693) unkeyed, keyed, incremental, and error handling
 *   2. XChaCha20-Poly1305 AEAD (draft-irtf-cfrg-xchacha) vector, round-trip,
 *      empty plaintext, AAD, and tamper rejection with plaintext wiping
 *   3. Memory-hard Argon2 KDF (RFC 9106 / Argon2i & Argon2id) vectors,
 *      constant-time verify, and argument/overflow validation
 *   4. Constant-time comparison (16/32/64/arbitrary lengths) & zeroize
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_crypto_audited.h"

static int g_fails = 0;

static void bytes_to_hex(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2U]      = hex[(in[i] >> 4) & 0x0fU];
        out[i * 2U + 1U] = hex[in[i] & 0x0fU];
    }
    out[len * 2U] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t out_cap) {
    size_t hlen = strlen(hex);
    if (hlen % 2U != 0U || hlen / 2U > out_cap) {
        fprintf(stderr, "FATAL: bad hex test vector length %zu\n", hlen);
        exit(2);
    }
    for (size_t i = 0; i < hlen / 2U; i++) {
        int hi = hex_nibble(hex[i * 2U]);
        int lo = hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            fprintf(stderr, "FATAL: invalid hex char in test vector\n");
            exit(2);
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return hlen / 2U;
}

static void check_hex(const char *name, const uint8_t *actual, size_t len,
                      const char *expected_hex) {
    char actual_hex[257];
    if (len * 2U >= sizeof(actual_hex)) {
        fprintf(stderr, "FAIL %s (buffer too small)\n", name);
        g_fails++;
        return;
    }
    bytes_to_hex(actual, len, actual_hex);
    if (strcmp(actual_hex, expected_hex) != 0) {
        fprintf(stderr, "FAIL %s\n  expected: %s\n  actual:   %s\n",
                name, expected_hex, actual_hex);
        g_fails++;
    } else {
        printf("PASS %s\n", name);
    }
}

static void check_cond(const char *name, int cond) {
    if (!cond) {
        fprintf(stderr, "FAIL %s\n", name);
        g_fails++;
    } else {
        printf("PASS %s\n", name);
    }
}

/* ---- 1. BLAKE2b (RFC 7693) ---- */

static void test_blake2b(void) {
    uint8_t out[64];

    /* RFC 7693 Appendix A: BLAKE2b-512("") */
    int rc = isurus_audited_blake2b(out, 64U, (const uint8_t *)"", 0U);
    check_cond("blake2b512_empty_rc", rc == ISURUS_CRYPTO_OK);
    check_hex("RFC7693_blake2b512_empty", out, 64U,
              "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419"
              "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce");

    /* RFC 7693 Appendix A: BLAKE2b-512("abc") */
    rc = isurus_audited_blake2b(out, 64U, (const uint8_t *)"abc", 3U);
    check_cond("blake2b512_abc_rc", rc == ISURUS_CRYPTO_OK);
    check_hex("RFC7693_blake2b512_abc", out, 64U,
              "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
              "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");

    /* BLAKE2b-256("") */
    uint8_t out32[32];
    isurus_audited_blake2b_256(out32, (const uint8_t *)"", 0U, NULL, 0U);
    check_hex("RFC7693_blake2b256_empty", out32, 32U,
              "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8");

    /* BLAKE2b-256("abc") */
    isurus_audited_blake2b_256(out32, (const uint8_t *)"abc", 3U, NULL, 0U);
    check_hex("RFC7693_blake2b256_abc", out32, 32U,
              "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");

    /* Incremental byte-by-byte BLAKE2b-512("abc") matches single-shot */
    isurus_audited_blake2b_ctx ctx;
    rc = isurus_audited_blake2b_init(&ctx, 64U);
    check_cond("blake2b_init_rc", rc == ISURUS_CRYPTO_OK);
    isurus_audited_blake2b_update(&ctx, (const uint8_t *)"a", 1U);
    isurus_audited_blake2b_update(&ctx, (const uint8_t *)"b", 1U);
    isurus_audited_blake2b_update(&ctx, (const uint8_t *)"c", 1U);
    uint8_t inc_out[64];
    isurus_audited_blake2b_final(&ctx, inc_out);
    check_cond("blake2b_incremental_matches",
               isurus_audited_ct_eq(inc_out, out, 64U) == 0);

    /* Keyed BLAKE2b-256: single-shot matches incremental & wrapper */
    uint8_t key[32];
    for (size_t i = 0; i < sizeof(key); i++) key[i] = (uint8_t)i;
    const char *msg = "isurus audited blake2b keyed test";
    uint8_t k_single[32], k_wrap[32], k_inc[32];
    rc = isurus_audited_blake2b_keyed(k_single, 32U, key, sizeof(key),
                                      (const uint8_t *)msg, strlen(msg));
    check_cond("blake2b_keyed_rc", rc == ISURUS_CRYPTO_OK);
    isurus_audited_blake2b_256(k_wrap, (const uint8_t *)msg, strlen(msg),
                               key, sizeof(key));
    rc = isurus_audited_blake2b_keyed_init(&ctx, 32U, key, sizeof(key));
    check_cond("blake2b_keyed_init_rc", rc == ISURUS_CRYPTO_OK);
    isurus_audited_blake2b_update(&ctx, (const uint8_t *)msg, strlen(msg));
    isurus_audited_blake2b_final(&ctx, k_inc);
    check_cond("blake2b_keyed_consistency",
               isurus_audited_ct_eq(k_single, k_wrap, 32U) == 0 &&
               isurus_audited_ct_eq(k_single, k_inc, 32U) == 0);

    /* Error handling */
    check_cond("blake2b_err_zero_out",
               isurus_audited_blake2b(out, 0U, (const uint8_t *)"a", 1U) == ISURUS_CRYPTO_ERR_ARGS);
    check_cond("blake2b_err_big_out",
               isurus_audited_blake2b(out, 65U, (const uint8_t *)"a", 1U) == ISURUS_CRYPTO_ERR_ARGS);
    check_cond("blake2b_err_big_key",
               isurus_audited_blake2b_keyed(out, 32U, out, 65U, (const uint8_t *)"a", 1U) == ISURUS_CRYPTO_ERR_ARGS);
    check_cond("blake2b_err_null_out",
               isurus_audited_blake2b(NULL, 32U, (const uint8_t *)"a", 1U) == ISURUS_CRYPTO_ERR_ARGS);
}

/* ---- 2. XChaCha20-Poly1305 AEAD (draft-irtf-cfrg-xchacha) ---- */

static void test_xchacha20_poly1305(void) {
    /* Official draft-irtf-cfrg-xchacha Section A.3.1 test vector */
    uint8_t key[32];
    uint8_t nonce[24];
    uint8_t ad[12];
    hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key, sizeof(key));
    hex_to_bytes("404142434445464748494a4b4c4d4e4f5051525354555657", nonce, sizeof(nonce));
    hex_to_bytes("50515253c0c1c2c3c4c5c6c7", ad, sizeof(ad));

    const char *pt_str =
        "Ladies and Gentlemen of the class of '99: If I could offer you "
        "only one tip for the future, sunscreen would be it.";
    size_t pt_len = strlen(pt_str);

    uint8_t ct[128];
    uint8_t tag[16];
    int rc = isurus_audited_aead_encrypt(ct, tag, key, nonce,
                                         ad, sizeof(ad),
                                         (const uint8_t *)pt_str, pt_len);
    check_cond("xchacha_encrypt_rc", rc == ISURUS_CRYPTO_OK);

    const char *expected_ct_hex =
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
        "21f9664c97637da9768812f615c68b13b52e";
    const char *expected_tag_hex = "c0875924c1c7987947deafd8780acf49";

    check_hex("draft_xchacha_A31_ciphertext", ct, pt_len, expected_ct_hex);
    check_hex("draft_xchacha_A31_tag", tag, 16U, expected_tag_hex);

    /* Decrypt valid ciphertext */
    uint8_t dec[128];
    rc = isurus_audited_aead_decrypt(dec, tag, key, nonce,
                                     ad, sizeof(ad), ct, pt_len);
    check_cond("xchacha_decrypt_ok",
               rc == ISURUS_CRYPTO_OK && memcmp(dec, pt_str, pt_len) == 0);

    /* Tamper rejection: ciphertext flip must fail AND wipe dec buffer */
    ct[0] ^= 0x01U;
    rc = isurus_audited_aead_decrypt(dec, tag, key, nonce,
                                     ad, sizeof(ad), ct, pt_len);
    int wiped = 1;
    for (size_t i = 0; i < pt_len; i++) {
        if (dec[i] != 0U) wiped = 0;
    }
    check_cond("xchacha_tamper_ct_rejected_and_wiped",
               rc == ISURUS_CRYPTO_ERR_AUTH && wiped);
    ct[0] ^= 0x01U;

    /* Tamper rejection: tag flip */
    tag[15] ^= 0x80U;
    rc = isurus_audited_aead_decrypt(dec, tag, key, nonce,
                                     ad, sizeof(ad), ct, pt_len);
    check_cond("xchacha_tamper_tag_rejected", rc == ISURUS_CRYPTO_ERR_AUTH);
    tag[15] ^= 0x80U;

    /* Tamper rejection: AAD flip */
    ad[0] ^= 0x01U;
    rc = isurus_audited_aead_decrypt(dec, tag, key, nonce,
                                     ad, sizeof(ad), ct, pt_len);
    check_cond("xchacha_tamper_aad_rejected", rc == ISURUS_CRYPTO_ERR_AUTH);
    ad[0] ^= 0x01U;

    /* Tamper rejection: nonce flip */
    nonce[23] ^= 0x01U;
    rc = isurus_audited_aead_decrypt(dec, tag, key, nonce,
                                     ad, sizeof(ad), ct, pt_len);
    check_cond("xchacha_tamper_nonce_rejected", rc == ISURUS_CRYPTO_ERR_AUTH);
    nonce[23] ^= 0x01U;

    /* Tamper rejection: wrong key */
    key[0] ^= 0x01U;
    rc = isurus_audited_aead_decrypt(dec, tag, key, nonce,
                                     ad, sizeof(ad), ct, pt_len);
    check_cond("xchacha_wrong_key_rejected", rc == ISURUS_CRYPTO_ERR_AUTH);
    key[0] ^= 0x01U;

    /* Empty plaintext with AAD */
    uint8_t empty_tag[16];
    rc = isurus_audited_aead_encrypt(NULL, empty_tag, key, nonce,
                                     ad, sizeof(ad), NULL, 0U);
    check_cond("xchacha_empty_pt_encrypt", rc == ISURUS_CRYPTO_OK);
    rc = isurus_audited_aead_decrypt(NULL, empty_tag, key, nonce,
                                     ad, sizeof(ad), NULL, 0U);
    check_cond("xchacha_empty_pt_decrypt", rc == ISURUS_CRYPTO_OK);
    empty_tag[0] ^= 0x01U;
    rc = isurus_audited_aead_decrypt(NULL, empty_tag, key, nonce,
                                     ad, sizeof(ad), NULL, 0U);
    check_cond("xchacha_empty_pt_tamper", rc == ISURUS_CRYPTO_ERR_AUTH);
}

/* ---- 3. Memory-hard password KDF (Argon2) ---- */

static void test_argon2_kdf(void) {
    /* RFC 9106 Section 5.2 (Argon2i) & 5.3 (Argon2id) official test vectors:
     * pass = 32 bytes of 0x01, salt = 16 bytes of 0x02,
     * key = 8 bytes of 0x03, ad = 12 bytes of 0x04,
     * t = 3 passes, m = 32 KiB, p = 4 lanes, tag = 32 bytes. */
    uint8_t pass[32];
    uint8_t salt[16];
    uint8_t key[8];
    uint8_t ad[12];
    memset(pass, 0x01, sizeof(pass));
    memset(salt, 0x02, sizeof(salt));
    memset(key,  0x03, sizeof(key));
    memset(ad,   0x04, sizeof(ad));

    isurus_crypto_kdf_argon2_params params;
    params.algorithm = ISURUS_ARGON2_I;
    params.nb_blocks = 32U;
    params.nb_passes = 3U;
    params.nb_lanes  = 4U;

    uint8_t hash_i[32];
    int rc = isurus_crypto_kdf_argon2_ex(hash_i, sizeof(hash_i),
                                         pass, sizeof(pass),
                                         salt, sizeof(salt),
                                         key, sizeof(key),
                                         ad, sizeof(ad), &params);
    {
        isurus_crypto_kdf_argon2_params defp = isurus_crypto_kdf_argon2_default_params();
        check_cond("argon2_default_is_argon2id", defp.algorithm == ISURUS_ARGON2_ID);
        check_cond("argon2_default_blocks_64mib", defp.nb_blocks == 65536U);
        check_cond("argon2_default_passes_3", defp.nb_passes == 3U);
        check_cond("argon2_default_lanes_1", defp.nb_lanes == 1U);
    }
    check_cond("argon2i_rfc9106_rc", rc == ISURUS_CRYPTO_OK);
    check_hex("RFC9106_argon2i_vec", hash_i, sizeof(hash_i),
              "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8");

    /* RFC 9106 Section 5.3: Argon2id */
    params.algorithm = ISURUS_ARGON2_ID;
    uint8_t hash_id[32];
    rc = isurus_crypto_kdf_argon2_ex(hash_id, sizeof(hash_id),
                                     pass, sizeof(pass),
                                     salt, sizeof(salt),
                                     key, sizeof(key),
                                     ad, sizeof(ad), &params);
    check_cond("argon2id_rfc9106_rc", rc == ISURUS_CRYPTO_OK);
    check_hex("RFC9106_argon2id_vec", hash_id, sizeof(hash_id),
              "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");

    /* No-extras password KDF + constant-time verify */
    params.algorithm = ISURUS_ARGON2_I;
    rc = isurus_crypto_kdf_argon2(hash_i, sizeof(hash_i),
                                  pass, sizeof(pass),
                                  salt, sizeof(salt), &params);
    check_cond("argon2i_no_extras_rc", rc == ISURUS_CRYPTO_OK);

    rc = isurus_crypto_kdf_argon2_verify(hash_i, sizeof(hash_i),
                                         pass, sizeof(pass),
                                         salt, sizeof(salt), &params);
    check_cond("argon2i_verify_correct", rc == ISURUS_CRYPTO_OK);

    pass[0] ^= 0x01U;
    rc = isurus_crypto_kdf_argon2_verify(hash_i, sizeof(hash_i),
                                         pass, sizeof(pass),
                                         salt, sizeof(salt), &params);
    check_cond("argon2i_verify_wrong_password", rc == ISURUS_CRYPTO_ERR_AUTH);
    pass[0] ^= 0x01U;

    salt[0] ^= 0x01U;
    rc = isurus_crypto_kdf_argon2_verify(hash_i, sizeof(hash_i),
                                         pass, sizeof(pass),
                                         salt, sizeof(salt), &params);
    check_cond("argon2i_verify_wrong_salt", rc == ISURUS_CRYPTO_ERR_AUTH);
    salt[0] ^= 0x01U;

    /* Validation checks */
    params.algorithm = 99U;
    check_cond("argon2_err_bad_alg",
               isurus_crypto_kdf_argon2(hash_i, 32U, pass, 32U, salt, 16U, &params) == ISURUS_CRYPTO_ERR_ARGS);

    params.algorithm = ISURUS_ARGON2_I;
    params.nb_blocks = 16U; /* < 8 * nb_lanes (32) */
    check_cond("argon2_err_small_mem",
               isurus_crypto_kdf_argon2(hash_i, 32U, pass, 32U, salt, 16U, &params) == ISURUS_CRYPTO_ERR_ARGS);

    params.nb_blocks = UINT32_MAX;
    check_cond("argon2_err_overflow",
               isurus_crypto_kdf_argon2(hash_i, 32U, pass, 32U, salt, 16U, &params) == ISURUS_CRYPTO_ERR_OVERFLOW);

    params.nb_blocks = 32U;
    check_cond("argon2_err_short_salt",
               isurus_crypto_kdf_argon2(hash_i, 32U, pass, 32U, salt, 4U, &params) == ISURUS_CRYPTO_ERR_ARGS);
    check_cond("argon2_err_short_hash",
               isurus_crypto_kdf_argon2(hash_i, 3U, pass, 32U, salt, 16U, &params) == ISURUS_CRYPTO_ERR_ARGS);
}

/* ---- 4. Constant-time compare & zeroize ---- */

static void test_ct_eq_and_zeroize(void) {
    uint8_t a[64], b[64];
    for (size_t i = 0; i < 64U; i++) {
        a[i] = (uint8_t)(i + 1U);
        b[i] = (uint8_t)(i + 1U);
    }
    check_cond("ct_eq_16_eq", isurus_audited_ct_eq(a, b, 16U) == 0);
    check_cond("ct_eq_32_eq", isurus_audited_ct_eq(a, b, 32U) == 0);
    check_cond("ct_eq_64_eq", isurus_audited_ct_eq(a, b, 64U) == 0);
    check_cond("ct_eq_33_eq", isurus_audited_ct_eq(a, b, 33U) == 0);
    check_cond("ct_eq_0_eq",  isurus_audited_ct_eq(NULL, NULL, 0U) == 0);

    b[15] ^= 0x01U;
    check_cond("ct_eq_16_ne", isurus_audited_ct_eq(a, b, 16U) != 0);
    check_cond("ct_eq_32_ne", isurus_audited_ct_eq(a, b, 32U) != 0);
    check_cond("ct_eq_64_ne", isurus_audited_ct_eq(a, b, 64U) != 0);
    check_cond("ct_eq_33_ne", isurus_audited_ct_eq(a, b, 33U) != 0);

    isurus_audited_zeroize(a, sizeof(a));
    int all_zero = 1;
    for (size_t i = 0; i < sizeof(a); i++) {
        if (a[i] != 0U) all_zero = 0;
    }
    check_cond("zeroize_clears_buffer", all_zero);
}

int main(void) {
    test_blake2b();
    test_xchacha20_poly1305();
    test_argon2_kdf();
    test_ct_eq_and_zeroize();
    if (g_fails > 0) {
        fprintf(stderr, "TOTAL FAILURES: %d\n", g_fails);
        return 1;
    }
    printf("ALL CRYPTO AUDITED TESTS PASSED\n");
    return 0;
}
