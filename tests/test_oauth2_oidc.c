#include "isurus_rt.h"
#include "isurus_oauth2_oidc.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_sha_and_hmac_vectors(void) {
    uint8_t d1[ISURUS_OAUTH_SHA1_LEN];
    uint8_t d2[ISURUS_OAUTH_SHA256_LEN];
    char hex[ISURUS_OAUTH_SHA256_HEX_LEN];

    /* FIPS 180-4 SHA-1 "abc" */
    isurus_oauth_sha1((const uint8_t *)"abc", 3U, d1);
    isurus_oauth_hex_encode(d1, sizeof(d1), hex);
    assert(strcmp(hex, "a9993e364706816aba3e25717850c26c9cd0d89d") == 0);

    /* FIPS 180-4 SHA-1 empty */
    isurus_oauth_sha1((const uint8_t *)"", 0U, d1);
    isurus_oauth_hex_encode(d1, sizeof(d1), hex);
    assert(strcmp(hex, "da39a3ee5e6b4b0d3255bfef95601890afd80709") == 0);

    /* FIPS 180-4 SHA-256 "abc" */
    isurus_oauth_sha256((const uint8_t *)"abc", 3U, d2);
    isurus_oauth_hex_encode(d2, sizeof(d2), hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    /* RFC 2202 HMAC-SHA1 Test Case 2 */
    const char *jefe = "Jefe";
    const char *msg = "what do ya want for nothing?";
    isurus_oauth_hmac_sha1((const uint8_t *)jefe, 4U, (const uint8_t *)msg, strlen(msg), d1);
    isurus_oauth_hex_encode(d1, sizeof(d1), hex);
    assert(strcmp(hex, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79") == 0);

    /* RFC 4231 HMAC-SHA256 Test Case 1 */
    uint8_t key20[20];
    memset(key20, 0x0b, sizeof(key20));
    isurus_oauth_hmac_sha256(key20, sizeof(key20), (const uint8_t *)"Hi There", 8U, d2);
    isurus_oauth_hex_encode(d2, sizeof(d2), hex);
    assert(strcmp(hex, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") == 0);

    /* Constant-time compare */
    assert(isurus_oauth_ct_eq("abcdef", "abcdef", 6U) == 1);
    assert(isurus_oauth_ct_eq("abcdef", "abcdeg", 6U) == 0);
    assert(isurus_oauth_ct_eq("", "", 0U) == 1);

    /* Zeroize */
    uint8_t secret[16];
    memset(secret, 0x5A, sizeof(secret));
    isurus_oauth_zeroize(secret, sizeof(secret));
    for (size_t i = 0; i < sizeof(secret); i++) {
        assert(secret[i] == 0);
    }
    printf("PASS: sha_and_hmac_vectors\n");
}

static void test_base32_and_base64url(void) {
    uint8_t out[64];
    char b64[128];
    size_t len = 0;

    /* RFC 4648 Base32 vectors */
    assert(isurus_oauth_base32_decode("MZXW6YTBOI======", 16U, out, sizeof(out), &len) == ISURUS_OAUTH_OK);
    assert(len == 6U && memcmp(out, "foobar", 6U) == 0);

    /* Case-insensitive, spaces/hyphens allowed, unpadded */
    assert(isurus_oauth_base32_decode("mzxw-6ytb oi", 12U, out, sizeof(out), &len) == ISURUS_OAUTH_OK);
    assert(len == 6U && memcmp(out, "foobar", 6U) == 0);

    /* Invalid base32 chars & lengths */
    assert(isurus_oauth_base32_decode("MZXW1===", 8U, out, sizeof(out), &len) == ISURUS_OAUTH_ERR_INVALID_BASE32);
    assert(isurus_oauth_base32_decode("A", 1U, out, sizeof(out), &len) == ISURUS_OAUTH_ERR_INVALID_BASE32);

    /* Base64url round-trip without padding */
    const uint8_t raw[] = { 0xfb, 0xff, 0xfe, 0x00, 0x01 };
    assert(isurus_oauth_base64url_encode(raw, sizeof(raw), b64, sizeof(b64), &len) == ISURUS_OAUTH_OK);
    assert(strchr(b64, '=') == NULL);
    assert(strchr(b64, '+') == NULL);
    assert(strchr(b64, '/') == NULL);
    assert(isurus_oauth_base64url_decode(b64, len, out, sizeof(out), &len) == ISURUS_OAUTH_OK);
    assert(len == sizeof(raw) && memcmp(out, raw, sizeof(raw)) == 0);

    /* Invalid base64url */
    assert(isurus_oauth_base64url_decode("a", 1U, out, sizeof(out), &len) == ISURUS_OAUTH_ERR_INVALID_BASE64URL);
    assert(isurus_oauth_base64url_decode("ab+c", 4U, out, sizeof(out), &len) == ISURUS_OAUTH_ERR_INVALID_BASE64URL);

    printf("PASS: base32_and_base64url\n");
}

static void test_pkce_rfc7636(void) {
    /* Official RFC 7636 Appendix B test vector */
    const char *verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const char *expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    char challenge[ISURUS_OAUTH_PKCE_CHALLENGE_LEN + 1U];

    assert(isurus_oauth_pkce_validate_verifier(verifier, strlen(verifier)) == ISURUS_OAUTH_OK);
    assert(isurus_oauth_pkce_s256_challenge(verifier, strlen(verifier), challenge, sizeof(challenge))
           == ISURUS_OAUTH_OK);
    assert(strcmp(challenge, expected) == 0);
    assert(isurus_oauth_pkce_verify_s256(verifier, strlen(verifier), expected, strlen(expected))
           == ISURUS_OAUTH_OK);

    /* Wrong challenge rejected */
    const char *wrong = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN";
    assert(isurus_oauth_pkce_verify_s256(verifier, strlen(verifier), wrong, strlen(wrong))
           == ISURUS_OAUTH_ERR_SIG_MISMATCH);

    /* Too short (42 chars) */
    char short_v[43];
    memset(short_v, 'a', 42U);
    short_v[42] = '\0';
    assert(isurus_oauth_pkce_validate_verifier(short_v, 42U) == ISURUS_OAUTH_ERR_INVALID_VERIFIER);

    /* Too long (129 chars) */
    char long_v[130];
    memset(long_v, 'a', 129U);
    long_v[129] = '\0';
    assert(isurus_oauth_pkce_validate_verifier(long_v, 129U) == ISURUS_OAUTH_ERR_INVALID_VERIFIER);

    /* Disallowed character '+' */
    char bad_v[44];
    memset(bad_v, 'a', 43U);
    bad_v[10] = '+';
    bad_v[43] = '\0';
    assert(isurus_oauth_pkce_validate_verifier(bad_v, 43U) == ISURUS_OAUTH_ERR_INVALID_VERIFIER);

    printf("PASS: pkce_rfc7636\n");
}

static void test_oauth_url_and_redirect_uri(void) {
    const char *allowlist[] = {
        "https://app.example.com/oauth/callback",
        "http://127.0.0.1:8080/cb"
    };

    /* Exact matches accepted */
    assert(isurus_oauth_validate_redirect_uri(
               "https://app.example.com/oauth/callback", allowlist, 2U) == ISURUS_OAUTH_OK);
    assert(isurus_oauth_validate_redirect_uri(
               "http://127.0.0.1:8080/cb", allowlist, 2U) == ISURUS_OAUTH_OK);

    /* Attacks / mismatches rejected */
    assert(isurus_oauth_validate_redirect_uri(
               "https://app.example.com/oauth/callback/", allowlist, 2U)
           == ISURUS_OAUTH_ERR_INVALID_REDIRECT);
    assert(isurus_oauth_validate_redirect_uri(
               "https://app.example.com/oauth/callback?next=evil", allowlist, 2U)
           == ISURUS_OAUTH_ERR_INVALID_REDIRECT);
    assert(isurus_oauth_validate_redirect_uri(
               "https://app.example.com@evil.com/oauth/callback", allowlist, 2U)
           == ISURUS_OAUTH_ERR_INVALID_REDIRECT);
    assert(isurus_oauth_validate_redirect_uri(
               "https://app.example.com/oauth/callback#frag", allowlist, 2U)
           == ISURUS_OAUTH_ERR_INVALID_REDIRECT);
    assert(isurus_oauth_validate_redirect_uri(
               "https://app.example.com\\oauth/callback", allowlist, 2U)
           == ISURUS_OAUTH_ERR_INVALID_REDIRECT);
    assert(isurus_oauth_validate_redirect_uri(
               "http://app.example.com/oauth/callback", allowlist, 2U)
           == ISURUS_OAUTH_ERR_INVALID_REDIRECT);
    assert(isurus_oauth_validate_redirect_uri(
               "javascript:alert(1)", allowlist, 2U)
           == ISURUS_OAUTH_ERR_INVALID_REDIRECT);

    /* Auth URL builder */
    isurus_oauth_auth_params_t p;
    memset(&p, 0, sizeof(p));
    p.authorization_endpoint = "https://idp.example.com/authorize";
    p.client_id = "isurus-web";
    p.redirect_uri = "https://app.example.com/oauth/callback";
    p.scope = "openid profile email";
    p.state = "st_abc+1";
    p.nonce = "nc_xyz";
    p.code_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    p.code_challenge_method = "S256";

    char url[512];
    size_t ulen = 0;
    assert(isurus_oauth_build_auth_url(&p, url, sizeof(url), &ulen) == ISURUS_OAUTH_OK);
    assert(ulen == strlen(url));
    assert(strcmp(url,
                  "https://idp.example.com/authorize"
                  "?response_type=code"
                  "&client_id=isurus-web"
                  "&redirect_uri=https%3A%2F%2Fapp.example.com%2Foauth%2Fcallback"
                  "&scope=openid%20profile%20email"
                  "&state=st_abc%2B1"
                  "&nonce=nc_xyz"
                  "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
                  "&code_challenge_method=S256") == 0);

    printf("PASS: oauth_url_and_redirect_uri\n");
}

static void test_totp_rfc6238_and_replay(void) {
    /* Official RFC 6238 Appendix B test vectors */
    uint8_t secret_sha1[20];
    uint8_t secret_sha256[32];
    memcpy(secret_sha1, "12345678901234567890", sizeof(secret_sha1));
    memcpy(secret_sha256, "12345678901234567890123456789012", sizeof(secret_sha256));

    struct {
        uint64_t ts;
        const char *sha1_8;
        const char *sha256_8;
    } vectors[] = {
        { 59ULL,         "94287082", "46119246" },
        { 1111111109ULL, "07081804", "68084774" },
        { 1234567890ULL, "89005924", "91819424" },
        { 2000000000ULL, "69279037", "90698825" }
    };

    char code[16];
    for (size_t i = 0; i < 4U; i++) {
        assert(isurus_oauth_totp(ISURUS_OAUTH_HASH_SHA1, secret_sha1, sizeof(secret_sha1),
                                 vectors[i].ts, 30ULL, 8U, code, sizeof(code)) == ISURUS_OAUTH_OK);
        assert(strcmp(code, vectors[i].sha1_8) == 0);

        assert(isurus_oauth_totp(ISURUS_OAUTH_HASH_SHA256, secret_sha256, sizeof(secret_sha256),
                                 vectors[i].ts, 30ULL, 8U, code, sizeof(code)) == ISURUS_OAUTH_OK);
        assert(strcmp(code, vectors[i].sha256_8) == 0);
    }

    /* 6-digit TOTP + window=1 + replay protection */
    int64_t last_step = -1;
    assert(isurus_oauth_totp(ISURUS_OAUTH_HASH_SHA1, secret_sha1, sizeof(secret_sha1),
                             1234567890ULL, 30ULL, 6U, code, sizeof(code)) == ISURUS_OAUTH_OK);
    assert(strcmp(code, "005924") == 0);

    /* Accept with +1 step clock skew (1234567890 + 30) */
    assert(isurus_oauth_totp_verify(ISURUS_OAUTH_HASH_SHA1, secret_sha1, sizeof(secret_sha1),
                                    code, 6U, 1234567920ULL, 30ULL, 6U, 1, &last_step)
           == ISURUS_OAUTH_OK);
    assert(last_step == (int64_t)(1234567890ULL / 30ULL));

    /* Replay of the exact same code at the same step MUST be rejected */
    assert(isurus_oauth_totp_verify(ISURUS_OAUTH_HASH_SHA1, secret_sha1, sizeof(secret_sha1),
                                    code, 6U, 1234567890ULL, 30ULL, 6U, 1, &last_step)
           == ISURUS_OAUTH_ERR_REPLAY_DETECTED);

    /* Wrong code rejected */
    assert(isurus_oauth_totp_verify(ISURUS_OAUTH_HASH_SHA1, secret_sha1, sizeof(secret_sha1),
                                    "000000", 6U, 1234567890ULL, 30ULL, 6U, 1, &last_step)
           == ISURUS_OAUTH_ERR_INVALID_CODE);

    /* Next step code accepted */
    assert(isurus_oauth_totp(ISURUS_OAUTH_HASH_SHA1, secret_sha1, sizeof(secret_sha1),
                             1234567920ULL, 30ULL, 6U, code, sizeof(code)) == ISURUS_OAUTH_OK);
    assert(isurus_oauth_totp_verify(ISURUS_OAUTH_HASH_SHA1, secret_sha1, sizeof(secret_sha1),
                                    code, 6U, 1234567920ULL, 30ULL, 6U, 1, &last_step)
           == ISURUS_OAUTH_OK);
    assert(last_step == (int64_t)(1234567920ULL / 30ULL));

    /* otpauth:// URI formatting */
    char uri[256];
    size_t uri_len = 0;
    assert(isurus_oauth_totp_uri("Isurus App", "alice@example.com", "JBSWY3DPEHPK3PXP",
                                 ISURUS_OAUTH_HASH_SHA256, 6U, 30ULL,
                                 uri, sizeof(uri), &uri_len) == ISURUS_OAUTH_OK);
    assert(strcmp(uri,
                  "otpauth://totp/Isurus%20App:alice%40example.com"
                  "?secret=JBSWY3DPEHPK3PXP&issuer=Isurus%20App"
                  "&algorithm=SHA256&digits=6&period=30") == 0);

    printf("PASS: totp_rfc6238_and_replay\n");
}

static void test_csrf_engine(void) {
    const uint8_t secret[] = "super-secret-csrf-hmac-key-32byt";
    const char *sid = "sess.alpha\n123";
    const uint8_t nonce[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    char token[256];
    size_t tlen = 0;

    uint64_t exp = 1700003600ULL;
    assert(isurus_oauth_csrf_sign(secret, sizeof(secret) - 1U,
                                  sid, strlen(sid), exp,
                                  nonce, sizeof(nonce),
                                  token, sizeof(token), &tlen) == ISURUS_OAUTH_OK);

    /* Valid verification */
    assert(isurus_oauth_csrf_verify(secret, sizeof(secret) - 1U,
                                    sid, strlen(sid),
                                    token, tlen, 1700000000ULL) == ISURUS_OAUTH_OK);

    /* Exact boundary at expiry still valid */
    assert(isurus_oauth_csrf_verify(secret, sizeof(secret) - 1U,
                                    sid, strlen(sid),
                                    token, tlen, exp) == ISURUS_OAUTH_OK);

    /* Expired token rejected */
    assert(isurus_oauth_csrf_verify(secret, sizeof(secret) - 1U,
                                    sid, strlen(sid),
                                    token, tlen, exp + 1ULL) == ISURUS_OAUTH_ERR_TOKEN_EXPIRED);

    /* Wrong session_id rejected */
    assert(isurus_oauth_csrf_verify(secret, sizeof(secret) - 1U,
                                    "sess.other", 10U,
                                    token, tlen, 1700000000ULL) == ISURUS_OAUTH_ERR_SIG_MISMATCH);

    /* Tampered signature rejected */
    char tampered[256];
    memcpy(tampered, token, tlen + 1U);
    tampered[tlen - 1U] = (tampered[tlen - 1U] == 'A') ? 'B' : 'A';
    assert(isurus_oauth_csrf_verify(secret, sizeof(secret) - 1U,
                                    sid, strlen(sid),
                                    tampered, tlen, 1700000000ULL) == ISURUS_OAUTH_ERR_SIG_MISMATCH);

    /* Malformed token rejected */
    assert(isurus_oauth_csrf_verify(secret, sizeof(secret) - 1U,
                                    sid, strlen(sid),
                                    "not-a-valid-token", 17U, 1700000000ULL)
           == ISURUS_OAUTH_ERR_INVALID_TOKEN);

    printf("PASS: csrf_engine\n");
}

int main(void) {
    test_sha_and_hmac_vectors();
    test_base32_and_base64url();
    test_pkce_rfc7636();
    test_oauth_url_and_redirect_uri();
    test_totp_rfc6238_and_replay();
    test_csrf_engine();
    printf("ALL OAUTH2/OIDC/PKCE/TOTP/CSRF TESTS PASSED\n");
    return 0;
}
