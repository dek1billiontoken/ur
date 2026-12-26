#ifndef ISURUS_WS_FULL_H
#define ISURUS_WS_FULL_H

/*
 * isurus_ws_full.h - Self-contained RFC 6455 WebSocket client/server framing
 * and state machine in strict ISO C99.
 *
 * Features:
 *   - FIPS 180-4 SHA-1 + strict RFC 4648 Base64 for Sec-WebSocket-Key/Accept
 *   - Client & server HTTP/1.1 Upgrade handshake builders and validators
 *     (CRLF-injection safe, constant-time Accept verification)
 *   - Client masking / server unmasking with RFC 6455 section 5.1 enforcement
 *   - Text (0x1), Binary (0x2), Continuation (0x0), Close (0x8), Ping (0x9),
 *     and Pong (0xA) frames with 7-bit, 16-bit, and 64-bit payload lengths
 *   - Fragmentation / continuation reassembly with interleaved control frames
 *   - Strict UTF-8 validation (RFC 3629) for text messages and close reasons
 *   - Automatic Ping -> Pong reply and Close handshake (including 1001)
 *   - Strict overflow-safe bounds checks and clean resource teardown
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ISURUS_WSF_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define ISURUS_WSF_DEFAULT_MAX_PAYLOAD (16U * 1024U * 1024U)
#define ISURUS_WSF_MAX_CONTROL_PAYLOAD 125U

/* Opcodes (RFC 6455 section 5.2) */
typedef enum {
    ISURUS_WSF_OP_CONT   = 0x0,
    ISURUS_WSF_OP_TEXT   = 0x1,
    ISURUS_WSF_OP_BINARY = 0x2,
    ISURUS_WSF_OP_CLOSE  = 0x8,
    ISURUS_WSF_OP_PING   = 0x9,
    ISURUS_WSF_OP_PONG   = 0xA
} isurus_wsf_opcode;

/* Endpoint role */
typedef enum {
    ISURUS_WSF_ROLE_CLIENT = 0,
    ISURUS_WSF_ROLE_SERVER = 1
} isurus_wsf_role;

/* Connection state */
typedef enum {
    ISURUS_WSF_STATE_OPEN         = 0,
    ISURUS_WSF_STATE_CLOSING_SENT = 1,
    ISURUS_WSF_STATE_CLOSING_RECV = 2,
    ISURUS_WSF_STATE_CLOSED       = 3
} isurus_wsf_state;

/* Standard Close status codes (RFC 6455 section 7.4.1) */
enum {
    ISURUS_WSF_CLOSE_NORMAL           = 1000,
    ISURUS_WSF_CLOSE_GOING_AWAY       = 1001,
    ISURUS_WSF_CLOSE_PROTOCOL_ERROR   = 1002,
    ISURUS_WSF_CLOSE_UNSUPPORTED_DATA = 1003,
    ISURUS_WSF_CLOSE_INVALID_PAYLOAD  = 1007,
    ISURUS_WSF_CLOSE_POLICY_VIOLATION = 1008,
    ISURUS_WSF_CLOSE_MESSAGE_TOO_BIG  = 1009,
    ISURUS_WSF_CLOSE_MANDATORY_EXT    = 1010,
    ISURUS_WSF_CLOSE_INTERNAL_ERROR   = 1011
};

/* Return codes */
typedef enum {
    ISURUS_WSF_OK                = 0,
    ISURUS_WSF_ERR_INCOMPLETE    = -1,
    ISURUS_WSF_ERR_BAD_ARG       = -2,
    ISURUS_WSF_ERR_BUF_TOO_SMALL = -3,
    ISURUS_WSF_ERR_PROTOCOL      = -4,
    ISURUS_WSF_ERR_MASKING       = -5,
    ISURUS_WSF_ERR_TOO_BIG       = -6,
    ISURUS_WSF_ERR_INVALID_UTF8  = -7,
    ISURUS_WSF_ERR_BAD_CLOSE     = -8,
    ISURUS_WSF_ERR_HANDSHAKE     = -9,
    ISURUS_WSF_ERR_CLOSED        = -10,
    ISURUS_WSF_ERR_OOM           = -11
} isurus_wsf_err;

/* Decoded single wire frame (payload points into caller's scratch/unmasked buffer) */
typedef struct {
    bool fin;
    uint8_t rsv;
    uint8_t opcode;
    bool masked;
    uint8_t mask[4];
    uint64_t payload_len;
    size_t header_len;
    size_t frame_len;
} isurus_wsf_frame_header;

/* Event emitted by isurus_wsf_conn_feed() */
typedef enum {
    ISURUS_WSF_EVENT_NONE    = 0,
    ISURUS_WSF_EVENT_MESSAGE = 1,
    ISURUS_WSF_EVENT_PING    = 2,
    ISURUS_WSF_EVENT_PONG    = 3,
    ISURUS_WSF_EVENT_CLOSE   = 4
} isurus_wsf_event_type;

typedef struct {
    isurus_wsf_event_type type;
    uint8_t opcode;          /* TEXT or BINARY for MESSAGE */
    uint8_t* data;           /* Owned by caller if type == MESSAGE && data != NULL; NULL otherwise */
    size_t data_len;
    uint16_t close_code;     /* Valid for CLOSE */
    char close_reason[124];  /* NUL-terminated reason for CLOSE (max 123 bytes) */
    size_t bytes_consumed;
    size_t reply_len;        /* Bytes written to reply_buf (auto Pong or Close echo) */
} isurus_wsf_event;

/* Connection state machine */
typedef struct {
    isurus_wsf_role role;
    isurus_wsf_state state;
    size_t max_payload;
    bool frag_active;
    uint8_t frag_opcode;
    uint8_t* frag_buf;
    size_t frag_len;
    size_t frag_cap;
    uint16_t close_code;
    char close_reason[124];
    bool close_code_set;
} isurus_wsf_conn;

/* ---------- Low-level helpers ---------- */

static inline bool isurus_wsf_ct_eq(const char* a, const char* b, size_t len) {
    unsigned diff = 0U;
    for (size_t i = 0U; i < len; i++) {
        diff |= (unsigned)((unsigned char)a[i] ^ (unsigned char)b[i]);
    }
    return diff == 0U;
}

static inline bool isurus_wsf_has_ctl(const char* s, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20U || c == 0x7FU) return true;
    }
    return false;
}

static inline uint32_t isurus_wsf_sha1_rotl(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32U - n));
}

static inline void isurus_wsf_sha1(const uint8_t* msg, size_t len, uint8_t out[20]) {
    uint32_t h0 = 0x67452301U;
    uint32_t h1 = 0xEFCDAB89U;
    uint32_t h2 = 0x98BADCFEU;
    uint32_t h3 = 0x10325476U;
    uint32_t h4 = 0xC3D2E1F0U;

    size_t padded_len = ((len + 9U + 63U) / 64U) * 64U;
    uint8_t* buf = (uint8_t*)calloc(padded_len, 1U);
    if (!buf) {
        memset(out, 0, 20U);
        return;
    }
    if (len > 0U && msg) memcpy(buf, msg, len);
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
            w[i] = isurus_wsf_sha1_rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1U);
        }
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20)      { f = (b & c) | ((~b) & d);        k = 0x5A827999U; }
            else if (i < 40) { f = b ^ c ^ d;                   k = 0x6ED9EBA1U; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCU; }
            else             { f = b ^ c ^ d;                   k = 0xCA62C1D6U; }
            uint32_t tmp = isurus_wsf_sha1_rotl(a, 5U) + f + e + k + w[i];
            e = d; d = c; c = isurus_wsf_sha1_rotl(b, 30U); b = a; a = tmp;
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

static inline int isurus_wsf_b64_encode(const uint8_t* src, size_t src_len,
                                        char* out, size_t out_cap, size_t* out_len) {
    static const char alpha[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!out || (!src && src_len > 0U)) return ISURUS_WSF_ERR_BAD_ARG;
    if (src_len > (SIZE_MAX - 4U) / 4U * 3U) return ISURUS_WSF_ERR_TOO_BIG;
    size_t needed = ((src_len + 2U) / 3U) * 4U;
    if (out_cap < needed + 1U) return ISURUS_WSF_ERR_BUF_TOO_SMALL;

    size_t j = 0U;
    for (size_t i = 0U; i < src_len; i += 3U) {
        uint32_t v = ((uint32_t)src[i]) << 16U;
        if (i + 1U < src_len) v |= ((uint32_t)src[i + 1U]) << 8U;
        if (i + 2U < src_len) v |= (uint32_t)src[i + 2U];
        out[j++] = alpha[(v >> 18U) & 0x3FU];
        out[j++] = alpha[(v >> 12U) & 0x3FU];
        out[j++] = (i + 1U < src_len) ? alpha[(v >> 6U) & 0x3FU] : '=';
        out[j++] = (i + 2U < src_len) ? alpha[v & 0x3FU] : '=';
    }
    out[j] = '\0';
    if (out_len) *out_len = j;
    return ISURUS_WSF_OK;
}

static inline int isurus_wsf_b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
    if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static inline int isurus_wsf_b64_decode(const char* src, size_t src_len,
                                        uint8_t* out, size_t out_cap, size_t* out_len) {
    if (!src || !out || !out_len) return ISURUS_WSF_ERR_BAD_ARG;
    if ((src_len % 4U) != 0U) return ISURUS_WSF_ERR_PROTOCOL;

    size_t max_out = (src_len / 4U) * 3U;
    if (src_len > 0U && src[src_len - 1U] == '=') max_out--;
    if (src_len > 1U && src[src_len - 2U] == '=') max_out--;
    if (out_cap < max_out) return ISURUS_WSF_ERR_BUF_TOO_SMALL;

    size_t j = 0U;
    for (size_t i = 0U; i < src_len; i += 4U) {
        bool pad2 = (src[i + 2U] == '=');
        bool pad3 = (src[i + 3U] == '=');
        if (pad2 && !pad3) return ISURUS_WSF_ERR_PROTOCOL;
        if ((pad2 || pad3) && (i + 4U != src_len)) return ISURUS_WSF_ERR_PROTOCOL;

        int a = isurus_wsf_b64_val((unsigned char)src[i]);
        int b = isurus_wsf_b64_val((unsigned char)src[i + 1U]);
        int c = pad2 ? 0 : isurus_wsf_b64_val((unsigned char)src[i + 2U]);
        int d = pad3 ? 0 : isurus_wsf_b64_val((unsigned char)src[i + 3U]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return ISURUS_WSF_ERR_PROTOCOL;

        uint32_t v = ((uint32_t)a << 18U) | ((uint32_t)b << 12U)
                   | ((uint32_t)c << 6U) | (uint32_t)d;
        out[j++] = (uint8_t)((v >> 16U) & 0xFFU);
        if (!pad2) out[j++] = (uint8_t)((v >> 8U) & 0xFFU);
        if (!pad3) out[j++] = (uint8_t)(v & 0xFFU);
    }
    *out_len = j;
    return ISURUS_WSF_OK;
}

static inline bool isurus_wsf_is_valid_utf8(const uint8_t* data, size_t len) {
    size_t i = 0U;
    while (i < len) {
        uint8_t b0 = data[i];
        if (b0 <= 0x7FU) {
            i += 1U;
        } else if (b0 >= 0xC2U && b0 <= 0xDFU) {
            if (i + 1U >= len) return false;
            uint8_t b1 = data[i + 1U];
            if ((b1 & 0xC0U) != 0x80U) return false;
            i += 2U;
        } else if (b0 >= 0xE0U && b0 <= 0xEFU) {
            if (i + 2U >= len) return false;
            uint8_t b1 = data[i + 1U];
            uint8_t b2 = data[i + 2U];
            if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) return false;
            if (b0 == 0xE0U && b1 < 0xA0U) return false; /* overlong */
            if (b0 == 0xEDU && b1 >= 0xA0U) return false; /* surrogate */
            i += 3U;
        } else if (b0 >= 0xF0U && b0 <= 0xF4U) {
            if (i + 3U >= len) return false;
            uint8_t b1 = data[i + 1U];
            uint8_t b2 = data[i + 2U];
            uint8_t b3 = data[i + 3U];
            if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) return false;
            if (b0 == 0xF0U && b1 < 0x90U) return false; /* overlong */
            if (b0 == 0xF4U && b1 >= 0x90U) return false; /* > U+10FFFF */
            i += 4U;
        } else {
            return false;
        }
    }
    return true;
}

static inline bool isurus_wsf_is_valid_close_code(uint16_t code) {
    if (code >= 3000U && code <= 4999U) return true;
    switch (code) {
        case 1000U:
        case 1001U:
        case 1002U:
        case 1003U:
        case 1007U:
        case 1008U:
        case 1009U:
        case 1010U:
        case 1011U:
            return true;
        default:
            return false;
    }
}

static inline void isurus_wsf_apply_mask(uint8_t* data, size_t len, const uint8_t mask[4]) {
    if (!data || !mask) return;
    for (size_t i = 0U; i < len; i++) {
        data[i] = (uint8_t)(data[i] ^ mask[i & 3U]);
    }
}

/* ---------- Opening Handshake (RFC 6455 section 4) ---------- */

static inline int isurus_wsf_generate_key(const uint8_t nonce16[16], char out[25]) {
    if (!nonce16 || !out) return ISURUS_WSF_ERR_BAD_ARG;
    size_t n = 0U;
    return isurus_wsf_b64_encode(nonce16, 16U, out, 25U, &n);
}

static inline int isurus_wsf_compute_accept(const char* client_key, char out[29]) {
    if (!client_key || !out) return ISURUS_WSF_ERR_BAD_ARG;
    size_t klen = strlen(client_key);
    if (klen == 0U || klen > 256U || isurus_wsf_has_ctl(client_key, klen)) {
        return ISURUS_WSF_ERR_HANDSHAKE;
    }
    const char* guid = ISURUS_WSF_GUID;
    size_t glen = sizeof(ISURUS_WSF_GUID) - 1U;
    uint8_t combined[256U + 36U];
    memcpy(combined, client_key, klen);
    memcpy(combined + klen, guid, glen);

    uint8_t digest[20];
    isurus_wsf_sha1(combined, klen + glen, digest);

    size_t n = 0U;
    return isurus_wsf_b64_encode(digest, 20U, out, 29U, &n);
}

static inline bool isurus_wsf_verify_accept(const char* client_key, const char* server_accept) {
    if (!client_key || !server_accept) return false;
    char expected[29];
    if (isurus_wsf_compute_accept(client_key, expected) != ISURUS_WSF_OK) return false;
    if (strlen(server_accept) != 28U) return false;
    return isurus_wsf_ct_eq(expected, server_accept, 28U);
}

static inline char isurus_wsf_ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static inline bool isurus_wsf_ieq_n(const char* a, const char* b, size_t n) {
    for (size_t i = 0U; i < n; i++) {
        if (isurus_wsf_ascii_lower(a[i]) != isurus_wsf_ascii_lower(b[i])) return false;
    }
    return true;
}

static inline bool isurus_wsf_contains_ci_token(const char* val, size_t val_len, const char* tok) {
    size_t tlen = strlen(tok);
    size_t i = 0U;
    while (i < val_len) {
        while (i < val_len && (val[i] == ' ' || val[i] == '\t' || val[i] == ',')) i++;
        size_t start = i;
        while (i < val_len && val[i] != ',') i++;
        size_t end = i;
        while (end > start && (val[end - 1U] == ' ' || val[end - 1U] == '\t')) end--;
        if (end - start == tlen && isurus_wsf_ieq_n(val + start, tok, tlen)) return true;
    }
    return false;
}

/* Finds a header value inside an HTTP header block terminated by \r\n\r\n. */
static inline bool isurus_wsf_find_header(const char* raw, size_t raw_len,
                                          const char* name,
                                          const char** val_out, size_t* val_len_out) {
    size_t nlen = strlen(name);
    size_t pos = 0U;
    /* Skip request/status line */
    while (pos + 1U < raw_len && !(raw[pos] == '\r' && raw[pos + 1U] == '\n')) pos++;
    if (pos + 1U >= raw_len) return false;
    pos += 2U;

    while (pos < raw_len) {
        if (pos + 1U < raw_len && raw[pos] == '\r' && raw[pos + 1U] == '\n') {
            return false; /* end of headers */
        }
        size_t line_start = pos;
        while (pos + 1U < raw_len && !(raw[pos] == '\r' && raw[pos + 1U] == '\n')) pos++;
        if (pos + 1U >= raw_len) return false;
        size_t line_end = pos;
        pos += 2U;

        const char* colon = (const char*)memchr(raw + line_start, ':', line_end - line_start);
        if (!colon) continue;
        size_t hlen = (size_t)(colon - (raw + line_start));
        if (hlen == nlen && isurus_wsf_ieq_n(raw + line_start, name, nlen)) {
            size_t vs = (size_t)(colon - raw) + 1U;
            while (vs < line_end && (raw[vs] == ' ' || raw[vs] == '\t')) vs++;
            size_t ve = line_end;
            while (ve > vs && (raw[ve - 1U] == ' ' || raw[ve - 1U] == '\t')) ve--;
            *val_out = raw + vs;
            *val_len_out = ve - vs;
            return true;
        }
    }
    return false;
}

static inline int isurus_wsf_build_client_handshake(const char* host, const char* path,
                                                    const char* key,
                                                    char* out, size_t out_cap, size_t* out_len) {
    if (!host || !path || !key || !out) return ISURUS_WSF_ERR_BAD_ARG;
    size_t hlen = strlen(host);
    size_t plen = strlen(path);
    size_t klen = strlen(key);
    if (hlen == 0U || plen == 0U || path[0] != '/' || klen == 0U || klen > 64U) {
        return ISURUS_WSF_ERR_HANDSHAKE;
    }
    if (isurus_wsf_has_ctl(host, hlen) || isurus_wsf_has_ctl(path, plen) ||
        isurus_wsf_has_ctl(key, klen)) {
        return ISURUS_WSF_ERR_HANDSHAKE;
    }
    int n = snprintf(out, out_cap,
                     "GET %s HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Key: %s\r\n"
                     "Sec-WebSocket-Version: 13\r\n\r\n",
                     path, host, key);
    if (n < 0) return ISURUS_WSF_ERR_HANDSHAKE;
    if ((size_t)n >= out_cap) return ISURUS_WSF_ERR_BUF_TOO_SMALL;
    if (out_len) *out_len = (size_t)n;
    return ISURUS_WSF_OK;
}

static inline int isurus_wsf_parse_client_handshake(const char* req, size_t req_len,
                                                    char key_out[64]) {
    if (!req || !key_out || req_len < 16U) return ISURUS_WSF_ERR_BAD_ARG;
    /* Must start with "GET " and contain HTTP/1.1 on request line */
    size_t line_end = 0U;
    while (line_end + 1U < req_len && !(req[line_end] == '\r' && req[line_end + 1U] == '\n')) {
        line_end++;
    }
    if (line_end + 1U >= req_len) return ISURUS_WSF_ERR_INCOMPLETE;
    if (line_end < 14U || memcmp(req, "GET ", 4U) != 0) return ISURUS_WSF_ERR_HANDSHAKE;
    if (memcmp(req + line_end - 9U, " HTTP/1.1", 9U) != 0) return ISURUS_WSF_ERR_HANDSHAKE;

    const char* upg = NULL; size_t upg_len = 0U;
    const char* conn = NULL; size_t conn_len = 0U;
    const char* ver = NULL; size_t ver_len = 0U;
    const char* key = NULL; size_t key_len = 0U;

    if (!isurus_wsf_find_header(req, req_len, "Upgrade", &upg, &upg_len) ||
        !isurus_wsf_contains_ci_token(upg, upg_len, "websocket")) {
        return ISURUS_WSF_ERR_HANDSHAKE;
    }
    if (!isurus_wsf_find_header(req, req_len, "Connection", &conn, &conn_len) ||
        !isurus_wsf_contains_ci_token(conn, conn_len, "upgrade")) {
        return ISURUS_WSF_ERR_HANDSHAKE;
    }
    if (!isurus_wsf_find_header(req, req_len, "Sec-WebSocket-Version", &ver, &ver_len) ||
        ver_len != 2U || memcmp(ver, "13", 2U) != 0) {
        return ISURUS_WSF_ERR_HANDSHAKE;
    }
    if (!isurus_wsf_find_header(req, req_len, "Sec-WebSocket-Key", &key, &key_len) ||
        key_len == 0U || key_len >= 64U || isurus_wsf_has_ctl(key, key_len)) {
        return ISURUS_WSF_ERR_HANDSHAKE;
    }
    /* RFC 6455 section 4.2.1: key must decode to exactly 16 bytes */
    uint8_t decoded[48];
    size_t decoded_len = 0U;
    if (isurus_wsf_b64_decode(key, key_len, decoded, sizeof(decoded), &decoded_len) != ISURUS_WSF_OK ||
        decoded_len != 16U) {
        return ISURUS_WSF_ERR_HANDSHAKE;
    }
    memcpy(key_out, key, key_len);
    key_out[key_len] = '\0';
    return ISURUS_WSF_OK;
}

static inline int isurus_wsf_build_server_handshake(const char* client_key,
                                                    char* out, size_t out_cap, size_t* out_len) {
    if (!client_key || !out) return ISURUS_WSF_ERR_BAD_ARG;
    char accept[29];
    int rc = isurus_wsf_compute_accept(client_key, accept);
    if (rc != ISURUS_WSF_OK) return rc;
    static const char prefix[] =
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: ";
    static const char suffix[] = "\r\n\r\n";
    const size_t prefix_len = sizeof(prefix) - 1U;
    const size_t suffix_len = sizeof(suffix) - 1U;
    const size_t accept_len = strlen(accept);
    const size_t total_len = prefix_len + accept_len + suffix_len;
    if (total_len + 1U > out_cap) return ISURUS_WSF_ERR_BUF_TOO_SMALL;
    memcpy(out, prefix, prefix_len);
    memcpy(out + prefix_len, accept, accept_len);
    memcpy(out + prefix_len + accept_len, suffix, suffix_len);
    out[total_len] = '\0';
    if (out_len) *out_len = total_len;
    return ISURUS_WSF_OK;
}

static inline int isurus_wsf_verify_server_handshake(const char* resp, size_t resp_len,
                                                     const char* client_key) {
    if (!resp || !client_key || resp_len < 16U) return ISURUS_WSF_ERR_BAD_ARG;
    if (memcmp(resp, "HTTP/1.1 101", 12U) != 0) return ISURUS_WSF_ERR_HANDSHAKE;
    if (resp[12] != ' ' && resp[12] != '\r') return ISURUS_WSF_ERR_HANDSHAKE;

    const char* upg = NULL; size_t upg_len = 0U;
    const char* conn = NULL; size_t conn_len = 0U;
    const char* acc = NULL; size_t acc_len = 0U;

    if (!isurus_wsf_find_header(resp, resp_len, "Upgrade", &upg, &upg_len) ||
        !isurus_wsf_contains_ci_token(upg, upg_len, "websocket")) {
        return ISURUS_WSF_ERR_HANDSHAKE;
    }
    if (!isurus_wsf_find_header(resp, resp_len, "Connection", &conn, &conn_len) ||
        !isurus_wsf_contains_ci_token(conn, conn_len, "upgrade")) {
        return ISURUS_WSF_ERR_HANDSHAKE;
    }
    if (!isurus_wsf_find_header(resp, resp_len, "Sec-WebSocket-Accept", &acc, &acc_len) ||
        acc_len != 28U) {
        return ISURUS_WSF_ERR_HANDSHAKE;
    }
    char acc_z[29];
    memcpy(acc_z, acc, 28U);
    acc_z[28] = '\0';
    return isurus_wsf_verify_accept(client_key, acc_z) ? ISURUS_WSF_OK : ISURUS_WSF_ERR_HANDSHAKE;
}

/* ---------- Frame encoding & decoding (RFC 6455 section 5) ---------- */

static inline bool isurus_wsf_is_control_opcode(uint8_t op) {
    return (op & 0x08U) != 0U;
}

static inline bool isurus_wsf_is_valid_opcode(uint8_t op) {
    return op == ISURUS_WSF_OP_CONT || op == ISURUS_WSF_OP_TEXT ||
           op == ISURUS_WSF_OP_BINARY || op == ISURUS_WSF_OP_CLOSE ||
           op == ISURUS_WSF_OP_PING || op == ISURUS_WSF_OP_PONG;
}

static inline int isurus_wsf_encode_frame(uint8_t opcode, bool fin, bool masked,
                                          const uint8_t mask[4],
                                          const uint8_t* payload, size_t payload_len,
                                          uint8_t* out, size_t out_cap, size_t* out_len) {
    if (!out || !out_len) return ISURUS_WSF_ERR_BAD_ARG;
    if (!payload && payload_len > 0U) return ISURUS_WSF_ERR_BAD_ARG;
    if (masked && !mask) return ISURUS_WSF_ERR_BAD_ARG;
    if (!isurus_wsf_is_valid_opcode(opcode)) return ISURUS_WSF_ERR_PROTOCOL;
    if (isurus_wsf_is_control_opcode(opcode)) {
        if (!fin || payload_len > ISURUS_WSF_MAX_CONTROL_PAYLOAD) {
            return ISURUS_WSF_ERR_PROTOCOL;
        }
    }

    size_t hdr_len = 2U;
    if (payload_len <= 125U) {
        hdr_len = 2U;
    } else if (payload_len <= 65535U) {
        hdr_len = 4U;
    } else {
        hdr_len = 10U;
    }
    if (masked) hdr_len += 4U;

    if (out_cap < hdr_len || out_cap - hdr_len < payload_len) {
        return ISURUS_WSF_ERR_BUF_TOO_SMALL;
    }

    size_t pos = 0U;
    out[pos++] = (uint8_t)((fin ? 0x80U : 0x00U) | (opcode & 0x0FU));
    uint8_t mbit = masked ? 0x80U : 0x00U;
    if (payload_len <= 125U) {
        out[pos++] = (uint8_t)(mbit | (uint8_t)payload_len);
    } else if (payload_len <= 65535U) {
        out[pos++] = (uint8_t)(mbit | 126U);
        out[pos++] = (uint8_t)((payload_len >> 8U) & 0xFFU);
        out[pos++] = (uint8_t)(payload_len & 0xFFU);
    } else {
        uint64_t plen64 = (uint64_t)payload_len;
        out[pos++] = (uint8_t)(mbit | 127U);
        for (int i = 7; i >= 0; i--) {
            out[pos++] = (uint8_t)((plen64 >> (unsigned)(i * 8)) & 0xFFU);
        }
    }
    if (masked) {
        out[pos++] = mask[0];
        out[pos++] = mask[1];
        out[pos++] = mask[2];
        out[pos++] = mask[3];
    }
    for (size_t i = 0U; i < payload_len; i++) {
        uint8_t b = payload[i];
        if (masked) b = (uint8_t)(b ^ mask[i & 3U]);
        out[pos++] = b;
    }
    *out_len = pos;
    return ISURUS_WSF_OK;
}

static inline int isurus_wsf_encode_close(bool masked, const uint8_t mask[4],
                                          uint16_t code, const char* reason,
                                          uint8_t* out, size_t out_cap, size_t* out_len) {
    if (!isurus_wsf_is_valid_close_code(code)) return ISURUS_WSF_ERR_BAD_CLOSE;
    size_t rlen = reason ? strlen(reason) : 0U;
    if (rlen > 123U) return ISURUS_WSF_ERR_TOO_BIG;
    if (rlen > 0U && !isurus_wsf_is_valid_utf8((const uint8_t*)reason, rlen)) {
        return ISURUS_WSF_ERR_INVALID_UTF8;
    }
    uint8_t buf[125];
    buf[0] = (uint8_t)((code >> 8U) & 0xFFU);
    buf[1] = (uint8_t)(code & 0xFFU);
    if (rlen > 0U) memcpy(buf + 2U, reason, rlen);
    return isurus_wsf_encode_frame(ISURUS_WSF_OP_CLOSE, true, masked, mask,
                                   buf, 2U + rlen, out, out_cap, out_len);
}

static inline int isurus_wsf_parse_frame_header(const uint8_t* buf, size_t buf_len,
                                                isurus_wsf_role receiver_role,
                                                size_t max_payload,
                                                isurus_wsf_frame_header* hdr) {
    if (!buf || !hdr) return ISURUS_WSF_ERR_BAD_ARG;
    if (buf_len < 2U) return ISURUS_WSF_ERR_INCOMPLETE;

    uint8_t b0 = buf[0];
    uint8_t b1 = buf[1];
    uint8_t rsv = (uint8_t)((b0 >> 4U) & 0x07U);
    if (rsv != 0U) return ISURUS_WSF_ERR_PROTOCOL;

    bool fin = (b0 & 0x80U) != 0U;
    uint8_t opcode = (uint8_t)(b0 & 0x0FU);
    if (!isurus_wsf_is_valid_opcode(opcode)) return ISURUS_WSF_ERR_PROTOCOL;

    bool masked = (b1 & 0x80U) != 0U;
    if (receiver_role == ISURUS_WSF_ROLE_SERVER && !masked) return ISURUS_WSF_ERR_MASKING;
    if (receiver_role == ISURUS_WSF_ROLE_CLIENT && masked) return ISURUS_WSF_ERR_MASKING;

    uint64_t plen = (uint64_t)(b1 & 0x7FU);
    size_t off = 2U;
    if (plen == 126U) {
        if (buf_len < 4U) return ISURUS_WSF_ERR_INCOMPLETE;
        plen = ((uint64_t)buf[2] << 8U) | (uint64_t)buf[3];
        if (plen < 126U) return ISURUS_WSF_ERR_PROTOCOL; /* non-minimal */
        off = 4U;
    } else if (plen == 127U) {
        if (buf_len < 10U) return ISURUS_WSF_ERR_INCOMPLETE;
        if ((buf[2] & 0x80U) != 0U) return ISURUS_WSF_ERR_PROTOCOL; /* MSB must be 0 */
        plen = 0ULL;
        for (int i = 0; i < 8; i++) {
            plen = (plen << 8U) | (uint64_t)buf[2U + (size_t)i];
        }
        if (plen <= 65535ULL) return ISURUS_WSF_ERR_PROTOCOL; /* non-minimal */
        off = 10U;
    }

    if (isurus_wsf_is_control_opcode(opcode)) {
        if (!fin || plen > ISURUS_WSF_MAX_CONTROL_PAYLOAD) {
            return ISURUS_WSF_ERR_PROTOCOL;
        }
    }

    if (max_payload == 0U) max_payload = ISURUS_WSF_DEFAULT_MAX_PAYLOAD;
    if (plen > (uint64_t)max_payload) return ISURUS_WSF_ERR_TOO_BIG;

    memset(hdr->mask, 0, 4U);
    if (masked) {
        if (buf_len < off + 4U) return ISURUS_WSF_ERR_INCOMPLETE;
        memcpy(hdr->mask, buf + off, 4U);
        off += 4U;
    }

    if (buf_len - off < (size_t)plen) return ISURUS_WSF_ERR_INCOMPLETE;

    hdr->fin = fin;
    hdr->rsv = rsv;
    hdr->opcode = opcode;
    hdr->masked = masked;
    hdr->payload_len = plen;
    hdr->header_len = off;
    hdr->frame_len = off + (size_t)plen;
    return ISURUS_WSF_OK;
}

/* ---------- Connection state machine ---------- */

static inline void isurus_wsf_conn_init(isurus_wsf_conn* c, isurus_wsf_role role,
                                        size_t max_payload) {
    memset(c, 0, sizeof(*c));
    c->role = role;
    c->state = ISURUS_WSF_STATE_OPEN;
    c->max_payload = (max_payload == 0U) ? ISURUS_WSF_DEFAULT_MAX_PAYLOAD : max_payload;
}

static inline void isurus_wsf_conn_free(isurus_wsf_conn* c) {
    if (!c) return;
    free(c->frag_buf);
    c->frag_buf = NULL;
    c->frag_len = 0U;
    c->frag_cap = 0U;
    c->frag_active = false;
}

static inline int isurus_wsf_conn_initiate_close(isurus_wsf_conn* c, uint16_t code,
                                                 const char* reason, const uint8_t mask[4],
                                                 uint8_t* out, size_t out_cap, size_t* out_len) {
    if (!c || !out || !out_len) return ISURUS_WSF_ERR_BAD_ARG;
    if (c->state != ISURUS_WSF_STATE_OPEN) return ISURUS_WSF_ERR_CLOSED;
    bool masked = (c->role == ISURUS_WSF_ROLE_CLIENT);
    int rc = isurus_wsf_encode_close(masked, mask, code, reason, out, out_cap, out_len);
    if (rc != ISURUS_WSF_OK) return rc;
    c->state = ISURUS_WSF_STATE_CLOSING_SENT;
    c->close_code = code;
    c->close_code_set = true;
    size_t rlen = reason ? strlen(reason) : 0U;
    if (rlen > 123U) rlen = 123U;
    if (rlen > 0U) memcpy(c->close_reason, reason, rlen);
    c->close_reason[rlen] = '\0';
    return ISURUS_WSF_OK;
}

static inline int isurus_wsf_conn_frag_append(isurus_wsf_conn* c,
                                              const uint8_t* data, size_t len) {
    if (len == 0U) return ISURUS_WSF_OK;
    if (c->frag_len > c->max_payload || len > c->max_payload - c->frag_len) {
        return ISURUS_WSF_ERR_TOO_BIG;
    }
    size_t needed = c->frag_len + len;
    if (needed > c->frag_cap) {
        size_t new_cap = (c->frag_cap == 0U) ? 256U : c->frag_cap;
        while (new_cap < needed) {
            if (new_cap > c->max_payload / 2U) {
                new_cap = c->max_payload;
                break;
            }
            new_cap *= 2U;
        }
        uint8_t* grown = (uint8_t*)realloc(c->frag_buf, new_cap);
        if (!grown) return ISURUS_WSF_ERR_OOM;
        c->frag_buf = grown;
        c->frag_cap = new_cap;
    }
    memcpy(c->frag_buf + c->frag_len, data, len);
    c->frag_len += len;
    return ISURUS_WSF_OK;
}

/*
 * Feeds a single wire buffer into the connection state machine.
 * Handles:
 *   - masking validation (role-dependent)
 *   - fragmentation/continuation reassembly (interleaved control frames allowed)
 *   - UTF-8 validation on TEXT messages and CLOSE reasons
 *   - Ping -> auto-Pong reply written into reply_buf (reply_mask used if CLIENT)
 *   - Close handshake (including 1001 Going Away), writing echo Close into reply_buf
 */
static inline int isurus_wsf_conn_feed(isurus_wsf_conn* c,
                                       const uint8_t* in_buf, size_t in_len,
                                       const uint8_t reply_mask[4],
                                       uint8_t* reply_buf, size_t reply_cap,
                                       isurus_wsf_event* ev) {
    if (!c || !in_buf || !ev) return ISURUS_WSF_ERR_BAD_ARG;
    memset(ev, 0, sizeof(*ev));
    if (c->state == ISURUS_WSF_STATE_CLOSED) return ISURUS_WSF_ERR_CLOSED;

    isurus_wsf_frame_header hdr;
    int rc = isurus_wsf_parse_frame_header(in_buf, in_len, c->role, c->max_payload, &hdr);
    if (rc != ISURUS_WSF_OK) return rc;

    ev->bytes_consumed = hdr.frame_len;
    size_t plen = (size_t)hdr.payload_len;
    const uint8_t* raw_payload = in_buf + hdr.header_len;

    uint8_t* unmasked = NULL;
    if (plen > 0U) {
        unmasked = (uint8_t*)malloc(plen);
        if (!unmasked) return ISURUS_WSF_ERR_OOM;
        memcpy(unmasked, raw_payload, plen);
        if (hdr.masked) isurus_wsf_apply_mask(unmasked, plen, hdr.mask);
    }

    bool reply_masked = (c->role == ISURUS_WSF_ROLE_CLIENT);

    if (hdr.opcode == ISURUS_WSF_OP_PING) {
        ev->type = ISURUS_WSF_EVENT_PING;
        if (reply_buf && reply_cap > 0U) {
            rc = isurus_wsf_encode_frame(ISURUS_WSF_OP_PONG, true, reply_masked, reply_mask,
                                         unmasked, plen, reply_buf, reply_cap, &ev->reply_len);
            if (rc != ISURUS_WSF_OK) {
                free(unmasked);
                return rc;
            }
        }
        free(unmasked);
        return ISURUS_WSF_OK;
    }

    if (hdr.opcode == ISURUS_WSF_OP_PONG) {
        ev->type = ISURUS_WSF_EVENT_PONG;
        free(unmasked);
        return ISURUS_WSF_OK;
    }

    if (hdr.opcode == ISURUS_WSF_OP_CLOSE) {
        uint16_t code = ISURUS_WSF_CLOSE_NORMAL;
        char reason[124];
        reason[0] = '\0';
        if (plen == 1U) {
            free(unmasked);
            return ISURUS_WSF_ERR_BAD_CLOSE;
        }
        if (plen >= 2U) {
            code = (uint16_t)(((uint16_t)unmasked[0] << 8U) | (uint16_t)unmasked[1]);
            if (!isurus_wsf_is_valid_close_code(code)) {
                free(unmasked);
                return ISURUS_WSF_ERR_BAD_CLOSE;
            }
            size_t rlen = plen - 2U;
            if (rlen > 0U) {
                if (!isurus_wsf_is_valid_utf8(unmasked + 2U, rlen)) {
                    free(unmasked);
                    return ISURUS_WSF_ERR_INVALID_UTF8;
                }
                memcpy(reason, unmasked + 2U, rlen);
                reason[rlen] = '\0';
            }
        }
        free(unmasked);

        ev->type = ISURUS_WSF_EVENT_CLOSE;
        ev->close_code = code;
        memcpy(ev->close_reason, reason, sizeof(reason));
        c->close_code = code;
        c->close_code_set = true;
        memcpy(c->close_reason, reason, sizeof(reason));

        if (c->state == ISURUS_WSF_STATE_OPEN) {
            c->state = ISURUS_WSF_STATE_CLOSING_RECV;
            if (reply_buf && reply_cap > 0U) {
                rc = isurus_wsf_encode_close(reply_masked, reply_mask, code, reason,
                                             reply_buf, reply_cap, &ev->reply_len);
                if (rc != ISURUS_WSF_OK) return rc;
            }
            c->state = ISURUS_WSF_STATE_CLOSED;
        } else if (c->state == ISURUS_WSF_STATE_CLOSING_SENT) {
            c->state = ISURUS_WSF_STATE_CLOSED;
        }
        return ISURUS_WSF_OK;
    }

    /* Data frames: TEXT, BINARY, or CONTINUATION */
    if (hdr.opcode == ISURUS_WSF_OP_CONT) {
        if (!c->frag_active) {
            free(unmasked);
            return ISURUS_WSF_ERR_PROTOCOL;
        }
        rc = isurus_wsf_conn_frag_append(c, unmasked, plen);
        free(unmasked);
        if (rc != ISURUS_WSF_OK) return rc;
        if (!hdr.fin) return ISURUS_WSF_OK;

        if (c->frag_opcode == ISURUS_WSF_OP_TEXT &&
            !isurus_wsf_is_valid_utf8(c->frag_buf, c->frag_len)) {
            c->frag_active = false;
            c->frag_len = 0U;
            return ISURUS_WSF_ERR_INVALID_UTF8;
        }
        uint8_t* msg = (uint8_t*)malloc(c->frag_len + 1U);
        if (!msg) return ISURUS_WSF_ERR_OOM;
        if (c->frag_len > 0U) memcpy(msg, c->frag_buf, c->frag_len);
        msg[c->frag_len] = '\0';

        ev->type = ISURUS_WSF_EVENT_MESSAGE;
        ev->opcode = c->frag_opcode;
        ev->data = msg;
        ev->data_len = c->frag_len;
        c->frag_active = false;
        c->frag_len = 0U;
        return ISURUS_WSF_OK;
    }

    /* TEXT or BINARY start frame */
    if (c->frag_active) {
        free(unmasked);
        return ISURUS_WSF_ERR_PROTOCOL;
    }

    if (hdr.fin) {
        if (hdr.opcode == ISURUS_WSF_OP_TEXT && plen > 0U &&
            !isurus_wsf_is_valid_utf8(unmasked, plen)) {
            free(unmasked);
            return ISURUS_WSF_ERR_INVALID_UTF8;
        }
        uint8_t* msg = (uint8_t*)malloc(plen + 1U);
        if (!msg) {
            free(unmasked);
            return ISURUS_WSF_ERR_OOM;
        }
        if (plen > 0U) memcpy(msg, unmasked, plen);
        msg[plen] = '\0';
        free(unmasked);

        ev->type = ISURUS_WSF_EVENT_MESSAGE;
        ev->opcode = hdr.opcode;
        ev->data = msg;
        ev->data_len = plen;
        return ISURUS_WSF_OK;
    }

    /* Begin fragmented message */
    c->frag_active = true;
    c->frag_opcode = hdr.opcode;
    c->frag_len = 0U;
    rc = isurus_wsf_conn_frag_append(c, unmasked, plen);
    free(unmasked);
    if (rc != ISURUS_WSF_OK) {
        c->frag_active = false;
        c->frag_len = 0U;
        return rc;
    }
    return ISURUS_WSF_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_WS_FULL_H */
