#ifndef ISURUS_PG_DRIVER_H
#define ISURUS_PG_DRIVER_H

/*
 * PostgreSQL driver behind the `pg_pool` / `pg_exec` family of built-ins.
 *
 * - Extended query protocol only: the SQL text and the parameter values travel
 *   in separate messages. SQL text is never built from values.
 * - SCRAM-SHA-256 with server signature verification. MD5 and cleartext
 *   passwords only when the program opts in; cleartext without TLS only to a
 *   loopback address.
 * - Thread-safe bounded connection pool.
 * - Every socket operation has a deadline; every length read from the server is
 *   checked before it is used or allocated.
 *
 * Requires isurus_rt.h (SHA-256, HMAC, CSPRNG, zeroize, host policy) and
 * isurus_pg_wire.h (message encoders and decoders) before it.
 *
 * TLS needs -DISURUS_TLS_ENABLE_OPENSSL -lssl -lcrypto. Without it
 * tls=verify-full fails.
 */

#ifndef ISURUS_PG_WIRE_H
#include "isurus_pg_wire.h"
#endif

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  typedef SOCKET isurus_pgd_sock_t;
  #define ISURUS_PGD_NO_SOCK INVALID_SOCKET
#else
  #include <fcntl.h>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <poll.h>
  #include <pthread.h>
  #include <signal.h>
  #include <sys/socket.h>
  #include <sys/types.h>
  #include <time.h>
  #include <unistd.h>
  typedef int isurus_pgd_sock_t;
  #define ISURUS_PGD_NO_SOCK (-1)
#endif

#ifdef ISURUS_TLS_ENABLE_OPENSSL
  #include <openssl/err.h>
  #include <openssl/ssl.h>
  #include <openssl/x509v3.h>
#endif

#define ISURUS_PGD_ERR_CAP 512
#define ISURUS_PGD_MAX_POOLS 64
#define ISURUS_PGD_MAX_CONNS 256
#define ISURUS_PGD_MAX_SQL ((size_t)16u * 1024u * 1024u)
#define ISURUS_PGD_MAX_PARAM_BYTES ((size_t)256u * 1024u * 1024u)
#define ISURUS_PGD_HANDSHAKE_MSG_MAX (64u * 1024u)
#define ISURUS_PGD_MAX_SCRAM_ITER 1000000L
/* Statements each connection keeps prepared, and the longest text worth keeping. */
#define ISURUS_PGD_MAX_PREPARED 64
#define ISURUS_PGD_MAX_PREPARED_SQL 8192u

typedef struct {
    int max_conns;
    int64_t wait_ms;
    int64_t connect_ms;
    int64_t timeout_ms;
    size_t max_result_bytes;
    bool allow_md5;
    bool allow_cleartext;
    bool allow_no_auth;
    bool tls;
    bool prepare;
} isurus_pgd_opts;

typedef struct {
    char* host;
    char* user;
    char* db;
    char* password;
    char port[8];
    isurus_pgd_opts opt;
} isurus_pgd_config;

typedef struct {
    isurus_pgd_sock_t fd;
#ifdef ISURUS_TLS_ENABLE_OPENSSL
    SSL_CTX* ssl_ctx;
    SSL* ssl;
#endif
    bool broken;
    /* The server was sent the password itself (cleartext or MD5), so it could echo it. */
    bool sent_password;
    char tx; /* 'I' idle, 'T' in a transaction, 'E' failed transaction */
    int64_t deadline;
    uint8_t rbuf[16384];
    size_t rstart;
    size_t rend;
    uint8_t* msg;
    size_t msg_cap;
    /* SQL text of the server's prepared statement "s<index>", or NULL. */
    char* prepared[ISURUS_PGD_MAX_PREPARED];
    bool prepared_used[ISURUS_PGD_MAX_PREPARED]; /* the server may still have the name */
    int next_prepared; /* the one to replace next */
} isurus_pgd_conn;

typedef struct {
    size_t ncols;
    size_t nrows;
    size_t rows_cap;
    char** columns;
    char** cells; /* nrows * ncols, NULL means SQL NULL */
    int64_t affected;
} isurus_pgd_result;

/* ------------------------------------------------------------------------ */
/* Small helpers                                                             */

static inline void isurus_pgd_set_err(char* err, const char* msg) {
    snprintf(err, ISURUS_PGD_ERR_CAP, "pg: %s", msg);
}

static inline char* isurus_pgd_dup(const char* s, size_t n) {
    char* out = (char*)malloc(n + 1u);
    if (!out) return NULL;
    if (n) memcpy(out, s, n);
    out[n] = '\0';
    return out;
}

static inline int64_t isurus_pgd_now_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000L);
#endif
}

static inline void isurus_pgd_close_sock(isurus_pgd_sock_t fd) {
#ifdef _WIN32
    closesocket(fd);
#else
    close(fd);
#endif
}

/* 1 ready, 0 timed out, -1 error. */
static inline int isurus_pgd_wait_fd(isurus_pgd_sock_t fd, bool for_write, int64_t ms) {
    if (ms < 0) ms = 0;
    if (ms > 2000000000) ms = 2000000000;
#ifdef _WIN32
    fd_set set;
    fd_set exc;
    struct timeval tv;
    int n;
    FD_ZERO(&set);
    FD_ZERO(&exc);
    FD_SET(fd, &set);
    FD_SET(fd, &exc);
    tv.tv_sec = (long)(ms / 1000);
    tv.tv_usec = (long)((ms % 1000) * 1000);
    n = select(0, for_write ? NULL : &set, for_write ? &set : NULL, &exc, &tv);
    return n > 0 ? 1 : (n == 0 ? 0 : -1);
#else
    struct pollfd p;
    int64_t until = isurus_pgd_now_ms() + ms;
    for (;;) {
        int n;
        int64_t left = until - isurus_pgd_now_ms();
        p.fd = fd;
        p.events = (short)(for_write ? POLLOUT : POLLIN);
        p.revents = 0;
        n = poll(&p, 1, left > 0 ? (int)left : 0);
        if (n > 0) return 1;
        if (n == 0) return 0;
        if (errno != EINTR) return -1;
    }
#endif
}

static inline bool isurus_pgd_would_block(void) {
#ifdef _WIN32
    int e = WSAGetLastError();
    return e == WSAEWOULDBLOCK || e == WSAEINTR;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
#endif
}

/* ------------------------------------------------------------------------ */
/* Transport                                                                 */

#ifdef ISURUS_TLS_ENABLE_OPENSSL
/* OpenSSL writes with write(2), which raises SIGPIPE on a closed socket.
 * Block it around the call and discard the one this thread caused. */
typedef struct {
#if !defined(_WIN32) && !defined(__APPLE__)
    sigset_t old;
    bool was_pending;
#else
    int unused;
#endif
} isurus_pgd_pipe_guard;

static inline void isurus_pgd_pipe_block(isurus_pgd_pipe_guard* g) {
#if !defined(_WIN32) && !defined(__APPLE__)
    sigset_t set;
    sigset_t pending;
    sigemptyset(&set);
    sigaddset(&set, SIGPIPE);
    sigpending(&pending);
    g->was_pending = sigismember(&pending, SIGPIPE) == 1;
    pthread_sigmask(SIG_BLOCK, &set, &g->old);
#else
    g->unused = 0;
#endif
}

static inline void isurus_pgd_pipe_restore(isurus_pgd_pipe_guard* g) {
#if !defined(_WIN32) && !defined(__APPLE__)
    int saved = errno;
    if (!g->was_pending) {
        sigset_t set;
        struct timespec zero;
        sigemptyset(&set);
        sigaddset(&set, SIGPIPE);
        zero.tv_sec = 0;
        zero.tv_nsec = 0;
        while (sigtimedwait(&set, NULL, &zero) == -1 && errno == EINTR) {
        }
    }
    pthread_sigmask(SIG_SETMASK, &g->old, NULL);
    errno = saved;
#else
    (void)g;
#endif
}
#endif

/* Returns bytes moved (> 0), or -1 on error, close or deadline. */
static inline int isurus_pgd_io(isurus_pgd_conn* c, uint8_t* buf, size_t len, bool writing) {
    if (len > 1u << 20) len = 1u << 20;
    for (;;) {
        bool want_write = writing;
        int n;
#ifdef ISURUS_TLS_ENABLE_OPENSSL
        if (c->ssl) {
            isurus_pgd_pipe_guard guard;
            int reason;
            isurus_pgd_pipe_block(&guard);
            ERR_clear_error();
            n = writing ? SSL_write(c->ssl, buf, (int)len) : SSL_read(c->ssl, buf, (int)len);
            reason = n > 0 ? SSL_ERROR_NONE : SSL_get_error(c->ssl, n);
            isurus_pgd_pipe_restore(&guard);
            if (n > 0) return n;
            if (reason == SSL_ERROR_WANT_READ) want_write = false;
            else if (reason == SSL_ERROR_WANT_WRITE) want_write = true;
            else return -1;
        } else
#endif
        {
#ifdef _WIN32
            n = writing ? send(c->fd, (const char*)buf, (int)len, 0) : recv(c->fd, (char*)buf, (int)len, 0);
#else
#ifdef MSG_NOSIGNAL
            n = (int)(writing ? send(c->fd, buf, len, MSG_NOSIGNAL) : recv(c->fd, buf, len, 0));
#else
            n = (int)(writing ? send(c->fd, buf, len, 0) : recv(c->fd, buf, len, 0));
#endif
#endif
            if (n > 0) return n;
            if (n == 0 || !isurus_pgd_would_block()) return -1;
        }
        {
            int64_t left = c->deadline - isurus_pgd_now_ms();
            if (left <= 0 || isurus_pgd_wait_fd(c->fd, want_write, left) != 1) return -1;
        }
    }
}

static inline bool isurus_pgd_send_all(isurus_pgd_conn* c, const uint8_t* buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        int n = isurus_pgd_io(c, (uint8_t*)(uintptr_t)(buf + done), len - done, true);
        if (n <= 0) {
            c->broken = true;
            return false;
        }
        done += (size_t)n;
    }
    return true;
}

static inline bool isurus_pgd_recv_all(isurus_pgd_conn* c, uint8_t* out, size_t len) {
    size_t done = 0;
    while (done < len) {
        size_t have = c->rend - c->rstart;
        if (have > 0) {
            size_t take = have < len - done ? have : len - done;
            memcpy(out + done, c->rbuf + c->rstart, take);
            c->rstart += take;
            done += take;
            continue;
        }
        {
            int n = isurus_pgd_io(c, c->rbuf, sizeof(c->rbuf), false);
            if (n <= 0) {
                c->broken = true;
                return false;
            }
            c->rstart = 0;
            c->rend = (size_t)n;
        }
    }
    return true;
}

/* Reads one backend message. The payload stays valid until the next read. */
static inline bool isurus_pgd_read_msg(isurus_pgd_conn* c, size_t max_payload,
                                       isurus_pg_frame_t* f, char* err) {
    uint8_t hdr[5];
    uint32_t len;
    size_t plen;
    if (!isurus_pgd_recv_all(c, hdr, sizeof(hdr))) {
        isurus_pgd_set_err(err, "connection lost or timed out");
        return false;
    }
    len = isurus_pg_read_u32_be(hdr + 1);
    if (len < 4u || (size_t)(len - 4u) > max_payload) {
        c->broken = true;
        isurus_pgd_set_err(err, len < 4u ? "malformed message length from server"
                                         : "server message exceeds the size limit");
        return false;
    }
    plen = (size_t)(len - 4u);
    if (plen + 1u > c->msg_cap) {
        uint8_t* grown = (uint8_t*)realloc(c->msg, plen + 1u);
        if (!grown) {
            c->broken = true;
            isurus_pgd_set_err(err, "out of memory");
            return false;
        }
        c->msg = grown;
        c->msg_cap = plen + 1u;
    }
    if (plen && !isurus_pgd_recv_all(c, c->msg, plen)) {
        isurus_pgd_set_err(err, "connection lost or timed out inside a message");
        return false;
    }
    f->type = hdr[0];
    f->msg_len = len;
    f->payload = c->msg;
    f->payload_len = plen;
    f->total_len = plen + 5u;
    return true;
}

static inline void isurus_pgd_forget_prepared(isurus_pgd_conn* c) {
    int i;
    for (i = 0; i < ISURUS_PGD_MAX_PREPARED; i++) {
        free(c->prepared[i]);
        c->prepared[i] = NULL;
    }
    c->next_prepared = 0;
}

static inline void isurus_pgd_conn_free(isurus_pgd_conn* c) {
    if (!c) return;
    if (c->fd != ISURUS_PGD_NO_SOCK) {
        if (!c->broken) {
            static const uint8_t bye[5] = { 'X', 0, 0, 0, 4 };
            c->deadline = isurus_pgd_now_ms() + 200;
            (void)isurus_pgd_send_all(c, bye, sizeof(bye));
        }
#ifdef ISURUS_TLS_ENABLE_OPENSSL
        if (c->ssl) SSL_free(c->ssl);
        if (c->ssl_ctx) SSL_CTX_free(c->ssl_ctx);
#endif
        isurus_pgd_close_sock(c->fd);
    }
    isurus_pgd_forget_prepared(c);
    free(c->msg);
    free(c);
}

/* ------------------------------------------------------------------------ */
/* Base64, MD5, PBKDF2                                                       */

static inline size_t isurus_pgd_b64_encode(const uint8_t* src, size_t n, char* out) {
    static const char tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, o = 0;
    while (i < n) {
        size_t left = n - i;
        uint32_t v = (uint32_t)src[i] << 16;
        if (left > 1) v |= (uint32_t)src[i + 1] << 8;
        if (left > 2) v |= (uint32_t)src[i + 2];
        out[o++] = tab[(v >> 18) & 63u];
        out[o++] = tab[(v >> 12) & 63u];
        out[o++] = left > 1 ? tab[(v >> 6) & 63u] : '=';
        out[o++] = left > 2 ? tab[v & 63u] : '=';
        i += left > 2 ? 3 : left;
    }
    out[o] = '\0';
    return o;
}

/* Strict padded base64. Returns the decoded length or -1. */
static inline int isurus_pgd_b64_decode(const char* s, size_t n, uint8_t* out, size_t cap) {
    size_t i, o = 0;
    if (n == 0 || n % 4 != 0) return -1;
    for (i = 0; i < n; i += 4) {
        uint32_t v = 0;
        int k, pad = 0;
        for (k = 0; k < 4; k++) {
            char ch = s[i + (size_t)k];
            int d;
            if (ch >= 'A' && ch <= 'Z') d = ch - 'A';
            else if (ch >= 'a' && ch <= 'z') d = ch - 'a' + 26;
            else if (ch >= '0' && ch <= '9') d = ch - '0' + 52;
            else if (ch == '+') d = 62;
            else if (ch == '/') d = 63;
            else if (ch == '=' && i + 4 == n && k >= 2) { d = 0; pad++; }
            else return -1;
            if (pad && ch != '=') return -1;
            v = (v << 6) | (uint32_t)d;
        }
        for (k = 0; k < 3 - pad; k++) {
            if (o >= cap) return -1;
            out[o++] = (uint8_t)(v >> (16 - 8 * k));
        }
    }
    return (int)o;
}

/* MD5 (RFC 1321), only for servers that ask for md5 auth and programs that allow it. */
static inline void isurus_pgd_md5_block(uint32_t h[4], const uint8_t* p) {
    static const uint32_t K[64] = {
        0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
        0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu, 0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
        0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau, 0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
        0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu, 0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
        0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu, 0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
        0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u, 0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
        0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
        0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u, 0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u
    };
    static const uint8_t R[16] = { 7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21 };
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], m[16];
    int i;
    for (i = 0; i < 16; i++) {
        m[i] = (uint32_t)p[4 * i] | ((uint32_t)p[4 * i + 1] << 8) |
               ((uint32_t)p[4 * i + 2] << 16) | ((uint32_t)p[4 * i + 3] << 24);
    }
    for (i = 0; i < 64; i++) {
        uint32_t f, t;
        int g, s = R[(i / 16) * 4 + (i % 4)];
        if (i < 16) { f = (b & c) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
        else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
        else { f = c ^ (b | ~d); g = (7 * i) % 16; }
        t = d;
        d = c;
        c = b;
        f += a + K[i] + m[g];
        b += (f << s) | (f >> (32 - s));
        a = t;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
}

static inline void isurus_pgd_md5_hex(const uint8_t* a, size_t an, const uint8_t* b, size_t bn, char out[33]) {
    uint32_t h[4] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u };
    uint8_t block[64];
    size_t fill = 0, total = an + bn, i;
    uint64_t bits = (uint64_t)total * 8u;
    static const char hex[] = "0123456789abcdef";
    for (i = 0; i < total; i++) {
        block[fill++] = i < an ? a[i] : b[i - an];
        if (fill == 64) { isurus_pgd_md5_block(h, block); fill = 0; }
    }
    block[fill++] = 0x80u;
    if (fill > 56) {
        memset(block + fill, 0, 64 - fill);
        isurus_pgd_md5_block(h, block);
        fill = 0;
    }
    memset(block + fill, 0, 56 - fill);
    for (i = 0; i < 8; i++) block[56 + i] = (uint8_t)(bits >> (8 * i));
    isurus_pgd_md5_block(h, block);
    for (i = 0; i < 16; i++) {
        uint8_t v = (uint8_t)(h[i / 4] >> (8 * (i % 4)));
        out[2 * i] = hex[v >> 4];
        out[2 * i + 1] = hex[v & 15u];
    }
    out[32] = '\0';
    isurus_zeroize(block, sizeof(block));
}

/* PBKDF2-HMAC-SHA256 with a 32 byte output (one block). */
static inline void isurus_pgd_pbkdf2(const char* pw, const uint8_t* salt, size_t salt_len,
                                     long iter, uint8_t out[32]) {
    uint8_t first[256 + 4], u[32], next[32];
    long i;
    int k;
    memcpy(first, salt, salt_len);
    first[salt_len] = 0;
    first[salt_len + 1] = 0;
    first[salt_len + 2] = 0;
    first[salt_len + 3] = 1;
    isurus_hmac_sha256((const uint8_t*)pw, strlen(pw), first, salt_len + 4, u);
    memcpy(out, u, 32);
    for (i = 1; i < iter; i++) {
        isurus_hmac_sha256((const uint8_t*)pw, strlen(pw), u, 32, next);
        memcpy(u, next, 32);
        for (k = 0; k < 32; k++) out[k] ^= u[k];
    }
    isurus_zeroize(u, sizeof(u));
    isurus_zeroize(next, sizeof(next));
}

/* ------------------------------------------------------------------------ */
/* Server error text                                                         */

/* With SCRAM the server never learns the password, so `password` is NULL. */
static inline void isurus_pgd_server_error(const isurus_pg_frame_t* f, const char* password, char* err) {
    isurus_pg_error_t e;
    size_t i;
    if (isurus_pg_decode_error_or_notice(f, &e) != ISURUS_PG_OK) {
        isurus_pgd_set_err(err, "malformed error response from server");
        return;
    }
    snprintf(err, ISURUS_PGD_ERR_CAP, "pg: %.400s (SQLSTATE %.5s)",
             e.message ? e.message : "server error", e.code ? e.code : "?????");
    for (i = 0; err[i]; i++) {
        if ((unsigned char)err[i] < 0x20u || err[i] == 0x7f) err[i] = ' ';
    }
    if (password && password[0] && strstr(err, password)) {
        isurus_pgd_set_err(err, "server error (message withheld because it repeats the password)");
    }
}

/* ------------------------------------------------------------------------ */
/* Authentication                                                            */

static inline bool isurus_pgd_send_password(isurus_pgd_conn* c, const uint8_t* body, size_t len) {
    uint8_t stack[5];
    stack[0] = 'p';
    isurus_pg_write_u32_be(stack + 1, (uint32_t)(len + 4u));
    return isurus_pgd_send_all(c, stack, 5) && isurus_pgd_send_all(c, body, len);
}

typedef struct {
    char client_nonce[36];
    char first_bare[48];
    uint8_t server_signature[32];
} isurus_pgd_scram;

static inline bool isurus_pgd_scram_start(isurus_pgd_conn* c, isurus_pgd_scram* s,
                                          const isurus_pg_auth_t* auth, char* err) {
    isurus_pg_sasl_iter_t it;
    const char* mech = NULL;
    size_t mlen = 0, n;
    bool offered = false;
    uint8_t raw[18];
    uint8_t body[96];
    static const char name[] = "SCRAM-SHA-256";
    if (isurus_pg_sasl_iter_init(auth, &it) != ISURUS_PG_OK) return false;
    for (;;) {
        isurus_pg_status_t st = isurus_pg_sasl_iter_next(&it, &mech, &mlen);
        if (st == ISURUS_PG_NEED_MORE) break;
        if (st != ISURUS_PG_OK) {
            isurus_pgd_set_err(err, "malformed SASL mechanism list");
            return false;
        }
        if (mlen == sizeof(name) - 1 && memcmp(mech, name, mlen) == 0) offered = true;
    }
    if (!offered) {
        isurus_pgd_set_err(err, "server offers no supported SASL mechanism (need SCRAM-SHA-256)");
        return false;
    }
    isurus_csprng_fill(raw, sizeof(raw));
    isurus_pgd_b64_encode(raw, sizeof(raw), s->client_nonce);
    snprintf(s->first_bare, sizeof(s->first_bare), "n=,r=%s", s->client_nonce);
    n = sizeof(name); /* includes the NUL */
    memcpy(body, name, n);
    isurus_pg_write_u32_be(body + n, (uint32_t)(strlen(s->first_bare) + 3u));
    n += 4;
    memcpy(body + n, "n,,", 3);
    n += 3;
    memcpy(body + n, s->first_bare, strlen(s->first_bare));
    n += strlen(s->first_bare);
    if (!isurus_pgd_send_password(c, body, n)) {
        isurus_pgd_set_err(err, "connection lost during authentication");
        return false;
    }
    return true;
}

/* server-first-message: r=<nonce>,s=<salt>,i=<iterations> */
static inline bool isurus_pgd_scram_continue(isurus_pgd_conn* c, isurus_pgd_scram* s, const char* password,
                                             const uint8_t* data, size_t len, char* err) {
    char msg[1024];
    char auth_message[2560];
    char final_bare[640];
    char proof_b64[48];
    char reply[720];
    char *nonce, *salt_b64, *iter_s, *p, *end;
    uint8_t salt[256];
    uint8_t salted[32], client_key[32], stored_key[32], server_key[32], sig[32], proof[32];
    long iter;
    int salt_len, i, n;
    bool ok;
    if (len >= sizeof(msg) || memchr(data, 0, len)) goto malformed;
    memcpy(msg, data, len);
    msg[len] = '\0';
    if (strncmp(msg, "r=", 2) != 0) goto malformed;
    nonce = msg + 2;
    p = strchr(nonce, ',');
    if (!p || strncmp(p, ",s=", 3) != 0) goto malformed;
    *p = '\0';
    salt_b64 = p + 3;
    p = strchr(salt_b64, ',');
    if (!p || strncmp(p, ",i=", 3) != 0) goto malformed;
    *p = '\0';
    iter_s = p + 3;
    if (strlen(nonce) <= strlen(s->client_nonce) || strlen(nonce) > 512 ||
        strncmp(nonce, s->client_nonce, strlen(s->client_nonce)) != 0) {
        isurus_pgd_set_err(err, "SCRAM server nonce does not extend the client nonce");
        return false;
    }
    if (iter_s[0] < '1' || iter_s[0] > '9') goto malformed;
    iter = strtol(iter_s, &end, 10);
    if (*end != '\0' && *end != ',') goto malformed;
    if (iter > ISURUS_PGD_MAX_SCRAM_ITER) {
        isurus_pgd_set_err(err, "SCRAM iteration count is too large");
        return false;
    }
    salt_len = isurus_pgd_b64_decode(salt_b64, strlen(salt_b64), salt, sizeof(salt));
    if (salt_len <= 0) goto malformed;

    n = snprintf(final_bare, sizeof(final_bare), "c=biws,r=%s", nonce);
    if (n < 0 || (size_t)n >= sizeof(final_bare)) goto malformed;
    n = snprintf(auth_message, sizeof(auth_message), "%s,%.*s,%s", s->first_bare, (int)len, (const char*)data,
                 final_bare);
    if (n < 0 || (size_t)n >= sizeof(auth_message)) goto malformed;

    isurus_pgd_pbkdf2(password, salt, (size_t)salt_len, iter, salted);
    isurus_hmac_sha256(salted, 32, (const uint8_t*)"Client Key", 10, client_key);
    isurus_sha256(client_key, 32, stored_key);
    isurus_hmac_sha256(stored_key, 32, (const uint8_t*)auth_message, strlen(auth_message), sig);
    for (i = 0; i < 32; i++) proof[i] = (uint8_t)(client_key[i] ^ sig[i]);
    isurus_hmac_sha256(salted, 32, (const uint8_t*)"Server Key", 10, server_key);
    isurus_hmac_sha256(server_key, 32, (const uint8_t*)auth_message, strlen(auth_message), s->server_signature);
    isurus_pgd_b64_encode(proof, 32, proof_b64);
    snprintf(reply, sizeof(reply), "%s,p=%s", final_bare, proof_b64);
    ok = isurus_pgd_send_password(c, (const uint8_t*)reply, strlen(reply));
    isurus_zeroize(salted, sizeof(salted));
    isurus_zeroize(client_key, sizeof(client_key));
    isurus_zeroize(stored_key, sizeof(stored_key));
    isurus_zeroize(server_key, sizeof(server_key));
    isurus_zeroize(proof, sizeof(proof));
    isurus_zeroize(reply, sizeof(reply));
    if (!ok) isurus_pgd_set_err(err, "connection lost during authentication");
    return ok;
malformed:
    isurus_pgd_set_err(err, "malformed SCRAM message from server");
    return false;
}

static inline bool isurus_pgd_scram_verify(const isurus_pgd_scram* s, const uint8_t* data, size_t len, char* err) {
    uint8_t got[32];
    /* "v=" + 44 base64 characters for 32 bytes, optionally followed by extensions */
    if (len >= 46 && data[0] == 'v' && data[1] == '=' && (len == 46 || data[46] == ',') &&
        isurus_pgd_b64_decode((const char*)data + 2, 44, got, sizeof(got)) == 32 &&
        isurus_ct_eq_mem(got, s->server_signature, 32)) {
        return true;
    }
    isurus_pgd_set_err(err, "SCRAM server signature verification failed: the server does not know the password");
    return false;
}

static inline bool isurus_pgd_is_loopback(const struct sockaddr* sa) {
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in* in = (const struct sockaddr_in*)(const void*)sa;
        return (ntohl(in->sin_addr.s_addr) >> 24) == 127u;
    }
    if (sa->sa_family == AF_INET6) {
        static const uint8_t one[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        const struct sockaddr_in6* in6 = (const struct sockaddr_in6*)(const void*)sa;
        return memcmp(&in6->sin6_addr, one, 16) == 0;
    }
    return false;
}

/* ------------------------------------------------------------------------ */
/* Connect                                                                   */

static inline bool isurus_pgd_tcp_connect(isurus_pgd_conn* c, const isurus_pgd_config* cfg,
                                          bool* loopback, char* err) {
    struct addrinfo hints, *res = NULL, *rp;
#ifdef _WIN32
    static volatile LONG wsa_started = 0;
    if (InterlockedCompareExchange(&wsa_started, 1, 0) == 0) {
        WSADATA wsa;
        (void)WSAStartup(MAKEWORD(2, 2), &wsa);
    }
#endif
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(cfg->host, cfg->port, &hints, &res) != 0 || !res) {
        isurus_pgd_set_err(err, "cannot resolve the database host");
        return false;
    }
    for (rp = res; rp; rp = rp->ai_next) {
        isurus_pgd_sock_t fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        bool connected = false;
        if (fd == ISURUS_PGD_NO_SOCK) continue;
#ifdef _WIN32
        {
            u_long on = 1;
            (void)SetHandleInformation((HANDLE)fd, HANDLE_FLAG_INHERIT, 0);
            if (ioctlsocket(fd, FIONBIO, &on) != 0) {
                closesocket(fd);
                continue;
            }
        }
#else
        {
            int flags = fcntl(fd, F_GETFL, 0);
            (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
            if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
                close(fd);
                continue;
            }
        }
#ifdef SO_NOSIGPIPE
        {
            int one = 1;
            (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t)sizeof(one));
        }
#endif
#endif
        if (connect(fd, rp->ai_addr, (int)rp->ai_addrlen) == 0) {
            connected = true;
        } else {
#ifdef _WIN32
            bool pending = WSAGetLastError() == WSAEWOULDBLOCK;
#else
            bool pending = errno == EINPROGRESS || errno == EINTR;
#endif
            if (pending && isurus_pgd_wait_fd(fd, true, c->deadline - isurus_pgd_now_ms()) == 1) {
                int so_error = 0;
                socklen_t so_len = (socklen_t)sizeof(so_error);
                connected = getsockopt(fd, SOL_SOCKET, SO_ERROR, (char*)&so_error, &so_len) == 0 && so_error == 0;
            }
        }
        if (connected) {
            c->fd = fd;
            *loopback = isurus_pgd_is_loopback(rp->ai_addr);
            break;
        }
        isurus_pgd_close_sock(fd);
    }
    freeaddrinfo(res);
    if (c->fd == ISURUS_PGD_NO_SOCK) {
        isurus_pgd_set_err(err, "cannot connect to the database");
        return false;
    }
    return true;
}

static inline bool isurus_pgd_tls_start(isurus_pgd_conn* c, const isurus_pgd_config* cfg, char* err) {
#ifdef ISURUS_TLS_ENABLE_OPENSSL
    /* SSLRequest */
    static const uint8_t request[8] = { 0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f };
    uint8_t answer = 0;
    uint8_t ip[16];
    X509_VERIFY_PARAM* param;
    isurus_pgd_pipe_guard guard;
    bool is_ip;
    int ok;
    if (!isurus_pgd_send_all(c, request, sizeof(request)) || !isurus_pgd_recv_all(c, &answer, 1)) {
        isurus_pgd_set_err(err, "connection lost while asking for TLS");
        return false;
    }
    /* Bytes after the answer would be injected plaintext. */
    if (answer != 'S' || c->rstart != c->rend) {
        isurus_pgd_set_err(err, "server refused TLS");
        return false;
    }
    c->ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!c->ssl_ctx) goto fail;
    if (SSL_CTX_set_min_proto_version(c->ssl_ctx, TLS1_2_VERSION) != 1) goto fail;
    if (SSL_CTX_set_default_verify_paths(c->ssl_ctx) != 1) goto fail;
    SSL_CTX_set_verify(c->ssl_ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_mode(c->ssl_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    c->ssl = SSL_new(c->ssl_ctx);
    if (!c->ssl) goto fail;
    is_ip = inet_pton(AF_INET, cfg->host, ip) == 1 || inet_pton(AF_INET6, cfg->host, ip) == 1;
    param = SSL_get0_param(c->ssl);
    if (is_ip) {
        if (X509_VERIFY_PARAM_set1_ip_asc(param, cfg->host) != 1) goto fail;
    } else {
        if (SSL_set1_host(c->ssl, cfg->host) != 1) goto fail;
        (void)SSL_set_tlsext_host_name(c->ssl, cfg->host);
    }
    if (SSL_set_fd(c->ssl, (int)c->fd) != 1) goto fail;
    for (;;) {
        int reason;
        isurus_pgd_pipe_block(&guard);
        ERR_clear_error();
        ok = SSL_connect(c->ssl);
        reason = ok == 1 ? SSL_ERROR_NONE : SSL_get_error(c->ssl, ok);
        isurus_pgd_pipe_restore(&guard);
        if (ok == 1) return true;
        if (reason != SSL_ERROR_WANT_READ && reason != SSL_ERROR_WANT_WRITE) break;
        if (isurus_pgd_wait_fd(c->fd, reason == SSL_ERROR_WANT_WRITE, c->deadline - isurus_pgd_now_ms()) != 1) break;
    }
fail:
    isurus_pgd_set_err(err, "TLS handshake or certificate verification failed");
    return false;
#else
    (void)c;
    (void)cfg;
    isurus_pgd_set_err(err, "tls=verify-full needs a build with -DISURUS_TLS_ENABLE_OPENSSL -lssl -lcrypto");
    return false;
#endif
}

static inline bool isurus_pgd_startup(isurus_pgd_conn* c, const isurus_pgd_config* cfg, char* err) {
    enum { WAIT, PASSWORD_SENT, SASL_FIRST, SASL_FINAL, SASL_VERIFIED, AUTHED } state = WAIT;
    isurus_pgd_scram scram;
    isurus_pg_frame_t f;
    isurus_pg_param_kv_t utf8;
    uint8_t* out;
    size_t cap, len = 0;
    bool loopback = false, sent;
    int messages;

    if (!isurus_pgd_tcp_connect(c, cfg, &loopback, err)) return false;
    if (cfg->opt.tls && !isurus_pgd_tls_start(c, cfg, err)) return false;

    utf8.key = "client_encoding";
    utf8.value = "UTF8";
    cap = strlen(cfg->user) + strlen(cfg->db) + 128u;
    out = (uint8_t*)malloc(cap);
    if (!out) {
        isurus_pgd_set_err(err, "out of memory");
        return false;
    }
    if (isurus_pg_encode_startup(out, cap, &len, cfg->user, cfg->db, NULL, &utf8, 1) != ISURUS_PG_OK) {
        free(out);
        isurus_pgd_set_err(err, "cannot encode the startup message");
        return false;
    }
    sent = isurus_pgd_send_all(c, out, len);
    free(out);
    if (!sent) {
        isurus_pgd_set_err(err, "connection lost during startup");
        return false;
    }

    for (messages = 0; messages < 512; messages++) {
        if (!isurus_pgd_read_msg(c, ISURUS_PGD_HANDSHAKE_MSG_MAX, &f, err)) return false;
        if (f.type == ISURUS_PG_BE_ERROR_RESPONSE) {
            isurus_pgd_server_error(&f, c->sent_password ? cfg->password : NULL, err);
            return false;
        }
        if (f.type == ISURUS_PG_BE_NOTICE_RESPONSE) continue;
        if (f.type == ISURUS_PG_BE_AUTH) {
            isurus_pg_auth_t a;
            if (state == AUTHED || isurus_pg_decode_auth(&f, &a) != ISURUS_PG_OK) goto unexpected;
            if (a.auth_code == ISURUS_PG_AUTH_OK) {
                if (state == WAIT) {
                    if (cfg->password[0] && !cfg->opt.allow_no_auth) {
                        isurus_pgd_set_err(err, "server did not ask for the password; refusing (allow_no_auth=1 to permit)");
                        return false;
                    }
                } else if (state != PASSWORD_SENT && state != SASL_VERIFIED) {
                    goto unexpected;
                }
                state = AUTHED;
            } else if (a.auth_code == ISURUS_PG_AUTH_SASL) {
                if (state != WAIT) goto unexpected;
                if (!cfg->password[0]) goto no_password;
                if (!isurus_pgd_scram_start(c, &scram, &a, err)) return false;
                state = SASL_FIRST;
            } else if (a.auth_code == ISURUS_PG_AUTH_SASL_CONTINUE) {
                if (state != SASL_FIRST) goto unexpected;
                if (!isurus_pgd_scram_continue(c, &scram, cfg->password, a.data, a.data_len, err)) return false;
                state = SASL_FINAL;
            } else if (a.auth_code == ISURUS_PG_AUTH_SASL_FINAL) {
                if (state != SASL_FINAL) goto unexpected;
                if (!isurus_pgd_scram_verify(&scram, a.data, a.data_len, err)) return false;
                state = SASL_VERIFIED;
            } else if (a.auth_code == ISURUS_PG_AUTH_MD5) {
                char inner[33], outer[33], body[36];
                if (state != WAIT) goto unexpected;
                if (!cfg->opt.allow_md5) {
                    isurus_pgd_set_err(err, "server asks for MD5 authentication; refusing (allow_md5=1 to permit)");
                    return false;
                }
                if (!cfg->password[0]) goto no_password;
                isurus_pgd_md5_hex((const uint8_t*)cfg->password, strlen(cfg->password),
                                   (const uint8_t*)cfg->user, strlen(cfg->user), inner);
                isurus_pgd_md5_hex((const uint8_t*)inner, 32, a.md5_salt, 4, outer);
                snprintf(body, sizeof(body), "md5%s", outer);
                c->sent_password = true;
                sent = isurus_pgd_send_password(c, (const uint8_t*)body, strlen(body) + 1u);
                isurus_zeroize(inner, sizeof(inner));
                isurus_zeroize(body, sizeof(body));
                if (!sent) goto lost;
                state = PASSWORD_SENT;
            } else if (a.auth_code == ISURUS_PG_AUTH_CLEARTEXT) {
                bool encrypted = cfg->opt.tls;
                if (state != WAIT) goto unexpected;
                if (!cfg->opt.allow_cleartext || (!encrypted && !loopback)) {
                    isurus_pgd_set_err(err, !cfg->opt.allow_cleartext
                        ? "server asks for a cleartext password; refusing (allow_cleartext=1 to permit)"
                        : "refusing to send a cleartext password over an unencrypted non-loopback connection");
                    return false;
                }
                if (!cfg->password[0]) goto no_password;
                c->sent_password = true;
                if (!isurus_pgd_send_password(c, (const uint8_t*)cfg->password, strlen(cfg->password) + 1u)) goto lost;
                state = PASSWORD_SENT;
            } else {
                isurus_pgd_set_err(err, "server asks for an unsupported authentication method");
                return false;
            }
        } else if (f.type == ISURUS_PG_BE_PARAM_STATUS || f.type == ISURUS_PG_BE_BACKEND_KEY_DATA) {
            if (state != AUTHED) goto unexpected;
        } else if (f.type == ISURUS_PG_BE_READY_FOR_QUERY) {
            isurus_pg_ready_t ready;
            if (state != AUTHED || isurus_pg_decode_ready_for_query(&f, &ready) != ISURUS_PG_OK) goto unexpected;
            c->tx = ready.tx_status;
            return true;
        } else {
            goto unexpected;
        }
    }
unexpected:
    isurus_pgd_set_err(err, "unexpected or malformed message from server during startup");
    return false;
no_password:
    isurus_pgd_set_err(err, "server requires a password and none was given");
    return false;
lost:
    isurus_pgd_set_err(err, "connection lost during authentication");
    return false;
}

static inline isurus_pgd_conn* isurus_pgd_connect(const isurus_pgd_config* cfg, char* err) {
    isurus_pgd_conn* c = (isurus_pgd_conn*)calloc(1, sizeof(*c));
    if (!c) {
        isurus_pgd_set_err(err, "out of memory");
        return NULL;
    }
    c->fd = ISURUS_PGD_NO_SOCK;
    c->tx = 'I';
    c->deadline = isurus_pgd_now_ms() + cfg->opt.connect_ms;
    if (!isurus_pgd_startup(c, cfg, err)) {
        c->broken = true;
        isurus_pgd_conn_free(c);
        return NULL;
    }
    return c;
}

/* True when an idle connection can be reused: nothing to read and not closed. */
static inline bool isurus_pgd_conn_alive(isurus_pgd_conn* c) {
    if (c->broken || c->rstart != c->rend) return false;
    return isurus_pgd_wait_fd(c->fd, false, 0) == 0;
}

/* ------------------------------------------------------------------------ */
/* Statements                                                                */

static inline void isurus_pgd_result_free(isurus_pgd_result* r) {
    size_t i;
    if (r->columns) {
        for (i = 0; i < r->ncols; i++) free(r->columns[i]);
    }
    if (r->cells) {
        for (i = 0; i < r->nrows * r->ncols; i++) free(r->cells[i]);
    }
    free(r->columns);
    free(r->cells);
    memset(r, 0, sizeof(*r));
}

/* `name` is "" for a one-time statement. `parse` sends its text first; `replace`
 * also closes the statement that had the name. */
static inline bool isurus_pgd_send_statement(isurus_pgd_conn* c, const char* sql, size_t nparams,
                                             const char* const* params, const char* name,
                                             bool parse, bool replace, char* err) {
    size_t sql_len = strlen(sql), total = 0, cap, pos = 0, len = 0, i;
    isurus_pg_bind_param_t* binds = NULL;
    uint8_t* out = NULL;
    bool ok = false;
    if (sql_len > ISURUS_PGD_MAX_SQL) {
        isurus_pgd_set_err(err, "SQL text is too long");
        return false;
    }
    if (nparams > 65535u) {
        isurus_pgd_set_err(err, "too many parameters");
        return false;
    }
    binds = (isurus_pg_bind_param_t*)calloc(nparams ? nparams : 1u, sizeof(*binds));
    if (!binds) goto oom;
    for (i = 0; i < nparams; i++) {
        binds[i].data = (const uint8_t*)params[i];
        binds[i].len = params[i] ? strlen(params[i]) : 0;
        if (binds[i].len > ISURUS_PGD_MAX_PARAM_BYTES - total) {
            isurus_pgd_set_err(err, "parameters are too large");
            goto done;
        }
        total += binds[i].len;
    }
    cap = sql_len + total + nparams * 4u + 128u;
    out = (uint8_t*)malloc(cap);
    if (!out) goto oom;
    if (replace) {
        size_t n = strlen(name) + 1u;
        out[pos] = 'C';
        isurus_pg_write_u32_be(out + pos + 1, (uint32_t)(n + 5u));
        out[pos + 5] = 'S';
        memcpy(out + pos + 6, name, n);
        pos += n + 6u;
    }
    if (parse) {
        if (isurus_pg_encode_parse(out + pos, cap - pos, &len, name, sql, NULL, 0) != ISURUS_PG_OK) goto encode;
        pos += len;
    }
    if (isurus_pg_encode_bind(out + pos, cap - pos, &len, "", name, NULL, 0, binds, (uint16_t)nparams, NULL, 0)
        != ISURUS_PG_OK) goto encode;
    pos += len;
    if (isurus_pg_encode_describe(out + pos, cap - pos, &len, ISURUS_PG_DESCRIBE_PORTAL, "") != ISURUS_PG_OK) goto encode;
    pos += len;
    if (isurus_pg_encode_execute(out + pos, cap - pos, &len, "", 0) != ISURUS_PG_OK) goto encode;
    pos += len;
    if (isurus_pg_encode_sync(out + pos, cap - pos, &len) != ISURUS_PG_OK) goto encode;
    pos += len;
    ok = isurus_pgd_send_all(c, out, pos);
    if (!ok) isurus_pgd_set_err(err, "connection lost while sending the statement");
    goto done;
encode:
    isurus_pgd_set_err(err, "cannot encode the statement");
    goto done;
oom:
    isurus_pgd_set_err(err, "out of memory");
done:
    free(binds);
    free(out);
    return ok;
}

/* Copies a length-delimited server string. NUL bytes would truncate it, so they are rejected. */
static inline char* isurus_pgd_field(const uint8_t* data, size_t len) {
    if (len && memchr(data, 0, len)) return NULL;
    return isurus_pgd_dup((const char*)data, len);
}

/*
 * Runs one statement. A server error leaves the connection usable and returns
 * false. Protocol errors, timeouts and an oversized result set c->broken.
 */
static inline bool isurus_pgd_run_once(isurus_pgd_conn* c, const isurus_pgd_config* cfg, const char* sql,
                                       size_t nparams, const char* const* params,
                                       isurus_pgd_result* r, char* err, bool* stale) {
    isurus_pg_frame_t f;
    size_t used = 0;
    bool described = false, completed = false, failed = false;
    bool parse = true, replace = false;
    int slot = -1;
    char name[8] = "";

    *stale = false;
    memset(r, 0, sizeof(*r));
    if (c->broken) {
        isurus_pgd_set_err(err, "connection is broken");
        return false;
    }
    c->deadline = isurus_pgd_now_ms() + cfg->opt.timeout_ms;
    if (cfg->opt.prepare && strlen(sql) <= ISURUS_PGD_MAX_PREPARED_SQL) {
        for (slot = 0; slot < ISURUS_PGD_MAX_PREPARED; slot++) {
            if (c->prepared[slot] && strcmp(c->prepared[slot], sql) == 0) break;
        }
        parse = slot == ISURUS_PGD_MAX_PREPARED;
        if (parse) {
            slot = c->next_prepared;
            replace = c->prepared_used[slot];
        }
        snprintf(name, sizeof(name), "s%d", slot);
    }
    if (!isurus_pgd_send_statement(c, sql, nparams, params, name, parse, replace, err)) return false;

    for (;;) {
        size_t limit = cfg->opt.max_result_bytes + ISURUS_PGD_HANDSHAKE_MSG_MAX;
        if (!isurus_pgd_read_msg(c, limit, &f, err)) goto broken;
        if (isurus_pgd_now_ms() > c->deadline) {
            isurus_pgd_set_err(err, "statement timed out");
            goto broken;
        }
        switch (f.type) {
        case '3': /* CloseComplete */
            if (f.payload_len != 0 || !replace || failed || completed) goto malformed;
            replace = false;
            free(c->prepared[slot]);
            c->prepared[slot] = NULL;
            break;
        case '1': /* ParseComplete */
            if (f.payload_len != 0 || !parse || replace || failed || completed) goto malformed;
            parse = false;
            if (slot >= 0) {
                c->prepared_used[slot] = true;
                /* It stays prepared even if running it fails. */
                c->prepared[slot] = isurus_pgd_dup(sql, strlen(sql));
                if (!c->prepared[slot]) goto oom;
                c->next_prepared = (slot + 1) % ISURUS_PGD_MAX_PREPARED;
            }
            break;
        case '2': /* BindComplete */
        case 'n': /* NoData */
        case 'I': /* EmptyQueryResponse */
            if (f.payload_len != 0 || failed || completed) goto malformed;
            if (f.type == 'I') completed = true;
            break;
        case ISURUS_PG_BE_NOTICE_RESPONSE:
        case ISURUS_PG_BE_PARAM_STATUS:
        case 'A': /* NotificationResponse */
            break;
        case ISURUS_PG_BE_ERROR_RESPONSE: {
            isurus_pg_error_t e;
            if (failed) goto malformed;
            failed = true;
            isurus_pgd_server_error(&f, c->sent_password ? cfg->password : NULL, err);
            /* FATAL and PANIC end the session. */
            if (isurus_pg_decode_error_or_notice(&f, &e) != ISURUS_PG_OK) goto broken;
            if (e.severity_nonloc && (strcmp(e.severity_nonloc, "FATAL") == 0 ||
                                      strcmp(e.severity_nonloc, "PANIC") == 0)) goto broken;
            /* The statement was dropped by DISCARD or DEALLOCATE (26000), or a
             * schema change altered its result columns (0A000). */
            *stale = slot >= 0 && !parse && e.code &&
                     (strcmp(e.code, "26000") == 0 || strcmp(e.code, "0A000") == 0);
            break;
        }
        case ISURUS_PG_BE_ROW_DESCRIPTION: {
            isurus_pg_row_desc_iter_t it;
            isurus_pg_field_desc_t fd;
            size_t i;
            if (described || failed || completed) goto malformed;
            described = true;
            if (isurus_pg_row_desc_init(&f, &it) != ISURUS_PG_OK) goto malformed;
            used += f.payload_len + (size_t)it.num_fields * 16u;
            if (used > cfg->opt.max_result_bytes) goto too_big;
            r->columns = (char**)calloc(it.num_fields ? it.num_fields : 1u, sizeof(char*));
            if (!r->columns) goto oom;
            r->ncols = it.num_fields;
            for (i = 0; i < r->ncols; i++) {
                if (isurus_pg_row_desc_next(&it, &fd) != ISURUS_PG_OK) goto malformed;
                r->columns[i] = isurus_pgd_dup(fd.name, fd.name_len);
                if (!r->columns[i]) goto oom;
            }
            if (it.rem != 0) goto malformed;
            break;
        }
        case ISURUS_PG_BE_DATA_ROW: {
            isurus_pg_data_row_iter_t it;
            isurus_pg_bytes_t cell;
            size_t i, base;
            if (!described || failed || completed) goto malformed;
            if (isurus_pg_data_row_init(&f, &it) != ISURUS_PG_OK || it.num_cols != r->ncols) goto malformed;
            /* every row costs memory, even one with no columns */
            used += f.payload_len + 32u + r->ncols * 16u;
            if (used > cfg->opt.max_result_bytes) goto too_big;
            if (r->nrows == r->rows_cap) {
                size_t ncap = r->rows_cap ? r->rows_cap * 2u : 16u;
                size_t slots = ncap * (r->ncols ? r->ncols : 1u);
                char** grown = (char**)realloc(r->cells, slots * sizeof(char*));
                if (!grown) goto oom;
                r->cells = grown;
                r->rows_cap = ncap;
            }
            base = r->nrows * r->ncols;
            for (i = 0; i < r->ncols; i++) r->cells[base + i] = NULL;
            r->nrows++;
            for (i = 0; i < r->ncols; i++) {
                if (isurus_pg_data_row_next(&it, &cell) != ISURUS_PG_OK) goto malformed;
                if (!cell.is_null) {
                    r->cells[base + i] = isurus_pgd_field(cell.data, cell.len);
                    if (!r->cells[base + i]) goto malformed;
                }
            }
            if (it.rem != 0) goto malformed;
            break;
        }
        case ISURUS_PG_BE_COMMAND_COMPLETE: {
            isurus_pg_cmd_complete_t cc;
            const char* last;
            if (failed || completed) goto malformed;
            completed = true;
            if (isurus_pg_decode_cmd_complete(&f, &cc) != ISURUS_PG_OK) goto malformed;
            last = strrchr(cc.tag, ' ');
            r->affected = 0;
            if (last && last[1] >= '0' && last[1] <= '9') r->affected = (int64_t)strtoll(last + 1, NULL, 10);
            break;
        }
        case ISURUS_PG_BE_READY_FOR_QUERY: {
            isurus_pg_ready_t ready;
            if (isurus_pg_decode_ready_for_query(&f, &ready) != ISURUS_PG_OK) goto malformed;
            if (!failed && !completed) goto malformed;
            c->tx = ready.tx_status;
            if (c->msg_cap > (1u << 20)) {
                free(c->msg);
                c->msg = NULL;
                c->msg_cap = 0;
            }
            if (failed) {
                isurus_pgd_result_free(r);
                return false;
            }
            return true;
        }
        case 'G': /* CopyInResponse */
        case 'H': /* CopyOutResponse */
        case 'W': /* CopyBothResponse */
            isurus_pgd_set_err(err, "COPY is not supported");
            goto broken;
        default:
            goto malformed;
        }
    }
too_big:
    isurus_pgd_set_err(err, "result exceeds max_result_bytes");
    goto broken;
oom:
    isurus_pgd_set_err(err, "out of memory");
    goto broken;
malformed:
    isurus_pgd_set_err(err, "malformed or unexpected message from server");
broken:
    c->broken = true;
    isurus_pgd_result_free(r);
    return false;
}

static inline bool isurus_pgd_run(isurus_pgd_conn* c, const isurus_pgd_config* cfg, const char* sql,
                                  size_t nparams, const char* const* params,
                                  isurus_pgd_result* r, char* err) {
    bool stale, idle = c->tx == 'I';
    if (isurus_pgd_run_once(c, cfg, sql, nparams, params, r, err, &stale)) return true;
    if (!stale) return false;
    isurus_pgd_forget_prepared(c);
    /* Only a statement on its own can be run again: a transaction has failed. */
    if (c->broken || !idle || c->tx != 'I') return false;
    return isurus_pgd_run_once(c, cfg, sql, nparams, params, r, err, &stale);
}

/* ------------------------------------------------------------------------ */
/* Pool                                                                      */

enum { ISURUS_PGD_EMPTY = 0, ISURUS_PGD_IDLE, ISURUS_PGD_LEASED };

typedef struct {
    int state;
    bool busy;     /* a thread is doing I/O on conn */
    uint64_t lease; /* serial of the current holder's handle */
    isurus_pgd_conn* conn;
} isurus_pgd_slot;

typedef struct {
    uint64_t serial;
    bool closed;
    int users; /* threads inside a pool function */
    isurus_pgd_config cfg; /* immutable after creation */
    isurus_pgd_slot* slots;
} isurus_pgd_pool;

static isurus_pgd_pool* isurus_pgd_pools[ISURUS_PGD_MAX_POOLS];
static uint64_t isurus_pgd_serial = 0;

#ifdef _WIN32
static SRWLOCK isurus_pgd_mu = SRWLOCK_INIT;
static CONDITION_VARIABLE isurus_pgd_cv = CONDITION_VARIABLE_INIT;
static inline void isurus_pgd_lock(void) { AcquireSRWLockExclusive(&isurus_pgd_mu); }
static inline void isurus_pgd_unlock(void) { ReleaseSRWLockExclusive(&isurus_pgd_mu); }
static inline void isurus_pgd_signal(void) { WakeAllConditionVariable(&isurus_pgd_cv); }
static inline void isurus_pgd_sleep(int64_t ms) {
    (void)SleepConditionVariableSRW(&isurus_pgd_cv, &isurus_pgd_mu, (DWORD)ms, 0);
}
#else
static pthread_mutex_t isurus_pgd_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t isurus_pgd_cv = PTHREAD_COND_INITIALIZER;
static inline void isurus_pgd_lock(void) { pthread_mutex_lock(&isurus_pgd_mu); }
static inline void isurus_pgd_unlock(void) { pthread_mutex_unlock(&isurus_pgd_mu); }
static inline void isurus_pgd_signal(void) { pthread_cond_broadcast(&isurus_pgd_cv); }
static inline void isurus_pgd_sleep(int64_t ms) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return;
    ts.tv_sec += (time_t)(ms / 1000);
    ts.tv_nsec += (long)(ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }
    (void)pthread_cond_timedwait(&isurus_pgd_cv, &isurus_pgd_mu, &ts);
}
#endif

/*
 * A handle is serial << 16 | pool index << 9 | slot << 1 | is_conn. Serials are
 * never reused, so a stale handle is rejected instead of reaching another
 * connection.
 */
static inline int64_t isurus_pgd_handle(uint64_t serial, int pool, int slot, bool is_conn) {
    return (int64_t)((serial << 16) | ((uint64_t)pool << 9) | ((uint64_t)slot << 1) | (is_conn ? 1u : 0u));
}

/* Lock held. Returns the pool for a pool or connection handle. */
static inline isurus_pgd_pool* isurus_pgd_find(int64_t h, int* pool_index, int* slot) {
    int p = (int)(((uint64_t)h >> 9) & 127u);
    int s = (int)(((uint64_t)h >> 1) & 255u);
    uint64_t serial = (uint64_t)h >> 16;
    isurus_pgd_pool* pool;
    if (h <= 0 || p >= ISURUS_PGD_MAX_POOLS) return NULL;
    pool = isurus_pgd_pools[p];
    if (!pool) return NULL;
    if (h & 1) {
        if (s >= pool->cfg.opt.max_conns || pool->slots[s].state != ISURUS_PGD_LEASED ||
            pool->slots[s].lease != serial) return NULL;
    } else if (pool->serial != serial || pool->closed) {
        return NULL;
    }
    *pool_index = p;
    *slot = s;
    return pool;
}

static inline void isurus_pgd_config_free(isurus_pgd_config* cfg) {
    if (cfg->password) isurus_zeroize(cfg->password, strlen(cfg->password));
    free(cfg->password);
    free(cfg->host);
    free(cfg->user);
    free(cfg->db);
    memset(cfg, 0, sizeof(*cfg));
}

/* Lock held. Frees a closed pool once nothing refers to it. */
static inline void isurus_pgd_maybe_free(int index) {
    isurus_pgd_pool* pool = isurus_pgd_pools[index];
    int i;
    if (!pool || !pool->closed || pool->users > 0) return;
    for (i = 0; i < pool->cfg.opt.max_conns; i++) {
        if (pool->slots[i].state != ISURUS_PGD_EMPTY) return;
    }
    isurus_pgd_pools[index] = NULL;
    isurus_pgd_config_free(&pool->cfg);
    free(pool->slots);
    free(pool);
}

static inline bool isurus_pgd_parse_int(const char* v, size_t n, int64_t lo, int64_t hi, int64_t* out) {
    int64_t x = 0;
    size_t i;
    if (n == 0 || n > 12) return false;
    for (i = 0; i < n; i++) {
        if (v[i] < '0' || v[i] > '9') return false;
        x = x * 10 + (v[i] - '0');
    }
    if (x < lo || x > hi) return false;
    *out = x;
    return true;
}

/* "key=value" words separated by spaces or commas. An unknown key is an error. */
static inline bool isurus_pgd_parse_options(const char* s, isurus_pgd_opts* o, char* err) {
    o->max_conns = 4;
    o->wait_ms = 5000;
    o->connect_ms = 5000;
    o->timeout_ms = 30000;
    o->max_result_bytes = (size_t)16u * 1024u * 1024u;
    o->allow_md5 = false;
    o->allow_cleartext = false;
    o->allow_no_auth = false;
    o->tls = false;
    o->prepare = true;
    while (*s) {
        const char *key, *val;
        size_t klen, vlen;
        int64_t n = 0;
        bool ok = false;
        while (*s == ' ' || *s == ',') s++;
        if (!*s) break;
        key = s;
        while (*s && *s != '=' && *s != ' ' && *s != ',') s++;
        klen = (size_t)(s - key);
        if (*s != '=') goto bad;
        val = ++s;
        while (*s && *s != ' ' && *s != ',') s++;
        vlen = (size_t)(s - val);
#define ISURUS_PGD_KEY(name) (klen == sizeof(name) - 1 && memcmp(key, name, klen) == 0)
        if (ISURUS_PGD_KEY("max")) {
            ok = isurus_pgd_parse_int(val, vlen, 1, ISURUS_PGD_MAX_CONNS, &n);
            o->max_conns = (int)n;
        } else if (ISURUS_PGD_KEY("wait_ms")) {
            ok = isurus_pgd_parse_int(val, vlen, 0, 86400000, &o->wait_ms);
        } else if (ISURUS_PGD_KEY("connect_ms")) {
            ok = isurus_pgd_parse_int(val, vlen, 1, 86400000, &o->connect_ms);
        } else if (ISURUS_PGD_KEY("timeout_ms")) {
            ok = isurus_pgd_parse_int(val, vlen, 1, 86400000, &o->timeout_ms);
        } else if (ISURUS_PGD_KEY("max_result_bytes")) {
            ok = isurus_pgd_parse_int(val, vlen, 1, 1073741824, &n);
            o->max_result_bytes = (size_t)n;
        } else if (ISURUS_PGD_KEY("allow_md5")) {
            ok = isurus_pgd_parse_int(val, vlen, 0, 1, &n);
            o->allow_md5 = n == 1;
        } else if (ISURUS_PGD_KEY("allow_cleartext")) {
            ok = isurus_pgd_parse_int(val, vlen, 0, 1, &n);
            o->allow_cleartext = n == 1;
        } else if (ISURUS_PGD_KEY("allow_no_auth")) {
            ok = isurus_pgd_parse_int(val, vlen, 0, 1, &n);
            o->allow_no_auth = n == 1;
        } else if (ISURUS_PGD_KEY("prepare")) {
            ok = isurus_pgd_parse_int(val, vlen, 0, 1, &n);
            o->prepare = n == 1;
        } else if (ISURUS_PGD_KEY("tls")) {
            if (vlen == 3 && memcmp(val, "off", 3) == 0) {
                o->tls = false;
                ok = true;
            } else if (vlen == 11 && memcmp(val, "verify-full", 11) == 0) {
                o->tls = true;
                ok = true;
            }
        }
#undef ISURUS_PGD_KEY
        if (!ok) goto bad;
    }
    return true;
bad:
    isurus_pgd_set_err(err, "invalid pool option (known: max wait_ms connect_ms timeout_ms max_result_bytes "
                            "allow_md5 allow_cleartext allow_no_auth prepare tls=off|verify-full)");
    return false;
}

/* Lock held, slot reserved (LEASED, busy). Releases the lock around connect. */
static inline bool isurus_pgd_fill_slot(isurus_pgd_pool* pool, int s, char* err) {
    isurus_pgd_conn* c;
    isurus_pgd_unlock();
    c = isurus_pgd_connect(&pool->cfg, err);
    isurus_pgd_lock();
    if (!c) {
        pool->slots[s].state = ISURUS_PGD_EMPTY;
        pool->slots[s].busy = false;
        isurus_pgd_signal();
        return false;
    }
    pool->slots[s].conn = c;
    return true;
}

/* Lock held. Leases a connection, waiting up to wait_ms. Returns the slot or -1. */
static inline int isurus_pgd_lease(isurus_pgd_pool* pool, char* err) {
    int64_t until = isurus_pgd_now_ms() + pool->cfg.opt.wait_ms;
    for (;;) {
        int i, empty = -1;
        int64_t left;
        if (pool->closed) {
            isurus_pgd_set_err(err, "pool is closed");
            return -1;
        }
        for (i = 0; i < pool->cfg.opt.max_conns; i++) {
            isurus_pgd_slot* slot = &pool->slots[i];
            if (slot->state == ISURUS_PGD_IDLE) {
                if (isurus_pgd_conn_alive(slot->conn)) {
                    slot->state = ISURUS_PGD_LEASED;
                    slot->busy = false;
                    slot->lease = ++isurus_pgd_serial;
                    return i;
                }
                slot->conn->broken = true;
                isurus_pgd_conn_free(slot->conn);
                slot->conn = NULL;
                slot->state = ISURUS_PGD_EMPTY;
            }
            if (slot->state == ISURUS_PGD_EMPTY && empty < 0) empty = i;
        }
        if (empty >= 0) {
            isurus_pgd_slot* slot = &pool->slots[empty];
            slot->state = ISURUS_PGD_LEASED;
            slot->busy = true;
            slot->lease = 0; /* no handle can name it yet */
            if (!isurus_pgd_fill_slot(pool, empty, err)) return -1;
            slot->busy = false;
            slot->lease = ++isurus_pgd_serial;
            if (pool->closed) {
                isurus_pgd_conn_free(slot->conn);
                slot->conn = NULL;
                slot->state = ISURUS_PGD_EMPTY;
                isurus_pgd_set_err(err, "pool is closed");
                return -1;
            }
            return empty;
        }
        left = until - isurus_pgd_now_ms();
        if (left <= 0) {
            isurus_pgd_set_err(err, "timed out waiting for a pooled connection");
            return -1;
        }
        isurus_pgd_sleep(left < 100 ? left : 100);
    }
}

/*
 * Lock held, the caller holds the slot. Rolls back an open transaction and
 * returns the connection to the pool, or closes it.
 */
static inline void isurus_pgd_give_back(isurus_pgd_pool* pool, int s) {
    isurus_pgd_slot* slot = &pool->slots[s];
    isurus_pgd_conn* c = slot->conn;
    slot->lease = 0;
    slot->busy = true;
    if (!c->broken && !pool->closed && c->tx != 'I') {
        isurus_pgd_result r;
        char ignored[ISURUS_PGD_ERR_CAP];
        isurus_pgd_unlock();
        if (!isurus_pgd_run(c, &pool->cfg, "ROLLBACK", 0, NULL, &r, ignored) || c->tx != 'I') c->broken = true;
        isurus_pgd_result_free(&r);
        isurus_pgd_lock();
    }
    slot->busy = false;
    if (c->broken || pool->closed) {
        isurus_pgd_conn_free(c);
        slot->conn = NULL;
        slot->state = ISURUS_PGD_EMPTY;
    } else {
        slot->state = ISURUS_PGD_IDLE;
    }
    isurus_pgd_signal();
}

static inline int64_t isurus_pgd_pool_open(const char* host, int64_t port, const char* user, const char* db,
                                           const char* password, const char* options, char* err) {
    isurus_pgd_pool* pool;
    int64_t handle;
    int p, s;
    if (!host || !host[0] || !user || !user[0] || !db || !db[0] || port < 1 || port > 65535) {
        isurus_pgd_set_err(err, "host, port, user and database are required");
        return 0;
    }
    if (!isurus_policy_host_allowed(host)) {
        isurus_pgd_set_err(err, "host is not in [policy].allow_hosts");
        return 0;
    }
    if ((password && strlen(password) > 1024) || strlen(user) > 1024 || strlen(db) > 1024 || strlen(host) > 1024) {
        isurus_pgd_set_err(err, "connection parameter is too long");
        return 0;
    }
    pool = (isurus_pgd_pool*)calloc(1, sizeof(*pool));
    if (!pool) {
        isurus_pgd_set_err(err, "out of memory");
        return 0;
    }
    if (!isurus_pgd_parse_options(options ? options : "", &pool->cfg.opt, err)) {
        free(pool);
        return 0;
    }
    pool->cfg.host = isurus_pgd_dup(host, strlen(host));
    pool->cfg.user = isurus_pgd_dup(user, strlen(user));
    pool->cfg.db = isurus_pgd_dup(db, strlen(db));
    pool->cfg.password = isurus_pgd_dup(password ? password : "", password ? strlen(password) : 0);
    snprintf(pool->cfg.port, sizeof(pool->cfg.port), "%d", (int)port);
    pool->slots = (isurus_pgd_slot*)calloc((size_t)pool->cfg.opt.max_conns, sizeof(*pool->slots));
    if (!pool->cfg.host || !pool->cfg.user || !pool->cfg.db || !pool->cfg.password || !pool->slots) {
        isurus_pgd_set_err(err, "out of memory");
        isurus_pgd_config_free(&pool->cfg);
        free(pool->slots);
        free(pool);
        return 0;
    }
    isurus_pgd_lock();
    for (p = 0; p < ISURUS_PGD_MAX_POOLS && isurus_pgd_pools[p]; p++) {
    }
    if (p == ISURUS_PGD_MAX_POOLS) {
        isurus_pgd_unlock();
        isurus_pgd_set_err(err, "too many pools");
        isurus_pgd_config_free(&pool->cfg);
        free(pool->slots);
        free(pool);
        return 0;
    }
    pool->serial = ++isurus_pgd_serial;
    pool->users = 1;
    isurus_pgd_pools[p] = pool;
    handle = isurus_pgd_handle(pool->serial, p, 0, false);
    /* Connect once now so that bad settings fail here. */
    s = isurus_pgd_lease(pool, err);
    if (s >= 0) isurus_pgd_give_back(pool, s);
    else pool->closed = true;
    pool->users--;
    isurus_pgd_maybe_free(p);
    isurus_pgd_unlock();
    return s >= 0 ? handle : 0;
}

static inline bool isurus_pgd_pool_close(int64_t h) {
    isurus_pgd_pool* pool;
    int p, s, i;
    isurus_pgd_lock();
    pool = isurus_pgd_find(h, &p, &s);
    if (!pool || (h & 1)) {
        isurus_pgd_unlock();
        return false;
    }
    pool->closed = true;
    for (i = 0; i < pool->cfg.opt.max_conns; i++) {
        if (pool->slots[i].state == ISURUS_PGD_IDLE) {
            isurus_pgd_conn_free(pool->slots[i].conn);
            pool->slots[i].conn = NULL;
            pool->slots[i].state = ISURUS_PGD_EMPTY;
        }
    }
    isurus_pgd_signal();
    isurus_pgd_maybe_free(p);
    isurus_pgd_unlock();
    return true;
}

static inline int64_t isurus_pgd_acquire(int64_t h, char* err) {
    isurus_pgd_pool* pool;
    int64_t out = 0;
    int p, s;
    isurus_pgd_lock();
    pool = isurus_pgd_find(h, &p, &s);
    if (!pool || (h & 1)) {
        isurus_pgd_unlock();
        isurus_pgd_set_err(err, "invalid or closed pool handle");
        return 0;
    }
    pool->users++;
    s = isurus_pgd_lease(pool, err);
    if (s >= 0) out = isurus_pgd_handle(pool->slots[s].lease, p, s, true);
    pool->users--;
    isurus_pgd_maybe_free(p);
    isurus_pgd_unlock();
    return out;
}

static inline bool isurus_pgd_release(int64_t h) {
    isurus_pgd_pool* pool;
    int p, s;
    isurus_pgd_lock();
    pool = isurus_pgd_find(h, &p, &s);
    if (!pool || !(h & 1) || pool->slots[s].busy) {
        isurus_pgd_unlock();
        return false;
    }
    pool->users++;
    isurus_pgd_give_back(pool, s);
    pool->users--;
    isurus_pgd_maybe_free(p);
    isurus_pgd_unlock();
    return true;
}

enum { ISURUS_PGD_EXEC = 0, ISURUS_PGD_BEGIN, ISURUS_PGD_COMMIT, ISURUS_PGD_ROLLBACK };

/*
 * Runs a statement on a connection handle, or on a pool handle by leasing a
 * connection for this one statement.
 */
static inline bool isurus_pgd_exec(int64_t h, int op, const char* sql, size_t nparams,
                                   const char* const* params, isurus_pgd_result* r, char* err) {
    isurus_pgd_pool* pool;
    isurus_pgd_conn* c;
    int p, s;
    bool ok = false, is_conn = (h & 1) != 0;
    memset(r, 0, sizeof(*r));
    isurus_pgd_lock();
    pool = isurus_pgd_find(h, &p, &s);
    if (!pool) {
        isurus_pgd_unlock();
        isurus_pgd_set_err(err, "invalid, closed or released handle");
        return false;
    }
    if (op != ISURUS_PGD_EXEC && !is_conn) {
        isurus_pgd_unlock();
        isurus_pgd_set_err(err, "a transaction needs a connection from pg_acquire");
        return false;
    }
    pool->users++;
    if (is_conn) {
        if (pool->slots[s].busy) {
            isurus_pgd_set_err(err, "connection is in use by another thread");
            goto out;
        }
    } else {
        s = isurus_pgd_lease(pool, err);
        if (s < 0) goto out;
    }
    c = pool->slots[s].conn;
    pool->slots[s].busy = true;
    isurus_pgd_unlock();

    if (c->broken) {
        isurus_pgd_set_err(err, "connection is broken");
    } else if (op == ISURUS_PGD_BEGIN && c->tx != 'I') {
        isurus_pgd_set_err(err, "a transaction is already open");
    } else if (op == ISURUS_PGD_COMMIT && c->tx == 'I') {
        isurus_pgd_set_err(err, "no transaction is open");
    } else if (op == ISURUS_PGD_COMMIT && c->tx == 'E') {
        /* The server would answer COMMIT with a silent rollback. */
        if (!isurus_pgd_run(c, &pool->cfg, "ROLLBACK", 0, NULL, r, err) || c->tx != 'I') c->broken = true;
        isurus_pgd_set_err(err, "the transaction had failed and was rolled back");
    } else if (op == ISURUS_PGD_ROLLBACK && c->tx == 'I') {
        ok = true;
    } else {
        ok = isurus_pgd_run(c, &pool->cfg, sql, nparams, params, r, err);
    }
    if (ok && !is_conn && c->tx != 'I') {
        ok = false;
        isurus_pgd_result_free(r);
        isurus_pgd_set_err(err, "statement left a transaction open on a pool handle; use pg_acquire");
    }

    isurus_pgd_lock();
    pool->slots[s].busy = false;
    if (!is_conn) isurus_pgd_give_back(pool, s);
out:
    pool->users--;
    isurus_pgd_maybe_free(p);
    isurus_pgd_unlock();
    return ok;
}

#endif /* ISURUS_PG_DRIVER_H */
