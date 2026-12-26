/*
 * runtime/isurus_tls_server_live.h
 * Wave 16 Track 3: Live TLS 1.3 Server Termination
 *   - TLS 1.3 minimum enforcement (opt-in TLS 1.2 fallback)
 *   - ALPN negotiation (h2 / http/1.1)
 *   - Multi-domain SNI routing table with default fallback
 *   - Optional mTLS client verification + peer CN extraction
 *   - Atomic hot certificate reload (zero-downtime refcounted SSL_CTX swap)
 *   - Non-blocking handshake / read / write / shutdown helpers
 *   - Clean fail-closed stub when compiled without -DISURUS_TLS_OPENSSL
 *
 * Strict ISO C99 (-std=c99 -O2 -Wall -Wextra -Werror -pthread), zero -lm, all static inline.
 */
#ifndef ISURUS_TLS_SERVER_LIVE_H
#define ISURUS_TLS_SERVER_LIVE_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <pthread.h>
#endif

#ifdef ISURUS_TLS_OPENSSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#endif

#define ISURUS_TLS_OK           0
#define ISURUS_TLS_WANT_READ   -1
#define ISURUS_TLS_WANT_WRITE  -2
#define ISURUS_TLS_EOF         -3
#define ISURUS_TLS_ERR         -4
#define ISURUS_TLS_ERR_DISABLED -5

#define ISURUS_ALPN_NONE        0
#define ISURUS_ALPN_HTTP11      1
#define ISURUS_ALPN_H2          2

#define ISURUS_TLS_PROTO_TLS1_3 0
#define ISURUS_TLS_PROTO_TLS1_2 1

#define ISURUS_TLSS_MAX_SNI     64

typedef struct isurus_tlss_cfg_s {
    const char *cert_path;
    const char *key_path;
    const char *client_ca_path;
    int min_proto;     /* ISURUS_TLS_PROTO_TLS1_3 (default) or TLS1_2 */
    int enable_h2;     /* 1 to advertise h2 before http/1.1 */
    int require_mtls;  /* 1 to require & verify client certificate */
} isurus_tlss_cfg_t;

typedef struct isurus_tlss_sni_entry_s {
    char host[128];
#ifdef ISURUS_TLS_OPENSSL
    SSL_CTX *ssl_ctx;
#else
    void *ssl_ctx;
#endif
} isurus_tlss_sni_entry_t;

typedef struct isurus_tlss_ctx_s {
    int min_proto;
    int enable_h2;
    int require_mtls;
    char client_ca_path[256];
    uint64_t reload_gen;
    int sni_count;
    isurus_tlss_sni_entry_t sni[ISURUS_TLSS_MAX_SNI];
#ifdef ISURUS_TLS_OPENSSL
    SSL_CTX *default_ctx;
#else
    void *default_ctx;
#endif
#if !defined(_WIN32)
    pthread_mutex_t lock;
#endif
} isurus_tlss_ctx_t;

typedef struct isurus_tlss_conn_s {
#ifdef ISURUS_TLS_OPENSSL
    SSL *ssl;
#else
    void *ssl;
#endif
    int fd;
    int negotiated_alpn;
} isurus_tlss_conn_t;

static inline int isurus_tlss_ci_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        char ca = *a++, cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
        if (ca != cb) return 0;
    }
    return (*a == '\0' && *b == '\0');
}

#ifdef ISURUS_TLS_OPENSSL
static inline int isurus_tlss_alpn_cb(SSL *ssl,
                                      const unsigned char **out,
                                      unsigned char *outlen,
                                      const unsigned char *in,
                                      unsigned int inlen,
                                      void *arg) {
    (void)ssl;
    isurus_tlss_ctx_t *tctx = (isurus_tlss_ctx_t *)arg;
    static const unsigned char pref_h2[] = {
        2, 'h', '2',
        8, 'h', 't', 't', 'p', '/', '1', '.', '1'
    };
    static const unsigned char pref_h1[] = {
        8, 'h', 't', 't', 'p', '/', '1', '.', '1'
    };
    const unsigned char *srv = tctx->enable_h2 ? pref_h2 : pref_h1;
    unsigned int srv_len = tctx->enable_h2 ? (unsigned int)sizeof(pref_h2)
                                           : (unsigned int)sizeof(pref_h1);
    unsigned char *sel = NULL;
    unsigned char sellen = 0;
    if (SSL_select_next_proto(&sel, &sellen, srv, srv_len, in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        *out = sel;
        *outlen = sellen;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static inline int isurus_tlss_sni_cb(SSL *ssl, int *al, void *arg) {
    (void)al;
    isurus_tlss_ctx_t *tctx = (isurus_tlss_ctx_t *)arg;
    const char *sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!sni || !sni[0]) return SSL_TLSEXT_ERR_OK;
#if !defined(_WIN32)
    pthread_mutex_lock(&tctx->lock);
#endif
    for (int i = 0; i < tctx->sni_count; i++) {
        if (isurus_tlss_ci_eq(tctx->sni[i].host, sni) && tctx->sni[i].ssl_ctx) {
            SSL_set_SSL_CTX(ssl, tctx->sni[i].ssl_ctx);
            break;
        }
    }
#if !defined(_WIN32)
    pthread_mutex_unlock(&tctx->lock);
#endif
    return SSL_TLSEXT_ERR_OK;
}

static inline SSL_CTX *isurus_tlss_build_ssl_ctx(isurus_tlss_ctx_t *tctx,
                                                 const char *cert_path,
                                                 const char *key_path) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return NULL;
    int minv = (tctx->min_proto == ISURUS_TLS_PROTO_TLS1_2) ? TLS1_2_VERSION : TLS1_3_VERSION;
    if (SSL_CTX_set_min_proto_version(ctx, minv) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_alpn_select_cb(ctx, isurus_tlss_alpn_cb, tctx);
    SSL_CTX_set_tlsext_servername_callback(ctx, isurus_tlss_sni_cb);
    SSL_CTX_set_tlsext_servername_arg(ctx, tctx);
    if (tctx->require_mtls) {
        if (!tctx->client_ca_path[0] ||
            SSL_CTX_load_verify_locations(ctx, tctx->client_ca_path, NULL) != 1) {
            SSL_CTX_free(ctx);
            return NULL;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    }
    return ctx;
}
#endif

static inline int isurus_tlss_ctx_init(isurus_tlss_ctx_t *tctx, const isurus_tlss_cfg_t *cfg) {
    memset(tctx, 0, sizeof(*tctx));
    if (!cfg) return ISURUS_TLS_ERR;
    tctx->min_proto = cfg->min_proto;
    tctx->enable_h2 = cfg->enable_h2;
    tctx->require_mtls = cfg->require_mtls;
    if (cfg->client_ca_path && cfg->client_ca_path[0]) {
        strncpy(tctx->client_ca_path, cfg->client_ca_path, sizeof(tctx->client_ca_path) - 1);
    }
#if !defined(_WIN32)
    pthread_mutex_init(&tctx->lock, NULL);
#endif
#ifdef ISURUS_TLS_OPENSSL
    tctx->default_ctx = isurus_tlss_build_ssl_ctx(tctx, cfg->cert_path, cfg->key_path);
    if (!tctx->default_ctx) return ISURUS_TLS_ERR;
    tctx->reload_gen = 1;
    return ISURUS_TLS_OK;
#else
    return ISURUS_TLS_ERR_DISABLED;
#endif
}

static inline int isurus_tlss_add_sni(isurus_tlss_ctx_t *tctx,
                                      const char *host,
                                      const char *cert_path,
                                      const char *key_path) {
#ifdef ISURUS_TLS_OPENSSL
    if (!host || !host[0] || tctx->sni_count >= ISURUS_TLSS_MAX_SNI) return ISURUS_TLS_ERR;
    SSL_CTX *ctx = isurus_tlss_build_ssl_ctx(tctx, cert_path, key_path);
    if (!ctx) return ISURUS_TLS_ERR;
#if !defined(_WIN32)
    pthread_mutex_lock(&tctx->lock);
#endif
    int idx = tctx->sni_count++;
    strncpy(tctx->sni[idx].host, host, sizeof(tctx->sni[idx].host) - 1);
    tctx->sni[idx].ssl_ctx = ctx;
#if !defined(_WIN32)
    pthread_mutex_unlock(&tctx->lock);
#endif
    return ISURUS_TLS_OK;
#else
    (void)tctx; (void)host; (void)cert_path; (void)key_path;
    return ISURUS_TLS_ERR_DISABLED;
#endif
}

static inline int isurus_tlss_reload_cert(isurus_tlss_ctx_t *tctx,
                                          const char *cert_path,
                                          const char *key_path) {
#ifdef ISURUS_TLS_OPENSSL
    SSL_CTX *fresh = isurus_tlss_build_ssl_ctx(tctx, cert_path, key_path);
    if (!fresh) return ISURUS_TLS_ERR;
#if !defined(_WIN32)
    pthread_mutex_lock(&tctx->lock);
#endif
    SSL_CTX *old = tctx->default_ctx;
    tctx->default_ctx = fresh;
    tctx->reload_gen++;
#if !defined(_WIN32)
    pthread_mutex_unlock(&tctx->lock);
#endif
    if (old) SSL_CTX_free(old);
    return ISURUS_TLS_OK;
#else
    (void)tctx; (void)cert_path; (void)key_path;
    return ISURUS_TLS_ERR_DISABLED;
#endif
}

static inline void isurus_tlss_ctx_destroy(isurus_tlss_ctx_t *tctx) {
#ifdef ISURUS_TLS_OPENSSL
    if (tctx->default_ctx) SSL_CTX_free(tctx->default_ctx);
    for (int i = 0; i < tctx->sni_count; i++) {
        if (tctx->sni[i].ssl_ctx) SSL_CTX_free(tctx->sni[i].ssl_ctx);
    }
#endif
#if !defined(_WIN32)
    pthread_mutex_destroy(&tctx->lock);
#endif
    memset(tctx, 0, sizeof(*tctx));
}

static inline int isurus_tlss_conn_init(isurus_tlss_conn_t *conn, isurus_tlss_ctx_t *tctx, int fd) {
    memset(conn, 0, sizeof(*conn));
    conn->fd = fd;
#ifdef ISURUS_TLS_OPENSSL
#if !defined(_WIN32)
    pthread_mutex_lock(&tctx->lock);
#endif
    SSL_CTX *ctx = tctx->default_ctx;
    if (ctx) SSL_CTX_up_ref(ctx);
#if !defined(_WIN32)
    pthread_mutex_unlock(&tctx->lock);
#endif
    if (!ctx) return ISURUS_TLS_ERR;
    conn->ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    if (!conn->ssl) return ISURUS_TLS_ERR;
    SSL_set_fd(conn->ssl, fd);
    SSL_set_accept_state(conn->ssl);
    return ISURUS_TLS_OK;
#else
    (void)tctx;
    return ISURUS_TLS_ERR_DISABLED;
#endif
}

static inline int isurus_tlss_handshake_step(isurus_tlss_conn_t *conn) {
#ifdef ISURUS_TLS_OPENSSL
    int rc = SSL_accept(conn->ssl);
    if (rc == 1) {
        const unsigned char *alpn = NULL;
        unsigned int alpn_len = 0;
        SSL_get0_alpn_selected(conn->ssl, &alpn, &alpn_len);
        if (alpn && alpn_len == 2 && memcmp(alpn, "h2", 2) == 0) {
            conn->negotiated_alpn = ISURUS_ALPN_H2;
        } else if (alpn && alpn_len == 8 && memcmp(alpn, "http/1.1", 8) == 0) {
            conn->negotiated_alpn = ISURUS_ALPN_HTTP11;
        } else {
            conn->negotiated_alpn = ISURUS_ALPN_NONE;
        }
        return ISURUS_TLS_OK;
    }
    int err = SSL_get_error(conn->ssl, rc);
    if (err == SSL_ERROR_WANT_READ) return ISURUS_TLS_WANT_READ;
    if (err == SSL_ERROR_WANT_WRITE) return ISURUS_TLS_WANT_WRITE;
    return ISURUS_TLS_ERR;
#else
    (void)conn;
    return ISURUS_TLS_ERR_DISABLED;
#endif
}

static inline int isurus_tlss_read(isurus_tlss_conn_t *conn, void *buf, size_t len, size_t *out_n) {
    if (out_n) *out_n = 0;
#ifdef ISURUS_TLS_OPENSSL
    int rc = SSL_read(conn->ssl, buf, (int)len);
    if (rc > 0) {
        if (out_n) *out_n = (size_t)rc;
        return ISURUS_TLS_OK;
    }
    int err = SSL_get_error(conn->ssl, rc);
    if (err == SSL_ERROR_ZERO_RETURN) return ISURUS_TLS_EOF;
    if (err == SSL_ERROR_WANT_READ) return ISURUS_TLS_WANT_READ;
    if (err == SSL_ERROR_WANT_WRITE) return ISURUS_TLS_WANT_WRITE;
    return ISURUS_TLS_ERR;
#else
    (void)conn; (void)buf; (void)len;
    return ISURUS_TLS_ERR_DISABLED;
#endif
}

static inline int isurus_tlss_write(isurus_tlss_conn_t *conn, const void *buf, size_t len, size_t *out_n) {
    if (out_n) *out_n = 0;
#ifdef ISURUS_TLS_OPENSSL
    int rc = SSL_write(conn->ssl, buf, (int)len);
    if (rc > 0) {
        if (out_n) *out_n = (size_t)rc;
        return ISURUS_TLS_OK;
    }
    int err = SSL_get_error(conn->ssl, rc);
    if (err == SSL_ERROR_WANT_READ) return ISURUS_TLS_WANT_READ;
    if (err == SSL_ERROR_WANT_WRITE) return ISURUS_TLS_WANT_WRITE;
    return ISURUS_TLS_ERR;
#else
    (void)conn; (void)buf; (void)len;
    return ISURUS_TLS_ERR_DISABLED;
#endif
}

static inline int isurus_tlss_peer_cn(isurus_tlss_conn_t *conn, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return -1;
    out[0] = '\0';
#ifdef ISURUS_TLS_OPENSSL
    X509 *cert = SSL_get1_peer_certificate(conn->ssl);
    if (!cert) return -1;
    X509_NAME *subj = X509_get_subject_name(cert);
    int n = X509_NAME_get_text_by_NID(subj, NID_commonName, out, (int)out_cap);
    X509_free(cert);
    return (n > 0) ? 0 : -1;
#else
    (void)conn;
    return ISURUS_TLS_ERR_DISABLED;
#endif
}

static inline const char *isurus_tlss_version(isurus_tlss_conn_t *conn) {
#ifdef ISURUS_TLS_OPENSSL
    return conn->ssl ? SSL_get_version(conn->ssl) : "none";
#else
    (void)conn;
    return "disabled";
#endif
}

static inline const char *isurus_tlss_cipher(isurus_tlss_conn_t *conn) {
#ifdef ISURUS_TLS_OPENSSL
    return conn->ssl ? SSL_get_cipher_name(conn->ssl) : "none";
#else
    (void)conn;
    return "disabled";
#endif
}

static inline void isurus_tlss_conn_destroy(isurus_tlss_conn_t *conn) {
    (void)conn;
#ifdef ISURUS_TLS_OPENSSL
    if (conn->ssl) {
        SSL_shutdown(conn->ssl);
        SSL_free(conn->ssl);
        conn->ssl = NULL;
    }
#endif
}

#endif /* ISURUS_TLS_SERVER_LIVE_H */
