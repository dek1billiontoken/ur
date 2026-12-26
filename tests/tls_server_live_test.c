/*
 * tests/tls_server_live_test.c
 * Wave 16 Track 3 verification:
 *   1. Live TLS 1.3 handshake + ALPN h2
 *   2. Live TLS 1.3 handshake + ALPN http/1.1 + GET /ping -> 200 OK
 *   3. Live SNI selection (api.local vs default.local)
 *   4. Live mTLS (valid client cert accepted + CN extracted; missing cert rejected)
 *   5. Live Atomic Hot Certificate Reload (existing conn stays alive, new conn gets rotated.local)
 *   Also compiles and passes fail-closed stub test without -DISURUS_TLS_OPENSSL.
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "isurus_tls_server_live.h"

#ifdef ISURUS_TLS_OPENSSL

static int make_ephemeral_listener(uint16_t *out_port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    assert(bind(fd, (struct sockaddr *)&a, sizeof(a)) == 0);
    assert(listen(fd, 16) == 0);
    socklen_t alen = sizeof(a);
    assert(getsockname(fd, (struct sockaddr *)&a, &alen) == 0);
    *out_port = ntohs(a.sin_port);
    return fd;
}

static int connect_local(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    assert(connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0);
    return fd;
}

static void gen_certs(const char *dir) {
    char cmd[2048];
    snprintf(cmd, sizeof(cmd),
        "set -e; mkdir -p %s; "
        "openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=isurus-ca.local' "
        "  -keyout %s/ca.key -out %s/ca.pem >/dev/null 2>&1; "
        "for name in default.local api.local rotated.local svc-client-01.local; do "
        "  openssl req -newkey rsa:2048 -nodes -subj \"/CN=$name\" "
        "    -keyout %s/$name.key -out %s/$name.csr >/dev/null 2>&1; "
        "  openssl x509 -req -in %s/$name.csr -CA %s/ca.pem -CAkey %s/ca.key -CAcreateserial "
        "    -out %s/$name.pem -days 1 >/dev/null 2>&1; "
        "done",
        dir, dir, dir, dir, dir, dir, dir, dir, dir);
    assert(system(cmd) == 0);
}

typedef struct {
    int lfd;
    isurus_tlss_ctx_t *tctx;
    int expect_conns;
    int hold_first_for_reload;
    volatile int first_ready;
    volatile int release_first;
    char captured_cn[128];
} srv_arg_t;

static void *srv_thread(void *arg) {
    srv_arg_t *sa = (srv_arg_t *)arg;
    isurus_tlss_conn_t held;
    int held_fd = -1;
    memset(&held, 0, sizeof(held));

    for (int i = 0; i < sa->expect_conns; i++) {
        int cfd = accept(sa->lfd, NULL, NULL);
        if (cfd < 0) break;
        isurus_tlss_conn_t conn;
        assert(isurus_tlss_conn_init(&conn, sa->tctx, cfd) == ISURUS_TLS_OK);
        int rc = isurus_tlss_handshake_step(&conn);
        if (rc == ISURUS_TLS_OK) {
            if (sa->tctx->require_mtls) {
                isurus_tlss_peer_cn(&conn, sa->captured_cn, sizeof(sa->captured_cn));
            }
            char buf[512];
            size_t n = 0;
            if (isurus_tlss_read(&conn, buf, sizeof(buf) - 1, &n) == ISURUS_TLS_OK && n > 0) {
                const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong";
                size_t wn = 0;
                isurus_tlss_write(&conn, resp, strlen(resp), &wn);
            }
            if (sa->hold_first_for_reload && i == 0) {
                held = conn;
                held_fd = cfd;
                sa->first_ready = 1;
                continue;
            }
        }
        isurus_tlss_conn_destroy(&conn);
        close(cfd);
    }
    if (held_fd >= 0) {
        while (!sa->release_first) {
            struct timespec ts = {0, 5000000L};
            nanosleep(&ts, NULL);
        }
        char buf[128];
        size_t n = 0;
        if (isurus_tlss_read(&held, buf, sizeof(buf), &n) == ISURUS_TLS_OK && n > 0) {
            size_t wn = 0;
            isurus_tlss_write(&held, "ALIVE", 5, &wn);
        }
        isurus_tlss_conn_destroy(&held);
        close(held_fd);
    }
    return NULL;
}

static void get_peer_cn_client(SSL *ssl, char *out, size_t cap) {
    out[0] = '\0';
    X509 *cert = SSL_get1_peer_certificate(ssl);
    assert(cert != NULL);
    X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName, out, (int)cap);
    X509_free(cert);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    char dir[128];
    snprintf(dir, sizeof(dir), "/tmp/isurus_tlss_test_%ld", (long)getpid());
    gen_certs(dir);
    printf("OpenSSL: %s\n", OpenSSL_version(OPENSSL_VERSION));

    char def_cert[256], def_key[256], api_cert[256], api_key[256],
         rot_cert[256], rot_key[256], ca_pem[256], cli_cert[256], cli_key[256];
    snprintf(def_cert, sizeof(def_cert), "%s/default.local.pem", dir);
    snprintf(def_key, sizeof(def_key), "%s/default.local.key", dir);
    snprintf(api_cert, sizeof(api_cert), "%s/api.local.pem", dir);
    snprintf(api_key, sizeof(api_key), "%s/api.local.key", dir);
    snprintf(rot_cert, sizeof(rot_cert), "%s/rotated.local.pem", dir);
    snprintf(rot_key, sizeof(rot_key), "%s/rotated.local.key", dir);
    snprintf(ca_pem, sizeof(ca_pem), "%s/ca.pem", dir);
    snprintf(cli_cert, sizeof(cli_cert), "%s/svc-client-01.local.pem", dir);
    snprintf(cli_key, sizeof(cli_key), "%s/svc-client-01.local.key", dir);

    /* Tests 1, 2, 3: ALPN h2, ALPN http/1.1, SNI */
    isurus_tlss_ctx_t tctx;
    isurus_tlss_cfg_t cfg = { def_cert, def_key, NULL, ISURUS_TLS_PROTO_TLS1_3, 1, 0 };
    assert(isurus_tlss_ctx_init(&tctx, &cfg) == ISURUS_TLS_OK);
    assert(isurus_tlss_add_sni(&tctx, "api.local", api_cert, api_key) == ISURUS_TLS_OK);

    uint16_t port = 0;
    int lfd = make_ephemeral_listener(&port);
    srv_arg_t sa = { lfd, &tctx, 4, 0, 0, 0, {0} };
    pthread_t th;
    assert(pthread_create(&th, NULL, srv_thread, &sa) == 0);

    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    assert(SSL_CTX_load_verify_locations(cctx, ca_pem, NULL) == 1);

    /* Test 1: ALPN h2 */
    {
        int fd = connect_local(port);
        SSL *ssl = SSL_new(cctx);
        static const unsigned char alpn[] = { 2, 'h', '2', 8, 'h','t','t','p','/','1','.','1' };
        SSL_set_alpn_protos(ssl, alpn, sizeof(alpn));
        SSL_set_fd(ssl, fd);
        assert(SSL_connect(ssl) == 1);
        assert(strcmp(SSL_get_version(ssl), "TLSv1.3") == 0);
        const unsigned char *sel = NULL;
        unsigned int slen = 0;
        SSL_get0_alpn_selected(ssl, &sel, &slen);
        assert(slen == 2 && memcmp(sel, "h2", 2) == 0);
        SSL_write(ssl, "HI", 2);
        char rb[128];
        assert(SSL_read(ssl, rb, sizeof(rb)) > 0);
        printf("[PASS] Test 1: ALPN h2 | version=%s cipher=%s alpn=h2\n",
               SSL_get_version(ssl), SSL_get_cipher_name(ssl));
        SSL_shutdown(ssl); SSL_free(ssl); close(fd);
    }

    /* Test 2: ALPN http/1.1 + GET /ping */
    {
        int fd = connect_local(port);
        SSL *ssl = SSL_new(cctx);
        static const unsigned char alpn[] = { 8, 'h','t','t','p','/','1','.','1' };
        SSL_set_alpn_protos(ssl, alpn, sizeof(alpn));
        SSL_set_fd(ssl, fd);
        assert(SSL_connect(ssl) == 1);
        const unsigned char *sel = NULL;
        unsigned int slen = 0;
        SSL_get0_alpn_selected(ssl, &sel, &slen);
        assert(slen == 8 && memcmp(sel, "http/1.1", 8) == 0);
        const char *req = "GET /ping HTTP/1.1\r\nHost: default.local\r\n\r\n";
        SSL_write(ssl, req, (int)strlen(req));
        char rb[256] = {0};
        assert(SSL_read(ssl, rb, sizeof(rb) - 1) > 0);
        assert(strstr(rb, "200 OK") != NULL && strstr(rb, "pong") != NULL);
        printf("[PASS] Test 2: ALPN http/1.1 GET /ping -> 200 OK | version=%s cipher=%s\n",
               SSL_get_version(ssl), SSL_get_cipher_name(ssl));
        SSL_shutdown(ssl); SSL_free(ssl); close(fd);
    }

    /* Test 3: SNI selection */
    {
        char cn1[128], cn2[128];
        int fd1 = connect_local(port);
        SSL *s1 = SSL_new(cctx);
        SSL_set_tlsext_host_name(s1, "api.local");
        SSL_set_fd(s1, fd1);
        assert(SSL_connect(s1) == 1);
        get_peer_cn_client(s1, cn1, sizeof(cn1));
        assert(strcmp(cn1, "api.local") == 0);
        SSL_write(s1, "HI", 2);
        char rb[128]; (void)SSL_read(s1, rb, sizeof(rb));
        SSL_shutdown(s1); SSL_free(s1); close(fd1);

        int fd2 = connect_local(port);
        SSL *s2 = SSL_new(cctx);
        SSL_set_tlsext_host_name(s2, "unknown.local");
        SSL_set_fd(s2, fd2);
        assert(SSL_connect(s2) == 1);
        get_peer_cn_client(s2, cn2, sizeof(cn2));
        assert(strcmp(cn2, "default.local") == 0);
        SSL_write(s2, "HI", 2);
        (void)SSL_read(s2, rb, sizeof(rb));
        SSL_shutdown(s2); SSL_free(s2); close(fd2);
        printf("[PASS] Test 3: SNI selection | api.local->%s, unknown.local->%s\n", cn1, cn2);
    }
    pthread_join(th, NULL);
    close(lfd);
    isurus_tlss_ctx_destroy(&tctx);

    /* Test 4: mTLS */
    {
        isurus_tlss_ctx_t mctx;
        isurus_tlss_cfg_t mcfg = { def_cert, def_key, ca_pem, ISURUS_TLS_PROTO_TLS1_3, 1, 1 };
        assert(isurus_tlss_ctx_init(&mctx, &mcfg) == ISURUS_TLS_OK);
        int mlfd = make_ephemeral_listener(&port);
        srv_arg_t msa = { mlfd, &mctx, 2, 0, 0, 0, {0} };
        assert(pthread_create(&th, NULL, srv_thread, &msa) == 0);

        /* Valid client cert */
        SSL_CTX *mc = SSL_CTX_new(TLS_client_method());
        assert(SSL_CTX_use_certificate_chain_file(mc, cli_cert) == 1);
        assert(SSL_CTX_use_PrivateKey_file(mc, cli_key, SSL_FILETYPE_PEM) == 1);
        int fd1 = connect_local(port);
        SSL *s1 = SSL_new(mc);
        SSL_set_fd(s1, fd1);
        assert(SSL_connect(s1) == 1);
        SSL_write(s1, "HI", 2);
        char rb[128] = {0};
        assert(SSL_read(s1, rb, sizeof(rb) - 1) > 0);
        SSL_shutdown(s1); SSL_free(s1); close(fd1);
        SSL_CTX_free(mc);

        /* Missing client cert -> rejected */
        int fd2 = connect_local(port);
        SSL *s2 = SSL_new(cctx);
        SSL_set_fd(s2, fd2);
        int rc2 = SSL_connect(s2);
        if (rc2 == 1) {
            /* In TLS 1.3 server cert_required alert arrives on first read */
            SSL_write(s2, "HI", 2);
            rc2 = SSL_read(s2, rb, sizeof(rb));
        }
        assert(rc2 <= 0);
        SSL_free(s2); close(fd2);

        pthread_join(th, NULL);
        close(mlfd);
        assert(strcmp(msa.captured_cn, "svc-client-01.local") == 0);
        printf("[PASS] Test 4: mTLS | valid_cn=%s accepted, missing_cert rejected\n", msa.captured_cn);
        isurus_tlss_ctx_destroy(&mctx);
    }

    /* Test 5: Atomic Hot Certificate Reload */
    {
        isurus_tlss_ctx_t rctx;
        isurus_tlss_cfg_t rcfg = { def_cert, def_key, NULL, ISURUS_TLS_PROTO_TLS1_3, 1, 0 };
        assert(isurus_tlss_ctx_init(&rctx, &rcfg) == ISURUS_TLS_OK);
        int rlfd = make_ephemeral_listener(&port);
        srv_arg_t rsa = { rlfd, &rctx, 2, 1, 0, 0, {0} };
        assert(pthread_create(&th, NULL, srv_thread, &rsa) == 0);

        int fd1 = connect_local(port);
        SSL *s1 = SSL_new(cctx);
        SSL_set_fd(s1, fd1);
        assert(SSL_connect(s1) == 1);
        char cn1[128], cn2[128];
        get_peer_cn_client(s1, cn1, sizeof(cn1));
        assert(strcmp(cn1, "default.local") == 0);
        SSL_write(s1, "HI", 2);
        char rb[128] = {0};
        assert(SSL_read(s1, rb, sizeof(rb) - 1) > 0);
        while (!rsa.first_ready) {
            struct timespec ts = {0, 5000000L};
            nanosleep(&ts, NULL);
        }

        /* Hot-reload default cert while conn1 is alive */
        assert(isurus_tlss_reload_cert(&rctx, rot_cert, rot_key) == ISURUS_TLS_OK);
        assert(rctx.reload_gen == 2);

        /* New conn2 immediately receives rotated.local */
        int fd2 = connect_local(port);
        SSL *s2 = SSL_new(cctx);
        SSL_set_fd(s2, fd2);
        assert(SSL_connect(s2) == 1);
        get_peer_cn_client(s2, cn2, sizeof(cn2));
        assert(strcmp(cn2, "rotated.local") == 0);
        SSL_write(s2, "HI", 2);
        assert(SSL_read(s2, rb, sizeof(rb) - 1) > 0);
        SSL_shutdown(s2); SSL_free(s2); close(fd2);

        /* Existing conn1 still exchanges data cleanly */
        rsa.release_first = 1;
        SSL_write(s1, "STILL", 5);
        memset(rb, 0, sizeof(rb));
        assert(SSL_read(s1, rb, sizeof(rb) - 1) == 5 && memcmp(rb, "ALIVE", 5) == 0);
        SSL_shutdown(s1); SSL_free(s1); close(fd1);

        pthread_join(th, NULL);
        close(rlfd);
        printf("[PASS] Test 5: Hot Cert Reload | conn1=%s (stayed alive), conn2=%s (rotated), gen=%llu\n",
               cn1, cn2, (unsigned long long)rctx.reload_gen);
        isurus_tlss_ctx_destroy(&rctx);
    }

    SSL_CTX_free(cctx);
    char rm_cmd[256];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf %s", dir);
    int rm_rc = system(rm_cmd);
    (void)rm_rc;
    printf("ALL 5 LIVE TLS 1.3 SERVER TESTS PASSED\n");
    return 0;
}

#else
int main(void) {
    isurus_tlss_ctx_t ctx;
    isurus_tlss_cfg_t cfg = { "cert.pem", "key.pem", NULL, ISURUS_TLS_PROTO_TLS1_3, 1, 0 };
    assert(isurus_tlss_ctx_init(&ctx, &cfg) == ISURUS_TLS_ERR_DISABLED);
    printf("[PASS] Stub mode (ISURUS_TLS_OPENSSL disabled) failed closed cleanly\n");
    return 0;
}
#endif
