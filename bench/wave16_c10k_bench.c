/*
 * bench/wave16_c10k_bench.c
 * Wave 16 Track 8: Real Live C10K Idle Connections + Active HTTP/1.1 Keep-Alive
 * + Optional Live TLS 1.3 Termination Benchmark.
 *
 * Strict ISO C99 (-std=c99 -O2 -Wall -Wextra -Werror -pthread), zero -lm.
 * Modes:
 *   --c10k              Hold 10,000 live loopback sockets + measure RSS/conn + active req/s
 *   --server PORT       Run Isurus C99 epoll HTTP/1.1 keep-alive server on 127.0.0.1:PORT
 *   --client PORT C N   Run non-blocking epoll HTTP/1.1 keep-alive load gen (C conns, N reqs)
 *   --tls               (when compiled with -DISURUS_TLS_OPENSSL) Live TLS 1.3 handshake + HTTPS KA
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <signal.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

#ifdef ISURUS_TLS_OPENSSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#endif

static uint64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

static long read_vmrss_kib(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256];
    long rss = -1;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            sscanf(line + 6, "%ld", &rss);
            break;
        }
    }
    fclose(f);
    return rss;
}

static int set_nb(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    return (fl < 0) ? -1 : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static const char HTTP_OK_RESP[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/plain\r\n"
    "Content-Length: 2\r\n"
    "Connection: keep-alive\r\n\r\n"
    "ok";

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static int run_epoll_server(uint16_t port, int ready_fd) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return 1;
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    set_nb(lfd);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(lfd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(lfd, 16384) != 0) {
        close(lfd);
        return 1;
    }
    socklen_t alen = sizeof(a);
    getsockname(lfd, (struct sockaddr *)&a, &alen);
    uint16_t bound = ntohs(a.sin_port);
    if (ready_fd >= 0) {
        (void)write(ready_fd, &bound, sizeof(bound));
    } else {
        printf("READY %u\n", (unsigned)bound);
        fflush(stdout);
    }

    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.data.fd = lfd;
    ev.events = EPOLLIN;
    epoll_ctl(ep, EPOLL_CTL_ADD, lfd, &ev);

    struct epoll_event evs[1024];
    char rbuf[4096];
    while (!g_stop) {
        int n = epoll_wait(ep, evs, 1024, 50);
        for (int i = 0; i < n; i++) {
            int fd = evs[i].data.fd;
            if (fd == lfd) {
                for (;;) {
                    int cfd = accept(lfd, NULL, NULL);
                    if (cfd < 0) break;
                    set_nb(cfd);
                    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                    struct epoll_event cev;
                    memset(&cev, 0, sizeof(cev));
                    cev.data.fd = cfd;
                    cev.events = EPOLLIN;
                    if (epoll_ctl(ep, EPOLL_CTL_ADD, cfd, &cev) != 0) close(cfd);
                }
            } else {
                ssize_t r = recv(fd, rbuf, sizeof(rbuf), 0);
                if (r <= 0) {
                    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                    epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
                    close(fd);
                    continue;
                }
                int reqs = 0;
                for (ssize_t k = 0; k + 3 < r; k++) {
                    if (rbuf[k] == '\r' && rbuf[k+1] == '\n' && rbuf[k+2] == '\r' && rbuf[k+3] == '\n') {
                        reqs++;
                    }
                }
                if (reqs == 0) reqs = 1;
                for (int q = 0; q < reqs; q++) {
                    (void)send(fd, HTTP_OK_RESP, sizeof(HTTP_OK_RESP) - 1, MSG_NOSIGNAL);
                }
            }
        }
    }
    close(ep);
    close(lfd);
    return 0;
}

typedef struct {
    int fd;
    uint64_t t_send;
    size_t resp_got;
} cli_conn_t;

static int run_client_bench(uint16_t port, int conc, int total_reqs,
                            double *out_rps, uint64_t *out_p50, uint64_t *out_p99) {
    const char *req = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n";
    size_t req_len = strlen(req);
    size_t resp_expect = sizeof(HTTP_OK_RESP) - 1;

    int ep = epoll_create1(EPOLL_CLOEXEC);
    cli_conn_t *cs = (cli_conn_t *)calloc((size_t)conc, sizeof(cli_conn_t));
    uint64_t *lats = (uint64_t *)malloc((size_t)total_reqs * sizeof(uint64_t));

    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int sent = 0, done = 0;
    uint64_t t0 = now_us();
    for (int i = 0; i < conc; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
            close(fd);
            return -1;
        }
        set_nb(fd);
        cs[i].fd = fd;
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.data.u32 = (uint32_t)i;
        ev.events = EPOLLIN;
        epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
        if (sent < total_reqs) {
            cs[i].t_send = now_us();
            (void)send(fd, req, req_len, MSG_NOSIGNAL);
            sent++;
        }
    }

    struct epoll_event evs[512];
    char buf[4096];
    while (done < total_reqs) {
        int n = epoll_wait(ep, evs, 512, 1000);
        if (n <= 0) break;
        for (int i = 0; i < n; i++) {
            uint32_t idx = evs[i].data.u32;
            cli_conn_t *c = &cs[idx];
            ssize_t r = recv(c->fd, buf, sizeof(buf), 0);
            if (r <= 0) continue;
            c->resp_got += (size_t)r;
            if (c->resp_got >= resp_expect) {
                uint64_t lat = now_us() - c->t_send;
                if (done < total_reqs) lats[done] = lat;
                done++;
                c->resp_got = 0;
                if (sent < total_reqs) {
                    c->t_send = now_us();
                    (void)send(c->fd, req, req_len, MSG_NOSIGNAL);
                    sent++;
                }
            }
        }
    }
    uint64_t elapsed_us = now_us() - t0;
    for (int i = 0; i < conc; i++) close(cs[i].fd);
    close(ep);
    qsort(lats, (size_t)done, sizeof(uint64_t), cmp_u64);
    double rps = elapsed_us > 0 ? ((double)done * 1000000.0 / (double)elapsed_us) : 0.0;
    uint64_t p50 = done > 0 ? lats[done / 2] : 0;
    uint64_t p99 = done > 0 ? lats[(size_t)(done * 99) / 100] : 0;
    if (out_rps) *out_rps = rps;
    if (out_p50) *out_p50 = p50;
    if (out_p99) *out_p99 = p99;
    free(cs);
    free(lats);
    return done;
}

static int run_c10k_benchmark(void) {
    int pfd[2];
    if (pipe(pfd) != 0) return 1;
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        signal(SIGTERM, on_sig);
        int rc = run_epoll_server(0, pfd[1]);
        _exit(rc);
    }
    close(pfd[1]);
    uint16_t port = 0;
    if (read(pfd[0], &port, sizeof(port)) != sizeof(port)) return 1;
    close(pfd[0]);

    char status_path[64];
    snprintf(status_path, sizeof(status_path), "/proc/%ld/status", (long)pid);
    long srv_rss_before = 0;
    {
        FILE *f = fopen(status_path, "r");
        char line[256];
        if (f) {
            while (fgets(line, sizeof(line), f)) {
                if (strncmp(line, "VmRSS:", 6) == 0) { sscanf(line + 6, "%ld", &srv_rss_before); break; }
            }
            fclose(f);
        }
    }

    const int TARGET = 10000;
    const char *ips[3] = { "127.0.0.1", "127.0.0.2", "127.0.0.3" };
    int *fds = (int *)malloc((size_t)TARGET * sizeof(int));
    int connected = 0, failed = 0;
    uint64_t t0 = now_us();
    for (int i = 0; i < TARGET; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) { fds[i] = -1; failed++; continue; }
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        a.sin_addr.s_addr = inet_addr(ips[i % 3]);
        if (connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0) {
            fds[i] = fd;
            connected++;
        } else {
            close(fd);
            fds[i] = -1;
            failed++;
        }
    }
    uint64_t conn_us = now_us() - t0;
    struct timespec ts = {0, 100000000L};
    nanosleep(&ts, NULL);

    long srv_rss_after = 0;
    {
        FILE *f = fopen(status_path, "r");
        char line[256];
        if (f) {
            while (fgets(line, sizeof(line), f)) {
                if (strncmp(line, "VmRSS:", 6) == 0) { sscanf(line + 6, "%ld", &srv_rss_after); break; }
            }
            fclose(f);
        }
    }

    double active_rps = 0.0;
    uint64_t p50 = 0, p99 = 0;
    int served = run_client_bench(port, 64, 20000, &active_rps, &p50, &p99);

    for (int i = 0; i < TARGET; i++) if (fds[i] >= 0) close(fds[i]);
    free(fds);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);

    long delta_kib = srv_rss_after - srv_rss_before;
    if (delta_kib < 0) delta_kib = 0;
    double kib_per_conn = connected > 0 ? ((double)delta_kib / (double)connected) : 0.0;
    printf("C10K_JSON {\"target\":%d,\"connected\":%d,\"failed\":%d,\"connect_ms\":%.2f,"
           "\"conns_per_sec\":%.1f,\"srv_rss_before_kib\":%ld,\"srv_rss_after_kib\":%ld,"
           "\"srv_rss_delta_kib\":%ld,\"kib_per_conn\":%.3f,\"active_served\":%d,"
           "\"active_rps\":%.1f,\"active_p50_us\":%llu,\"active_p99_us\":%llu}\n",
           TARGET, connected, failed, (double)conn_us / 1000.0,
           (double)connected * 1000000.0 / (double)(conn_us ? conn_us : 1),
           srv_rss_before, srv_rss_after, delta_kib, kib_per_conn,
           served, active_rps, (unsigned long long)p50, (unsigned long long)p99);
    (void)read_vmrss_kib();
    return 0;
}

#ifdef ISURUS_TLS_OPENSSL
typedef struct {
    int lfd;
    SSL_CTX *ctx;
    int handshakes;
    int ka_reqs;
} tls_srv_t;

static void *tls_srv_fn(void *arg) {
    tls_srv_t *s = (tls_srv_t *)arg;
    for (int i = 0; i < s->handshakes; i++) {
        int cfd = accept(s->lfd, NULL, NULL);
        if (cfd < 0) break;
        SSL *ssl = SSL_new(s->ctx);
        SSL_set_fd(ssl, cfd);
        if (SSL_accept(ssl) == 1) {
            char b[256];
            if (SSL_read(ssl, b, sizeof(b)) > 0) {
                SSL_write(ssl, HTTP_OK_RESP, (int)(sizeof(HTTP_OK_RESP) - 1));
            }
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(cfd);
    }
    /* Keep-alive connection */
    int cfd = accept(s->lfd, NULL, NULL);
    if (cfd >= 0) {
        SSL *ssl = SSL_new(s->ctx);
        SSL_set_fd(ssl, cfd);
        if (SSL_accept(ssl) == 1) {
            char b[512];
            for (int k = 0; k < s->ka_reqs; k++) {
                if (SSL_read(ssl, b, sizeof(b)) <= 0) break;
                SSL_write(ssl, HTTP_OK_RESP, (int)(sizeof(HTTP_OK_RESP) - 1));
            }
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(cfd);
    }
    return NULL;
}

static int run_tls_bench(void) {
    char dir[128];
    snprintf(dir, sizeof(dir), "/tmp/isurus_tls_bench_%ld", (long)getpid());
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
        "mkdir -p %s && openssl req -x509 -newkey rsa:2048 -nodes -days 1 "
        "-subj '/CN=bench.local' -keyout %s/k.key -out %s/c.pem >/dev/null 2>&1",
        dir, dir, dir);
    if (system(cmd) != 0) return 1;

    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION);
    SSL_CTX_set_options(sctx, SSL_OP_NO_TICKET);
    char cp[256], kp[256];
    snprintf(cp, sizeof(cp), "%s/c.pem", dir);
    snprintf(kp, sizeof(kp), "%s/k.key", dir);
    SSL_CTX_use_certificate_chain_file(sctx, cp);
    SSL_CTX_use_PrivateKey_file(sctx, kp, SSL_FILETYPE_PEM);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(lfd, (struct sockaddr *)&a, sizeof(a));
    listen(lfd, 128);
    socklen_t alen = sizeof(a);
    getsockname(lfd, (struct sockaddr *)&a, &alen);
    uint16_t port = ntohs(a.sin_port); (void)port;

    const int HS_N = 200;
    const int KA_N = 10000;
    tls_srv_t sa = { lfd, sctx, HS_N, KA_N };
    pthread_t th;
    pthread_create(&th, NULL, tls_srv_fn, &sa);

    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    const char *req = "GET / HTTP/1.1\r\nHost: bench.local\r\nConnection: keep-alive\r\n\r\n";
    char rb[256];
    char ver[32] = "TLSv1.3", cipher[64] = "";

    uint64_t t0 = now_us();
    for (int i = 0; i < HS_N; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        connect(fd, (struct sockaddr *)&a, sizeof(a));
        SSL *ssl = SSL_new(cctx);
        SSL_set_fd(ssl, fd);
        if (SSL_connect(ssl) == 1) {
            if (i == 0) {
                snprintf(ver, sizeof(ver), "%s", SSL_get_version(ssl));
                snprintf(cipher, sizeof(cipher), "%s", SSL_get_cipher_name(ssl));
            }
            SSL_write(ssl, req, (int)strlen(req));
            (void)SSL_read(ssl, rb, sizeof(rb));
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(fd);
    }
    uint64_t hs_us = now_us() - t0;

    int kfd = socket(AF_INET, SOCK_STREAM, 0);
    connect(kfd, (struct sockaddr *)&a, sizeof(a));
    SSL *kssl = SSL_new(cctx);
    SSL_set_fd(kssl, kfd);
    SSL_connect(kssl);
    uint64_t t1 = now_us();
    for (int i = 0; i < KA_N; i++) {
        SSL_write(kssl, req, (int)strlen(req));
        (void)SSL_read(kssl, rb, sizeof(rb));
    }
    uint64_t ka_us = now_us() - t1;
    SSL_shutdown(kssl);
    SSL_free(kssl);
    close(kfd);

    pthread_join(th, NULL);
    close(lfd);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    (void)system(cmd);

    printf("TLS_JSON {\"openssl\":\"%s\",\"version\":\"%s\",\"cipher\":\"%s\","
           "\"handshakes\":%d,\"hs_per_sec\":%.1f,\"ka_reqs\":%d,\"ka_rps\":%.1f}\n",
           OpenSSL_version(OPENSSL_VERSION), ver, cipher,
           HS_N, (double)HS_N * 1000000.0 / (double)(hs_us ? hs_us : 1),
           KA_N, (double)KA_N * 1000000.0 / (double)(ka_us ? ka_us : 1));
    return 0;
}
#endif

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc >= 2 && strcmp(argv[1], "--c10k") == 0) {
        return run_c10k_benchmark();
    }
    if (argc >= 3 && strcmp(argv[1], "--server") == 0) {
        signal(SIGTERM, on_sig);
        return run_epoll_server((uint16_t)atoi(argv[2]), -1);
    }
    if (argc >= 5 && strcmp(argv[1], "--client") == 0) {
        double rps = 0.0;
        uint64_t p50 = 0, p99 = 0;
        int done = run_client_bench((uint16_t)atoi(argv[2]), atoi(argv[3]), atoi(argv[4]), &rps, &p50, &p99);
        printf("CLI_JSON {\"done\":%d,\"rps\":%.1f,\"p50_us\":%llu,\"p99_us\":%llu}\n",
               done, rps, (unsigned long long)p50, (unsigned long long)p99);
        return 0;
    }
#ifdef ISURUS_TLS_OPENSSL
    if (argc >= 2 && strcmp(argv[1], "--tls") == 0) {
        return run_tls_bench();
    }
#endif
    fprintf(stderr, "Usage: %s --c10k | --server PORT | --client PORT CONC REQS | --tls\n", argv[0]);
    return 1;
}
