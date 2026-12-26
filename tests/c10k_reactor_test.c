/*
 * tests/c10k_reactor_test.c
 * Wave 16 Track 1 verification: O(1) timer wheel + multi-core SO_REUSEPORT
 * HTTP/1.1 keep-alive/pipelining + idle-timeout eviction + 2,048 live idle conns.
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "isurus_c10k_reactor.h"

static int g_asserts = 0;
#define CHECK(cond) do { assert(cond); g_asserts++; } while (0)

typedef struct {
    int fired_count;
    int cancelled_fired;
    int last_bucket_order;
    uint8_t *cancelled_flags;
} tw_test_ctx_t;

static void tw_test_cb(isurus_tw_id_t id, void *ud, void *ctx) {
    (void)id;
    tw_test_ctx_t *tc = (tw_test_ctx_t *)ctx;
    int idx = (int)(intptr_t)ud;
    if (tc->cancelled_flags[idx]) tc->cancelled_fired++;
    tc->fired_count++;
}

static void test_timer_wheel(void) {
    isurus_tw_t tw;
    uint64_t t0 = 100000ULL;
    CHECK(isurus_tw_init(&tw, t0, 128) == 0);
    const int N = 10000;
    isurus_tw_id_t *ids = (isurus_tw_id_t *)calloc((size_t)N, sizeof(isurus_tw_id_t));
    uint8_t *cancelled = (uint8_t *)calloc((size_t)N, 1);
    CHECK(ids != NULL && cancelled != NULL);

    for (int i = 0; i < N; i++) {
        uint64_t dl = t0 + (uint64_t)((i % 500) * 10 + 10);
        ids[i] = isurus_tw_add(&tw, dl, (void *)(intptr_t)i);
        CHECK(ids[i] != ISURUS_TW_INVALID_ID);
    }
    for (int i = 0; i < N; i += 2) {
        CHECK(isurus_tw_cancel(&tw, ids[i]) == 1);
        cancelled[i] = 1;
    }
    tw_test_ctx_t tc;
    memset(&tc, 0, sizeof(tc));
    tc.cancelled_flags = cancelled;

    uint64_t t = t0;
    for (int step = 0; step <= 600; step++) {
        t += 10;
        isurus_tw_tick(&tw, t, tw_test_cb, &tc);
    }
    CHECK(tc.fired_count == 5000);
    CHECK(tc.cancelled_fired == 0);
    CHECK(tw.active_count == 0);
    printf("[PASS] timer_wheel: 10000 inserted, 5000 cancelled, 5000 fired, 0 cancelled fired, pool_cap=%d\n",
           tw.pool_cap);
    free(ids);
    free(cancelled);
    isurus_tw_destroy(&tw);
}

static void test_http_handler(const isurus_c10k_req_t *req, isurus_c10k_resp_t *resp, void *ctx) {
    (void)ctx;
    if (req->path_len == 5 && memcmp(req->path, "/ping", 5) == 0) {
        resp->status = 200;
        resp->content_type = "text/plain";
        resp->body = "pong";
        resp->body_len = 4;
    } else {
        resp->status = 200;
        resp->content_type = "application/json";
        resp->body = "{\"ok\":true}";
        resp->body_len = 11;
    }
}

static int connect_loopback(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void test_http_reuseport_and_pipelining(void) {
    isurus_c10k_server_t srv;
    CHECK(isurus_c10k_server_start(&srv, "127.0.0.1", 0, 4, 5000, test_http_handler, NULL) == 0);
    CHECK(srv.port > 0);

    int fd = connect_loopback(srv.port);
    CHECK(fd >= 0);
    const char *pipe_req =
        "GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n"
        "GET /api HTTP/1.1\r\nHost: localhost\r\n\r\n"
        "GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    CHECK(send(fd, pipe_req, strlen(pipe_req), 0) == (ssize_t)strlen(pipe_req));

    char buf[2048];
    size_t got = 0;
    for (;;) {
        ssize_t n = recv(fd, buf + got, sizeof(buf) - 1 - got, 0);
        if (n <= 0) break;
        got += (size_t)n;
    }
    buf[got] = '\0';
    close(fd);
    CHECK(strstr(buf, "pong") != NULL);
    CHECK(strstr(buf, "{\"ok\":true}") != NULL);
    CHECK(isurus_c10k_atomic_load64(&srv.metrics.total_requests) >= 3);
    printf("[PASS] http_reuseport_pipelined: backend=%s reuseport=%d workers=4 port=%u reqs=%lld\n",
           isurus_c10k_backend_name(), srv.used_reuseport, (unsigned)srv.port,
           (long long)isurus_c10k_atomic_load64(&srv.metrics.total_requests));
    isurus_c10k_server_stop_and_destroy(&srv);
}

static void test_idle_timeout_eviction(void) {
    isurus_c10k_server_t srv;
    CHECK(isurus_c10k_server_start(&srv, "127.0.0.1", 0, 2, 120, test_http_handler, NULL) == 0);
    int fds[32];
    for (int i = 0; i < 32; i++) {
        fds[i] = connect_loopback(srv.port);
        CHECK(fds[i] >= 0);
    }
    struct timespec ts = {0, 350000000L};
    nanosleep(&ts, NULL);
    int64_t evicted = isurus_c10k_atomic_load64(&srv.metrics.idle_timeouts);
    CHECK(evicted == 32);
    for (int i = 0; i < 32; i++) close(fds[i]);
    printf("[PASS] idle_timeout_eviction: 32 silent conns evicted (idle_timeouts=%lld)\n",
           (long long)evicted);
    isurus_c10k_server_stop_and_destroy(&srv);
}

static void test_high_concurrency_2048(void) {
    isurus_c10k_server_t srv;
    CHECK(isurus_c10k_server_start(&srv, "127.0.0.1", 0, 4, 30000, test_http_handler, NULL) == 0);
    const int IDLE_N = 2048;
    int *fds = (int *)malloc((size_t)IDLE_N * sizeof(int));
    CHECK(fds != NULL);
    for (int i = 0; i < IDLE_N; i++) {
        fds[i] = connect_loopback(srv.port);
        CHECK(fds[i] >= 0);
    }
    /* Wait briefly for all accepts to register */
    for (int w = 0; w < 50; w++) {
        if (isurus_c10k_atomic_load64(&srv.metrics.active_conns) >= IDLE_N) break;
        struct timespec ts = {0, 10000000L};
        nanosleep(&ts, NULL);
    }
    /* Serve 100 active keep-alive requests WHILE all 2,048 idle conns stay open */
    int afd = connect_loopback(srv.port);
    CHECK(afd >= 0);
    const char *req = "GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n";
    char rbuf[512];
    for (int i = 0; i < 100; i++) {
        CHECK(send(afd, req, strlen(req), 0) == (ssize_t)strlen(req));
        size_t got = 0;
        while (got < sizeof(rbuf) - 1) {
            ssize_t n = recv(afd, rbuf + got, sizeof(rbuf) - 1 - got, 0);
            CHECK(n > 0);
            got += (size_t)n;
            rbuf[got] = '\0';
            if (strstr(rbuf, "pong") != NULL) break;
        }
        CHECK(strstr(rbuf, "pong") != NULL);
    }
    close(afd);
    int64_t peak = isurus_c10k_atomic_load64(&srv.metrics.peak_conns);
    CHECK(peak >= IDLE_N);
    for (int i = 0; i < IDLE_N; i++) close(fds[i]);
    free(fds);
    printf("[PASS] high_concurrency_2048: peak_conns=%lld conn_struct_bytes=%zu active_reqs_served=100\n",
           (long long)peak, sizeof(isurus_c10k_conn_t));
    isurus_c10k_server_stop_and_destroy(&srv);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    printf("=== Isurus Wave 16 Track 1: C10K+ Reactor Test (%s) ===\n", isurus_c10k_backend_name());
    test_timer_wheel();
    test_http_reuseport_and_pipelining();
    test_idle_timeout_eviction();
    test_high_concurrency_2048();
    printf("ALL TESTS PASSED (%d assertions)\n", g_asserts);
    return 0;
}
