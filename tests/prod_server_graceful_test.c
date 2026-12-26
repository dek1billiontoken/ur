/*
 * tests/prod_server_graceful_test.c
 * Wave 16 Track 5 verification:
 *   1. /healthz == 200 and /readyz == 200 when READY
 *   2. 16 concurrent /slow (150ms) in-flight requests + 8 idle keep-alive conns:
 *      initiate_drain(2000ms) -> listener closes (new TCP refused), ALL 16/16 complete
 *      with 200 OK & Connection: close, 8 idle conns closed, forced_closed == 0
 *   3. Forced drain timeout: 1 stuck (5000ms) request with drain_timeout_ms = 120ms
 *      exits cleanly with timed_out == 1 and forced_closed >= 1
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

#include "isurus_shutdown.h"
#include "isurus_prod_server.h"

static void handle_slow(isurus_psrv_t *srv, const isurus_psrv_req_t *req,
                        isurus_psrv_resp_t *resp, void *ctx) {
    (void)req; (void)ctx;
    isurus_psrv_sleep_interruptible(srv, 150);
    resp->status = 200;
    resp->content_type = "application/json";
    resp->body = "{\"done\":true}";
    resp->body_len = 13;
}

static void handle_stuck(isurus_psrv_t *srv, const isurus_psrv_req_t *req,
                         isurus_psrv_resp_t *resp, void *ctx) {
    (void)req; (void)ctx;
    isurus_psrv_sleep_interruptible(srv, 5000);
    resp->status = 200;
    resp->body = "{\"late\":true}";
    resp->body_len = 13;
}

static int tcp_connect(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

typedef struct {
    uint16_t port;
    int got_200;
    int got_close;
} slow_cli_t;

static void *slow_cli_thread(void *arg) {
    slow_cli_t *c = (slow_cli_t *)arg;
    int fd = tcp_connect(c->port);
    if (fd < 0) return NULL;
    const char *req = "GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n";
    (void)send(fd, req, strlen(req), 0);
    char buf[1024] = {0};
    ssize_t n = recv(fd, buf, sizeof(buf) - 1, 0);
    if (n > 0) {
        if (strstr(buf, "200 OK") && strstr(buf, "{\"done\":true}")) c->got_200 = 1;
        if (strstr(buf, "Connection: close")) c->got_close = 1;
    }
    close(fd);
    return NULL;
}

static void test_zero_drop_graceful_drain(void) {
    isurus_psrv_t srv;
    isurus_psrv_init(&srv);
    isurus_psrv_route(&srv, "GET", "/slow", 0, handle_slow, NULL);
    assert(isurus_psrv_start(&srv, "127.0.0.1", 0) == 0);

    /* Probe checks while READY */
    {
        int fd = tcp_connect(srv.port);
        assert(fd >= 0);
        const char *r1 = "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";
        send(fd, r1, strlen(r1), 0);
        char b[512] = {0};
        assert(recv(fd, b, sizeof(b) - 1, 0) > 0 && strstr(b, "200 OK") && strstr(b, "alive"));

        const char *r2 = "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n";
        send(fd, r2, strlen(r2), 0);
        memset(b, 0, sizeof(b));
        assert(recv(fd, b, sizeof(b) - 1, 0) > 0 && strstr(b, "200 OK") && strstr(b, "ready"));
        close(fd);
    }

    /* 8 idle keep-alive conns */
    int idle_fds[8];
    for (int i = 0; i < 8; i++) {
        idle_fds[i] = tcp_connect(srv.port);
        assert(idle_fds[i] >= 0);
    }

    /* 16 concurrent /slow in-flight requests */
    slow_cli_t clis[16];
    pthread_t ths[16];
    for (int i = 0; i < 16; i++) {
        memset(&clis[i], 0, sizeof(clis[i]));
        clis[i].port = srv.port;
        assert(pthread_create(&ths[i], NULL, slow_cli_thread, &clis[i]) == 0);
    }

    /* Wait until all 16 are in-flight */
    for (int w = 0; w < 100; w++) {
        pthread_mutex_lock(&srv.lock);
        uint64_t inf = srv.in_flight_requests;
        pthread_mutex_unlock(&srv.lock);
        if (inf >= 16) break;
        struct timespec ts = {0, 5000000L};
        nanosleep(&ts, NULL);
    }

    isurus_psrv_initiate_drain(&srv, 2000);
    assert(srv.state == ISURUS_PSRV_DRAINING || srv.state == ISURUS_PSRV_STOPPED);

    for (int i = 0; i < 16; i++) {
        pthread_join(ths[i], NULL);
        assert(clis[i].got_200 == 1);
        assert(clis[i].got_close == 1);
    }
    isurus_psrv_wait_and_destroy(&srv);

    /* Listener closed: new TCP connect must fail */
    assert(tcp_connect(srv.port) < 0);
    for (int i = 0; i < 8; i++) close(idle_fds[i]);

    assert(srv.report.completed_during_drain == 16);
    assert(srv.report.forced_closed == 0);
    assert(srv.report.idle_closed_on_drain >= 8);
    assert(srv.report.timed_out == 0);
    printf("[PASS] zero_drop_drain: completed=16/16 forced=0 idle_closed=%llu duration=%llums\n",
           (unsigned long long)srv.report.idle_closed_on_drain,
           (unsigned long long)srv.report.drain_duration_ms);
}

static void test_forced_drain_timeout(void) {
    isurus_psrv_t srv;
    isurus_psrv_init(&srv);
    isurus_psrv_route(&srv, "GET", "/stuck", 0, handle_stuck, NULL);
    assert(isurus_psrv_start(&srv, "127.0.0.1", 0) == 0);

    int fd = tcp_connect(srv.port);
    assert(fd >= 0);
    const char *req = "GET /stuck HTTP/1.1\r\nHost: localhost\r\n\r\n";
    send(fd, req, strlen(req), 0);

    for (int w = 0; w < 100; w++) {
        pthread_mutex_lock(&srv.lock);
        uint64_t inf = srv.in_flight_requests;
        pthread_mutex_unlock(&srv.lock);
        if (inf >= 1) break;
        struct timespec ts = {0, 5000000L};
        nanosleep(&ts, NULL);
    }

    isurus_psrv_initiate_drain(&srv, 120);
    isurus_psrv_wait_and_destroy(&srv);
    close(fd);

    assert(srv.report.timed_out == 1);
    assert(srv.report.forced_closed >= 1);
    assert(srv.report.drain_duration_ms >= 100 && srv.report.drain_duration_ms < 1000);
    printf("[PASS] forced_drain_timeout: timed_out=1 forced_closed=%llu duration=%llums\n",
           (unsigned long long)srv.report.forced_closed,
           (unsigned long long)srv.report.drain_duration_ms);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    printf("=== Isurus Wave 16 Track 5: Production Graceful Shutdown Test ===\n");
    test_zero_drop_graceful_drain();
    test_forced_drain_timeout();
    printf("ALL GRACEFUL DRAIN TESTS PASSED\n");
    return 0;
}
