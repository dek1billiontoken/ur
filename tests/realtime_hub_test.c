/*
 * Isurus Wave 16 Track 4 — Live Stress Test for isurus_realtime_hub.h
 *
 * Tests:
 *   1. Live epoll/kqueue/poll event loop on 127.0.0.1:0 in background thread
 *   2. 256 simultaneous WebSocket clients (/ws/alerts) + 256 simultaneous SSE
 *      clients (/sse/alerts) = 512 concurrent live streaming connections
 *   3. Server broadcast fan-out verified intact across all 512 clients
 *   4. WS client-to-server masked text echo & PING/PONG round-trip
 *   5. Slow-consumer backpressure eviction (evicted_slow_consumers >= 1)
 *      while healthy clients keep receiving broadcasts smoothly
 *   6. Graceful shutdown delivering WS Close 1001 Going Away, 0 leaks
 */

#ifndef _POSIX_C_SOURCE
  #define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
  #define _DEFAULT_SOURCE
#endif

#include "isurus_realtime_hub.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define NUM_WS_CLIENTS   256
#define NUM_SSE_CLIENTS  256
#define NUM_BROADCASTS   3

typedef struct {
    int fd;
    uint8_t *buf;
    size_t len;
    size_t cap;
} test_client_t;

static void tc_init(test_client_t *tc, int fd) {
    tc->fd = fd;
    tc->len = 0;
    tc->cap = 4096;
    tc->buf = (uint8_t *)malloc(tc->cap);
    assert(tc->buf != NULL);
}

static void tc_free(test_client_t *tc) {
    if (tc->fd >= 0) {
        close(tc->fd);
        tc->fd = -1;
    }
    free(tc->buf);
    tc->buf = NULL;
    tc->len = 0;
    tc->cap = 0;
}

static void tc_append(test_client_t *tc, const uint8_t *data, size_t n) {
    if (tc->len + n > tc->cap) {
        size_t ncap = tc->cap * 2;
        while (ncap < tc->len + n) ncap *= 2;
        uint8_t *nb = (uint8_t *)realloc(tc->buf, ncap);
        assert(nb != NULL);
        tc->buf = nb;
        tc->cap = ncap;
    }
    memcpy(tc->buf + tc->len, data, n);
    tc->len += n;
}

static int connect_tcp(uint16_t port, int rcvbuf_bytes) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    if (rcvbuf_bytes > 0) {
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf_bytes, (socklen_t)sizeof(rcvbuf_bytes));
    }
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof(one));

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    assert(inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr) == 1);
    int rc = connect(fd, (struct sockaddr *)&sin, (socklen_t)sizeof(sin));
    if (rc != 0) {
        perror("connect");
        close(fd);
        return -1;
    }
    return fd;
}

static int send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int recv_until_hdr_end(test_client_t *tc, int timeout_ms) {
    uint64_t deadline = isurus_hub_now_ms() + (uint64_t)timeout_ms;
    while (isurus_hub_now_ms() < deadline) {
        size_t i;
        for (i = 0; i + 3 < tc->len; i++) {
            if (tc->buf[i] == '\r' && tc->buf[i + 1] == '\n' &&
                tc->buf[i + 2] == '\r' && tc->buf[i + 3] == '\n') {
                return (int)(i + 4);
            }
        }
        struct pollfd pfd;
        pfd.fd = tc->fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rem = (int)(deadline - isurus_hub_now_ms());
        if (rem <= 0) break;
        int r = poll(&pfd, 1, rem > 50 ? 50 : rem);
        if (r > 0 && (pfd.revents & POLLIN)) {
            uint8_t tmp[2048];
            ssize_t n = recv(tc->fd, tmp, sizeof(tmp), 0);
            if (n <= 0) return -1;
            tc_append(tc, tmp, (size_t)n);
        }
    }
    return -1;
}

static int ws_handshake(test_client_t *tc, uint16_t port, const char *path, int rcvbuf_bytes) {
    int fd = connect_tcp(port, rcvbuf_bytes);
    if (fd < 0) return -1;
    tc_init(tc, fd);

    const char *client_key = "dGhlIHNhbXBsZSBub25jZQ==";
    char req[512];
    int rlen = snprintf(req, sizeof(req),
        "GET %s HTTP/1.1\r\n"
        "Host: 127.0.0.1:%u\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n", path, (unsigned)port, client_key);
    assert(rlen > 0);
    if (send_all(fd, req, (size_t)rlen) != 0) return -1;

    int hdr_end = recv_until_hdr_end(tc, 5000);
    if (hdr_end < 0) return -1;

    char expected_accept[64];
    assert(isurus_hub_ws_accept(client_key, expected_accept, sizeof(expected_accept)) == 0);
    char hdr[1024];
    size_t hcopy = (size_t)hdr_end < sizeof(hdr) - 1 ? (size_t)hdr_end : sizeof(hdr) - 1;
    memcpy(hdr, tc->buf, hcopy);
    hdr[hcopy] = '\0';
    assert(strstr(hdr, "101 Switching Protocols") != NULL);
    assert(strstr(hdr, expected_accept) != NULL);

    size_t leftover = tc->len - (size_t)hdr_end;
    if (leftover > 0) memmove(tc->buf, tc->buf + hdr_end, leftover);
    tc->len = leftover;
    return 0;
}

static int sse_handshake(test_client_t *tc, uint16_t port, const char *path, const char *last_id) {
    int fd = connect_tcp(port, 0);
    if (fd < 0) return -1;
    tc_init(tc, fd);

    char req[512];
    int rlen = snprintf(req, sizeof(req),
        "GET %s HTTP/1.1\r\n"
        "Host: 127.0.0.1:%u\r\n"
        "Accept: text/event-stream\r\n"
        "Last-Event-ID: %s\r\n"
        "\r\n", path, (unsigned)port, last_id ? last_id : "");
    assert(rlen > 0);
    if (send_all(fd, req, (size_t)rlen) != 0) return -1;

    int hdr_end = recv_until_hdr_end(tc, 5000);
    if (hdr_end < 0) return -1;

    char hdr[1024];
    size_t hcopy = (size_t)hdr_end < sizeof(hdr) - 1 ? (size_t)hdr_end : sizeof(hdr) - 1;
    memcpy(hdr, tc->buf, hcopy);
    hdr[hcopy] = '\0';
    assert(strstr(hdr, "200 OK") != NULL);
    assert(strstr(hdr, "text/event-stream") != NULL);

    size_t leftover = tc->len - (size_t)hdr_end;
    if (leftover > 0) memmove(tc->buf, tc->buf + hdr_end, leftover);
    tc->len = leftover;
    return 0;
}

static int ws_send_masked(int fd, uint8_t opcode, const uint8_t *payload, size_t len) {
    uint8_t mask[4] = { 0x37, 0xFA, 0x21, 0x3D };
    uint8_t hdr[14];
    size_t hlen = 0;
    hdr[0] = (uint8_t)(0x80u | (opcode & 0x0Fu));
    if (len <= 125u) {
        hdr[1] = (uint8_t)(0x80u | len);
        hlen = 2;
    } else {
        hdr[1] = (uint8_t)(0x80u | 126u);
        hdr[2] = (uint8_t)((len >> 8) & 0xFFu);
        hdr[3] = (uint8_t)(len & 0xFFu);
        hlen = 4;
    }
    memcpy(hdr + hlen, mask, 4);
    hlen += 4;
    if (send_all(fd, hdr, hlen) != 0) return -1;
    if (len > 0) {
        uint8_t *masked = (uint8_t *)malloc(len);
        assert(masked != NULL);
        size_t i;
        for (i = 0; i < len; i++) masked[i] = payload[i] ^ mask[i & 3u];
        int rc = send_all(fd, masked, len);
        free(masked);
        return rc;
    }
    return 0;
}

static int ws_try_pop_frame(test_client_t *tc, uint8_t *out_opcode, uint8_t **out_payload, size_t *out_len) {
    if (tc->len < 2) return 0;
    uint8_t b0 = tc->buf[0];
    uint8_t b1 = tc->buf[1];
    uint8_t op = b0 & 0x0Fu;
    uint64_t plen = b1 & 0x7Fu;
    size_t pos = 2;
    if (plen == 126u) {
        if (tc->len < 4) return 0;
        plen = ((uint64_t)tc->buf[2] << 8) | (uint64_t)tc->buf[3];
        pos = 4;
    } else if (plen == 127u) {
        if (tc->len < 10) return 0;
        plen = 0;
        size_t k;
        for (k = 0; k < 8; k++) plen = (plen << 8) | (uint64_t)tc->buf[2 + k];
        pos = 10;
    }
    if (tc->len < pos + (size_t)plen) return 0;
    *out_opcode = op;
    *out_len = (size_t)plen;
    *out_payload = NULL;
    if (plen > 0) {
        *out_payload = (uint8_t *)malloc((size_t)plen + 1);
        assert(*out_payload != NULL);
        memcpy(*out_payload, tc->buf + pos, (size_t)plen);
        (*out_payload)[plen] = '\0';
    }
    size_t total = pos + (size_t)plen;
    size_t rem = tc->len - total;
    if (rem > 0) memmove(tc->buf, tc->buf + total, rem);
    tc->len = rem;
    return 1;
}

static int ws_recv_frame(test_client_t *tc, uint8_t *out_opcode, uint8_t **out_payload,
                         size_t *out_len, int timeout_ms) {
    uint64_t deadline = isurus_hub_now_ms() + (uint64_t)timeout_ms;
    for (;;) {
        if (ws_try_pop_frame(tc, out_opcode, out_payload, out_len)) return 1;
        uint64_t now = isurus_hub_now_ms();
        if (now >= deadline) return 0;
        struct pollfd pfd;
        pfd.fd = tc->fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rem = (int)(deadline - now);
        int r = poll(&pfd, 1, rem > 50 ? 50 : rem);
        if (r > 0 && (pfd.revents & POLLIN)) {
            uint8_t tmp[8192];
            ssize_t n = recv(tc->fd, tmp, sizeof(tmp), 0);
            if (n <= 0) return -1;
            tc_append(tc, tmp, (size_t)n);
        }
    }
}

static int sse_recv_until_substr(test_client_t *tc, const char *needle, int timeout_ms) {
    size_t nlen = strlen(needle);
    uint64_t deadline = isurus_hub_now_ms() + (uint64_t)timeout_ms;
    for (;;) {
        if (tc->len >= nlen) {
            size_t i;
            for (i = 0; i + nlen <= tc->len; i++) {
                if (memcmp(tc->buf + i, needle, nlen) == 0) return 1;
            }
        }
        uint64_t now = isurus_hub_now_ms();
        if (now >= deadline) return 0;
        struct pollfd pfd;
        pfd.fd = tc->fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rem = (int)(deadline - now);
        int r = poll(&pfd, 1, rem > 50 ? 50 : rem);
        if (r > 0 && (pfd.revents & POLLIN)) {
            uint8_t tmp[4096];
            ssize_t n = recv(tc->fd, tmp, sizeof(tmp), 0);
            if (n <= 0) return -1;
            tc_append(tc, tmp, (size_t)n);
        }
    }
}

static void *hub_thread_main(void *arg) {
    isurus_hub_t *hub = (isurus_hub_t *)arg;
    (void)isurus_hub_run(hub);
    return NULL;
}

static void on_sub_cb(struct isurus_hub *hub, uint64_t client_id, const char *room,
                      int is_ws, const char *last_event_id, void *user_data) {
    (void)hub; (void)client_id; (void)room;
    int *captured_last_id = (int *)user_data;
    if (!is_ws && last_event_id && strcmp(last_event_id, "evt-42") == 0) {
        __sync_fetch_and_add(captured_last_id, 1);
    }
}

static void wait_for_upgrades(isurus_hub_t *hub, uint64_t want_ws, uint64_t want_sse, int timeout_ms) {
    uint64_t deadline = isurus_hub_now_ms() + (uint64_t)timeout_ms;
    while (isurus_hub_now_ms() < deadline) {
        isurus_hub_stats_t st;
        isurus_hub_get_stats(hub, &st);
        if (st.active_ws >= want_ws && st.active_sse >= want_sse) return;
        struct timespec req = { 0, 5 * 1000 * 1000 };
        nanosleep(&req, NULL);
    }
}

int main(void) {
    printf("=== Isurus Wave 16 Track 4: Live Realtime Hub Stress Test ===\n");

    int captured_last_id = 0;
    isurus_hub_config_t cfg;
    isurus_hub_config_default(&cfg);
    cfg.bind_addr = "127.0.0.1";
    cfg.port = 0;
    cfg.max_clients = 1024;
    cfg.max_write_buf = 32768;
    cfg.init_write_buf = 4096;
    cfg.heartbeat_ms = 200;
    cfg.idle_timeout_ms = 30000;
    cfg.poll_timeout_ms = 25;
    cfg.shutdown_drain_ms = 1000;
    cfg.echo_ws_messages = 1;
    cfg.on_sub = on_sub_cb;
    cfg.user_data = &captured_last_id;

    isurus_hub_t hub;
    assert(isurus_hub_init(&hub, &cfg) == 0);
    uint16_t port = isurus_hub_port(&hub);
    assert(port > 0);
    printf("[1] Hub listening on 127.0.0.1:%u (max_write_buf=%zu)\n",
           (unsigned)port, cfg.max_write_buf);

    pthread_t th;
    assert(pthread_create(&th, NULL, hub_thread_main, &hub) == 0);

    test_client_t *ws_clients = (test_client_t *)calloc(NUM_WS_CLIENTS, sizeof(test_client_t));
    test_client_t *sse_clients = (test_client_t *)calloc(NUM_SSE_CLIENTS, sizeof(test_client_t));
    assert(ws_clients && sse_clients);

    int i, m;
    for (i = 0; i < NUM_WS_CLIENTS; i++) {
        assert(ws_handshake(&ws_clients[i], port, "/ws/alerts", 0) == 0);
    }
    for (i = 0; i < NUM_SSE_CLIENTS; i++) {
        assert(sse_handshake(&sse_clients[i], port, "/sse/alerts", "evt-42") == 0);
    }
    wait_for_upgrades(&hub, NUM_WS_CLIENTS, NUM_SSE_CLIENTS, 5000);
    {
        uint64_t deadline = isurus_hub_now_ms() + 2000;
        while (__sync_fetch_and_add(&captured_last_id, 0) < NUM_SSE_CLIENTS &&
               isurus_hub_now_ms() < deadline) {
            struct timespec req = { 0, 1 * 1000 * 1000 };
            nanosleep(&req, NULL);
        }
    }

    isurus_hub_stats_t st;
    isurus_hub_get_stats(&hub, &st);
    assert(st.active_ws == NUM_WS_CLIENTS);
    assert(st.active_sse == NUM_SSE_CLIENTS);
    assert(captured_last_id == NUM_SSE_CLIENTS);
    printf("[2] Connected %llu WS + %llu SSE = %llu live clients (Last-Event-ID captured=%d)\n",
           (unsigned long long)st.active_ws,
           (unsigned long long)st.active_sse,
           (unsigned long long)(st.active_ws + st.active_sse),
           captured_last_id);

    const char *msgs[NUM_BROADCASTS] = {
        "alert-alpha-001",
        "alert-beta-002",
        "alert-gamma-003"
    };
    for (m = 0; m < NUM_BROADCASTS; m++) {
        int d_ws = isurus_hub_broadcast(&hub, "/ws/alerts", msgs[m], strlen(msgs[m]));
        int d_sse = isurus_hub_broadcast_event(&hub, "/sse/alerts", "alert",
                                               "id-1", msgs[m], strlen(msgs[m]));
        assert(d_ws == NUM_WS_CLIENTS);
        assert(d_sse == NUM_SSE_CLIENTS);
    }

    int ws_verified = 0;
    for (i = 0; i < NUM_WS_CLIENTS; i++) {
        int got = 0;
        while (got < NUM_BROADCASTS) {
            uint8_t op = 0;
            uint8_t *payload = NULL;
            size_t plen = 0;
            assert(ws_recv_frame(&ws_clients[i], &op, &payload, &plen, 5000) == 1);
            if (op == ISURUS_HUB_WS_OP_PING) {
                (void)ws_send_masked(ws_clients[i].fd, ISURUS_HUB_WS_OP_PONG, payload, plen);
                free(payload);
                continue;
            }
            assert(op == ISURUS_HUB_WS_OP_TEXT);
            assert(payload != NULL);
            assert(plen == strlen(msgs[got]));
            assert(memcmp(payload, msgs[got], plen) == 0);
            free(payload);
            got++;
        }
        ws_verified++;
    }

    int sse_verified = 0;
    for (i = 0; i < NUM_SSE_CLIENTS; i++) {
        for (m = 0; m < NUM_BROADCASTS; m++) {
            char expected[128];
            snprintf(expected, sizeof(expected), "data: %s\n", msgs[m]);
            assert(sse_recv_until_substr(&sse_clients[i], expected, 5000) == 1);
        }
        sse_verified++;
    }
    printf("[3] Fan-out verified intact: %d WS x %d msgs + %d SSE x %d msgs = %d deliveries\n",
           ws_verified, NUM_BROADCASTS, sse_verified, NUM_BROADCASTS,
           (ws_verified + sse_verified) * NUM_BROADCASTS);

    {
        const char *echo_msg = "hello-isurus-masked-echo";
        assert(ws_send_masked(ws_clients[0].fd, ISURUS_HUB_WS_OP_TEXT,
                              (const uint8_t *)echo_msg, strlen(echo_msg)) == 0);
        int got_echo = 0;
        while (!got_echo) {
            uint8_t op = 0;
            uint8_t *payload = NULL;
            size_t plen = 0;
            assert(ws_recv_frame(&ws_clients[0], &op, &payload, &plen, 5000) == 1);
            if (op == ISURUS_HUB_WS_OP_PING) { free(payload); continue; }
            assert(op == ISURUS_HUB_WS_OP_TEXT);
            assert(plen == strlen(echo_msg) && memcmp(payload, echo_msg, plen) == 0);
            free(payload);
            got_echo = 1;
        }

        const char *ping_payload = "ping-42";
        assert(ws_send_masked(ws_clients[0].fd, ISURUS_HUB_WS_OP_PING,
                              (const uint8_t *)ping_payload, strlen(ping_payload)) == 0);
        int got_pong = 0;
        while (!got_pong) {
            uint8_t op = 0;
            uint8_t *payload = NULL;
            size_t plen = 0;
            assert(ws_recv_frame(&ws_clients[0], &op, &payload, &plen, 5000) == 1);
            if (op == ISURUS_HUB_WS_OP_PING) { free(payload); continue; }
            assert(op == ISURUS_HUB_WS_OP_PONG);
            assert(plen == strlen(ping_payload) && memcmp(payload, ping_payload, plen) == 0);
            free(payload);
            got_pong = 1;
        }
        printf("[4] WS masked text echo & PING/PONG verified\n");
    }

    for (i = 0; i < NUM_WS_CLIENTS; i++) tc_free(&ws_clients[i]);
    for (i = 0; i < NUM_SSE_CLIENTS; i++) tc_free(&sse_clients[i]);
    free(ws_clients);
    free(sse_clients);

    {
        uint64_t deadline = isurus_hub_now_ms() + 2000;
        while (isurus_hub_now_ms() < deadline) {
            isurus_hub_get_stats(&hub, &st);
            if (st.active_clients == 0) break;
            struct timespec req = { 0, 5 * 1000 * 1000 };
            nanosleep(&req, NULL);
        }
    }

    test_client_t slow_c, healthy_c;
    assert(ws_handshake(&slow_c, port, "/ws/bp", 4096) == 0);
    assert(ws_handshake(&healthy_c, port, "/ws/bp", 0) == 0);
    wait_for_upgrades(&hub, 2, 0, 2000);

    uint64_t evict_before;
    isurus_hub_get_stats(&hub, &st);
    evict_before = st.evicted_slow_consumers;

    size_t blob_len = 16384;
    char *blob = (char *)malloc(blob_len);
    assert(blob != NULL);
    memset(blob, 'X', blob_len);

    int healthy_got = 0;
    int burst;
    for (burst = 0; burst < 1024; burst++) {
        (void)isurus_hub_broadcast(&hub, "/ws/bp", blob, blob_len);
        for (;;) {
            struct pollfd pfd;
            pfd.fd = healthy_c.fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            if (poll(&pfd, 1, 1) > 0 && (pfd.revents & POLLIN)) {
                uint8_t tmp[32768];
                ssize_t n = recv(healthy_c.fd, tmp, sizeof(tmp), 0);
                if (n <= 0) break;
                tc_append(&healthy_c, tmp, (size_t)n);
                uint8_t op = 0;
                uint8_t *pl = NULL;
                size_t pl_len = 0;
                while (ws_try_pop_frame(&healthy_c, &op, &pl, &pl_len)) {
                    if (op == ISURUS_HUB_WS_OP_TEXT && pl_len == blob_len) {
                        healthy_got++;
                    }
                    free(pl);
                }
            } else {
                break;
            }
        }
        isurus_hub_get_stats(&hub, &st);
        if (st.evicted_slow_consumers > evict_before) break;
    }
    free(blob);

    isurus_hub_get_stats(&hub, &st);
    assert(st.evicted_slow_consumers > evict_before);
    const char *final_msg = "still-alive-after-eviction";
    assert(isurus_hub_broadcast(&hub, "/ws/bp", final_msg, strlen(final_msg)) >= 1);
    int got_final = 0;
    while (!got_final) {
        uint8_t op = 0;
        uint8_t *pl = NULL;
        size_t pl_len = 0;
        assert(ws_recv_frame(&healthy_c, &op, &pl, &pl_len, 5000) == 1);
        if (op == ISURUS_HUB_WS_OP_TEXT && pl_len == strlen(final_msg) &&
            memcmp(pl, final_msg, pl_len) == 0) {
            got_final = 1;
        }
        free(pl);
    }
    printf("[5] Backpressure eviction verified: evicted_slow_consumers=%llu, healthy_received=%d+%d (burst=%d)\n",
           (unsigned long long)st.evicted_slow_consumers, healthy_got, got_final, burst + 1);

    tc_free(&slow_c);

    isurus_hub_stop(&hub);
    int got_close_1001 = 0;
    {
        uint64_t deadline = isurus_hub_now_ms() + 3000;
        while (isurus_hub_now_ms() < deadline && !got_close_1001) {
            uint8_t op = 0;
            uint8_t *pl = NULL;
            size_t pl_len = 0;
            int r = ws_recv_frame(&healthy_c, &op, &pl, &pl_len, 500);
            if (r <= 0) break;
            if (op == ISURUS_HUB_WS_OP_CLOSE && pl_len >= 2) {
                uint16_t code = (uint16_t)(((uint16_t)pl[0] << 8) | (uint16_t)pl[1]);
                if (code == 1001u) got_close_1001 = 1;
            }
            free(pl);
        }
    }
    assert(got_close_1001 == 1);
    tc_free(&healthy_c);

    assert(pthread_join(th, NULL) == 0);
    isurus_hub_get_stats(&hub, &st);
    isurus_hub_destroy(&hub);

    printf("[6] Graceful shutdown verified: WS Close 1001 received, heartbeats_sent=%llu, bytes_sent=%llu\n",
           (unsigned long long)st.heartbeats_sent,
           (unsigned long long)st.bytes_sent);
    printf("=== ALL TESTS PASSED ===\n");
    return 0;
}
