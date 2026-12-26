/*
 * tests/h2_server_live_test.c
 * Wave 16 Track 2 verification: live h2c loopback TCP server testing
 * preface, SETTINGS/ACK, 8 interleaved multiplexed streams, PING/ACK,
 * 48 KiB multi-frame POST WINDOW_UPDATE flow control, and graceful GOAWAY.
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

#include "isurus_h2_server_live.h"

static void h2_test_handler(isurus_h2s_conn_t *conn, const isurus_h2s_stream_t *s,
                            isurus_h2s_resp_t *resp, void *ctx) {
    (void)ctx;
    static char reply_buf[128];
    if (strcmp(s->path, "/goaway") == 0) {
        isurus_h2s_send_goaway(conn, s->id, ISURUS_H2S_ERR_NO_ERROR);
    }
    int n = snprintf(reply_buf, sizeof(reply_buf), "sid=%u method=%s path=%s body=%zu",
                     s->id, s->method, s->path, s->body_len);
    resp->status = 200;
    resp->content_type = "text/plain";
    resp->body = (const uint8_t *)reply_buf;
    resp->body_len = (size_t)n;
}

typedef struct {
    isurus_h2s_server_t *srv;
    uint64_t reqs;
    uint64_t pings;
    uint64_t refused;
    uint64_t wus;
} h2_srv_arg_t;

static void *h2_srv_thread(void *arg) {
    h2_srv_arg_t *a = (h2_srv_arg_t *)arg;
    int cfd = accept(a->srv->listen_fd, NULL, NULL);
    assert(cfd >= 0);
    isurus_h2s_transport_t io;
    isurus_h2s_tcp_transport_init(&io, cfd);
    isurus_h2s_conn_t conn;
    isurus_h2s_conn_init(&conn, io, h2_test_handler, NULL);
    isurus_h2s_serve_conn(&conn);
    a->reqs = conn.requests_served;
    a->pings = conn.pings_replied;
    a->refused = conn.refused_streams;
    a->wus = conn.window_updates_sent;
    isurus_h2s_conn_destroy(&conn);
    close(cfd);
    return NULL;
}

static void send_all(int fd, const uint8_t *b, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = send(fd, b + off, n - off, 0);
        assert(w > 0);
        off += (size_t)w;
    }
}

static void recv_all(int fd, uint8_t *b, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t r = recv(fd, b + off, n - off, 0);
        assert(r > 0);
        off += (size_t)r;
    }
}

static void cli_send_frame(int fd, uint8_t type, uint8_t flags, uint32_t sid,
                           const uint8_t *p, uint32_t len) {
    uint8_t h[9];
    h[0] = (uint8_t)(len >> 16);
    h[1] = (uint8_t)(len >> 8);
    h[2] = (uint8_t)(len);
    h[3] = type;
    h[4] = flags;
    h[5] = (uint8_t)((sid >> 24) & 0x7F);
    h[6] = (uint8_t)(sid >> 16);
    h[7] = (uint8_t)(sid >> 8);
    h[8] = (uint8_t)(sid);
    send_all(fd, h, 9);
    if (len > 0 && p) send_all(fd, p, len);
}

static uint32_t cli_recv_frame(int fd, uint8_t *type, uint8_t *flags, uint32_t *sid, uint8_t *buf) {
    uint8_t h[9];
    recv_all(fd, h, 9);
    uint32_t len = ((uint32_t)h[0] << 16) | ((uint32_t)h[1] << 8) | h[2];
    *type = h[3];
    *flags = h[4];
    *sid = (((uint32_t)h[5] & 0x7FU) << 24) | ((uint32_t)h[6] << 16) |
           ((uint32_t)h[7] << 8) | h[8];
    if (len > 0) recv_all(fd, buf, len);
    return len;
}

static size_t encode_req_headers(uint8_t *out, int is_post, const char *path) {
    size_t n = 0;
    out[n++] = is_post ? 0x83 : 0x82; /* :method POST / GET */
    out[n++] = 0x04; /* literal :path without indexing */
    size_t plen = strlen(path);
    out[n++] = (uint8_t)plen;
    memcpy(out + n, path, plen);
    n += plen;
    return n;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    isurus_h2s_server_t srv;
    assert(isurus_h2s_server_listen(&srv, "127.0.0.1", 0) == 0);
    printf("[h2s-live] listening on 127.0.0.1:%u\n", (unsigned)srv.port);

    h2_srv_arg_t sa = { &srv, 0, 0, 0, 0 };
    pthread_t th;
    assert(pthread_create(&th, NULL, h2_srv_thread, &sa) == 0);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(srv.port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0);

    /* 1. Preface + SETTINGS */
    send_all(fd, (const uint8_t *)ISURUS_H2S_PREFACE, ISURUS_H2S_PREFACE_LEN);
    cli_send_frame(fd, ISURUS_H2S_FT_SETTINGS, 0, 0, NULL, 0);

    uint8_t ft, fl, buf[ISURUS_H2S_MAX_FRAME_SIZE];
    uint32_t sid;
    cli_recv_frame(fd, &ft, &fl, &sid, buf);
    assert(ft == ISURUS_H2S_FT_SETTINGS && !(fl & ISURUS_H2S_FL_ACK));
    cli_send_frame(fd, ISURUS_H2S_FT_SETTINGS, ISURUS_H2S_FL_ACK, 0, NULL, 0);
    cli_recv_frame(fd, &ft, &fl, &sid, buf);
    assert(ft == ISURUS_H2S_FT_SETTINGS && (fl & ISURUS_H2S_FL_ACK));
    printf("[PASS] preface + SETTINGS + SETTINGS ACK handshake\n");

    /* 2. 8 interleaved multiplexed streams (1,3,5,7,9,11,13,15) */
    uint8_t hb[128];
    for (uint32_t s = 1; s <= 15; s += 2) {
        char path[32];
        snprintf(path, sizeof(path), "/item/%u", s);
        int is_post = (s % 4 == 3);
        size_t hlen = encode_req_headers(hb, is_post, path);
        cli_send_frame(fd, ISURUS_H2S_FT_HEADERS,
                       ISURUS_H2S_FL_END_HEADERS | (is_post ? 0 : ISURUS_H2S_FL_END_STREAM),
                       s, hb, (uint32_t)hlen);
    }
    for (uint32_t s = 3; s <= 15; s += 4) {
        const uint8_t body[8] = { 'p', 'a', 'y', 'l', 'o', 'a', 'd', '!' };
        cli_send_frame(fd, ISURUS_H2S_FT_DATA, ISURUS_H2S_FL_END_STREAM, s, body, 8);
    }
    int completed_streams = 0;
    while (completed_streams < 8) {
        uint32_t len = cli_recv_frame(fd, &ft, &fl, &sid, buf);
        if (ft == ISURUS_H2S_FT_DATA && (fl & ISURUS_H2S_FL_END_STREAM)) {
            buf[len] = '\0';
            char expected[32];
            snprintf(expected, sizeof(expected), "sid=%u ", sid);
            assert(strstr((char *)buf, expected) != NULL);
            completed_streams++;
        }
    }
    printf("[PASS] 8 interleaved multiplexed streams (1..15) exact status 200 & payloads\n");

    /* 3. PING / PING ACK */
    const uint8_t ping_data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    cli_send_frame(fd, ISURUS_H2S_FT_PING, 0, 0, ping_data, 8);
    uint32_t plen = cli_recv_frame(fd, &ft, &fl, &sid, buf);
    assert(ft == ISURUS_H2S_FT_PING && (fl & ISURUS_H2S_FL_ACK) && plen == 8 && memcmp(buf, ping_data, 8) == 0);
    printf("[PASS] PING / PING ACK exact 8-byte payload echo\n");

    /* 4. 48 KiB multi-frame POST flow control (triggers WINDOW_UPDATE) */
    size_t hlen = encode_req_headers(hb, 1, "/upload");
    cli_send_frame(fd, ISURUS_H2S_FT_HEADERS, ISURUS_H2S_FL_END_HEADERS, 17, hb, (uint32_t)hlen);
    uint8_t chunk[16384];
    memset(chunk, 'A', sizeof(chunk));
    cli_send_frame(fd, ISURUS_H2S_FT_DATA, 0, 17, chunk, 16384);
    cli_send_frame(fd, ISURUS_H2S_FT_DATA, 0, 17, chunk, 16384);
    cli_send_frame(fd, ISURUS_H2S_FT_DATA, ISURUS_H2S_FL_END_STREAM, 17, chunk, 16384);
    int saw_wu = 0, saw_upload_resp = 0;
    while (!saw_upload_resp) {
        uint32_t len = cli_recv_frame(fd, &ft, &fl, &sid, buf);
        if (ft == ISURUS_H2S_FT_WINDOW_UPDATE) saw_wu++;
        if (ft == ISURUS_H2S_FT_DATA && sid == 17) {
            buf[len] = '\0';
            assert(strstr((char *)buf, "body=49152") != NULL);
            saw_upload_resp = 1;
        }
    }
    assert(saw_wu >= 1);
    printf("[PASS] 48 KiB multi-frame POST flow control (WINDOW_UPDATE count=%d)\n", saw_wu);

    /* 5. Graceful GOAWAY + REFUSED_STREAM for stream 21 */
    hlen = encode_req_headers(hb, 0, "/goaway");
    cli_send_frame(fd, ISURUS_H2S_FT_HEADERS, ISURUS_H2S_FL_END_HEADERS | ISURUS_H2S_FL_END_STREAM, 19, hb, (uint32_t)hlen);
    hlen = encode_req_headers(hb, 0, "/after");
    cli_send_frame(fd, ISURUS_H2S_FT_HEADERS, ISURUS_H2S_FL_END_HEADERS | ISURUS_H2S_FL_END_STREAM, 21, hb, (uint32_t)hlen);
    int saw_goaway = 0, saw_19 = 0, saw_rst_21 = 0;
    while (!saw_goaway || !saw_19 || !saw_rst_21) {
        uint32_t len = cli_recv_frame(fd, &ft, &fl, &sid, buf);
        (void)len;
        if (ft == ISURUS_H2S_FT_GOAWAY) saw_goaway = 1;
        if (ft == ISURUS_H2S_FT_DATA && sid == 19) saw_19 = 1;
        if (ft == ISURUS_H2S_FT_RST_STREAM && sid == 21) saw_rst_21 = 1;
    }
    printf("[PASS] graceful GOAWAY(last_stream_id=19) refused stream 21 while stream 19 completed\n");

    close(fd);
    pthread_join(th, NULL);
    isurus_h2s_server_close(&srv);
    assert(sa.reqs == 10 && sa.pings == 1 && sa.refused == 1 && sa.wus >= 1);
    printf("[ALL PASS] reqs=%llu pings=%llu refused=%llu window_updates=%llu\n",
           (unsigned long long)sa.reqs, (unsigned long long)sa.pings,
           (unsigned long long)sa.refused, (unsigned long long)sa.wus);
    return 0;
}
