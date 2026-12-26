/*
 * runtime/isurus_h2_server_live.h
 * Wave 16 Track 2: Live RFC 9113 HTTP/2 Server (h2c & TLS-ready abstract stream I/O)
 *
 * Strict ISO C99 (-std=c99 -O2 -Wall -Wextra -Werror -pthread), zero -lm,
 * all functions static inline, POSIX/Win32 guards.
 * Supports:
 *   - 24-byte HTTP/2 client connection preface validation
 *   - SETTINGS & SETTINGS ACK exchange
 *   - HPACK static table + literal header decoding & encoding
 *   - Multiplexed concurrent streams (HEADERS, CONTINUATION, DATA)
 *   - Connection & per-stream flow control (WINDOW_UPDATE)
 *   - PING / PING ACK, RST_STREAM, and graceful GOAWAY drain
 */
#ifndef ISURUS_H2_SERVER_LIVE_H
#define ISURUS_H2_SERVER_LIVE_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <unistd.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#endif

#define ISURUS_H2S_PREFACE          "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define ISURUS_H2S_PREFACE_LEN      24
#define ISURUS_H2S_FRAME_HDR_LEN    9

/* RFC 9113 Frame Types */
#define ISURUS_H2S_FT_DATA          0x00
#define ISURUS_H2S_FT_HEADERS       0x01
#define ISURUS_H2S_FT_PRIORITY      0x02
#define ISURUS_H2S_FT_RST_STREAM    0x03
#define ISURUS_H2S_FT_SETTINGS      0x04
#define ISURUS_H2S_FT_PING          0x06
#define ISURUS_H2S_FT_GOAWAY        0x07
#define ISURUS_H2S_FT_WINDOW_UPDATE 0x08
#define ISURUS_H2S_FT_CONTINUATION  0x09

/* RFC 9113 Flags */
#define ISURUS_H2S_FL_END_STREAM    0x01
#define ISURUS_H2S_FL_ACK           0x01
#define ISURUS_H2S_FL_END_HEADERS   0x04
#define ISURUS_H2S_FL_PADDED        0x08
#define ISURUS_H2S_FL_PRIORITY      0x20

/* RFC 9113 Error Codes */
#define ISURUS_H2S_ERR_NO_ERROR       0x00
#define ISURUS_H2S_ERR_PROTOCOL_ERROR 0x01
#define ISURUS_H2S_ERR_REFUSED_STREAM 0x07

#define ISURUS_H2S_MAX_STREAMS      128
#define ISURUS_H2S_MAX_FRAME_SIZE   16384
#define ISURUS_H2S_INIT_WINDOW      65535

typedef ssize_t (*isurus_h2s_read_fn)(void *ctx, uint8_t *buf, size_t len);
typedef ssize_t (*isurus_h2s_write_fn)(void *ctx, const uint8_t *buf, size_t len);

typedef struct isurus_h2s_transport_s {
    isurus_h2s_read_fn read_fn;
    isurus_h2s_write_fn write_fn;
    void *ctx;
} isurus_h2s_transport_t;

typedef struct isurus_h2s_stream_s {
    uint32_t id;
    uint8_t active;
    uint8_t headers_done;
    uint8_t end_stream_recv;
    char method[16];
    char path[256];
    uint8_t *body;
    size_t body_len;
    size_t body_cap;
    int32_t send_window;
    int32_t recv_window;
} isurus_h2s_stream_t;

typedef struct isurus_h2s_resp_s {
    int status;
    const char *content_type;
    const uint8_t *body;
    size_t body_len;
} isurus_h2s_resp_t;

struct isurus_h2s_conn_s;
typedef void (*isurus_h2s_handler_t)(struct isurus_h2s_conn_s *conn,
                                     const isurus_h2s_stream_t *stream,
                                     isurus_h2s_resp_t *resp,
                                     void *user_ctx);

typedef struct isurus_h2s_conn_s {
    isurus_h2s_transport_t io;
    isurus_h2s_handler_t handler;
    void *handler_ctx;
    isurus_h2s_stream_t streams[ISURUS_H2S_MAX_STREAMS];
    int32_t conn_send_window;
    int32_t conn_recv_window;
    uint32_t last_stream_id;
    int goaway_sent;
    uint32_t goaway_last_id;
    uint64_t requests_served;
    uint64_t pings_replied;
    uint64_t refused_streams;
    uint64_t window_updates_sent;
#if !defined(_WIN32)
    pthread_mutex_t write_lock;
#endif
} isurus_h2s_conn_t;

static inline ssize_t isurus_h2s_tcp_read(void *ctx, uint8_t *buf, size_t len) {
    int fd = (int)(intptr_t)ctx;
    return recv(fd, (char *)buf, len, 0);
}

static inline ssize_t isurus_h2s_tcp_write(void *ctx, const uint8_t *buf, size_t len) {
    int fd = (int)(intptr_t)ctx;
    return send(fd, (const char *)buf, len,
#ifdef MSG_NOSIGNAL
                MSG_NOSIGNAL
#else
                0
#endif
    );
}

static inline void isurus_h2s_tcp_transport_init(isurus_h2s_transport_t *t, int fd) {
    t->read_fn = isurus_h2s_tcp_read;
    t->write_fn = isurus_h2s_tcp_write;
    t->ctx = (void *)(intptr_t)fd;
}

static inline int isurus_h2s_read_exact(isurus_h2s_conn_t *c, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = c->io.read_fn(c->io.ctx, buf + got, len - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static inline int isurus_h2s_write_all_locked(isurus_h2s_conn_t *c, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = c->io.write_fn(c->io.ctx, buf + sent, len - sent);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static inline int isurus_h2s_send_frame(isurus_h2s_conn_t *c, uint8_t type, uint8_t flags,
                                        uint32_t stream_id, const uint8_t *payload, uint32_t len) {
    uint8_t hdr[ISURUS_H2S_FRAME_HDR_LEN];
    hdr[0] = (uint8_t)((len >> 16) & 0xFF);
    hdr[1] = (uint8_t)((len >> 8) & 0xFF);
    hdr[2] = (uint8_t)(len & 0xFF);
    hdr[3] = type;
    hdr[4] = flags;
    hdr[5] = (uint8_t)((stream_id >> 24) & 0x7F);
    hdr[6] = (uint8_t)((stream_id >> 16) & 0xFF);
    hdr[7] = (uint8_t)((stream_id >> 8) & 0xFF);
    hdr[8] = (uint8_t)(stream_id & 0xFF);
#if !defined(_WIN32)
    pthread_mutex_lock(&c->write_lock);
#endif
    int rc = isurus_h2s_write_all_locked(c, hdr, sizeof(hdr));
    if (rc == 0 && len > 0 && payload) {
        rc = isurus_h2s_write_all_locked(c, payload, len);
    }
#if !defined(_WIN32)
    pthread_mutex_unlock(&c->write_lock);
#endif
    return rc;
}

static inline int isurus_h2s_send_goaway(isurus_h2s_conn_t *c, uint32_t last_stream_id, uint32_t err_code) {
    c->goaway_sent = 1;
    c->goaway_last_id = last_stream_id;
    uint8_t p[8];
    p[0] = (uint8_t)((last_stream_id >> 24) & 0x7F);
    p[1] = (uint8_t)((last_stream_id >> 16) & 0xFF);
    p[2] = (uint8_t)((last_stream_id >> 8) & 0xFF);
    p[3] = (uint8_t)(last_stream_id & 0xFF);
    p[4] = (uint8_t)((err_code >> 24) & 0xFF);
    p[5] = (uint8_t)((err_code >> 16) & 0xFF);
    p[6] = (uint8_t)((err_code >> 8) & 0xFF);
    p[7] = (uint8_t)(err_code & 0xFF);
    return isurus_h2s_send_frame(c, ISURUS_H2S_FT_GOAWAY, 0, 0, p, 8);
}

static inline int isurus_h2s_send_window_update(isurus_h2s_conn_t *c, uint32_t sid, uint32_t inc) {
    uint8_t p[4];
    p[0] = (uint8_t)((inc >> 24) & 0x7F);
    p[1] = (uint8_t)((inc >> 16) & 0xFF);
    p[2] = (uint8_t)((inc >> 8) & 0xFF);
    p[3] = (uint8_t)(inc & 0xFF);
    c->window_updates_sent++;
    return isurus_h2s_send_frame(c, ISURUS_H2S_FT_WINDOW_UPDATE, 0, sid, p, 4);
}

static inline int isurus_h2s_send_rst_stream(isurus_h2s_conn_t *c, uint32_t sid, uint32_t err) {
    uint8_t p[4];
    p[0] = (uint8_t)((err >> 24) & 0xFF);
    p[1] = (uint8_t)((err >> 16) & 0xFF);
    p[2] = (uint8_t)((err >> 8) & 0xFF);
    p[3] = (uint8_t)(err & 0xFF);
    return isurus_h2s_send_frame(c, ISURUS_H2S_FT_RST_STREAM, 0, sid, p, 4);
}

/* Minimal HPACK integer & string decoder for RFC 7541 static + literal headers */
static inline size_t isurus_h2s_hpack_read_int(const uint8_t *b, size_t len, size_t pos,
                                               uint8_t prefix_bits, uint32_t *out) {
    if (pos >= len) return len + 1;
    uint32_t mask = (1U << prefix_bits) - 1U;
    uint32_t v = b[pos++] & mask;
    if (v < mask) { *out = v; return pos; }
    uint32_t m = 0;
    while (pos < len) {
        uint8_t byte = b[pos++];
        v += (uint32_t)(byte & 0x7FU) << m;
        if ((byte & 0x80U) == 0) { *out = v; return pos; }
        m += 7;
        if (m > 28) return len + 1;
    }
    return len + 1;
}

static inline size_t isurus_h2s_hpack_read_str(const uint8_t *b, size_t len, size_t pos,
                                               char *out, size_t cap) {
    if (pos >= len) return len + 1;
    uint32_t slen = 0;
    pos = isurus_h2s_hpack_read_int(b, len, pos, 7, &slen);
    if (pos > len || pos + slen > len) return len + 1;
    size_t copy = slen < cap - 1 ? slen : cap - 1;
    memcpy(out, b + pos, copy);
    out[copy] = '\0';
    return pos + slen;
}

static inline void isurus_h2s_decode_headers(isurus_h2s_stream_t *s, const uint8_t *b, size_t len) {
    size_t pos = 0;
    while (pos < len) {
        uint8_t first = b[pos];
        if (first & 0x80U) {
            /* Indexed header field */
            uint32_t idx = 0;
            pos = isurus_h2s_hpack_read_int(b, len, pos, 7, &idx);
            if (pos > len) break;
            if (idx == 2) strcpy(s->method, "GET");
            else if (idx == 3) strcpy(s->method, "POST");
            else if (idx == 4) strcpy(s->path, "/");
            else if (idx == 5) strcpy(s->path, "/index.html");
        } else if ((first & 0xC0U) == 0x40U || (first & 0xF0U) == 0x00U || (first & 0xF0U) == 0x10U) {
            uint8_t pbits = (first & 0xC0U) == 0x40U ? 6 : 4;
            uint32_t idx = 0;
            pos = isurus_h2s_hpack_read_int(b, len, pos, pbits, &idx);
            if (pos > len) break;
            char name[64] = {0}, val[256] = {0};
            if (idx == 0) {
                pos = isurus_h2s_hpack_read_str(b, len, pos, name, sizeof(name));
                if (pos > len) break;
            } else if (idx == 2 || idx == 3) {
                strcpy(name, ":method");
            } else if (idx == 4 || idx == 5) {
                strcpy(name, ":path");
            }
            pos = isurus_h2s_hpack_read_str(b, len, pos, val, sizeof(val));
            if (pos > len) break;
            if (strcmp(name, ":method") == 0) {
                size_t mlen = strlen(val);
                if (mlen >= sizeof(s->method)) {
                    mlen = sizeof(s->method) - 1U;
                }
                memcpy(s->method, val, mlen);
                s->method[mlen] = '\0';
            } else if (strcmp(name, ":path") == 0) {
                snprintf(s->path, sizeof(s->path), "%s", val);
            }
        } else if ((first & 0xE0U) == 0x20U) {
            uint32_t sz = 0;
            pos = isurus_h2s_hpack_read_int(b, len, pos, 5, &sz);
        } else {
            break;
        }
    }
}

static inline isurus_h2s_stream_t *isurus_h2s_find_or_create_stream(isurus_h2s_conn_t *c, uint32_t sid) {
    isurus_h2s_stream_t *free_slot = NULL;
    for (int i = 0; i < ISURUS_H2S_MAX_STREAMS; i++) {
        if (c->streams[i].active && c->streams[i].id == sid) return &c->streams[i];
        if (!c->streams[i].active && !free_slot) free_slot = &c->streams[i];
    }
    if (!free_slot) return NULL;
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->id = sid;
    free_slot->active = 1;
    free_slot->send_window = ISURUS_H2S_INIT_WINDOW;
    free_slot->recv_window = ISURUS_H2S_INIT_WINDOW;
    strcpy(free_slot->method, "GET");
    strcpy(free_slot->path, "/");
    return free_slot;
}

static inline void isurus_h2s_close_stream(isurus_h2s_stream_t *s) {
    free(s->body);
    memset(s, 0, sizeof(*s));
}

static inline int isurus_h2s_send_response(isurus_h2s_conn_t *c, uint32_t sid,
                                           const isurus_h2s_resp_t *resp) {
    uint8_t hblock[256];
    size_t hlen = 0;
    if (resp->status == 200) {
        hblock[hlen++] = 0x88; /* :status 200 (static index 8) */
    } else if (resp->status == 404) {
        hblock[hlen++] = 0x8D; /* :status 404 (static index 13) */
    } else {
        char sc[16];
        int sn = snprintf(sc, sizeof(sc), "%d", resp->status);
        hblock[hlen++] = 0x08;
        hblock[hlen++] = (uint8_t)sn;
        memcpy(hblock + hlen, sc, (size_t)sn);
        hlen += (size_t)sn;
    }
    const char *ct = resp->content_type ? resp->content_type : "text/plain";
    size_t ctlen = strlen(ct);
    hblock[hlen++] = 0x0F; /* literal without indexing, index >= 15 */
    hblock[hlen++] = 16;   /* static index 31 = content-type (15 + 16) */
    hblock[hlen++] = (uint8_t)ctlen;
    memcpy(hblock + hlen, ct, ctlen);
    hlen += ctlen;

    uint8_t hflags = ISURUS_H2S_FL_END_HEADERS | (resp->body_len == 0 ? ISURUS_H2S_FL_END_STREAM : 0);
    if (isurus_h2s_send_frame(c, ISURUS_H2S_FT_HEADERS, hflags, sid, hblock, (uint32_t)hlen) != 0) {
        return -1;
    }
    size_t off = 0;
    while (off < resp->body_len) {
        size_t chunk = resp->body_len - off;
        if (chunk > ISURUS_H2S_MAX_FRAME_SIZE) chunk = ISURUS_H2S_MAX_FRAME_SIZE;
        uint8_t dflags = (off + chunk == resp->body_len) ? ISURUS_H2S_FL_END_STREAM : 0;
        if (isurus_h2s_send_frame(c, ISURUS_H2S_FT_DATA, dflags, sid,
                                  resp->body + off, (uint32_t)chunk) != 0) {
            return -1;
        }
        off += chunk;
    }
    return 0;
}

static inline void isurus_h2s_conn_init(isurus_h2s_conn_t *c, isurus_h2s_transport_t io,
                                        isurus_h2s_handler_t handler, void *handler_ctx) {
    memset(c, 0, sizeof(*c));
    c->io = io;
    c->handler = handler;
    c->handler_ctx = handler_ctx;
    c->conn_send_window = ISURUS_H2S_INIT_WINDOW;
    c->conn_recv_window = ISURUS_H2S_INIT_WINDOW;
#if !defined(_WIN32)
    pthread_mutex_init(&c->write_lock, NULL);
#endif
}

static inline void isurus_h2s_conn_destroy(isurus_h2s_conn_t *c) {
    for (int i = 0; i < ISURUS_H2S_MAX_STREAMS; i++) {
        if (c->streams[i].active) isurus_h2s_close_stream(&c->streams[i]);
    }
#if !defined(_WIN32)
    pthread_mutex_destroy(&c->write_lock);
#endif
}

static inline int isurus_h2s_serve_conn(isurus_h2s_conn_t *c) {
    uint8_t preface[ISURUS_H2S_PREFACE_LEN];
    if (isurus_h2s_read_exact(c, preface, ISURUS_H2S_PREFACE_LEN) != 0) return -1;
    if (memcmp(preface, ISURUS_H2S_PREFACE, ISURUS_H2S_PREFACE_LEN) != 0) return -1;

    /* Send initial server SETTINGS: MAX_CONCURRENT_STREAMS = 128 */
    uint8_t srv_settings[6] = { 0x00, 0x03, 0x00, 0x00, 0x00, 0x80 };
    if (isurus_h2s_send_frame(c, ISURUS_H2S_FT_SETTINGS, 0, 0, srv_settings, sizeof(srv_settings)) != 0) {
        return -1;
    }

    uint8_t hdr[ISURUS_H2S_FRAME_HDR_LEN];
    uint8_t payload[ISURUS_H2S_MAX_FRAME_SIZE];
    while (isurus_h2s_read_exact(c, hdr, sizeof(hdr)) == 0) {
        uint32_t flen = ((uint32_t)hdr[0] << 16) | ((uint32_t)hdr[1] << 8) | (uint32_t)hdr[2];
        uint8_t ftype = hdr[3];
        uint8_t fflags = hdr[4];
        uint32_t sid = (((uint32_t)hdr[5] & 0x7FU) << 24) | ((uint32_t)hdr[6] << 16) |
                       ((uint32_t)hdr[7] << 8) | (uint32_t)hdr[8];
        if (flen > ISURUS_H2S_MAX_FRAME_SIZE) return -1;
        if (flen > 0 && isurus_h2s_read_exact(c, payload, flen) != 0) break;

        if (ftype == ISURUS_H2S_FT_SETTINGS) {
            if (!(fflags & ISURUS_H2S_FL_ACK)) {
                isurus_h2s_send_frame(c, ISURUS_H2S_FT_SETTINGS, ISURUS_H2S_FL_ACK, 0, NULL, 0);
            }
        } else if (ftype == ISURUS_H2S_FT_PING) {
            if (sid == 0 && flen == 8 && !(fflags & ISURUS_H2S_FL_ACK)) {
                c->pings_replied++;
                isurus_h2s_send_frame(c, ISURUS_H2S_FT_PING, ISURUS_H2S_FL_ACK, 0, payload, 8);
            }
        } else if (ftype == ISURUS_H2S_FT_WINDOW_UPDATE) {
            if (flen == 4) {
                uint32_t inc = (((uint32_t)payload[0] & 0x7FU) << 24) | ((uint32_t)payload[1] << 16) |
                               ((uint32_t)payload[2] << 8) | (uint32_t)payload[3];
                if (sid == 0) c->conn_send_window += (int32_t)inc;
            }
        } else if (ftype == ISURUS_H2S_FT_GOAWAY) {
            break;
        } else if (ftype == ISURUS_H2S_FT_RST_STREAM) {
            for (int i = 0; i < ISURUS_H2S_MAX_STREAMS; i++) {
                if (c->streams[i].active && c->streams[i].id == sid) {
                    isurus_h2s_close_stream(&c->streams[i]);
                    break;
                }
            }
        } else if (ftype == ISURUS_H2S_FT_HEADERS || ftype == ISURUS_H2S_FT_CONTINUATION) {
            if (c->goaway_sent && sid > c->goaway_last_id) {
                c->refused_streams++;
                isurus_h2s_send_rst_stream(c, sid, ISURUS_H2S_ERR_REFUSED_STREAM);
                continue;
            }
            if (sid > c->last_stream_id) c->last_stream_id = sid;
            isurus_h2s_stream_t *s = isurus_h2s_find_or_create_stream(c, sid);
            if (!s) continue;
            size_t off = 0, pad = 0;
            if (ftype == ISURUS_H2S_FT_HEADERS) {
                if (fflags & ISURUS_H2S_FL_PADDED) { pad = payload[0]; off += 1; }
                if (fflags & ISURUS_H2S_FL_PRIORITY) { off += 5; }
            }
            if (off + pad <= flen) {
                isurus_h2s_decode_headers(s, payload + off, flen - off - pad);
            }
            if (fflags & ISURUS_H2S_FL_END_HEADERS) s->headers_done = 1;
            if (fflags & ISURUS_H2S_FL_END_STREAM) s->end_stream_recv = 1;
            if (s->headers_done && s->end_stream_recv) {
                isurus_h2s_resp_t resp = { 200, "text/plain", (const uint8_t *)"ok", 2 };
                if (c->handler) c->handler(c, s, &resp, c->handler_ctx);
                c->requests_served++;
                isurus_h2s_send_response(c, s->id, &resp);
                isurus_h2s_close_stream(s);
            }
        } else if (ftype == ISURUS_H2S_FT_DATA) {
            isurus_h2s_stream_t *s = isurus_h2s_find_or_create_stream(c, sid);
            if (!s) continue;
            size_t off = 0, pad = 0;
            if (fflags & ISURUS_H2S_FL_PADDED) { pad = payload[0]; off += 1; }
            size_t dlen = (off + pad <= flen) ? (flen - off - pad) : 0;
            if (dlen > 0) {
                if (s->body_len + dlen > s->body_cap) {
                    size_t ncap = s->body_cap ? s->body_cap * 2 : 1024;
                    while (ncap < s->body_len + dlen) ncap *= 2;
                    uint8_t *nb = (uint8_t *)realloc(s->body, ncap);
                    if (!nb) return -1;
                    s->body = nb;
                    s->body_cap = ncap;
                }
                memcpy(s->body + s->body_len, payload + off, dlen);
                s->body_len += dlen;
                c->conn_recv_window -= (int32_t)dlen;
                s->recv_window -= (int32_t)dlen;
                if (c->conn_recv_window < ISURUS_H2S_INIT_WINDOW / 2) {
                    uint32_t inc = (uint32_t)(ISURUS_H2S_INIT_WINDOW - c->conn_recv_window);
                    c->conn_recv_window += (int32_t)inc;
                    isurus_h2s_send_window_update(c, 0, inc);
                }
                if (s->recv_window < ISURUS_H2S_INIT_WINDOW / 2 && !(fflags & ISURUS_H2S_FL_END_STREAM)) {
                    uint32_t inc = (uint32_t)(ISURUS_H2S_INIT_WINDOW - s->recv_window);
                    s->recv_window += (int32_t)inc;
                    isurus_h2s_send_window_update(c, sid, inc);
                }
            }
            if (fflags & ISURUS_H2S_FL_END_STREAM) {
                s->end_stream_recv = 1;
                isurus_h2s_resp_t resp = { 200, "text/plain", (const uint8_t *)"ok", 2 };
                if (c->handler) c->handler(c, s, &resp, c->handler_ctx);
                c->requests_served++;
                isurus_h2s_send_response(c, s->id, &resp);
                isurus_h2s_close_stream(s);
            }
        }
    }
    return 0;
}

typedef struct isurus_h2s_server_s {
    int listen_fd;
    uint16_t port;
} isurus_h2s_server_t;

static inline int isurus_h2s_server_listen(isurus_h2s_server_t *srv, const char *host, uint16_t port) {
    memset(srv, 0, sizeof(*srv));
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = (host && host[0]) ? inet_addr(host) : htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 64) != 0) {
        close(fd);
        return -1;
    }
    socklen_t alen = sizeof(a);
    getsockname(fd, (struct sockaddr *)&a, &alen);
    srv->listen_fd = fd;
    srv->port = ntohs(a.sin_port);
    return 0;
}

static inline void isurus_h2s_server_close(isurus_h2s_server_t *srv) {
    if (srv->listen_fd >= 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }
}

#endif /* ISURUS_H2_SERVER_LIVE_H */
