#ifndef ISURUS_REALTIME_HUB_H
#define ISURUS_REALTIME_HUB_H

/*
 * Isurus Wave 16 Track 4 — Live Event-Driven C10K WebSocket & SSE Streaming Hub
 *
 * Strict ISO C99, header-only, all functions static inline, zero external
 * dependencies, no -lm required. Backed by:
 *   - Linux:   epoll
 *   - macOS/BSD: kqueue
 *   - Windows: WSAPoll
 *   - Other POSIX: poll
 *
 * Features:
 *   - Single non-blocking event loop accepting HTTP/1.1 connections
 *   - RFC 6455 WebSocket upgrade (built-in SHA-1 + Base64 Sec-WebSocket-Accept),
 *     masked client frame decoding (text/binary/ping/pong/close), unmasked
 *     server frame encoding, graceful Close 1001 Going Away on shutdown
 *   - Server-Sent Events (SSE) upgrade with Content-Type: text/event-stream,
 *     Last-Event-ID capture, and id/event/data multi-line formatting
 *   - Topic/Room Pub-Sub fan-out via per-client outbound ring buffers
 *   - Backpressure & slow-consumer eviction without blocking healthy clients
 *   - Periodic heartbeat sweep (WS PING & SSE : keepalive comment) + idle eviction
 */

#ifndef _WIN32
  #ifndef _POSIX_C_SOURCE
    #define _POSIX_C_SOURCE 200809L
  #endif
  #ifndef _DEFAULT_SOURCE
    #define _DEFAULT_SOURCE
  #endif
  #if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
    #define _DARWIN_C_SOURCE
  #endif
#endif

#include <ctype.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  typedef SOCKET isurus_hub_sock_t;
  #define ISURUS_HUB_INVALID_SOCK INVALID_SOCKET
  #define ISURUS_HUB_SEND_FLAGS 0
  #define ISURUS_HUB_USE_WSAPOLL 1
#else
  #include <arpa/inet.h>
  #include <fcntl.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <pthread.h>
  #include <sys/socket.h>
  #include <sys/time.h>
  #include <sys/types.h>
  #include <unistd.h>
  typedef int isurus_hub_sock_t;
  #define ISURUS_HUB_INVALID_SOCK (-1)
  #ifdef MSG_NOSIGNAL
    #define ISURUS_HUB_SEND_FLAGS MSG_NOSIGNAL
  #else
    #define ISURUS_HUB_SEND_FLAGS 0
  #endif
  #if defined(__linux__) && !defined(ISURUS_HUB_FORCE_POLL)
    #include <sys/epoll.h>
    #define ISURUS_HUB_USE_EPOLL 1
  #elif (defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)) && !defined(ISURUS_HUB_FORCE_POLL)
    #include <sys/event.h>
    #define ISURUS_HUB_USE_KQUEUE 1
  #else
    #include <poll.h>
    #define ISURUS_HUB_USE_POLL 1
  #endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Constants & Limits
 * ========================================================================= */
#define ISURUS_HUB_MAX_ROOM         128
#define ISURUS_HUB_MAX_EVENT_ID      64
#define ISURUS_HUB_MAX_REQ_HDR     8192
#define ISURUS_HUB_MAX_WS_PAYLOAD  (1024u * 1024u)
#define ISURUS_HUB_MAX_EVENTS       256
#define ISURUS_HUB_LISTEN_BACKLOG  1024

#define ISURUS_HUB_CONN_HTTP_READ     0
#define ISURUS_HUB_CONN_WS            1
#define ISURUS_HUB_CONN_SSE           2
#define ISURUS_HUB_CONN_CLOSING       3

#define ISURUS_HUB_WS_OP_CONT      0x00
#define ISURUS_HUB_WS_OP_TEXT      0x01
#define ISURUS_HUB_WS_OP_BINARY    0x02
#define ISURUS_HUB_WS_OP_CLOSE     0x08
#define ISURUS_HUB_WS_OP_PING      0x09
#define ISURUS_HUB_WS_OP_PONG      0x0A

/* =========================================================================
 * Platform Helpers (Monotonic Clock, Non-Blocking, Mutex)
 * ========================================================================= */
static inline uint64_t isurus_hub_now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000u);
    }
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000u + (uint64_t)(tv.tv_usec / 1000u);
#endif
}

static inline int isurus_hub_set_nonblock(isurus_hub_sock_t fd) {
#ifdef _WIN32
    u_long mode = 1;
    return ioctlsocket(fd, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#endif
}

static inline void isurus_hub_set_nodelay(isurus_hub_sock_t fd) {
    int one = 1;
#ifdef _WIN32
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, (int)sizeof(one));
#else
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof(one));
#endif
}

static inline void isurus_hub_close_sock(isurus_hub_sock_t fd) {
    if (fd == ISURUS_HUB_INVALID_SOCK) return;
#ifdef _WIN32
    closesocket(fd);
#else
    close(fd);
#endif
}

static inline int isurus_hub_would_block(void) {
#ifdef _WIN32
    return WSAGetLastError() == WSAEWOULDBLOCK;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

static inline int isurus_hub_wsa_init(void) {
#ifdef _WIN32
    static int inited = 0;
    if (!inited) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
        inited = 1;
    }
#endif
    return 0;
}

#ifdef _WIN32
typedef CRITICAL_SECTION isurus_hub_mutex_t;
static inline int isurus_hub_mutex_init(isurus_hub_mutex_t *m) { InitializeCriticalSection(m); return 0; }
static inline void isurus_hub_mutex_destroy(isurus_hub_mutex_t *m) { DeleteCriticalSection(m); }
static inline void isurus_hub_mutex_lock(isurus_hub_mutex_t *m) { EnterCriticalSection(m); }
static inline void isurus_hub_mutex_unlock(isurus_hub_mutex_t *m) { LeaveCriticalSection(m); }
#else
typedef pthread_mutex_t isurus_hub_mutex_t;
static inline int isurus_hub_mutex_init(isurus_hub_mutex_t *m) { return pthread_mutex_init(m, NULL); }
static inline void isurus_hub_mutex_destroy(isurus_hub_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void isurus_hub_mutex_lock(isurus_hub_mutex_t *m) { pthread_mutex_lock(m); }
static inline void isurus_hub_mutex_unlock(isurus_hub_mutex_t *m) { pthread_mutex_unlock(m); }
#endif

/* =========================================================================
 * Self-Contained SHA-1 (RFC 3174) & Base64 for RFC 6455 Handshake
 * ========================================================================= */
static inline uint32_t isurus_hub_rotl32(uint32_t x, unsigned int n) {
    return (x << n) | (x >> (32u - n));
}

static inline void isurus_hub_sha1_transform(uint32_t state[5], const uint8_t block[64]) {
    uint32_t w[80];
    size_t i;
    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (i = 16; i < 80; i++) {
        w[i] = isurus_hub_rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];

    for (i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        uint32_t temp = isurus_hub_rotl32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = isurus_hub_rotl32(b, 30);
        b = a;
        a = temp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

static inline void isurus_hub_sha1(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t state[5] = {
        0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u
    };
    uint8_t block[64];
    size_t i = 0;
    while (i + 64 <= len) {
        isurus_hub_sha1_transform(state, data + i);
        i += 64;
    }
    size_t rem = len - i;
    memset(block, 0, sizeof(block));
    if (rem > 0) memcpy(block, data + i, rem);
    block[rem] = 0x80u;
    if (rem > 55) {
        isurus_hub_sha1_transform(state, block);
        memset(block, 0, sizeof(block));
    }
    uint64_t bits = (uint64_t)len * 8u;
    for (i = 0; i < 8; i++) {
        block[63 - i] = (uint8_t)(bits & 0xFFu);
        bits >>= 8;
    }
    isurus_hub_sha1_transform(state, block);
    for (i = 0; i < 5; i++) {
        out[i * 4]     = (uint8_t)((state[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = (uint8_t)((state[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = (uint8_t)((state[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = (uint8_t)(state[i] & 0xFFu);
    }
}

static inline size_t isurus_hub_base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t need = ((len + 2) / 3) * 4;
    if (out_cap < need + 1) return 0;
    size_t i = 0, j = 0;
    while (i < len) {
        uint32_t a = in[i++];
        uint32_t b = (i < len) ? in[i++] : 0;
        uint32_t c = (i < len) ? in[i++] : 0;
        uint32_t triple = (a << 16) | (b << 8) | c;
        out[j++] = tbl[(triple >> 18) & 0x3Fu];
        out[j++] = tbl[(triple >> 12) & 0x3Fu];
        out[j++] = (i > len + 1) ? '=' : tbl[(triple >> 6) & 0x3Fu];
        out[j++] = (i > len)     ? '=' : tbl[triple & 0x3Fu];
    }
    size_t mod = len % 3;
    if (mod == 1) {
        out[need - 1] = '=';
        out[need - 2] = '=';
    } else if (mod == 2) {
        out[need - 1] = '=';
    }
    out[need] = '\0';
    return need;
}

static inline int isurus_hub_ws_accept(const char *client_key, char *out, size_t out_cap) {
    static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    if (!client_key || !out || out_cap < 29) return -1;
    size_t klen = strlen(client_key);
    if (klen == 0 || klen > 128) return -1;
    uint8_t concat[128 + 36];
    memcpy(concat, client_key, klen);
    memcpy(concat + klen, guid, 36);
    uint8_t digest[20];
    isurus_hub_sha1(concat, klen + 36, digest);
    return isurus_hub_base64_encode(digest, 20, out, out_cap) > 0 ? 0 : -1;
}

/* =========================================================================
 * Per-Client Outbound Ring Buffer (with backpressure cap)
 * ========================================================================= */
typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t head;
    size_t tail;
    size_t used;
    size_t max_cap;
} isurus_hub_ring_t;

static inline int isurus_hub_rb_init(isurus_hub_ring_t *rb, size_t init_cap, size_t max_cap) {
    rb->buf = NULL;
    rb->cap = 0;
    rb->head = 0;
    rb->tail = 0;
    rb->used = 0;
    rb->max_cap = max_cap > 0 ? max_cap : 65536u;
    if (init_cap > rb->max_cap) init_cap = rb->max_cap;
    if (init_cap > 0) {
        rb->buf = (uint8_t *)malloc(init_cap);
        if (!rb->buf) return -1;
        rb->cap = init_cap;
    }
    return 0;
}

static inline void isurus_hub_rb_free(isurus_hub_ring_t *rb) {
    free(rb->buf);
    rb->buf = NULL;
    rb->cap = 0;
    rb->head = 0;
    rb->tail = 0;
    rb->used = 0;
}

static inline int isurus_hub_rb_grow(isurus_hub_ring_t *rb, size_t needed_used) {
    if (needed_used > rb->max_cap) return -1;
    if (needed_used <= rb->cap) return 0;
    size_t new_cap = rb->cap > 0 ? rb->cap : 4096u;
    while (new_cap < needed_used) {
        if (new_cap >= rb->max_cap) {
            new_cap = rb->max_cap;
            break;
        }
        size_t doubled = new_cap * 2u;
        new_cap = (doubled > rb->max_cap || doubled < new_cap) ? rb->max_cap : doubled;
    }
    uint8_t *nb = (uint8_t *)malloc(new_cap);
    if (!nb) return -1;
    if (rb->used > 0) {
        size_t first = rb->cap - rb->head;
        if (first > rb->used) first = rb->used;
        memcpy(nb, rb->buf + rb->head, first);
        if (rb->used > first) {
            memcpy(nb + first, rb->buf, rb->used - first);
        }
    }
    free(rb->buf);
    rb->buf = nb;
    rb->cap = new_cap;
    rb->head = 0;
    rb->tail = rb->used;
    return 0;
}

static inline int isurus_hub_rb_push(isurus_hub_ring_t *rb, const uint8_t *data, size_t len) {
    if (len == 0) return 0;
    if (len > rb->max_cap || rb->used > rb->max_cap - len) return -1;
    if (rb->used + len > rb->cap) {
        if (isurus_hub_rb_grow(rb, rb->used + len) != 0) return -1;
    }
    size_t first = rb->cap - rb->tail;
    if (first > len) first = len;
    memcpy(rb->buf + rb->tail, data, first);
    if (len > first) {
        memcpy(rb->buf, data + first, len - first);
    }
    rb->tail = (rb->tail + len) % rb->cap;
    rb->used += len;
    return 0;
}

static inline const uint8_t *isurus_hub_rb_peek(const isurus_hub_ring_t *rb, size_t *out_len) {
    if (rb->used == 0 || !rb->buf) {
        *out_len = 0;
        return NULL;
    }
    size_t contig = rb->cap - rb->head;
    if (contig > rb->used) contig = rb->used;
    *out_len = contig;
    return rb->buf + rb->head;
}

static inline void isurus_hub_rb_consume(isurus_hub_ring_t *rb, size_t n) {
    if (n >= rb->used) {
        rb->head = 0;
        rb->tail = 0;
        rb->used = 0;
    } else {
        rb->head = (rb->head + n) % rb->cap;
        rb->used -= n;
    }
}

/* =========================================================================
 * Hub Types, Callbacks & Stats
 * ========================================================================= */
struct isurus_hub;

typedef void (*isurus_hub_on_msg_fn)(
    struct isurus_hub *hub,
    uint64_t client_id,
    const char *room,
    uint8_t opcode,
    const uint8_t *payload,
    size_t len,
    void *user_data
);

typedef void (*isurus_hub_on_sub_fn)(
    struct isurus_hub *hub,
    uint64_t client_id,
    const char *room,
    int is_ws,
    const char *last_event_id,
    void *user_data
);

typedef struct {
    const char *bind_addr;
    uint16_t port;
    size_t max_clients;
    size_t max_write_buf;
    size_t init_write_buf;
    uint32_t heartbeat_ms;
    uint32_t idle_timeout_ms;
    uint32_t poll_timeout_ms;
    uint32_t shutdown_drain_ms;
    int echo_ws_messages;
    isurus_hub_on_msg_fn on_msg;
    isurus_hub_on_sub_fn on_sub;
    void *user_data;
} isurus_hub_config_t;

typedef struct {
    uint64_t total_accepted;
    uint64_t active_clients;
    uint64_t active_ws;
    uint64_t active_sse;
    uint64_t ws_upgrades;
    uint64_t sse_upgrades;
    uint64_t messages_broadcast;
    uint64_t frames_sent;
    uint64_t bytes_sent;
    uint64_t evicted_slow_consumers;
    uint64_t evicted_idle;
    uint64_t heartbeats_sent;
    uint64_t ws_messages_received;
    uint64_t ws_pings_received;
    uint64_t ws_pongs_received;
} isurus_hub_stats_t;

typedef struct isurus_hub_client {
    isurus_hub_sock_t fd;
    uint64_t id;
    int state;
    int slot;
    int want_write;
    int close_after_flush;
    int marked_close;
    char room[ISURUS_HUB_MAX_ROOM];
    char last_event_id[ISURUS_HUB_MAX_EVENT_ID];
    uint8_t *in_buf;
    size_t in_len;
    size_t in_cap;
    isurus_hub_ring_t out_rb;
    uint64_t last_active_ms;
    uint64_t last_ping_ms;
} isurus_hub_client_t;

typedef struct isurus_hub {
    isurus_hub_config_t cfg;
    isurus_hub_sock_t listen_fd;
    uint16_t bound_port;
#ifdef ISURUS_HUB_USE_EPOLL
    int epoll_fd;
#elif defined(ISURUS_HUB_USE_KQUEUE)
    int kqueue_fd;
#endif
#ifndef _WIN32
    int wake_fd[2];
#endif
    int running;
    int stop_requested;
    int shutting_down;
    uint64_t shutdown_start_ms;
    uint64_t next_client_id;
    uint64_t last_sweep_ms;
    isurus_hub_client_t **clients;
    size_t client_cap;
    isurus_hub_stats_t stats;
    isurus_hub_mutex_t lock;
} isurus_hub_t;

static inline void isurus_hub_config_default(isurus_hub_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->bind_addr = "127.0.0.1";
    cfg->port = 0;
    cfg->max_clients = 4096;
    cfg->max_write_buf = 65536;
    cfg->init_write_buf = 4096;
    cfg->heartbeat_ms = 15000;
    cfg->idle_timeout_ms = 60000;
    cfg->poll_timeout_ms = 50;
    cfg->shutdown_drain_ms = 500;
    cfg->echo_ws_messages = 1;
}

/* =========================================================================
 * Wakeup Helper (Self-Pipe on POSIX)
 * ========================================================================= */
static inline void isurus_hub_wake(isurus_hub_t *hub) {
#ifndef _WIN32
    if (hub->wake_fd[1] >= 0) {
        uint8_t b = 1;
        ssize_t r = write(hub->wake_fd[1], &b, 1);
        (void)r;
    }
#else
    (void)hub;
#endif
}

static inline void isurus_hub_drain_wake(isurus_hub_t *hub) {
#ifndef _WIN32
    if (hub->wake_fd[0] >= 0) {
        uint8_t buf[64];
        while (read(hub->wake_fd[0], buf, sizeof(buf)) > 0) {}
    }
#else
    (void)hub;
#endif
}

/* =========================================================================
 * Poller Registration Helpers
 * ========================================================================= */
static inline int isurus_hub_poll_add(isurus_hub_t *hub, isurus_hub_sock_t fd, int want_write, int is_special) {
#ifdef ISURUS_HUB_USE_EPOLL
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLRDHUP | (want_write ? EPOLLOUT : 0);
    ev.data.fd = fd;
    (void)is_special;
    return epoll_ctl(hub->epoll_fd, EPOLL_CTL_ADD, fd, &ev);
#elif defined(ISURUS_HUB_USE_KQUEUE)
    struct kevent kev[2];
    int n = 0;
    EV_SET(&kev[n++], fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
    if (want_write) {
        EV_SET(&kev[n++], fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, NULL);
    }
    (void)is_special;
    return kevent(hub->kqueue_fd, kev, n, NULL, 0, NULL);
#else
    (void)hub; (void)fd; (void)want_write; (void)is_special;
    return 0;
#endif
}

static inline int isurus_hub_poll_mod(isurus_hub_t *hub, isurus_hub_sock_t fd, int want_write) {
#ifdef ISURUS_HUB_USE_EPOLL
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLRDHUP | (want_write ? EPOLLOUT : 0);
    ev.data.fd = fd;
    return epoll_ctl(hub->epoll_fd, EPOLL_CTL_MOD, fd, &ev);
#elif defined(ISURUS_HUB_USE_KQUEUE)
    struct kevent kev;
    EV_SET(&kev, fd, EVFILT_WRITE, want_write ? (EV_ADD | EV_ENABLE) : EV_DELETE, 0, 0, NULL);
    return kevent(hub->kqueue_fd, &kev, 1, NULL, 0, NULL);
#else
    (void)hub; (void)fd; (void)want_write;
    return 0;
#endif
}

static inline void isurus_hub_poll_del(isurus_hub_t *hub, isurus_hub_sock_t fd) {
#ifdef ISURUS_HUB_USE_EPOLL
    (void)epoll_ctl(hub->epoll_fd, EPOLL_CTL_DEL, fd, NULL);
#elif defined(ISURUS_HUB_USE_KQUEUE)
    struct kevent kev[2];
    EV_SET(&kev[0], fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    EV_SET(&kev[1], fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    (void)kevent(hub->kqueue_fd, kev, 2, NULL, 0, NULL);
#else
    (void)hub; (void)fd;
#endif
}

/* =========================================================================
 * Client Lookup / Allocation / Teardown (caller holds hub->lock)
 * ========================================================================= */
static inline isurus_hub_client_t *isurus_hub_find_by_fd(isurus_hub_t *hub, isurus_hub_sock_t fd) {
    size_t i;
    for (i = 0; i < hub->client_cap; i++) {
        if (hub->clients[i] && hub->clients[i]->fd == fd) {
            return hub->clients[i];
        }
    }
    return NULL;
}

static inline void isurus_hub_client_destroy_locked(isurus_hub_t *hub, isurus_hub_client_t *c) {
    if (!c) return;
    if (c->slot >= 0 && (size_t)c->slot < hub->client_cap && hub->clients[c->slot] == c) {
        hub->clients[c->slot] = NULL;
    }
    if (hub->stats.active_clients > 0) hub->stats.active_clients--;
    if (c->state == ISURUS_HUB_CONN_WS && hub->stats.active_ws > 0) hub->stats.active_ws--;
    if (c->state == ISURUS_HUB_CONN_SSE && hub->stats.active_sse > 0) hub->stats.active_sse--;
    if (c->fd != ISURUS_HUB_INVALID_SOCK) {
        isurus_hub_poll_del(hub, c->fd);
        isurus_hub_close_sock(c->fd);
        c->fd = ISURUS_HUB_INVALID_SOCK;
    }
    free(c->in_buf);
    isurus_hub_rb_free(&c->out_rb);
    free(c);
}

static inline int isurus_hub_enqueue_locked(isurus_hub_t *hub, isurus_hub_client_t *c,
                                            const uint8_t *data, size_t len, int count_evict) {
    if (!c || c->marked_close) return -1;
    if (isurus_hub_rb_push(&c->out_rb, data, len) != 0) {
        c->marked_close = 1;
        if (count_evict) {
            hub->stats.evicted_slow_consumers++;
        }
        return -1;
    }
    if (!c->want_write) {
        while (c->out_rb.used > 0) {
            size_t avail = 0;
            const uint8_t *ptr = isurus_hub_rb_peek(&c->out_rb, &avail);
            if (!ptr || avail == 0) break;
#ifdef _WIN32
            int n = send(c->fd, (const char *)ptr, (int)avail, ISURUS_HUB_SEND_FLAGS);
#else
            ssize_t n = send(c->fd, ptr, avail, ISURUS_HUB_SEND_FLAGS);
#endif
            if (n > 0) {
                isurus_hub_rb_consume(&c->out_rb, (size_t)n);
                hub->stats.bytes_sent += (uint64_t)n;
            } else if (n < 0 && isurus_hub_would_block()) {
                c->want_write = 1;
                (void)isurus_hub_poll_mod(hub, c->fd, 1);
                break;
            } else {
                c->marked_close = 1;
                return -1;
            }
        }
    }
    return 0;
}

/* =========================================================================
 * WebSocket Frame Encoder (Unmasked Server -> Client, RFC 6455)
 * ========================================================================= */
static inline int isurus_hub_ws_enqueue_frame_locked(isurus_hub_t *hub, isurus_hub_client_t *c,
                                                     uint8_t opcode, const uint8_t *payload,
                                                     size_t len, int count_evict) {
    uint8_t hdr[10];
    size_t hlen = 0;
    hdr[0] = (uint8_t)(0x80u | (opcode & 0x0Fu));
    if (len <= 125u) {
        hdr[1] = (uint8_t)len;
        hlen = 2;
    } else if (len <= 65535u) {
        hdr[1] = 126u;
        hdr[2] = (uint8_t)((len >> 8) & 0xFFu);
        hdr[3] = (uint8_t)(len & 0xFFu);
        hlen = 4;
    } else {
        hdr[1] = 127u;
        uint64_t l64 = (uint64_t)len;
        int k;
        for (k = 0; k < 8; k++) {
            hdr[9 - k] = (uint8_t)(l64 & 0xFFu);
            l64 >>= 8;
        }
        hlen = 10;
    }
    size_t total = hlen + len;
    if (total > c->out_rb.max_cap || c->out_rb.used > c->out_rb.max_cap - total) {
        c->marked_close = 1;
        if (count_evict) hub->stats.evicted_slow_consumers++;
        return -1;
    }
    if (isurus_hub_rb_push(&c->out_rb, hdr, hlen) != 0) {
        c->marked_close = 1;
        if (count_evict) hub->stats.evicted_slow_consumers++;
        return -1;
    }
    if (len > 0 && isurus_hub_rb_push(&c->out_rb, payload, len) != 0) {
        c->marked_close = 1;
        if (count_evict) hub->stats.evicted_slow_consumers++;
        return -1;
    }
    hub->stats.frames_sent++;
    if (!c->want_write) {
        while (c->out_rb.used > 0) {
            size_t avail = 0;
            const uint8_t *ptr = isurus_hub_rb_peek(&c->out_rb, &avail);
            if (!ptr || avail == 0) break;
#ifdef _WIN32
            int n = send(c->fd, (const char *)ptr, (int)avail, ISURUS_HUB_SEND_FLAGS);
#else
            ssize_t n = send(c->fd, ptr, avail, ISURUS_HUB_SEND_FLAGS);
#endif
            if (n > 0) {
                isurus_hub_rb_consume(&c->out_rb, (size_t)n);
                hub->stats.bytes_sent += (uint64_t)n;
            } else if (n < 0 && isurus_hub_would_block()) {
                c->want_write = 1;
                (void)isurus_hub_poll_mod(hub, c->fd, 1);
                break;
            } else {
                c->marked_close = 1;
                return -1;
            }
        }
    }
    return 0;
}

static inline int isurus_hub_ws_enqueue_close_locked(isurus_hub_t *hub, isurus_hub_client_t *c,
                                                     uint16_t code, const char *reason) {
    uint8_t body[128];
    body[0] = (uint8_t)((code >> 8) & 0xFFu);
    body[1] = (uint8_t)(code & 0xFFu);
    size_t rlen = reason ? strlen(reason) : 0;
    if (rlen > sizeof(body) - 2) rlen = sizeof(body) - 2;
    if (rlen > 0) memcpy(body + 2, reason, rlen);
    c->close_after_flush = 1;
    return isurus_hub_ws_enqueue_frame_locked(hub, c, ISURUS_HUB_WS_OP_CLOSE, body, 2 + rlen, 0);
}

/* =========================================================================
 * SSE Formatter Helper
 * ========================================================================= */
static inline int isurus_hub_sse_enqueue_event_locked(isurus_hub_t *hub, isurus_hub_client_t *c,
                                                      const char *event_name, const char *event_id,
                                                      const char *data, size_t data_len) {
    size_t id_len = event_id ? strlen(event_id) : 0;
    size_t ev_len = event_name ? strlen(event_name) : 0;
    size_t nl_count = 0;
    size_t i;
    for (i = 0; i < data_len; i++) {
        if (data[i] == '\n') nl_count++;
    }
    size_t cap = (id_len ? (id_len + 5) : 0) +
                 (ev_len ? (ev_len + 8) : 0) +
                 data_len + (nl_count + 1) * 7 + 4;
    if (cap > c->out_rb.max_cap || c->out_rb.used > c->out_rb.max_cap - cap) {
        c->marked_close = 1;
        hub->stats.evicted_slow_consumers++;
        return -1;
    }
    char stack_buf[1024];
    char *tmp = (cap <= sizeof(stack_buf)) ? stack_buf : (char *)malloc(cap);
    if (!tmp) return -1;
    size_t pos = 0;
    if (id_len > 0) {
        memcpy(tmp + pos, "id: ", 4); pos += 4;
        memcpy(tmp + pos, event_id, id_len); pos += id_len;
        tmp[pos++] = '\n';
    }
    if (ev_len > 0) {
        memcpy(tmp + pos, "event: ", 7); pos += 7;
        memcpy(tmp + pos, event_name, ev_len); pos += ev_len;
        tmp[pos++] = '\n';
    }
    size_t line_start = 0;
    for (i = 0; i <= data_len; i++) {
        if (i == data_len || data[i] == '\n') {
            size_t seg_len = i - line_start;
            memcpy(tmp + pos, "data: ", 6); pos += 6;
            if (seg_len > 0) {
                memcpy(tmp + pos, data + line_start, seg_len); pos += seg_len;
            }
            tmp[pos++] = '\n';
            line_start = i + 1;
        }
    }
    tmp[pos++] = '\n';
    hub->stats.frames_sent++;
    int rc = isurus_hub_enqueue_locked(hub, c, (const uint8_t *)tmp, pos, 1);
    if (tmp != stack_buf) free(tmp);
    return rc;
}

/* =========================================================================
 * HTTP/1.1 Upgrade Parser (Case-Insensitive Header Lookup)
 * ========================================================================= */
static inline int isurus_hub_strncaseeq(const char *a, const char *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
    }
    return 1;
}

static inline int isurus_hub_get_header(const char *req, size_t req_len,
                                        const char *name, char *out, size_t out_cap) {
    size_t nlen = strlen(name);
    const char *p = req;
    const char *end = req + req_len;
    const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
    if (!nl) return 0;
    p = nl + 1;
    while (p < end) {
        if (*p == '\r' || *p == '\n') break;
        const char *line_end = (const char *)memchr(p, '\n', (size_t)(end - p));
        if (!line_end) break;
        size_t llen = (size_t)(line_end - p);
        if (llen > 0 && p[llen - 1] == '\r') llen--;
        if (llen > nlen && isurus_hub_strncaseeq(p, name, nlen) && p[nlen] == ':') {
            const char *val = p + nlen + 1;
            const char *vend = p + llen;
            while (val < vend && (*val == ' ' || *val == '\t')) val++;
            while (vend > val && (vend[-1] == ' ' || vend[-1] == '\t')) vend--;
            size_t vlen = (size_t)(vend - val);
            if (vlen >= out_cap) vlen = out_cap - 1;
            memcpy(out, val, vlen);
            out[vlen] = '\0';
            return 1;
        }
        p = line_end + 1;
    }
    return 0;
}

static inline int isurus_hub_str_contains_ci(const char *hay, const char *needle) {
    size_t hlen = strlen(hay);
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hlen) return 0;
    size_t i;
    for (i = 0; i <= hlen - nlen; i++) {
        if (isurus_hub_strncaseeq(hay + i, needle, nlen)) return 1;
    }
    return 0;
}

static inline void isurus_hub_handle_http_upgrade_locked(isurus_hub_t *hub, isurus_hub_client_t *c) {
    const char *req = (const char *)c->in_buf;
    size_t req_len = c->in_len;
    const char *hdr_end = NULL;
    size_t i;
    for (i = 0; i + 3 < req_len; i++) {
        if (req[i] == '\r' && req[i + 1] == '\n' && req[i + 2] == '\r' && req[i + 3] == '\n') {
            hdr_end = req + i + 4;
            break;
        }
    }
    if (!hdr_end) {
        if (req_len >= ISURUS_HUB_MAX_REQ_HDR) {
            static const char bad[] = "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n";
            c->close_after_flush = 1;
            (void)isurus_hub_enqueue_locked(hub, c, (const uint8_t *)bad, sizeof(bad) - 1, 0);
        }
        return;
    }

    size_t hdr_bytes = (size_t)(hdr_end - req);
    const char *sp1 = (const char *)memchr(req, ' ', hdr_bytes);
    if (!sp1) { c->marked_close = 1; return; }
    const char *path_start = sp1 + 1;
    const char *sp2 = (const char *)memchr(path_start, ' ', (size_t)(hdr_end - path_start));
    if (!sp2) { c->marked_close = 1; return; }
    const char *q = (const char *)memchr(path_start, '?', (size_t)(sp2 - path_start));
    size_t path_len = q ? (size_t)(q - path_start) : (size_t)(sp2 - path_start);
    if (path_len >= ISURUS_HUB_MAX_ROOM) path_len = ISURUS_HUB_MAX_ROOM - 1;
    memcpy(c->room, path_start, path_len);
    c->room[path_len] = '\0';

    char upgrade[64] = {0};
    char ws_key[128] = {0};
    char accept_hdr[64] = {0};
    char last_id[ISURUS_HUB_MAX_EVENT_ID] = {0};

    int has_upgrade = isurus_hub_get_header(req, hdr_bytes, "Upgrade", upgrade, sizeof(upgrade));
    int has_ws_key = isurus_hub_get_header(req, hdr_bytes, "Sec-WebSocket-Key", ws_key, sizeof(ws_key));
    int has_accept = isurus_hub_get_header(req, hdr_bytes, "Accept", accept_hdr, sizeof(accept_hdr));
    int has_last_id = isurus_hub_get_header(req, hdr_bytes, "Last-Event-ID", last_id, sizeof(last_id));

    size_t leftover = req_len - hdr_bytes;

    if (has_upgrade && isurus_hub_str_contains_ci(upgrade, "websocket") && has_ws_key) {
        char accept_key[64];
        if (isurus_hub_ws_accept(ws_key, accept_key, sizeof(accept_key)) != 0) {
            c->marked_close = 1;
            return;
        }
        char resp[256];
        int rlen = snprintf(resp, sizeof(resp),
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: %s\r\n"
            "\r\n", accept_key);
        if (rlen <= 0 || isurus_hub_enqueue_locked(hub, c, (const uint8_t *)resp, (size_t)rlen, 0) != 0) {
            c->marked_close = 1;
            return;
        }
        c->state = ISURUS_HUB_CONN_WS;
        hub->stats.active_ws++;
        hub->stats.ws_upgrades++;
        if (leftover > 0) memmove(c->in_buf, hdr_end, leftover);
        c->in_len = leftover;
        if (hub->cfg.on_sub) {
            isurus_hub_on_sub_fn cb = hub->cfg.on_sub;
            void *ud = hub->cfg.user_data;
            uint64_t cid = c->id;
            char room_cp[ISURUS_HUB_MAX_ROOM];
            memcpy(room_cp, c->room, sizeof(room_cp));
            isurus_hub_mutex_unlock(&hub->lock);
            cb(hub, cid, room_cp, 1, "", ud);
            isurus_hub_mutex_lock(&hub->lock);
        }
        return;
    }

    if ((has_accept && isurus_hub_str_contains_ci(accept_hdr, "text/event-stream")) ||
        strncmp(c->room, "/sse", 4) == 0) {
        if (has_last_id) {
            size_t lid_len = strlen(last_id);
            if (lid_len >= ISURUS_HUB_MAX_EVENT_ID) lid_len = ISURUS_HUB_MAX_EVENT_ID - 1;
            memcpy(c->last_event_id, last_id, lid_len);
            c->last_event_id[lid_len] = '\0';
        }
        static const char sse_resp[] =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/event-stream\r\n"
            "Cache-Control: no-cache\r\n"
            "Connection: keep-alive\r\n"
            "X-Accel-Buffering: no\r\n"
            "\r\n";
        if (isurus_hub_enqueue_locked(hub, c, (const uint8_t *)sse_resp, sizeof(sse_resp) - 1, 0) != 0) {
            c->marked_close = 1;
            return;
        }
        c->state = ISURUS_HUB_CONN_SSE;
        hub->stats.active_sse++;
        hub->stats.sse_upgrades++;
        c->in_len = 0;
        if (hub->cfg.on_sub) {
            isurus_hub_on_sub_fn cb = hub->cfg.on_sub;
            void *ud = hub->cfg.user_data;
            uint64_t cid = c->id;
            char room_cp[ISURUS_HUB_MAX_ROOM];
            char lid_cp[ISURUS_HUB_MAX_EVENT_ID];
            memcpy(room_cp, c->room, sizeof(room_cp));
            memcpy(lid_cp, c->last_event_id, sizeof(lid_cp));
            isurus_hub_mutex_unlock(&hub->lock);
            cb(hub, cid, room_cp, 0, lid_cp, ud);
            isurus_hub_mutex_lock(&hub->lock);
        }
        return;
    }

    static const char not_found[] =
        "HTTP/1.1 404 Not Found\r\n"
        "Content-Length: 9\r\n"
        "Connection: close\r\n\r\nNot Found";
    c->close_after_flush = 1;
    (void)isurus_hub_enqueue_locked(hub, c, (const uint8_t *)not_found, sizeof(not_found) - 1, 0);
}

/* =========================================================================
 * WebSocket Inbound Frame Parser (Masked Client -> Server)
 * ========================================================================= */
static inline void isurus_hub_handle_ws_frames_locked(isurus_hub_t *hub, isurus_hub_client_t *c) {
    while (c->in_len >= 2 && !c->marked_close && !c->close_after_flush) {
        uint8_t b0 = c->in_buf[0];
        uint8_t b1 = c->in_buf[1];
        uint8_t opcode = b0 & 0x0Fu;
        int masked = (b1 & 0x80u) != 0;
        uint64_t plen = b1 & 0x7Fu;
        size_t pos = 2;

        if (plen == 126u) {
            if (c->in_len < 4) return;
            plen = ((uint64_t)c->in_buf[2] << 8) | (uint64_t)c->in_buf[3];
            pos = 4;
        } else if (plen == 127u) {
            if (c->in_len < 10) return;
            plen = 0;
            size_t k;
            for (k = 0; k < 8; k++) plen = (plen << 8) | (uint64_t)c->in_buf[2 + k];
            pos = 10;
        }

        if (plen > ISURUS_HUB_MAX_WS_PAYLOAD) {
            c->marked_close = 1;
            return;
        }

        uint8_t mask_key[4] = {0, 0, 0, 0};
        if (masked) {
            if (c->in_len < pos + 4) return;
            memcpy(mask_key, c->in_buf + pos, 4);
            pos += 4;
        }

        if (c->in_len < pos + (size_t)plen) return;

        uint8_t *payload = c->in_buf + pos;
        if (masked && plen > 0) {
            size_t k;
            for (k = 0; k < (size_t)plen; k++) payload[k] ^= mask_key[k & 3u];
        }

        if (opcode == ISURUS_HUB_WS_OP_PING) {
            hub->stats.ws_pings_received++;
            (void)isurus_hub_ws_enqueue_frame_locked(hub, c, ISURUS_HUB_WS_OP_PONG, payload, (size_t)plen, 0);
        } else if (opcode == ISURUS_HUB_WS_OP_PONG) {
            hub->stats.ws_pongs_received++;
        } else if (opcode == ISURUS_HUB_WS_OP_CLOSE) {
            uint16_t code = 1000u;
            if (plen >= 2) {
                code = (uint16_t)(((uint16_t)payload[0] << 8) | (uint16_t)payload[1]);
            }
            (void)isurus_hub_ws_enqueue_close_locked(hub, c, code, "");
        } else if (opcode == ISURUS_HUB_WS_OP_TEXT || opcode == ISURUS_HUB_WS_OP_BINARY) {
            hub->stats.ws_messages_received++;
            if (hub->cfg.echo_ws_messages) {
                (void)isurus_hub_ws_enqueue_frame_locked(hub, c, opcode, payload, (size_t)plen, 1);
            }
            if (hub->cfg.on_msg) {
                size_t copy_len = (size_t)plen;
                uint8_t *copy = copy_len > 0 ? (uint8_t *)malloc(copy_len) : NULL;
                if (copy_len == 0 || copy) {
                    if (copy_len > 0) memcpy(copy, payload, copy_len);
                    isurus_hub_on_msg_fn cb = hub->cfg.on_msg;
                    void *ud = hub->cfg.user_data;
                    uint64_t cid = c->id;
                    char room_cp[ISURUS_HUB_MAX_ROOM];
                    memcpy(room_cp, c->room, sizeof(room_cp));
                    size_t frame_total = pos + (size_t)plen;
                    size_t rem = c->in_len - frame_total;
                    if (rem > 0) memmove(c->in_buf, c->in_buf + frame_total, rem);
                    c->in_len = rem;
                    isurus_hub_mutex_unlock(&hub->lock);
                    cb(hub, cid, room_cp, opcode, copy, copy_len, ud);
                    free(copy);
                    isurus_hub_mutex_lock(&hub->lock);
                    return;
                }
            }
        }

        size_t frame_total = pos + (size_t)plen;
        size_t rem = c->in_len - frame_total;
        if (rem > 0) memmove(c->in_buf, c->in_buf + frame_total, rem);
        c->in_len = rem;
    }
}

/* =========================================================================
 * Socket I/O Handlers (caller holds hub->lock)
 * ========================================================================= */
static inline void isurus_hub_handle_accept_locked(isurus_hub_t *hub) {
    for (;;) {
        struct sockaddr_in addr;
#ifdef _WIN32
        int alen = (int)sizeof(addr);
        isurus_hub_sock_t cfd = accept(hub->listen_fd, (struct sockaddr *)&addr, &alen);
#else
        socklen_t alen = (socklen_t)sizeof(addr);
        isurus_hub_sock_t cfd = accept(hub->listen_fd, (struct sockaddr *)&addr, &alen);
#endif
        if (cfd == ISURUS_HUB_INVALID_SOCK) break;
        if (hub->shutting_down) {
            isurus_hub_close_sock(cfd);
            continue;
        }
        size_t slot = hub->client_cap;
        size_t i;
        for (i = 0; i < hub->client_cap; i++) {
            if (!hub->clients[i]) { slot = i; break; }
        }
        if (slot == hub->client_cap) {
            isurus_hub_close_sock(cfd);
            continue;
        }
        (void)isurus_hub_set_nonblock(cfd);
        isurus_hub_set_nodelay(cfd);

        isurus_hub_client_t *c = (isurus_hub_client_t *)calloc(1, sizeof(*c));
        if (!c) { isurus_hub_close_sock(cfd); continue; }
        if (isurus_hub_rb_init(&c->out_rb, hub->cfg.init_write_buf, hub->cfg.max_write_buf) != 0) {
            free(c);
            isurus_hub_close_sock(cfd);
            continue;
        }
        c->fd = cfd;
        c->id = ++hub->next_client_id;
        c->state = ISURUS_HUB_CONN_HTTP_READ;
        c->slot = (int)slot;
        c->last_active_ms = isurus_hub_now_ms();
        c->last_ping_ms = c->last_active_ms;
        c->in_cap = 2048;
        c->in_buf = (uint8_t *)malloc(c->in_cap);
        if (!c->in_buf) {
            isurus_hub_rb_free(&c->out_rb);
            free(c);
            isurus_hub_close_sock(cfd);
            continue;
        }
        if (isurus_hub_poll_add(hub, cfd, 0, 0) != 0) {
            free(c->in_buf);
            isurus_hub_rb_free(&c->out_rb);
            free(c);
            isurus_hub_close_sock(cfd);
            continue;
        }
        hub->clients[slot] = c;
        hub->stats.total_accepted++;
        hub->stats.active_clients++;
    }
}

static inline void isurus_hub_handle_read_locked(isurus_hub_t *hub, isurus_hub_client_t *c) {
    uint8_t tmp[4096];
    for (;;) {
#ifdef _WIN32
        int n = recv(c->fd, (char *)tmp, (int)sizeof(tmp), 0);
#else
        ssize_t n = recv(c->fd, tmp, sizeof(tmp), 0);
#endif
        if (n > 0) {
            c->last_active_ms = isurus_hub_now_ms();
            if (c->state == ISURUS_HUB_CONN_SSE) continue;
            if (c->in_len + (size_t)n > c->in_cap) {
                size_t max_in = (c->state == ISURUS_HUB_CONN_HTTP_READ)
                                ? (ISURUS_HUB_MAX_REQ_HDR + 1024u)
                                : (ISURUS_HUB_MAX_WS_PAYLOAD + 16u);
                if (c->in_len + (size_t)n > max_in) {
                    c->marked_close = 1;
                    return;
                }
                size_t new_cap = c->in_cap * 2u;
                while (new_cap < c->in_len + (size_t)n) new_cap *= 2u;
                if (new_cap > max_in) new_cap = max_in;
                uint8_t *nb = (uint8_t *)realloc(c->in_buf, new_cap);
                if (!nb) { c->marked_close = 1; return; }
                c->in_buf = nb;
                c->in_cap = new_cap;
            }
            memcpy(c->in_buf + c->in_len, tmp, (size_t)n);
            c->in_len += (size_t)n;
            if (c->state == ISURUS_HUB_CONN_HTTP_READ) {
                isurus_hub_handle_http_upgrade_locked(hub, c);
                if (c->marked_close) return;
                if (c->state == ISURUS_HUB_CONN_WS && c->in_len > 0) {
                    isurus_hub_handle_ws_frames_locked(hub, c);
                    return;
                }
            } else if (c->state == ISURUS_HUB_CONN_WS) {
                isurus_hub_handle_ws_frames_locked(hub, c);
                return;
            }
        } else if (n == 0) {
            c->marked_close = 1;
            return;
        } else {
            if (isurus_hub_would_block()) return;
            c->marked_close = 1;
            return;
        }
    }
}

static inline void isurus_hub_handle_write_locked(isurus_hub_t *hub, isurus_hub_client_t *c) {
    while (c->out_rb.used > 0) {
        size_t avail = 0;
        const uint8_t *ptr = isurus_hub_rb_peek(&c->out_rb, &avail);
        if (!ptr || avail == 0) break;
#ifdef _WIN32
        int n = send(c->fd, (const char *)ptr, (int)avail, ISURUS_HUB_SEND_FLAGS);
#else
        ssize_t n = send(c->fd, ptr, avail, ISURUS_HUB_SEND_FLAGS);
#endif
        if (n > 0) {
            isurus_hub_rb_consume(&c->out_rb, (size_t)n);
            hub->stats.bytes_sent += (uint64_t)n;
        } else if (n < 0 && isurus_hub_would_block()) {
            return;
        } else {
            c->marked_close = 1;
            return;
        }
    }
    if (c->want_write) {
        c->want_write = 0;
        (void)isurus_hub_poll_mod(hub, c->fd, 0);
    }
    if (c->close_after_flush && c->out_rb.used == 0) {
        c->marked_close = 1;
    }
}

static inline void isurus_hub_reap_closed_locked(isurus_hub_t *hub) {
    size_t i;
    for (i = 0; i < hub->client_cap; i++) {
        isurus_hub_client_t *c = hub->clients[i];
        if (c && c->marked_close) {
            isurus_hub_client_destroy_locked(hub, c);
        }
    }
}

/* =========================================================================
 * Heartbeat Sweep & Idle Eviction (caller holds hub->lock)
 * ========================================================================= */
static inline void isurus_hub_sweep_locked(isurus_hub_t *hub, uint64_t now_ms) {
    static const uint8_t sse_ka[] = ": keepalive\n\n";
    size_t i;
    for (i = 0; i < hub->client_cap; i++) {
        isurus_hub_client_t *c = hub->clients[i];
        if (!c || c->marked_close || c->close_after_flush) continue;
        if (hub->cfg.idle_timeout_ms > 0 && now_ms - c->last_active_ms >= hub->cfg.idle_timeout_ms) {
            hub->stats.evicted_idle++;
            c->marked_close = 1;
            continue;
        }
        if (hub->cfg.heartbeat_ms > 0 && now_ms - c->last_ping_ms >= hub->cfg.heartbeat_ms) {
            c->last_ping_ms = now_ms;
            if (c->state == ISURUS_HUB_CONN_WS) {
                (void)isurus_hub_ws_enqueue_frame_locked(hub, c, ISURUS_HUB_WS_OP_PING, NULL, 0, 1);
                hub->stats.heartbeats_sent++;
            } else if (c->state == ISURUS_HUB_CONN_SSE) {
                (void)isurus_hub_enqueue_locked(hub, c, sse_ka, sizeof(sse_ka) - 1, 1);
                hub->stats.heartbeats_sent++;
            }
        }
    }
    hub->last_sweep_ms = now_ms;
}

/* =========================================================================
 * Public Lifecycle & Pub-Sub API
 * ========================================================================= */
static inline int isurus_hub_init(isurus_hub_t *hub, const isurus_hub_config_t *cfg) {
    memset(hub, 0, sizeof(*hub));
    hub->listen_fd = ISURUS_HUB_INVALID_SOCK;
#ifdef ISURUS_HUB_USE_EPOLL
    hub->epoll_fd = -1;
#elif defined(ISURUS_HUB_USE_KQUEUE)
    hub->kqueue_fd = -1;
#endif
#ifndef _WIN32
    hub->wake_fd[0] = -1;
    hub->wake_fd[1] = -1;
#endif
    if (cfg) {
        hub->cfg = *cfg;
    } else {
        isurus_hub_config_default(&hub->cfg);
    }
    if (!hub->cfg.bind_addr) hub->cfg.bind_addr = "127.0.0.1";
    if (hub->cfg.max_clients == 0) hub->cfg.max_clients = 4096;
    if (hub->cfg.max_write_buf == 0) hub->cfg.max_write_buf = 65536;
    if (hub->cfg.init_write_buf == 0) hub->cfg.init_write_buf = 4096;
    if (hub->cfg.poll_timeout_ms == 0) hub->cfg.poll_timeout_ms = 50;
    if (hub->cfg.shutdown_drain_ms == 0) hub->cfg.shutdown_drain_ms = 500;

    if (isurus_hub_wsa_init() != 0) return -1;
    if (isurus_hub_mutex_init(&hub->lock) != 0) return -1;

    hub->client_cap = hub->cfg.max_clients;
    hub->clients = (isurus_hub_client_t **)calloc(hub->client_cap, sizeof(*hub->clients));
    if (!hub->clients) {
        isurus_hub_mutex_destroy(&hub->lock);
        return -1;
    }

    isurus_hub_sock_t lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd == ISURUS_HUB_INVALID_SOCK) goto fail;
    int one = 1;
#ifdef _WIN32
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, (int)sizeof(one));
#else
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, (socklen_t)sizeof(one));
#endif
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(hub->cfg.port);
    if (inet_pton(AF_INET, hub->cfg.bind_addr, &sin.sin_addr) != 1) {
        isurus_hub_close_sock(lfd);
        goto fail;
    }
    if (bind(lfd, (struct sockaddr *)&sin, (socklen_t)sizeof(sin)) != 0) {
        isurus_hub_close_sock(lfd);
        goto fail;
    }
    if (listen(lfd, ISURUS_HUB_LISTEN_BACKLOG) != 0) {
        isurus_hub_close_sock(lfd);
        goto fail;
    }
#ifdef _WIN32
    int slen = (int)sizeof(sin);
#else
    socklen_t slen = (socklen_t)sizeof(sin);
#endif
    if (getsockname(lfd, (struct sockaddr *)&sin, &slen) != 0) {
        isurus_hub_close_sock(lfd);
        goto fail;
    }
    (void)isurus_hub_set_nonblock(lfd);
    hub->listen_fd = lfd;
    hub->bound_port = ntohs(sin.sin_port);

#ifdef ISURUS_HUB_USE_EPOLL
    hub->epoll_fd = epoll_create1(0);
    if (hub->epoll_fd < 0) goto fail;
#elif defined(ISURUS_HUB_USE_KQUEUE)
    hub->kqueue_fd = kqueue();
    if (hub->kqueue_fd < 0) goto fail;
#endif

#ifndef _WIN32
    if (pipe(hub->wake_fd) == 0) {
        (void)isurus_hub_set_nonblock(hub->wake_fd[0]);
        (void)isurus_hub_set_nonblock(hub->wake_fd[1]);
        (void)isurus_hub_poll_add(hub, hub->wake_fd[0], 0, 1);
    }
#endif
    (void)isurus_hub_poll_add(hub, hub->listen_fd, 0, 1);
    hub->last_sweep_ms = isurus_hub_now_ms();
    return 0;

fail:
    if (hub->listen_fd != ISURUS_HUB_INVALID_SOCK) {
        isurus_hub_close_sock(hub->listen_fd);
        hub->listen_fd = ISURUS_HUB_INVALID_SOCK;
    }
#ifdef ISURUS_HUB_USE_EPOLL
    if (hub->epoll_fd >= 0) { close(hub->epoll_fd); hub->epoll_fd = -1; }
#elif defined(ISURUS_HUB_USE_KQUEUE)
    if (hub->kqueue_fd >= 0) { close(hub->kqueue_fd); hub->kqueue_fd = -1; }
#endif
#ifndef _WIN32
    if (hub->wake_fd[0] >= 0) { close(hub->wake_fd[0]); hub->wake_fd[0] = -1; }
    if (hub->wake_fd[1] >= 0) { close(hub->wake_fd[1]); hub->wake_fd[1] = -1; }
#endif
    free(hub->clients);
    hub->clients = NULL;
    isurus_hub_mutex_destroy(&hub->lock);
    return -1;
}

static inline uint16_t isurus_hub_port(const isurus_hub_t *hub) {
    return hub ? hub->bound_port : 0;
}

static inline void isurus_hub_begin_shutdown_locked(isurus_hub_t *hub) {
    if (hub->shutting_down) return;
    hub->shutting_down = 1;
    hub->shutdown_start_ms = isurus_hub_now_ms();
    size_t i;
    for (i = 0; i < hub->client_cap; i++) {
        isurus_hub_client_t *c = hub->clients[i];
        if (!c || c->marked_close) continue;
        if (c->state == ISURUS_HUB_CONN_WS) {
            (void)isurus_hub_ws_enqueue_close_locked(hub, c, 1001u, "Going Away");
            if (c->out_rb.used == 0) c->marked_close = 1;
        } else {
            c->close_after_flush = 1;
            if (c->out_rb.used == 0) c->marked_close = 1;
        }
    }
    isurus_hub_reap_closed_locked(hub);
}

static inline void isurus_hub_stop(isurus_hub_t *hub) {
    if (!hub) return;
    isurus_hub_mutex_lock(&hub->lock);
    hub->stop_requested = 1;
    isurus_hub_mutex_unlock(&hub->lock);
    isurus_hub_wake(hub);
}

static inline int isurus_hub_broadcast_event(isurus_hub_t *hub, const char *room,
                                             const char *event_name, const char *event_id,
                                             const char *msg, size_t len) {
    if (!hub || (!msg && len > 0)) return -1;
    int delivered = 0;
    int match_all = (!room || room[0] == '\0' || (room[0] == '*' && room[1] == '\0'));
    const char *ev = (event_name && event_name[0] != '\0') ? event_name : "message";

    isurus_hub_mutex_lock(&hub->lock);
    hub->stats.messages_broadcast++;
    size_t i;
    for (i = 0; i < hub->client_cap; i++) {
        isurus_hub_client_t *c = hub->clients[i];
        if (!c || c->marked_close || c->close_after_flush) continue;
        if (c->state != ISURUS_HUB_CONN_WS && c->state != ISURUS_HUB_CONN_SSE) continue;
        if (!match_all && strcmp(c->room, room) != 0) continue;

        if (c->state == ISURUS_HUB_CONN_WS) {
            if (isurus_hub_ws_enqueue_frame_locked(hub, c, ISURUS_HUB_WS_OP_TEXT,
                                                   (const uint8_t *)msg, len, 1) == 0) {
                delivered++;
            }
        } else if (c->state == ISURUS_HUB_CONN_SSE) {
            if (isurus_hub_sse_enqueue_event_locked(hub, c, ev, event_id, msg, len) == 0) {
                delivered++;
            }
        }
    }
    isurus_hub_reap_closed_locked(hub);
    isurus_hub_mutex_unlock(&hub->lock);
    isurus_hub_wake(hub);
    return delivered;
}

static inline int isurus_hub_broadcast(isurus_hub_t *hub, const char *room,
                                       const char *msg, size_t len) {
    return isurus_hub_broadcast_event(hub, room, "message", NULL, msg, len);
}

static inline void isurus_hub_get_stats(isurus_hub_t *hub, isurus_hub_stats_t *out) {
    if (!hub || !out) return;
    isurus_hub_mutex_lock(&hub->lock);
    *out = hub->stats;
    isurus_hub_mutex_unlock(&hub->lock);
}

/* =========================================================================
 * Main Event Loop
 * ========================================================================= */
static inline int isurus_hub_run(isurus_hub_t *hub) {
    if (!hub || hub->listen_fd == ISURUS_HUB_INVALID_SOCK) return -1;
    isurus_hub_mutex_lock(&hub->lock);
    hub->running = 1;
    isurus_hub_mutex_unlock(&hub->lock);

    for (;;) {
        int timeout_ms = (int)hub->cfg.poll_timeout_ms;
        if (timeout_ms <= 0) timeout_ms = 50;

#ifdef ISURUS_HUB_USE_EPOLL
        struct epoll_event events[ISURUS_HUB_MAX_EVENTS];
        int nfds = epoll_wait(hub->epoll_fd, events, ISURUS_HUB_MAX_EVENTS, timeout_ms);
        isurus_hub_mutex_lock(&hub->lock);
        if (nfds > 0) {
            int i;
            for (i = 0; i < nfds; i++) {
                int fd = events[i].data.fd;
                uint32_t ev = events[i].events;
                if (fd == hub->listen_fd) {
                    isurus_hub_handle_accept_locked(hub);
                } else if (fd == hub->wake_fd[0]) {
                    isurus_hub_drain_wake(hub);
                } else {
                    isurus_hub_client_t *c = isurus_hub_find_by_fd(hub, fd);
                    if (!c || c->marked_close) continue;
                    if (ev & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) {
                        c->marked_close = 1;
                        continue;
                    }
                    if (ev & EPOLLOUT) {
                        isurus_hub_handle_write_locked(hub, c);
                        if (c->marked_close) continue;
                    }
                    if (ev & EPOLLIN) {
                        isurus_hub_handle_read_locked(hub, c);
                    }
                }
            }
        }
#elif defined(ISURUS_HUB_USE_KQUEUE)
        struct kevent events[ISURUS_HUB_MAX_EVENTS];
        struct timespec ts;
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
        int nfds = kevent(hub->kqueue_fd, NULL, 0, events, ISURUS_HUB_MAX_EVENTS, &ts);
        isurus_hub_mutex_lock(&hub->lock);
        if (nfds > 0) {
            int i;
            for (i = 0; i < nfds; i++) {
                int fd = (int)events[i].ident;
                if (fd == hub->listen_fd) {
                    isurus_hub_handle_accept_locked(hub);
                } else if (fd == hub->wake_fd[0]) {
                    isurus_hub_drain_wake(hub);
                } else {
                    isurus_hub_client_t *c = isurus_hub_find_by_fd(hub, fd);
                    if (!c || c->marked_close) continue;
                    if (events[i].flags & EV_EOF) {
                        c->marked_close = 1;
                        continue;
                    }
                    if (events[i].filter == EVFILT_WRITE) {
                        isurus_hub_handle_write_locked(hub, c);
                    } else if (events[i].filter == EVFILT_READ) {
                        isurus_hub_handle_read_locked(hub, c);
                    }
                }
            }
        }
#else
        isurus_hub_mutex_lock(&hub->lock);
        size_t max_pfds = hub->client_cap + 2;
        struct pollfd *pfds = (struct pollfd *)malloc(max_pfds * sizeof(*pfds));
        if (!pfds) {
            isurus_hub_mutex_unlock(&hub->lock);
            return -1;
        }
        size_t npfds = 0;
        pfds[npfds].fd = hub->listen_fd;
        pfds[npfds].events = POLLIN;
        pfds[npfds].revents = 0;
        npfds++;
#ifndef _WIN32
        if (hub->wake_fd[0] >= 0) {
            pfds[npfds].fd = hub->wake_fd[0];
            pfds[npfds].events = POLLIN;
            pfds[npfds].revents = 0;
            npfds++;
        }
#endif
        size_t ci;
        for (ci = 0; ci < hub->client_cap; ci++) {
            isurus_hub_client_t *c = hub->clients[ci];
            if (!c || c->marked_close) continue;
            pfds[npfds].fd = c->fd;
            pfds[npfds].events = (short)(POLLIN | (c->want_write ? POLLOUT : 0));
            pfds[npfds].revents = 0;
            npfds++;
        }
        isurus_hub_mutex_unlock(&hub->lock);
#ifdef _WIN32
        int nfds = WSAPoll(pfds, (ULONG)npfds, timeout_ms);
#else
        int nfds = poll(pfds, (nfds_t)npfds, timeout_ms);
#endif
        isurus_hub_mutex_lock(&hub->lock);
        if (nfds > 0) {
            size_t pi;
            for (pi = 0; pi < npfds; pi++) {
                short re = pfds[pi].revents;
                if (re == 0) continue;
                isurus_hub_sock_t fd = pfds[pi].fd;
                if (fd == hub->listen_fd) {
                    isurus_hub_handle_accept_locked(hub);
#ifndef _WIN32
                } else if (fd == hub->wake_fd[0]) {
                    isurus_hub_drain_wake(hub);
#endif
                } else {
                    isurus_hub_client_t *c = isurus_hub_find_by_fd(hub, fd);
                    if (!c || c->marked_close) continue;
                    if (re & (POLLERR | POLLHUP | POLLNVAL)) {
                        c->marked_close = 1;
                        continue;
                    }
                    if (re & POLLOUT) {
                        isurus_hub_handle_write_locked(hub, c);
                        if (c->marked_close) continue;
                    }
                    if (re & POLLIN) {
                        isurus_hub_handle_read_locked(hub, c);
                    }
                }
            }
        }
        free(pfds);
#endif
        isurus_hub_reap_closed_locked(hub);

        uint64_t now_ms = isurus_hub_now_ms();
        if (hub->stop_requested && !hub->shutting_down) {
            isurus_hub_begin_shutdown_locked(hub);
        }
        if (hub->shutting_down) {
            if (hub->stats.active_clients == 0 ||
                now_ms - hub->shutdown_start_ms >= hub->cfg.shutdown_drain_ms) {
                size_t i;
                for (i = 0; i < hub->client_cap; i++) {
                    if (hub->clients[i]) {
                        isurus_hub_client_destroy_locked(hub, hub->clients[i]);
                    }
                }
                hub->running = 0;
                isurus_hub_mutex_unlock(&hub->lock);
                return 0;
            }
        } else if (now_ms - hub->last_sweep_ms >= 100u) {
            isurus_hub_sweep_locked(hub, now_ms);
            isurus_hub_reap_closed_locked(hub);
        }

        isurus_hub_mutex_unlock(&hub->lock);
    }
}

static inline void isurus_hub_destroy(isurus_hub_t *hub) {
    if (!hub) return;
    isurus_hub_mutex_lock(&hub->lock);
    if (hub->clients) {
        size_t i;
        for (i = 0; i < hub->client_cap; i++) {
            if (hub->clients[i]) {
                isurus_hub_client_destroy_locked(hub, hub->clients[i]);
            }
        }
        free(hub->clients);
        hub->clients = NULL;
        hub->client_cap = 0;
    }
    if (hub->listen_fd != ISURUS_HUB_INVALID_SOCK) {
        isurus_hub_poll_del(hub, hub->listen_fd);
        isurus_hub_close_sock(hub->listen_fd);
        hub->listen_fd = ISURUS_HUB_INVALID_SOCK;
    }
#ifndef _WIN32
    if (hub->wake_fd[0] >= 0) {
        isurus_hub_poll_del(hub, hub->wake_fd[0]);
        close(hub->wake_fd[0]);
        hub->wake_fd[0] = -1;
    }
    if (hub->wake_fd[1] >= 0) {
        close(hub->wake_fd[1]);
        hub->wake_fd[1] = -1;
    }
#endif
#ifdef ISURUS_HUB_USE_EPOLL
    if (hub->epoll_fd >= 0) { close(hub->epoll_fd); hub->epoll_fd = -1; }
#elif defined(ISURUS_HUB_USE_KQUEUE)
    if (hub->kqueue_fd >= 0) { close(hub->kqueue_fd); hub->kqueue_fd = -1; }
#endif
    isurus_hub_mutex_unlock(&hub->lock);
    isurus_hub_mutex_destroy(&hub->lock);
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_REALTIME_HUB_H */
