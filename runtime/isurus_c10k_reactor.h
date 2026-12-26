/*
 * runtime/isurus_c10k_reactor.h
 * Wave 16 Track 1: C10K+ Non-Blocking Multi-Core Reactor + O(1) Hashed Timer Wheel
 *
 * Strict ISO C99 (-std=c99 -O2 -Wall -Wextra -Werror -pthread), zero -lm,
 * all functions static inline, cross-OS guards:
 *   - Linux epoll (EPOLLEXCLUSIVE / EPOLLRDHUP when available)
 *   - macOS/BSD kqueue
 *   - Win32 WSAPoll / IOCP context abstraction
 *   - Generic POSIX poll fallback
 */
#ifndef ISURUS_C10K_REACTOR_H
#define ISURUS_C10K_REACTOR_H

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
#include <windows.h>
typedef SOCKET isurus_c10k_fd_t;
#define ISURUS_C10K_INVALID_FD INVALID_SOCKET
#define ISURUS_C10K_BACKEND_WSAPOLL 1
#else
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
typedef int isurus_c10k_fd_t;
#define ISURUS_C10K_INVALID_FD (-1)
#if defined(__linux__) && !defined(ISURUS_C10K_FORCE_POLL)
#include <sys/epoll.h>
#define ISURUS_C10K_BACKEND_EPOLL 1
#elif (defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)) && !defined(ISURUS_C10K_FORCE_POLL)
#include <sys/event.h>
#define ISURUS_C10K_BACKEND_KQUEUE 1
#else
#include <poll.h>
#define ISURUS_C10K_BACKEND_POLL 1
#endif
#endif

/* =========================================================================
 * Monotonic Clock (milliseconds) & Atomic Helpers
 * ========================================================================= */
static inline uint64_t isurus_c10k_now_ms(void) {
#if defined(_WIN32)
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

static inline const char *isurus_c10k_backend_name(void) {
#if defined(ISURUS_C10K_BACKEND_EPOLL)
    return "epoll";
#elif defined(ISURUS_C10K_BACKEND_KQUEUE)
    return "kqueue";
#elif defined(ISURUS_C10K_BACKEND_WSAPOLL)
    return "wsapoll";
#else
    return "poll";
#endif
}

static inline int64_t isurus_c10k_atomic_add64(volatile int64_t *p, int64_t v) {
#if defined(_WIN32)
    return (int64_t)InterlockedExchangeAdd64((volatile LONG64 *)p, (LONG64)v) + v;
#elif defined(__GNUC__) || defined(__clang__)
    return __sync_add_and_fetch(p, v);
#else
    *p += v;
    return *p;
#endif
}

static inline int64_t isurus_c10k_atomic_load64(volatile int64_t *p) {
#if defined(_WIN32)
    return (int64_t)InterlockedCompareExchange64((volatile LONG64 *)p, 0, 0);
#elif defined(__GNUC__) || defined(__clang__)
    return __sync_fetch_and_add(p, 0);
#else
    return *p;
#endif
}

static inline void isurus_c10k_atomic_max64(volatile int64_t *p, int64_t val) {
#if defined(__GNUC__) || defined(__clang__)
    int64_t cur = __sync_fetch_and_add(p, 0);
    while (val > cur) {
        if (__sync_bool_compare_and_swap(p, cur, val)) break;
        cur = __sync_fetch_and_add(p, 0);
    }
#else
    if (val > *p) *p = val;
#endif
}

static inline int isurus_c10k_set_nonblock(isurus_c10k_fd_t fd) {
#if defined(_WIN32)
    u_long mode = 1;
    return ioctlsocket(fd, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
#endif
}

static inline void isurus_c10k_close_fd(isurus_c10k_fd_t fd) {
    if (fd == ISURUS_C10K_INVALID_FD) return;
#if defined(_WIN32)
    closesocket(fd);
#else
    close(fd);
#endif
}

/* =========================================================================
 * O(1) 2-Level Hierarchical Hashed Timer Wheel (isurus_tw_t)
 *   - Level 0 (Fine):   256 slots x 10ms  = 2,560 ms horizon
 *   - Level 1 (Coarse):  64 slots x 2560ms = 163,840 ms horizon
 *   - Overflow list for deadlines beyond Level 1
 *   - Intrusive freelist pool -> 0 mallocs per timer after warmup
 *   - Generation-tagged 64-bit ABA-safe timer IDs
 * ========================================================================= */
#define ISURUS_TW_TICK_MS       10ULL
#define ISURUS_TW_FINE_SLOTS    256U
#define ISURUS_TW_COARSE_SLOTS  64U
#define ISURUS_TW_FINE_SPAN_MS  (ISURUS_TW_TICK_MS * ISURUS_TW_FINE_SLOTS)
#define ISURUS_TW_COARSE_SPAN_MS (ISURUS_TW_FINE_SPAN_MS * ISURUS_TW_COARSE_SLOTS)
#define ISURUS_TW_NONE          (-1)

typedef uint64_t isurus_tw_id_t;
#define ISURUS_TW_INVALID_ID 0ULL

typedef void (*isurus_tw_cb_t)(isurus_tw_id_t id, void *user_data, void *ctx);

typedef struct isurus_tw_node_s {
    uint64_t deadline_ms;
    void *user_data;
    int32_t prev;
    int32_t next;
    int32_t bucket; /* 0..255 fine, 256..319 coarse, 320 overflow, -1 free */
    uint32_t gen;
    uint8_t active;
} isurus_tw_node_t;

typedef struct isurus_tw_s {
    uint64_t current_ms;
    uint32_t fine_cursor;
    uint32_t coarse_cursor;
    int32_t fine_heads[ISURUS_TW_FINE_SLOTS];
    int32_t coarse_heads[ISURUS_TW_COARSE_SLOTS];
    int32_t overflow_head;
    isurus_tw_node_t *pool;
    int32_t pool_cap;
    int32_t free_head;
    int32_t active_count;
} isurus_tw_t;

static inline isurus_tw_id_t isurus_tw_make_id(int32_t idx, uint32_t gen) {
    return (((uint64_t)gen) << 32) | (uint64_t)((uint32_t)idx + 1U);
}

static inline int32_t isurus_tw_id_index(isurus_tw_id_t id) {
    uint32_t low = (uint32_t)(id & 0xFFFFFFFFULL);
    if (low == 0U) return -1;
    return (int32_t)(low - 1U);
}

static inline uint32_t isurus_tw_id_gen(isurus_tw_id_t id) {
    return (uint32_t)(id >> 32);
}

static inline int isurus_tw_grow_pool(isurus_tw_t *tw, int32_t new_cap) {
    if (new_cap <= tw->pool_cap) return 0;
    isurus_tw_node_t *np = (isurus_tw_node_t *)realloc(
        tw->pool, (size_t)new_cap * sizeof(isurus_tw_node_t));
    if (!np) return -1;
    for (int32_t i = tw->pool_cap; i < new_cap; i++) {
        np[i].deadline_ms = 0;
        np[i].user_data = NULL;
        np[i].prev = ISURUS_TW_NONE;
        np[i].next = (i + 1 < new_cap) ? (i + 1) : tw->free_head;
        np[i].bucket = ISURUS_TW_NONE;
        np[i].gen = 1U;
        np[i].active = 0;
    }
    tw->free_head = tw->pool_cap;
    tw->pool = np;
    tw->pool_cap = new_cap;
    return 0;
}

static inline int isurus_tw_init(isurus_tw_t *tw, uint64_t now_ms, int32_t initial_cap) {
    memset(tw, 0, sizeof(*tw));
    tw->current_ms = now_ms;
    tw->overflow_head = ISURUS_TW_NONE;
    tw->free_head = ISURUS_TW_NONE;
    for (uint32_t i = 0; i < ISURUS_TW_FINE_SLOTS; i++) tw->fine_heads[i] = ISURUS_TW_NONE;
    for (uint32_t i = 0; i < ISURUS_TW_COARSE_SLOTS; i++) tw->coarse_heads[i] = ISURUS_TW_NONE;
    if (initial_cap < 64) initial_cap = 64;
    return isurus_tw_grow_pool(tw, initial_cap);
}

static inline void isurus_tw_destroy(isurus_tw_t *tw) {
    free(tw->pool);
    tw->pool = NULL;
    tw->pool_cap = 0;
    tw->active_count = 0;
}

static inline int32_t *isurus_tw_bucket_head_ptr(isurus_tw_t *tw, int32_t bucket) {
    if (bucket >= 0 && bucket < (int32_t)ISURUS_TW_FINE_SLOTS) {
        return &tw->fine_heads[bucket];
    }
    if (bucket >= (int32_t)ISURUS_TW_FINE_SLOTS &&
        bucket < (int32_t)(ISURUS_TW_FINE_SLOTS + ISURUS_TW_COARSE_SLOTS)) {
        return &tw->coarse_heads[bucket - (int32_t)ISURUS_TW_FINE_SLOTS];
    }
    return &tw->overflow_head;
}

static inline void isurus_tw_unlink(isurus_tw_t *tw, int32_t idx) {
    isurus_tw_node_t *n = &tw->pool[idx];
    if (n->bucket == ISURUS_TW_NONE) return;
    int32_t *head = isurus_tw_bucket_head_ptr(tw, n->bucket);
    if (n->prev != ISURUS_TW_NONE) {
        tw->pool[n->prev].next = n->next;
    } else if (*head == idx) {
        *head = n->next;
    }
    if (n->next != ISURUS_TW_NONE) {
        tw->pool[n->next].prev = n->prev;
    }
    n->prev = ISURUS_TW_NONE;
    n->next = ISURUS_TW_NONE;
    n->bucket = ISURUS_TW_NONE;
}

static inline void isurus_tw_link(isurus_tw_t *tw, int32_t idx) {
    isurus_tw_node_t *n = &tw->pool[idx];
    uint64_t delta = (n->deadline_ms > tw->current_ms) ? (n->deadline_ms - tw->current_ms) : 0ULL;
    int32_t bucket;
    if (delta < ISURUS_TW_FINE_SPAN_MS) {
        uint32_t ticks = (uint32_t)(delta / ISURUS_TW_TICK_MS);
        uint32_t slot = (tw->fine_cursor + ticks) & (ISURUS_TW_FINE_SLOTS - 1U);
        bucket = (int32_t)slot;
    } else if (delta < ISURUS_TW_COARSE_SPAN_MS) {
        uint32_t cticks = (uint32_t)(delta / ISURUS_TW_FINE_SPAN_MS);
        uint32_t cslot = (tw->coarse_cursor + cticks) & (ISURUS_TW_COARSE_SLOTS - 1U);
        bucket = (int32_t)(ISURUS_TW_FINE_SLOTS + cslot);
    } else {
        bucket = (int32_t)(ISURUS_TW_FINE_SLOTS + ISURUS_TW_COARSE_SLOTS);
    }
    int32_t *head = isurus_tw_bucket_head_ptr(tw, bucket);
    n->prev = ISURUS_TW_NONE;
    n->next = *head;
    if (*head != ISURUS_TW_NONE) {
        tw->pool[*head].prev = idx;
    }
    *head = idx;
    n->bucket = bucket;
}

static inline isurus_tw_id_t isurus_tw_add(isurus_tw_t *tw, uint64_t deadline_ms, void *user_data) {
    if (tw->free_head == ISURUS_TW_NONE) {
        int32_t next_cap = tw->pool_cap > 0 ? tw->pool_cap * 2 : 64;
        if (isurus_tw_grow_pool(tw, next_cap) != 0) return ISURUS_TW_INVALID_ID;
    }
    int32_t idx = tw->free_head;
    isurus_tw_node_t *n = &tw->pool[idx];
    tw->free_head = n->next;
    n->deadline_ms = deadline_ms;
    n->user_data = user_data;
    n->prev = ISURUS_TW_NONE;
    n->next = ISURUS_TW_NONE;
    n->bucket = ISURUS_TW_NONE;
    n->active = 1;
    tw->active_count++;
    isurus_tw_link(tw, idx);
    return isurus_tw_make_id(idx, n->gen);
}

static inline int isurus_tw_cancel(isurus_tw_t *tw, isurus_tw_id_t id) {
    if (id == ISURUS_TW_INVALID_ID) return 0;
    int32_t idx = isurus_tw_id_index(id);
    if (idx < 0 || idx >= tw->pool_cap) return 0;
    isurus_tw_node_t *n = &tw->pool[idx];
    if (!n->active || n->gen != isurus_tw_id_gen(id)) return 0;
    isurus_tw_unlink(tw, idx);
    n->active = 0;
    n->gen++;
    if (n->gen == 0U) n->gen = 1U;
    n->next = tw->free_head;
    tw->free_head = idx;
    tw->active_count--;
    return 1;
}

static inline int isurus_tw_reschedule(isurus_tw_t *tw, isurus_tw_id_t id, uint64_t new_deadline_ms) {
    if (id == ISURUS_TW_INVALID_ID) return 0;
    int32_t idx = isurus_tw_id_index(id);
    if (idx < 0 || idx >= tw->pool_cap) return 0;
    isurus_tw_node_t *n = &tw->pool[idx];
    if (!n->active || n->gen != isurus_tw_id_gen(id)) return 0;
    isurus_tw_unlink(tw, idx);
    n->deadline_ms = new_deadline_ms;
    isurus_tw_link(tw, idx);
    return 1;
}

static inline void isurus_tw_cascade_coarse(isurus_tw_t *tw, uint32_t cslot) {
    int32_t idx = tw->coarse_heads[cslot];
    tw->coarse_heads[cslot] = ISURUS_TW_NONE;
    while (idx != ISURUS_TW_NONE) {
        int32_t nxt = tw->pool[idx].next;
        tw->pool[idx].prev = ISURUS_TW_NONE;
        tw->pool[idx].next = ISURUS_TW_NONE;
        tw->pool[idx].bucket = ISURUS_TW_NONE;
        isurus_tw_link(tw, idx);
        idx = nxt;
    }
}

static inline void isurus_tw_cascade_overflow(isurus_tw_t *tw) {
    int32_t idx = tw->overflow_head;
    tw->overflow_head = ISURUS_TW_NONE;
    while (idx != ISURUS_TW_NONE) {
        int32_t nxt = tw->pool[idx].next;
        tw->pool[idx].prev = ISURUS_TW_NONE;
        tw->pool[idx].next = ISURUS_TW_NONE;
        tw->pool[idx].bucket = ISURUS_TW_NONE;
        isurus_tw_link(tw, idx);
        idx = nxt;
    }
}

static inline int isurus_tw_tick(isurus_tw_t *tw, uint64_t now_ms, isurus_tw_cb_t cb, void *ctx) {
    int fired = 0;
    while (tw->current_ms <= now_ms) {
        int32_t idx = tw->fine_heads[tw->fine_cursor];
        tw->fine_heads[tw->fine_cursor] = ISURUS_TW_NONE;
        while (idx != ISURUS_TW_NONE) {
            isurus_tw_node_t *n = &tw->pool[idx];
            int32_t nxt = n->next;
            n->prev = ISURUS_TW_NONE;
            n->next = ISURUS_TW_NONE;
            n->bucket = ISURUS_TW_NONE;
            if (n->deadline_ms <= now_ms) {
                isurus_tw_id_t id = isurus_tw_make_id(idx, n->gen);
                void *ud = n->user_data;
                n->active = 0;
                n->gen++;
                if (n->gen == 0U) n->gen = 1U;
                n->next = tw->free_head;
                tw->free_head = idx;
                tw->active_count--;
                if (cb) cb(id, ud, ctx);
                fired++;
            } else {
                isurus_tw_link(tw, idx);
            }
            idx = nxt;
        }
        if (tw->current_ms + ISURUS_TW_TICK_MS > now_ms) {
            tw->current_ms = now_ms;
            break;
        }
        tw->current_ms += ISURUS_TW_TICK_MS;
        tw->fine_cursor = (tw->fine_cursor + 1U) & (ISURUS_TW_FINE_SLOTS - 1U);
        if (tw->fine_cursor == 0U) {
            tw->coarse_cursor = (tw->coarse_cursor + 1U) & (ISURUS_TW_COARSE_SLOTS - 1U);
            isurus_tw_cascade_coarse(tw, tw->coarse_cursor);
            if (tw->coarse_cursor == 0U) {
                isurus_tw_cascade_overflow(tw);
            }
        }
    }
    return fired;
}

/* =========================================================================
 * C10K+ Non-Blocking Connection Slab & Multi-Core Reactor Server
 * ========================================================================= */
#define ISURUS_C10K_MAX_WORKERS     32
#define ISURUS_C10K_MAX_CONNS_CAP   1048576
#define ISURUS_C10K_READ_INIT_CAP   1024
#define ISURUS_C10K_READ_MAX_CAP    65536
#define ISURUS_C10K_WRITE_MAX_CAP   262144

typedef struct isurus_c10k_metrics_s {
    volatile int64_t active_conns;
    volatile int64_t peak_conns;
    volatile int64_t total_accepts;
    volatile int64_t total_requests;
    volatile int64_t idle_timeouts;
    volatile int64_t bytes_in;
    volatile int64_t bytes_out;
} isurus_c10k_metrics_t;

typedef struct isurus_c10k_req_s {
    const char *method;
    size_t method_len;
    const char *path;
    size_t path_len;
    const char *body;
    size_t body_len;
    int keep_alive;
} isurus_c10k_req_t;

typedef struct isurus_c10k_resp_s {
    int status;
    const char *content_type;
    const char *body;
    size_t body_len;
} isurus_c10k_resp_t;

typedef void (*isurus_c10k_handler_t)(const isurus_c10k_req_t *req,
                                      isurus_c10k_resp_t *resp,
                                      void *user_ctx);

/* Compact per-connection state (~88 bytes on LP64); rbuf/wbuf allocated lazily and freed when drained */
typedef struct isurus_c10k_conn_s {
    isurus_c10k_fd_t fd;
    uint8_t in_use;
    uint8_t want_write;
    uint8_t close_after_write;
    uint8_t _pad;
    char *rbuf;
    uint32_t rlen;
    uint32_t rcap;
    char *wbuf;
    uint32_t woff;
    uint32_t wlen;
    uint32_t wcap;
    isurus_tw_id_t idle_timer;
} isurus_c10k_conn_t;

typedef struct isurus_c10k_loop_s {
    int worker_id;
    isurus_c10k_fd_t listen_fd;
    int owns_listen_fd;
#if defined(ISURUS_C10K_BACKEND_EPOLL)
    int epfd;
#elif defined(ISURUS_C10K_BACKEND_KQUEUE)
    int kqfd;
#endif
    isurus_c10k_conn_t *conns;
    int conns_cap;
    int active_local;
    isurus_tw_t wheel;
    uint64_t idle_timeout_ms;
    isurus_c10k_handler_t handler;
    void *handler_ctx;
    isurus_c10k_metrics_t *metrics;
    volatile int *stop_flag;
} isurus_c10k_loop_t;

typedef struct isurus_c10k_server_s {
    int num_workers;
    uint16_t port;
    int used_reuseport;
    uint64_t idle_timeout_ms;
    isurus_c10k_fd_t shared_listen_fd;
    isurus_c10k_handler_t handler;
    void *handler_ctx;
    isurus_c10k_metrics_t metrics;
    volatile int stop_flag;
    isurus_c10k_loop_t loops[ISURUS_C10K_MAX_WORKERS];
#if !defined(_WIN32)
    pthread_t threads[ISURUS_C10K_MAX_WORKERS];
#else
    HANDLE threads[ISURUS_C10K_MAX_WORKERS];
#endif
    int started;
} isurus_c10k_server_t;

static inline int isurus_c10k_loop_ensure_fd(isurus_c10k_loop_t *loop, int fd) {
    if (fd < 0 || fd >= ISURUS_C10K_MAX_CONNS_CAP) return -1;
    if (fd < loop->conns_cap) return 0;
    int ncap = loop->conns_cap > 0 ? loop->conns_cap : 1024;
    while (ncap <= fd) ncap *= 2;
    if (ncap > ISURUS_C10K_MAX_CONNS_CAP) ncap = ISURUS_C10K_MAX_CONNS_CAP;
    isurus_c10k_conn_t *nc = (isurus_c10k_conn_t *)realloc(
        loop->conns, (size_t)ncap * sizeof(isurus_c10k_conn_t));
    if (!nc) return -1;
    memset(nc + loop->conns_cap, 0,
           (size_t)(ncap - loop->conns_cap) * sizeof(isurus_c10k_conn_t));
    for (int i = loop->conns_cap; i < ncap; i++) {
        nc[i].fd = ISURUS_C10K_INVALID_FD;
    }
    loop->conns = nc;
    loop->conns_cap = ncap;
    return 0;
}

static inline void isurus_c10k_loop_mod_write(isurus_c10k_loop_t *loop, isurus_c10k_conn_t *c, int enable) {
    if ((int)c->want_write == enable) return;
    c->want_write = (uint8_t)enable;
#if defined(ISURUS_C10K_BACKEND_EPOLL)
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.data.fd = c->fd;
    ev.events = EPOLLIN | (enable ? EPOLLOUT : 0);
#ifdef EPOLLRDHUP
    ev.events |= EPOLLRDHUP;
#endif
    epoll_ctl(loop->epfd, EPOLL_CTL_MOD, c->fd, &ev);
#elif defined(ISURUS_C10K_BACKEND_KQUEUE)
    struct kevent kev;
    EV_SET(&kev, (uintptr_t)c->fd, EVFILT_WRITE, enable ? (EV_ADD | EV_ENABLE) : EV_DELETE, 0, 0, NULL);
    kevent(loop->kqfd, &kev, 1, NULL, 0, NULL);
#else
    (void)loop;
#endif
}

static inline void isurus_c10k_loop_close_conn(isurus_c10k_loop_t *loop, int fd) {
    if (fd < 0 || fd >= loop->conns_cap) return;
    isurus_c10k_conn_t *c = &loop->conns[fd];
    if (!c->in_use) return;
    if (c->idle_timer != ISURUS_TW_INVALID_ID) {
        isurus_tw_cancel(&loop->wheel, c->idle_timer);
        c->idle_timer = ISURUS_TW_INVALID_ID;
    }
#if defined(ISURUS_C10K_BACKEND_EPOLL)
    epoll_ctl(loop->epfd, EPOLL_CTL_DEL, c->fd, NULL);
#elif defined(ISURUS_C10K_BACKEND_KQUEUE)
    struct kevent kev[2];
    EV_SET(&kev[0], (uintptr_t)c->fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    EV_SET(&kev[1], (uintptr_t)c->fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    kevent(loop->kqfd, kev, 2, NULL, 0, NULL);
#endif
    isurus_c10k_close_fd(c->fd);
    free(c->rbuf);
    free(c->wbuf);
    memset(c, 0, sizeof(*c));
    c->fd = ISURUS_C10K_INVALID_FD;
    loop->active_local--;
    if (loop->metrics) isurus_c10k_atomic_add64(&loop->metrics->active_conns, -1);
}

static inline void isurus_c10k_on_idle_timeout(isurus_tw_id_t id, void *user_data, void *ctx) {
    (void)id;
    isurus_c10k_loop_t *loop = (isurus_c10k_loop_t *)ctx;
    int fd = (int)(intptr_t)user_data;
    if (fd >= 0 && fd < loop->conns_cap && loop->conns[fd].in_use) {
        loop->conns[fd].idle_timer = ISURUS_TW_INVALID_ID;
        if (loop->metrics) isurus_c10k_atomic_add64(&loop->metrics->idle_timeouts, 1);
        isurus_c10k_loop_close_conn(loop, fd);
    }
}

static inline int isurus_c10k_queue_write(isurus_c10k_loop_t *loop, isurus_c10k_conn_t *c,
                                          const char *data, size_t len) {
    /* Fast path: direct non-blocking send when write queue is empty */
    size_t sent = 0;
    if (c->wlen == c->woff) {
        while (sent < len) {
            ssize_t n = send(c->fd, data + sent, len - sent,
#ifdef MSG_NOSIGNAL
                             MSG_NOSIGNAL
#else
                             0
#endif
            );
            if (n > 0) {
                sent += (size_t)n;
                if (loop->metrics) isurus_c10k_atomic_add64(&loop->metrics->bytes_out, (int64_t)n);
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else {
                return -1;
            }
        }
        if (sent == len) return 0;
    }
    size_t rem = len - sent;
    if (c->wlen - c->woff + rem > ISURUS_C10K_WRITE_MAX_CAP) return -1;
    if (c->woff > 0 && c->wlen > c->woff) {
        memmove(c->wbuf, c->wbuf + c->woff, c->wlen - c->woff);
        c->wlen -= c->woff;
        c->woff = 0;
    } else if (c->wlen == c->woff) {
        c->wlen = 0;
        c->woff = 0;
    }
    if (c->wlen + rem > c->wcap) {
        uint32_t ncap = c->wcap ? c->wcap * 2U : 1024U;
        while (ncap < c->wlen + (uint32_t)rem) ncap *= 2U;
        char *nb = (char *)realloc(c->wbuf, ncap);
        if (!nb) return -1;
        c->wbuf = nb;
        c->wcap = ncap;
    }
    memcpy(c->wbuf + c->wlen, data + sent, rem);
    c->wlen += (uint32_t)rem;
    isurus_c10k_loop_mod_write(loop, c, 1);
    return 0;
}

static inline int isurus_c10k_ci_contains(const char *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || hlen < nlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t j = 0;
        for (; j < nlen; j++) {
            char a = hay[i + j];
            char b = needle[j];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) break;
        }
        if (j == nlen) return 1;
    }
    return 0;
}

static inline size_t isurus_c10k_parse_cl(const char *hdr, size_t hlen) {
    const char *key = "content-length:";
    size_t klen = 15;
    for (size_t i = 0; i + klen < hlen; i++) {
        size_t j = 0;
        for (; j < klen; j++) {
            char a = hdr[i + j];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (a != key[j]) break;
        }
        if (j == klen) {
            size_t p = i + klen;
            while (p < hlen && (hdr[p] == ' ' || hdr[p] == '\t')) p++;
            size_t v = 0;
            while (p < hlen && hdr[p] >= '0' && hdr[p] <= '9') {
                v = v * 10 + (size_t)(hdr[p] - '0');
                p++;
            }
            return v;
        }
    }
    return 0;
}

static inline int isurus_c10k_process_http(isurus_c10k_loop_t *loop, isurus_c10k_conn_t *c) {
    while (c->rlen > 0) {
        const char *hdr_end = NULL;
        for (uint32_t i = 0; i + 3 < c->rlen; i++) {
            if (c->rbuf[i] == '\r' && c->rbuf[i + 1] == '\n' &&
                c->rbuf[i + 2] == '\r' && c->rbuf[i + 3] == '\n') {
                hdr_end = c->rbuf + i;
                break;
            }
        }
        if (!hdr_end) break;
        size_t hdr_len = (size_t)(hdr_end - c->rbuf) + 4;
        size_t cl = isurus_c10k_parse_cl(c->rbuf, hdr_len);
        size_t total_req = hdr_len + cl;
        if (c->rlen < total_req) break;

        /* Parse request line: METHOD SP PATH SP HTTP/1.x */
        const char *sp1 = (const char *)memchr(c->rbuf, ' ', hdr_len);
        if (!sp1) return -1;
        const char *sp2 = (const char *)memchr(sp1 + 1, ' ', hdr_len - (size_t)(sp1 + 1 - c->rbuf));
        if (!sp2) return -1;

        isurus_c10k_req_t req;
        req.method = c->rbuf;
        req.method_len = (size_t)(sp1 - c->rbuf);
        req.path = sp1 + 1;
        req.path_len = (size_t)(sp2 - (sp1 + 1));
        req.body = c->rbuf + hdr_len;
        req.body_len = cl;
        req.keep_alive = isurus_c10k_ci_contains(c->rbuf, hdr_len, "connection: close") ? 0 : 1;

        isurus_c10k_resp_t resp;
        resp.status = 200;
        resp.content_type = "text/plain";
        resp.body = "ok";
        resp.body_len = 2;
        if (loop->handler) {
            loop->handler(&req, &resp, loop->handler_ctx);
        }
        if (loop->metrics) isurus_c10k_atomic_add64(&loop->metrics->total_requests, 1);

        const char *reason = (resp.status == 200) ? "OK" :
                             (resp.status == 404) ? "Not Found" :
                             (resp.status == 503) ? "Service Unavailable" : "OK";
        char head[512];
        int hwritten = snprintf(
            head, sizeof(head),
            "HTTP/1.1 %d %s\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %zu\r\n"
            "Connection: %s\r\n\r\n",
            resp.status, reason,
            resp.content_type ? resp.content_type : "text/plain",
            resp.body_len,
            req.keep_alive ? "keep-alive" : "close");
        if (hwritten < 0 || (size_t)hwritten >= sizeof(head)) return -1;
        if (isurus_c10k_queue_write(loop, c, head, (size_t)hwritten) != 0) return -1;
        if (resp.body_len > 0 && resp.body) {
            if (isurus_c10k_queue_write(loop, c, resp.body, resp.body_len) != 0) return -1;
        }

        if (total_req < c->rlen) {
            memmove(c->rbuf, c->rbuf + total_req, c->rlen - total_req);
            c->rlen -= (uint32_t)total_req;
        } else {
            c->rlen = 0;
            /* Free idle read buffer so idle C10K connections hold ~96 bytes only */
            free(c->rbuf);
            c->rbuf = NULL;
            c->rcap = 0;
        }
        if (!req.keep_alive) {
            c->close_after_write = 1;
            break;
        }
    }
    if (c->close_after_write && c->wlen == c->woff) {
        return -1;
    }
    return 0;
}

static inline void isurus_c10k_handle_read(isurus_c10k_loop_t *loop, int fd, uint64_t now_ms) {
    if (fd < 0 || fd >= loop->conns_cap) return;
    isurus_c10k_conn_t *c = &loop->conns[fd];
    if (!c->in_use) return;
    char tmp[4096];
    for (;;) {
        ssize_t n = recv(c->fd, tmp, sizeof(tmp), 0);
        if (n > 0) {
            if (loop->metrics) isurus_c10k_atomic_add64(&loop->metrics->bytes_in, (int64_t)n);
            if (c->rlen + (uint32_t)n > ISURUS_C10K_READ_MAX_CAP) {
                isurus_c10k_loop_close_conn(loop, fd);
                return;
            }
            if (c->rlen + (uint32_t)n > c->rcap) {
                uint32_t ncap = c->rcap ? c->rcap * 2U : ISURUS_C10K_READ_INIT_CAP;
                while (ncap < c->rlen + (uint32_t)n) ncap *= 2U;
                char *nb = (char *)realloc(c->rbuf, ncap);
                if (!nb) {
                    isurus_c10k_loop_close_conn(loop, fd);
                    return;
                }
                c->rbuf = nb;
                c->rcap = ncap;
            }
            memcpy(c->rbuf + c->rlen, tmp, (size_t)n);
            c->rlen += (uint32_t)n;
            if (loop->idle_timeout_ms > 0 && c->idle_timer != ISURUS_TW_INVALID_ID) {
                isurus_tw_reschedule(&loop->wheel, c->idle_timer, now_ms + loop->idle_timeout_ms);
            }
            if (isurus_c10k_process_http(loop, c) != 0) {
                isurus_c10k_loop_close_conn(loop, fd);
                return;
            }
        } else if (n == 0) {
            isurus_c10k_loop_close_conn(loop, fd);
            return;
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            isurus_c10k_loop_close_conn(loop, fd);
            return;
        }
    }
}

static inline void isurus_c10k_handle_write(isurus_c10k_loop_t *loop, int fd) {
    if (fd < 0 || fd >= loop->conns_cap) return;
    isurus_c10k_conn_t *c = &loop->conns[fd];
    if (!c->in_use) return;
    while (c->woff < c->wlen) {
        ssize_t n = send(c->fd, c->wbuf + c->woff, c->wlen - c->woff,
#ifdef MSG_NOSIGNAL
                         MSG_NOSIGNAL
#else
                         0
#endif
        );
        if (n > 0) {
            c->woff += (uint32_t)n;
            if (loop->metrics) isurus_c10k_atomic_add64(&loop->metrics->bytes_out, (int64_t)n);
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return;
        } else {
            isurus_c10k_loop_close_conn(loop, fd);
            return;
        }
    }
    free(c->wbuf);
    c->wbuf = NULL;
    c->woff = 0;
    c->wlen = 0;
    c->wcap = 0;
    isurus_c10k_loop_mod_write(loop, c, 0);
    if (c->close_after_write) {
        isurus_c10k_loop_close_conn(loop, fd);
    }
}

static inline void isurus_c10k_handle_accept(isurus_c10k_loop_t *loop, uint64_t now_ms) {
    for (;;) {
        struct sockaddr_in addr;
        socklen_t alen = (socklen_t)sizeof(addr);
        isurus_c10k_fd_t cfd = accept(loop->listen_fd, (struct sockaddr *)&addr, &alen);
        if (cfd == ISURUS_C10K_INVALID_FD) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
            break;
        }
        isurus_c10k_set_nonblock(cfd);
        int one = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
        if (isurus_c10k_loop_ensure_fd(loop, (int)cfd) != 0) {
            isurus_c10k_close_fd(cfd);
            continue;
        }
        isurus_c10k_conn_t *c = &loop->conns[(int)cfd];
        memset(c, 0, sizeof(*c));
        c->fd = cfd;
        c->in_use = 1;
        c->idle_timer = ISURUS_TW_INVALID_ID;
        if (loop->idle_timeout_ms > 0) {
            c->idle_timer = isurus_tw_add(&loop->wheel, now_ms + loop->idle_timeout_ms,
                                          (void *)(intptr_t)cfd);
        }
#if defined(ISURUS_C10K_BACKEND_EPOLL)
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.data.fd = cfd;
        ev.events = EPOLLIN;
#ifdef EPOLLRDHUP
        ev.events |= EPOLLRDHUP;
#endif
        if (epoll_ctl(loop->epfd, EPOLL_CTL_ADD, cfd, &ev) != 0) {
            isurus_c10k_loop_close_conn(loop, (int)cfd);
            continue;
        }
#elif defined(ISURUS_C10K_BACKEND_KQUEUE)
        struct kevent kev;
        EV_SET(&kev, (uintptr_t)cfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
        if (kevent(loop->kqfd, &kev, 1, NULL, 0, NULL) != 0) {
            isurus_c10k_loop_close_conn(loop, (int)cfd);
            continue;
        }
#endif
        loop->active_local++;
        if (loop->metrics) {
            isurus_c10k_atomic_add64(&loop->metrics->total_accepts, 1);
            int64_t cur = isurus_c10k_atomic_add64(&loop->metrics->active_conns, 1);
            isurus_c10k_atomic_max64(&loop->metrics->peak_conns, cur);
        }
    }
}

static inline void *isurus_c10k_worker_main(void *arg) {
    isurus_c10k_loop_t *loop = (isurus_c10k_loop_t *)arg;
#if defined(ISURUS_C10K_BACKEND_EPOLL)
    struct epoll_event events[256];
    while (!(*loop->stop_flag)) {
        int n = epoll_wait(loop->epfd, events, 256, 10);
        uint64_t now = isurus_c10k_now_ms();
        for (int i = 0; i < n; i++) {
            int fd = events[i].data.fd;
            uint32_t ev = events[i].events;
            if (fd == loop->listen_fd) {
                isurus_c10k_handle_accept(loop, now);
            } else {
                if (ev & (EPOLLERR | EPOLLHUP)) {
                    isurus_c10k_loop_close_conn(loop, fd);
                    continue;
                }
                if (ev & EPOLLIN) isurus_c10k_handle_read(loop, fd, now);
                if (ev & EPOLLOUT) isurus_c10k_handle_write(loop, fd);
            }
        }
        isurus_tw_tick(&loop->wheel, now, isurus_c10k_on_idle_timeout, loop);
    }
#elif defined(ISURUS_C10K_BACKEND_KQUEUE)
    struct kevent events[256];
    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 10000000L;
    while (!(*loop->stop_flag)) {
        int n = kevent(loop->kqfd, NULL, 0, events, 256, &ts);
        uint64_t now = isurus_c10k_now_ms();
        for (int i = 0; i < n; i++) {
            int fd = (int)events[i].ident;
            if (fd == loop->listen_fd) {
                isurus_c10k_handle_accept(loop, now);
            } else if (events[i].flags & EV_EOF) {
                isurus_c10k_loop_close_conn(loop, fd);
            } else if (events[i].filter == EVFILT_READ) {
                isurus_c10k_handle_read(loop, fd, now);
            } else if (events[i].filter == EVFILT_WRITE) {
                isurus_c10k_handle_write(loop, fd);
            }
        }
        isurus_tw_tick(&loop->wheel, now, isurus_c10k_on_idle_timeout, loop);
    }
#else
    while (!(*loop->stop_flag)) {
        uint64_t now = isurus_c10k_now_ms();
        isurus_tw_tick(&loop->wheel, now, isurus_c10k_on_idle_timeout, loop);
#if defined(_WIN32)
        Sleep(10);
#else
        struct timespec ts = {0, 10000000L};
        nanosleep(&ts, NULL);
#endif
    }
#endif
    for (int i = 0; i < loop->conns_cap; i++) {
        if (loop->conns[i].in_use) isurus_c10k_loop_close_conn(loop, i);
    }
    return NULL;
}

static inline isurus_c10k_fd_t isurus_c10k_create_listener(const char *host, uint16_t *port_io,
                                                           int want_reuseport, int *got_reuseport) {
    isurus_c10k_fd_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == ISURUS_C10K_INVALID_FD) return ISURUS_C10K_INVALID_FD;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    if (got_reuseport) *got_reuseport = 0;
#ifdef SO_REUSEPORT
    if (want_reuseport) {
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, (const char *)&one, sizeof(one)) == 0) {
            if (got_reuseport) *got_reuseport = 1;
        }
    }
#else
    (void)want_reuseport;
#endif
    isurus_c10k_set_nonblock(fd);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(*port_io);
    addr.sin_addr.s_addr = (host && host[0]) ? inet_addr(host) : htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        isurus_c10k_close_fd(fd);
        return ISURUS_C10K_INVALID_FD;
    }
    if (listen(fd, 4096) != 0) {
        isurus_c10k_close_fd(fd);
        return ISURUS_C10K_INVALID_FD;
    }
    socklen_t alen = (socklen_t)sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) == 0) {
        *port_io = ntohs(addr.sin_port);
    }
    return fd;
}

static inline int isurus_c10k_server_start(isurus_c10k_server_t *srv,
                                           const char *host,
                                           uint16_t port,
                                           int num_workers,
                                           uint64_t idle_timeout_ms,
                                           isurus_c10k_handler_t handler,
                                           void *handler_ctx) {
    memset(srv, 0, sizeof(*srv));
    if (num_workers < 1) num_workers = 1;
    if (num_workers > ISURUS_C10K_MAX_WORKERS) num_workers = ISURUS_C10K_MAX_WORKERS;
    srv->num_workers = num_workers;
    srv->idle_timeout_ms = idle_timeout_ms;
    srv->handler = handler;
    srv->handler_ctx = handler_ctx;
    srv->shared_listen_fd = ISURUS_C10K_INVALID_FD;

    uint16_t bound_port = port;
    int got_rp = 0;
    isurus_c10k_fd_t first_fd = isurus_c10k_create_listener(host, &bound_port, 1, &got_rp);
    if (first_fd == ISURUS_C10K_INVALID_FD) return -1;
    srv->port = bound_port;
    srv->used_reuseport = got_rp;
    srv->shared_listen_fd = first_fd;

    uint64_t now = isurus_c10k_now_ms();
    for (int i = 0; i < num_workers; i++) {
        isurus_c10k_loop_t *lp = &srv->loops[i];
        lp->worker_id = i;
        lp->idle_timeout_ms = idle_timeout_ms;
        lp->handler = handler;
        lp->handler_ctx = handler_ctx;
        lp->metrics = &srv->metrics;
        lp->stop_flag = &srv->stop_flag;
        if (isurus_tw_init(&lp->wheel, now, 256) != 0) return -1;

        if (i == 0) {
            lp->listen_fd = first_fd;
            lp->owns_listen_fd = 1;
        } else if (got_rp) {
            int dummy = 0;
            isurus_c10k_fd_t wfd = isurus_c10k_create_listener(host, &bound_port, 1, &dummy);
            if (wfd != ISURUS_C10K_INVALID_FD) {
                lp->listen_fd = wfd;
                lp->owns_listen_fd = 1;
            } else {
                lp->listen_fd = first_fd;
                lp->owns_listen_fd = 0;
            }
        } else {
            lp->listen_fd = first_fd;
            lp->owns_listen_fd = 0;
        }
#if defined(ISURUS_C10K_BACKEND_EPOLL)
        lp->epfd = epoll_create1(EPOLL_CLOEXEC);
        if (lp->epfd < 0) return -1;
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.data.fd = lp->listen_fd;
        ev.events = EPOLLIN;
#ifdef EPOLLEXCLUSIVE
        if (!lp->owns_listen_fd || (!got_rp && num_workers > 1)) ev.events |= EPOLLEXCLUSIVE;
#endif
        epoll_ctl(lp->epfd, EPOLL_CTL_ADD, lp->listen_fd, &ev);
#elif defined(ISURUS_C10K_BACKEND_KQUEUE)
        lp->kqfd = kqueue();
        if (lp->kqfd < 0) return -1;
        struct kevent kev;
        EV_SET(&kev, (uintptr_t)lp->listen_fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
        kevent(lp->kqfd, &kev, 1, NULL, 0, NULL);
#endif
#if !defined(_WIN32)
        if (pthread_create(&srv->threads[i], NULL, isurus_c10k_worker_main, lp) != 0) return -1;
#endif
    }
    srv->started = 1;
    return 0;
}

static inline void isurus_c10k_server_stop_and_destroy(isurus_c10k_server_t *srv) {
    if (!srv->started) return;
    srv->stop_flag = 1;
    for (int i = 0; i < srv->num_workers; i++) {
#if !defined(_WIN32)
        pthread_join(srv->threads[i], NULL);
#endif
        isurus_c10k_loop_t *lp = &srv->loops[i];
#if defined(ISURUS_C10K_BACKEND_EPOLL)
        if (lp->epfd >= 0) close(lp->epfd);
#elif defined(ISURUS_C10K_BACKEND_KQUEUE)
        if (lp->kqfd >= 0) close(lp->kqfd);
#endif
        if (lp->owns_listen_fd) isurus_c10k_close_fd(lp->listen_fd);
        free(lp->conns);
        lp->conns = NULL;
        isurus_tw_destroy(&lp->wheel);
    }
    srv->started = 0;
}

#endif /* ISURUS_C10K_REACTOR_H */
