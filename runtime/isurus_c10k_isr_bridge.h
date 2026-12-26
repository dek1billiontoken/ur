/*
 * runtime/isurus_c10k_isr_bridge.h
 * Wave 16 Track 6: Compact lazily-embedded ISO C99 C10K reactor bridge for .isr built-ins.
 * Strict ISO C99 (-std=c99 -O2 -Wall -Wextra -Werror -pthread), zero -lm, all static inline.
 */
#ifndef ISURUS_C10K_ISR_BRIDGE_H
#define ISURUS_C10K_ISR_BRIDGE_H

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
#define ISURUS_C10K_ISR_BACKEND "wsapoll"
#else
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#if defined(__linux__)
#include <sys/epoll.h>
#define ISURUS_C10K_ISR_BACKEND "epoll"
#elif defined(__APPLE__) || defined(__FreeBSD__)
#include <sys/event.h>
#define ISURUS_C10K_ISR_BACKEND "kqueue"
#else
#include <poll.h>
#define ISURUS_C10K_ISR_BACKEND "poll"
#endif
#endif

#define ISURUS_C10K_ISR_MAX_SERVERS 64
#define ISURUS_C10K_ISR_MAX_ROUTES  64
#define ISURUS_C10K_ISR_MAX_WORKERS 16

typedef struct isurus_c10k_isr_route_s {
    char path[128];
    int status;
    char content_type[64];
    char *body;
    size_t body_len;
} isurus_c10k_isr_route_t;

typedef struct isurus_c10k_isr_srv_s {
    int in_use;
    int started;
    int workers;
    int64_t idle_timeout_ms;
    int listen_fd;
    uint16_t port;
    volatile int draining;
    volatile int stop_flag;
    volatile int64_t active_conns;
    volatile int64_t total_reqs;
    int route_count;
    isurus_c10k_isr_route_t routes[ISURUS_C10K_ISR_MAX_ROUTES];
#if !defined(_WIN32)
    pthread_mutex_t lock;
    pthread_t threads[ISURUS_C10K_ISR_MAX_WORKERS];
#endif
} isurus_c10k_isr_srv_t;

static isurus_c10k_isr_srv_t *g_isurus_c10k_srvs[ISURUS_C10K_ISR_MAX_SERVERS];

static inline const char *isurus_c10k_isr_backend(void) {
    return ISURUS_C10K_ISR_BACKEND;
}

static inline int64_t isurus_c10k_isr_new(int64_t workers, int64_t idle_timeout_ms) {
    if (workers < 1) workers = 1;
    if (workers > ISURUS_C10K_ISR_MAX_WORKERS) workers = ISURUS_C10K_ISR_MAX_WORKERS;
    for (int i = 1; i < ISURUS_C10K_ISR_MAX_SERVERS; i++) {
        if (!g_isurus_c10k_srvs[i]) {
            isurus_c10k_isr_srv_t *s = (isurus_c10k_isr_srv_t *)calloc(1, sizeof(*s));
            if (!s) return -1;
            s->in_use = 1;
            s->workers = (int)workers;
            s->idle_timeout_ms = idle_timeout_ms > 0 ? idle_timeout_ms : 5000;
            s->listen_fd = -1;
#if !defined(_WIN32)
            pthread_mutex_init(&s->lock, NULL);
#endif
            g_isurus_c10k_srvs[i] = s;
            return (int64_t)i;
        }
    }
    return -1;
}

static inline isurus_c10k_isr_srv_t *isurus_c10k_isr_get(int64_t h) {
    if (h <= 0 || h >= ISURUS_C10K_ISR_MAX_SERVERS) return NULL;
    return g_isurus_c10k_srvs[h];
}

static inline bool isurus_c10k_isr_route(int64_t h, const char *path, int64_t status,
                                         const char *ctype, const char *body) {
    isurus_c10k_isr_srv_t *s = isurus_c10k_isr_get(h);
    if (!s || !path) return false;
#if !defined(_WIN32)
    pthread_mutex_lock(&s->lock);
#endif
    if (s->route_count >= ISURUS_C10K_ISR_MAX_ROUTES) {
#if !defined(_WIN32)
        pthread_mutex_unlock(&s->lock);
#endif
        return false;
    }
    isurus_c10k_isr_route_t *r = &s->routes[s->route_count++];
    snprintf(r->path, sizeof(r->path), "%s", path);
    r->status = (int)status;
    snprintf(r->content_type, sizeof(r->content_type), "%s", ctype ? ctype : "text/plain");
    size_t blen = body ? strlen(body) : 0;
    r->body = (char *)malloc(blen + 1);
    if (r->body) {
        if (blen > 0) memcpy(r->body, body, blen);
        r->body[blen] = '\0';
        r->body_len = blen;
    }
#if !defined(_WIN32)
    pthread_mutex_unlock(&s->lock);
#endif
    return true;
}

#if !defined(_WIN32)
/* Sends all of p, giving up on an error or when a send stalls past the socket
 * timeout or `deadline` (monotonic seconds) passes. */
static inline int isurus_c10k_isr_send_all(int cfd, const char *p, size_t len, time_t deadline) {
    struct timespec now;
    while (len > 0) {
        ssize_t n = send(cfd, p, len, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n;
        len -= (size_t)n;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (len > 0 && now.tv_sec > deadline) return -1;
    }
    return 0;
}

static inline void isurus_c10k_isr_serve_client(isurus_c10k_isr_srv_t *s, int cfd) {
    char buf[4096];
    struct timeval tv;
    struct timespec start;
    /* An accepted socket is blocking: without a timeout, one idle client per
     * worker would stop the server. */
    tv.tv_sec = (time_t)(s->idle_timeout_ms / 1000);
    tv.tv_usec = (suseconds_t)((s->idle_timeout_ms % 1000) * 1000);
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    ssize_t n = recv(cfd, buf, sizeof(buf) - 1, 0);
    if (n <= 0) return;
    buf[n] = '\0';
    char meth[16] = "GET", path[256] = "/";
    (void)sscanf(buf, "%15s %255s", meth, path);

    int status = 404;
    const char *ctype = "text/plain";
    const char *body = "not found";
    size_t blen = 9;

    pthread_mutex_lock(&s->lock);
    for (int i = 0; i < s->route_count; i++) {
        if (strcmp(s->routes[i].path, path) == 0) {
            status = s->routes[i].status;
            ctype = s->routes[i].content_type;
            body = s->routes[i].body ? s->routes[i].body : "";
            blen = s->routes[i].body_len;
            break;
        }
    }
    pthread_mutex_unlock(&s->lock);

    const char *reason = (status == 200) ? "OK" : (status == 503) ? "Service Unavailable" : "Not Found";
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n",
        status, reason, ctype, blen);
    clock_gettime(CLOCK_MONOTONIC, &start);
    time_t deadline = start.tv_sec + (time_t)(s->idle_timeout_ms / 1000) + 1;
    if (hlen <= 0 || isurus_c10k_isr_send_all(cfd, hdr, (size_t)hlen, deadline) != 0) return;
    if (isurus_c10k_isr_send_all(cfd, body, blen, deadline) != 0) return;
    __sync_add_and_fetch(&s->total_reqs, 1);
}

static inline void *isurus_c10k_isr_worker(void *arg) {
    isurus_c10k_isr_srv_t *s = (isurus_c10k_isr_srv_t *)arg;
#if defined(__linux__)
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return NULL;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.data.fd = s->listen_fd;
    ev.events = EPOLLIN;
#ifdef EPOLLEXCLUSIVE
    ev.events |= EPOLLEXCLUSIVE;
#endif
    epoll_ctl(ep, EPOLL_CTL_ADD, s->listen_fd, &ev);
    struct epoll_event evs[32];
    while (!s->stop_flag && !s->draining) {
        int n = epoll_wait(ep, evs, 32, 20);
        for (int i = 0; i < n; i++) {
            if (evs[i].data.fd == s->listen_fd) {
                for (;;) {
                    int cfd = accept(s->listen_fd, NULL, NULL);
                    if (cfd < 0) break;
                    __sync_add_and_fetch(&s->active_conns, 1);
                    isurus_c10k_isr_serve_client(s, cfd);
                    close(cfd);
                    __sync_add_and_fetch(&s->active_conns, -1);
                }
            }
        }
    }
    close(ep);
#else
    while (!s->stop_flag && !s->draining) {
        struct timespec ts = {0, 20000000L};
        nanosleep(&ts, NULL);
    }
#endif
    return NULL;
}
#endif

static inline int64_t isurus_c10k_isr_start(int64_t h, const char *host, int64_t port) {
    isurus_c10k_isr_srv_t *s = isurus_c10k_isr_get(h);
    if (!s || s->started) return -1;
#if !defined(_WIN32)
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = (host && host[0]) ? inet_addr(host) : htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 512) != 0) {
        close(fd);
        return -1;
    }
    socklen_t alen = sizeof(a);
    getsockname(fd, (struct sockaddr *)&a, &alen);
    s->listen_fd = fd;
    s->port = ntohs(a.sin_port);
    s->started = 1;
    for (int i = 0; i < s->workers; i++) {
        pthread_create(&s->threads[i], NULL, isurus_c10k_isr_worker, s);
    }
    return (int64_t)s->port;
#else
    (void)host; (void)port;
    return -1;
#endif
}

static inline int64_t isurus_c10k_isr_active_conns(int64_t h) {
    isurus_c10k_isr_srv_t *s = isurus_c10k_isr_get(h);
    return s ? __sync_fetch_and_add(&s->active_conns, 0) : 0;
}

static inline int64_t isurus_c10k_isr_total_reqs(int64_t h) {
    isurus_c10k_isr_srv_t *s = isurus_c10k_isr_get(h);
    return s ? __sync_fetch_and_add(&s->total_reqs, 0) : 0;
}

static inline bool isurus_c10k_isr_is_draining(int64_t h) {
    isurus_c10k_isr_srv_t *s = isurus_c10k_isr_get(h);
    return s ? (s->draining != 0) : false;
}

static inline int64_t isurus_c10k_isr_drain(int64_t h, int64_t timeout_ms) {
    isurus_c10k_isr_srv_t *s = isurus_c10k_isr_get(h);
    if (!s) return 0;
    s->draining = 1;
#if !defined(_WIN32)
    int64_t waited = 0;
    while (waited < timeout_ms && __sync_fetch_and_add(&s->active_conns, 0) > 0) {
        struct timespec ts = {0, 5000000L};
        nanosleep(&ts, NULL);
        waited += 5;
    }
#else
    (void)timeout_ms;
#endif
    return __sync_fetch_and_add(&s->total_reqs, 0);
}

static inline void isurus_c10k_isr_close(int64_t h) {
    isurus_c10k_isr_srv_t *s = isurus_c10k_isr_get(h);
    if (!s) return;
    s->draining = 1;
    s->stop_flag = 1;
#if !defined(_WIN32)
    if (s->started) {
        for (int i = 0; i < s->workers; i++) {
            pthread_join(s->threads[i], NULL);
        }
        s->started = 0;
    }
    if (s->listen_fd >= 0) {
        close(s->listen_fd);
        s->listen_fd = -1;
    }
    for (int i = 0; i < s->route_count; i++) {
        free(s->routes[i].body);
    }
    pthread_mutex_destroy(&s->lock);
#endif
    free(s);
    g_isurus_c10k_srvs[h] = NULL;
}

#endif /* ISURUS_C10K_ISR_BRIDGE_H */
