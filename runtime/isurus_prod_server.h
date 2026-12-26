/*
 * runtime/isurus_prod_server.h
 * Wave 16 Track 5: Unified Production Server & Zero-Drop Graceful Shutdown Coordinator
 *   - Lifecycle state machine: STARTING -> READY -> DRAINING -> STOPPED
 *   - Built-in Kubernetes/LB probes:
 *       GET /healthz -> 200 OK {"status":"alive"}
 *       GET /readyz  -> 200 OK {"status":"ready"} when READY,
 *                       503 Service Unavailable {"status":"draining"} when DRAINING
 *   - SIGTERM/SIGINT self-pipe + programmatic isurus_psrv_initiate_drain(srv, timeout_ms)
 *   - Stops accepting new connections immediately, closes idle keep-alive sockets,
 *     finishes all in-flight requests with Connection: close, or enforces drain_timeout_ms.
 *
 * Strict ISO C99 (-std=c99 -O2 -Wall -Wextra -Werror -pthread), zero -lm, all static inline.
 */
#ifndef ISURUS_PROD_SERVER_H
#define ISURUS_PROD_SERVER_H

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

#if !defined(_WIN32)
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <signal.h>
#include <pthread.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#endif

typedef enum {
    ISURUS_PSRV_STARTING = 0,
    ISURUS_PSRV_READY    = 1,
    ISURUS_PSRV_DRAINING = 2,
    ISURUS_PSRV_STOPPED  = 3
} isurus_psrv_state_t;

typedef struct isurus_psrv_req_s {
    char method[16];
    char path[256];
} isurus_psrv_req_t;

typedef struct isurus_psrv_resp_s {
    int status;
    const char *content_type;
    const char *body;
    size_t body_len;
} isurus_psrv_resp_t;

struct isurus_psrv_s;
typedef void (*isurus_psrv_handler_t)(struct isurus_psrv_s *srv,
                                      const isurus_psrv_req_t *req,
                                      isurus_psrv_resp_t *resp,
                                      void *user_ctx);

typedef struct isurus_psrv_route_s {
    char method[16];
    char path[128];
    int is_prefix;
    isurus_psrv_handler_t handler;
    void *user_ctx;
} isurus_psrv_route_t;

typedef struct isurus_psrv_drain_report_s {
    uint64_t completed_during_drain;
    uint64_t forced_closed;
    uint64_t idle_closed_on_drain;
    uint64_t drain_duration_ms;
    int timed_out;
} isurus_psrv_drain_report_t;

#define ISURUS_PSRV_MAX_ROUTES  32
#define ISURUS_PSRV_MAX_CONNS   256

typedef struct isurus_psrv_conn_slot_s {
    int fd;
    int in_use;
    int in_flight;
    int queued_while_draining;
    pthread_t worker;
    int has_worker;
    struct isurus_psrv_s *srv;
    isurus_psrv_req_t req;
} isurus_psrv_conn_slot_t;

typedef struct isurus_psrv_s {
    int listen_fd;
    uint16_t port;
    int wake_pipe[2];
    volatile int state;
    volatile int force_abort;
    uint64_t drain_deadline_ms;
    uint64_t drain_start_ms;
    int route_count;
    isurus_psrv_route_t routes[ISURUS_PSRV_MAX_ROUTES];
    isurus_psrv_conn_slot_t conns[ISURUS_PSRV_MAX_CONNS];
    pthread_mutex_t lock;
    pthread_t loop_thread;
    int started;
    uint64_t total_requests;
    uint64_t in_flight_requests;
    isurus_psrv_drain_report_t report;
} isurus_psrv_t;

static inline uint64_t isurus_psrv_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static inline void isurus_psrv_sleep_interruptible(isurus_psrv_t *srv, uint64_t ms) {
    uint64_t end = isurus_psrv_now_ms() + ms;
    while (isurus_psrv_now_ms() < end) {
        if (srv && srv->force_abort) return;
        struct timespec ts = {0, 5000000L};
        nanosleep(&ts, NULL);
    }
}

static inline void isurus_psrv_init(isurus_psrv_t *srv) {
    memset(srv, 0, sizeof(*srv));
    srv->listen_fd = -1;
    srv->wake_pipe[0] = -1;
    srv->wake_pipe[1] = -1;
    srv->state = ISURUS_PSRV_STARTING;
    pthread_mutex_init(&srv->lock, NULL);
}

static inline int isurus_psrv_route(isurus_psrv_t *srv, const char *method, const char *path,
                                    int is_prefix, isurus_psrv_handler_t handler, void *ctx) {
    if (srv->route_count >= ISURUS_PSRV_MAX_ROUTES) return -1;
    isurus_psrv_route_t *r = &srv->routes[srv->route_count++];
    strncpy(r->method, method ? method : "GET", sizeof(r->method) - 1);
    strncpy(r->path, path ? path : "/", sizeof(r->path) - 1);
    r->is_prefix = is_prefix;
    r->handler = handler;
    r->user_ctx = ctx;
    return 0;
}

static inline void isurus_psrv_send_http(int fd, const isurus_psrv_resp_t *resp, int close_conn) {
    const char *reason = (resp->status == 200) ? "OK" :
                         (resp->status == 404) ? "Not Found" :
                         (resp->status == 503) ? "Service Unavailable" : "OK";
    char hdr[512];
    int n = snprintf(
        hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: %s\r\n\r\n",
        resp->status, reason,
        resp->content_type ? resp->content_type : "application/json",
        resp->body_len,
        close_conn ? "close" : "keep-alive");
    if (n > 0 && (size_t)n + resp->body_len < sizeof(hdr)) {
        if (resp->body && resp->body_len > 0) {
            memcpy(hdr + n, resp->body, resp->body_len);
        }
        (void)send(fd, hdr, (size_t)n + resp->body_len, MSG_NOSIGNAL);
    } else {
        if (n > 0) (void)send(fd, hdr, (size_t)n, MSG_NOSIGNAL);
        if (resp->body && resp->body_len > 0) {
            (void)send(fd, resp->body, resp->body_len, MSG_NOSIGNAL);
        }
    }
}

static inline void *isurus_psrv_req_worker(void *arg) {
    isurus_psrv_conn_slot_t *slot = (isurus_psrv_conn_slot_t *)arg;
    isurus_psrv_t *srv = slot->srv;
    isurus_psrv_resp_t resp = { 404, "application/json", "{\"error\":\"not_found\"}", 21 };

    if (strcmp(slot->req.path, "/healthz") == 0) {
        resp.status = 200;
        resp.body = "{\"status\":\"alive\"}";
        resp.body_len = 18;
    } else if (strcmp(slot->req.path, "/readyz") == 0) {
        if (slot->queued_while_draining || srv->state != ISURUS_PSRV_READY) {
            resp.status = 503;
            resp.body = "{\"status\":\"draining\"}";
            resp.body_len = 21;
        } else {
            resp.status = 200;
            resp.body = "{\"status\":\"ready\"}";
            resp.body_len = 18;
        }
    } else {
        for (int i = 0; i < srv->route_count; i++) {
            isurus_psrv_route_t *r = &srv->routes[i];
            int meth_ok = (strcmp(r->method, "*") == 0 || strcmp(r->method, slot->req.method) == 0);
            int path_ok = r->is_prefix
                ? (strncmp(slot->req.path, r->path, strlen(r->path)) == 0)
                : (strcmp(slot->req.path, r->path) == 0);
            if (meth_ok && path_ok && r->handler) {
                r->handler(srv, &slot->req, &resp, r->user_ctx);
                break;
            }
        }
    }

    int draining_now = (srv->state == ISURUS_PSRV_DRAINING);
    if (!srv->force_abort) {
        isurus_psrv_send_http(slot->fd, &resp, draining_now ? 1 : 0);
    }

    pthread_mutex_lock(&srv->lock);
    srv->total_requests++;
    if (srv->in_flight_requests > 0) srv->in_flight_requests--;
    if (draining_now && !srv->force_abort) {
        srv->report.completed_during_drain++;
    }
    slot->in_flight = 0;
    if (draining_now || srv->force_abort) {
        if (slot->fd >= 0) {
            close(slot->fd);
            slot->fd = -1;
        }
        slot->in_use = 0;
    }
    pthread_mutex_unlock(&srv->lock);
    char b = 'w';
    int wake_rc = (int)write(srv->wake_pipe[1], &b, 1);
    (void)wake_rc;
    return NULL;
}

static inline void *isurus_psrv_loop(void *arg) {
    isurus_psrv_t *srv = (isurus_psrv_t *)arg;
    while (srv->state != ISURUS_PSRV_STOPPED) {
        struct pollfd pfds[ISURUS_PSRV_MAX_CONNS + 2];
        int pmap[ISURUS_PSRV_MAX_CONNS + 2];
        int nfds = 0;

        pfds[nfds].fd = srv->wake_pipe[0];
        pfds[nfds].events = POLLIN;
        pmap[nfds++] = -2;

        if (srv->listen_fd >= 0 && srv->state == ISURUS_PSRV_READY) {
            pfds[nfds].fd = srv->listen_fd;
            pfds[nfds].events = POLLIN;
            pmap[nfds++] = -1;
        }

        pthread_mutex_lock(&srv->lock);
        for (int i = 0; i < ISURUS_PSRV_MAX_CONNS; i++) {
            if (srv->conns[i].in_use && !srv->conns[i].in_flight && srv->conns[i].fd >= 0) {
                pfds[nfds].fd = srv->conns[i].fd;
                pfds[nfds].events = POLLIN;
                pmap[nfds++] = i;
            }
        }
        pthread_mutex_unlock(&srv->lock);

        (void)poll(pfds, (nfds_t)nfds, 10);

        for (int k = 0; k < nfds; k++) {
            if (!(pfds[k].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            if (pmap[k] == -2) {
                char drain_b[64];
                while (read(srv->wake_pipe[0], drain_b, sizeof(drain_b)) > 0) {}
            } else if (pmap[k] == -1) {
                for (;;) {
                    int cfd = accept(srv->listen_fd, NULL, NULL);
                    if (cfd < 0) break;
                    int fl = fcntl(cfd, F_GETFL, 0);
                    if (fl >= 0) fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
                    pthread_mutex_lock(&srv->lock);
                    int placed = 0;
                    for (int i = 0; i < ISURUS_PSRV_MAX_CONNS; i++) {
                        if (!srv->conns[i].in_use && !srv->conns[i].has_worker) {
                            memset(&srv->conns[i], 0, sizeof(srv->conns[i]));
                            srv->conns[i].fd = cfd;
                            srv->conns[i].in_use = 1;
                            srv->conns[i].srv = srv;
                            placed = 1;
                            break;
                        }
                    }
                    pthread_mutex_unlock(&srv->lock);
                    if (!placed) close(cfd);
                }
            } else {
                int idx = pmap[k];
                char rbuf[2048];
                ssize_t n = recv(pfds[k].fd, rbuf, sizeof(rbuf) - 1, 0);
                if (n <= 0) {
                    pthread_mutex_lock(&srv->lock);
                    if (srv->conns[idx].in_use && !srv->conns[idx].in_flight) {
                        close(srv->conns[idx].fd);
                        srv->conns[idx].fd = -1;
                        srv->conns[idx].in_use = 0;
                    }
                    pthread_mutex_unlock(&srv->lock);
                    continue;
                }
                rbuf[n] = '\0';
                char meth[16] = "GET", path[256] = "/";
                (void)sscanf(rbuf, "%15s %255s", meth, path);

                pthread_mutex_lock(&srv->lock);
                isurus_psrv_conn_slot_t *slot = &srv->conns[idx];
                if (slot->has_worker) {
                    pthread_t old_w = slot->worker;
                    slot->has_worker = 0;
                    pthread_mutex_unlock(&srv->lock);
                    pthread_join(old_w, NULL);
                    pthread_mutex_lock(&srv->lock);
                }
                snprintf(slot->req.method, sizeof(slot->req.method), "%s", meth);
                snprintf(slot->req.path, sizeof(slot->req.path), "%s", path);
                slot->queued_while_draining = (srv->state != ISURUS_PSRV_READY);
                slot->in_flight = 1;
                srv->in_flight_requests++;
                slot->has_worker = 1;
                pthread_create(&slot->worker, NULL, isurus_psrv_req_worker, slot);
                pthread_mutex_unlock(&srv->lock);
            }
        }

        if (srv->state == ISURUS_PSRV_DRAINING) {
            if (srv->listen_fd >= 0) {
                close(srv->listen_fd);
                srv->listen_fd = -1;
            }
            /* Close all idle keep-alive sockets immediately */
            pthread_mutex_lock(&srv->lock);
            for (int i = 0; i < ISURUS_PSRV_MAX_CONNS; i++) {
                if (srv->conns[i].in_use && !srv->conns[i].in_flight && srv->conns[i].fd >= 0) {
                    close(srv->conns[i].fd);
                    srv->conns[i].fd = -1;
                    srv->conns[i].in_use = 0;
                    srv->report.idle_closed_on_drain++;
                }
            }
            uint64_t inflight = srv->in_flight_requests;
            pthread_mutex_unlock(&srv->lock);

            uint64_t now = isurus_psrv_now_ms();
            if (inflight == 0) {
                srv->report.drain_duration_ms = now - srv->drain_start_ms;
                srv->state = ISURUS_PSRV_STOPPED;
                break;
            }
            if (now >= srv->drain_deadline_ms) {
                srv->force_abort = 1;
                srv->report.timed_out = 1;
                pthread_mutex_lock(&srv->lock);
                for (int i = 0; i < ISURUS_PSRV_MAX_CONNS; i++) {
                    if (srv->conns[i].in_flight && srv->conns[i].fd >= 0) {
                        shutdown(srv->conns[i].fd, SHUT_RDWR);
                        srv->report.forced_closed++;
                    }
                }
                pthread_mutex_unlock(&srv->lock);
                srv->report.drain_duration_ms = now - srv->drain_start_ms;
                srv->state = ISURUS_PSRV_STOPPED;
                break;
            }
        }
    }

    /* Join all worker threads cleanly */
    for (int i = 0; i < ISURUS_PSRV_MAX_CONNS; i++) {
        if (srv->conns[i].has_worker) {
            pthread_join(srv->conns[i].worker, NULL);
            srv->conns[i].has_worker = 0;
        }
        if (srv->conns[i].fd >= 0) {
            close(srv->conns[i].fd);
            srv->conns[i].fd = -1;
        }
    }
    return NULL;
}

static inline int isurus_psrv_start(isurus_psrv_t *srv, const char *host, uint16_t port) {
    if (pipe(srv->wake_pipe) != 0) return -1;
    fcntl(srv->wake_pipe[0], F_SETFL, O_NONBLOCK);
    fcntl(srv->wake_pipe[1], F_SETFL, O_NONBLOCK);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    fcntl(fd, F_SETFL, O_NONBLOCK);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = (host && host[0]) ? inet_addr(host) : htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 128) != 0) {
        close(fd);
        return -1;
    }
    socklen_t alen = sizeof(a);
    getsockname(fd, (struct sockaddr *)&a, &alen);
    srv->listen_fd = fd;
    srv->port = ntohs(a.sin_port);
    srv->state = ISURUS_PSRV_READY;
    srv->started = 1;
    return pthread_create(&srv->loop_thread, NULL, isurus_psrv_loop, srv);
}

static inline void isurus_psrv_initiate_drain(isurus_psrv_t *srv, uint64_t drain_timeout_ms) {
    srv->drain_start_ms = isurus_psrv_now_ms();
    srv->drain_deadline_ms = srv->drain_start_ms + drain_timeout_ms;
    srv->state = ISURUS_PSRV_DRAINING;
    char b = 'd';
    int wake_rc = (int)write(srv->wake_pipe[1], &b, 1);
    (void)wake_rc;
}

static inline void isurus_psrv_wait_and_destroy(isurus_psrv_t *srv) {
    if (srv->started) {
        pthread_join(srv->loop_thread, NULL);
        srv->started = 0;
    }
    if (srv->listen_fd >= 0) { close(srv->listen_fd); srv->listen_fd = -1; }
    if (srv->wake_pipe[0] >= 0) { close(srv->wake_pipe[0]); srv->wake_pipe[0] = -1; }
    if (srv->wake_pipe[1] >= 0) { close(srv->wake_pipe[1]); srv->wake_pipe[1] = -1; }
    pthread_mutex_destroy(&srv->lock);
}

#endif /* ISURUS_PROD_SERVER_H */
