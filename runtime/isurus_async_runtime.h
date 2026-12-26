#ifndef ISURUS_ASYNC_RUNTIME_H
#define ISURUS_ASYNC_RUNTIME_H

/*
 * Multi-Core Work-Stealing Async Runtime & Non-Blocking I/O — Strict ISO C99
 *
 * Part of benthica/isurus Wave 13 Track 1.
 * Features:
 *   - Multi-worker threadpool with per-worker ring deque & work-stealing
 *     (LIFO pop-bottom for owner locality, FIFO steal-top for load balance)
 *   - Structured hierarchical cancellation (isurus_cancel_token_t) with
 *     parent->child propagation and monotonic deadline expiration
 *   - Bounded MPMC channel (isurus_async_chan_t) with backpressure, timeouts,
 *     non-blocking try_send/try_recv, and graceful close semantics
 *   - Non-blocking I/O poller (Linux epoll / BSD kqueue / POSIX poll / Win32 WSAPoll)
 *   - Async TCP helpers (listen, connect, accept, read, write, read_exact, write_all)
 *     with per-operation timeouts and cancellation
 *   - Task handles (isurus_task_handle_t) with spawn, await, join_all, select_first
 *   - Clean shutdown (drain or cancel pending tasks, join all workers, zero leaks)
 *   - Header-only, all static inline, zero external dependencies, NO -lm
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <limits.h>
#include <stdbool.h>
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
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
typedef SOCKET isurus_async_sock_t;
#define ISURUS_ASYNC_INVALID_SOCK INVALID_SOCKET
#define ISURUS_ASYNC_BACKEND_WSAPOLL 1
#define ISURUS_ASYNC_BACKEND_NAME "WSAPoll"
typedef CRITICAL_SECTION isurus_async_mutex_t;
typedef CONDITION_VARIABLE isurus_async_cond_t;
typedef HANDLE isurus_async_thread_t;
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int isurus_async_sock_t;
#define ISURUS_ASYNC_INVALID_SOCK (-1)
typedef pthread_mutex_t isurus_async_mutex_t;
typedef pthread_cond_t isurus_async_cond_t;
typedef pthread_t isurus_async_thread_t;
#if defined(__linux__)
#include <sys/epoll.h>
#define ISURUS_ASYNC_BACKEND_EPOLL 1
#define ISURUS_ASYNC_BACKEND_NAME "epoll"
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
#include <sys/event.h>
#include <sys/time.h>
#define ISURUS_ASYNC_BACKEND_KQUEUE 1
#define ISURUS_ASYNC_BACKEND_NAME "kqueue"
#else
#define ISURUS_ASYNC_BACKEND_POLL 1
#define ISURUS_ASYNC_BACKEND_NAME "poll"
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Status Codes, Event Flags & Constants
 * ============================================================================ */

typedef enum {
    ISURUS_ASYNC_ERR       = -1,
    ISURUS_ASYNC_OK        =  0,
    ISURUS_ASYNC_TIMEOUT   =  1,
    ISURUS_ASYNC_CANCELLED =  2,
    ISURUS_ASYNC_CLOSED    =  3,
    ISURUS_ASYNC_FULL      =  4,
    ISURUS_ASYNC_EMPTY     =  5,
    ISURUS_ASYNC_SHUTDOWN  =  6,
    ISURUS_ASYNC_EOF       =  7,
    ISURUS_ASYNC_AWAITED = 8
} isurus_async_status_t;

typedef enum {
    ISURUS_TASK_PENDING   = 0,
    ISURUS_TASK_RUNNING   = 1,
    ISURUS_TASK_DONE      = 2,
    ISURUS_TASK_CANCELLED = 3
} isurus_task_status_t;

#define ISURUS_ASYNC_EV_READ  0x01
#define ISURUS_ASYNC_EV_WRITE 0x02
#define ISURUS_ASYNC_EV_ERR   0x04
#define ISURUS_ASYNC_EV_HUP   0x08

#define ISURUS_ASYNC_DEFAULT_DEQUE_CAP  256U
#define ISURUS_ASYNC_MAX_WORKERS        128U
#define ISURUS_ASYNC_CANCEL_SLICE_MS    5
#define ISURUS_ASYNC_REASON_MAX         128U

/* ============================================================================
 * Monotonic Clock & Sleep Helpers
 * ============================================================================ */

static inline int64_t isurus_async_now_ns(void) {
#ifdef _WIN32
    static LARGE_INTEGER freq = {0};
    LARGE_INTEGER counter;
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    QueryPerformanceCounter(&counter);
    if (freq.QuadPart <= 0) return 0;
    return (int64_t)((counter.QuadPart * 1000000000LL) / freq.QuadPart);
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    }
    return 0;
#endif
}

static inline int64_t isurus_async_now_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
    }
    return 0;
#endif
}

static inline int64_t isurus_async_deadline_from_timeout(int64_t timeout_ms) {
    int64_t now;
    if (timeout_ms < 0) return 0;
    if (timeout_ms == 0) return -1; /* immediate non-blocking sentinel */
    now = isurus_async_now_ms();
    return (timeout_ms > INT64_MAX - now) ? INT64_MAX : (now + timeout_ms);
}

static inline int64_t isurus_async_min_deadline(int64_t a, int64_t b) {
    if (a <= 0) return (b > 0) ? b : 0;
    if (b <= 0) return a;
    return (a < b) ? a : b;
}

static inline void isurus_async_sleep_ms(uint32_t ms) {
#ifdef _WIN32
    Sleep(ms);
#else
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    (void)nanosleep(&req, NULL);
#endif
}

/* ============================================================================
 * Cross-OS Mutex & Condition Variable Helpers
 * ============================================================================ */

static inline int isurus_async_mutex_init(isurus_async_mutex_t* m) {
#ifdef _WIN32
    InitializeCriticalSection(m);
    return 0;
#else
    return pthread_mutex_init(m, NULL) == 0 ? 0 : -1;
#endif
}

static inline void isurus_async_mutex_destroy(isurus_async_mutex_t* m) {
#ifdef _WIN32
    DeleteCriticalSection(m);
#else
    (void)pthread_mutex_destroy(m);
#endif
}

static inline void isurus_async_mutex_lock(isurus_async_mutex_t* m) {
#ifdef _WIN32
    EnterCriticalSection(m);
#else
    (void)pthread_mutex_lock(m);
#endif
}

static inline void isurus_async_mutex_unlock(isurus_async_mutex_t* m) {
#ifdef _WIN32
    LeaveCriticalSection(m);
#else
    (void)pthread_mutex_unlock(m);
#endif
}

static inline int isurus_async_cond_init(isurus_async_cond_t* c) {
#ifdef _WIN32
    InitializeConditionVariable(c);
    return 0;
#elif defined(CLOCK_MONOTONIC) && !defined(__APPLE__)
    pthread_condattr_t attr;
    int rc;
    if (pthread_condattr_init(&attr) != 0) return -1;
    (void)pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    rc = pthread_cond_init(c, &attr);
    (void)pthread_condattr_destroy(&attr);
    return rc == 0 ? 0 : -1;
#else
    return pthread_cond_init(c, NULL) == 0 ? 0 : -1;
#endif
}

static inline void isurus_async_cond_destroy(isurus_async_cond_t* c) {
#ifdef _WIN32
    (void)c;
#else
    (void)pthread_cond_destroy(c);
#endif
}

static inline void isurus_async_cond_signal(isurus_async_cond_t* c) {
#ifdef _WIN32
    WakeConditionVariable(c);
#else
    (void)pthread_cond_signal(c);
#endif
}

static inline void isurus_async_cond_broadcast(isurus_async_cond_t* c) {
#ifdef _WIN32
    WakeAllConditionVariable(c);
#else
    (void)pthread_cond_broadcast(c);
#endif
}

static inline void isurus_async_cond_wait(isurus_async_cond_t* c, isurus_async_mutex_t* m) {
#ifdef _WIN32
    SleepConditionVariableCS(c, m, INFINITE);
#else
    (void)pthread_cond_wait(c, m);
#endif
}

/* Returns 0 on signal/spurious wake, 1 on timeout, -1 on error. */
static inline int isurus_async_cond_timedwait_ms(
    isurus_async_cond_t* c,
    isurus_async_mutex_t* m,
    int64_t wait_ms
) {
    if (wait_ms <= 0) return 1;
#ifdef _WIN32
    {
        DWORD ms = (wait_ms > (int64_t)INFINITE - 1) ? (DWORD)(INFINITE - 1) : (DWORD)wait_ms;
        if (SleepConditionVariableCS(c, m, ms)) return 0;
        return (GetLastError() == ERROR_TIMEOUT) ? 1 : -1;
    }
#else
    {
        struct timespec ts;
        int rc;
#if defined(CLOCK_MONOTONIC) && !defined(__APPLE__)
        if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
#else
        if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return -1;
#endif
        ts.tv_sec += (time_t)(wait_ms / 1000LL);
        ts.tv_nsec += (long)((wait_ms % 1000LL) * 1000000LL);
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        rc = pthread_cond_timedwait(c, m, &ts);
        if (rc == 0) return 0;
        if (rc == ETIMEDOUT) return 1;
        return -1;
    }
#endif
}

/* ============================================================================
 * Structured Hierarchical Cancellation Token
 * ============================================================================ */

typedef struct isurus_cancel_token {
    isurus_async_mutex_t         mu;
    int                          cancelled;
    int64_t                      deadline_ms; /* 0 = unbounded */
    char                         reason[ISURUS_ASYNC_REASON_MAX];
    struct isurus_cancel_token*  parent;
    struct isurus_cancel_token** children;
    size_t                       child_count;
    size_t                       child_cap;
    int                          initialized;
} isurus_cancel_token_t;

static inline int isurus_cancel_init(
    isurus_cancel_token_t* tok,
    isurus_cancel_token_t* parent,
    int64_t deadline_ms
) {
    if (!tok) return ISURUS_ASYNC_ERR;
    memset(tok, 0, sizeof(*tok));
    if (isurus_async_mutex_init(&tok->mu) != 0) return ISURUS_ASYNC_ERR;
    tok->deadline_ms = (deadline_ms > 0) ? deadline_ms : 0;
    tok->parent = parent;
    tok->initialized = 1;

    if (parent && parent->initialized) {
        int parent_cancelled = 0;
        char parent_reason[ISURUS_ASYNC_REASON_MAX];
        int64_t parent_deadline = 0;
        parent_reason[0] = '\0';

        isurus_async_mutex_lock(&parent->mu);
        parent_cancelled = parent->cancelled;
        parent_deadline = parent->deadline_ms;
        if (parent_cancelled) {
            memcpy(parent_reason, parent->reason, ISURUS_ASYNC_REASON_MAX);
        }
        if (parent->child_count == parent->child_cap) {
            size_t new_cap = (parent->child_cap == 0) ? 4U : (parent->child_cap * 2U);
            isurus_cancel_token_t** nb = (isurus_cancel_token_t**)realloc(
                parent->children, new_cap * sizeof(isurus_cancel_token_t*));
            if (nb) {
                parent->children = nb;
                parent->child_cap = new_cap;
            }
        }
        if (parent->child_count < parent->child_cap) {
            parent->children[parent->child_count++] = tok;
        }
        isurus_async_mutex_unlock(&parent->mu);

        isurus_async_mutex_lock(&tok->mu);
        tok->deadline_ms = isurus_async_min_deadline(parent_deadline, tok->deadline_ms);
        if (parent_cancelled) {
            tok->cancelled = 1;
            memcpy(tok->reason, parent_reason, ISURUS_ASYNC_REASON_MAX);
        }
        isurus_async_mutex_unlock(&tok->mu);
    }
    return ISURUS_ASYNC_OK;
}

static inline int isurus_cancel_init_with_timeout(
    isurus_cancel_token_t* tok,
    isurus_cancel_token_t* parent,
    int64_t timeout_ms
) {
    int64_t dl = (timeout_ms > 0) ? isurus_async_deadline_from_timeout(timeout_ms) : 0;
    return isurus_cancel_init(tok, parent, dl);
}

static inline void isurus_cancel_destroy(isurus_cancel_token_t* tok) {
    if (!tok || !tok->initialized) return;

    /* Detach from parent first (never hold parent->mu and tok->mu together). */
    if (tok->parent && tok->parent->initialized) {
        isurus_cancel_token_t* p = tok->parent;
        size_t i;
        isurus_async_mutex_lock(&p->mu);
        for (i = 0; i < p->child_count; i++) {
            if (p->children[i] == tok) {
                p->children[i] = p->children[p->child_count - 1U];
                p->child_count--;
                break;
            }
        }
        isurus_async_mutex_unlock(&p->mu);
    }

    isurus_async_mutex_lock(&tok->mu);
    if (tok->children) {
        free(tok->children);
        tok->children = NULL;
    }
    tok->child_count = 0;
    tok->child_cap = 0;
    tok->initialized = 0;
    isurus_async_mutex_unlock(&tok->mu);
    isurus_async_mutex_destroy(&tok->mu);
}

static inline void isurus_cancel_trigger(isurus_cancel_token_t* tok, const char* reason) {
    isurus_cancel_token_t** snapshot = NULL;
    size_t n = 0;
    size_t i;
    char reason_buf[ISURUS_ASYNC_REASON_MAX];

    if (!tok || !tok->initialized) return;
    memset(reason_buf, 0, sizeof(reason_buf));
    if (reason && reason[0] != '\0') {
        size_t rlen = strlen(reason);
        if (rlen >= ISURUS_ASYNC_REASON_MAX) rlen = ISURUS_ASYNC_REASON_MAX - 1U;
        memcpy(reason_buf, reason, rlen);
    } else {
        memcpy(reason_buf, "cancelled", 9U);
    }

    isurus_async_mutex_lock(&tok->mu);
    if (!tok->cancelled) {
        tok->cancelled = 1;
        memcpy(tok->reason, reason_buf, ISURUS_ASYNC_REASON_MAX);
    } else {
        memcpy(reason_buf, tok->reason, ISURUS_ASYNC_REASON_MAX);
    }
    if (tok->child_count > 0) {
        n = tok->child_count;
        snapshot = (isurus_cancel_token_t**)malloc(n * sizeof(isurus_cancel_token_t*));
        if (snapshot) {
            memcpy(snapshot, tok->children, n * sizeof(isurus_cancel_token_t*));
        } else {
            n = 0;
        }
    }
    isurus_async_mutex_unlock(&tok->mu);

    if (snapshot) {
        for (i = 0; i < n; i++) {
            isurus_cancel_trigger(snapshot[i], reason_buf);
        }
        free(snapshot);
    }
}

static inline int isurus_cancel_is_cancelled(isurus_cancel_token_t* tok) {
    int64_t now;
    isurus_cancel_token_t* cur;
    if (!tok) return 0;

    now = isurus_async_now_ms();
    cur = tok;
    while (cur && cur->initialized) {
        int c = 0;
        int64_t dl = 0;
        isurus_cancel_token_t* parent = NULL;

        isurus_async_mutex_lock(&cur->mu);
        c = cur->cancelled;
        dl = cur->deadline_ms;
        parent = cur->parent;
        isurus_async_mutex_unlock(&cur->mu);

        if (c) return 1;
        if (dl > 0 && now >= dl) return 1;
        cur = parent;
    }
    return 0;
}

static inline void isurus_cancel_get_reason(isurus_cancel_token_t* tok, char* out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    out[0] = '\0';
    if (!tok || !tok->initialized) return;
    isurus_async_mutex_lock(&tok->mu);
    if (tok->reason[0] != '\0') {
        size_t len = strlen(tok->reason);
        if (len >= out_cap) len = out_cap - 1U;
        memcpy(out, tok->reason, len);
        out[len] = '\0';
    } else if (tok->deadline_ms > 0 && isurus_async_now_ms() >= tok->deadline_ms) {
        const char* msg = "deadline_exceeded";
        size_t len = strlen(msg);
        if (len >= out_cap) len = out_cap - 1U;
        memcpy(out, msg, len);
        out[len] = '\0';
    }
    isurus_async_mutex_unlock(&tok->mu);
}

/* ============================================================================
 * Bounded MPMC Channel
 * ============================================================================ */

typedef struct {
    uint8_t*             buf;
    size_t               elem_size;
    size_t               cap;
    size_t               head;
    size_t               tail;
    size_t               count;
    int                  closed;
    isurus_async_mutex_t mu;
    isurus_async_cond_t  not_empty;
    isurus_async_cond_t  not_full;
} isurus_async_chan_t;

static inline int isurus_async_chan_init(isurus_async_chan_t* ch, size_t cap, size_t elem_size) {
    if (!ch || cap == 0) return ISURUS_ASYNC_ERR;
    if (elem_size == 0) elem_size = sizeof(void*);
    if (cap > SIZE_MAX / elem_size) return ISURUS_ASYNC_ERR;
    memset(ch, 0, sizeof(*ch));
    ch->buf = (uint8_t*)malloc(cap * elem_size);
    if (!ch->buf) return ISURUS_ASYNC_ERR;
    if (isurus_async_mutex_init(&ch->mu) != 0) {
        free(ch->buf);
        ch->buf = NULL;
        return ISURUS_ASYNC_ERR;
    }
    if (isurus_async_cond_init(&ch->not_empty) != 0) {
        isurus_async_mutex_destroy(&ch->mu);
        free(ch->buf);
        ch->buf = NULL;
        return ISURUS_ASYNC_ERR;
    }
    if (isurus_async_cond_init(&ch->not_full) != 0) {
        isurus_async_cond_destroy(&ch->not_empty);
        isurus_async_mutex_destroy(&ch->mu);
        free(ch->buf);
        ch->buf = NULL;
        return ISURUS_ASYNC_ERR;
    }
    ch->elem_size = elem_size;
    ch->cap = cap;
    return ISURUS_ASYNC_OK;
}

static inline void isurus_async_chan_destroy(isurus_async_chan_t* ch) {
    if (!ch) return;
    if (ch->buf) {
        free(ch->buf);
        ch->buf = NULL;
    }
    isurus_async_cond_destroy(&ch->not_full);
    isurus_async_cond_destroy(&ch->not_empty);
    isurus_async_mutex_destroy(&ch->mu);
    ch->cap = 0;
    ch->count = 0;
}

static inline void isurus_async_chan_close(isurus_async_chan_t* ch) {
    if (!ch) return;
    isurus_async_mutex_lock(&ch->mu);
    ch->closed = 1;
    isurus_async_cond_broadcast(&ch->not_empty);
    isurus_async_cond_broadcast(&ch->not_full);
    isurus_async_mutex_unlock(&ch->mu);
}

static inline int isurus_async_chan_is_closed(isurus_async_chan_t* ch) {
    int c;
    if (!ch) return 1;
    isurus_async_mutex_lock(&ch->mu);
    c = ch->closed;
    isurus_async_mutex_unlock(&ch->mu);
    return c;
}

static inline size_t isurus_async_chan_len(isurus_async_chan_t* ch) {
    size_t n;
    if (!ch) return 0;
    isurus_async_mutex_lock(&ch->mu);
    n = ch->count;
    isurus_async_mutex_unlock(&ch->mu);
    return n;
}

static inline int isurus_async_chan_try_send(isurus_async_chan_t* ch, const void* item) {
    if (!ch || !item || !ch->buf) return ISURUS_ASYNC_ERR;
    isurus_async_mutex_lock(&ch->mu);
    if (ch->closed) {
        isurus_async_mutex_unlock(&ch->mu);
        return ISURUS_ASYNC_CLOSED;
    }
    if (ch->count == ch->cap) {
        isurus_async_mutex_unlock(&ch->mu);
        return ISURUS_ASYNC_FULL;
    }
    memcpy(ch->buf + (ch->tail * ch->elem_size), item, ch->elem_size);
    ch->tail = (ch->tail + 1U) % ch->cap;
    ch->count++;
    isurus_async_cond_signal(&ch->not_empty);
    isurus_async_mutex_unlock(&ch->mu);
    return ISURUS_ASYNC_OK;
}

static inline int isurus_async_chan_try_recv(isurus_async_chan_t* ch, void* out_item) {
    if (!ch || !out_item || !ch->buf) return ISURUS_ASYNC_ERR;
    isurus_async_mutex_lock(&ch->mu);
    if (ch->count == 0) {
        int closed = ch->closed;
        isurus_async_mutex_unlock(&ch->mu);
        return closed ? ISURUS_ASYNC_CLOSED : ISURUS_ASYNC_EMPTY;
    }
    memcpy(out_item, ch->buf + (ch->head * ch->elem_size), ch->elem_size);
    ch->head = (ch->head + 1U) % ch->cap;
    ch->count--;
    isurus_async_cond_signal(&ch->not_full);
    isurus_async_mutex_unlock(&ch->mu);
    return ISURUS_ASYNC_OK;
}

/* timeout_ms < 0: block indefinitely; == 0: non-blocking; > 0: wait up to timeout_ms */
static inline int isurus_async_chan_send(
    isurus_async_chan_t* ch,
    const void* item,
    int64_t timeout_ms,
    isurus_cancel_token_t* cancel
) {
    int64_t deadline;
    if (!ch || !item || !ch->buf) return ISURUS_ASYNC_ERR;
    if (timeout_ms == 0) return isurus_async_chan_try_send(ch, item);
    deadline = (timeout_ms > 0) ? isurus_async_deadline_from_timeout(timeout_ms) : 0;

    isurus_async_mutex_lock(&ch->mu);
    while (ch->count == ch->cap && !ch->closed) {
        int64_t wait_ms = ISURUS_ASYNC_CANCEL_SLICE_MS;
        if (isurus_cancel_is_cancelled(cancel)) {
            isurus_async_mutex_unlock(&ch->mu);
            return ISURUS_ASYNC_CANCELLED;
        }
        if (deadline > 0) {
            int64_t rem = deadline - isurus_async_now_ms();
            if (rem <= 0) {
                isurus_async_mutex_unlock(&ch->mu);
                return ISURUS_ASYNC_TIMEOUT;
            }
            if (rem < wait_ms) wait_ms = rem;
        } else if (!cancel) {
            isurus_async_cond_wait(&ch->not_full, &ch->mu);
            continue;
        }
        (void)isurus_async_cond_timedwait_ms(&ch->not_full, &ch->mu, wait_ms);
    }
    if (ch->closed) {
        isurus_async_mutex_unlock(&ch->mu);
        return ISURUS_ASYNC_CLOSED;
    }
    memcpy(ch->buf + (ch->tail * ch->elem_size), item, ch->elem_size);
    ch->tail = (ch->tail + 1U) % ch->cap;
    ch->count++;
    isurus_async_cond_signal(&ch->not_empty);
    isurus_async_mutex_unlock(&ch->mu);
    return ISURUS_ASYNC_OK;
}

static inline int isurus_async_chan_recv(
    isurus_async_chan_t* ch,
    void* out_item,
    int64_t timeout_ms,
    isurus_cancel_token_t* cancel
) {
    int64_t deadline;
    if (!ch || !out_item || !ch->buf) return ISURUS_ASYNC_ERR;
    if (timeout_ms == 0) return isurus_async_chan_try_recv(ch, out_item);
    deadline = (timeout_ms > 0) ? isurus_async_deadline_from_timeout(timeout_ms) : 0;

    isurus_async_mutex_lock(&ch->mu);
    while (ch->count == 0 && !ch->closed) {
        int64_t wait_ms = ISURUS_ASYNC_CANCEL_SLICE_MS;
        if (isurus_cancel_is_cancelled(cancel)) {
            isurus_async_mutex_unlock(&ch->mu);
            return ISURUS_ASYNC_CANCELLED;
        }
        if (deadline > 0) {
            int64_t rem = deadline - isurus_async_now_ms();
            if (rem <= 0) {
                isurus_async_mutex_unlock(&ch->mu);
                return ISURUS_ASYNC_TIMEOUT;
            }
            if (rem < wait_ms) wait_ms = rem;
        } else if (!cancel) {
            isurus_async_cond_wait(&ch->not_empty, &ch->mu);
            continue;
        }
        (void)isurus_async_cond_timedwait_ms(&ch->not_empty, &ch->mu, wait_ms);
    }
    if (ch->count == 0) {
        isurus_async_mutex_unlock(&ch->mu);
        return ISURUS_ASYNC_CLOSED;
    }
    memcpy(out_item, ch->buf + (ch->head * ch->elem_size), ch->elem_size);
    ch->head = (ch->head + 1U) % ch->cap;
    ch->count--;
    isurus_async_cond_signal(&ch->not_full);
    isurus_async_mutex_unlock(&ch->mu);
    return ISURUS_ASYNC_OK;
}

/* ============================================================================
 * Task State, Handle & Work-Stealing Runtime
 * ============================================================================ */

typedef void* (*isurus_async_fn)(void* arg, isurus_cancel_token_t* cancel);

/*
 * A task state is never freed. When its task has finished and its result has
 * been taken (or given up), the state goes on a free list and `gen` goes up.
 * A handle is {state, gen}, so an old copy of a handle can always be read
 * safely and is seen to be used up. The memory held is bounded by the largest
 * number of tasks that were alive at one time.
 */
#ifndef ISURUS_TASK_HANDLE_DEFINED
#define ISURUS_TASK_HANDLE_DEFINED
struct isurus_task_state;
typedef struct {
    struct isurus_task_state* state;
    uint64_t                  gen;
} isurus_task_handle_t;
#endif

struct isurus_async_runtime;

#define ISURUS_TASK_OPEN     0 /* nobody has awaited it */
#define ISURUS_TASK_AWAITING 1 /* one await is in progress */
#define ISURUS_TASK_CONSUMED 2 /* awaited or given up */

typedef struct isurus_task_state {
    isurus_async_fn              fn;
    void*                        arg;
    isurus_cancel_token_t*       cancel_tok;
    isurus_async_mutex_t         mu;
    isurus_async_cond_t          done_cv;
    int                          status;
    void*                        result;
    int                          ref_count;
    uint64_t                     gen;
    int                          claim;
    int                          released;      /* released during an await */
    void                       (*drop)(void*);  /* frees a result nobody takes */
    struct isurus_async_runtime* rt;
    size_t                       home;          /* worker whose deque holds it */
    struct isurus_task_state*    next_free;
} isurus_task_state_t;

static isurus_task_state_t* isurus_task_free_list = NULL;
#ifdef _WIN32
static SRWLOCK isurus_task_pool_mu = SRWLOCK_INIT;
#define ISURUS_TASK_POOL_LOCK() AcquireSRWLockExclusive(&isurus_task_pool_mu)
#define ISURUS_TASK_POOL_UNLOCK() ReleaseSRWLockExclusive(&isurus_task_pool_mu)
#else
static pthread_mutex_t isurus_task_pool_mu = PTHREAD_MUTEX_INITIALIZER;
#define ISURUS_TASK_POOL_LOCK() (void)pthread_mutex_lock(&isurus_task_pool_mu)
#define ISURUS_TASK_POOL_UNLOCK() (void)pthread_mutex_unlock(&isurus_task_pool_mu)
#endif

/* Stops the process. Safe from any thread, including a pool worker. */
static inline void isurus_task_fail(const char* what) {
    fprintf(stderr, "ISURUS CONCURRENCY FAILURE: %s\n", what);
    fflush(stdout);
    fflush(stderr);
    _Exit(104);
}

/* Takes a state from the free list, or makes one. NULL if out of memory. */
static inline isurus_task_state_t* isurus_task_state_new(
    isurus_async_fn fn,
    void* arg,
    isurus_cancel_token_t* cancel,
    int ref_count
) {
    isurus_task_state_t* st;
    ISURUS_TASK_POOL_LOCK();
    st = isurus_task_free_list;
    if (st) isurus_task_free_list = st->next_free;
    ISURUS_TASK_POOL_UNLOCK();
    if (!st) {
        st = (isurus_task_state_t*)calloc(1, sizeof(isurus_task_state_t));
        if (!st) return NULL;
        if (isurus_async_mutex_init(&st->mu) != 0) {
            free(st);
            return NULL;
        }
        if (isurus_async_cond_init(&st->done_cv) != 0) {
            isurus_async_mutex_destroy(&st->mu);
            free(st);
            return NULL;
        }
    }
    isurus_async_mutex_lock(&st->mu);
    st->fn = fn;
    st->arg = arg;
    st->cancel_tok = cancel;
    st->status = ISURUS_TASK_PENDING;
    st->result = NULL;
    st->ref_count = ref_count;
    st->claim = ISURUS_TASK_OPEN;
    st->released = 0;
    st->drop = NULL;
    st->rt = NULL;
    st->home = 0;
    st->next_free = NULL;
    isurus_async_mutex_unlock(&st->mu);
    return st;
}

/* Drops one reference. The caller holds st->mu. */
static inline void isurus_task_state_unref_locked(isurus_task_state_t* st) {
    if (--st->ref_count > 0) return;
    st->gen++;
    st->fn = NULL;
    st->arg = NULL;
    st->result = NULL;
    st->cancel_tok = NULL;
    ISURUS_TASK_POOL_LOCK();
    st->next_free = isurus_task_free_list;
    isurus_task_free_list = st;
    ISURUS_TASK_POOL_UNLOCK();
}

static inline void isurus_task_state_release(isurus_task_state_t* st) {
    if (!st) return;
    isurus_async_mutex_lock(&st->mu);
    isurus_task_state_unref_locked(st);
    isurus_async_mutex_unlock(&st->mu);
}

/* Gives up the handle's claim on the task. The caller holds st->mu. */
static inline void isurus_task_state_consume_locked(isurus_task_state_t* st) {
    st->claim = ISURUS_TASK_CONSUMED;
    if (st->result && st->drop) {
        st->drop(st->result);
        st->result = NULL;
    }
    isurus_task_state_unref_locked(st);
}

/* Gives up a task nobody will await. `drop` frees its result, when it has one. */
static inline void isurus_task_handle_abandon(isurus_task_handle_t* h, void (*drop)(void*)) {
    isurus_task_state_t* st;
    if (!h || !h->state) return;
    st = h->state;
    isurus_async_mutex_lock(&st->mu);
    if (st->gen == h->gen) {
        if (drop) st->drop = drop;
        if (st->claim == ISURUS_TASK_OPEN) {
            isurus_task_state_consume_locked(st);
        } else if (st->claim == ISURUS_TASK_AWAITING) {
            st->released = 1;
        }
    }
    isurus_async_mutex_unlock(&st->mu);
    h->state = NULL;
}

static inline void isurus_task_handle_release(isurus_task_handle_t* h) {
    isurus_task_handle_abandon(h, NULL);
}

/* Per-worker ring deque (owner LIFO pop_bottom, thief FIFO steal_top). */
typedef struct {
    isurus_task_state_t** items;
    size_t                cap;
    size_t                mask;
    size_t                head; /* steal end (FIFO) */
    size_t                tail; /* owner push/pop end (LIFO) */
    size_t                count;
    isurus_async_mutex_t  mu;
} isurus_async_deque_t;

static inline size_t isurus_async_next_pow2(size_t n) {
    size_t p = 16U;
    while (p < n) {
        if (p > SIZE_MAX / 2U) return p;
        p *= 2U;
    }
    return p;
}

static inline int isurus_async_deque_init(isurus_async_deque_t* dq, size_t min_cap) {
    size_t cap = isurus_async_next_pow2(min_cap == 0 ? ISURUS_ASYNC_DEFAULT_DEQUE_CAP : min_cap);
    memset(dq, 0, sizeof(*dq));
    dq->items = (isurus_task_state_t**)calloc(cap, sizeof(isurus_task_state_t*));
    if (!dq->items) return ISURUS_ASYNC_ERR;
    if (isurus_async_mutex_init(&dq->mu) != 0) {
        free(dq->items);
        dq->items = NULL;
        return ISURUS_ASYNC_ERR;
    }
    dq->cap = cap;
    dq->mask = cap - 1U;
    return ISURUS_ASYNC_OK;
}

static inline void isurus_async_deque_destroy(isurus_async_deque_t* dq) {
    if (!dq) return;
    if (dq->items) {
        free(dq->items);
        dq->items = NULL;
    }
    isurus_async_mutex_destroy(&dq->mu);
    dq->cap = 0;
    dq->count = 0;
}

static inline int isurus_async_deque_push(isurus_async_deque_t* dq, isurus_task_state_t* t) {
    isurus_async_mutex_lock(&dq->mu);
    if (dq->count == dq->cap) {
        size_t new_cap = dq->cap * 2U;
        isurus_task_state_t** nb;
        size_t i;
        if (new_cap <= dq->cap) {
            isurus_async_mutex_unlock(&dq->mu);
            return ISURUS_ASYNC_ERR;
        }
        nb = (isurus_task_state_t**)calloc(new_cap, sizeof(isurus_task_state_t*));
        if (!nb) {
            isurus_async_mutex_unlock(&dq->mu);
            return ISURUS_ASYNC_ERR;
        }
        for (i = 0; i < dq->count; i++) {
            nb[i] = dq->items[(dq->head + i) & dq->mask];
        }
        free(dq->items);
        dq->items = nb;
        dq->cap = new_cap;
        dq->mask = new_cap - 1U;
        dq->head = 0;
        dq->tail = dq->count;
    }
    dq->items[dq->tail & dq->mask] = t;
    dq->tail = (dq->tail + 1U) & dq->mask;
    dq->count++;
    isurus_async_mutex_unlock(&dq->mu);
    return ISURUS_ASYNC_OK;
}

/* LIFO pop from bottom (owner fast path for cache locality). */
static inline isurus_task_state_t* isurus_async_deque_pop_bottom(isurus_async_deque_t* dq) {
    isurus_task_state_t* t = NULL;
    isurus_async_mutex_lock(&dq->mu);
    if (dq->count > 0) {
        dq->tail = (dq->tail + dq->cap - 1U) & dq->mask;
        t = dq->items[dq->tail];
        dq->items[dq->tail] = NULL;
        dq->count--;
    }
    isurus_async_mutex_unlock(&dq->mu);
    return t;
}

/* FIFO steal from top (thief path for load balance). */
static inline isurus_task_state_t* isurus_async_deque_steal_top(isurus_async_deque_t* dq) {
    isurus_task_state_t* t = NULL;
    isurus_async_mutex_lock(&dq->mu);
    if (dq->count > 0) {
        t = dq->items[dq->head];
        dq->items[dq->head] = NULL;
        dq->head = (dq->head + 1U) & dq->mask;
        dq->count--;
    }
    isurus_async_mutex_unlock(&dq->mu);
    return t;
}

/* Removes `t` from the deque if it is still there. Returns 1 if it was. */
static inline int isurus_async_deque_take(isurus_async_deque_t* dq, const isurus_task_state_t* t) {
    size_t n, i;
    int found = 0;
    isurus_async_mutex_lock(&dq->mu);
    /* Newest first: a task is usually awaited soon after it was spawned. */
    for (n = dq->count; n > 0; n--) {
        if (dq->items[(dq->head + n - 1U) & dq->mask] != t) continue;
        for (i = n; i < dq->count; i++) {
            dq->items[(dq->head + i - 1U) & dq->mask] = dq->items[(dq->head + i) & dq->mask];
        }
        dq->tail = (dq->tail + dq->cap - 1U) & dq->mask;
        dq->items[dq->tail] = NULL;
        dq->count--;
        found = 1;
        break;
    }
    isurus_async_mutex_unlock(&dq->mu);
    return found;
}

typedef struct {
    struct isurus_async_runtime* rt;
    size_t                       id;
    isurus_async_deque_t         deque;
    isurus_async_thread_t        thread;
    uint64_t                     executed;
    uint64_t                     steals;
} isurus_async_worker_t;

typedef struct isurus_async_runtime {
    isurus_async_worker_t* workers;
    size_t                 num_workers;
    isurus_async_mutex_t   wake_mu;
    isurus_async_cond_t    wake_cv;
    int                    shutting_down;
    int                    cancel_pending;
    int                    started;
    size_t                 pending_tasks;
    size_t                 submit_rr;
    uint64_t               total_submitted;
    uint64_t               total_completed;
    uint64_t               total_steals;
    uint64_t               total_cancelled;
} isurus_async_runtime_t;

typedef struct {
    size_t   num_workers;
    uint64_t submitted;
    uint64_t completed;
    uint64_t cancelled;
    uint64_t steals;
    size_t   pending;
} isurus_async_stats_t;

/* Set on pool threads only. */
#ifdef _MSC_VER
static __declspec(thread) isurus_async_worker_t* isurus_async_this_worker = NULL;
#else
static __thread isurus_async_worker_t* isurus_async_this_worker = NULL;
#endif

static inline void isurus_async_execute_task(
    isurus_async_runtime_t* rt,
    isurus_async_worker_t* w,
    isurus_task_state_t* st,
    int force_cancel
) {
    int cancelled = force_cancel;
    if (!cancelled && st->cancel_tok && isurus_cancel_is_cancelled(st->cancel_tok)) {
        cancelled = 1;
    }

    if (cancelled) {
        isurus_async_mutex_lock(&st->mu);
        st->status = ISURUS_TASK_CANCELLED;
        st->result = NULL;
        isurus_async_cond_broadcast(&st->done_cv);
        isurus_async_mutex_unlock(&st->mu);

        isurus_async_mutex_lock(&rt->wake_mu);
        if (rt->pending_tasks > 0) rt->pending_tasks--;
        rt->total_cancelled++;
        isurus_async_mutex_unlock(&rt->wake_mu);
    } else {
        void* res;
        isurus_async_mutex_lock(&st->mu);
        st->status = ISURUS_TASK_RUNNING;
        isurus_async_mutex_unlock(&st->mu);

        res = st->fn(st->arg, st->cancel_tok);

        w->executed++;
        isurus_async_mutex_lock(&rt->wake_mu);
        if (rt->pending_tasks > 0) rt->pending_tasks--;
        rt->total_completed++;
        isurus_async_mutex_unlock(&rt->wake_mu);

        isurus_async_mutex_lock(&st->mu);
        if (st->cancel_tok && isurus_cancel_is_cancelled(st->cancel_tok)) {
            st->status = ISURUS_TASK_CANCELLED;
        } else {
            st->status = ISURUS_TASK_DONE;
        }
        st->result = res;
        if (st->claim == ISURUS_TASK_CONSUMED && res && st->drop) {
            st->drop(res);
            st->result = NULL;
        }
        isurus_async_cond_broadcast(&st->done_cv);
        isurus_async_mutex_unlock(&st->mu);
    }

    isurus_task_state_release(st);
}

static inline isurus_task_state_t* isurus_async_worker_next_task(
    isurus_async_runtime_t* rt,
    isurus_async_worker_t* w
) {
    isurus_task_state_t* st = isurus_async_deque_pop_bottom(&w->deque);
    size_t i;
    if (st) return st;

    for (i = 1U; i < rt->num_workers; i++) {
        size_t victim = (w->id + i) % rt->num_workers;
        st = isurus_async_deque_steal_top(&rt->workers[victim].deque);
        if (st) {
            w->steals++;
            isurus_async_mutex_lock(&rt->wake_mu);
            rt->total_steals++;
            isurus_async_mutex_unlock(&rt->wake_mu);
            return st;
        }
    }
    return NULL;
}

/*
 * A pool thread about to block on a task that has not started runs it itself.
 * Without this, tasks that await their own subtasks can occupy every worker
 * while the subtasks sit in the queues. Does nothing on other threads.
 */
static inline void isurus_async_help(const isurus_task_handle_t* h) {
    isurus_async_worker_t* w = isurus_async_this_worker;
    isurus_task_state_t* st = h->state;
    isurus_async_runtime_t* rt;
    size_t home;
    int cancel_now;

    if (!w || !st) return;
    isurus_async_mutex_lock(&st->mu);
    if (st->gen != h->gen || st->status != ISURUS_TASK_PENDING || st->rt != w->rt) {
        isurus_async_mutex_unlock(&st->mu);
        return;
    }
    rt = st->rt;
    home = st->home;
    st->ref_count++; /* keeps the state while it is unlocked */
    isurus_async_mutex_unlock(&st->mu);

    if (isurus_async_deque_take(&rt->workers[home].deque, st)) {
        isurus_async_mutex_lock(&rt->wake_mu);
        cancel_now = rt->cancel_pending;
        isurus_async_mutex_unlock(&rt->wake_mu);
        isurus_async_execute_task(rt, w, st, cancel_now);
    }
    isurus_task_state_release(st);
}

static inline void isurus_async_worker_loop(isurus_async_worker_t* w) {
    isurus_async_runtime_t* rt = w->rt;
    isurus_async_this_worker = w;
    for (;;) {
        isurus_task_state_t* st = isurus_async_worker_next_task(rt, w);
        int cancel_now = 0;

        if (st) {
            isurus_async_mutex_lock(&rt->wake_mu);
            cancel_now = rt->cancel_pending;
            isurus_async_mutex_unlock(&rt->wake_mu);
            isurus_async_execute_task(rt, w, st, cancel_now);
            continue;
        }

        isurus_async_mutex_lock(&rt->wake_mu);
        if (rt->shutting_down && (rt->pending_tasks == 0 || rt->cancel_pending)) {
            isurus_async_mutex_unlock(&rt->wake_mu);
            break;
        }
        if (rt->pending_tasks == 0 && !rt->shutting_down) {
            (void)isurus_async_cond_timedwait_ms(&rt->wake_cv, &rt->wake_mu, 5);
        }
        isurus_async_mutex_unlock(&rt->wake_mu);
    }
}

#ifdef _WIN32
static DWORD WINAPI isurus_async_worker_entry(LPVOID arg) {
    isurus_async_worker_loop((isurus_async_worker_t*)arg);
    return 0;
}
#else
static inline void* isurus_async_worker_entry(void* arg) {
    isurus_async_worker_loop((isurus_async_worker_t*)arg);
    return NULL;
}
#endif

static inline int isurus_async_runtime_init(
    isurus_async_runtime_t* rt,
    size_t num_workers,
    size_t deque_cap
) {
    size_t i;
    if (!rt) return ISURUS_ASYNC_ERR;
    if (num_workers == 0) num_workers = 4U;
    if (num_workers > ISURUS_ASYNC_MAX_WORKERS) num_workers = ISURUS_ASYNC_MAX_WORKERS;

    memset(rt, 0, sizeof(*rt));
    rt->workers = (isurus_async_worker_t*)calloc(num_workers, sizeof(isurus_async_worker_t));
    if (!rt->workers) return ISURUS_ASYNC_ERR;

    if (isurus_async_mutex_init(&rt->wake_mu) != 0) {
        free(rt->workers);
        rt->workers = NULL;
        return ISURUS_ASYNC_ERR;
    }
    if (isurus_async_cond_init(&rt->wake_cv) != 0) {
        isurus_async_mutex_destroy(&rt->wake_mu);
        free(rt->workers);
        rt->workers = NULL;
        return ISURUS_ASYNC_ERR;
    }

    rt->num_workers = num_workers;
    for (i = 0; i < num_workers; i++) {
        rt->workers[i].rt = rt;
        rt->workers[i].id = i;
        if (isurus_async_deque_init(&rt->workers[i].deque, deque_cap) != ISURUS_ASYNC_OK) {
            size_t j;
            for (j = 0; j < i; j++) {
                isurus_async_deque_destroy(&rt->workers[j].deque);
            }
            isurus_async_cond_destroy(&rt->wake_cv);
            isurus_async_mutex_destroy(&rt->wake_mu);
            free(rt->workers);
            rt->workers = NULL;
            rt->num_workers = 0;
            return ISURUS_ASYNC_ERR;
        }
    }

    rt->started = 1;
    for (i = 0; i < num_workers; i++) {
#ifdef _WIN32
        rt->workers[i].thread = CreateThread(NULL, 0, isurus_async_worker_entry, &rt->workers[i], 0, NULL);
        if (rt->workers[i].thread == NULL) {
            size_t j;
            isurus_async_mutex_lock(&rt->wake_mu);
            rt->shutting_down = 1;
            rt->cancel_pending = 1;
            isurus_async_cond_broadcast(&rt->wake_cv);
            isurus_async_mutex_unlock(&rt->wake_mu);
            for (j = 0; j < i; j++) {
                WaitForSingleObject(rt->workers[j].thread, INFINITE);
                CloseHandle(rt->workers[j].thread);
            }
            for (j = 0; j < num_workers; j++) {
                isurus_async_deque_destroy(&rt->workers[j].deque);
            }
            isurus_async_cond_destroy(&rt->wake_cv);
            isurus_async_mutex_destroy(&rt->wake_mu);
            free(rt->workers);
            rt->workers = NULL;
            rt->num_workers = 0;
            rt->started = 0;
            return ISURUS_ASYNC_ERR;
        }
#else
        if (pthread_create(&rt->workers[i].thread, NULL, isurus_async_worker_entry, &rt->workers[i]) != 0) {
            size_t j;
            isurus_async_mutex_lock(&rt->wake_mu);
            rt->shutting_down = 1;
            rt->cancel_pending = 1;
            isurus_async_cond_broadcast(&rt->wake_cv);
            isurus_async_mutex_unlock(&rt->wake_mu);
            for (j = 0; j < i; j++) {
                (void)pthread_join(rt->workers[j].thread, NULL);
            }
            for (j = 0; j < num_workers; j++) {
                isurus_async_deque_destroy(&rt->workers[j].deque);
            }
            isurus_async_cond_destroy(&rt->wake_cv);
            isurus_async_mutex_destroy(&rt->wake_mu);
            free(rt->workers);
            rt->workers = NULL;
            rt->num_workers = 0;
            rt->started = 0;
            return ISURUS_ASYNC_ERR;
        }
#endif
    }
    return ISURUS_ASYNC_OK;
}

static inline int isurus_async_spawn(
    isurus_async_runtime_t* rt,
    isurus_async_fn fn,
    void* arg,
    isurus_cancel_token_t* cancel,
    isurus_task_handle_t* out_handle
) {
    isurus_task_state_t* st;
    size_t target;

    if (!rt || !rt->started || !fn) return ISURUS_ASYNC_ERR;

    isurus_async_mutex_lock(&rt->wake_mu);
    if (rt->shutting_down) {
        isurus_async_mutex_unlock(&rt->wake_mu);
        return ISURUS_ASYNC_SHUTDOWN;
    }
    target = rt->submit_rr % rt->num_workers;
    rt->submit_rr++;
    rt->pending_tasks++;
    rt->total_submitted++;
    isurus_async_mutex_unlock(&rt->wake_mu);

    st = isurus_task_state_new(fn, arg, cancel, out_handle ? 2 : 1);
    if (!st) {
        isurus_async_mutex_lock(&rt->wake_mu);
        if (rt->pending_tasks > 0) rt->pending_tasks--;
        isurus_async_mutex_unlock(&rt->wake_mu);
        return ISURUS_ASYNC_ERR;
    }
    isurus_async_mutex_lock(&st->mu);
    st->rt = rt;
    st->home = target;
    isurus_async_mutex_unlock(&st->mu);
    if (out_handle) {
        out_handle->state = st;
        out_handle->gen = st->gen; /* cannot change while we hold the handle */
    }

    if (isurus_async_deque_push(&rt->workers[target].deque, st) != ISURUS_ASYNC_OK) {
        isurus_async_mutex_lock(&st->mu);
        st->ref_count = 1;
        isurus_task_state_unref_locked(st);
        isurus_async_mutex_unlock(&st->mu);
        if (out_handle) out_handle->state = NULL;
        isurus_async_mutex_lock(&rt->wake_mu);
        if (rt->pending_tasks > 0) rt->pending_tasks--;
        isurus_async_mutex_unlock(&rt->wake_mu);
        return ISURUS_ASYNC_ERR;
    }

    isurus_async_mutex_lock(&rt->wake_mu);
    isurus_async_cond_signal(&rt->wake_cv);
    isurus_async_mutex_unlock(&rt->wake_mu);
    return ISURUS_ASYNC_OK;
}

/*
 * Spawns, and never loses the task: if it cannot be queued (the pool is shut
 * down or did not start, or a queue cannot grow) it runs now on the caller.
 * The queues have no size limit, so there is never a need to wait for room.
 */
static inline isurus_task_handle_t isurus_async_spawn_or_run(
    isurus_async_runtime_t* rt,
    isurus_async_fn fn,
    void* arg
) {
    isurus_task_handle_t h;
    isurus_task_state_t* st;
    void* res;

    h.state = NULL;
    h.gen = 0;
    if (isurus_async_spawn(rt, fn, arg, NULL, &h) == ISURUS_ASYNC_OK) return h;

    st = isurus_task_state_new(fn, arg, NULL, 1);
    if (!st) isurus_task_fail("could not create a task");
    h.state = st;
    h.gen = st->gen;
    res = fn(arg, NULL);
    isurus_async_mutex_lock(&st->mu);
    st->result = res;
    st->status = ISURUS_TASK_DONE;
    isurus_async_mutex_unlock(&st->mu);
    return h;
}

/*
 * Only the first await of a task gets its result. A later or concurrent one,
 * through any copy of the handle, returns ISURUS_ASYNC_AWAITED. An await that
 * times out or is cancelled leaves the task awaitable, unless
 * `drop_on_timeout` is set: then a timeout gives the task up.
 */
static inline int isurus_async_await_or_abandon(
    isurus_task_handle_t* h,
    void** out_result,
    int64_t timeout_ms,
    isurus_cancel_token_t* cancel,
    void (*drop_on_timeout)(void*)
) {
    isurus_task_state_t* st;
    int64_t deadline;
    int rc = ISURUS_ASYNC_OK;

    if (!h || !h->state) return ISURUS_ASYNC_ERR;
    st = h->state;
    deadline = (timeout_ms > 0) ? isurus_async_deadline_from_timeout(timeout_ms) : 0;

    isurus_async_mutex_lock(&st->mu);
    if (st->gen != h->gen || st->claim != ISURUS_TASK_OPEN) {
        isurus_async_mutex_unlock(&st->mu);
        return ISURUS_ASYNC_AWAITED;
    }
    st->claim = ISURUS_TASK_AWAITING;
    if (timeout_ms < 0 && !cancel && st->status == ISURUS_TASK_PENDING) {
        isurus_async_mutex_unlock(&st->mu);
        isurus_async_help(h);
        isurus_async_mutex_lock(&st->mu);
    }
    while (st->status == ISURUS_TASK_PENDING || st->status == ISURUS_TASK_RUNNING) {
        int64_t wait_ms = ISURUS_ASYNC_CANCEL_SLICE_MS;
        if (timeout_ms == 0) {
            rc = ISURUS_ASYNC_TIMEOUT;
            break;
        }
        if (isurus_cancel_is_cancelled(cancel)) {
            rc = ISURUS_ASYNC_CANCELLED;
            break;
        }
        if (deadline > 0) {
            int64_t rem = deadline - isurus_async_now_ms();
            if (rem <= 0) {
                rc = ISURUS_ASYNC_TIMEOUT;
                break;
            }
            if (rem < wait_ms) wait_ms = rem;
        } else if (!cancel) {
            isurus_async_cond_wait(&st->done_cv, &st->mu);
            continue;
        }
        (void)isurus_async_cond_timedwait_ms(&st->done_cv, &st->mu, wait_ms);
    }
    if (rc != ISURUS_ASYNC_OK) {
        if (rc == ISURUS_ASYNC_TIMEOUT && drop_on_timeout) {
            st->drop = drop_on_timeout;
            isurus_task_state_consume_locked(st);
        } else if (st->released) {
            isurus_task_state_consume_locked(st);
        } else {
            st->claim = ISURUS_TASK_OPEN;
        }
    } else {
        if (st->status == ISURUS_TASK_CANCELLED) rc = ISURUS_ASYNC_CANCELLED;
        if (out_result) {
            *out_result = st->result; /* the caller owns it now */
            st->result = NULL;
        }
        isurus_task_state_consume_locked(st);
    }
    isurus_async_mutex_unlock(&st->mu);
    return rc;
}

static inline int isurus_async_await(
    isurus_task_handle_t* h,
    void** out_result,
    int64_t timeout_ms,
    isurus_cancel_token_t* cancel
) {
    return isurus_async_await_or_abandon(h, out_result, timeout_ms, cancel, NULL);
}

static inline int isurus_async_join_all(
    isurus_task_handle_t* handles,
    size_t count,
    void** out_results,
    int64_t timeout_ms,
    isurus_cancel_token_t* cancel
) {
    int64_t deadline = (timeout_ms > 0) ? isurus_async_deadline_from_timeout(timeout_ms) : 0;
    size_t i;
    int first_err = ISURUS_ASYNC_OK;

    if (!handles && count > 0) return ISURUS_ASYNC_ERR;
    for (i = 0; i < count; i++) {
        int64_t rem = -1;
        void* res = NULL;
        int rc;
        if (timeout_ms == 0) {
            rem = 0;
        } else if (deadline > 0) {
            rem = deadline - isurus_async_now_ms();
            if (rem < 0) rem = 0;
        }
        rc = isurus_async_await(&handles[i], &res, rem, cancel);
        if (out_results) out_results[i] = res;
        if (rc != ISURUS_ASYNC_OK && first_err == ISURUS_ASYNC_OK) {
            first_err = rc;
        }
    }
    return first_err;
}

/*
 * Poll 2+ task handles until the first one finishes (DONE or CANCELLED).
 * It does not take the result: `out_result` stays owned by the task until it
 * is awaited.
 */
static inline int isurus_async_select_first(
    isurus_task_handle_t* handles,
    size_t count,
    size_t* out_index,
    void** out_result,
    int64_t timeout_ms,
    isurus_cancel_token_t* cancel
) {
    int64_t deadline;
    size_t i;
    size_t spins = 0;

    if (!handles || count == 0) return ISURUS_ASYNC_ERR;
    deadline = (timeout_ms > 0) ? isurus_async_deadline_from_timeout(timeout_ms) : 0;

    for (;; spins++) {
        for (i = 0; i < count; i++) {
            isurus_task_state_t* st = handles[i].state;
            int status;
            void* res;
            if (!st) continue;
            isurus_async_mutex_lock(&st->mu);
            if (st->gen != handles[i].gen || st->claim != ISURUS_TASK_OPEN) {
                isurus_async_mutex_unlock(&st->mu);
                if (out_index) *out_index = i;
                return ISURUS_ASYNC_AWAITED;
            }
            status = st->status;
            res = st->result;
            isurus_async_mutex_unlock(&st->mu);
            if (status == ISURUS_TASK_DONE || status == ISURUS_TASK_CANCELLED) {
                if (out_index) *out_index = i;
                if (out_result) *out_result = res;
                return (status == ISURUS_TASK_DONE) ? ISURUS_ASYNC_OK : ISURUS_ASYNC_CANCELLED;
            }
        }
        if (timeout_ms == 0) return ISURUS_ASYNC_TIMEOUT;
        if (isurus_cancel_is_cancelled(cancel)) return ISURUS_ASYNC_CANCELLED;
        if (deadline > 0 && isurus_async_now_ms() >= deadline) return ISURUS_ASYNC_TIMEOUT;
        /* On a pool thread with every worker busy, run one of them here. */
        if (timeout_ms < 0 && !cancel && spins >= 50U) {
            isurus_async_help(&handles[(spins - 50U) % count]);
        }
        isurus_async_sleep_ms(1U);
    }
}

static inline void isurus_async_runtime_stats(
    isurus_async_runtime_t* rt,
    isurus_async_stats_t* out
) {
    if (!rt || !out) return;
    memset(out, 0, sizeof(*out));
    isurus_async_mutex_lock(&rt->wake_mu);
    out->num_workers = rt->num_workers;
    out->submitted = rt->total_submitted;
    out->completed = rt->total_completed;
    out->cancelled = rt->total_cancelled;
    out->steals = rt->total_steals;
    out->pending = rt->pending_tasks;
    isurus_async_mutex_unlock(&rt->wake_mu);
}

static inline void isurus_async_runtime_shutdown(isurus_async_runtime_t* rt, int drain) {
    size_t i;
    if (!rt || !rt->started) return;
    /* exit() inside a task runs this on a worker, which cannot join itself. */
    if (isurus_async_this_worker && isurus_async_this_worker->rt == rt) return;

    isurus_async_mutex_lock(&rt->wake_mu);
    rt->shutting_down = 1;
    rt->cancel_pending = drain ? 0 : 1;
    isurus_async_cond_broadcast(&rt->wake_cv);
    isurus_async_mutex_unlock(&rt->wake_mu);

    for (i = 0; i < rt->num_workers; i++) {
#ifdef _WIN32
        WaitForSingleObject(rt->workers[i].thread, INFINITE);
        CloseHandle(rt->workers[i].thread);
#else
        (void)pthread_join(rt->workers[i].thread, NULL);
#endif
    }

    /* Cancel and release any tasks still left in deques (when drain == 0). */
    for (i = 0; i < rt->num_workers; i++) {
        isurus_task_state_t* st;
        while ((st = isurus_async_deque_steal_top(&rt->workers[i].deque)) != NULL) {
            isurus_async_mutex_lock(&st->mu);
            st->status = ISURUS_TASK_CANCELLED;
            st->result = NULL;
            isurus_async_cond_broadcast(&st->done_cv);
            isurus_async_mutex_unlock(&st->mu);
            rt->total_cancelled++;
            if (rt->pending_tasks > 0) rt->pending_tasks--;
            isurus_task_state_release(st);
        }
        isurus_async_deque_destroy(&rt->workers[i].deque);
    }

    isurus_async_cond_destroy(&rt->wake_cv);
    isurus_async_mutex_destroy(&rt->wake_mu);
    free(rt->workers);
    rt->workers = NULL;
    rt->num_workers = 0;
    rt->started = 0;
}

/* ============================================================================
 * Non-Blocking Socket Helpers & Multi-Platform I/O Poller
 * ============================================================================ */

static inline int isurus_async_net_init(void) {
#ifdef _WIN32
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0 ? 0 : -1;
#else
    return 0;
#endif
}

static inline void isurus_async_close_sock(isurus_async_sock_t fd) {
    if (fd == ISURUS_ASYNC_INVALID_SOCK) return;
#ifdef _WIN32
    closesocket(fd);
#else
    (void)close(fd);
#endif
}

static inline int isurus_async_set_nonblock(isurus_async_sock_t fd) {
#ifdef _WIN32
    u_long mode = 1;
    return ioctlsocket(fd, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 ? 0 : -1;
#endif
}

static inline void isurus_async_set_nodelay(isurus_async_sock_t fd) {
    int yes = 1;
#ifdef _WIN32
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char*)&yes, (int)sizeof(yes));
#else
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, (socklen_t)sizeof(yes));
#endif
}

static inline void isurus_async_set_reuseaddr(isurus_async_sock_t fd) {
    int yes = 1;
#ifdef _WIN32
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, (int)sizeof(yes));
#else
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, (socklen_t)sizeof(yes));
#endif
}

static inline int isurus_async_would_block(void) {
#ifdef _WIN32
    int e = WSAGetLastError();
    return (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS) ? 1 : 0;
#else
    return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS) ? 1 : 0;
#endif
}

typedef struct {
    isurus_async_sock_t fd;
    int                 events;
    uint64_t            user_data;
} isurus_async_poll_event_t;

typedef struct {
#if defined(ISURUS_ASYNC_BACKEND_EPOLL)
    int epfd;
#elif defined(ISURUS_ASYNC_BACKEND_KQUEUE)
    int kqfd;
#else
    isurus_async_sock_t* fds;
    int*                 events;
    uint64_t*            user_data;
    size_t               count;
    size_t               cap;
#endif
} isurus_async_poller_t;

static inline int isurus_async_poller_init(isurus_async_poller_t* p, size_t initial_cap) {
    if (!p) return ISURUS_ASYNC_ERR;
    memset(p, 0, sizeof(*p));
#if defined(ISURUS_ASYNC_BACKEND_EPOLL)
    (void)initial_cap;
    p->epfd = epoll_create1(EPOLL_CLOEXEC);
    return (p->epfd >= 0) ? ISURUS_ASYNC_OK : ISURUS_ASYNC_ERR;
#elif defined(ISURUS_ASYNC_BACKEND_KQUEUE)
    (void)initial_cap;
    p->kqfd = kqueue();
    return (p->kqfd >= 0) ? ISURUS_ASYNC_OK : ISURUS_ASYNC_ERR;
#else
    {
        size_t cap = (initial_cap == 0) ? 16U : initial_cap;
        p->fds = (isurus_async_sock_t*)malloc(cap * sizeof(isurus_async_sock_t));
        p->events = (int*)malloc(cap * sizeof(int));
        p->user_data = (uint64_t*)malloc(cap * sizeof(uint64_t));
        if (!p->fds || !p->events || !p->user_data) {
            free(p->fds);
            free(p->events);
            free(p->user_data);
            p->fds = NULL;
            p->events = NULL;
            p->user_data = NULL;
            return ISURUS_ASYNC_ERR;
        }
        p->cap = cap;
        return ISURUS_ASYNC_OK;
    }
#endif
}

static inline void isurus_async_poller_destroy(isurus_async_poller_t* p) {
    if (!p) return;
#if defined(ISURUS_ASYNC_BACKEND_EPOLL)
    if (p->epfd >= 0) {
        (void)close(p->epfd);
        p->epfd = -1;
    }
#elif defined(ISURUS_ASYNC_BACKEND_KQUEUE)
    if (p->kqfd >= 0) {
        (void)close(p->kqfd);
        p->kqfd = -1;
    }
#else
    free(p->fds);
    free(p->events);
    free(p->user_data);
    p->fds = NULL;
    p->events = NULL;
    p->user_data = NULL;
    p->count = 0;
    p->cap = 0;
#endif
}

static inline int isurus_async_poller_add(
    isurus_async_poller_t* p,
    isurus_async_sock_t fd,
    int events,
    uint64_t user_data
) {
    if (!p || fd == ISURUS_ASYNC_INVALID_SOCK) return ISURUS_ASYNC_ERR;
#if defined(ISURUS_ASYNC_BACKEND_EPOLL)
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    if (events & ISURUS_ASYNC_EV_READ) ev.events |= EPOLLIN;
    if (events & ISURUS_ASYNC_EV_WRITE) ev.events |= EPOLLOUT;
    ev.data.u64 = user_data;
    return epoll_ctl(p->epfd, EPOLL_CTL_ADD, fd, &ev) == 0 ? ISURUS_ASYNC_OK : ISURUS_ASYNC_ERR;
#elif defined(ISURUS_ASYNC_BACKEND_KQUEUE)
    struct kevent kev[2];
    int n = 0;
    if (events & ISURUS_ASYNC_EV_READ) {
        EV_SET(&kev[n], fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, (void*)(uintptr_t)user_data);
        n++;
    }
    if (events & ISURUS_ASYNC_EV_WRITE) {
        EV_SET(&kev[n], fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, (void*)(uintptr_t)user_data);
        n++;
    }
    if (n == 0) return ISURUS_ASYNC_OK;
    return kevent(p->kqfd, kev, n, NULL, 0, NULL) == 0 ? ISURUS_ASYNC_OK : ISURUS_ASYNC_ERR;
#else
    if (p->count == p->cap) {
        size_t nc = p->cap * 2U;
        isurus_async_sock_t* nf = (isurus_async_sock_t*)realloc(p->fds, nc * sizeof(isurus_async_sock_t));
        int* ne = (int*)realloc(p->events, nc * sizeof(int));
        uint64_t* nu = (uint64_t*)realloc(p->user_data, nc * sizeof(uint64_t));
        if (!nf || !ne || !nu) {
            if (nf) p->fds = nf;
            if (ne) p->events = ne;
            if (nu) p->user_data = nu;
            return ISURUS_ASYNC_ERR;
        }
        p->fds = nf;
        p->events = ne;
        p->user_data = nu;
        p->cap = nc;
    }
    p->fds[p->count] = fd;
    p->events[p->count] = events;
    p->user_data[p->count] = user_data;
    p->count++;
    return ISURUS_ASYNC_OK;
#endif
}

static inline int isurus_async_poller_del(isurus_async_poller_t* p, isurus_async_sock_t fd) {
    if (!p || fd == ISURUS_ASYNC_INVALID_SOCK) return ISURUS_ASYNC_ERR;
#if defined(ISURUS_ASYNC_BACKEND_EPOLL)
    return epoll_ctl(p->epfd, EPOLL_CTL_DEL, fd, NULL) == 0 ? ISURUS_ASYNC_OK : ISURUS_ASYNC_ERR;
#elif defined(ISURUS_ASYNC_BACKEND_KQUEUE)
    struct kevent kev[2];
    EV_SET(&kev[0], fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    EV_SET(&kev[1], fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    (void)kevent(p->kqfd, kev, 2, NULL, 0, NULL);
    return ISURUS_ASYNC_OK;
#else
    size_t i;
    for (i = 0; i < p->count; i++) {
        if (p->fds[i] == fd) {
            p->fds[i] = p->fds[p->count - 1U];
            p->events[i] = p->events[p->count - 1U];
            p->user_data[i] = p->user_data[p->count - 1U];
            p->count--;
            return ISURUS_ASYNC_OK;
        }
    }
    return ISURUS_ASYNC_OK;
#endif
}

static inline int isurus_async_poller_wait(
    isurus_async_poller_t* p,
    isurus_async_poll_event_t* out,
    int max_events,
    int timeout_ms
) {
    if (!p || !out || max_events <= 0) return -1;
#if defined(ISURUS_ASYNC_BACKEND_EPOLL)
    {
        struct epoll_event evs[64];
        int cap = (max_events > 64) ? 64 : max_events;
        int n = epoll_wait(p->epfd, evs, cap, timeout_ms);
        int i;
        if (n < 0) return (errno == EINTR) ? 0 : -1;
        for (i = 0; i < n; i++) {
            int fl = 0;
            if (evs[i].events & EPOLLIN) fl |= ISURUS_ASYNC_EV_READ;
            if (evs[i].events & EPOLLOUT) fl |= ISURUS_ASYNC_EV_WRITE;
            if (evs[i].events & EPOLLERR) fl |= ISURUS_ASYNC_EV_ERR;
            if (evs[i].events & EPOLLHUP) fl |= ISURUS_ASYNC_EV_HUP;
            out[i].fd = ISURUS_ASYNC_INVALID_SOCK;
            out[i].events = fl;
            out[i].user_data = evs[i].data.u64;
        }
        return n;
    }
#elif defined(ISURUS_ASYNC_BACKEND_KQUEUE)
    {
        struct kevent kevs[64];
        int cap = (max_events > 64) ? 64 : max_events;
        struct timespec ts;
        struct timespec* tsp = NULL;
        int n, i;
        if (timeout_ms >= 0) {
            ts.tv_sec = timeout_ms / 1000;
            ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
            tsp = &ts;
        }
        n = kevent(p->kqfd, NULL, 0, kevs, cap, tsp);
        if (n < 0) return (errno == EINTR) ? 0 : -1;
        for (i = 0; i < n; i++) {
            int fl = 0;
            if (kevs[i].filter == EVFILT_READ) fl |= ISURUS_ASYNC_EV_READ;
            if (kevs[i].filter == EVFILT_WRITE) fl |= ISURUS_ASYNC_EV_WRITE;
            if (kevs[i].flags & EV_EOF) fl |= ISURUS_ASYNC_EV_HUP;
            if (kevs[i].flags & EV_ERROR) fl |= ISURUS_ASYNC_EV_ERR;
            out[i].fd = (isurus_async_sock_t)kevs[i].ident;
            out[i].events = fl;
            out[i].user_data = (uint64_t)(uintptr_t)kevs[i].udata;
        }
        return n;
    }
#else
    {
        size_t i;
        int rc, n = 0;
#ifdef _WIN32
        WSAPOLLFD* pfds = (WSAPOLLFD*)calloc(p->count ? p->count : 1U, sizeof(WSAPOLLFD));
        if (!pfds) return -1;
        for (i = 0; i < p->count; i++) {
            pfds[i].fd = p->fds[i];
            if (p->events[i] & ISURUS_ASYNC_EV_READ) pfds[i].events |= POLLIN;
            if (p->events[i] & ISURUS_ASYNC_EV_WRITE) pfds[i].events |= POLLOUT;
        }
        rc = WSAPoll(pfds, (ULONG)p->count, timeout_ms);
#else
        struct pollfd* pfds = (struct pollfd*)calloc(p->count ? p->count : 1U, sizeof(struct pollfd));
        if (!pfds) return -1;
        for (i = 0; i < p->count; i++) {
            pfds[i].fd = p->fds[i];
            if (p->events[i] & ISURUS_ASYNC_EV_READ) pfds[i].events |= POLLIN;
            if (p->events[i] & ISURUS_ASYNC_EV_WRITE) pfds[i].events |= POLLOUT;
        }
        rc = poll(pfds, (nfds_t)p->count, timeout_ms);
#endif
        if (rc > 0) {
            for (i = 0; i < p->count && n < max_events; i++) {
                if (pfds[i].revents != 0) {
                    int fl = 0;
                    if (pfds[i].revents & POLLIN) fl |= ISURUS_ASYNC_EV_READ;
                    if (pfds[i].revents & POLLOUT) fl |= ISURUS_ASYNC_EV_WRITE;
                    if (pfds[i].revents & POLLERR) fl |= ISURUS_ASYNC_EV_ERR;
                    if (pfds[i].revents & POLLHUP) fl |= ISURUS_ASYNC_EV_HUP;
                    out[n].fd = p->fds[i];
                    out[n].events = fl;
                    out[n].user_data = p->user_data[i];
                    n++;
                }
            }
        }
        free(pfds);
        if (rc < 0) return -1;
        return n;
    }
#endif
}

/* Wait for a single non-blocking fd to become ready with timeout & cancellation. */
static inline int isurus_async_wait_fd(
    isurus_async_sock_t fd,
    int want_events,
    int64_t timeout_ms,
    isurus_cancel_token_t* cancel
) {
    int64_t deadline = (timeout_ms > 0) ? isurus_async_deadline_from_timeout(timeout_ms) : 0;
    for (;;) {
        int slice = ISURUS_ASYNC_CANCEL_SLICE_MS;
        int rc;
#ifdef _WIN32
        WSAPOLLFD pfd;
        pfd.fd = fd;
        pfd.events = 0;
        pfd.revents = 0;
        if (want_events & ISURUS_ASYNC_EV_READ) pfd.events |= POLLIN;
        if (want_events & ISURUS_ASYNC_EV_WRITE) pfd.events |= POLLOUT;
#else
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = 0;
        pfd.revents = 0;
        if (want_events & ISURUS_ASYNC_EV_READ) pfd.events |= POLLIN;
        if (want_events & ISURUS_ASYNC_EV_WRITE) pfd.events |= POLLOUT;
#endif
        if (isurus_cancel_is_cancelled(cancel)) return ISURUS_ASYNC_CANCELLED;
        if (deadline > 0) {
            int64_t rem = deadline - isurus_async_now_ms();
            if (rem <= 0) return ISURUS_ASYNC_TIMEOUT;
            if (rem < slice) slice = (int)rem;
        } else if (timeout_ms == 0) {
            slice = 0;
        }
#ifdef _WIN32
        rc = WSAPoll(&pfd, 1, slice);
#else
        rc = poll(&pfd, 1, slice);
#endif
        if (rc > 0) return ISURUS_ASYNC_OK;
        if (rc < 0) {
#ifndef _WIN32
            if (errno == EINTR) continue;
#endif
            return ISURUS_ASYNC_ERR;
        }
        if (timeout_ms == 0) return ISURUS_ASYNC_TIMEOUT;
    }
}

/* ============================================================================
 * Non-Blocking Async TCP Helpers
 * ============================================================================ */

static inline isurus_async_sock_t isurus_async_tcp_listen(
    const char* host,
    uint16_t port,
    int backlog,
    uint16_t* out_port
) {
    struct sockaddr_in addr;
    isurus_async_sock_t fd;
    socklen_t alen = (socklen_t)sizeof(addr);

    if (isurus_async_net_init() != 0) return ISURUS_ASYNC_INVALID_SOCK;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == ISURUS_ASYNC_INVALID_SOCK) return ISURUS_ASYNC_INVALID_SOCK;

    isurus_async_set_reuseaddr(fd);
    isurus_async_set_nodelay(fd);
    if (isurus_async_set_nonblock(fd) != 0) {
        isurus_async_close_sock(fd);
        return ISURUS_ASYNC_INVALID_SOCK;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (!host || host[0] == '\0') {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        isurus_async_close_sock(fd);
        return ISURUS_ASYNC_INVALID_SOCK;
    }

    if (bind(fd, (struct sockaddr*)&addr, (socklen_t)sizeof(addr)) != 0) {
        isurus_async_close_sock(fd);
        return ISURUS_ASYNC_INVALID_SOCK;
    }
    if (listen(fd, backlog > 0 ? backlog : 64) != 0) {
        isurus_async_close_sock(fd);
        return ISURUS_ASYNC_INVALID_SOCK;
    }
    if (out_port) {
        if (getsockname(fd, (struct sockaddr*)&addr, &alen) == 0) {
            *out_port = ntohs(addr.sin_port);
        } else {
            *out_port = port;
        }
    }
    return fd;
}

static inline isurus_async_sock_t isurus_async_tcp_accept(
    isurus_async_sock_t listen_fd,
    int64_t timeout_ms,
    isurus_cancel_token_t* cancel,
    int* out_status
) {
    int64_t deadline = (timeout_ms > 0) ? isurus_async_deadline_from_timeout(timeout_ms) : 0;
    for (;;) {
        struct sockaddr_in peer;
        socklen_t plen = (socklen_t)sizeof(peer);
        isurus_async_sock_t cfd = accept(listen_fd, (struct sockaddr*)&peer, &plen);
        if (cfd != ISURUS_ASYNC_INVALID_SOCK) {
            (void)isurus_async_set_nonblock(cfd);
            isurus_async_set_nodelay(cfd);
            if (out_status) *out_status = ISURUS_ASYNC_OK;
            return cfd;
        }
        if (!isurus_async_would_block()) {
#ifndef _WIN32
            if (errno == EINTR) continue;
#endif
            if (out_status) *out_status = ISURUS_ASYNC_ERR;
            return ISURUS_ASYNC_INVALID_SOCK;
        }
        {
            int64_t rem = -1;
            int wrc;
            if (timeout_ms == 0) {
                rem = 0;
            } else if (deadline > 0) {
                rem = deadline - isurus_async_now_ms();
                if (rem <= 0) {
                    if (out_status) *out_status = ISURUS_ASYNC_TIMEOUT;
                    return ISURUS_ASYNC_INVALID_SOCK;
                }
            }
            wrc = isurus_async_wait_fd(listen_fd, ISURUS_ASYNC_EV_READ, rem, cancel);
            if (wrc != ISURUS_ASYNC_OK) {
                if (out_status) *out_status = wrc;
                return ISURUS_ASYNC_INVALID_SOCK;
            }
        }
    }
}

static inline isurus_async_sock_t isurus_async_tcp_connect(
    const char* host,
    uint16_t port,
    int64_t timeout_ms,
    isurus_cancel_token_t* cancel,
    int* out_status
) {
    struct sockaddr_in addr;
    isurus_async_sock_t fd;
    int rc;

    if (isurus_async_net_init() != 0) {
        if (out_status) *out_status = ISURUS_ASYNC_ERR;
        return ISURUS_ASYNC_INVALID_SOCK;
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == ISURUS_ASYNC_INVALID_SOCK) {
        if (out_status) *out_status = ISURUS_ASYNC_ERR;
        return ISURUS_ASYNC_INVALID_SOCK;
    }
    (void)isurus_async_set_nonblock(fd);
    isurus_async_set_nodelay(fd);

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host ? host : "127.0.0.1", &addr.sin_addr) != 1) {
        isurus_async_close_sock(fd);
        if (out_status) *out_status = ISURUS_ASYNC_ERR;
        return ISURUS_ASYNC_INVALID_SOCK;
    }

    rc = connect(fd, (struct sockaddr*)&addr, (socklen_t)sizeof(addr));
    if (rc == 0) {
        if (out_status) *out_status = ISURUS_ASYNC_OK;
        return fd;
    }
    if (!isurus_async_would_block()) {
        isurus_async_close_sock(fd);
        if (out_status) *out_status = ISURUS_ASYNC_ERR;
        return ISURUS_ASYNC_INVALID_SOCK;
    }

    rc = isurus_async_wait_fd(fd, ISURUS_ASYNC_EV_WRITE, timeout_ms, cancel);
    if (rc != ISURUS_ASYNC_OK) {
        isurus_async_close_sock(fd);
        if (out_status) *out_status = rc;
        return ISURUS_ASYNC_INVALID_SOCK;
    }

    {
        int so_err = 0;
        socklen_t elen = (socklen_t)sizeof(so_err);
#ifdef _WIN32
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char*)&so_err, &elen) != 0 || so_err != 0)
#else
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 || so_err != 0)
#endif
        {
            isurus_async_close_sock(fd);
            if (out_status) *out_status = ISURUS_ASYNC_ERR;
            return ISURUS_ASYNC_INVALID_SOCK;
        }
    }

    if (out_status) *out_status = ISURUS_ASYNC_OK;
    return fd;
}

static inline int isurus_async_tcp_read(
    isurus_async_sock_t fd,
    void* buf,
    size_t len,
    size_t* out_read,
    int64_t timeout_ms,
    isurus_cancel_token_t* cancel
) {
    int64_t deadline = (timeout_ms > 0) ? isurus_async_deadline_from_timeout(timeout_ms) : 0;
    if (out_read) *out_read = 0;
    if (fd == ISURUS_ASYNC_INVALID_SOCK || (!buf && len > 0)) return ISURUS_ASYNC_ERR;
    if (len == 0) return ISURUS_ASYNC_OK;

    for (;;) {
#ifdef _WIN32
        int n = recv(fd, (char*)buf, (int)len, 0);
#else
        ssize_t n = recv(fd, buf, len, 0);
#endif
        if (n > 0) {
            if (out_read) *out_read = (size_t)n;
            return ISURUS_ASYNC_OK;
        }
        if (n == 0) return ISURUS_ASYNC_EOF;
        if (!isurus_async_would_block()) {
#ifndef _WIN32
            if (errno == EINTR) continue;
#endif
            return ISURUS_ASYNC_ERR;
        }
        {
            int64_t rem = -1;
            int wrc;
            if (timeout_ms == 0) {
                rem = 0;
            } else if (deadline > 0) {
                rem = deadline - isurus_async_now_ms();
                if (rem <= 0) return ISURUS_ASYNC_TIMEOUT;
            }
            wrc = isurus_async_wait_fd(fd, ISURUS_ASYNC_EV_READ, rem, cancel);
            if (wrc != ISURUS_ASYNC_OK) return wrc;
        }
    }
}

static inline int isurus_async_tcp_write(
    isurus_async_sock_t fd,
    const void* buf,
    size_t len,
    size_t* out_written,
    int64_t timeout_ms,
    isurus_cancel_token_t* cancel
) {
    int64_t deadline = (timeout_ms > 0) ? isurus_async_deadline_from_timeout(timeout_ms) : 0;
    if (out_written) *out_written = 0;
    if (fd == ISURUS_ASYNC_INVALID_SOCK || (!buf && len > 0)) return ISURUS_ASYNC_ERR;
    if (len == 0) return ISURUS_ASYNC_OK;

    for (;;) {
#ifdef _WIN32
        int n = send(fd, (const char*)buf, (int)len, 0);
#else
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags = MSG_NOSIGNAL;
#endif
        ssize_t n = send(fd, buf, len, flags);
#endif
        if (n > 0) {
            if (out_written) *out_written = (size_t)n;
            return ISURUS_ASYNC_OK;
        }
        if (n == 0) return ISURUS_ASYNC_ERR;
        if (!isurus_async_would_block()) {
#ifndef _WIN32
            if (errno == EINTR) continue;
#endif
            return ISURUS_ASYNC_ERR;
        }
        {
            int64_t rem = -1;
            int wrc;
            if (timeout_ms == 0) {
                rem = 0;
            } else if (deadline > 0) {
                rem = deadline - isurus_async_now_ms();
                if (rem <= 0) return ISURUS_ASYNC_TIMEOUT;
            }
            wrc = isurus_async_wait_fd(fd, ISURUS_ASYNC_EV_WRITE, rem, cancel);
            if (wrc != ISURUS_ASYNC_OK) return wrc;
        }
    }
}

static inline int isurus_async_tcp_write_all(
    isurus_async_sock_t fd,
    const void* buf,
    size_t len,
    int64_t timeout_ms,
    isurus_cancel_token_t* cancel
) {
    int64_t deadline = (timeout_ms > 0) ? isurus_async_deadline_from_timeout(timeout_ms) : 0;
    const uint8_t* ptr = (const uint8_t*)buf;
    size_t sent = 0;
    while (sent < len) {
        size_t chunk = 0;
        int64_t rem = -1;
        int rc;
        if (timeout_ms == 0) {
            rem = 0;
        } else if (deadline > 0) {
            rem = deadline - isurus_async_now_ms();
            if (rem <= 0) return ISURUS_ASYNC_TIMEOUT;
        }
        rc = isurus_async_tcp_write(fd, ptr + sent, len - sent, &chunk, rem, cancel);
        if (rc != ISURUS_ASYNC_OK) return rc;
        sent += chunk;
    }
    return ISURUS_ASYNC_OK;
}

static inline int isurus_async_tcp_read_exact(
    isurus_async_sock_t fd,
    void* buf,
    size_t len,
    int64_t timeout_ms,
    isurus_cancel_token_t* cancel
) {
    int64_t deadline = (timeout_ms > 0) ? isurus_async_deadline_from_timeout(timeout_ms) : 0;
    uint8_t* ptr = (uint8_t*)buf;
    size_t got = 0;
    while (got < len) {
        size_t chunk = 0;
        int64_t rem = -1;
        int rc;
        if (timeout_ms == 0) {
            rem = 0;
        } else if (deadline > 0) {
            rem = deadline - isurus_async_now_ms();
            if (rem <= 0) return ISURUS_ASYNC_TIMEOUT;
        }
        rc = isurus_async_tcp_read(fd, ptr + got, len - got, &chunk, rem, cancel);
        if (rc != ISURUS_ASYNC_OK) return rc;
        got += chunk;
    }
    return ISURUS_ASYNC_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_ASYNC_RUNTIME_H */
