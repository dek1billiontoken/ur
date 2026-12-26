#ifndef ISURUS_SCHEDULER_H
#define ISURUS_SCHEDULER_H

/*
 * C99 worker scheduler with bounded queue backpressure (experimental runtime surface),
 * load shedding, per-task deadline propagation, and graceful drain.
 *
 * Part of benthica/isurus Phase D (#11 / #15).
 * Compiles cleanly under strict ISO C99 (-std=c99 -Wall -Wextra -Werror -pthread)
 * on Linux, macOS, and Windows (MSVC/MinGW/Clang).
 */

#ifndef ISURUS_RT_H
#include "isurus_rt.h"
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#ifndef _WIN32
#include <errno.h>
#include <pthread.h>
#include <time.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes for scheduler submit/control operations. */
typedef enum {
    ISURUS_SCHED_ERR      = -1,
    ISURUS_SCHED_OK       =  0,
    ISURUS_SCHED_FULL     =  1,
    ISURUS_SCHED_SHUTDOWN =  2,
    ISURUS_SCHED_EXPIRED  =  3
} isurus_sched_status;

/* Worker task callback receiving user context and propagated cancel token. */
typedef void (*isurus_sched_task_fn)(void* arg, const isurus_cancel_token* cancel_tok);

/* Snapshot of scheduler health and load-shedding counters. */
typedef struct {
    uint64_t submitted;
    uint64_t executed;
    uint64_t rejected_full;
    uint64_t rejected_shutdown;
    uint64_t expired;
    size_t   queue_depth;
    size_t   active_workers;
} isurus_sched_stats;

typedef struct {
    isurus_sched_task_fn       fn;
    void*                      arg;
    int64_t                    deadline_ms;   /* 0 = none; >0 = monotonic ms */
    const isurus_cancel_token* parent_cancel; /* optional external token */
} isurus_sched_task;

typedef struct {
    isurus_sched_task* queue;
    size_t             max_queue;
    size_t             head;
    size_t             tail;
    size_t             count;

    size_t             num_workers;
    size_t             active_workers;
    int                shutdown;
    int                cancel_all;
    int                joined;

    uint64_t           stats_submitted;
    uint64_t           stats_executed;
    uint64_t           stats_rejected_full;
    uint64_t           stats_rejected_shutdown;
    uint64_t           stats_expired;

#ifdef _WIN32
    CRITICAL_SECTION   mu;
    CONDITION_VARIABLE not_empty;
    CONDITION_VARIABLE idle_cv;
    HANDLE*            threads;
#else
    pthread_mutex_t    mu;
    pthread_cond_t     not_empty;
    pthread_cond_t     idle_cv;
    pthread_t*         threads;
#endif
} isurus_scheduler;

/* Compute minimum positive monotonic deadline across two optional deadlines. */
static inline int64_t isurus_sched_min_deadline(int64_t a, int64_t b) {
    if (a <= 0) return (b > 0) ? b : 0;
    if (b <= 0) return a;
    return (a < b) ? a : b;
}

/* Saturating conversion from relative timeout_ms to absolute monotonic deadline. */
static inline int64_t isurus_sched_deadline_from_timeout(int64_t timeout_ms) {
    int64_t now;
    if (timeout_ms <= 0) return 0;
    now = isurus_mono_ms();
    return (timeout_ms > INT64_MAX - now) ? INT64_MAX : (now + timeout_ms);
}

#ifdef _WIN32
static inline void isurus_sched_lock(isurus_scheduler* s) {
    EnterCriticalSection(&s->mu);
}
static inline void isurus_sched_unlock(isurus_scheduler* s) {
    LeaveCriticalSection(&s->mu);
}
static inline void isurus_sched_wait_not_empty(isurus_scheduler* s) {
    SleepConditionVariableCS(&s->not_empty, &s->mu, INFINITE);
}
static inline void isurus_sched_signal_not_empty(isurus_scheduler* s) {
    WakeConditionVariable(&s->not_empty);
}
static inline void isurus_sched_bcast_not_empty(isurus_scheduler* s) {
    WakeAllConditionVariable(&s->not_empty);
}
static inline void isurus_sched_bcast_idle(isurus_scheduler* s) {
    WakeAllConditionVariable(&s->idle_cv);
}
static inline int isurus_sched_wait_idle_ms(isurus_scheduler* s, int64_t ms) {
    DWORD wait_ms;
    if (ms < 0) {
        SleepConditionVariableCS(&s->idle_cv, &s->mu, INFINITE);
        return 0;
    }
    wait_ms = (ms > 2147483647LL) ? (DWORD)2147483647UL : (DWORD)ms;
    if (SleepConditionVariableCS(&s->idle_cv, &s->mu, wait_ms)) return 0;
    return (GetLastError() == ERROR_TIMEOUT) ? 1 : 0;
}
#else
static inline void isurus_sched_lock(isurus_scheduler* s) {
    pthread_mutex_lock(&s->mu);
}
static inline void isurus_sched_unlock(isurus_scheduler* s) {
    pthread_mutex_unlock(&s->mu);
}
static inline void isurus_sched_wait_not_empty(isurus_scheduler* s) {
    pthread_cond_wait(&s->not_empty, &s->mu);
}
static inline void isurus_sched_signal_not_empty(isurus_scheduler* s) {
    pthread_cond_signal(&s->not_empty);
}
static inline void isurus_sched_bcast_not_empty(isurus_scheduler* s) {
    pthread_cond_broadcast(&s->not_empty);
}
static inline void isurus_sched_bcast_idle(isurus_scheduler* s) {
    pthread_cond_broadcast(&s->idle_cv);
}
static inline int isurus_sched_wait_idle_ms(isurus_scheduler* s, int64_t ms) {
    struct timespec ts;
    int64_t nsec;
    int64_t sec;
    if (ms < 0) {
        return (pthread_cond_wait(&s->idle_cv, &s->mu) == ETIMEDOUT) ? 1 : 0;
    }
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return (pthread_cond_wait(&s->idle_cv, &s->mu) == ETIMEDOUT) ? 1 : 0;
    }
    nsec = (int64_t)ts.tv_nsec + (ms % 1000LL) * 1000000LL;
    sec = (int64_t)ts.tv_sec + (ms / 1000LL) + (nsec / 1000000000LL);
    ts.tv_sec = (time_t)sec;
    ts.tv_nsec = (long)(nsec % 1000000000LL);
    return (pthread_cond_timedwait(&s->idle_cv, &s->mu, &ts) == ETIMEDOUT) ? 1 : 0;
}
#endif

static inline void isurus_sched_worker_loop(isurus_scheduler* s) {
    for (;;) {
        isurus_sched_task task;
        int64_t eff_deadline;
        int cancel_now;
        int drop_task;
        isurus_cancel_token tok;

        isurus_sched_lock(s);
        while (s->count == 0 && !s->shutdown) {
            isurus_sched_wait_not_empty(s);
        }
        if (s->count == 0 && s->shutdown) {
            isurus_sched_unlock(s);
            break;
        }

        task = s->queue[s->head];
        s->head = (s->head + 1) % s->max_queue;
        s->count--;

        eff_deadline = task.deadline_ms;
        if (task.parent_cancel != NULL) {
            eff_deadline = isurus_sched_min_deadline(eff_deadline, task.parent_cancel->deadline_ms);
        }

        drop_task = 0;
        if (s->cancel_all) {
            drop_task = 1;
        } else if (eff_deadline > 0 && isurus_deadline_expired(eff_deadline)) {
            drop_task = 1;
        } else if (task.parent_cancel != NULL && isurus_cancel_is_cancelled(task.parent_cancel)) {
            drop_task = 1;
        }

        if (drop_task) {
            s->stats_expired++;
            if (s->count == 0 && s->active_workers == 0) {
                isurus_sched_bcast_idle(s);
            }
            isurus_sched_unlock(s);
            continue;
        }

        s->active_workers++;
        cancel_now = s->cancel_all;
        isurus_sched_unlock(s);

        isurus_cancel_init(&tok);
        tok.deadline_ms = eff_deadline;
        if (cancel_now) {
            isurus_cancel_trigger(&tok);
        }

        task.fn(task.arg, &tok);

        isurus_sched_lock(s);
        s->stats_executed++;
        s->active_workers--;
        if (s->count == 0 && s->active_workers == 0) {
            isurus_sched_bcast_idle(s);
        }
        isurus_sched_unlock(s);
    }
}

#ifdef _WIN32
static unsigned __stdcall isurus_sched_worker_entry(void* arg) {
    isurus_sched_worker_loop((isurus_scheduler*)arg);
    return 0;
}
#else
static void* isurus_sched_worker_entry(void* arg) {
    isurus_sched_worker_loop((isurus_scheduler*)arg);
    return NULL;
}
#endif

static inline isurus_scheduler* isurus_sched_create(size_t num_workers, size_t max_queue) {
    isurus_scheduler* s;
    size_t i;

    if (num_workers == 0 || max_queue == 0) {
        return NULL;
    }

    s = (isurus_scheduler*)calloc(1, sizeof(isurus_scheduler));
    if (!s) {
        return NULL;
    }

    s->queue = (isurus_sched_task*)calloc(max_queue, sizeof(isurus_sched_task));
    if (!s->queue) {
        free(s);
        return NULL;
    }

#ifdef _WIN32
    s->threads = (HANDLE*)calloc(num_workers, sizeof(HANDLE));
#else
    s->threads = (pthread_t*)calloc(num_workers, sizeof(pthread_t));
#endif
    if (!s->threads) {
        free(s->queue);
        free(s);
        return NULL;
    }

    s->max_queue = max_queue;
    s->num_workers = num_workers;
    if (!isurus_str_rc_mt) isurus_str_rc_mt = 1;

#ifdef _WIN32
    InitializeCriticalSection(&s->mu);
    InitializeConditionVariable(&s->not_empty);
    InitializeConditionVariable(&s->idle_cv);
    for (i = 0; i < num_workers; i++) {
        uintptr_t h = _beginthreadex(NULL, 0, isurus_sched_worker_entry, s, 0, NULL);
        if (h == 0) {
            isurus_sched_lock(s);
            s->shutdown = 1;
            isurus_sched_bcast_not_empty(s);
            isurus_sched_unlock(s);
            while (i > 0) {
                i--;
                WaitForSingleObject(s->threads[i], INFINITE);
                CloseHandle(s->threads[i]);
            }
            DeleteCriticalSection(&s->mu);
            free(s->threads);
            free(s->queue);
            free(s);
            return NULL;
        }
        s->threads[i] = (HANDLE)h;
    }
#else
    if (pthread_mutex_init(&s->mu, NULL) != 0) {
        free(s->threads);
        free(s->queue);
        free(s);
        return NULL;
    }
    if (pthread_cond_init(&s->not_empty, NULL) != 0) {
        pthread_mutex_destroy(&s->mu);
        free(s->threads);
        free(s->queue);
        free(s);
        return NULL;
    }
    if (pthread_cond_init(&s->idle_cv, NULL) != 0) {
        pthread_cond_destroy(&s->not_empty);
        pthread_mutex_destroy(&s->mu);
        free(s->threads);
        free(s->queue);
        free(s);
        return NULL;
    }
    for (i = 0; i < num_workers; i++) {
        if (pthread_create(&s->threads[i], NULL, isurus_sched_worker_entry, s) != 0) {
            isurus_sched_lock(s);
            s->shutdown = 1;
            isurus_sched_bcast_not_empty(s);
            isurus_sched_unlock(s);
            while (i > 0) {
                i--;
                pthread_join(s->threads[i], NULL);
            }
            pthread_cond_destroy(&s->idle_cv);
            pthread_cond_destroy(&s->not_empty);
            pthread_mutex_destroy(&s->mu);
            free(s->threads);
            free(s->queue);
            free(s);
            return NULL;
        }
    }
#endif

    return s;
}

static inline isurus_sched_status isurus_sched_submit_deadline(
    isurus_scheduler*          s,
    isurus_sched_task_fn       fn,
    void*                      arg,
    int64_t                    deadline_ms,
    const isurus_cancel_token* parent_cancel
) {
    int64_t eff_deadline;

    if (!s || !fn) {
        return ISURUS_SCHED_ERR;
    }

    eff_deadline = deadline_ms;
    if (parent_cancel != NULL) {
        eff_deadline = isurus_sched_min_deadline(eff_deadline, parent_cancel->deadline_ms);
    }

    isurus_sched_lock(s);

    if (s->shutdown) {
        s->stats_rejected_shutdown++;
        isurus_sched_unlock(s);
        return ISURUS_SCHED_SHUTDOWN;
    }

    if ((eff_deadline > 0 && isurus_deadline_expired(eff_deadline)) ||
        (parent_cancel != NULL && isurus_cancel_is_cancelled(parent_cancel))) {
        s->stats_expired++;
        isurus_sched_unlock(s);
        return ISURUS_SCHED_EXPIRED;
    }

    if (s->count >= s->max_queue) {
        s->stats_rejected_full++;
        isurus_sched_unlock(s);
        return ISURUS_SCHED_FULL;
    }

    s->queue[s->tail].fn = fn;
    s->queue[s->tail].arg = arg;
    s->queue[s->tail].deadline_ms = deadline_ms;
    s->queue[s->tail].parent_cancel = parent_cancel;
    s->tail = (s->tail + 1) % s->max_queue;
    s->count++;
    s->stats_submitted++;

    isurus_sched_signal_not_empty(s);
    isurus_sched_unlock(s);
    return ISURUS_SCHED_OK;
}

static inline isurus_sched_status isurus_sched_submit(
    isurus_scheduler*    s,
    isurus_sched_task_fn fn,
    void*                arg
) {
    return isurus_sched_submit_deadline(s, fn, arg, 0, NULL);
}

static inline isurus_sched_status isurus_sched_submit_timeout_ms(
    isurus_scheduler*          s,
    isurus_sched_task_fn       fn,
    void*                      arg,
    int64_t                    timeout_ms,
    const isurus_cancel_token* parent_cancel
) {
    int64_t deadline_ms = isurus_sched_deadline_from_timeout(timeout_ms);
    return isurus_sched_submit_deadline(s, fn, arg, deadline_ms, parent_cancel);
}

static inline isurus_sched_status isurus_sched_drain(isurus_scheduler* s, int64_t timeout_ms) {
    int64_t deadline_ms;
    if (!s) {
        return ISURUS_SCHED_ERR;
    }

    deadline_ms = isurus_sched_deadline_from_timeout(timeout_ms);
    isurus_sched_lock(s);
    while (s->count > 0 || s->active_workers > 0) {
        if (timeout_ms <= 0) {
            isurus_sched_wait_idle_ms(s, -1);
        } else {
            int64_t now = isurus_mono_ms();
            int64_t rem = deadline_ms - now;
            if (rem <= 0) {
                isurus_sched_unlock(s);
                return ISURUS_SCHED_EXPIRED;
            }
            if (isurus_sched_wait_idle_ms(s, rem) != 0) {
                if (s->count > 0 || s->active_workers > 0) {
                    isurus_sched_unlock(s);
                    return ISURUS_SCHED_EXPIRED;
                }
            }
        }
    }
    isurus_sched_unlock(s);
    return ISURUS_SCHED_OK;
}

static inline isurus_sched_status isurus_sched_shutdown_ex(isurus_scheduler* s, int cancel_queued) {
    size_t i;
    if (!s) {
        return ISURUS_SCHED_ERR;
    }

    isurus_sched_lock(s);
    if (s->joined) {
        isurus_sched_unlock(s);
        return ISURUS_SCHED_OK;
    }
    s->shutdown = 1;
    if (cancel_queued) {
        s->cancel_all = 1;
    }
    isurus_sched_bcast_not_empty(s);
    isurus_sched_unlock(s);

#ifdef _WIN32
    for (i = 0; i < s->num_workers; i++) {
        WaitForSingleObject(s->threads[i], INFINITE);
        CloseHandle(s->threads[i]);
    }
#else
    for (i = 0; i < s->num_workers; i++) {
        pthread_join(s->threads[i], NULL);
    }
#endif

    isurus_sched_lock(s);
    s->joined = 1;
    isurus_sched_bcast_idle(s);
    isurus_sched_unlock(s);
    return ISURUS_SCHED_OK;
}

static inline isurus_sched_status isurus_sched_shutdown(isurus_scheduler* s) {
    return isurus_sched_shutdown_ex(s, 0);
}

static inline isurus_sched_status isurus_sched_shutdown_now(isurus_scheduler* s) {
    return isurus_sched_shutdown_ex(s, 1);
}

static inline void isurus_sched_destroy(isurus_scheduler* s) {
    if (!s) {
        return;
    }
    (void)isurus_sched_shutdown(s);
#ifdef _WIN32
    DeleteCriticalSection(&s->mu);
#else
    pthread_cond_destroy(&s->idle_cv);
    pthread_cond_destroy(&s->not_empty);
    pthread_mutex_destroy(&s->mu);
#endif
    free(s->threads);
    free(s->queue);
    free(s);
}

static inline isurus_sched_status isurus_sched_get_stats(
    isurus_scheduler*   s,
    isurus_sched_stats* out
) {
    if (!s || !out) {
        return ISURUS_SCHED_ERR;
    }
    isurus_sched_lock(s);
    out->submitted = s->stats_submitted;
    out->executed = s->stats_executed;
    out->rejected_full = s->stats_rejected_full;
    out->rejected_shutdown = s->stats_rejected_shutdown;
    out->expired = s->stats_expired;
    out->queue_depth = s->count;
    out->active_workers = s->active_workers;
    isurus_sched_unlock(s);
    return ISURUS_SCHED_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_SCHEDULER_H */
