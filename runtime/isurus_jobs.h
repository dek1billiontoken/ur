#ifndef ISURUS_JOBS_H
#define ISURUS_JOBS_H

/*
 * C99 background job queue with priority ordering (experimental runtime surface),
 * idempotency-key deduplication, visibility timeout / leases, capped
 * exponential backoff with deterministic xorshift64* jitter, Dead-Letter
 * Queue (DLQ), and a 5-field POSIX/UTC cron expression parser + next-fire
 * scheduler.
 *
 * Part of benthica/isurus Wave 3 #25.
 * Compiles cleanly under strict ISO C99 (-std=c99 -Wall -Wextra -Werror -pthread)
 * on Linux, macOS, and Windows (MSVC/MinGW/Clang) with zero external deps.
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
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <errno.h>
#include <pthread.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* --- Constants & Status Codes --- */

#define ISURUS_JOB_MAX_KEY_LEN 128

typedef enum {
    ISURUS_JOB_ERR       = -1,
    ISURUS_JOB_OK        =  0,
    ISURUS_JOB_EMPTY     =  1,
    ISURUS_JOB_DUP       =  2,
    ISURUS_JOB_FULL      =  3,
    ISURUS_JOB_NOT_FOUND =  4,
    ISURUS_JOB_BAD_LEASE =  5,
    ISURUS_JOB_BAD_STATE =  6,
    ISURUS_JOB_SHUTDOWN  =  7,
    ISURUS_JOB_DLQ       =  8
} isurus_job_status_t;

typedef enum {
    ISURUS_JOB_STATE_PENDING   = 0,
    ISURUS_JOB_STATE_LEASED    = 1,
    ISURUS_JOB_STATE_DLQ       = 2,
    ISURUS_JOB_STATE_COMPLETED = 3
} isurus_job_state_t;

/* --- Deterministic PRNG & Backoff Helpers --- */

static inline uint64_t isurus_job_xorshift64s(uint64_t* state) {
    uint64_t x;
    if (!state) return 0;
    x = *state;
    if (x == 0) x = 0x9E3779B97F4A7C15ULL;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

/*
 * Computes capped exponential backoff with deterministic xorshift64* full
 * jitter. For attempt >= 1:
 *   cap = min(max_ms, base_ms * 2^(attempt - 1))
 *   delay = rng % (cap + 1)
 */
static inline int64_t isurus_job_backoff_ms(int64_t base_ms,
                                            int64_t max_ms,
                                            uint32_t attempt,
                                            uint64_t* rng_state) {
    uint64_t cap;
    uint64_t base;
    uint64_t ceiling;
    uint32_t shift;
    uint64_t r;

    if (base_ms <= 0 || max_ms <= 0) return 0;
    if (base_ms > max_ms) base_ms = max_ms;

    base = (uint64_t)base_ms;
    ceiling = (uint64_t)max_ms;
    shift = (attempt > 0) ? (attempt - 1U) : 0U;
    if (shift >= 63U) {
        cap = ceiling;
    } else {
        cap = base;
        while (shift > 0U && cap < ceiling) {
            if (cap > ceiling / 2ULL) {
                cap = ceiling;
                break;
            }
            cap *= 2ULL;
            shift--;
        }
    }

    if (cap == 0) return 0;
    if (!rng_state) return (int64_t)cap;
    r = isurus_job_xorshift64s(rng_state);
    if (cap == UINT64_MAX) return (int64_t)(r & (uint64_t)INT64_MAX);
    return (int64_t)(r % (cap + 1ULL));
}

/* --- Monotonic / Saturating Time Helpers --- */

static inline int64_t isurus_job_mono_ms(void) {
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

static inline int64_t isurus_job_add_ms(int64_t base, int64_t delta) {
    if (delta <= 0) return base;
    if (base > INT64_MAX - delta) return INT64_MAX;
    return base + delta;
}

/* --- Job Queue Types --- */

typedef struct {
    int64_t  base_backoff_ms;
    int64_t  max_backoff_ms;
    int64_t  default_lease_ms;
    uint32_t default_max_attempts;
    uint64_t jitter_seed;
    size_t   max_active_jobs; /* 0 = unlimited */
    bool     dedup_completed; /* true = keep acked idempotency keys */
} isurus_jobq_config_t;

typedef struct {
    uint64_t id;
    uint64_t lease_id;
    uint64_t seq;
    int32_t  priority;       /* Higher value dequeues first. */
    uint32_t attempts;
    uint32_t max_attempts;
    isurus_job_state_t state;
    int64_t  available_at_ms;
    int64_t  lease_expires_at_ms;
    char     idempotency_key[ISURUS_JOB_MAX_KEY_LEN];
    void*    payload;
    size_t   payload_len;
} isurus_job_t;

/* Caller-facing view returned by dequeue (payload copied into caller buffer or owned). */
typedef struct {
    uint64_t id;
    uint64_t lease_id;
    int32_t  priority;
    uint32_t attempts;
    uint32_t max_attempts;
    int64_t  lease_expires_at_ms;
    char     idempotency_key[ISURUS_JOB_MAX_KEY_LEN];
    void*    payload;     /* Heap-allocated copy; caller frees with free(). */
    size_t   payload_len;
} isurus_job_lease_t;

typedef struct {
    size_t   pending;
    size_t   leased;
    size_t   dlq;
    uint64_t enqueued;
    uint64_t completed;
    uint64_t deduped;
    uint64_t nacked;
    uint64_t expired_requeued;
    uint64_t dlq_moved;
    uint64_t dlq_requeued;
} isurus_jobq_stats_t;

typedef struct {
    char* key;
} isurus_job_key_entry_t;

typedef struct {
    isurus_jobq_config_t cfg;
    uint64_t rng_state;
    uint64_t next_job_id;
    uint64_t next_lease_id;
    uint64_t next_seq;
    bool     shutdown;
    bool     init_ok;

    isurus_job_t* jobs;
    size_t        job_count;
    size_t        job_cap;

    isurus_job_key_entry_t* seen_keys;
    size_t                  seen_count;
    size_t                  seen_cap;

    uint64_t stats_enqueued;
    uint64_t stats_completed;
    uint64_t stats_deduped;
    uint64_t stats_nacked;
    uint64_t stats_expired_requeued;
    uint64_t stats_dlq_moved;
    uint64_t stats_dlq_requeued;

#ifdef _WIN32
    CRITICAL_SECTION   mu;
    CONDITION_VARIABLE cv;
#else
    pthread_mutex_t    mu;
    pthread_cond_t     cv;
#endif
} isurus_jobq_t;

/* --- Internal Lock Helpers --- */

static inline void isurus_jobq_lock(isurus_jobq_t* q) {
#ifdef _WIN32
    EnterCriticalSection(&q->mu);
#else
    pthread_mutex_lock(&q->mu);
#endif
}

static inline void isurus_jobq_unlock(isurus_jobq_t* q) {
#ifdef _WIN32
    LeaveCriticalSection(&q->mu);
#else
    pthread_mutex_unlock(&q->mu);
#endif
}

static inline void isurus_jobq_broadcast(isurus_jobq_t* q) {
#ifdef _WIN32
    WakeAllConditionVariable(&q->cv);
#else
    pthread_cond_broadcast(&q->cv);
#endif
}

static inline void isurus_jobq_signal(isurus_jobq_t* q) {
#ifdef _WIN32
    WakeConditionVariable(&q->cv);
#else
    pthread_cond_signal(&q->cv);
#endif
}

static inline int isurus_jobq_wait_ms(isurus_jobq_t* q, int64_t timeout_ms) {
#ifdef _WIN32
    DWORD ms;
    if (timeout_ms < 0) {
        SleepConditionVariableCS(&q->cv, &q->mu, INFINITE);
        return 0;
    }
    ms = (timeout_ms > 2147483647LL) ? (DWORD)2147483647UL : (DWORD)timeout_ms;
    if (SleepConditionVariableCS(&q->cv, &q->mu, ms)) return 0;
    return (GetLastError() == ERROR_TIMEOUT) ? 1 : -1;
#else
    struct timespec ts;
    int64_t nsec;
    int rc;
    if (timeout_ms < 0) {
        return pthread_cond_wait(&q->cv, &q->mu) == 0 ? 0 : -1;
    }
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return -1;
    ts.tv_sec += (time_t)(timeout_ms / 1000LL);
    nsec = (int64_t)ts.tv_nsec + (timeout_ms % 1000LL) * 1000000LL;
    if (nsec >= 1000000000LL) {
        ts.tv_sec += 1;
        nsec -= 1000000000LL;
    }
    ts.tv_nsec = (long)nsec;
    rc = pthread_cond_timedwait(&q->cv, &q->mu, &ts);
    if (rc == 0) return 0;
    if (rc == ETIMEDOUT) return 1;
    return -1;
#endif
}

/* --- Internal Helpers --- */

static inline bool isurus_jobq_key_exists_locked(const isurus_jobq_t* q, const char* key) {
    size_t i;
    if (!key || key[0] == '\0') return false;
    for (i = 0; i < q->job_count; i++) {
        if (q->jobs[i].idempotency_key[0] != '\0' &&
            strcmp(q->jobs[i].idempotency_key, key) == 0) {
            return true;
        }
    }
    if (q->cfg.dedup_completed) {
        for (i = 0; i < q->seen_count; i++) {
            if (strcmp(q->seen_keys[i].key, key) == 0) {
                return true;
            }
        }
    }
    return false;
}

static inline int isurus_jobq_remember_key_locked(isurus_jobq_t* q, const char* key) {
    size_t len;
    char* copy;
    if (!key || key[0] == '\0' || !q->cfg.dedup_completed) return 0;
    if (q->seen_count == q->seen_cap) {
        size_t new_cap = (q->seen_cap == 0) ? 16 : q->seen_cap * 2;
        isurus_job_key_entry_t* arr = (isurus_job_key_entry_t*)realloc(
            q->seen_keys, new_cap * sizeof(isurus_job_key_entry_t));
        if (!arr) return -1;
        q->seen_keys = arr;
        q->seen_cap = new_cap;
    }
    len = strlen(key);
    copy = (char*)malloc(len + 1);
    if (!copy) return -1;
    memcpy(copy, key, len + 1);
    q->seen_keys[q->seen_count++].key = copy;
    return 0;
}

static inline ptrdiff_t isurus_jobq_find_idx_locked(const isurus_jobq_t* q, uint64_t job_id) {
    size_t i;
    for (i = 0; i < q->job_count; i++) {
        if (q->jobs[i].id == job_id) return (ptrdiff_t)i;
    }
    return -1;
}

static inline void isurus_jobq_remove_idx_locked(isurus_jobq_t* q, size_t idx) {
    free(q->jobs[idx].payload);
    q->jobs[idx].payload = NULL;
    if (idx + 1 < q->job_count) {
        q->jobs[idx] = q->jobs[q->job_count - 1];
    }
    q->job_count--;
}

static inline bool isurus_jobq_better_candidate(const isurus_job_t* a, const isurus_job_t* b) {
    if (a->priority != b->priority) return a->priority > b->priority;
    return a->seq < b->seq;
}

static inline int isurus_jobq_find_next_pending_locked(const isurus_jobq_t* q, int64_t now_ms) {
    int best = -1;
    size_t i;
    for (i = 0; i < q->job_count; i++) {
        const isurus_job_t* j = &q->jobs[i];
        if (j->state != ISURUS_JOB_STATE_PENDING) continue;
        if (j->available_at_ms > now_ms) continue;
        if (best < 0 || isurus_jobq_better_candidate(j, &q->jobs[best])) {
            best = (int)i;
        }
    }
    return best;
}

/* --- Public Job Queue API --- */

static inline isurus_jobq_config_t isurus_jobq_default_config(void) {
    isurus_jobq_config_t cfg;
    cfg.base_backoff_ms      = 100;
    cfg.max_backoff_ms       = 30000;
    cfg.default_lease_ms     = 30000;
    cfg.default_max_attempts = 3;
    cfg.jitter_seed          = 0x517CC1B727220A95ULL;
    cfg.max_active_jobs      = 0;
    cfg.dedup_completed      = true;
    return cfg;
}

static inline int isurus_jobq_init(isurus_jobq_t* q, const isurus_jobq_config_t* cfg) {
    if (!q) return ISURUS_JOB_ERR;
    memset(q, 0, sizeof(*q));
    q->cfg = cfg ? *cfg : isurus_jobq_default_config();
    if (q->cfg.default_max_attempts == 0) q->cfg.default_max_attempts = 1;
    if (q->cfg.default_lease_ms <= 0) q->cfg.default_lease_ms = 30000;
    if (q->cfg.base_backoff_ms < 0) q->cfg.base_backoff_ms = 0;
    if (q->cfg.max_backoff_ms < q->cfg.base_backoff_ms) {
        q->cfg.max_backoff_ms = q->cfg.base_backoff_ms;
    }
    q->rng_state     = q->cfg.jitter_seed ? q->cfg.jitter_seed : 0x9E3779B97F4A7C15ULL;
    q->next_job_id   = 1;
    q->next_lease_id = 1;
    q->next_seq      = 1;

#ifdef _WIN32
    InitializeCriticalSection(&q->mu);
    InitializeConditionVariable(&q->cv);
#else
    if (pthread_mutex_init(&q->mu, NULL) != 0) return ISURUS_JOB_ERR;
    if (pthread_cond_init(&q->cv, NULL) != 0) {
        pthread_mutex_destroy(&q->mu);
        return ISURUS_JOB_ERR;
    }
#endif
    q->init_ok = true;
    return ISURUS_JOB_OK;
}

static inline void isurus_jobq_shutdown(isurus_jobq_t* q) {
    if (!q || !q->init_ok) return;
    isurus_jobq_lock(q);
    q->shutdown = true;
    isurus_jobq_broadcast(q);
    isurus_jobq_unlock(q);
}

static inline void isurus_jobq_destroy(isurus_jobq_t* q) {
    size_t i;
    if (!q || !q->init_ok) return;
    isurus_jobq_lock(q);
    for (i = 0; i < q->job_count; i++) {
        free(q->jobs[i].payload);
    }
    free(q->jobs);
    q->jobs = NULL;
    q->job_count = 0;
    q->job_cap = 0;

    for (i = 0; i < q->seen_count; i++) {
        free(q->seen_keys[i].key);
    }
    free(q->seen_keys);
    q->seen_keys = NULL;
    q->seen_count = 0;
    q->seen_cap = 0;
    isurus_jobq_unlock(q);

#ifdef _WIN32
    DeleteCriticalSection(&q->mu);
#else
    pthread_cond_destroy(&q->cv);
    pthread_mutex_destroy(&q->mu);
#endif
    q->init_ok = false;
}

static inline void isurus_job_lease_free(isurus_job_lease_t* lease) {
    if (!lease) return;
    free(lease->payload);
    lease->payload = NULL;
    lease->payload_len = 0;
}

static inline isurus_job_status_t isurus_jobq_enqueue(isurus_jobq_t* q,
                                                      int32_t priority,
                                                      const char* idempotency_key,
                                                      const void* payload,
                                                      size_t payload_len,
                                                      uint32_t max_attempts,
                                                      int64_t available_at_ms,
                                                      uint64_t* out_job_id) {
    isurus_job_t* j;
    void* buf = NULL;
    size_t key_len = 0;

    if (!q || !q->init_ok) return ISURUS_JOB_ERR;
    if (payload_len > 0 && !payload) return ISURUS_JOB_ERR;
    if (idempotency_key) {
        key_len = strlen(idempotency_key);
        if (key_len >= ISURUS_JOB_MAX_KEY_LEN) return ISURUS_JOB_ERR;
    }

    isurus_jobq_lock(q);
    if (q->shutdown) {
        isurus_jobq_unlock(q);
        return ISURUS_JOB_SHUTDOWN;
    }
    if (idempotency_key && key_len > 0 && isurus_jobq_key_exists_locked(q, idempotency_key)) {
        q->stats_deduped++;
        isurus_jobq_unlock(q);
        return ISURUS_JOB_DUP;
    }
    if (q->cfg.max_active_jobs > 0 && q->job_count >= q->cfg.max_active_jobs) {
        isurus_jobq_unlock(q);
        return ISURUS_JOB_FULL;
    }
    if (payload_len > 0) {
        buf = malloc(payload_len);
        if (!buf) {
            isurus_jobq_unlock(q);
            return ISURUS_JOB_ERR;
        }
        memcpy(buf, payload, payload_len);
    }
    if (q->job_count == q->job_cap) {
        size_t new_cap = (q->job_cap == 0) ? 16 : q->job_cap * 2;
        isurus_job_t* arr = (isurus_job_t*)realloc(q->jobs, new_cap * sizeof(isurus_job_t));
        if (!arr) {
            free(buf);
            isurus_jobq_unlock(q);
            return ISURUS_JOB_ERR;
        }
        q->jobs = arr;
        q->job_cap = new_cap;
    }

    j = &q->jobs[q->job_count++];
    memset(j, 0, sizeof(*j));
    j->id              = q->next_job_id++;
    j->seq             = q->next_seq++;
    j->priority        = priority;
    j->attempts        = 0;
    j->max_attempts    = (max_attempts > 0) ? max_attempts : q->cfg.default_max_attempts;
    j->state           = ISURUS_JOB_STATE_PENDING;
    j->available_at_ms = available_at_ms;
    j->payload         = buf;
    j->payload_len     = payload_len;
    if (idempotency_key && key_len > 0) {
        memcpy(j->idempotency_key, idempotency_key, key_len + 1);
    }

    q->stats_enqueued++;
    if (out_job_id) *out_job_id = j->id;
    isurus_jobq_signal(q);
    isurus_jobq_unlock(q);
    return ISURUS_JOB_OK;
}

static inline isurus_job_status_t isurus_jobq_dequeue_locked(isurus_jobq_t* q,
                                                             int64_t now_ms,
                                                             int64_t lease_ms,
                                                             isurus_job_lease_t* out) {
    int idx;
    isurus_job_t* j;
    void* copy = NULL;

    idx = isurus_jobq_find_next_pending_locked(q, now_ms);
    if (idx < 0) return ISURUS_JOB_EMPTY;

    j = &q->jobs[idx];
    if (j->payload_len > 0 && j->payload) {
        copy = malloc(j->payload_len);
        if (!copy) return ISURUS_JOB_ERR;
        memcpy(copy, j->payload, j->payload_len);
    }

    j->state               = ISURUS_JOB_STATE_LEASED;
    j->attempts           += 1;
    j->lease_id            = q->next_lease_id++;
    j->lease_expires_at_ms = isurus_job_add_ms(
        now_ms, (lease_ms > 0) ? lease_ms : q->cfg.default_lease_ms);

    memset(out, 0, sizeof(*out));
    out->id                  = j->id;
    out->lease_id            = j->lease_id;
    out->priority            = j->priority;
    out->attempts            = j->attempts;
    out->max_attempts        = j->max_attempts;
    out->lease_expires_at_ms = j->lease_expires_at_ms;
    out->payload             = copy;
    out->payload_len         = j->payload_len;
    memcpy(out->idempotency_key, j->idempotency_key, ISURUS_JOB_MAX_KEY_LEN);
    return ISURUS_JOB_OK;
}

static inline isurus_job_status_t isurus_jobq_dequeue(isurus_jobq_t* q,
                                                      int64_t now_ms,
                                                      int64_t lease_ms,
                                                      isurus_job_lease_t* out) {
    isurus_job_status_t st;
    if (!q || !q->init_ok || !out) return ISURUS_JOB_ERR;
    isurus_jobq_lock(q);
    st = isurus_jobq_dequeue_locked(q, now_ms, lease_ms, out);
    isurus_jobq_unlock(q);
    return st;
}

static inline isurus_job_status_t isurus_jobq_dequeue_wait(isurus_jobq_t* q,
                                                           int64_t lease_ms,
                                                           int64_t timeout_ms,
                                                           isurus_job_lease_t* out) {
    int64_t deadline;
    isurus_job_status_t st;
    if (!q || !q->init_ok || !out) return ISURUS_JOB_ERR;
    deadline = (timeout_ms >= 0) ? isurus_job_add_ms(isurus_job_mono_ms(), timeout_ms) : -1;

    isurus_jobq_lock(q);
    for (;;) {
        int64_t now = isurus_job_mono_ms();
        st = isurus_jobq_dequeue_locked(q, now, lease_ms, out);
        if (st == ISURUS_JOB_OK || st == ISURUS_JOB_ERR) {
            isurus_jobq_unlock(q);
            return st;
        }
        if (q->shutdown) {
            isurus_jobq_unlock(q);
            return ISURUS_JOB_SHUTDOWN;
        }
        if (deadline >= 0) {
            int64_t rem = deadline - now;
            if (rem <= 0) {
                isurus_jobq_unlock(q);
                return ISURUS_JOB_EMPTY;
            }
            (void)isurus_jobq_wait_ms(q, rem);
        } else {
            (void)isurus_jobq_wait_ms(q, -1);
        }
    }
}

static inline isurus_job_status_t isurus_jobq_ack(isurus_jobq_t* q,
                                                  uint64_t job_id,
                                                  uint64_t lease_id) {
    ptrdiff_t idx;
    isurus_job_t* j;
    if (!q || !q->init_ok) return ISURUS_JOB_ERR;
    isurus_jobq_lock(q);
    idx = isurus_jobq_find_idx_locked(q, job_id);
    if (idx < 0) {
        isurus_jobq_unlock(q);
        return ISURUS_JOB_NOT_FOUND;
    }
    j = &q->jobs[idx];
    if (j->state != ISURUS_JOB_STATE_LEASED) {
        isurus_jobq_unlock(q);
        return ISURUS_JOB_BAD_STATE;
    }
    if (j->lease_id != lease_id) {
        isurus_jobq_unlock(q);
        return ISURUS_JOB_BAD_LEASE;
    }
    if (j->idempotency_key[0] != '\0' && q->cfg.dedup_completed) {
        (void)isurus_jobq_remember_key_locked(q, j->idempotency_key);
    }
    isurus_jobq_remove_idx_locked(q, (size_t)idx);
    q->stats_completed++;
    isurus_jobq_unlock(q);
    return ISURUS_JOB_OK;
}

static inline isurus_job_status_t isurus_jobq_nack(isurus_jobq_t* q,
                                                   uint64_t job_id,
                                                   uint64_t lease_id,
                                                   int64_t now_ms,
                                                   int64_t* out_backoff_ms) {
    ptrdiff_t idx;
    isurus_job_t* j;
    if (!q || !q->init_ok) return ISURUS_JOB_ERR;
    isurus_jobq_lock(q);
    idx = isurus_jobq_find_idx_locked(q, job_id);
    if (idx < 0) {
        isurus_jobq_unlock(q);
        return ISURUS_JOB_NOT_FOUND;
    }
    j = &q->jobs[idx];
    if (j->state != ISURUS_JOB_STATE_LEASED) {
        isurus_jobq_unlock(q);
        return ISURUS_JOB_BAD_STATE;
    }
    if (j->lease_id != lease_id) {
        isurus_jobq_unlock(q);
        return ISURUS_JOB_BAD_LEASE;
    }

    q->stats_nacked++;
    j->lease_id = 0;
    j->lease_expires_at_ms = 0;

    if (j->attempts >= j->max_attempts) {
        j->state = ISURUS_JOB_STATE_DLQ;
        j->available_at_ms = 0;
        q->stats_dlq_moved++;
        if (out_backoff_ms) *out_backoff_ms = 0;
        isurus_jobq_unlock(q);
        return ISURUS_JOB_DLQ;
    }

    {
        int64_t delay = isurus_job_backoff_ms(
            q->cfg.base_backoff_ms, q->cfg.max_backoff_ms, j->attempts, &q->rng_state);
        j->state = ISURUS_JOB_STATE_PENDING;
        j->available_at_ms = isurus_job_add_ms(now_ms, delay);
        if (out_backoff_ms) *out_backoff_ms = delay;
    }
    isurus_jobq_signal(q);
    isurus_jobq_unlock(q);
    return ISURUS_JOB_OK;
}

static inline isurus_job_status_t isurus_jobq_extend_lease(isurus_jobq_t* q,
                                                           uint64_t job_id,
                                                           uint64_t lease_id,
                                                           int64_t now_ms,
                                                           int64_t extra_ms,
                                                           int64_t* out_expires_at_ms) {
    ptrdiff_t idx;
    isurus_job_t* j;
    int64_t base;
    if (!q || !q->init_ok || extra_ms <= 0) return ISURUS_JOB_ERR;
    isurus_jobq_lock(q);
    idx = isurus_jobq_find_idx_locked(q, job_id);
    if (idx < 0) {
        isurus_jobq_unlock(q);
        return ISURUS_JOB_NOT_FOUND;
    }
    j = &q->jobs[idx];
    if (j->state != ISURUS_JOB_STATE_LEASED) {
        isurus_jobq_unlock(q);
        return ISURUS_JOB_BAD_STATE;
    }
    if (j->lease_id != lease_id) {
        isurus_jobq_unlock(q);
        return ISURUS_JOB_BAD_LEASE;
    }
    base = (j->lease_expires_at_ms > now_ms) ? j->lease_expires_at_ms : now_ms;
    j->lease_expires_at_ms = isurus_job_add_ms(base, extra_ms);
    if (out_expires_at_ms) *out_expires_at_ms = j->lease_expires_at_ms;
    isurus_jobq_unlock(q);
    return ISURUS_JOB_OK;
}

static inline size_t isurus_jobq_requeue_expired_leases(isurus_jobq_t* q, int64_t now_ms) {
    size_t i;
    size_t affected = 0;
    if (!q || !q->init_ok) return 0;
    isurus_jobq_lock(q);
    for (i = 0; i < q->job_count; i++) {
        isurus_job_t* j = &q->jobs[i];
        if (j->state != ISURUS_JOB_STATE_LEASED) continue;
        if (j->lease_expires_at_ms > now_ms) continue;
        j->lease_id = 0;
        j->lease_expires_at_ms = 0;
        if (j->attempts >= j->max_attempts) {
            j->state = ISURUS_JOB_STATE_DLQ;
            j->available_at_ms = 0;
            q->stats_dlq_moved++;
        } else {
            j->state = ISURUS_JOB_STATE_PENDING;
            j->available_at_ms = now_ms;
            q->stats_expired_requeued++;
        }
        affected++;
    }
    if (affected > 0) isurus_jobq_broadcast(q);
    isurus_jobq_unlock(q);
    return affected;
}

static inline size_t isurus_jobq_dlq_count(isurus_jobq_t* q) {
    size_t i;
    size_t count = 0;
    if (!q || !q->init_ok) return 0;
    isurus_jobq_lock(q);
    for (i = 0; i < q->job_count; i++) {
        if (q->jobs[i].state == ISURUS_JOB_STATE_DLQ) count++;
    }
    isurus_jobq_unlock(q);
    return count;
}

static inline size_t isurus_jobq_dlq_list(isurus_jobq_t* q, uint64_t* out_ids, size_t cap) {
    size_t i;
    size_t count = 0;
    if (!q || !q->init_ok || !out_ids || cap == 0) return 0;
    isurus_jobq_lock(q);
    for (i = 0; i < q->job_count && count < cap; i++) {
        if (q->jobs[i].state == ISURUS_JOB_STATE_DLQ) {
            out_ids[count++] = q->jobs[i].id;
        }
    }
    isurus_jobq_unlock(q);
    return count;
}

static inline isurus_job_status_t isurus_jobq_dlq_requeue(isurus_jobq_t* q,
                                                          uint64_t job_id,
                                                          int64_t now_ms) {
    ptrdiff_t idx;
    isurus_job_t* j;
    if (!q || !q->init_ok) return ISURUS_JOB_ERR;
    isurus_jobq_lock(q);
    idx = isurus_jobq_find_idx_locked(q, job_id);
    if (idx < 0) {
        isurus_jobq_unlock(q);
        return ISURUS_JOB_NOT_FOUND;
    }
    j = &q->jobs[idx];
    if (j->state != ISURUS_JOB_STATE_DLQ) {
        isurus_jobq_unlock(q);
        return ISURUS_JOB_BAD_STATE;
    }
    j->state               = ISURUS_JOB_STATE_PENDING;
    j->attempts            = 0;
    j->lease_id            = 0;
    j->lease_expires_at_ms = 0;
    j->available_at_ms     = now_ms;
    j->seq                 = q->next_seq++;
    q->stats_dlq_requeued++;
    isurus_jobq_signal(q);
    isurus_jobq_unlock(q);
    return ISURUS_JOB_OK;
}

static inline void isurus_jobq_stats(isurus_jobq_t* q, isurus_jobq_stats_t* out) {
    size_t i;
    if (!q || !q->init_ok || !out) return;
    memset(out, 0, sizeof(*out));
    isurus_jobq_lock(q);
    for (i = 0; i < q->job_count; i++) {
        switch (q->jobs[i].state) {
            case ISURUS_JOB_STATE_PENDING: out->pending++; break;
            case ISURUS_JOB_STATE_LEASED:  out->leased++;  break;
            case ISURUS_JOB_STATE_DLQ:     out->dlq++;     break;
            default: break;
        }
    }
    out->enqueued         = q->stats_enqueued;
    out->completed        = q->stats_completed;
    out->deduped          = q->stats_deduped;
    out->nacked           = q->stats_nacked;
    out->expired_requeued = q->stats_expired_requeued;
    out->dlq_moved        = q->stats_dlq_moved;
    out->dlq_requeued     = q->stats_dlq_requeued;
    isurus_jobq_unlock(q);
}

/* --- 5-Field POSIX/UTC Cron Expression Parser & Scheduler --- */

typedef struct {
    uint64_t minutes;  /* bits 0..59 */
    uint32_t hours;    /* bits 0..23 */
    uint32_t dom;      /* bits 1..31 */
    uint16_t months;   /* bits 1..12 */
    uint8_t  dow;      /* bits 0..6 (0 = Sunday) */
    bool     dom_wild; /* true if dom field started with '*' */
    bool     dow_wild; /* true if dow field started with '*' */
} isurus_cron_t;

static inline bool isurus_cron_is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static inline bool isurus_cron_is_digit(char c) {
    return c >= '0' && c <= '9';
}

static inline int isurus_cron_parse_uint(const char** p, int* out) {
    int val = 0;
    int digits = 0;
    while (isurus_cron_is_digit(**p)) {
        val = val * 10 + (**p - '0');
        if (val > 1000) return -1;
        (*p)++;
        digits++;
    }
    if (digits == 0) return -1;
    *out = val;
    return 0;
}

static inline int isurus_cron_parse_field(const char* tok,
                                          int min_val,
                                          int max_val,
                                          bool is_dow,
                                          uint64_t* out_mask,
                                          bool* out_wild) {
    const char* p = tok;
    uint64_t mask = 0;
    bool wild = false;

    if (!tok || *tok == '\0') return -1;
    if (*p == '*') wild = true;

    for (;;) {
        int start = 0;
        int end = 0;
        int step = 1;
        int v;

        if (*p == '*') {
            p++;
            start = min_val;
            end = is_dow ? 6 : max_val;
            if (*p == '-') return -1;
        } else {
            if (isurus_cron_parse_uint(&p, &start) != 0) return -1;
            if (start < min_val || start > max_val) return -1;
            if (*p == '-') {
                p++;
                if (isurus_cron_parse_uint(&p, &end) != 0) return -1;
                if (end < min_val || end > max_val || end < start) return -1;
            } else if (*p == '/') {
                end = max_val;
            } else {
                end = start;
            }
        }

        if (*p == '/') {
            p++;
            if (isurus_cron_parse_uint(&p, &step) != 0 || step <= 0) return -1;
        }

        for (v = start; v <= end; v += step) {
            int bit = (is_dow && v == 7) ? 0 : v;
            mask |= (1ULL << (unsigned)bit);
        }

        if (*p == '\0') break;
        if (*p != ',') return -1;
        p++;
        if (*p == '\0') return -1;
    }

    if (mask == 0) return -1;
    *out_mask = mask;
    if (out_wild) *out_wild = wild;
    return 0;
}

static inline int isurus_cron_parse(const char* expr, isurus_cron_t* out) {
    char fields[5][64];
    const char* p;
    int f;
    uint64_t mask;
    bool wild;

    if (!expr || !out) return -1;
    memset(out, 0, sizeof(*out));

    p = expr;
    for (f = 0; f < 5; f++) {
        size_t len = 0;
        while (*p && isurus_cron_is_space(*p)) p++;
        if (!*p) return -1;
        while (*p && !isurus_cron_is_space(*p)) {
            if (len >= sizeof(fields[0]) - 1) return -1;
            fields[f][len++] = *p++;
        }
        fields[f][len] = '\0';
    }
    while (*p && isurus_cron_is_space(*p)) p++;
    if (*p != '\0') return -1; /* More than 5 fields. */

    if (isurus_cron_parse_field(fields[0], 0, 59, false, &mask, NULL) != 0) return -1;
    out->minutes = mask;

    if (isurus_cron_parse_field(fields[1], 0, 23, false, &mask, NULL) != 0) return -1;
    out->hours = (uint32_t)mask;

    if (isurus_cron_parse_field(fields[2], 1, 31, false, &mask, &wild) != 0) return -1;
    out->dom = (uint32_t)mask;
    out->dom_wild = wild;

    if (isurus_cron_parse_field(fields[3], 1, 12, false, &mask, NULL) != 0) return -1;
    out->months = (uint16_t)mask;

    if (isurus_cron_parse_field(fields[4], 0, 7, true, &mask, &wild) != 0) return -1;
    out->dow = (uint8_t)mask;
    out->dow_wild = wild;

    return 0;
}

static inline bool isurus_cron_is_leap_year(int64_t y) {
    return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

static inline int isurus_cron_days_in_month(int64_t y, int m) {
    static const int dim[13] = { 0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (m == 2 && isurus_cron_is_leap_year(y)) return 29;
    return dim[m];
}

/* Howard Hinnant's Gregorian calendar conversions (exact, TZ-independent). */
static inline int64_t isurus_cron_days_from_civil(int64_t y, unsigned m, unsigned d) {
    int64_t era;
    unsigned yoe, doy, doe;
    y -= (m <= 2);
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = (unsigned)(y - era * 400);
    doy = (153U * (m + (m > 2 ? (unsigned)-3 : 9U)) + 2U) / 5U + d - 1U;
    doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
    return era * 146097LL + (int64_t)doe - 719468LL;
}

static inline void isurus_cron_civil_from_days(int64_t z, int64_t* out_y, int* out_m, int* out_d) {
    int64_t era;
    unsigned doe, yoe, doy, mp;
    z += 719468LL;
    era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    doe = (unsigned)(z - era * 146097LL);
    yoe = (doe - doe / 1460U + doe / 36524U - doe / 146096U) / 365U;
    *out_y = (int64_t)yoe + era * 400LL;
    doy = doe - (365U * yoe + yoe / 4U - yoe / 100U);
    mp = (5U * doy + 2U) / 153U;
    *out_d = (int)(doy - (153U * mp + 2U) / 5U + 1U);
    *out_m = (int)(mp + (mp < 10U ? 3U : (unsigned)-9));
    *out_y += (*out_m <= 2);
}

static inline int isurus_cron_dow_from_days(int64_t z) {
    /* 1970-01-01 (z = 0) was Thursday (4). */
    int64_t r = (z + 4LL) % 7LL;
    if (r < 0) r += 7LL;
    return (int)r;
}

static inline bool isurus_cron_day_matches(const isurus_cron_t* cron, int d, int dow) {
    bool dom_ok = ((cron->dom >> (unsigned)d) & 1U) != 0;
    bool dow_ok = ((cron->dow >> (unsigned)dow) & 1U) != 0;
    if (cron->dom_wild && cron->dow_wild) return dom_ok && dow_ok;
    if (!cron->dom_wild && !cron->dow_wild) return dom_ok || dow_ok;
    return cron->dom_wild ? dow_ok : dom_ok;
}

/*
 * Computes the next UTC fire time strictly after after_epoch_s (truncated to
 * whole minutes). Searches up to 400 years ahead to handle Feb 29 + weekday
 * combinations including century non-leap years.
 */
static inline int isurus_cron_next_utc(const isurus_cron_t* cron,
                                       int64_t after_epoch_s,
                                       int64_t* out_epoch_s) {
    int64_t start_min;
    int64_t days;
    int64_t sod;
    int64_t y, max_y;
    int m, d, hour, min;

    if (!cron || !out_epoch_s) return -1;
    if (cron->minutes == 0 || cron->hours == 0 || cron->dom == 0 ||
        cron->months == 0 || cron->dow == 0) {
        return -1;
    }

    if (after_epoch_s >= 0) {
        start_min = after_epoch_s / 60LL + 1LL;
    } else {
        start_min = (after_epoch_s - 59LL) / 60LL + 1LL;
    }

    days = (start_min >= 0) ? (start_min / 1440LL) : ((start_min - 1439LL) / 1440LL);
    sod  = start_min - days * 1440LL;
    hour = (int)(sod / 60LL);
    min  = (int)(sod % 60LL);
    isurus_cron_civil_from_days(days, &y, &m, &d);
    max_y = y + 400LL;

    while (y <= max_y) {
        if (((cron->months >> (unsigned)m) & 1U) == 0) {
            m++;
            if (m > 12) { m = 1; y++; }
            d = 1; hour = 0; min = 0;
            continue;
        }

        if (d > isurus_cron_days_in_month(y, m)) {
            m++;
            if (m > 12) { m = 1; y++; }
            d = 1; hour = 0; min = 0;
            continue;
        }

        {
            int64_t z = isurus_cron_days_from_civil(y, (unsigned)m, (unsigned)d);
            int dow = isurus_cron_dow_from_days(z);
            if (!isurus_cron_day_matches(cron, d, dow)) {
                d++;
                hour = 0; min = 0;
                continue;
            }

            if (((cron->hours >> (unsigned)hour) & 1U) == 0) {
                hour++;
                min = 0;
                if (hour >= 24) { d++; hour = 0; }
                continue;
            }

            while (min < 60 && ((cron->minutes >> (unsigned)min) & 1ULL) == 0) {
                min++;
            }
            if (min >= 60) {
                hour++;
                min = 0;
                if (hour >= 24) { d++; hour = 0; }
                continue;
            }

            *out_epoch_s = z * 86400LL + (int64_t)hour * 3600LL + (int64_t)min * 60LL;
            return 0;
        }
    }

    return -1;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_JOBS_H */
