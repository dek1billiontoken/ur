#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#include "isurus_rt.h"

static void sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

typedef struct {
    isurus_cancel_token* tok;
    int saw_cancel;
} worker_ctx;

static void* worker_poll_fn(void* arg) {
    worker_ctx* ctx = (worker_ctx*)arg;
    int64_t start = isurus_mono_ms();
    while (!isurus_cancel_is_cancelled(ctx->tok)) {
        if (isurus_mono_ms() - start > 5000) {
            ctx->saw_cancel = 0;
            return NULL;
        }
        sleep_ms(1);
    }
    ctx->saw_cancel = 1;
    return NULL;
}

static void* trigger_after_delay_fn(void* arg) {
    isurus_cancel_token* tok = (isurus_cancel_token*)arg;
    sleep_ms(20);
    isurus_cancel_trigger(tok);
    return NULL;
}

int main(void) {
    /* 1. NULL safety */
    isurus_cancel_init(NULL);
    isurus_cancel_init_deadline(NULL, 50);
    isurus_cancel_trigger(NULL);
    assert(isurus_cancel_is_cancelled(NULL) == 0);

    /* 2. Manual init / trigger / const check */
    isurus_cancel_token tok;
    isurus_cancel_init(&tok);
    assert(tok.deadline_ms == 0);
    assert(isurus_cancel_is_cancelled(&tok) == 0);
    isurus_cancel_trigger(&tok);
    const isurus_cancel_token* ctok = &tok;
    assert(isurus_cancel_is_cancelled(ctok) == 1);
    /* Re-init resets cancelled flag and deadline */
    isurus_cancel_init(&tok);
    assert(isurus_cancel_is_cancelled(&tok) == 0);

    /* 3. Non-positive timeout means no deadline */
    isurus_cancel_init_deadline(&tok, 0);
    assert(tok.deadline_ms == 0);
    assert(isurus_cancel_is_cancelled(&tok) == 0);
    isurus_cancel_init_deadline(&tok, -10);
    assert(tok.deadline_ms == 0);
    assert(isurus_cancel_is_cancelled(&tok) == 0);

    /* 4. Positive deadline expires monotonically */
    isurus_cancel_init_deadline(&tok, 40);
    assert(tok.deadline_ms > 0);
    assert(isurus_cancel_is_cancelled(&tok) == 0);
    sleep_ms(55);
    assert(isurus_cancel_is_cancelled(&tok) == 1);

    /* 5. Overflow saturation guard */
    isurus_cancel_init_deadline(&tok, INT64_MAX);
    assert(tok.deadline_ms == INT64_MAX);
    assert(isurus_cancel_is_cancelled(&tok) == 0);

    /* 6. Multi-thread cancel test: 4 reader threads + 1 delayed trigger thread */
    isurus_cancel_token mt_tok;
    isurus_cancel_init(&mt_tok);
    pthread_t workers[4];
    worker_ctx ctxs[4];
    for (int i = 0; i < 4; i++) {
        ctxs[i].tok = &mt_tok;
        ctxs[i].saw_cancel = 0;
        assert(pthread_create(&workers[i], NULL, worker_poll_fn, &ctxs[i]) == 0);
    }
    pthread_t trigger_t;
    assert(pthread_create(&trigger_t, NULL, trigger_after_delay_fn, &mt_tok) == 0);
    assert(pthread_join(trigger_t, NULL) == 0);
    for (int i = 0; i < 4; i++) {
        assert(pthread_join(workers[i], NULL) == 0);
        assert(ctxs[i].saw_cancel == 1);
    }
    assert(isurus_cancel_is_cancelled(&mt_tok) == 1);

    /* 7. Multi-thread manual trigger overrides long deadline */
    isurus_cancel_token dt_tok;
    isurus_cancel_init_deadline(&dt_tok, 60000);
    worker_ctx dctx;
    dctx.tok = &dt_tok;
    dctx.saw_cancel = 0;
    pthread_t w, tr;
    assert(pthread_create(&w, NULL, worker_poll_fn, &dctx) == 0);
    assert(pthread_create(&tr, NULL, trigger_after_delay_fn, &dt_tok) == 0);
    assert(pthread_join(tr, NULL) == 0);
    assert(pthread_join(w, NULL) == 0);
    assert(dctx.saw_cancel == 1);

    printf("ALL CANCEL TOKEN TESTS PASSED\n");
    return 0;
}
