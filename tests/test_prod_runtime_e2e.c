/* Integrated Production Runtime E2E Test Suite (Wave 2 #17)
 *
 * Exercises all five Wave-1 production runtime headers together in one
 * strict ISO C99 multi-threaded executable under ASan + UBSan:
 *   1. runtime/isurus_shutdown.h       (lifecycle, in-flight drain, ordered hooks)
 *   2. runtime/isurus_scheduler.h      (4 workers, max queue 16, backpressure)
 *   3. runtime/isurus_ws_full.h        (RFC 6455 handshake, masked text, Ping->Pong, 1001 Close)
 *   4. runtime/isurus_crypto_audited.h (Monocypher XChaCha20-Poly1305, BLAKE2b, Argon2id)
 *   5. runtime/isurus_heap_prof.h      (thread-safe alloc/free/leak verification)
 */

#include "isurus_shutdown.h"
#include "isurus_scheduler.h"
#include "isurus_ws_full.h"
#include "isurus_crypto_audited.h"
#ifndef ISURUS_HEAP_PROF_THREADSAFE
#define ISURUS_HEAP_PROF_THREADSAFE 1
#endif
#include "isurus_heap_prof.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#define E2E_SLEEP_MS(ms) Sleep((DWORD)(ms))
#else
#include <pthread.h>
#include <time.h>
static void e2e_sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000);
    ts.tv_nsec = (long)((ms % 1000) * 1000000L);
    (void)nanosleep(&ts, NULL);
}
#define E2E_SLEEP_MS(ms) e2e_sleep_ms(ms)
#endif

#define E2E_WORKERS        4U
#define E2E_MAX_QUEUE      16U
#define E2E_NORMAL_JOBS    24U
#define E2E_BURST_HOLD_MS  80
#define E2E_MAX_HOOK_LOG   8

/* Shared synchronization for deterministic burst backpressure testing. */
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    size_t          workers_ready;
    int             release;
} e2e_gate_t;

static void e2e_gate_init(e2e_gate_t* g) {
    int rc = pthread_mutex_init(&g->mu, NULL);
    assert(rc == 0);
    rc = pthread_cond_init(&g->cv, NULL);
    assert(rc == 0);
    g->workers_ready = 0;
    g->release = 0;
}

static void e2e_gate_destroy(e2e_gate_t* g) {
    (void)pthread_cond_destroy(&g->cv);
    (void)pthread_mutex_destroy(&g->mu);
}

static void e2e_gate_wait(e2e_gate_t* g) {
    pthread_mutex_lock(&g->mu);
    g->workers_ready++;
    pthread_cond_broadcast(&g->cv);
    while (!g->release) {
        pthread_cond_wait(&g->cv, &g->mu);
    }
    pthread_mutex_unlock(&g->mu);
}

static void e2e_gate_wait_for_n(e2e_gate_t* g, size_t n) {
    pthread_mutex_lock(&g->mu);
    while (g->workers_ready < n) {
        pthread_cond_wait(&g->cv, &g->mu);
    }
    pthread_mutex_unlock(&g->mu);
}

static void e2e_gate_open(e2e_gate_t* g) {
    pthread_mutex_lock(&g->mu);
    g->release = 1;
    pthread_cond_broadcast(&g->cv);
    pthread_mutex_unlock(&g->mu);
}

/* Shared E2E environment. */
typedef struct {
    isurus_shutdown_t*              shutdown;
    isurus_scheduler*               sched;
    isurus_crypto_kdf_argon2_params argon2_params;
    uint8_t                         argon2_salt[16];
    uint8_t                         argon2_expected[32];
    const uint8_t*                  password;
    uint32_t                        password_len;

    pthread_mutex_t                 stats_mu;
    size_t                          jobs_completed;
    size_t                          jobs_rejected_shutdown;
    size_t                          burst_jobs_completed;

    /* Hook ordering ledger. */
    int                             hook_log[E2E_MAX_HOOK_LOG];
    size_t                          hook_log_len;

    /* Active server/client WS pair closed with 1001 during shutdown hook. */
    isurus_wsf_conn                 active_server_ws;
    isurus_wsf_conn                 active_client_ws;
    int                             ws_1001_sent_and_verified;
    int                             sched_shutdown_hook_ran;
    int                             final_audit_hook_ran;
} e2e_env_t;

typedef struct {
    e2e_env_t*  env;
    uint32_t    job_id;
    int         is_gate_holder;
    int         is_burst_job;
    e2e_gate_t* gate;
} e2e_job_t;

/* Deterministic non-zero nonce/key/mask derivation per job. */
static void e2e_fill_bytes(uint8_t* out, size_t len, uint32_t seed, uint8_t domain) {
    for (size_t i = 0; i < len; i++) {
        out[i] = (uint8_t)((seed * 31U + (uint32_t)i * 17U + domain) & 0xFFU);
    }
}

/* Worker task: runs full WS + crypto + heap-prof pipeline inside shutdown guard. */
static void e2e_worker_task(void* arg, const isurus_cancel_token* cancel_tok) {
    e2e_job_t* job = (e2e_job_t*)arg;
    e2e_env_t* env = job->env;
    int entered = 0;

    if (cancel_tok && isurus_cancel_is_cancelled(cancel_tok)) {
        ISURUS_HP_FREE(job);
        return;
    }

    if (job->is_gate_holder && job->gate) {
        entered = isurus_shutdown_enter(env->shutdown) ? 1 : 0;
        assert(entered == 1);
        e2e_gate_wait(job->gate);
    } else if (!job->is_burst_job) {
        entered = isurus_shutdown_enter(env->shutdown) ? 1 : 0;
        if (!entered) {
            pthread_mutex_lock(&env->stats_mu);
            env->jobs_rejected_shutdown++;
            pthread_mutex_unlock(&env->stats_mu);
            ISURUS_HP_FREE(job);
            return;
        }
    } else {
        /* Burst jobs are entered before submit (so shutdown drains them). */
        entered = 1;
    }

    /* Heap-profiled per-job scratch workspace. */
    uint8_t* ws_wire = (uint8_t*)ISURUS_HP_MALLOC(512U, "ws_wire_buf");
    uint8_t* reply_buf = (uint8_t*)ISURUS_HP_MALLOC(512U, "ws_reply_buf");
    char* req_hdr = (char*)ISURUS_HP_CALLOC(1U, 512U, "ws_req_hdr");
    char* resp_hdr = (char*)ISURUS_HP_CALLOC(1U, 512U, "ws_resp_hdr");
    assert(ws_wire && reply_buf && req_hdr && resp_hdr);

    /* 1. RFC 6455 WebSocket Opening Handshake (client <-> server). */
    uint8_t ws_nonce[16];
    char client_key[25];
    char parsed_key[64];
    size_t req_len = 0, resp_len = 0;
    e2e_fill_bytes(ws_nonce, sizeof(ws_nonce), job->job_id, 0x11U);
    assert(isurus_wsf_generate_key(ws_nonce, client_key) == ISURUS_WSF_OK);
    assert(isurus_wsf_build_client_handshake("api.isurus.local", "/v1/stream",
                                             client_key, req_hdr, 512U, &req_len) == ISURUS_WSF_OK);
    assert(isurus_wsf_parse_client_handshake(req_hdr, req_len, parsed_key) == ISURUS_WSF_OK);
    assert(strcmp(client_key, parsed_key) == 0);
    assert(isurus_wsf_build_server_handshake(parsed_key, resp_hdr, 512U, &resp_len) == ISURUS_WSF_OK);
    assert(isurus_wsf_verify_server_handshake(resp_hdr, resp_len, client_key) == ISURUS_WSF_OK);

    /* 2. Masked Text Frame Decode (client -> server). */
    isurus_wsf_conn server_conn;
    isurus_wsf_conn client_conn;
    isurus_wsf_conn_init(&server_conn, ISURUS_WSF_ROLE_SERVER, 4096U);
    isurus_wsf_conn_init(&client_conn, ISURUS_WSF_ROLE_CLIENT, 4096U);

    char payload_text[64];
    int plen = snprintf(payload_text, sizeof(payload_text),
                        "{\"job\":%u,\"op\":\"e2e\"}", (unsigned)job->job_id);
    assert(plen > 0 && (size_t)plen < sizeof(payload_text));

    uint8_t mask[4];
    e2e_fill_bytes(mask, sizeof(mask), job->job_id, 0x22U);
    size_t frame_len = 0;
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_TEXT, true, true, mask,
                                   (const uint8_t*)payload_text, (size_t)plen,
                                   ws_wire, 512U, &frame_len) == ISURUS_WSF_OK);

    isurus_wsf_event ev;
    assert(isurus_wsf_conn_feed(&server_conn, ws_wire, frame_len,
                                NULL, reply_buf, 512U, &ev) == ISURUS_WSF_OK);
    assert(ev.type == ISURUS_WSF_EVENT_MESSAGE);
    assert(ev.opcode == ISURUS_WSF_OP_TEXT);
    assert(ev.data != NULL);
    assert(ev.data_len == (size_t)plen);
    assert(memcmp(ev.data, payload_text, (size_t)plen) == 0);
    assert(ev.bytes_consumed == frame_len);

    /* 3. Ping -> Pong Reply (client sends masked Ping, server auto-replies Pong). */
    const uint8_t ping_payload[] = "hb";
    uint8_t ping_mask[4];
    e2e_fill_bytes(ping_mask, sizeof(ping_mask), job->job_id, 0x33U);
    size_t ping_len = 0;
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_PING, true, true, ping_mask,
                                   ping_payload, 2U, ws_wire, 512U, &ping_len) == ISURUS_WSF_OK);

    isurus_wsf_event ping_ev;
    assert(isurus_wsf_conn_feed(&server_conn, ws_wire, ping_len,
                                NULL, reply_buf, 512U, &ping_ev) == ISURUS_WSF_OK);
    assert(ping_ev.type == ISURUS_WSF_EVENT_PING);
    assert(ping_ev.reply_len > 0U);

    isurus_wsf_event pong_ev;
    assert(isurus_wsf_conn_feed(&client_conn, reply_buf, ping_ev.reply_len,
                                NULL, NULL, 0U, &pong_ev) == ISURUS_WSF_OK);
    assert(pong_ev.type == ISURUS_WSF_EVENT_PONG);

    /* 4. Audited Monocypher XChaCha20-Poly1305 Encrypt/Decrypt on WS payload. */
    uint8_t key[ISURUS_AEAD_KEY_LEN];
    uint8_t nonce[ISURUS_AEAD_NONCE_LEN];
    uint8_t mac[ISURUS_AEAD_TAG_LEN];
    const uint8_t ad[] = "isurus-e2e-v1";
    e2e_fill_bytes(key, sizeof(key), job->job_id, 0x44U);
    e2e_fill_bytes(nonce, sizeof(nonce), job->job_id, 0x55U);

    uint8_t* ct = (uint8_t*)ISURUS_HP_MALLOC(ev.data_len, "aead_ct");
    uint8_t* pt = (uint8_t*)ISURUS_HP_MALLOC(ev.data_len, "aead_pt");
    assert(ct && pt);

    assert(isurus_audited_aead_encrypt(ct, mac, key, nonce,
                                       ad, sizeof(ad) - 1U,
                                       ev.data, ev.data_len) == ISURUS_CRYPTO_OK);
    assert(isurus_audited_aead_decrypt(pt, mac, key, nonce,
                                       ad, sizeof(ad) - 1U,
                                       ct, ev.data_len) == ISURUS_CRYPTO_OK);
    assert(isurus_audited_ct_eq(pt, ev.data, ev.data_len) == 0);

    /* Tamper check: flipping a MAC byte must fail closed and wipe pt. */
    uint8_t bad_mac[ISURUS_AEAD_TAG_LEN];
    memcpy(bad_mac, mac, sizeof(bad_mac));
    bad_mac[0] ^= 0xFFU;
    assert(isurus_audited_aead_decrypt(pt, bad_mac, key, nonce,
                                       ad, sizeof(ad) - 1U,
                                       ct, ev.data_len) == ISURUS_CRYPTO_ERR_AUTH);

    /* 5. BLAKE2b-256 Digest (keyed). */
    uint8_t digest_a[ISURUS_BLAKE2B_256_LEN];
    uint8_t digest_b[ISURUS_BLAKE2B_256_LEN];
    isurus_audited_blake2b_256(digest_a, ct, ev.data_len, key, sizeof(key));
    assert(isurus_audited_blake2b_keyed(digest_b, sizeof(digest_b),
                                        key, sizeof(key),
                                        ct, ev.data_len) == ISURUS_CRYPTO_OK);
    assert(isurus_audited_ct_eq(digest_a, digest_b, ISURUS_BLAKE2B_256_LEN) == 0);

    /* 6. Argon2id Verify (valid password succeeds, wrong password rejected). */
    assert(isurus_crypto_kdf_argon2_verify(env->argon2_expected,
                                           sizeof(env->argon2_expected),
                                           env->password, env->password_len,
                                           env->argon2_salt, sizeof(env->argon2_salt),
                                           &env->argon2_params) == ISURUS_CRYPTO_OK);
    const uint8_t wrong_pw[] = "wrong-password";
    assert(isurus_crypto_kdf_argon2_verify(env->argon2_expected,
                                           sizeof(env->argon2_expected),
                                           wrong_pw, (uint32_t)(sizeof(wrong_pw) - 1U),
                                           env->argon2_salt, sizeof(env->argon2_salt),
                                           &env->argon2_params) == ISURUS_CRYPTO_ERR_AUTH);

    /* Zeroize secret key material and free all per-job resources. */
    isurus_audited_zeroize(key, sizeof(key));
    isurus_audited_zeroize(nonce, sizeof(nonce));
    isurus_audited_zeroize(pt, ev.data_len);
    free(ev.data);
    isurus_wsf_conn_free(&server_conn);
    isurus_wsf_conn_free(&client_conn);
    ISURUS_HP_FREE(ct);
    ISURUS_HP_FREE(pt);
    ISURUS_HP_FREE(ws_wire);
    ISURUS_HP_FREE(reply_buf);
    ISURUS_HP_FREE(req_hdr);
    ISURUS_HP_FREE(resp_hdr);

    if (job->is_burst_job) {
        /* Hold slightly so shutdown drain visibly waits for in-flight work. */
        E2E_SLEEP_MS(E2E_BURST_HOLD_MS);
    }

    pthread_mutex_lock(&env->stats_mu);
    env->jobs_completed++;
    if (job->is_burst_job) {
        env->burst_jobs_completed++;
    }
    pthread_mutex_unlock(&env->stats_mu);

    ISURUS_HP_FREE(job);
    if (entered) {
        isurus_shutdown_leave(env->shutdown);
    }
}

/* Ordered Shutdown Hook #1 (priority 10): send WS 1001 Going Away close frame. */
static void hook_ws_going_away(void* ctx) {
    e2e_env_t* env = (e2e_env_t*)ctx;
    uint8_t* close_wire = (uint8_t*)ISURUS_HP_MALLOC(256U, "ws_close_wire");
    uint8_t* echo_wire = (uint8_t*)ISURUS_HP_MALLOC(256U, "ws_close_echo");
    assert(close_wire && echo_wire);

    size_t close_len = 0;
    const char* reason = "server shutting down";
    assert(isurus_wsf_conn_initiate_close(&env->active_server_ws,
                                          ISURUS_WSF_CLOSE_GOING_AWAY,
                                          reason, NULL,
                                          close_wire, 256U, &close_len) == ISURUS_WSF_OK);
    assert(env->active_server_ws.state == ISURUS_WSF_STATE_CLOSING_SENT);

    const uint8_t client_reply_mask[4] = { 0xA1U, 0xB2U, 0xC3U, 0xD4U };
    isurus_wsf_event client_ev;
    assert(isurus_wsf_conn_feed(&env->active_client_ws,
                                close_wire, close_len,
                                client_reply_mask, echo_wire, 256U, &client_ev) == ISURUS_WSF_OK);
    assert(client_ev.reply_len > 0U);
    assert(client_ev.type == ISURUS_WSF_EVENT_CLOSE);
    assert(client_ev.close_code == ISURUS_WSF_CLOSE_GOING_AWAY);
    assert(strcmp(client_ev.close_reason, reason) == 0);
    assert(env->active_client_ws.state == ISURUS_WSF_STATE_CLOSED);

    isurus_wsf_conn_free(&env->active_server_ws);
    isurus_wsf_conn_free(&env->active_client_ws);
    ISURUS_HP_FREE(close_wire);
    ISURUS_HP_FREE(echo_wire);

    env->ws_1001_sent_and_verified = 1;
    assert(env->hook_log_len < E2E_MAX_HOOK_LOG);
    env->hook_log[env->hook_log_len++] = 10;
}

/* Ordered Shutdown Hook #2 (priority 50): shut down scheduler and verify rejections. */
static void hook_scheduler_shutdown(void* ctx) {
    e2e_env_t* env = (e2e_env_t*)ctx;
    assert(isurus_sched_shutdown(env->sched) == ISURUS_SCHED_OK);

    /* Submitting after shutdown must return ISURUS_SCHED_SHUTDOWN. */
    assert(isurus_sched_submit(env->sched, e2e_worker_task, NULL) == ISURUS_SCHED_SHUTDOWN);

    env->sched_shutdown_hook_ran = 1;
    assert(env->hook_log_len < E2E_MAX_HOOK_LOG);
    env->hook_log[env->hook_log_len++] = 50;
}

/* Ordered Shutdown Hook #3 (priority 90): record final ordering marker. */
static void hook_final_audit(void* ctx) {
    e2e_env_t* env = (e2e_env_t*)ctx;
    env->final_audit_hook_ran = 1;
    assert(env->hook_log_len < E2E_MAX_HOOK_LOG);
    env->hook_log[env->hook_log_len++] = 90;
}

int main(void) {
    printf("[e2e] Starting integrated production runtime E2E suite...\n");

    /* 1. Initialize heap profiler, shutdown controller, and bounded scheduler (4w, q=16). */
    isurus_hp_reset();

    isurus_shutdown_t sd;
    assert(isurus_shutdown_init(&sd) == 0);
    assert(isurus_shutdown_is_accepting(&sd));

    isurus_scheduler* sched = isurus_sched_create(E2E_WORKERS, E2E_MAX_QUEUE);
    assert(sched != NULL);

    e2e_env_t env;
    memset(&env, 0, sizeof(env));
    env.shutdown = &sd;
    env.sched = sched;
    assert(pthread_mutex_init(&env.stats_mu, NULL) == 0);

    /* Precompute expected Argon2id hash once for worker verification. */
    env.argon2_params.algorithm = ISURUS_ARGON2_ID;
    env.argon2_params.nb_blocks = 8U;
    env.argon2_params.nb_passes = 1U;
    env.argon2_params.nb_lanes  = 1U;
    e2e_fill_bytes(env.argon2_salt, sizeof(env.argon2_salt), 0xCAFEU, 0x77U);
    env.password = (const uint8_t*)"isurus-prod-runtime-secret";
    env.password_len = (uint32_t)strlen((const char*)env.password);
    assert(isurus_crypto_kdf_argon2(env.argon2_expected, sizeof(env.argon2_expected),
                                    env.password, env.password_len,
                                    env.argon2_salt, sizeof(env.argon2_salt),
                                    &env.argon2_params) == ISURUS_CRYPTO_OK);

    /* Initialize active WS pair to be closed with 1001 Going Away on shutdown. */
    isurus_wsf_conn_init(&env.active_server_ws, ISURUS_WSF_ROLE_SERVER, 4096U);
    isurus_wsf_conn_init(&env.active_client_ws, ISURUS_WSF_ROLE_CLIENT, 4096U);

    /* Register shutdown hooks intentionally out of priority order to verify sorting. */
    assert(isurus_shutdown_register_hook(&sd, hook_final_audit, &env, 90, "final_audit") == 0);
    assert(isurus_shutdown_register_hook(&sd, hook_scheduler_shutdown, &env, 50, "sched_shutdown") == 0);
    assert(isurus_shutdown_register_hook(&sd, hook_ws_going_away, &env, 10, "ws_1001_close") == 0);

    /* 2. Dispatch normal concurrent E2E batch across all 4 workers. */
    for (uint32_t i = 0; i < E2E_NORMAL_JOBS; i++) {
        e2e_job_t* job = (e2e_job_t*)ISURUS_HP_CALLOC(1U, sizeof(e2e_job_t), "e2e_job");
        assert(job != NULL);
        job->env = &env;
        job->job_id = i + 1U;
        isurus_sched_status st = isurus_sched_submit(sched, e2e_worker_task, job);
        while (st == ISURUS_SCHED_FULL) {
            E2E_SLEEP_MS(1);
            st = isurus_sched_submit(sched, e2e_worker_task, job);
        }
        assert(st == ISURUS_SCHED_OK);
    }
    assert(isurus_sched_drain(sched, 10000) == ISURUS_SCHED_OK);
    assert(isurus_shutdown_in_flight(&sd) == 0);
    printf("[e2e] Phase 1 OK: %zu concurrent WS+crypto jobs completed\n", env.jobs_completed);

    /* 3. Burst backpressure test: saturate all 4 workers + fill 16-slot queue -> ISURUS_SCHED_FULL. */
    e2e_gate_t gate;
    e2e_gate_init(&gate);

    for (uint32_t i = 0; i < E2E_WORKERS; i++) {
        e2e_job_t* job = (e2e_job_t*)ISURUS_HP_CALLOC(1U, sizeof(e2e_job_t), "e2e_gate_job");
        assert(job != NULL);
        job->env = &env;
        job->job_id = 100U + i;
        job->is_gate_holder = 1;
        job->gate = &gate;
        assert(isurus_sched_submit(sched, e2e_worker_task, job) == ISURUS_SCHED_OK);
    }
    e2e_gate_wait_for_n(&gate, E2E_WORKERS);

    size_t burst_accepted = 0;
    size_t burst_rejected_full = 0;
    for (uint32_t i = 0; i < E2E_MAX_QUEUE + 8U; i++) {
        e2e_job_t* job = (e2e_job_t*)ISURUS_HP_CALLOC(1U, sizeof(e2e_job_t), "e2e_burst_job");
        assert(job != NULL);
        job->env = &env;
        job->job_id = 200U + i;
        job->is_burst_job = 1;
        assert(isurus_shutdown_enter(&sd));
        isurus_sched_status st = isurus_sched_submit(sched, e2e_worker_task, job);
        if (st == ISURUS_SCHED_OK) {
            burst_accepted++;
        } else if (st == ISURUS_SCHED_FULL) {
            burst_rejected_full++;
            isurus_shutdown_leave(&sd);
            ISURUS_HP_FREE(job);
        } else {
            assert(0 && "unexpected scheduler status during burst");
        }
    }
    assert(burst_accepted == E2E_MAX_QUEUE);
    assert(burst_rejected_full == 8U);

    isurus_sched_stats sstats;
    assert(isurus_sched_get_stats(sched, &sstats) == ISURUS_SCHED_OK);
    assert(sstats.rejected_full >= 8ULL);
    assert(isurus_shutdown_in_flight(&sd) == (int64_t)(E2E_WORKERS + E2E_MAX_QUEUE));
    printf("[e2e] Phase 2 OK: backpressure verified (accepted=%zu, ISURUS_SCHED_FULL=%zu, in_flight=%lld)\n",
           burst_accepted, burst_rejected_full, (long long)isurus_shutdown_in_flight(&sd));

    /* Release gated workers and immediately execute graceful shutdown:
     * stop accept -> drain all 20 in-flight jobs -> ordered hooks (10 -> 50 -> 90). */
    e2e_gate_open(&gate);

    bool drained = isurus_shutdown_execute(&sd, 10000);
    assert(drained);
    assert(!isurus_shutdown_is_accepting(&sd));
    assert(isurus_shutdown_state(&sd) == ISURUS_SHUTDOWN_STOPPED);
    assert(isurus_shutdown_in_flight(&sd) == 0);
    /* New entries after shutdown must be rejected. */
    assert(!isurus_shutdown_enter(&sd));

    /* Verify strict hook execution order. */
    assert(env.ws_1001_sent_and_verified == 1);
    assert(env.sched_shutdown_hook_ran == 1);
    assert(env.final_audit_hook_ran == 1);
    assert(env.hook_log_len == 3U);
    assert(env.hook_log[0] == 10);
    assert(env.hook_log[1] == 50);
    assert(env.hook_log[2] == 90);
    assert(env.jobs_completed == E2E_NORMAL_JOBS + E2E_WORKERS + E2E_MAX_QUEUE);
    assert(env.burst_jobs_completed == E2E_MAX_QUEUE);

    /* Idempotency: running hooks a second time must return 0. */
    assert(isurus_shutdown_run_hooks(&sd) == 0U);

    assert(isurus_sched_get_stats(sched, &sstats) == ISURUS_SCHED_OK);
    assert(sstats.rejected_shutdown >= 1ULL);
    assert(sstats.executed == (uint64_t)(E2E_NORMAL_JOBS + E2E_WORKERS + E2E_MAX_QUEUE));
    printf("[e2e] Phase 3 OK: graceful shutdown drained %llu total jobs, hooks=[%d,%d,%d], WS 1001 verified\n",
           (unsigned long long)sstats.executed,
           env.hook_log[0], env.hook_log[1], env.hook_log[2]);

    /* 4. Cleanup runtime objects and assert zero heap leaks via isurus_heap_prof. */
    e2e_gate_destroy(&gate);
    isurus_sched_destroy(sched);
    isurus_shutdown_destroy(&sd);
    (void)pthread_mutex_destroy(&env.stats_mu);
    isurus_audited_zeroize(env.argon2_expected, sizeof(env.argon2_expected));

    isurus_hp_stats_t hp;
    isurus_hp_stats(&hp);
    isurus_hp_dump_report(stdout);
    assert(hp.total_allocs > 0ULL);
    assert(hp.total_allocs == hp.total_frees);
    assert(hp.live_allocs == 0ULL);
    assert(hp.live_bytes == 0U);
    isurus_hp_shutdown();

    printf("[e2e] PASS: live_allocs=0 live_bytes=0 total_allocs=%llu peak_bytes=%lu\n",
           (unsigned long long)hp.total_allocs, (unsigned long)hp.peak_bytes);
    return 0;
}
