/* Load generator for the Notes API (SPEC.md). POSIX, C99.
 *
 *   cc -std=c99 -O2 -Wall -Wextra -Werror -pthread loadgen.c -o loadgen
 *   loadgen PORT read|write [-c conns] [-w warmup_s] [-d duration_s]
 *   loadgen PORT stub          answer every route with a canned reply
 *
 * One thread and one keep-alive connection per client, one request in flight on
 * each (closed loop). Every client signs up its own user and seeds 50 notes.
 * The server is always 127.0.0.1. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define BUF_SIZE (256 * 1024)
#define SEED_NOTES 50
#define MAX_IDS 4096
#define MAX_CONNS 1024

static int port;
static int write_mix;
static double warmup_s = 3, duration_s = 10;
static double t_begin, t_end;
static pthread_mutex_t gate_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_cond = PTHREAD_COND_INITIALIZER;
static int ready, started;

typedef struct {
    int index;
    int fd;
    char buf[BUF_SIZE];
    char token[65];
    long long ids[MAX_IDS];
    int nids;
    uint64_t rng;
    uint32_t *lat;
    size_t nlat, caplat;
    unsigned long errors, connects, sample_status;
} client;

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void die(const char *msg) {
    fprintf(stderr, "loadgen: %s\n", msg);
    exit(2);
}

static int send_all(int fd, const char *p, size_t n) {
    while (n > 0) {
        ssize_t w = send(fd, p, n, 0);
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* Reads one HTTP message. Returns its total length, with a NUL after it, or -1.
 * One request is in flight at a time, so nothing follows the message. */
static long read_message(int fd, char *buf, long *body_at) {
    long len = 0, want = -1;
    for (;;) {
        if (want >= 0 && len >= want) return len;
        ssize_t r = recv(fd, buf + len, (size_t)(BUF_SIZE - 1 - len), 0);
        if (r <= 0) return -1;
        len += r;
        buf[len] = '\0';
        if (want < 0) {
            char *end = strstr(buf, "\r\n\r\n");
            if (!end) continue;
            long head = (long)(end - buf) + 4, body = 0;
            for (char *line = strstr(buf, "\r\n"); line && line < end; line = strstr(line + 2, "\r\n")) {
                if (strncasecmp(line + 2, "Content-Length:", 15) == 0) body = atol(line + 17);
            }
            if (body < 0 || head + body >= BUF_SIZE) return -1;
            *body_at = head;
            want = head + body;
        }
    }
}

static void tune(int fd) {
    int one = 1;
    struct timeval tv = {10, 0};
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

static struct sockaddr_in loopback(void) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}

static int dial(void) {
    struct sockaddr_in a = loopback();
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    tune(fd);
    return fd;
}

/* Returns the status, or -1 on a transport error. */
static int request(client *c, const char *method, const char *path, const char *body, const char **out) {
    char req[2048];
    int n = snprintf(req, sizeof(req), "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\n%s%s%sContent-Length: %zu\r\n\r\n%s",
                     method, path, c->token[0] ? "Authorization: Bearer " : "", c->token,
                     c->token[0] ? "\r\n" : "", body ? strlen(body) : (size_t)0, body ? body : "");
    if (n < 0 || n >= (int)sizeof(req)) die("request too long");
    if (c->fd < 0) {
        c->fd = dial();
        c->connects++;
        if (c->fd < 0) return -1;
    }
    long body_at = 0;
    if (send_all(c->fd, req, (size_t)n) != 0 || read_message(c->fd, c->buf, &body_at) < 0 ||
        strncmp(c->buf, "HTTP/1.", 7) != 0) {
        close(c->fd);
        c->fd = -1;
        return -1;
    }
    if (out) *out = c->buf + body_at;
    int status = atoi(c->buf + 9);
    char *end = c->buf + body_at;
    char saved = *end;
    *end = '\0';
    if (strstr(c->buf, "Connection: close")) {
        close(c->fd);
        c->fd = -1;
    }
    *end = saved;
    return status;
}

static long long json_int(const char *body, const char *key) {
    const char *p = strstr(body, key);
    if (!p) return -1;
    p += strlen(key);
    while (*p == ':' || *p == ' ') p++;
    return atoll(p);
}

static uint32_t rnd(client *c, uint32_t n) {
    c->rng ^= c->rng << 13;
    c->rng ^= c->rng >> 7;
    c->rng ^= c->rng << 17;
    return (uint32_t)(c->rng % n);
}

static int post_note(client *c) {
    const char *body = "";
    int st = request(c, "POST", "/notes",
                     "{\"title\":\"load test note\",\"body\":\"the quick brown fox jumps over the lazy dog\"}", &body);
    if (st == 201 && c->nids < MAX_IDS) c->ids[c->nids++] = json_int(body, "\"id\"");
    return st;
}

static int one_request(client *c, int *expected) {
    char path[64];
    uint32_t dice = rnd(c, 100);
    /* read:  45% get one, 45% list 20, 10% create.
     * write: 50% create, 30% delete, 20% get one. */
    int action = write_mix ? (dice < 50 ? 'P' : dice < 80 ? 'D' : 'G') : (dice < 45 ? 'G' : dice < 90 ? 'L' : 'P');
    if ((action == 'D' && c->nids <= 10) || (action == 'G' && c->nids == 0)) action = 'P';
    if (action == 'P') {
        *expected = 201;
        return post_note(c);
    }
    if (action == 'L') {
        *expected = 200;
        return request(c, "GET", "/notes?limit=20", NULL, NULL);
    }
    int i = (int)rnd(c, (uint32_t)c->nids);
    snprintf(path, sizeof(path), "/notes/%lld", c->ids[i]);
    if (action == 'G') {
        *expected = 200;
        return request(c, "GET", path, NULL, NULL);
    }
    c->ids[i] = c->ids[--c->nids];
    *expected = 204;
    return request(c, "DELETE", path, NULL, NULL);
}

static void setup(client *c) {
    char body[160];
    const char *res = "";
    snprintf(body, sizeof(body), "{\"username\":\"lg_%lx_%x_%d\",\"password\":\"load-test-password\"}",
             (unsigned long)time(NULL), (unsigned)getpid(), c->index);
    if (request(c, "POST", "/signup", body, NULL) != 201) die("signup failed");
    if (request(c, "POST", "/login", body, &res) != 200) die("login failed");
    const char *t = strstr(res, "\"token\"");
    if (t) t = strchr(t + 7, '"');
    if (!t || strlen(t) < 65) die("no token in login reply");
    memcpy(c->token, t + 1, 64);
    for (int i = 0; i < SEED_NOTES; i++) {
        if (post_note(c) != 201) die("seeding notes failed");
    }
}

static void *run_client(void *arg) {
    client *c = arg;
    setup(c);
    pthread_mutex_lock(&gate_lock);
    ready++;
    pthread_cond_broadcast(&gate_cond);
    while (!started) pthread_cond_wait(&gate_cond, &gate_lock);
    pthread_mutex_unlock(&gate_lock);
    c->connects = 0;
    for (;;) {
        double start = now_s();
        if (start >= t_end) break;
        int expected = 0;
        int st = one_request(c, &expected);
        double stop = now_s();
        if (start < t_begin || stop > t_end) continue;
        if (st != expected) {
            c->errors++;
            c->sample_status = (unsigned long)(st < 0 ? 0 : st);
            if (st < 0) {
                struct timespec ts = {0, 1000000};
                nanosleep(&ts, NULL);
            }
            continue;
        }
        if (c->nlat == c->caplat) {
            c->caplat = c->caplat ? c->caplat * 2 : 4096;
            c->lat = realloc(c->lat, c->caplat * sizeof(*c->lat));
            if (!c->lat) die("out of memory");
        }
        c->lat[c->nlat++] = (uint32_t)((stop - start) * 1e6);
    }
    return NULL;
}

/* ---- stub server: measures what the generator itself can do ---- */

static void *stub_conn(void *arg) {
    int fd = (int)(intptr_t)arg;
    char *buf = malloc(BUF_SIZE);
    char list[4096] = "{\"notes\":[";
    for (int i = 0; i < 20; i++) {
        strcat(list, i ? ",{\"id\":1,\"title\":\"load test note\",\"body\":\"the quick brown fox jumps over the lazy dog\",\"created_at\":1800000000}"
                       : "{\"id\":1,\"title\":\"load test note\",\"body\":\"the quick brown fox jumps over the lazy dog\",\"created_at\":1800000000}");
    }
    strcat(list, "],\"next_after\":1,\"total\":50}");
    long body_at = 0;
    while (buf && read_message(fd, buf, &body_at) > 0) {
        const char *status = "200 OK", *body = "{\"id\":1,\"title\":\"t\",\"body\":null,\"created_at\":1800000000}";
        if (!strncmp(buf, "POST /login", 11)) {
            body = "{\"token\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"expires_at\":1}";
        } else if (!strncmp(buf, "POST ", 5)) {
            status = "201 Created";
        } else if (!strncmp(buf, "DELETE ", 7)) {
            status = "204 No Content";
            body = "";
        } else if (!strncmp(buf, "GET /notes?", 11)) {
            body = list;
        }
        char res[8192];
        int n = snprintf(res, sizeof(res), "HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                         status, strlen(body), body);
        if (send_all(fd, res, (size_t)n) != 0) break;
    }
    free(buf);
    close(fd);
    return NULL;
}

static void stub(void) {
    struct sockaddr_in a = loopback();
    int one = 1, fd = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, MAX_CONNS) != 0) die("stub cannot listen");
    for (;;) {
        int c = accept(fd, NULL, NULL);
        if (c < 0) continue;
        pthread_t t;
        tune(c);
        struct timeval forever = {0, 0};
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &forever, sizeof(forever));
        if (pthread_create(&t, NULL, stub_conn, (void *)(intptr_t)c) != 0) close(c);
        else pthread_detach(t);
    }
}

static int by_value(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

static double cpu_s(void) {
    struct rusage u;
    getrusage(RUSAGE_SELF, &u);
    return (double)(u.ru_utime.tv_sec + u.ru_stime.tv_sec) + (double)(u.ru_utime.tv_usec + u.ru_stime.tv_usec) * 1e-6;
}

static void sleep_until(double t) {
    double left = t - now_s();
    if (left <= 0) return;
    struct timespec ts;
    ts.tv_sec = (time_t)left;
    ts.tv_nsec = (long)((left - (double)ts.tv_sec) * 1e9);
    nanosleep(&ts, NULL);
}

int main(int argc, char **argv) {
    int conns = 32;
    signal(SIGPIPE, SIG_IGN);
    if (argc < 3) die("usage: loadgen PORT read|write|stub [-c conns] [-w warmup_s] [-d duration_s]");
    port = atoi(argv[1]);
    if (!strcmp(argv[2], "stub")) stub();
    else if (!strcmp(argv[2], "write")) write_mix = 1;
    else if (strcmp(argv[2], "read") != 0) die("mix must be read or write");
    for (int i = 3; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "-c")) conns = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "-w")) warmup_s = atof(argv[i + 1]);
        else if (!strcmp(argv[i], "-d")) duration_s = atof(argv[i + 1]);
        else die("unknown option");
    }
    if (conns < 1 || conns > MAX_CONNS || warmup_s < 0 || duration_s <= 0 || warmup_s + duration_s > 20)
        die("need 1..1024 connections and warmup + duration of at most 20 s");

    client *cl = calloc((size_t)conns, sizeof(*cl));
    pthread_t *th = calloc((size_t)conns, sizeof(*th));
    if (!cl || !th) die("out of memory");
    for (int i = 0; i < conns; i++) {
        cl[i].index = i;
        cl[i].fd = -1;
        cl[i].rng = 0x9e3779b97f4a7c15ULL * (uint64_t)(i + 1);
        if (pthread_create(&th[i], NULL, run_client, &cl[i]) != 0) die("cannot start a thread");
    }
    pthread_mutex_lock(&gate_lock);
    while (ready < conns) pthread_cond_wait(&gate_cond, &gate_lock);
    t_begin = now_s() + warmup_s;
    t_end = t_begin + duration_s;
    started = 1;
    pthread_cond_broadcast(&gate_cond);
    pthread_mutex_unlock(&gate_lock);

    sleep_until(t_begin);
    double cpu0 = cpu_s();
    sleep_until(t_end);
    double cpu = cpu_s() - cpu0;

    size_t total = 0;
    unsigned long errors = 0, reconnects = 0, sample = 0;
    for (int i = 0; i < conns; i++) {
        pthread_join(th[i], NULL);
        total += cl[i].nlat;
        errors += cl[i].errors;
        reconnects += cl[i].connects;
        if (cl[i].errors) sample = cl[i].sample_status;
    }
    uint32_t *all = malloc((total ? total : 1) * sizeof(*all));
    if (!all) die("out of memory");
    size_t at = 0;
    for (int i = 0; i < conns; i++) {
        if (cl[i].nlat) memcpy(all + at, cl[i].lat, cl[i].nlat * sizeof(*all));
        at += cl[i].nlat;
    }
    qsort(all, total, sizeof(*all), by_value);
    printf("mix=%s conns=%d warmup=%.0fs duration=%.0fs requests=%zu rps=%.0f p50=%.2fms p99=%.2fms max=%.2fms "
           "errors=%lu new_connections=%lu generator_cpu=%.2f_cores",
           write_mix ? "write" : "read", conns, warmup_s, duration_s, total, (double)total / duration_s,
           total ? all[total / 2] / 1000.0 : 0.0, total ? all[(size_t)((double)(total - 1) * 0.99)] / 1000.0 : 0.0,
           total ? all[total - 1] / 1000.0 : 0.0, errors, reconnects, cpu / duration_s);
    if (errors) printf(" last_bad_status=%lu", sample);
    printf("\n");
    for (int i = 0; i < conns; i++) {
        free(cl[i].lat);
        if (cl[i].fd >= 0) close(cl[i].fd);
    }
    free(all);
    free(cl);
    free(th);
    return errors || !total ? 1 : 0;
}
