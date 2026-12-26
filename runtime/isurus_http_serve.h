/*
 * Concurrent HTTP/1.1 server behind the httpd_* built-ins.
 *
 * One I/O thread (the thread that called httpd_serve) owns every socket: it
 * accepts, reads, parses and writes with non-blocking I/O. Worker threads only
 * run the handler and format the reply, so a slow client never holds a worker.
 * A connection belongs to exactly one thread at a time and changes hands
 * through two mutex-protected queues.
 *
 * Needs isurus_http_server_live.h first (socket type and helpers).
 * Strict ISO C99; POSIX threads and poll, or Win32 threads and WSAPoll.
 */
#ifndef ISURUS_HTTP_SERVE_H
#define ISURUS_HTTP_SERVE_H

#include <time.h>

#ifdef _WIN32
#include <process.h>
typedef WSAPOLLFD isurus_hsv_pollfd;
typedef CRITICAL_SECTION isurus_hsv_mutex;
typedef CONDITION_VARIABLE isurus_hsv_cond;
typedef HANDLE isurus_hsv_thread;
#define ISURUS_HSV_THREAD_RET unsigned __stdcall
#else
#include <fcntl.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
typedef struct pollfd isurus_hsv_pollfd;
typedef pthread_mutex_t isurus_hsv_mutex;
typedef pthread_cond_t isurus_hsv_cond;
typedef pthread_t isurus_hsv_thread;
#define ISURUS_HSV_THREAD_RET void*
#endif

#define ISURUS_HSV_MAX_SERVERS 64
#define ISURUS_HSV_MAX_HEADERS 100
#define ISURUS_HSV_MAX_METHOD 32
#define ISURUS_HSV_MAX_CHUNK_LINE 1024
#define ISURUS_HSV_READ_CHUNK 16384
#define ISURUS_HSV_LINGER_MS 1000

/* ---------- public types (used by generated code) ---------- */

typedef struct {
    int64_t workers;
    int64_t max_connections;
    int64_t max_header_bytes;
    int64_t max_body_bytes;
    int64_t header_timeout_ms;
    int64_t request_timeout_ms;
    int64_t idle_timeout_ms;
    int64_t write_timeout_ms;
    int64_t drain_timeout_ms;
    int64_t max_requests_per_connection;
} isurus_hsv_config;

typedef struct {
    char* name;
    char* value;
} isurus_hsv_field;

/* Every string is malloc'ed; the handler glue takes ownership and sets the
 * pointer to NULL. */
typedef struct {
    char* method;
    char* path;
    char* query;
    char* body;
    isurus_hsv_field headers[ISURUS_HSV_MAX_HEADERS];
    int header_count;
} isurus_hsv_request;

typedef struct {
    char* p;
    size_t len;
    size_t cap;
} isurus_hsv_buf;

typedef struct {
    int64_t status;
    isurus_hsv_buf headers;
    isurus_hsv_buf body;
    int has_type;
    int close;
    const char* invalid; /* reason; never holds handler data */
} isurus_hsv_reply;

typedef void (*isurus_hsv_handler)(void* user, isurus_hsv_request* req, isurus_hsv_reply* reply);

/* ---------- portability ---------- */

#ifdef _WIN32
static inline void isurus_hsv_mutex_init(isurus_hsv_mutex* m) { InitializeCriticalSection(m); }
static inline void isurus_hsv_mutex_free(isurus_hsv_mutex* m) { DeleteCriticalSection(m); }
static inline void isurus_hsv_lock(isurus_hsv_mutex* m) { EnterCriticalSection(m); }
static inline void isurus_hsv_unlock(isurus_hsv_mutex* m) { LeaveCriticalSection(m); }
static inline void isurus_hsv_cond_init(isurus_hsv_cond* c) { InitializeConditionVariable(c); }
static inline void isurus_hsv_cond_free(isurus_hsv_cond* c) { (void)c; }
static inline void isurus_hsv_cond_wait(isurus_hsv_cond* c, isurus_hsv_mutex* m) { SleepConditionVariableCS(c, m, INFINITE); }
static inline void isurus_hsv_cond_signal(isurus_hsv_cond* c) { WakeConditionVariable(c); }
static inline void isurus_hsv_cond_broadcast(isurus_hsv_cond* c) { WakeAllConditionVariable(c); }
static inline int isurus_hsv_poll(isurus_hsv_pollfd* f, size_t n, int ms) { return WSAPoll(f, (ULONG)n, ms); }
static inline int isurus_hsv_would_block(void) { return WSAGetLastError() == WSAEWOULDBLOCK; }
static inline void isurus_hsv_prepare_sock(isurus_hs_sock_t fd) {
    u_long on = 1;
    (void)ioctlsocket(fd, FIONBIO, &on);
    (void)SetHandleInformation((HANDLE)fd, HANDLE_FLAG_INHERIT, 0);
}
static inline int64_t isurus_hsv_now_ms(void) { return (int64_t)GetTickCount64(); }
static inline void isurus_hsv_shutdown_both(isurus_hs_sock_t fd) { (void)shutdown(fd, SD_BOTH); }
static inline void isurus_hsv_shutdown_write(isurus_hs_sock_t fd) { (void)shutdown(fd, SD_SEND); }
#else
static inline void isurus_hsv_mutex_init(isurus_hsv_mutex* m) { pthread_mutex_init(m, NULL); }
static inline void isurus_hsv_mutex_free(isurus_hsv_mutex* m) { pthread_mutex_destroy(m); }
static inline void isurus_hsv_lock(isurus_hsv_mutex* m) { pthread_mutex_lock(m); }
static inline void isurus_hsv_unlock(isurus_hsv_mutex* m) { pthread_mutex_unlock(m); }
static inline void isurus_hsv_cond_init(isurus_hsv_cond* c) { pthread_cond_init(c, NULL); }
static inline void isurus_hsv_cond_free(isurus_hsv_cond* c) { pthread_cond_destroy(c); }
static inline void isurus_hsv_cond_wait(isurus_hsv_cond* c, isurus_hsv_mutex* m) { pthread_cond_wait(c, m); }
static inline void isurus_hsv_cond_signal(isurus_hsv_cond* c) { pthread_cond_signal(c); }
static inline void isurus_hsv_cond_broadcast(isurus_hsv_cond* c) { pthread_cond_broadcast(c); }
static inline int isurus_hsv_poll(isurus_hsv_pollfd* f, size_t n, int ms) { return poll(f, (nfds_t)n, ms); }
static inline int isurus_hsv_would_block(void) { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }
static inline void isurus_hsv_prepare_sock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
}
static inline int64_t isurus_hsv_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static inline void isurus_hsv_shutdown_both(int fd) { (void)shutdown(fd, SHUT_RDWR); }
static inline void isurus_hsv_shutdown_write(int fd) { (void)shutdown(fd, SHUT_WR); }
#endif

/* Bytes moved, 0 when the socket would block, -1 on EOF (recv) or error. */
static inline long isurus_hsv_recv(isurus_hs_sock_t fd, char* buf, size_t len) {
#ifdef _WIN32
    int r = recv(fd, buf, (int)len, 0);
#else
    ssize_t r = recv(fd, buf, len, 0);
#endif
    if (r > 0) return (long)r;
    if (r < 0 && isurus_hsv_would_block()) return 0;
    return -1;
}

static inline long isurus_hsv_send(isurus_hs_sock_t fd, const char* buf, size_t len) {
    if (len > 1048576U) len = 1048576U;
#ifdef _WIN32
    int r = send(fd, buf, (int)len, ISURUS_HS_SEND_FLAGS);
#else
    ssize_t r = send(fd, buf, len, ISURUS_HS_SEND_FLAGS);
#endif
    if (r >= 0) return (long)r;
    return isurus_hsv_would_block() ? 0 : -1;
}

/* A socket pair used to wake the I/O thread. */
static inline int isurus_hsv_wake_open(isurus_hs_sock_t out[2]) {
#ifdef _WIN32
    /* A UDP socket connected to itself. */
    struct sockaddr_in a;
    int alen = (int)sizeof(a);
    isurus_hs_sock_t s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == ISURUS_HS_INVALID_SOCK) return -1;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, (struct sockaddr*)&a, sizeof(a)) != 0 || getsockname(s, (struct sockaddr*)&a, &alen) != 0 ||
        connect(s, (struct sockaddr*)&a, sizeof(a)) != 0) {
        isurus_hs_close_sock(s);
        return -1;
    }
    isurus_hsv_prepare_sock(s);
    out[0] = s;
    out[1] = s;
#else
    if (pipe(out) != 0) return -1;
    isurus_hsv_prepare_sock(out[0]);
    isurus_hsv_prepare_sock(out[1]);
#endif
    return 0;
}

static inline void isurus_hsv_wake_send(isurus_hs_sock_t fd) {
#ifdef _WIN32
    (void)send(fd, "w", 1, 0);
#else
    ssize_t r = write(fd, "w", 1);
    (void)r;
#endif
}

static inline void isurus_hsv_wake_drain(isurus_hs_sock_t fd) {
    char tmp[256];
#ifdef _WIN32
    while (recv(fd, tmp, (int)sizeof(tmp), 0) > 0) {}
#else
    while (read(fd, tmp, sizeof(tmp)) > 0) {}
#endif
}

static inline void isurus_hsv_wake_close(isurus_hs_sock_t fds[2]) {
    isurus_hs_close_sock(fds[0]);
    if (fds[1] != fds[0]) isurus_hs_close_sock(fds[1]);
}

/* ---------- SIGINT / SIGTERM ---------- */

/* Signals seen since the first running server installed the handler. */
static volatile long isurus_hsv_signals = 0;
static int isurus_hsv_signal_users = 0;

static inline long isurus_hsv_signal_count(void) {
#ifdef _WIN32
    return InterlockedCompareExchange(&isurus_hsv_signals, 0, 0);
#else
    return __atomic_load_n(&isurus_hsv_signals, __ATOMIC_ACQUIRE);
#endif
}

#ifdef _WIN32
static SRWLOCK isurus_hsv_global_mu = SRWLOCK_INIT;
static inline void isurus_hsv_global_lock(void) { AcquireSRWLockExclusive(&isurus_hsv_global_mu); }
static inline void isurus_hsv_global_unlock(void) { ReleaseSRWLockExclusive(&isurus_hsv_global_mu); }

static BOOL WINAPI isurus_hsv_on_console(DWORD kind) {
    if (kind != CTRL_C_EVENT && kind != CTRL_BREAK_EVENT && kind != CTRL_CLOSE_EVENT) return FALSE;
    InterlockedIncrement(&isurus_hsv_signals);
    return TRUE;
}

static inline void isurus_hsv_signals_install(void) {
    isurus_hsv_global_lock();
    if (isurus_hsv_signal_users++ == 0) {
        InterlockedExchange(&isurus_hsv_signals, 0);
        SetConsoleCtrlHandler(isurus_hsv_on_console, TRUE);
    }
    isurus_hsv_global_unlock();
}

static inline void isurus_hsv_signals_restore(void) {
    isurus_hsv_global_lock();
    if (--isurus_hsv_signal_users == 0) SetConsoleCtrlHandler(isurus_hsv_on_console, FALSE);
    isurus_hsv_global_unlock();
}
#else
static pthread_mutex_t isurus_hsv_global_mu = PTHREAD_MUTEX_INITIALIZER;
static inline void isurus_hsv_global_lock(void) { pthread_mutex_lock(&isurus_hsv_global_mu); }
static inline void isurus_hsv_global_unlock(void) { pthread_mutex_unlock(&isurus_hsv_global_mu); }
static struct sigaction isurus_hsv_old_int;
static struct sigaction isurus_hsv_old_term;

static void isurus_hsv_on_signal(int sig) {
    (void)sig;
    __atomic_add_fetch(&isurus_hsv_signals, 1, __ATOMIC_ACQ_REL);
}

static inline void isurus_hsv_signals_install(void) {
    isurus_hsv_global_lock();
    if (isurus_hsv_signal_users++ == 0) {
        struct sigaction sa;
        __atomic_store_n(&isurus_hsv_signals, 0, __ATOMIC_RELEASE);
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = isurus_hsv_on_signal;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_RESTART; /* handlers' own blocking calls carry on */
        sigaction(SIGINT, &sa, &isurus_hsv_old_int);
        sigaction(SIGTERM, &sa, &isurus_hsv_old_term);
    }
    isurus_hsv_global_unlock();
}

static inline void isurus_hsv_signals_restore(void) {
    isurus_hsv_global_lock();
    if (--isurus_hsv_signal_users == 0) {
        sigaction(SIGINT, &isurus_hsv_old_int, NULL);
        sigaction(SIGTERM, &isurus_hsv_old_term, NULL);
    }
    isurus_hsv_global_unlock();
}
#endif

/* ---------- listening sockets ---------- */

typedef struct {
    int in_use;
    int serving;
    int stop;
    int64_t generation;
    isurus_hs_sock_t fd;
    isurus_hs_sock_t wake_w;
    int port;
} isurus_hsv_slot;

static isurus_hsv_slot isurus_hsv_slots[ISURUS_HSV_MAX_SERVERS];

/* Handles carry a generation, so a stale one never names a newer server.
 * Call with the global lock held. */
static inline isurus_hsv_slot* isurus_hsv_slot_for(int64_t handle) {
    isurus_hsv_slot* s;
    if (handle < 0) return NULL;
    s = &isurus_hsv_slots[handle % ISURUS_HSV_MAX_SERVERS];
    if (!s->in_use || s->generation != handle / ISURUS_HSV_MAX_SERVERS) return NULL;
    return s;
}

/* Returns a handle, or -1. */
static inline int64_t isurus_hsv_listen(const char* host, int64_t port) {
    struct sockaddr_in addr;
    isurus_hs_sock_t fd;
    int64_t handle = -1;
    int opt = 1;
    int i;
#ifdef _WIN32
    int alen = (int)sizeof(addr);
#else
    socklen_t alen = sizeof(addr);
#endif
    if (port < 0 || port > 65535 || !host) return -1;
    if (host[0] == '\0' || strcmp(host, "localhost") == 0) host = "127.0.0.1";
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) return -1;

    isurus_hsv_global_lock();
    if (isurus_hs_wsa_init() != 0) {
        isurus_hsv_global_unlock();
        return -1;
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd != ISURUS_HS_INVALID_SOCK) {
#ifdef _WIN32
        /* SO_REUSEADDR on Windows would let another process take the port. */
        setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&opt, (int)sizeof(opt));
#else
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#endif
        if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) == 0 && listen(fd, SOMAXCONN) == 0 &&
            getsockname(fd, (struct sockaddr*)&addr, &alen) == 0) {
            for (i = 0; i < ISURUS_HSV_MAX_SERVERS; i++) {
                isurus_hsv_slot* s = &isurus_hsv_slots[i];
                if (!s->in_use) {
                    isurus_hsv_prepare_sock(fd);
                    s->in_use = 1;
                    s->serving = 0;
                    s->stop = 0;
                    s->generation++;
                    s->fd = fd;
                    s->wake_w = ISURUS_HS_INVALID_SOCK;
                    s->port = (int)ntohs(addr.sin_port);
                    handle = s->generation * ISURUS_HSV_MAX_SERVERS + i;
                    break;
                }
            }
        }
        if (handle < 0) isurus_hs_close_sock(fd);
    }
    isurus_hsv_global_unlock();
    return handle;
}

static inline int64_t isurus_hsv_port(int64_t handle) {
    isurus_hsv_slot* s;
    int64_t port;
    isurus_hsv_global_lock();
    s = isurus_hsv_slot_for(handle);
    port = s ? s->port : -1;
    isurus_hsv_global_unlock();
    return port;
}

/* Safe from any thread, including a handler of the server being stopped. */
static inline bool isurus_hsv_stop(int64_t handle) {
    isurus_hsv_slot* s;
    bool found = false;
    isurus_hsv_global_lock();
    s = isurus_hsv_slot_for(handle);
    if (s) {
        found = true;
        /* Before httpd_serve, the flag makes serve return at once. */
        s->stop = 1;
        if (s->serving) isurus_hsv_wake_send(s->wake_w);
    }
    isurus_hsv_global_unlock();
    return found;
}

/* ---------- buffers ---------- */

static inline int isurus_hsv_buf_add(isurus_hsv_buf* b, const char* p, size_t n) {
    if (n + 1U > b->cap - b->len) {
        size_t cap = b->cap ? b->cap : 256U;
        char* q;
        while (cap - b->len < n + 1U) cap *= 2U;
        q = (char*)realloc(b->p, cap);
        if (!q) return -1;
        b->p = q;
        b->cap = cap;
    }
    if (n) memcpy(b->p + b->len, p, n);
    b->len += n;
    b->p[b->len] = '\0';
    return 0;
}

static inline int isurus_hsv_buf_str(isurus_hsv_buf* b, const char* s) {
    return isurus_hsv_buf_add(b, s, strlen(s));
}

static inline void isurus_hsv_buf_free(isurus_hsv_buf* b) {
    free(b->p);
    b->p = NULL;
    b->len = 0;
    b->cap = 0;
}

/* ---------- reply (filled by the handler glue on a worker) ---------- */

static inline int isurus_hsv_is_tchar(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           (c != 0 && strchr("!#$%&'*+-.^_`|~", c) != NULL);
}

static inline int isurus_hsv_is_token(const char* p, size_t n) {
    size_t i;
    if (n == 0) return 0;
    for (i = 0; i < n; i++) {
        if (!isurus_hsv_is_tchar((unsigned char)p[i])) return 0;
    }
    return 1;
}

/* No CTL except horizontal tab: rules out CR, LF and NUL. */
static inline int isurus_hsv_is_field_value(const char* p, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)p[i];
        if ((c < 0x20 && c != '\t') || c == 0x7f) return 0;
    }
    return 1;
}

static inline void isurus_hsv_reply_status(isurus_hsv_reply* r, int64_t status) {
    r->status = status;
    if (status < 200 || status > 599) r->invalid = "status outside 200..599";
}

static inline void isurus_hsv_reply_header(isurus_hsv_reply* r, const char* name, const char* value) {
    if (!name) name = "";
    if (!value) value = "";
    if (!isurus_hsv_is_token(name, strlen(name)) || !isurus_hsv_is_field_value(value, strlen(value))) {
        r->invalid = "header with a control character or a bad name";
        return;
    }
    if (isurus_hs_streq_ci(name, "Content-Length") || isurus_hs_streq_ci(name, "Transfer-Encoding")) {
        r->invalid = "handler set a framing header";
        return;
    }
    if (isurus_hs_streq_ci(name, "Connection")) {
        if (isurus_hs_streq_ci(value, "close")) r->close = 1;
        return;
    }
    if (isurus_hs_streq_ci(name, "Content-Type")) r->has_type = 1;
    if (isurus_hsv_buf_str(&r->headers, name) || isurus_hsv_buf_str(&r->headers, ": ") ||
        isurus_hsv_buf_str(&r->headers, value) || isurus_hsv_buf_str(&r->headers, "\r\n")) {
        r->invalid = "out of memory";
    }
}

static inline void isurus_hsv_reply_body(isurus_hsv_reply* r, const char* body) {
    if (body && isurus_hsv_buf_str(&r->body, body)) r->invalid = "out of memory";
}

static inline const char* isurus_hsv_reason(int64_t status) {
    switch (status) {
        case 200: return "OK";
        case 201: return "Created";
        case 202: return "Accepted";
        case 204: return "No Content";
        case 206: return "Partial Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 303: return "See Other";
        case 304: return "Not Modified";
        case 307: return "Temporary Redirect";
        case 308: return "Permanent Redirect";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 408: return "Request Timeout";
        case 409: return "Conflict";
        case 413: return "Content Too Large";
        case 415: return "Unsupported Media Type";
        case 417: return "Expectation Failed";
        case 422: return "Unprocessable Content";
        case 429: return "Too Many Requests";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        case 505: return "HTTP Version Not Supported";
        default: return "";
    }
}

/* Status line, Date, the given header lines, framing headers and the body. */
static inline int isurus_hsv_format(isurus_hsv_buf* out, int64_t status, const char* headers,
                                    const char* body, size_t body_len, int keep_alive, int head_only) {
    static const char* const days[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static const char* const months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    char line[160];
    time_t now = time(NULL);
    struct tm tm;
    int bodyless = status == 204 || status == 304;
#ifdef _WIN32
    if (gmtime_s(&tm, &now) != 0) memset(&tm, 0, sizeof(tm));
#else
    if (!gmtime_r(&now, &tm)) memset(&tm, 0, sizeof(tm));
#endif
    snprintf(line, sizeof(line), "HTTP/1.1 %d %s\r\nDate: %s, %02d %s %d %02d:%02d:%02d GMT\r\n",
             (int)status, isurus_hsv_reason(status), days[tm.tm_wday % 7], tm.tm_mday,
             months[tm.tm_mon % 12], tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
    if (isurus_hsv_buf_str(out, line)) return -1;
    if (headers && isurus_hsv_buf_str(out, headers)) return -1;
    if (!bodyless) {
        snprintf(line, sizeof(line), "Content-Length: %llu\r\n", (unsigned long long)body_len);
        if (isurus_hsv_buf_str(out, line)) return -1;
    }
    if (isurus_hsv_buf_str(out, keep_alive ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n")) return -1;
    if (!bodyless && !head_only && body_len && isurus_hsv_buf_add(out, body, body_len)) return -1;
    return 0;
}

/* ---------- connections and request parsing (I/O thread) ---------- */

enum { ISURUS_HSV_READ, ISURUS_HSV_BUSY, ISURUS_HSV_WRITE, ISURUS_HSV_LINGER, ISURUS_HSV_DEAD };
enum { ISURUS_HSV_HEAD, ISURUS_HSV_BODY, ISURUS_HSV_CHUNK_SIZE, ISURUS_HSV_CHUNK_DATA,
       ISURUS_HSV_CHUNK_END, ISURUS_HSV_TRAILER };

typedef struct isurus_hsv_conn {
    isurus_hs_sock_t fd;
    int state;
    int phase;
    int started;       /* some byte of the current request has arrived */
    int peer_eof;
    int keep_alive;
    int head_only;
    int close_after;
    int write_failed;
    int64_t deadline;
    int64_t start;     /* when the current request began to arrive */
    int64_t served;
    isurus_hsv_buf in;
    size_t scan;
    isurus_hsv_buf body;
    uint64_t need;     /* bytes left of the body or current chunk */
    uint64_t wire;     /* chunked: bytes consumed after the head */
    size_t trailer_len;
    isurus_hsv_request req;
    isurus_hsv_buf out;
    size_t out_off;
    struct isurus_hsv_conn* next;
} isurus_hsv_conn;

static inline void isurus_hsv_request_clear(isurus_hsv_request* r) {
    int i;
    free(r->method);
    free(r->path);
    free(r->query);
    free(r->body);
    for (i = 0; i < r->header_count; i++) {
        free(r->headers[i].name);
        free(r->headers[i].value);
    }
    memset(r, 0, sizeof(*r));
}

static inline void isurus_hsv_conn_free(isurus_hsv_conn* c) {
    isurus_hs_close_sock(c->fd);
    isurus_hsv_request_clear(&c->req);
    isurus_hsv_buf_free(&c->in);
    isurus_hsv_buf_free(&c->body);
    isurus_hsv_buf_free(&c->out);
    free(c);
}

static inline char* isurus_hsv_dup(const char* p, size_t n) {
    char* s = (char*)malloc(n + 1U);
    if (!s) return NULL;
    if (n) memcpy(s, p, n);
    s[n] = '\0';
    return s;
}

/* Offset of the next CRLF in [p, p+n), -1 if incomplete, -2 on a bare CR or LF. */
static inline long isurus_hsv_line(const char* p, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (p[i] == '\n') return -2;
        if (p[i] == '\r') {
            if (i + 1U >= n) return -1;
            return p[i + 1U] == '\n' ? (long)i : -2;
        }
    }
    return -1;
}

/* Parses the request line and headers in [p, p+n), which ends in an empty line.
 * Returns 0 or the status to answer with. */
static inline int isurus_hsv_parse_head(isurus_hsv_conn* c, const char* p, size_t n,
                                        const isurus_hsv_config* cfg, int* chunked, int* expect) {
    isurus_hsv_request* r = &c->req;
    const char* sp1;
    const char* sp2;
    const char* target;
    const char* q;
    const char* ver;
    long eol = isurus_hsv_line(p, n);
    size_t mlen, tlen, plen, pos, i;
    int http11, hosts = 0, lengths = 0, encodings = 0, close = 0, keep = 0;
    uint64_t length = 0;

    if (eol <= 0) return 400;
    sp1 = (const char*)memchr(p, ' ', (size_t)eol);
    if (!sp1) return 400;
    mlen = (size_t)(sp1 - p);
    if (mlen > ISURUS_HSV_MAX_METHOD || !isurus_hsv_is_token(p, mlen)) return 400;
    target = sp1 + 1;
    sp2 = (const char*)memchr(target, ' ', (size_t)(p + eol - target));
    if (!sp2 || sp2 == target) return 400;
    tlen = (size_t)(sp2 - target);
    for (i = 0; i < tlen; i++) {
        unsigned char ch = (unsigned char)target[i];
        if (ch <= 0x20 || ch >= 0x7f || ch == '#') return 400;
    }
    if (target[0] != '/' && !(tlen == 1 && target[0] == '*' && mlen == 7 && memcmp(p, "OPTIONS", 7) == 0)) return 400;
    ver = sp2 + 1;
    if ((size_t)(p + eol - ver) != 8U || memcmp(ver, "HTTP/", 5) != 0 || ver[5] < '0' || ver[5] > '9' ||
        ver[6] != '.' || ver[7] < '0' || ver[7] > '9') return 400;
    if (ver[5] != '1' || (ver[7] != '0' && ver[7] != '1')) return 505;
    http11 = ver[7] == '1';

    q = (const char*)memchr(target, '?', tlen);
    plen = q ? (size_t)(q - target) : tlen;
    r->method = isurus_hsv_dup(p, mlen);
    r->path = isurus_hsv_dup(target, plen);
    r->query = isurus_hsv_dup(q ? q + 1 : target, q ? tlen - plen - 1U : 0U);
    if (!r->method || !r->path || !r->query) return 500;
    c->head_only = strcmp(r->method, "HEAD") == 0;

    pos = (size_t)eol + 2U;
    while (pos < n) {
        const char* line = p + pos;
        const char* colon;
        const char* v;
        const char* end;
        isurus_hsv_field* f;
        size_t nlen;
        long len = isurus_hsv_line(line, n - pos);
        if (len < 0) return 400;
        if (len == 0) break;
        /* Leading white space is obsolete line folding; reject it. */
        colon = (const char*)memchr(line, ':', (size_t)len);
        if (!colon) return 400;
        nlen = (size_t)(colon - line);
        if (!isurus_hsv_is_token(line, nlen)) return 400;
        v = colon + 1;
        end = line + len;
        while (v < end && (*v == ' ' || *v == '\t')) v++;
        while (end > v && (end[-1] == ' ' || end[-1] == '\t')) end--;
        if (!isurus_hsv_is_field_value(v, (size_t)(end - v))) return 400;
        if (r->header_count >= ISURUS_HSV_MAX_HEADERS) return 431;
        f = &r->headers[r->header_count];
        f->name = isurus_hsv_dup(line, nlen);
        f->value = isurus_hsv_dup(v, (size_t)(end - v));
        r->header_count++;
        if (!f->name || !f->value) return 500;
        for (i = 0; i < nlen; i++) {
            if (f->name[i] >= 'A' && f->name[i] <= 'Z') f->name[i] = (char)(f->name[i] - 'A' + 'a');
        }
        if (strcmp(f->name, "content-length") == 0) {
            const char* d = f->value;
            if (lengths++ || !*d) return 400;
            for (; *d; d++) {
                if (*d < '0' || *d > '9') return 400;
                /* Saturate: anything this big is over the limit anyway. */
                if (length <= (uint64_t)1 << 40) length = length * 10U + (uint64_t)(*d - '0');
            }
        } else if (strcmp(f->name, "transfer-encoding") == 0) {
            if (encodings++) return 400;
            if (!isurus_hs_streq_ci(f->value, "chunked")) return 501;
        } else if (strcmp(f->name, "host") == 0) {
            hosts++;
        } else if (strcmp(f->name, "expect") == 0) {
            if (!isurus_hs_streq_ci(f->value, "100-continue")) return 417;
            *expect = http11;
        } else if (strcmp(f->name, "connection") == 0) {
            const char* t = f->value;
            while (*t) {
                char tok[16];
                size_t k = 0, total = 0;
                while (*t == ' ' || *t == '\t' || *t == ',') t++;
                while (*t && *t != ',' && *t != ' ' && *t != '\t') {
                    if (k < sizeof(tok) - 1U) tok[k++] = *t;
                    total++;
                    t++;
                }
                tok[k] = '\0';
                if (total == k && isurus_hs_streq_ci(tok, "close")) close = 1;
                if (total == k && isurus_hs_streq_ci(tok, "keep-alive")) keep = 1;
            }
        }
        pos += (size_t)len + 2U;
    }
    if (hosts > 1 || (http11 && hosts != 1)) return 400;
    if (encodings && (lengths || !http11)) return 400;
    if (length > (uint64_t)cfg->max_body_bytes) return 413;
    c->keep_alive = !close && (http11 || keep);
    *chunked = encodings;
    c->need = length;
    return 0;
}

/* Consumes c->in. Returns 1 when a whole request is in c->req, 0 when more
 * bytes are needed, else the status to answer with before closing. */
static inline int isurus_hsv_parse(isurus_hsv_conn* c, const isurus_hsv_config* cfg) {
    size_t off = 0;
    int result = 0;
    size_t max_head = (size_t)cfg->max_header_bytes;
    uint64_t max_body = (uint64_t)cfg->max_body_bytes;
    uint64_t max_wire = max_body * 2U + 65536U;
    for (;;) {
        char* p = c->in.p + off;
        size_t n = c->in.len - off;
        if (c->phase == ISURUS_HSV_HEAD) {
            size_t i, end = 0;
            int chunked = 0, expect = 0, status;
            /* Empty lines before a request line are ignored (RFC 9112 2.2). */
            while (c->scan == 0 && n >= 2 && p[0] == '\r' && p[1] == '\n') {
                off += 2;
                p += 2;
                n -= 2;
            }
            if (c->scan == 0 && n == 1 && p[0] == '\r') break; /* maybe one more */
            for (i = c->scan; i < n; i++) {
                if (p[i] == '\n') {
                    if (i == 0 || p[i - 1] != '\r') return 400;
                    if (i >= 3 && p[i - 2] == '\n' && p[i - 3] == '\r') {
                        end = i + 1U;
                        break;
                    }
                }
            }
            if (end == 0) {
                c->scan = n;
                if (n > max_head) return 431;
                break;
            }
            if (end > max_head) return 431;
            status = isurus_hsv_parse_head(c, p, end, cfg, &chunked, &expect);
            if (status) return status;
            off += end;
            c->scan = 0;
            c->wire = 0;
            c->trailer_len = 0;
            c->phase = chunked ? ISURUS_HSV_CHUNK_SIZE : ISURUS_HSV_BODY;
            if (expect && n == end && (chunked || c->need > 0)) {
                /* Nothing else is queued for output, so this short send fits. */
                (void)isurus_hsv_send(c->fd, "HTTP/1.1 100 Continue\r\n\r\n", 25U);
            }
        } else if (c->phase == ISURUS_HSV_BODY || c->phase == ISURUS_HSV_CHUNK_DATA) {
            size_t take = (uint64_t)n < c->need ? n : (size_t)c->need;
            if (take && isurus_hsv_buf_add(&c->body, p, take)) return 500;
            off += take;
            c->need -= take;
            c->wire += take;
            if (c->need) break;
            if (c->phase == ISURUS_HSV_BODY) {
                result = 1;
                break;
            }
            c->phase = ISURUS_HSV_CHUNK_END;
        } else if (c->phase == ISURUS_HSV_CHUNK_END) {
            if (n < 2) {
                if (n == 1 && p[0] != '\r') return 400;
                break;
            }
            if (p[0] != '\r' || p[1] != '\n') return 400;
            off += 2;
            c->wire += 2;
            c->phase = ISURUS_HSV_CHUNK_SIZE;
        } else if (c->phase == ISURUS_HSV_CHUNK_SIZE) {
            long len = isurus_hsv_line(p, n);
            uint64_t size = 0;
            long i = 0;
            if (len == -2) return 400;
            if (len == -1) {
                if (n > ISURUS_HSV_MAX_CHUNK_LINE) return 400;
                break;
            }
            if (len > ISURUS_HSV_MAX_CHUNK_LINE) return 400;
            for (; i < len; i++) {
                char ch = p[i];
                int d = (ch >= '0' && ch <= '9') ? ch - '0'
                      : (ch >= 'a' && ch <= 'f') ? ch - 'a' + 10
                      : (ch >= 'A' && ch <= 'F') ? ch - 'A' + 10 : -1;
                if (d < 0) break;
                if (size <= (uint64_t)1 << 40) size = size * 16U + (uint64_t)d;
            }
            if (i == 0) return 400;
            if (i < len && (p[i] != ';' || !isurus_hsv_is_field_value(p + i, (size_t)(len - i)))) return 400;
            if (size > max_body - (uint64_t)c->body.len) return 413;
            off += (size_t)len + 2U;
            c->wire += (uint64_t)len + 2U;
            if (c->wire > max_wire) return 413;
            c->need = size;
            c->phase = size ? ISURUS_HSV_CHUNK_DATA : ISURUS_HSV_TRAILER;
        } else { /* trailers: checked like headers, then dropped */
            long len = isurus_hsv_line(p, n);
            const char* colon;
            if (len == -2) return 400;
            if (len == -1) {
                if (n + c->trailer_len > max_head) return 431;
                break;
            }
            off += (size_t)len + 2U;
            if (len == 0) {
                result = 1;
                break;
            }
            colon = (const char*)memchr(p, ':', (size_t)len);
            if (!colon || !isurus_hsv_is_token(p, (size_t)(colon - p)) ||
                !isurus_hsv_is_field_value(colon + 1, (size_t)(p + len - colon - 1))) return 400;
            c->trailer_len += (size_t)len + 2U;
            if (c->trailer_len > max_head) return 431;
        }
    }
    if (off) {
        memmove(c->in.p, c->in.p + off, c->in.len - off);
        c->in.len -= off;
    }
    if (result == 1) {
        /* A str ends at the first NUL, so a body holding one would be cut. */
        if (c->body.len && memchr(c->body.p, '\0', c->body.len)) return 400;
        c->req.body = isurus_hsv_dup(c->body.p, c->body.len);
        if (!c->req.body) return 500;
        isurus_hsv_buf_free(&c->body);
    }
    return result;
}

/* ---------- the server ---------- */

typedef struct {
    isurus_hsv_config cfg;
    isurus_hsv_handler handler;
    void (*release)(void*);
    void* user;
    isurus_hsv_mutex mu;
    isurus_hsv_cond cv;
    isurus_hsv_conn* jobs_head;
    isurus_hsv_conn* jobs_tail;
    isurus_hsv_conn* done_head;
    int quit;
    int draining;
    int wake_pending;
    int running;    /* handlers executing */
    isurus_hs_sock_t wake[2];
    isurus_hsv_thread* threads;
    /* I/O thread only */
    isurus_hsv_conn** conns;
    int nconns;
    int64_t handled;
} isurus_hsv_server;

/* Only once every worker has been joined. */
static inline void isurus_hsv_destroy(isurus_hsv_server* s) {
    int i;
    for (i = 0; i < s->nconns; i++) isurus_hsv_conn_free(s->conns[i]);
    free(s->conns);
    free(s->threads);
    isurus_hsv_wake_close(s->wake);
    s->release(s->user);
    isurus_hsv_cond_free(&s->cv);
    isurus_hsv_mutex_free(&s->mu);
    free(s);
}

static inline void isurus_hsv_flush(isurus_hsv_conn* c) {
    while (c->out_off < c->out.len) {
        long w = isurus_hsv_send(c->fd, c->out.p + c->out_off, c->out.len - c->out_off);
        if (w < 0) {
            c->write_failed = 1;
            return;
        }
        if (w == 0) return;
        c->out_off += (size_t)w;
    }
}

/* Runs the handler for c->req and leaves the reply in c->out. */
static inline void isurus_hsv_run(isurus_hsv_server* s, isurus_hsv_conn* c, int keep_alive) {
    isurus_hsv_reply r;
    memset(&r, 0, sizeof(r));
    r.status = 200;
    s->handler(s->user, &c->req, &r);
    isurus_hsv_request_clear(&c->req);
    if (r.close) keep_alive = 0;
    if (r.invalid) {
        fprintf(stderr, "isurus http: handler reply rejected: %s\n", r.invalid);
        r.status = 500;
        r.headers.len = 0;
        r.body.len = 0;
        if (r.headers.p) r.headers.p[0] = '\0';
    } else if (!r.has_type && r.body.len) {
        (void)isurus_hsv_buf_str(&r.headers, "Content-Type: text/plain; charset=utf-8\r\n");
    }
    c->close_after = !keep_alive;
    c->out.len = 0;
    c->out_off = 0;
    if (isurus_hsv_format(&c->out, r.status, r.headers.p, r.body.p, r.body.len, keep_alive, c->head_only)) {
        c->write_failed = 1;
    }
    isurus_hsv_buf_free(&r.headers);
    isurus_hsv_buf_free(&r.body);
}

static inline ISURUS_HSV_THREAD_RET isurus_hsv_worker(void* arg) {
    isurus_hsv_server* s = (isurus_hsv_server*)arg;
    isurus_hsv_lock(&s->mu);
    for (;;) {
        isurus_hsv_conn* c;
        int keep_alive;
        while (!s->jobs_head && !s->quit) isurus_hsv_cond_wait(&s->cv, &s->mu);
        if (s->quit) break;
        c = s->jobs_head;
        s->jobs_head = c->next;
        if (!s->jobs_head) s->jobs_tail = NULL;
        s->running++;
        keep_alive = c->keep_alive && !s->draining && c->served + 1 < s->cfg.max_requests_per_connection;
        isurus_hsv_unlock(&s->mu);

        isurus_hsv_run(s, c, keep_alive);
        isurus_hsv_flush(c);

        isurus_hsv_lock(&s->mu);
        s->running--;
        c->next = s->done_head;
        s->done_head = c;
        if (!s->wake_pending) {
            s->wake_pending = 1;
            isurus_hsv_wake_send(s->wake[1]);
        }
    }
    isurus_hsv_unlock(&s->mu);
    return 0;
}

static inline void isurus_hsv_reject(isurus_hsv_conn* c, int status, const isurus_hsv_config* cfg, int64_t now) {
    static const char headers[] = "Content-Type: text/plain; charset=utf-8\r\n";
    const char* reason = isurus_hsv_reason(status);
    c->out.len = 0;
    c->out_off = 0;
    c->close_after = 1;
    if (isurus_hsv_format(&c->out, status, headers, reason, strlen(reason), 0, c->head_only)) {
        c->state = ISURUS_HSV_DEAD;
        return;
    }
    isurus_hsv_request_clear(&c->req);
    c->state = ISURUS_HSV_WRITE;
    c->deadline = now + cfg->write_timeout_ms;
}

static inline int64_t isurus_hsv_head_timeout(const isurus_hsv_config* cfg) {
    return cfg->header_timeout_ms < cfg->request_timeout_ms ? cfg->header_timeout_ms : cfg->request_timeout_ms;
}

/* The first byte of a request starts both of its deadlines. Neither moves
 * again, however slowly the rest arrives. */
static inline void isurus_hsv_begin(isurus_hsv_conn* c, const isurus_hsv_config* cfg, int64_t now) {
    if (c->started) return;
    c->started = 1;
    c->start = now;
    c->deadline = now + isurus_hsv_head_timeout(cfg);
}

/* Advances a connection that is reading or writing as far as it can without
 * blocking. */
static inline void isurus_hsv_advance(isurus_hsv_server* s, isurus_hsv_conn* c, int64_t now, int draining) {
    const isurus_hsv_config* cfg = &s->cfg;
    int reads = 0;
    for (;;) {
        if (c->state == ISURUS_HSV_READ) {
            int rc = c->in.len ? isurus_hsv_parse(c, cfg) : 0;
            if (c->in.len || c->phase != ISURUS_HSV_HEAD || rc) isurus_hsv_begin(c, cfg, now);
            /* Headers are in: what is left runs under the request deadline. */
            if (c->phase != ISURUS_HSV_HEAD) c->deadline = c->start + cfg->request_timeout_ms;
            if (rc == 1) {
                c->state = ISURUS_HSV_BUSY;
                c->next = NULL;
                isurus_hsv_lock(&s->mu);
                if (s->jobs_tail) s->jobs_tail->next = c;
                else s->jobs_head = c;
                s->jobs_tail = c;
                isurus_hsv_cond_signal(&s->cv);
                isurus_hsv_unlock(&s->mu);
                return;
            }
            if (rc > 1) {
                isurus_hsv_reject(c, rc, cfg, now);
                continue;
            }
            if (c->peer_eof) {
                c->state = ISURUS_HSV_DEAD;
                return;
            }
            if (c->in.cap - c->in.len < ISURUS_HSV_READ_CHUNK + 1U) {
                size_t cap = c->in.len + ISURUS_HSV_READ_CHUNK + 1U;
                char* p = (char*)realloc(c->in.p, cap);
                if (!p) {
                    c->state = ISURUS_HSV_DEAD;
                    return;
                }
                c->in.p = p;
                c->in.cap = cap;
            }
            {
                long got;
                /* One busy sender must not keep the loop from the others;
                 * poll reports the socket again. */
                if (reads++ >= 8) return;
                got = isurus_hsv_recv(c->fd, c->in.p + c->in.len, ISURUS_HSV_READ_CHUNK);
                if (got == 0) return;
                if (got < 0) {
                    c->peer_eof = 1;
                } else {
                    c->in.len += (size_t)got;
                    /* Empty lines count too, so they cannot hold off a 408. */
                    isurus_hsv_begin(c, cfg, now);
                }
            }
        } else if (c->state == ISURUS_HSV_WRITE) {
            if (!c->write_failed) isurus_hsv_flush(c);
            if (c->write_failed) {
                c->state = ISURUS_HSV_DEAD;
                return;
            }
            if (c->out_off < c->out.len) return;
            isurus_hsv_buf_free(&c->out);
            c->out_off = 0;
            if (c->close_after || draining) {
                /* Closing with unread input would reset the connection and can
                 * destroy the reply, so half-close and read to EOF first. */
                isurus_hsv_shutdown_write(c->fd);
                c->state = c->peer_eof ? ISURUS_HSV_DEAD : ISURUS_HSV_LINGER;
                c->deadline = now + ISURUS_HSV_LINGER_MS;
                return;
            }
            c->state = ISURUS_HSV_READ;
            c->phase = ISURUS_HSV_HEAD;
            c->started = 0;
            c->head_only = 0;
            c->scan = 0;
            c->deadline = now + cfg->idle_timeout_ms;
            if (c->in.len == 0) {
                isurus_hsv_buf_free(&c->in);
                if (c->peer_eof) c->state = ISURUS_HSV_DEAD;
                return;
            }
        } else {
            return;
        }
    }
}

static inline void isurus_hsv_accept(isurus_hsv_server* s, isurus_hs_sock_t lfd, int64_t now, int64_t* pause_until) {
    int k;
    for (k = 0; k < 64; k++) {
        isurus_hsv_conn* c;
        isurus_hs_sock_t fd;
        int victim = -1, i, one = 1;
        if (s->nconns >= s->cfg.max_connections) {
            /* Make room by dropping the connection that has been idle longest. */
            for (i = 0; i < s->nconns; i++) {
                if (s->conns[i]->state == ISURUS_HSV_READ && !s->conns[i]->started &&
                    (victim < 0 || s->conns[i]->deadline < s->conns[victim]->deadline)) {
                    victim = i;
                }
            }
            if (victim < 0) return;
        }
        fd = accept(lfd, NULL, NULL);
        if (fd == ISURUS_HS_INVALID_SOCK) {
            /* Out of descriptors and the like: do not spin on the listener. */
            if (!isurus_hsv_would_block()) *pause_until = now + 50;
            return;
        }
        c = (isurus_hsv_conn*)calloc(1, sizeof(*c));
        if (!c) {
            isurus_hs_close_sock(fd);
            return;
        }
        isurus_hsv_prepare_sock(fd);
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, (int)sizeof(one));
#ifdef SO_NOSIGPIPE
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
        c->fd = fd;
        c->state = ISURUS_HSV_READ;
        c->phase = ISURUS_HSV_HEAD;
        c->deadline = now + isurus_hsv_head_timeout(&s->cfg);
        if (victim >= 0) {
            isurus_hsv_conn_free(s->conns[victim]);
            s->conns[victim] = c;
        } else {
            s->conns[s->nconns++] = c;
        }
    }
}

/* The I/O loop: runs until a stop or signal has been drained. */
static inline void isurus_hsv_loop(isurus_hsv_server* s, isurus_hsv_slot* slot, isurus_hsv_pollfd* fds, long seen) {
    isurus_hs_sock_t lfd = slot->fd;
    int draining = 0, listening = 1, forced = 0, i;
    int64_t drain_deadline = 0, pause_until = 0;
    for (;;) {
        int64_t now = isurus_hsv_now_ms();
        int64_t wait = 100;
        long signals = isurus_hsv_signal_count() - seen;
        isurus_hsv_conn* done;
        size_t nfds = 0, base;
        int stop, kept = 0, accept_at = -1;

        isurus_hsv_global_lock();
        stop = slot->stop;
        isurus_hsv_global_unlock();
        if (!draining && (stop || signals > 0)) {
            draining = 1;
            drain_deadline = now + s->cfg.drain_timeout_ms;
            isurus_hsv_lock(&s->mu);
            s->draining = 1;
            isurus_hsv_unlock(&s->mu);
            isurus_hs_close_sock(lfd);
            listening = 0;
            for (i = 0; i < s->nconns; i++) {
                if (s->conns[i]->state == ISURUS_HSV_READ && !s->conns[i]->started) {
                    s->conns[i]->state = ISURUS_HSV_DEAD;
                }
            }
        }
        /* A second signal stops waiting. */
        if (draining && signals > 1) forced = 1;

        for (i = 0; i < s->nconns; i++) {
            isurus_hsv_conn* c = s->conns[i];
            if (c->state != ISURUS_HSV_BUSY && c->state != ISURUS_HSV_DEAD && now >= c->deadline) {
                if (c->state == ISURUS_HSV_READ && c->started) {
                    isurus_hsv_reject(c, 408, &s->cfg, now);
                    isurus_hsv_advance(s, c, now, draining);
                } else {
                    c->state = ISURUS_HSV_DEAD;
                }
            }
            if (c->state == ISURUS_HSV_DEAD) {
                isurus_hsv_conn_free(c);
                continue;
            }
            s->conns[kept++] = c;
        }
        s->nconns = kept;
        if (draining && (s->nconns == 0 || forced || now >= drain_deadline)) break;

        fds[nfds].fd = s->wake[0];
        fds[nfds].events = POLLIN;
        fds[nfds++].revents = 0;
        if (listening && now >= pause_until) {
            int room = s->nconns < s->cfg.max_connections;
            for (i = 0; !room && i < s->nconns; i++) {
                room = s->conns[i]->state == ISURUS_HSV_READ && !s->conns[i]->started;
            }
            if (room) {
                accept_at = (int)nfds;
                fds[nfds].fd = lfd;
                fds[nfds].events = POLLIN;
                fds[nfds++].revents = 0;
            }
        }
        base = nfds;
        for (i = 0; i < s->nconns; i++) {
            isurus_hsv_conn* c = s->conns[i];
            if (c->state == ISURUS_HSV_BUSY) continue;
            fds[nfds].fd = c->fd;
            fds[nfds].events = c->state == ISURUS_HSV_WRITE ? POLLOUT : POLLIN;
            fds[nfds++].revents = 0;
            if (c->deadline - now < wait) wait = c->deadline - now;
        }
        if (draining && drain_deadline - now < wait) wait = drain_deadline - now;
        if (wait < 0) wait = 0;
        if (isurus_hsv_poll(fds, nfds, (int)wait) <= 0) continue;
        now = isurus_hsv_now_ms();

        /* Connection events first: the indexes match the set just polled. */
        {
            size_t at = base;
            int n = s->nconns;
            for (i = 0; i < n; i++) {
                isurus_hsv_conn* c = s->conns[i];
                if (c->state == ISURUS_HSV_BUSY) continue;
                if (!fds[at++].revents) continue;
                if (c->state == ISURUS_HSV_LINGER) {
                    char tmp[4096];
                    long got = isurus_hsv_recv(c->fd, tmp, sizeof(tmp));
                    if (got < 0) c->state = ISURUS_HSV_DEAD;
                } else {
                    isurus_hsv_advance(s, c, now, draining);
                }
            }
        }
        if (fds[0].revents) {
            isurus_hsv_wake_drain(s->wake[0]);
            isurus_hsv_lock(&s->mu);
            done = s->done_head;
            s->done_head = NULL;
            s->wake_pending = 0;
            isurus_hsv_unlock(&s->mu);
            while (done) {
                isurus_hsv_conn* c = done;
                done = c->next;
                c->served++;
                s->handled++;
                c->state = ISURUS_HSV_WRITE;
                c->deadline = now + s->cfg.write_timeout_ms;
                if (draining) c->close_after = 1;
                isurus_hsv_advance(s, c, now, draining);
            }
        }
        if (accept_at >= 0 && fds[accept_at].revents) isurus_hsv_accept(s, lfd, now, &pause_until);
    }
    if (listening) isurus_hs_close_sock(lfd);
}

static inline int isurus_hsv_config_ok(const isurus_hsv_config* c) {
    const int64_t hour = 3600000;
    return c->workers >= 1 && c->workers <= 256 &&
           c->max_connections >= 1 && c->max_connections <= 65536 &&
           c->max_header_bytes >= 256 && c->max_header_bytes <= 1048576 &&
           c->max_body_bytes >= 0 && c->max_body_bytes <= 1073741824 &&
           c->header_timeout_ms >= 1 && c->header_timeout_ms <= hour &&
           c->request_timeout_ms >= 1 && c->request_timeout_ms <= hour &&
           c->idle_timeout_ms >= 1 && c->idle_timeout_ms <= hour &&
           c->write_timeout_ms >= 1 && c->write_timeout_ms <= hour &&
           c->drain_timeout_ms >= 0 && c->drain_timeout_ms <= hour &&
           c->max_requests_per_connection >= 1;
}

/* Serves until httpd_stop or SIGINT/SIGTERM, then drains. Takes ownership of
 * `user` (released with `release`, possibly after this returns if a handler
 * outlives the drain deadline). Returns the number of requests handled, or -1
 * with *err set to a constant message. */
static inline int64_t isurus_hsv_serve(int64_t handle, const isurus_hsv_config* cfg, isurus_hsv_handler handler,
                                       void* user, void (*release)(void*), const char** err) {
    isurus_hsv_server* s = NULL;
    isurus_hsv_slot* slot;
    isurus_hsv_pollfd* fds = NULL;
    int started = 0, left, i;
    int64_t handled;
    long seen;

    *err = NULL;
    if (!isurus_hsv_config_ok(cfg)) *err = "http serve: invalid server config";
    if (!*err) {
        s = (isurus_hsv_server*)calloc(1, sizeof(*s));
        if (s) {
            s->conns = (isurus_hsv_conn**)calloc((size_t)cfg->max_connections, sizeof(*s->conns));
            s->threads = (isurus_hsv_thread*)calloc((size_t)cfg->workers, sizeof(*s->threads));
            fds = (isurus_hsv_pollfd*)calloc((size_t)cfg->max_connections + 2U, sizeof(*fds));
        }
        if (!s || !s->conns || !s->threads || !fds || isurus_hsv_wake_open(s->wake) != 0) {
            *err = "http serve: out of memory or descriptors";
        }
    }
    if (!*err) {
        isurus_hsv_global_lock();
        slot = isurus_hsv_slot_for(handle);
        if (!slot) *err = "http serve: not a listening server";
        else if (slot->serving) *err = "http serve: server is already serving";
        else {
            slot->serving = 1;
            slot->wake_w = s->wake[1];
        }
        isurus_hsv_global_unlock();
        if (*err) isurus_hsv_wake_close(s->wake);
    }
    if (*err) {
        if (s) {
            free(s->conns);
            free(s->threads);
            free(s);
        }
        free(fds);
        release(user);
        return -1;
    }
    slot = &isurus_hsv_slots[handle % ISURUS_HSV_MAX_SERVERS];
    s->cfg = *cfg;
    s->handler = handler;
    s->release = release;
    s->user = user;
    isurus_hsv_mutex_init(&s->mu);
    isurus_hsv_cond_init(&s->cv);
    isurus_hsv_signals_install();
    seen = isurus_hsv_signal_count();

    /* Reference counts must be atomic before a second thread exists. */
    if (!isurus_str_rc_mt) isurus_str_rc_mt = 1;
    for (i = 0; i < cfg->workers; i++) {
#ifdef _WIN32
        s->threads[i] = (HANDLE)_beginthreadex(NULL, 8U * 1024U * 1024U, isurus_hsv_worker, s,
                                               STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        if (!s->threads[i]) break;
#else
        pthread_attr_t attr;
        int rc;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 8U * 1024U * 1024U);
        rc = pthread_create(&s->threads[i], &attr, isurus_hsv_worker, s);
        pthread_attr_destroy(&attr);
        if (rc != 0) break;
#endif
        started++;
    }
    if (started == cfg->workers) {
        isurus_hsv_loop(s, slot, fds, seen);
    } else {
        *err = "http serve: could not start worker threads";
        isurus_hs_close_sock(slot->fd);
    }

    isurus_hsv_global_lock();
    slot->in_use = 0;
    slot->serving = 0;
    isurus_hsv_global_unlock();
    isurus_hsv_signals_restore();

    isurus_hsv_lock(&s->mu);
    s->quit = 1;
    s->jobs_head = NULL;
    s->jobs_tail = NULL;
    left = s->running;
    if (left) {
        /* A handler is still running. Cut its client off and let the last
         * thread out free the server. */
        for (i = 0; i < s->nconns; i++) isurus_hsv_shutdown_both(s->conns[i]->fd);
    }
    isurus_hsv_cond_broadcast(&s->cv);
    isurus_hsv_unlock(&s->mu);
    handled = s->handled;
    free(fds);

    for (i = 0; i < started; i++) {
#ifdef _WIN32
        if (!left) WaitForSingleObject(s->threads[i], INFINITE);
        CloseHandle(s->threads[i]);
#else
        if (!left) pthread_join(s->threads[i], NULL);
        else pthread_detach(s->threads[i]);
#endif
    }
    if (left) {
        /* The server and `user` stay allocated: the stuck threads use them, and
         * the process is expected to exit soon. */
        *err = "http serve: drain deadline passed with handlers still running";
        return -1;
    }
    isurus_hsv_destroy(s);
    return *err ? -1 : handled;
}

#endif /* ISURUS_HTTP_SERVE_H */
