#define _POSIX_C_SOURCE 200809L
#include "ffi_bench_helper.h"
#include <string.h>
#include <time.h>

double vec2_dot(Vec2 a, Vec2 b) {
    return a.x * b.x + a.y * b.y;
}

size_t cstr_roundtrip_len(const char *s) {
    if (s == NULL) {
        return 0;
    }
    return strlen(s);
}

int64_t bench_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}
