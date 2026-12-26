#ifndef FFI_BENCH_HELPER_H
#define FFI_BENCH_HELPER_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    double x;
    double y;
} Vec2;

double vec2_dot(Vec2 a, Vec2 b);
size_t cstr_roundtrip_len(const char *s);
int64_t bench_now_ns(void);

#endif
