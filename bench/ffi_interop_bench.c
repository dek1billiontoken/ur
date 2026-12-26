#define _POSIX_C_SOURCE 200809L
#include "ffi_bench_helper.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <zlib.h>

#define CRC_ITERS 10000000UL
#define VEC2_ITERS 10000000UL
#define CSTR_ITERS 1000000UL

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(void) {
    unsigned char buf[64];
    for (size_t i = 0; i < sizeof(buf); i++) {
        buf[i] = (unsigned char)('A' + (i % 26));
    }

    /* Warmup */
    volatile uLong sink_crc = crc32(0L, Z_NULL, 0);
    sink_crc = crc32((uLong)sink_crc, buf, (uInt)sizeof(buf));

    /* 1. 10M calls to zlib crc32() on a 64-byte buffer */
    uint64_t t0 = now_ns();
    uLong crc = crc32(0L, Z_NULL, 0);
    for (unsigned long i = 0; i < CRC_ITERS; i++) {
        crc = crc32(crc, buf, (uInt)sizeof(buf));
    }
    uint64_t t1 = now_ns();
    sink_crc = crc;
    double crc_ms = (double)(t1 - t0) / 1e6;
    double crc_ns_per_call = (double)(t1 - t0) / (double)CRC_ITERS;

    /* 2. 10M #[repr(C)] struct-by-value Vec2 dot product calls (cross-TU) */
    volatile double sink_dot = 0.0;
    uint64_t t2 = now_ns();
    double acc = 0.0;
    for (unsigned long i = 0; i < VEC2_ITERS; i++) {
        double v = (double)(i & 1023UL) * 0.25;
        Vec2 a = { v, v + 1.0 };
        Vec2 b = { 1.5, -0.5 };
        acc += vec2_dot(a, b);
    }
    uint64_t t3 = now_ns();
    sink_dot = acc;
    double dot_ms = (double)(t3 - t2) / 1e6;
    double dot_ns_per_call = (double)(t3 - t2) / (double)VEC2_ITERS;

    /* 3. 1M c_str length/marshal round-trips (cross-TU) */
    const char *sample = "isurus_wave16_extern_c_ffi_interop_benchmark_payload";
    volatile size_t sink_len = 0;
    uint64_t t4 = now_ns();
    size_t len_acc = 0;
    for (unsigned long i = 0; i < CSTR_ITERS; i++) {
        len_acc += cstr_roundtrip_len(sample);
    }
    uint64_t t5 = now_ns();
    sink_len = len_acc;
    double cstr_ms = (double)(t5 - t4) / 1e6;
    double cstr_ns_per_call = (double)(t5 - t4) / (double)CSTR_ITERS;

    printf("zlib_crc32_10M:   %.3f ms (%.2f ns/call, sink=0x%08lx)\n",
           crc_ms, crc_ns_per_call, (unsigned long)sink_crc);
    printf("vec2_dot_10M:     %.3f ms (%.2f ns/call, sink=%.3f)\n",
           dot_ms, dot_ns_per_call, (double)sink_dot);
    printf("cstr_len_1M:      %.3f ms (%.2f ns/call, sink=%zu)\n",
           cstr_ms, cstr_ns_per_call, (size_t)sink_len);
    return 0;
}
