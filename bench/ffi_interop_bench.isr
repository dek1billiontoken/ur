mod ffi_interop_bench

// Wave 16 first-class extern "C" benchmark (matches bench/ffi_interop_bench.c).
// Workloads:
//   1. 10,000,000 calls to zlib crc32() on a 64-byte buffer
//   2. 10,000,000 #[repr(C)] Vec2 struct-by-value calls to vec2_dot() (cross-TU)
//   3.  1,000,000 c_str length/marshal round-trips to cstr_roundtrip_len() (cross-TU)
//
// Expected C99 baseline sinks:
//   zlib_crc32_10M: 3762805923 (0xe047dca3)
//   vec2_dot_10M:   1273719280.000
//   cstr_len_1M:    52000000

#[repr(C)]
pub struct Vec2 {
    x: f64,
    y: f64,
}

#[link(lib = "z", header = "zlib.h")]
extern "C" {
    fn crc32(crc: c_ulong, buf: Ptr[u8], len: c_uint) -> c_ulong uses [FFI("z")]
}

extern "C" {
    fn vec2_dot(a: Vec2, b: Vec2) -> f64 uses [FFI("ffi_bench_helper")]
    fn cstr_roundtrip_len(s: c_str) -> c_size uses [FFI("ffi_bench_helper")]
    fn bench_now_ns() -> i64 uses [FFI("ffi_bench_helper")]
}

pub fn main() -> i64
    uses [FFI("z"), FFI("ffi_bench_helper"), IO]
{
    let payload_64: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKL"
    let payload_ptr: Ptr[u8] = cstr_from_str(payload_64) as Ptr[u8]

    // 1. 10M calls to zlib crc32() on a 64-byte buffer
    let t0: i64 = bench_now_ns()
    let mut crc: c_ulong = crc32(0 as c_ulong, ptr_null(), 0 as c_uint)
    let mut i: i64 = 0
    while i < 10000000 {
        crc = crc32(crc, payload_ptr, 64 as c_uint)
        i = i + 1
    }
    let t1: i64 = bench_now_ns()

    // 2. 10M #[repr(C)] struct-by-value Vec2 dot product calls (cross-TU)
    let mut acc: f64 = 0.0
    let mut j: i64 = 0
    while j < 10000000 {
        let v: f64 = ((j % 1024) as f64) * 0.25
        let a: Vec2 = Vec2 { x: v, y: v + 1.0 }
        let b: Vec2 = Vec2 { x: 1.5, y: -0.5 }
        acc = acc + vec2_dot(a, b)
        j = j + 1
    }
    let t2: i64 = bench_now_ns()

    // 3. 1M c_str length/marshal round-trips (cross-TU)
    let sample: str = "isurus_wave16_extern_c_ffi_interop_benchmark_payload"
    let mut len_acc: i64 = 0
    let mut k: i64 = 0
    while k < 1000000 {
        let s_ptr: c_str = cstr_from_str(sample)
        len_acc = len_acc + (cstr_roundtrip_len(s_ptr) as i64)
        k = k + 1
    }
    let t3: i64 = bench_now_ns()

    print(str_concat("zlib_crc32_10M_ns=", i64_to_str(t1 - t0)))
    print(str_concat("vec2_dot_10M_ns=", i64_to_str(t2 - t1)))
    print(str_concat("cstr_len_1M_ns=", i64_to_str(t3 - t2)))
    print(str_concat("crc_sink=", i64_to_str(crc as i64)))
    print(str_concat("len_sink=", i64_to_str(len_acc)))

    // Guard against dead-code elimination and verify exact parity with C99 sinks
    if (crc as i64) != 3762805923 {
        return 1
    }
    if len_acc != 52000000 {
        return 2
    }
    if acc < 1273719279.0 || acc > 1273719281.0 {
        return 3
    }
    return 0
}
