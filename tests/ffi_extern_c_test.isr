mod ffi_extern_c_test

// Wave 16 E2E test: exercises first-class extern "C" against custom C99 SDK
// (tests/fixtures/mini_c_sdk.{h,c}) AND real system libz (zlib).

pub opaque type MiniCtx;
pub opaque type MiniCursor;

#[repr(C)]
pub struct MiniVec2 {
    x: f64,
    y: f64,
}

#[repr(C)]
pub struct MiniStats {
    count: i64,
    sum: i64,
    min_val: i64,
    max_val: i64,
    mean: f64,
}

// Custom C99 SDK declarations (compiled via --c-source tests/fixtures/mini_c_sdk.c)
extern "C" {
    fn mini_sdk_version() -> c_str uses [FFI("mini_c_sdk")]
    fn mini_ctx_create(name: c_str) -> MutPtr[MiniCtx] uses [FFI("mini_c_sdk")]
    fn mini_ctx_destroy(ctx: MutPtr[MiniCtx]) uses [FFI("mini_c_sdk")]
    fn mini_ctx_name(ctx: Ptr[MiniCtx]) -> c_str uses [FFI("mini_c_sdk")]
    fn mini_ctx_set_tag(ctx: MutPtr[MiniCtx], tag: c_str) -> c_int uses [FFI("mini_c_sdk")]
    fn mini_ctx_tag(ctx: Ptr[MiniCtx]) -> c_str uses [FFI("mini_c_sdk")]

    fn mini_cursor_open(ctx: MutPtr[MiniCtx], start_pos: i64) -> MutPtr[MiniCursor] uses [FFI("mini_c_sdk")]
    fn mini_cursor_close(cursor: MutPtr[MiniCursor]) uses [FFI("mini_c_sdk")]
    fn mini_cursor_pos(cursor: Ptr[MiniCursor]) -> i64 uses [FFI("mini_c_sdk")]
    fn mini_cursor_advance(cursor: MutPtr[MiniCursor], delta: i64) -> c_int uses [FFI("mini_c_sdk")]

    fn mini_vec2_dot(a: MiniVec2, b: MiniVec2) -> f64 uses [FFI("mini_c_sdk")]
    fn mini_vec2_add(a: MiniVec2, b: MiniVec2) -> MiniVec2 uses [FFI("mini_c_sdk")]
    fn mini_vec2_norm_sq(v: MiniVec2) -> f64 uses [FFI("mini_c_sdk")]

    fn mini_sum_variadic(count: c_int, ...) -> c_int uses [FFI("mini_c_sdk")]
    fn mini_error_message(code: c_int) -> c_str uses [FFI("mini_c_sdk")]
}

// Real system library (zlib) declarations
#[link(lib = "z", header = "zlib.h")]
extern "C" {
    fn zlibVersion() -> c_str uses [FFI("z")]
    fn crc32(crc: c_ulong, buf: Ptr[u8], len: c_uint) -> c_ulong uses [FFI("z")]
}

// Exported C-ABI function (unmangled symbol callable from C)
pub extern "C" fn isurus_c_add(a: c_int, b: c_int) -> c_int {
    return a + b
}

pub fn test_opaque_handles_and_c_strings() -> bool uses [FFI("mini_c_sdk")] {
    let ver: str = str_from_cstr(mini_sdk_version())
    if ver != "mini_c_sdk/1.0.0-c99" {
        return false
    }
    let ctx: MutPtr[MiniCtx] = mini_ctx_create(cstr_from_str("isurus-w16"))
    if ptr_is_null(ctx) {
        return false
    }
    let name: str = str_from_cstr(mini_ctx_name(ctx))
    let rc_tag: c_int = mini_ctx_set_tag(ctx, cstr_from_str("ffi-ok"))
    let tag: str = str_from_cstr(mini_ctx_tag(ctx))

    let cursor: MutPtr[MiniCursor] = mini_cursor_open(ctx, 10)
    let p0: i64 = mini_cursor_pos(cursor)
    let rc_adv: c_int = mini_cursor_advance(cursor, 5)
    let p1: i64 = mini_cursor_pos(cursor)

    mini_cursor_close(cursor)
    mini_ctx_destroy(ctx)

    return name == "isurus-w16" && (rc_tag as i64) == 0 && tag == "ffi-ok" && p0 == 10 && (rc_adv as i64) == 0 && p1 == 15
}

pub fn test_repr_c_structs_by_value() -> bool uses [FFI("mini_c_sdk")] {
    let a = MiniVec2 { x: 3.0, y: 4.0 }
    let b = MiniVec2 { x: 1.0, y: 2.0 }
    let dot: f64 = mini_vec2_dot(a, b)
    let sum_v: MiniVec2 = mini_vec2_add(a, b)
    let n2: f64 = mini_vec2_norm_sq(a)
    return dot == 11.0 && sum_v.x == 4.0 && sum_v.y == 6.0 && n2 == 25.0
}

pub fn test_variadic_and_errors() -> bool uses [FFI("mini_c_sdk")] {
    let total: c_int = mini_sum_variadic(4 as c_int, 10 as c_int, 20 as c_int, 30 as c_int, 40 as c_int)
    let ok_msg: str = str_from_cstr(mini_error_message(0 as c_int))
    let exported: c_int = isurus_c_add(19 as c_int, 23 as c_int)
    return (total as i64) == 100 && ok_msg == "ok" && (exported as i64) == 42
}

pub fn test_real_zlib_crc32() -> bool uses [FFI("z")] {
    let ver: str = str_from_cstr(zlibVersion())
    if str_len(ver) == 0 {
        return false
    }
    let payload: str = "123456789"
    let c0: c_ulong = crc32(0 as c_ulong, ptr_null(), 0 as c_uint)
    let c1: c_ulong = crc32(c0, cstr_from_str(payload) as Ptr[u8], 9 as c_uint)
    // Standard IEEE 802.3 CRC-32 of "123456789" is 0xcbf43926 (3421780262)
    return (c1 as i64) == 3421780262
}

pub fn main() -> i64 uses [FFI("mini_c_sdk"), FFI("z"), IO] {
    if !test_opaque_handles_and_c_strings() {
        print("FAIL: test_opaque_handles_and_c_strings")
        return 1
    }
    if !test_repr_c_structs_by_value() {
        print("FAIL: test_repr_c_structs_by_value")
        return 2
    }
    if !test_variadic_and_errors() {
        print("FAIL: test_variadic_and_errors")
        return 3
    }
    if !test_real_zlib_crc32() {
        print("FAIL: test_real_zlib_crc32")
        return 4
    }
    print("PASS: ffi_extern_c_test (opaque handles, #[repr(C)], variadic, C-ABI export, real libz crc32)")
    return 0
}
