mod isurus_zlib

// Pure-Isurus bindings for system zlib (libz) via first-class extern "C".

pub fn Z_OK() -> i64 { return 0 }
pub fn Z_STREAM_END() -> i64 { return 1 }
pub fn Z_BEST_COMPRESSION() -> i64 { return 9 }
pub fn Z_DEFAULT_COMPRESSION() -> i64 { return -1 }

#[link(lib = "z", header = "zlib.h")]
extern "C" {
    pub fn zlibVersion() -> c_str uses [FFI("z")]
    pub fn crc32(crc: c_ulong, buf: Ptr[u8], len: c_uint) -> c_ulong uses [FFI("z")]
    pub fn adler32(adler: c_ulong, buf: Ptr[u8], len: c_uint) -> c_ulong uses [FFI("z")]
    pub fn compressBound(source_len: c_ulong) -> c_ulong uses [FFI("z")]
}

pub fn version() -> str uses [FFI("z")] {
    return str_from_cstr(zlibVersion())
}

pub fn crc32_str(data: str) -> i64 uses [FFI("z")] {
    let init: c_ulong = crc32(0 as c_ulong, ptr_null(), 0 as c_uint)
    let len: i64 = str_len(data)
    return crc32(init, cstr_from_str(data) as Ptr[u8], len as c_uint) as i64
}

pub fn adler32_str(data: str) -> i64 uses [FFI("z")] {
    let init: c_ulong = adler32(0 as c_ulong, ptr_null(), 0 as c_uint)
    let len: i64 = str_len(data)
    return adler32(init, cstr_from_str(data) as Ptr[u8], len as c_uint) as i64
}
