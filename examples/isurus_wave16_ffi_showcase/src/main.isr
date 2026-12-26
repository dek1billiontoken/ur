mod isurus_wave16_ffi_showcase

// Live Wave 16 C FFI Showcase: calls real system libz, libsqlite3, and libsodium
// directly from pure Isurus using #[link(...)], extern "C" { ... }, and typed pointers.

#[link(lib = "z", header = "zlib.h")]
extern "C" {
    fn zlibVersion() -> c_str uses [FFI("z")]
    fn crc32(crc: c_ulong, buf: Ptr[u8], len: c_uint) -> c_ulong uses [FFI("z")]
    fn adler32(adler: c_ulong, buf: Ptr[u8], len: c_uint) -> c_ulong uses [FFI("z")]
}

#[link(lib = "sqlite3")]
extern "C" {
    fn sqlite3_libversion() -> c_str uses [FFI("sqlite3")]
    fn sqlite3_libversion_number() -> c_int uses [FFI("sqlite3")]
}

#[link(lib = "sodium")]
extern "C" {
    fn sodium_init() -> c_int uses [FFI("sodium")]
    fn sodium_version_string() -> c_str uses [FFI("sodium")]
    fn randombytes_uniform(upper_bound: c_uint) -> c_uint uses [FFI("sodium")]
    fn crypto_generichash_bytes() -> c_size uses [FFI("sodium")]
}

pub fn main() -> i64 uses [FFI("z"), FFI("sqlite3"), FFI("sodium"), IO] {
    // 1. zlib live CRC-32 & Adler-32
    let zver: str = str_from_cstr(zlibVersion())
    let payload: str = "123456789"
    let c0: c_ulong = crc32(0 as c_ulong, ptr_null(), 0 as c_uint)
    let crc: i64 = crc32(c0, cstr_from_str(payload) as Ptr[u8], 9 as c_uint) as i64
    let a0: c_ulong = adler32(0 as c_ulong, ptr_null(), 0 as c_uint)
    let adler: i64 = adler32(a0, cstr_from_str(payload) as Ptr[u8], 9 as c_uint) as i64
    print(str_concat("[zlib] version=", str_concat(zver, str_concat(" crc32=", str_concat(i64_to_str(crc), str_concat(" adler32=", i64_to_str(adler)))))))
    if crc != 3421780262 {
        return 1
    }

    // 2. libsqlite3 live version probe
    let sqver: str = str_from_cstr(sqlite3_libversion())
    let sqnum: i64 = sqlite3_libversion_number() as i64
    print(str_concat("[sqlite3] version=", str_concat(sqver, str_concat(" num=", i64_to_str(sqnum)))))
    if sqnum < 3000000 {
        return 2
    }

    // 3. libsodium live init + CSPRNG + BLAKE2b digest size
    let rc: i64 = sodium_init() as i64
    let sver: str = str_from_cstr(sodium_version_string())
    let rval: i64 = randombytes_uniform(1000 as c_uint) as i64
    let hbytes: i64 = crypto_generichash_bytes() as i64
    print(str_concat("[libsodium] version=", str_concat(sver, str_concat(" blake2b_bytes=", str_concat(i64_to_str(hbytes), str_concat(" sample_rng=", i64_to_str(rval)))))))
    if rc < 0 || hbytes != 32 {
        return 3
    }

    print("PASS: Wave 16 C FFI showcase (zlib + sqlite3 + libsodium live)")
    return 0
}
