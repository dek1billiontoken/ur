mod isurus_libsodium

// Pure-Isurus bindings for system libsodium via first-class extern "C".

#[link(lib = "sodium")]
extern "C" {
    pub fn sodium_init() -> c_int uses [FFI("sodium")]
    pub fn sodium_version_string() -> c_str uses [FFI("sodium")]
    pub fn randombytes_random() -> c_uint uses [FFI("sodium")]
    pub fn randombytes_uniform(upper_bound: c_uint) -> c_uint uses [FFI("sodium")]
    pub fn crypto_generichash_bytes() -> c_size uses [FFI("sodium")]
    pub fn crypto_sign_publickeybytes() -> c_size uses [FFI("sodium")]
    pub fn crypto_sign_secretkeybytes() -> c_size uses [FFI("sodium")]
}

pub fn init() -> i64 uses [FFI("sodium")] {
    return sodium_init() as i64
}

pub fn version() -> str uses [FFI("sodium")] {
    return str_from_cstr(sodium_version_string())
}
