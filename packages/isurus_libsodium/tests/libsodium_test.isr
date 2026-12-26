mod libsodium_test

use isurus_libsodium

pub fn main() -> i64
    uses [FFI("sodium")]
{
    let init_res: Result[bool, SodiumError] = init()
    match init_res {
        Err(_) => return 1,
        Ok(_) => {}
    }

    let ver: str = version_string()
    if str_len(ver) == 0 {
        return 2
    }

    let def_len: usize = blake2b_default_len()
    if def_len != GENERICHASH_BYTES_DEFAULT {
        return 3
    }

    if !blake2b_len_valid(32) || blake2b_len_valid(4) {
        return 4
    }

    if !blake2b_keylen_valid(0) || !blake2b_keylen_valid(32) || blake2b_keylen_valid(5) {
        return 5
    }

    // Verify randombytes_random is callable and produces values
    let a: u32 = random_u32()
    let b: u32 = random_u32()
    if a == 0 && b == 0 {
        return 6
    }

    // Verify null output rejection
    let bad: Result[usize, SodiumError] = blake2b(0, 32, "abc" as *const u8, 3)
    match bad {
        Ok(_) => return 7,
        Err(e) => {
            if sodium_error_code(e) != -1 {
                return 8
            }
        }
    }

    return 0
}
