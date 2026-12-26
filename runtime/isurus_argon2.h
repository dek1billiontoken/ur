/* Argon2id (RFC 9106) behind the crypto_argon2id built-in: one lane, a 16-byte
 * salt, a 32-byte result. Needs isurus_rt.h and vendor/monocypher.c first. */
#ifndef ISURUS_ARGON2_H
#define ISURUS_ARGON2_H

/* The cost usually comes from configuration or a stored hash. A bad one stops
 * the program rather than quietly weakening the hash. */
static inline void isurus_argon2id_raw(uint8_t out[32], isurus_str password, const uint8_t salt[16],
                                       uint32_t memory_kib, uint32_t passes) {
    crypto_argon2_config cfg;
    crypto_argon2_inputs in;
    void* work;
    const char* pw = password ? password : "";
    size_t len = strlen(pw);
    size_t bytes = (size_t)memory_kib * 1024U;
    if (memory_kib < 8U || memory_kib > 4194303U) {
        isurus_contract_fail("pre", "crypto_argon2id", "memory_kib >= 8 && memory_kib <= 4194303", 0);
    }
    if (passes == 0U) isurus_contract_fail("pre", "crypto_argon2id", "passes >= 1", 0);
    if (len > UINT32_MAX) isurus_contract_fail("pre", "crypto_argon2id", "password shorter than 4 GiB", 0);
    /* 32-bit targets (WebAssembly): the size must not wrap. */
    if (bytes / 1024U != memory_kib) isurus_oom();
    work = malloc(bytes);
    if (!work) isurus_oom();
    cfg.algorithm = CRYPTO_ARGON2_ID;
    cfg.nb_blocks = memory_kib;
    cfg.nb_passes = passes;
    cfg.nb_lanes = 1U;
    in.pass = (const uint8_t*)pw;
    in.salt = salt;
    in.pass_size = (uint32_t)len;
    in.salt_size = 16U;
    crypto_argon2(out, 32U, work, cfg, in, crypto_argon2_no_extras);
    crypto_wipe(work, bytes);
    free(work);
}

#endif /* ISURUS_ARGON2_H */
