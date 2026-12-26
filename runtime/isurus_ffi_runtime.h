#ifndef ISURUS_FFI_RUNTIME_H
#define ISURUS_FFI_RUNTIME_H

/*
 * Isurus Wave 16 — Track 7: FFI C99 Runtime Safety Helpers
 *
 * Strict ISO C99 (-std=c99 -O2 -Wall -Wextra -Werror -pthread).
 * Zero dependency on -lm. All helpers are static inline.
 * Cross-OS guards for POSIX (<dlfcn.h>) and Win32 (<windows.h>).
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32) || defined(_WIN64)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

/* Status codes */
#define ISURUS_FFI_OK               0
#define ISURUS_FFI_ERR_NULL        -1
#define ISURUS_FFI_ERR_INTERIOR_NUL -2
#define ISURUS_FFI_ERR_OVERFLOW    -3
#define ISURUS_FFI_ERR_OOM         -4
#define ISURUS_FFI_ERR_BAD_ALIGN   -5
#define ISURUS_FFI_ERR_DL          -6

/* -------------------------------------------------------------------------
 * Safe C-string helpers
 * ------------------------------------------------------------------------- */

/*
 * Returns 1 if `data[0..len)` contains an interior NUL byte ('\0'),
 * or 0 otherwise. NULL-safe.
 */
static inline int isurus_cstr_has_interior_nul(const char *data, size_t len) {
    size_t i;
    if (data == NULL || len == 0u) {
        return 0;
    }
    for (i = 0u; i < len; ++i) {
        if (data[i] == '\0') {
            return 1;
        }
    }
    return 0;
}

/*
 * Allocates a NUL-terminated copy of `data[0..len)` in `*out_cstr`.
 * Rejects interior NUL bytes to prevent C-string truncation attacks.
 * Returns ISURUS_FFI_OK on success, or a negative ISURUS_FFI_ERR_* code.
 */
static inline int isurus_cstr_from_buf(const char *data, size_t len, char **out_cstr) {
    char *copy;
    if (out_cstr == NULL) {
        errno = EINVAL;
        return ISURUS_FFI_ERR_NULL;
    }
    *out_cstr = NULL;

    if (data == NULL && len > 0u) {
        errno = EINVAL;
        return ISURUS_FFI_ERR_NULL;
    }
    if (len == SIZE_MAX) {
        errno = EOVERFLOW;
        return ISURUS_FFI_ERR_OVERFLOW;
    }
    if (isurus_cstr_has_interior_nul(data, len)) {
        errno = EINVAL;
        return ISURUS_FFI_ERR_INTERIOR_NUL;
    }

    copy = (char *)malloc(len + 1u);
    if (copy == NULL) {
        errno = ENOMEM;
        return ISURUS_FFI_ERR_OOM;
    }
    if (len > 0u) {
        memcpy(copy, data, len);
    }
    copy[len] = '\0';
    *out_cstr = copy;
    return ISURUS_FFI_OK;
}

static inline void isurus_cstr_free(char *cstr) {
    free(cstr);
}

/*
 * Bounded strlen equivalent: returns number of bytes before '\0',
 * scanning at most `max_len` bytes. NULL-safe.
 */
static inline size_t isurus_cstr_len_bounded(const char *s, size_t max_len) {
    size_t i;
    if (s == NULL || max_len == 0u) {
        return 0u;
    }
    for (i = 0u; i < max_len; ++i) {
        if (s[i] == '\0') {
            return i;
        }
    }
    return max_len;
}

/* -------------------------------------------------------------------------
 * Thread-local errno helpers
 * ------------------------------------------------------------------------- */

static inline int isurus_ffi_errno_get(void) {
    return errno;
}

static inline void isurus_ffi_errno_clear(void) {
    errno = 0;
}

/* -------------------------------------------------------------------------
 * Cross-OS dynamic loader (POSIX dlfcn / Win32 LoadLibraryA)
 * ------------------------------------------------------------------------- */

static inline void *isurus_ffi_dlopen(const char *path) {
    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return NULL;
    }
#if defined(_WIN32) || defined(_WIN64)
    return (void *)LoadLibraryA(path);
#else
    return dlopen(path, RTLD_LAZY | RTLD_LOCAL);
#endif
}

static inline void *isurus_ffi_dlsym(void *handle, const char *symbol) {
    if (handle == NULL || symbol == NULL || symbol[0] == '\0') {
        errno = EINVAL;
        return NULL;
    }
#if defined(_WIN32) || defined(_WIN64)
    return (void *)GetProcAddress((HMODULE)handle, symbol);
#else
    return dlsym(handle, symbol);
#endif
}

static inline int isurus_ffi_dlclose(void *handle) {
    if (handle == NULL) {
        errno = EINVAL;
        return ISURUS_FFI_ERR_NULL;
    }
#if defined(_WIN32) || defined(_WIN64)
    return (FreeLibrary((HMODULE)handle) != 0) ? ISURUS_FFI_OK : ISURUS_FFI_ERR_DL;
#else
    return (dlclose(handle) == 0) ? ISURUS_FFI_OK : ISURUS_FFI_ERR_DL;
#endif
}

/* -------------------------------------------------------------------------
 * Safe aligned buffer / zeroizing helper for FFI out-parameters
 * ------------------------------------------------------------------------- */

typedef struct isurus_ffi_buf_hdr {
    void *raw_ptr;
    size_t len;
    size_t magic;
} isurus_ffi_buf_hdr_t;

#define ISURUS_FFI_BUF_MAGIC ((size_t)0x4953525553464649ULL)

static inline int isurus_ffi_is_pow2(size_t v) {
    return (v != 0u) && ((v & (v - 1u)) == 0u);
}

/*
 * Constant-time-style volatile byte zeroization (prevents dead-store
 * elimination by optimizing compilers for crypto/libsodium buffers).
 */
static inline void isurus_ffi_zero_bytes(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    size_t i;
    if (ptr == NULL) {
        return;
    }
    for (i = 0u; i < len; ++i) {
        p[i] = 0u;
    }
}

/*
 * Allocates a zero-initialized buffer of `size` bytes aligned to `align`.
 * If `align == 0`, defaults to `sizeof(void *)`. Non-power-of-two alignments
 * are rejected with NULL and errno = EINVAL.
 * Always free with isurus_ffi_buf_free or isurus_ffi_buf_zero_free.
 */
static inline void *isurus_ffi_buf_alloc(size_t size, size_t align) {
    size_t eff_align;
    size_t hdr_size = sizeof(isurus_ffi_buf_hdr_t);
    size_t pad;
    size_t total;
    unsigned char *raw;
    uintptr_t start_addr;
    uintptr_t aligned_addr;
    isurus_ffi_buf_hdr_t *hdr;

    if (align == 0u) {
        eff_align = sizeof(void *);
    } else if (!isurus_ffi_is_pow2(align)) {
        errno = EINVAL;
        return NULL;
    } else {
        eff_align = align;
    }

    if (eff_align < sizeof(void *)) {
        eff_align = sizeof(void *);
    }

    pad = eff_align - 1u;
    if (hdr_size > SIZE_MAX - pad) {
        errno = EOVERFLOW;
        return NULL;
    }
    if (size > SIZE_MAX - (hdr_size + pad)) {
        errno = EOVERFLOW;
        return NULL;
    }
    total = hdr_size + pad + size;
    if (total == 0u) {
        total = hdr_size + eff_align;
    }

    raw = (unsigned char *)calloc(1u, total);
    if (raw == NULL) {
        errno = ENOMEM;
        return NULL;
    }

    start_addr = (uintptr_t)(raw + hdr_size);
    aligned_addr = (start_addr + (uintptr_t)pad) & ~(uintptr_t)pad;

    hdr = (isurus_ffi_buf_hdr_t *)(aligned_addr - hdr_size);
    hdr->raw_ptr = (void *)raw;
    hdr->len = size;
    hdr->magic = ISURUS_FFI_BUF_MAGIC;

    return (void *)aligned_addr;
}

static inline size_t isurus_ffi_buf_size(const void *ptr) {
    const isurus_ffi_buf_hdr_t *hdr;
    if (ptr == NULL) {
        return 0u;
    }
    hdr = (const isurus_ffi_buf_hdr_t *)((const unsigned char *)ptr - sizeof(isurus_ffi_buf_hdr_t));
    if (hdr->magic != ISURUS_FFI_BUF_MAGIC) {
        return 0u;
    }
    return hdr->len;
}

static inline void isurus_ffi_buf_free(void *ptr) {
    isurus_ffi_buf_hdr_t *hdr;
    void *raw;
    if (ptr == NULL) {
        return;
    }
    hdr = (isurus_ffi_buf_hdr_t *)((unsigned char *)ptr - sizeof(isurus_ffi_buf_hdr_t));
    if (hdr->magic != ISURUS_FFI_BUF_MAGIC) {
        return;
    }
    raw = hdr->raw_ptr;
    hdr->magic = 0u;
    free(raw);
}

/*
 * Securely zeroes the entire user buffer with volatile writes before freeing.
 * Recommended for cryptographic keys, nonces, and libsodium scratch buffers.
 */
static inline void isurus_ffi_buf_zero_free(void *ptr) {
    isurus_ffi_buf_hdr_t *hdr;
    void *raw;
    size_t len;
    if (ptr == NULL) {
        return;
    }
    hdr = (isurus_ffi_buf_hdr_t *)((unsigned char *)ptr - sizeof(isurus_ffi_buf_hdr_t));
    if (hdr->magic != ISURUS_FFI_BUF_MAGIC) {
        return;
    }
    len = hdr->len;
    raw = hdr->raw_ptr;
    isurus_ffi_zero_bytes(ptr, len);
    hdr->len = 0u;
    hdr->magic = 0u;
    free(raw);
}

#endif /* ISURUS_FFI_RUNTIME_H */
