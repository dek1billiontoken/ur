#include "mini_c_sdk.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

struct MiniCtx {
    char *name;
    char *tag;
    int last_error;
    int last_errno;
};

struct MiniCursor {
    int64_t pos;
    int64_t steps;
    char owner_prefix[32];
};

static char *mini_strdup_c99(const char *src) {
    size_t len;
    char *copy;
    if (src == NULL) {
        return NULL;
    }
    len = strlen(src);
    copy = (char *)malloc(len + 1u);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, src, len + 1u);
    return copy;
}

static void mini_set_err(MiniCtx *ctx, int code, int err_num) {
    if (ctx != NULL) {
        ctx->last_error = code;
        ctx->last_errno = err_num;
    }
    errno = err_num;
}

MiniCtx *mini_ctx_create(const char *name) {
    MiniCtx *ctx;
    if (name == NULL || name[0] == '\0') {
        errno = EINVAL;
        return NULL;
    }
    ctx = (MiniCtx *)calloc(1u, sizeof(MiniCtx));
    if (ctx == NULL) {
        errno = ENOMEM;
        return NULL;
    }
    ctx->name = mini_strdup_c99(name);
    if (ctx->name == NULL) {
        free(ctx);
        errno = ENOMEM;
        return NULL;
    }
    ctx->tag = mini_strdup_c99("default");
    if (ctx->tag == NULL) {
        free(ctx->name);
        free(ctx);
        errno = ENOMEM;
        return NULL;
    }
    ctx->last_error = MINI_OK;
    ctx->last_errno = 0;
    return ctx;
}

void mini_ctx_destroy(MiniCtx *ctx) {
    if (ctx == NULL) {
        return;
    }
    free(ctx->name);
    free(ctx->tag);
    free(ctx);
}

const char *mini_ctx_name(const MiniCtx *ctx) {
    if (ctx == NULL) {
        errno = EINVAL;
        return "";
    }
    return ctx->name;
}

const char *mini_sdk_version(void) {
    return "mini_c_sdk/1.0.0-c99";
}

int mini_ctx_set_tag(MiniCtx *ctx, const char *tag) {
    char *copy;
    if (ctx == NULL || tag == NULL) {
        mini_set_err(ctx, MINI_ERR_NULL, EINVAL);
        return MINI_ERR_NULL;
    }
    copy = mini_strdup_c99(tag);
    if (copy == NULL) {
        mini_set_err(ctx, MINI_ERR_OOM, ENOMEM);
        return MINI_ERR_OOM;
    }
    free(ctx->tag);
    ctx->tag = copy;
    mini_set_err(ctx, MINI_OK, 0);
    return MINI_OK;
}

const char *mini_ctx_tag(const MiniCtx *ctx) {
    if (ctx == NULL) {
        errno = EINVAL;
        return "";
    }
    return ctx->tag;
}

MiniCursor *mini_cursor_open(const MiniCtx *ctx, int64_t initial_pos) {
    MiniCursor *cursor;
    size_t n;
    if (ctx == NULL) {
        errno = EINVAL;
        return NULL;
    }
    cursor = (MiniCursor *)calloc(1u, sizeof(MiniCursor));
    if (cursor == NULL) {
        errno = ENOMEM;
        return NULL;
    }
    cursor->pos = initial_pos;
    cursor->steps = 0;
    n = strlen(ctx->name);
    if (n >= sizeof(cursor->owner_prefix)) {
        n = sizeof(cursor->owner_prefix) - 1u;
    }
    memcpy(cursor->owner_prefix, ctx->name, n);
    cursor->owner_prefix[n] = '\0';
    return cursor;
}

void mini_cursor_close(MiniCursor *cursor) {
    free(cursor);
}

int64_t mini_cursor_pos(const MiniCursor *cursor) {
    if (cursor == NULL) {
        errno = EINVAL;
        return -1;
    }
    return cursor->pos;
}

int mini_cursor_advance(MiniCursor *cursor, int64_t delta) {
    if (cursor == NULL) {
        errno = EINVAL;
        return MINI_ERR_NULL;
    }
    if ((delta > 0 && cursor->pos > INT64_MAX - delta) ||
        (delta < 0 && cursor->pos < INT64_MIN - delta)) {
        errno = ERANGE;
        return MINI_ERR_RANGE;
    }
    cursor->pos += delta;
    cursor->steps += 1;
    return MINI_OK;
}

double mini_vec2_dot(MiniVec2 a, MiniVec2 b) {
    return (a.x * b.x) + (a.y * b.y);
}

MiniVec2 mini_vec2_add(MiniVec2 a, MiniVec2 b) {
    MiniVec2 out;
    out.x = a.x + b.x;
    out.y = a.y + b.y;
    return out;
}

double mini_vec2_norm_sq(MiniVec2 v) {
    return (v.x * v.x) + (v.y * v.y);
}

int mini_compute_stats(const int64_t *items, size_t len, MiniStats *out_stats) {
    size_t i;
    int64_t sum = 0;
    int64_t min_v;
    int64_t max_v;

    if (out_stats == NULL) {
        errno = EINVAL;
        return MINI_ERR_NULL;
    }
    if (len == 0u) {
        out_stats->count = 0;
        out_stats->sum = 0;
        out_stats->min_val = 0;
        out_stats->max_val = 0;
        out_stats->mean = 0.0;
        return MINI_OK;
    }
    if (items == NULL) {
        errno = EINVAL;
        return MINI_ERR_NULL;
    }

    min_v = items[0];
    max_v = items[0];
    for (i = 0u; i < len; ++i) {
        int64_t v = items[i];
        sum += v;
        if (v < min_v) {
            min_v = v;
        }
        if (v > max_v) {
            max_v = v;
        }
    }

    out_stats->count = (int64_t)len;
    out_stats->sum = sum;
    out_stats->min_val = min_v;
    out_stats->max_val = max_v;
    out_stats->mean = (double)sum / (double)len;
    return MINI_OK;
}

int mini_sort_i64(int64_t *items, size_t len, MiniComparator cmp) {
    size_t i;
    size_t j;
    if (cmp == NULL) {
        errno = EINVAL;
        return MINI_ERR_NULL;
    }
    if (len == 0u) {
        return MINI_OK;
    }
    if (items == NULL) {
        errno = EINVAL;
        return MINI_ERR_NULL;
    }
    /* Insertion sort: simple, deterministic, strict C99, no global state. */
    for (i = 1u; i < len; ++i) {
        int64_t key = items[i];
        j = i;
        while (j > 0u && cmp(items[j - 1u], key) > 0) {
            items[j] = items[j - 1u];
            --j;
        }
        items[j] = key;
    }
    return MINI_OK;
}

int mini_transform_each(int64_t *items, size_t len, MiniTransform fn) {
    size_t i;
    if (fn == NULL) {
        errno = EINVAL;
        return MINI_ERR_NULL;
    }
    if (len == 0u) {
        return MINI_OK;
    }
    if (items == NULL) {
        errno = EINVAL;
        return MINI_ERR_NULL;
    }
    for (i = 0u; i < len; ++i) {
        items[i] = fn(items[i]);
    }
    return MINI_OK;
}

int mini_sum_variadic(int count, ...) {
    va_list args;
    int i;
    int total = 0;

    if (count < 0) {
        errno = EINVAL;
        return MINI_ERR_INVALID_ARG;
    }

    va_start(args, count);
    for (i = 0; i < count; ++i) {
        total += va_arg(args, int);
    }
    va_end(args);
    return total;
}

int mini_last_error(const MiniCtx *ctx) {
    if (ctx == NULL) {
        return MINI_ERR_NULL;
    }
    return ctx->last_error;
}

int mini_last_errno(const MiniCtx *ctx) {
    if (ctx == NULL) {
        return EINVAL;
    }
    return ctx->last_errno;
}

const char *mini_error_message(int code) {
    switch (code) {
        case MINI_OK:
            return "ok";
        case MINI_ERR_NULL:
            return "null pointer argument";
        case MINI_ERR_INVALID_ARG:
            return "invalid argument";
        case MINI_ERR_OOM:
            return "out of memory";
        case MINI_ERR_RANGE:
            return "numeric range overflow";
        default:
            return "unknown error";
    }
}

int mini_divide_checked(MiniCtx *ctx, int64_t num, int64_t den, int64_t *out_quot) {
    if (out_quot == NULL) {
        mini_set_err(ctx, MINI_ERR_NULL, EINVAL);
        return MINI_ERR_NULL;
    }
    if (den == 0) {
        mini_set_err(ctx, MINI_ERR_INVALID_ARG, EDOM);
        return MINI_ERR_INVALID_ARG;
    }
    if (num == INT64_MIN && den == -1) {
        mini_set_err(ctx, MINI_ERR_RANGE, ERANGE);
        return MINI_ERR_RANGE;
    }
    *out_quot = num / den;
    mini_set_err(ctx, MINI_OK, 0);
    return MINI_OK;
}

int mini_parse_positive(MiniCtx *ctx, const char *text, int64_t *out_val) {
    char *end = NULL;
    long long parsed;

    if (text == NULL || out_val == NULL) {
        mini_set_err(ctx, MINI_ERR_NULL, EINVAL);
        return MINI_ERR_NULL;
    }
    if (text[0] == '\0') {
        mini_set_err(ctx, MINI_ERR_INVALID_ARG, EINVAL);
        return MINI_ERR_INVALID_ARG;
    }

    errno = 0;
    parsed = strtoll(text, &end, 10);
    if (errno == ERANGE) {
        mini_set_err(ctx, MINI_ERR_RANGE, ERANGE);
        return MINI_ERR_RANGE;
    }
    if (end == text || *end != '\0' || parsed <= 0) {
        mini_set_err(ctx, MINI_ERR_INVALID_ARG, EINVAL);
        return MINI_ERR_INVALID_ARG;
    }

    *out_val = (int64_t)parsed;
    mini_set_err(ctx, MINI_OK, 0);
    return MINI_OK;
}
