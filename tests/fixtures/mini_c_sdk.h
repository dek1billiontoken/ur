#ifndef MINI_C_SDK_H
#define MINI_C_SDK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define MINI_OK              0
#define MINI_ERR_NULL       -1
#define MINI_ERR_INVALID_ARG -2
#define MINI_ERR_OOM        -3
#define MINI_ERR_RANGE      -4

/* Two distinct opaque handle types */
typedef struct MiniCtx MiniCtx;
typedef struct MiniCursor MiniCursor;

/* Value-passed C ABI struct (matches #[repr(C)] struct MiniVec2) */
typedef struct MiniVec2 {
    double x;
    double y;
} MiniVec2;

/* Out-param / MutPtr C ABI struct (matches #[repr(C)] struct MiniStats) */
typedef struct MiniStats {
    int64_t count;
    int64_t sum;
    int64_t min_val;
    int64_t max_val;
    double mean;
} MiniStats;

/* C callback function pointers */
typedef int (*MiniComparator)(int64_t a, int64_t b);
typedef int64_t (*MiniTransform)(int64_t value);

/* Context lifecycle & metadata */
MiniCtx *mini_ctx_create(const char *name);
void mini_ctx_destroy(MiniCtx *ctx);
const char *mini_ctx_name(const MiniCtx *ctx);
const char *mini_sdk_version(void);
int mini_ctx_set_tag(MiniCtx *ctx, const char *tag);
const char *mini_ctx_tag(const MiniCtx *ctx);

/* Cursor lifecycle (distinct opaque type from MiniCtx) */
MiniCursor *mini_cursor_open(const MiniCtx *ctx, int64_t initial_pos);
void mini_cursor_close(MiniCursor *cursor);
int64_t mini_cursor_pos(const MiniCursor *cursor);
int mini_cursor_advance(MiniCursor *cursor, int64_t delta);

/* Value-passed and MutPtr struct operations */
double mini_vec2_dot(MiniVec2 a, MiniVec2 b);
MiniVec2 mini_vec2_add(MiniVec2 a, MiniVec2 b);
double mini_vec2_norm_sq(MiniVec2 v);
int mini_compute_stats(const int64_t *items, size_t len, MiniStats *out_stats);

/* Callback-taking operations */
int mini_sort_i64(int64_t *items, size_t len, MiniComparator cmp);
int mini_transform_each(int64_t *items, size_t len, MiniTransform fn);

/* Variadic C function */
int mini_sum_variadic(int count, ...);

/* Error code and errno reporting */
int mini_last_error(const MiniCtx *ctx);
int mini_last_errno(const MiniCtx *ctx);
const char *mini_error_message(int code);
int mini_divide_checked(MiniCtx *ctx, int64_t num, int64_t den, int64_t *out_quot);
int mini_parse_positive(MiniCtx *ctx, const char *text, int64_t *out_val);

#ifdef __cplusplus
}
#endif

#endif /* MINI_C_SDK_H */
