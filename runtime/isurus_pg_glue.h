/*
 * Converts between the PostgreSQL driver and Isurus values. The compiler pastes
 * this into the generated C after the PgParam, PgRow and PgRows types and the
 * res/vec/opt types that use them are defined. It does not compile on its own.
 */

static inline isurus_str isurus_pg_own(const char* s) {
    char* copy = isurus_pgd_dup(s, strlen(s));
    if (!copy) isurus_oom();
    return isurus_str_own(copy);
}

static inline isurus_res_i64_str isurus_pg_res_handle(int64_t h, const char* err) {
    return h ? isurus_res_i64_str_ok(h) : isurus_res_i64_str_err(isurus_pg_own(err));
}

static inline isurus_res_i64_str isurus_stdlib_pg_pool(isurus_str host, int64_t port, isurus_str user,
                                                       isurus_str db, isurus_secret_str password,
                                                       isurus_str options) {
    char err[ISURUS_PGD_ERR_CAP] = "";
    int64_t h = isurus_pgd_pool_open(host, port, user, db, password.value, options, err);
    return isurus_pg_res_handle(h, err);
}

static inline bool isurus_stdlib_pg_pool_close(int64_t pool) {
    return isurus_pgd_pool_close(pool);
}

static inline isurus_res_i64_str isurus_stdlib_pg_acquire(int64_t pool) {
    char err[ISURUS_PGD_ERR_CAP] = "";
    int64_t h = isurus_pgd_acquire(pool, err);
    return isurus_pg_res_handle(h, err);
}

static inline bool isurus_stdlib_pg_release(int64_t conn) {
    return isurus_pgd_release(conn);
}

static inline isurus_res_bool_str isurus_pg_tx(int64_t conn, int op, const char* sql) {
    char err[ISURUS_PGD_ERR_CAP] = "";
    isurus_pgd_result r;
    bool ok = isurus_pgd_exec(conn, op, sql, 0, NULL, &r, err);
    isurus_pgd_result_free(&r);
    return ok ? isurus_res_bool_str_ok(true) : isurus_res_bool_str_err(isurus_pg_own(err));
}

static inline isurus_res_bool_str isurus_stdlib_pg_begin(int64_t conn) {
    return isurus_pg_tx(conn, ISURUS_PGD_BEGIN, "BEGIN");
}

static inline isurus_res_bool_str isurus_stdlib_pg_commit(int64_t conn) {
    return isurus_pg_tx(conn, ISURUS_PGD_COMMIT, "COMMIT");
}

static inline isurus_res_bool_str isurus_stdlib_pg_rollback(int64_t conn) {
    return isurus_pg_tx(conn, ISURUS_PGD_ROLLBACK, "ROLLBACK");
}

/* The driver's strings move into the reference counted values. */
static inline isurus_struct_PgRows isurus_pg_take_rows(isurus_pgd_result* r) {
    isurus_struct_PgRows out;
    size_t i, j;
    out.columns = isurus_vec_str_new();
    out.rows = isurus_vec_PgRow_new();
    out.affected = r->affected;
    for (i = 0; i < r->ncols; i++) {
        isurus_str name = isurus_str_own(r->columns[i]);
        r->columns[i] = NULL;
        out.columns = isurus_vec_str_push(out.columns, name);
        isurus_str_dec(name);
    }
    for (j = 0; j < r->nrows; j++) {
        isurus_struct_PgRow row;
        row.columns = isurus_vec_str_inc(out.columns);
        row.values = isurus_vec_opt_str_new();
        for (i = 0; i < r->ncols; i++) {
            char* cell = r->cells[j * r->ncols + i];
            if (cell) {
                isurus_str value = isurus_str_own(cell);
                r->cells[j * r->ncols + i] = NULL;
                row.values = isurus_vec_opt_str_push(row.values, isurus_opt_str_some(value));
                isurus_str_dec(value);
            } else {
                row.values = isurus_vec_opt_str_push(row.values, isurus_opt_str_none());
            }
        }
        out.rows = isurus_vec_PgRow_push(out.rows, row);
        isurus_struct_PgRow_dec(row);
    }
    return out;
}

static inline isurus_res_PgRows_str isurus_stdlib_pg_exec(int64_t handle, isurus_str sql, isurus_vec_PgParam params) {
    char err[ISURUS_PGD_ERR_CAP] = "";
    isurus_pgd_result r;
    size_t n = params ? (size_t)params->len : 0u;
    size_t i;
    bool ok;
    const char** values = (const char**)calloc(n ? n : 1u, sizeof(*values));
    if (!values) isurus_oom();
    for (i = 0; i < n; i++) {
        isurus_struct_PgParam p = params->data[i];
        values[i] = p.is_null ? NULL : (p.value.value ? p.value.value : "");
    }
    ok = isurus_pgd_exec(handle, ISURUS_PGD_EXEC, sql ? sql : "", n, values, &r, err);
    free(values);
    if (!ok) return isurus_res_PgRows_str_err(isurus_pg_own(err));
    {
        isurus_struct_PgRows rows = isurus_pg_take_rows(&r);
        isurus_pgd_result_free(&r);
        return isurus_res_PgRows_str_ok(rows);
    }
}

/* Parameters are sent in text format. */

static inline isurus_struct_PgParam isurus_pg_param(isurus_str s, bool is_null) {
    isurus_struct_PgParam p;
    p.value.value = s;
    p.is_null = is_null;
    return p;
}

static inline isurus_struct_PgParam isurus_stdlib_pg_text(isurus_str v) {
    return isurus_pg_param(isurus_str_inc(v), false);
}

static inline isurus_struct_PgParam isurus_stdlib_pg_int(int64_t v) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%lld", (long long)v);
    return isurus_pg_param(isurus_pg_own(buf), false);
}

static inline isurus_struct_PgParam isurus_stdlib_pg_float(double v) {
    char buf[40];
    if (v != v) return isurus_pg_param(isurus_pg_own("NaN"), false);
    if (v - v != 0.0) return isurus_pg_param(isurus_pg_own(v > 0 ? "Infinity" : "-Infinity"), false);
    snprintf(buf, sizeof(buf), "%.17g", v);
    return isurus_pg_param(isurus_pg_own(buf), false);
}

static inline isurus_struct_PgParam isurus_stdlib_pg_bool(bool v) {
    return isurus_pg_param(v ? "t" : "f", false);
}

static inline isurus_struct_PgParam isurus_stdlib_pg_null(void) {
    return isurus_pg_param("", true);
}

/* #[derive(Row)] support. 0 found, 1 missing, 2 more than one column of that name. */
static inline int isurus_pg_row_cell(isurus_struct_PgRow row, const char* name, isurus_opt_str* out) {
    int64_t n = row.columns ? row.columns->len : 0;
    int64_t i, found = -1;
    for (i = 0; i < n; i++) {
        if (row.columns->data[i] && strcmp(row.columns->data[i], name) == 0) {
            if (found >= 0) return 2;
            found = i;
        }
    }
    if (found < 0 || !row.values || found >= row.values->len) return 1;
    *out = row.values->data[found];
    return 0;
}

static inline bool isurus_pg_parse_i64(const char* s, int64_t lo, int64_t hi, int64_t* out) {
    char* end = NULL;
    long long v;
    if (!s || !(s[0] == '-' || (s[0] >= '0' && s[0] <= '9'))) return false;
    errno = 0;
    v = strtoll(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < lo || v > hi) return false;
    *out = (int64_t)v;
    return true;
}

static inline bool isurus_pg_parse_u64(const char* s, uint64_t* out) {
    char* end = NULL;
    unsigned long long v;
    if (!s || s[0] < '0' || s[0] > '9') return false;
    errno = 0;
    v = strtoull(s, &end, 10);
    if (errno != 0 || *end != '\0') return false;
    *out = (uint64_t)v;
    return true;
}

static inline bool isurus_pg_parse_f64(const char* s, double* out) {
    char* end = NULL;
    if (!s || !s[0] || s[0] == ' ') return false;
    *out = strtod(s, &end);
    return end != s && *end == '\0';
}

static inline bool isurus_pg_parse_bool(const char* s, bool* out) {
    if (s && (strcmp(s, "t") == 0 || strcmp(s, "true") == 0)) { *out = true; return true; }
    if (s && (strcmp(s, "f") == 0 || strcmp(s, "false") == 0)) { *out = false; return true; }
    return false;
}
