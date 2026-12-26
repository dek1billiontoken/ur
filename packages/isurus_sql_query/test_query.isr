mod query_test

import lib

fn must_ok(r: res[CompiledQuery, str]) -> CompiledQuery uses [] {
    match r {
        Ok(q) => return q,
        Err(_e) => {
            assert(false)
            return CompiledQuery {
                sql: "",
                params: vec[SqlValue](),
                param_count: 0,
                dialect: SqlDialect.Postgres,
            }
        }
    }
}

fn assert_err_contains(r: res[CompiledQuery, str], needle: str) uses [] {
    match r {
        Ok(_q) => {
            assert(false)
        }
        Err(e) => {
            assert(str_contains(e, needle))
        }
    }
}

fn main() uses [] {
    let mut passed: i64 = 0

    // 1. SqlDialect placeholders
    assert_str_eq(dialect_placeholder(SqlDialect.Postgres, 1), "$1")
    assert_str_eq(dialect_placeholder(SqlDialect.Postgres, 12), "$12")
    assert_str_eq(dialect_placeholder(SqlDialect.Sqlite, 1), "?1")
    assert_str_eq(dialect_placeholder(SqlDialect.Sqlite, 12), "?12")
    passed = passed + 1

    // 2. SqlValue serialization & safe debug escaping
    assert_str_eq(sql_value_to_param_str(SqlValue.Int(42)), "42")
    assert_str_eq(sql_value_to_param_str(SqlValue.Bool(true)), "true")
    assert_str_eq(sql_value_to_param_str(SqlValue.Bool(false)), "false")
    assert_str_eq(sql_value_to_param_str(SqlValue.Null), "NULL")
    assert_str_eq(sql_value_debug(SqlValue.Int(7)), "Int(7)")
    assert_str_eq(sql_value_debug(SqlValue.Text("O'Reilly\n")), "Text('O''Reilly\\n')")
    assert_str_eq(sql_value_debug(SqlValue.Bool(true)), "Bool(true)")
    assert_str_eq(sql_value_debug(SqlValue.Null), "Null")
    assert(str_contains(sql_value_debug(SqlValue.Float(3.5)), "Float(3.5"))
    passed = passed + 1

    // 3. quote_ident valid simple and qualified identifiers
    match quote_ident("users") {
        Ok(q) => assert_str_eq(q, "\"users\""),
        Err(_e) => assert(false),
    }
    match quote_ident("orders.tenant_id") {
        Ok(q) => assert_str_eq(q, "\"orders\".\"tenant_id\""),
        Err(_e) => assert(false),
    }
    match quote_ident("_internal_v2") {
        Ok(q) => assert_str_eq(q, "\"_internal_v2\""),
        Err(_e) => assert(false),
    }
    passed = passed + 1

    // 4. quote_ident rejects SQL injection payloads
    assert(!is_valid_ident(""))
    assert(!is_valid_ident("1bad"))
    assert(!is_valid_ident("users; DROP TABLE accounts;--"))
    assert(!is_valid_ident("users'--"))
    assert(!is_valid_ident("users\""))
    assert(!is_valid_ident("users`"))
    assert(!is_valid_ident("users /* c */"))
    assert(!is_valid_ident("users name"))
    assert(!is_valid_ident("a.b.c"))
    assert(!is_valid_ident("orders.1col"))
    assert(!is_valid_ident("orders."))
    assert(!is_valid_ident(".id"))
    assert(!is_valid_ident("a=1"))
    passed = passed + 1

    // 5. SELECT with DISTINCT, INNER JOIN, multi-WHERE, GROUP BY, ORDER BY, LIMIT, OFFSET (Postgres)
    let mut sel_pg = select_new("orders")
    sel_pg = select_distinct(sel_pg)
    sel_pg = select_col(sel_pg, "orders.id")
    sel_pg = select_col(sel_pg, "users.email")
    sel_pg = select_inner_join(sel_pg, "users", "orders.user_id", "users.id")
    sel_pg = select_where(sel_pg, where_eq("orders.tenant_id", SqlValue.Text("acme")))
    sel_pg = select_where(sel_pg, where_gte("orders.total_cents", SqlValue.Int(1000)))
    sel_pg = select_where(sel_pg, where_like("users.email", "%@acme.io"))
    sel_pg = select_where(sel_pg, where_is_null("orders.cancelled_at"))
    sel_pg = select_group_by(sel_pg, "orders.id")
    sel_pg = select_group_by(sel_pg, "users.email")
    sel_pg = select_order_by(sel_pg, "orders.created_at", true)
    sel_pg = select_limit(sel_pg, 25)
    sel_pg = select_offset(sel_pg, 50)
    let pg_res = must_ok(select_compile(sel_pg, SqlDialect.Postgres))
    assert_str_eq(
        pg_res.sql,
        "SELECT DISTINCT \"orders\".\"id\", \"users\".\"email\" FROM \"orders\" INNER JOIN \"users\" ON \"orders\".\"user_id\" = \"users\".\"id\" WHERE \"orders\".\"tenant_id\" = $1 AND \"orders\".\"total_cents\" >= $2 AND \"users\".\"email\" LIKE $3 AND \"orders\".\"cancelled_at\" IS NULL GROUP BY \"orders\".\"id\", \"users\".\"email\" ORDER BY \"orders\".\"created_at\" DESC LIMIT $4 OFFSET $5",
    )
    assert_eq(pg_res.param_count, 5)
    assert_str_eq(sql_value_to_param_str(pg_res.params[0]), "acme")
    assert_str_eq(sql_value_to_param_str(pg_res.params[1]), "1000")
    assert_str_eq(sql_value_to_param_str(pg_res.params[2]), "%@acme.io")
    assert_str_eq(sql_value_to_param_str(pg_res.params[3]), "25")
    assert_str_eq(sql_value_to_param_str(pg_res.params[4]), "50")
    passed = passed + 1

    // 6. Same SELECT compiled for SQLite emits ?1..?5
    let sq_res = must_ok(select_compile(sel_pg, SqlDialect.Sqlite))
    assert_str_eq(
        sq_res.sql,
        "SELECT DISTINCT \"orders\".\"id\", \"users\".\"email\" FROM \"orders\" INNER JOIN \"users\" ON \"orders\".\"user_id\" = \"users\".\"id\" WHERE \"orders\".\"tenant_id\" = ?1 AND \"orders\".\"total_cents\" >= ?2 AND \"users\".\"email\" LIKE ?3 AND \"orders\".\"cancelled_at\" IS NULL GROUP BY \"orders\".\"id\", \"users\".\"email\" ORDER BY \"orders\".\"created_at\" DESC LIMIT ?4 OFFSET ?5",
    )
    assert_eq(sq_res.param_count, 5)
    assert_str_eq(dialect_name(sq_res.dialect), "sqlite")
    passed = passed + 1

    // 7. LEFT JOIN + remaining WHERE operators (!=, >, <, <=, IS NOT NULL, IN)
    let mut in_vals: vec[SqlValue] = vec[SqlValue]()
    in_vals.push(SqlValue.Text("open"))
    in_vals.push(SqlValue.Text("paid"))
    in_vals.push(SqlValue.Text("shipped"))

    let mut sel_ops = select_new("orders")
    sel_ops = select_col(sel_ops, "orders.id")
    sel_ops = select_left_join(sel_ops, "coupons", "orders.coupon_id", "coupons.id")
    sel_ops = select_where(sel_ops, where_neq("orders.status", SqlValue.Text("draft")))
    sel_ops = select_where(sel_ops, where_gt("orders.qty", SqlValue.Int(0)))
    sel_ops = select_where(sel_ops, where_lt("orders.discount", SqlValue.Float(0.5)))
    sel_ops = select_where(sel_ops, where_lte("orders.retries", SqlValue.Int(3)))
    sel_ops = select_where(sel_ops, where_is_not_null("orders.submitted_at"))
    sel_ops = select_where(sel_ops, where_in("orders.status", in_vals))
    sel_ops = select_order_by(sel_ops, "orders.id", false)
    let ops_res = must_ok(select_compile(sel_ops, SqlDialect.Postgres))
    assert_str_eq(
        ops_res.sql,
        "SELECT \"orders\".\"id\" FROM \"orders\" LEFT JOIN \"coupons\" ON \"orders\".\"coupon_id\" = \"coupons\".\"id\" WHERE \"orders\".\"status\" != $1 AND \"orders\".\"qty\" > $2 AND \"orders\".\"discount\" < $3 AND \"orders\".\"retries\" <= $4 AND \"orders\".\"submitted_at\" IS NOT NULL AND \"orders\".\"status\" IN ($5, $6, $7) ORDER BY \"orders\".\"id\" ASC",
    )
    assert_eq(ops_res.param_count, 7)
    passed = passed + 1

    // 8. INSERT ... VALUES (...) for SQLite and Postgres
    let mut ins = insert_new("users")
    ins = insert_value(ins, "id", SqlValue.Int(101))
    ins = insert_value(ins, "email", SqlValue.Text("alice@example.com"))
    ins = insert_value(ins, "active", SqlValue.Bool(true))
    let ins_pg = must_ok(insert_compile(ins, SqlDialect.Postgres))
    assert_str_eq(
        ins_pg.sql,
        "INSERT INTO \"users\" (\"id\", \"email\", \"active\") VALUES ($1, $2, $3)",
    )
    assert_eq(ins_pg.param_count, 3)
    let ins_sq = must_ok(insert_compile(ins, SqlDialect.Sqlite))
    assert_str_eq(
        ins_sq.sql,
        "INSERT INTO \"users\" (\"id\", \"email\", \"active\") VALUES (?1, ?2, ?3)",
    )
    assert_eq(ins_sq.param_count, 3)
    passed = passed + 1

    // 9. UPSERT (ON CONFLICT ... DO UPDATE SET ... RETURNING ...)
    let mut c_cols: vec[str] = vec[str]()
    c_cols.push("email")
    let mut u_cols: vec[str] = vec[str]()
    u_cols.push("active")
    let mut r_cols: vec[str] = vec[str]()
    r_cols.push("id")
    r_cols.push("email")
    let mut upsert = insert_on_conflict_update(ins, c_cols, u_cols)
    upsert = insert_returning(upsert, r_cols)
    let upsert_res = must_ok(insert_compile(upsert, SqlDialect.Postgres))
    assert_str_eq(
        upsert_res.sql,
        "INSERT INTO \"users\" (\"id\", \"email\", \"active\") VALUES ($1, $2, $3) ON CONFLICT (\"email\") DO UPDATE SET \"active\" = EXCLUDED.\"active\" RETURNING \"id\", \"email\"",
    )
    assert_eq(upsert_res.param_count, 3)
    passed = passed + 1

    // 10. UPDATE ... SET ... WHERE ... RETURNING ... + empty WHERE guard
    let mut upd_empty = update_new("users")
    upd_empty = update_set(upd_empty, "active", SqlValue.Bool(false))
    assert_err_contains(update_compile(upd_empty, SqlDialect.Postgres), "non-empty WHERE")

    let mut upd = update_new("users")
    upd = update_set(upd, "email", SqlValue.Text("bob@example.com"))
    upd = update_set(upd, "active", SqlValue.Bool(false))
    upd = update_where(upd, where_eq("id", SqlValue.Int(101)))
    upd = update_returning(upd, r_cols)
    let upd_res = must_ok(update_compile(upd, SqlDialect.Sqlite))
    assert_str_eq(
        upd_res.sql,
        "UPDATE \"users\" SET \"email\" = ?1, \"active\" = ?2 WHERE \"id\" = ?3 RETURNING \"id\", \"email\"",
    )
    assert_eq(upd_res.param_count, 3)
    passed = passed + 1

    // 11. DELETE FROM ... WHERE ... RETURNING ... + empty WHERE guard
    let del_empty = delete_new("sessions")
    assert_err_contains(delete_compile(del_empty, SqlDialect.Postgres), "non-empty WHERE")

    let mut del_ret: vec[str] = vec[str]()
    del_ret.push("id")
    let mut del = delete_new("sessions")
    del = delete_where(del, where_eq("user_id", SqlValue.Int(101)))
    del = delete_where(del, where_lt("expires_at", SqlValue.Int(1700000000)))
    del = delete_returning(del, del_ret)
    let del_res = must_ok(delete_compile(del, SqlDialect.Postgres))
    assert_str_eq(
        del_res.sql,
        "DELETE FROM \"sessions\" WHERE \"user_id\" = $1 AND \"expires_at\" < $2 RETURNING \"id\"",
    )
    assert_eq(del_res.param_count, 2)
    passed = passed + 1

    // 12. CTE (WITH name AS (...)) with placeholder re-indexing (Postgres & SQLite) + dialect mismatch check
    let mut cte_b = select_new("orders")
    cte_b = select_col(cte_b, "user_id")
    cte_b = select_where(cte_b, where_eq("tenant_id", SqlValue.Text("acme")))
    cte_b = select_where(cte_b, where_gt("total_cents", SqlValue.Int(5000)))
    let cte_pg = must_ok(select_compile(cte_b, SqlDialect.Postgres))

    let mut main_b = select_new("high_value_users")
    main_b = select_col(main_b, "user_id")
    main_b = select_where(main_b, where_neq("tier", SqlValue.Text("banned")))
    main_b = select_limit(main_b, 10)
    let main_pg = must_ok(select_compile(main_b, SqlDialect.Postgres))

    let cte_combined_pg = must_ok(with_cte("high_value_users", cte_pg, main_pg))
    assert_str_eq(
        cte_combined_pg.sql,
        "WITH \"high_value_users\" AS (SELECT \"user_id\" FROM \"orders\" WHERE \"tenant_id\" = $1 AND \"total_cents\" > $2) SELECT \"user_id\" FROM \"high_value_users\" WHERE \"tier\" != $3 LIMIT $4",
    )
    assert_eq(cte_combined_pg.param_count, 4)
    assert_str_eq(sql_value_to_param_str(cte_combined_pg.params[0]), "acme")
    assert_str_eq(sql_value_to_param_str(cte_combined_pg.params[1]), "5000")
    assert_str_eq(sql_value_to_param_str(cte_combined_pg.params[2]), "banned")
    assert_str_eq(sql_value_to_param_str(cte_combined_pg.params[3]), "10")

    let cte_sq = must_ok(select_compile(cte_b, SqlDialect.Sqlite))
    let main_sq = must_ok(select_compile(main_b, SqlDialect.Sqlite))
    let cte_combined_sq = must_ok(with_cte("high_value_users", cte_sq, main_sq))
    assert_str_eq(
        cte_combined_sq.sql,
        "WITH \"high_value_users\" AS (SELECT \"user_id\" FROM \"orders\" WHERE \"tenant_id\" = ?1 AND \"total_cents\" > ?2) SELECT \"user_id\" FROM \"high_value_users\" WHERE \"tier\" != ?3 LIMIT ?4",
    )
    assert_err_contains(with_cte("bad_mix", cte_pg, main_sq), "same SQL dialect")
    assert_err_contains(with_cte("x; DROP TABLE users;--", cte_pg, main_pg), "invalid SQL identifier")
    passed = passed + 1

    // 13. SQL-injection rejection inside builders (table, column, JOIN, ORDER BY)
    let bad_table = select_new("users; DROP TABLE users;--")
    assert_err_contains(select_compile(bad_table, SqlDialect.Postgres), "invalid SQL identifier")

    let mut bad_col = select_new("users")
    bad_col = select_col(bad_col, "id, (SELECT secret FROM keys)")
    assert_err_contains(select_compile(bad_col, SqlDialect.Postgres), "invalid SQL identifier")

    let mut bad_order = select_new("users")
    bad_order = select_order_by(bad_order, "id DESC; --", true)
    assert_err_contains(select_compile(bad_order, SqlDialect.Postgres), "invalid SQL identifier")

    let mut bad_join = select_new("orders")
    bad_join = select_inner_join(bad_join, "users--", "orders.user_id", "users.id")
    assert_err_contains(select_compile(bad_join, SqlDialect.Postgres), "invalid SQL identifier")
    passed = passed + 1

    // 14. compiled_query_debug output check
    let dbg = compiled_query_debug(ins_pg)
    assert(str_contains(dbg, "[postgres] INSERT INTO"))
    assert(str_contains(dbg, "Int(101)"))
    assert(str_contains(dbg, "Text('alice@example.com')"))
    passed = passed + 1

    assert_eq(passed, 14)
}
