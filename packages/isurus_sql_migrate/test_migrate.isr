mod migrate_test

import lib

fn make_sample_migrations() -> vec[Migration]
    uses []
{
    let mut ms: vec[Migration] = vec[Migration]()
    ms.push(new_migration(
        1,
        "create_users",
        "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL)",
        "DROP TABLE users",
    ))
    ms.push(new_migration(
        2,
        "create_sessions",
        "CREATE TABLE sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL)",
        "DROP TABLE sessions",
    ))
    ms.push(new_migration(
        3,
        "add_audit_log",
        "CREATE TABLE audit_log (id TEXT PRIMARY KEY, action TEXT NOT NULL)",
        "DROP TABLE audit_log",
    ))
    return ms
}

pub fn test_checksum_determinism_and_drift() {
    let c1 = compute_migration_checksum(1, "create_users", "CREATE TABLE users (id TEXT PRIMARY KEY)")
    let c2 = compute_migration_checksum(1, "create_users", "CREATE TABLE users (id TEXT PRIMARY KEY)")
    let c_diff_sql = compute_migration_checksum(1, "create_users", "CREATE TABLE users (id INTEGER PRIMARY KEY)")
    let c_diff_name = compute_migration_checksum(1, "create_accounts", "CREATE TABLE users (id TEXT PRIMARY KEY)")
    let c_diff_ver = compute_migration_checksum(2, "create_users", "CREATE TABLE users (id TEXT PRIMARY KEY)")

    assert_str_eq(c1, c2)
    assert(str_contains(c1, "fnv1a64:"))
    assert_eq(str_len(c1), 24)
    assert(!str_eq(c1, c_diff_sql))
    assert(!str_eq(c1, c_diff_name))
    assert(!str_eq(c1, c_diff_ver))
}

pub fn test_bootstrap_ddl_dialects() {
    let sqlite_ddl = bootstrap_ddl(DbDialect.Sqlite)
    let pg_ddl = bootstrap_ddl(DbDialect.Postgres)

    assert(str_contains(sqlite_ddl, "CREATE TABLE IF NOT EXISTS _isurus_schema_migrations"))
    assert(str_contains(sqlite_ddl, "version INTEGER PRIMARY KEY"))
    assert(str_contains(sqlite_ddl, "applied_at INTEGER NOT NULL"))

    assert(str_contains(pg_ddl, "CREATE TABLE IF NOT EXISTS _isurus_schema_migrations"))
    assert(str_contains(pg_ddl, "version BIGINT PRIMARY KEY"))
    assert(str_contains(pg_ddl, "applied_at BIGINT NOT NULL"))
}

pub fn test_transaction_and_advisory_lock_wrappers() {
    let sqlite_tx = wrap_transaction(DbDialect.Sqlite, "SELECT 1;", 42)
    assert(str_contains(sqlite_tx, "BEGIN IMMEDIATE;"))
    assert(str_contains(sqlite_tx, "SELECT 1;"))
    assert(str_contains(sqlite_tx, "COMMIT;"))
    assert(!str_contains(sqlite_tx, "pg_advisory_xact_lock"))

    let pg_tx = wrap_transaction(DbDialect.Postgres, "SELECT 1;", 987654)
    assert(str_contains(pg_tx, "BEGIN;"))
    assert(str_contains(pg_tx, "SELECT pg_advisory_xact_lock(987654);"))
    assert(str_contains(pg_tx, "SELECT 1;"))
    assert(str_contains(pg_tx, "COMMIT;"))
}

pub fn test_validate_registry_valid_and_warnings() {
    let ms = make_sample_migrations()
    let rep = validate_registry(ms)
    assert(rep.ok)
    assert_eq(rep.errors.len(), 0)
    assert_eq(rep.warnings.len(), 0)

    let mut with_warn: vec[Migration] = vec[Migration]()
    with_warn.push(new_migration(1, "init", "CREATE TABLE t (id INT)", ""))
    let w_rep = validate_registry(with_warn)
    assert(w_rep.ok)
    assert_eq(w_rep.errors.len(), 0)
    assert_eq(w_rep.warnings.len(), 1)
    assert(str_contains(w_rep.warnings[0], "missing down_sql"))
}

pub fn test_validate_registry_rejects_bad_entries() {
    let mut bad: vec[Migration] = vec[Migration]()
    bad.push(new_migration(0, "zero_ver", "SELECT 1", "SELECT 1"))
    bad.push(new_migration(1, "first", "SELECT 1", "SELECT 1"))
    bad.push(new_migration(1, "dup_first", "SELECT 2", "SELECT 2"))
    bad.push(new_migration(2, "empty_up", "   ", "SELECT 1"))

    let rep = validate_registry(bad)
    assert(!rep.ok)
    assert(rep.errors.len() >= 3)
}

pub fn test_plan_up_pending_and_idempotent_empty() {
    let ms = make_sample_migrations()
    let mut applied: vec[AppliedMigration] = vec[AppliedMigration]()
    applied.push(AppliedMigration {
        version: 1,
        name: ms[0].name,
        checksum: ms[0].checksum,
        applied_at: 1700000000,
    })

    match plan_up(ms, applied) {
        Ok(plan) => {
            assert_eq(plan.total_steps, 2)
            assert_eq(plan.latest_version, 3)
            assert_eq(plan.steps[0].version, 2)
            assert_eq(plan.steps[1].version, 3)
        }
        Err(_e) => assert(false),
    }

    applied.push(AppliedMigration {
        version: 2,
        name: ms[1].name,
        checksum: ms[1].checksum,
        applied_at: 1700000100,
    })
    applied.push(AppliedMigration {
        version: 3,
        name: ms[2].name,
        checksum: ms[2].checksum,
        applied_at: 1700000200,
    })

    match plan_up(ms, applied) {
        Ok(empty_plan) => {
            assert_eq(empty_plan.total_steps, 0)
            assert_eq(empty_plan.steps.len(), 0)
            assert_eq(empty_plan.latest_version, 3)
        }
        Err(_e) => assert(false),
    }
}

pub fn test_plan_up_rejects_non_monotonic() {
    let mut ms: vec[Migration] = vec[Migration]()
    ms.push(new_migration(2, "second", "SELECT 2", "SELECT 2"))
    ms.push(new_migration(1, "first", "SELECT 1", "SELECT 1"))
    let applied: vec[AppliedMigration] = vec[AppliedMigration]()

    match plan_up(ms, applied) {
        Ok(_p) => assert(false),
        Err(e) => assert(str_contains(e, "monotonic")),
    }
}

pub fn test_plan_up_detects_checksum_drift() {
    let ms = make_sample_migrations()
    let mut applied: vec[AppliedMigration] = vec[AppliedMigration]()
    applied.push(AppliedMigration {
        version: 1,
        name: ms[0].name,
        checksum: "fnv1a64:00000000deadbeef",
        applied_at: 1700000000,
    })

    match plan_up(ms, applied) {
        Ok(_p) => assert(false),
        Err(e) => assert(str_contains(e, "checksum drift")),
    }
}

pub fn test_plan_down_reverse_order() {
    let ms = make_sample_migrations()
    let mut applied: vec[AppliedMigration] = vec[AppliedMigration]()
    applied.push(AppliedMigration { version: 1, name: ms[0].name, checksum: ms[0].checksum, applied_at: 100 })
    applied.push(AppliedMigration { version: 2, name: ms[1].name, checksum: ms[1].checksum, applied_at: 200 })
    applied.push(AppliedMigration { version: 3, name: ms[2].name, checksum: ms[2].checksum, applied_at: 300 })

    match plan_down(ms, applied, 1) {
        Ok(plan) => {
            assert_eq(plan.total_steps, 2)
            assert_eq(plan.latest_version, 1)
            assert_eq(plan.steps[0].version, 3)
            assert_eq(plan.steps[1].version, 2)
            assert_str_eq(plan.steps[0].sql_statements[0], "DROP TABLE audit_log;")
            assert_str_eq(plan.steps[1].sql_statements[0], "DROP TABLE sessions;")
        }
        Err(_e) => assert(false),
    }
}

pub fn test_render_migration_scripts_sqlite_and_postgres() {
    let ms = make_sample_migrations()
    let empty_applied: vec[AppliedMigration] = vec[AppliedMigration]()

    match plan_up(ms, empty_applied) {
        Ok(up_plan) => {
            let sqlite_sql = render_migration_script(DbDialect.Sqlite, up_plan.steps)
            assert(str_contains(sqlite_sql, "BEGIN IMMEDIATE;"))
            assert(str_contains(sqlite_sql, "INSERT OR IGNORE INTO _isurus_schema_migrations"))
            assert(str_contains(sqlite_sql, "CREATE TABLE users"))
            assert(str_contains(sqlite_sql, "COMMIT;"))

            let pg_sql = render_migration_script(DbDialect.Postgres, up_plan.steps)
            assert(str_contains(pg_sql, "SELECT pg_advisory_xact_lock("))
            assert(str_contains(pg_sql, "ON CONFLICT (version) DO NOTHING;"))
            assert(str_contains(pg_sql, "version BIGINT PRIMARY KEY"))
            assert(str_contains(pg_sql, "COMMIT;"))
        }
        Err(_e) => assert(false),
    }

    let mut applied: vec[AppliedMigration] = vec[AppliedMigration]()
    applied.push(AppliedMigration { version: 1, name: ms[0].name, checksum: ms[0].checksum, applied_at: 100 })
    applied.push(AppliedMigration { version: 2, name: ms[1].name, checksum: ms[1].checksum, applied_at: 200 })

    match plan_down(ms, applied, 0) {
        Ok(down_plan) => {
            let down_sql = render_migration_script(DbDialect.Postgres, down_plan.steps)
            assert(str_contains(down_sql, "DELETE FROM _isurus_schema_migrations WHERE version = 2;"))
            assert(str_contains(down_sql, "DELETE FROM _isurus_schema_migrations WHERE version = 1;"))
            assert(str_contains(down_sql, "DROP TABLE sessions;"))
        }
        Err(_e) => assert(false),
    }

    let empty_steps: vec[MigrationStep] = vec[MigrationStep]()
    let noop_sql = render_migration_script(DbDialect.Sqlite, empty_steps)
    assert(str_contains(noop_sql, "idempotent no-op"))
    assert(!str_contains(noop_sql, "BEGIN IMMEDIATE;"))
}

pub fn main() -> i64
    uses []
{
    test_checksum_determinism_and_drift()
    test_bootstrap_ddl_dialects()
    test_transaction_and_advisory_lock_wrappers()
    test_validate_registry_valid_and_warnings()
    test_validate_registry_rejects_bad_entries()
    test_plan_up_pending_and_idempotent_empty()
    test_plan_up_rejects_non_monotonic()
    test_plan_up_detects_checksum_drift()
    test_plan_down_reverse_order()
    test_render_migration_scripts_sqlite_and_postgres()
    return 0
}
