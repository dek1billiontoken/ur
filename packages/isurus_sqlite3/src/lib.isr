mod isurus_sqlite3

// Pure-Isurus bindings for system libsqlite3 via first-class extern "C".

pub opaque type Sqlite3;
pub opaque type Sqlite3Stmt;

pub fn SQLITE_OK() -> i64 { return 0 }
pub fn SQLITE_ROW() -> i64 { return 100 }
pub fn SQLITE_DONE() -> i64 { return 101 }

#[link(lib = "sqlite3")]
extern "C" {
    pub fn sqlite3_libversion() -> c_str uses [FFI("sqlite3")]
    pub fn sqlite3_libversion_number() -> c_int uses [FFI("sqlite3")]
    pub fn sqlite3_open(filename: c_str, pp_db: MutPtr[MutPtr[Sqlite3]]) -> c_int uses [FFI("sqlite3")]
    pub fn sqlite3_close(db: MutPtr[Sqlite3]) -> c_int uses [FFI("sqlite3")]
    pub fn sqlite3_errmsg(db: Ptr[Sqlite3]) -> c_str uses [FFI("sqlite3")]
    pub fn sqlite3_exec(db: MutPtr[Sqlite3], sql: c_str, cb: ptr, arg: ptr, errmsg: ptr) -> c_int uses [FFI("sqlite3")]
    pub fn sqlite3_prepare_v2(db: MutPtr[Sqlite3], sql: c_str, nbyte: c_int, pp_stmt: MutPtr[MutPtr[Sqlite3Stmt]], tail: ptr) -> c_int uses [FFI("sqlite3")]
    pub fn sqlite3_step(stmt: MutPtr[Sqlite3Stmt]) -> c_int uses [FFI("sqlite3")]
    pub fn sqlite3_column_int64(stmt: MutPtr[Sqlite3Stmt], col: c_int) -> i64 uses [FFI("sqlite3")]
    pub fn sqlite3_column_text(stmt: MutPtr[Sqlite3Stmt], col: c_int) -> c_str uses [FFI("sqlite3")]
    pub fn sqlite3_finalize(stmt: MutPtr[Sqlite3Stmt]) -> c_int uses [FFI("sqlite3")]
}

pub fn version() -> str uses [FFI("sqlite3")] {
    return str_from_cstr(sqlite3_libversion())
}

pub fn version_number() -> i64 uses [FFI("sqlite3")] {
    return sqlite3_libversion_number() as i64
}
