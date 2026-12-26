# Wave 16 C FFI Showcase

Demonstrates Isurus Wave 16 first-class `extern "C"` interop with **no compiler bridge headers**:

1. **`libz`**: calls `zlibVersion()` and `crc32()` via `#[link(lib = "z", header = "zlib.h")]`, storing the result in a `#[repr(C)]` struct (`ChecksumReport`).
2. **`libsqlite3`**: opens an in-memory database with `pub opaque type Sqlite3Db;` and `pub opaque type Sqlite3Stmt;`, populates a table, triggers an `extern "C" fn` callback (`count_row_cb`) through `sqlite3_exec()`, and queries `SUM(val) == 42` via a prepared statement.
3. **Scoped capabilities**: every foreign call is statically tracked under `uses [FFI("z")]` or `uses [FFI("sqlite3")]` and permitted in `isurus.toml` under `[policy].allow_ffi`.

## Build & Run
```bash
isurus run examples/isurus_wave16_ffi_showcase
```
Exit code `0` confirms all checks passed (CRC-32 == `0xCBF43926`, callback rows == `2`, `SUM(val)` == `42`).
