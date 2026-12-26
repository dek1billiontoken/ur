# Wave 16: First-Class `extern "C"` C FFI Interop

Isurus Wave 16 replaces ad-hoc C shim bridges with direct `extern "C"` declarations, `#[link(...)]` attributes, C-layout structs, opaque handle types, and typed raw pointers—all gated by Isurus's static capability system (`uses [FFI("...")]`).

---

## Comparison: Isurus vs Zig vs Rust

| Feature | Isurus (Wave 16) | Zig | Rust |
|---|---|---|---|
| Foreign block syntax | `#[link(lib = "z")] extern "C" { fn ...; }` | `extern "c" fn ...;` / `@cImport(@cInclude("zlib.h"))` | `#[link(name = "z")] extern "C" { fn ...; }` |
| Header ingestion | `isurus bindgen` v2 (emits `.isr` + optional `header = "..."` hint) | Built-in `translate-c` via `@cImport` | External `bindgen` crate |
| C struct layout | `#[repr(C)] pub struct Foo { ... }` | `extern struct { ... }` | `#[repr(C)] pub struct Foo { ... }` |
| Opaque handle | `pub opaque type Sqlite3Db;` | `opaque {}` | Zero-sized `#[repr(C)] struct Db { _p: [u8; 0] }` |
| Pointers | `Ptr[T]` / `MutPtr[T]` (or `*const T` / `*mut T`) | `[*c]T`, `*const T`, `*T` | `*const T`, `*mut T` |
| Call safety / policy | Capability-scoped `uses [FFI("lib")]` + `isurus.toml` `allow_ffi` | Compile-time explicit; no capability sandbox | `unsafe { ... }` block; no per-library policy |
| C callbacks | `extern "C" fn(...) -> ...` | `fn(...) callconv(.C) ...` | `extern "C" fn(...) -> ...` |
| Bridge C shims required | None | None | None |

---

## Core Language Constructs

### 1. `#[link(...)]` and `extern "C"` Blocks
```isurus
#[link(lib = "z", header = "zlib.h")]
extern "C" {
    pub fn zlibVersion() -> *const c_char uses [FFI("z")];
    pub fn crc32(crc: u64, buf: *const u8, len: u32) -> u64 uses [FFI("z")];
}
```
- **Security validation:** Library names in `#[link(lib = "...")]` are validated against path traversal (`..`, `/`, `\`), shell metacharacters, and linker flag injection (leading `-`). Only libraries listed in `[policy].allow_ffi` in `isurus.toml` may be linked.
- **`header = "..."`** is optional metadata for tooling and diagnostics; linking works purely against the system shared library (`.so`).

### 2. `opaque type` Handle Safety
C APIs frequently expose pointers to incomplete structs (`typedef struct sqlite3 sqlite3;`). Declare them as opaque types so callers cannot forge, dereference, or mix handle types:
```isurus
pub opaque type Sqlite3Db;
pub opaque type Sqlite3Stmt;

#[link(lib = "sqlite3")]
extern "C" {
    fn sqlite3_open(filename: *const c_char, ppDb: *mut *mut Sqlite3Db) -> i32 uses [FFI("sqlite3")];
    fn sqlite3_close(db: *mut Sqlite3Db) -> i32 uses [FFI("sqlite3")];
}
```
Passing a `*mut Sqlite3Stmt` where `*mut Sqlite3Db` is expected is a compile-time type error.

### 3. `Ptr[T]` / `MutPtr[T]` and `#[repr(C)]`
- Use `Ptr[T]` / `*const T` for read-only borrowed buffers and `MutPtr[T]` / `*mut T` for out-parameters or mutable buffers.
- Mark any struct passed by value or pointer across the C boundary with `#[repr(C)]` so field ordering, alignment, and padding match the target C ABI (SysV AMD64 on Linux x86_64):
  ```isurus
  #[repr(C)]
  pub struct Vec2 {
      x: f64,
      y: f64,
  }
  ```
- Always check returned pointers for null (`p == 0`) before dereferencing or casting to `str`.

### 4. Scoped Capability Tracking (`uses [FFI("...")]`)
Every `extern "C"` function must declare `uses [FFI("<lib>")]` (omitting it triggers `E204_MISSING_CAPABILITY`). Any caller transitively propagates the capability, and `isurus.toml` enforces an allow-list:
```toml
[policy]
allow = ["FFI(\"sqlite3\")", "FFI(\"z\")"]
allow_ffi = ["sqlite3", "z"]
```
Disallowed libraries fail compilation with `E210_POLICY_DENIED_CAPABILITY`. This prevents transitive dependencies from silently linking arbitrary native code.

---

## `isurus bindgen` v2

`isurus bindgen` parses C headers (`struct`, `enum`, `typedef`, `extern "C"` prototypes) and emits a clean `.isr` module using Wave 16 syntax:
- Maps incomplete structs to `pub opaque type Name;`.
- Annotates concrete C structs with `#[repr(C)]`.
- Wraps prototypes in a single `#[link(lib = "<lib>", header = "<hdr>")] extern "C" { ... }` block with `uses [FFI("<lib>")]` on every function.
- Never generates `.c` bridge shims.

---

## Real Library Recipes

### SQLite 3 (`packages/isurus_sqlite3`)
```toml
[policy]
allow = ["FFI(\"sqlite3\")", "FS.Read", "FS.Write"]
allow_ffi = ["sqlite3"]
```
Use `pub opaque type Sqlite3Db;` and `pub opaque type Sqlite3Stmt;`. Wrap `sqlite3_open` / `sqlite3_exec` / `sqlite3_prepare_v2` / `sqlite3_step` / `sqlite3_finalize` / `sqlite3_close`, and always call `sqlite3_free` on non-null `errmsg` returned by `sqlite3_exec`.

### zlib (`packages/isurus_zlib`)
Bind `zlibVersion`, `crc32`, `adler32`, `compressBound`, `compress2`, and `uncompress` under `#[link(lib = "z", header = "zlib.h")]`. Allocate `dest` to at least `compressBound(source_len)` before calling `compress2`.

### libsodium (`packages/isurus_libsodium`)
Bind `sodium_init`, `sodium_version_string`, `randombytes_random`, and `crypto_generichash` under `#[link(lib = "sodium")]`. Call `sodium_init()` once at startup; treat `0` (initialized) and `1` (already initialized) as success and `< 0` as fatal. Validate BLAKE2b output lengths (`16..=64`) and key lengths (`0` or `16..=64`).

### DuckDB (`libduckdb.so`)
Declare `pub opaque type DuckDbDatabase;`, `pub opaque type DuckDbConnection;`, and `#[repr(C)] pub struct DuckDbResult { ... }`. Link with `#[link(lib = "duckdb")]` and scope under `allow_ffi = ["duckdb"]`. Always pair `duckdb_open` -> `duckdb_close` and `duckdb_connect` -> `duckdb_disconnect`.

### FFmpeg (`libavformat`, `libavcodec`, `libavutil`)
Keep one `#[link(lib = "...")] extern "C"` block per shared library so capability tracking stays granular (`FFI("avformat")`, `FFI("avcodec")`, `FFI("avutil")`). Model `AVFormatContext`, `AVCodecContext`, and `AVFrame` as `opaque type`s rather than duplicating unstable internal layouts.

### GPU SDKs (`libcuda.so`, `libvulkan.so`)
Use `isurus_ffi`'s `DynLib` (`dlopen`/`dlsym`) when driver libraries are optional at runtime so binaries run on CPU-only machines. For hard-linked CUDA/Vulkan bindings, isolate GPU calls in a dedicated module gated by `uses [FFI("cuda")]` or `uses [FFI("vulkan")]` and keep buffer lifetimes behind opaque handle wrappers.
