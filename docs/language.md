---
lang: en
alt_url: /th/language
title: Language and stdlib
---

# Language and stdlib

## Types and control flow

- Primitives: `i64`, `u8` (`byte`), `u32`, `u64`, `f64`, `bool`, `str`, `()`
- Generic functions: `fn id[T](x: T) -> T` lowered via zero-cost compile-time monomorphization
- Composite data: `struct` with field access, tagged `enum` lowered to C99 tagged unions
- Recursive types: a `struct` or `enum` can refer to itself, as in trees and linked lists (see below)
- Exhaustive `match`: statement and expression forms (`E207_NON_EXHAUSTIVE_MATCH`)
- Error propagation: `opt[T]` (`Some`/`None`), `res[T, E]` (`Ok`/`Err`), and postfix `?` (`E208_INVALID_TRY_OP`)
- Contracts: runtime `pre <cond>` and `post (r) => <cond>` verified at execution and via `isurus fuzz`

- `if` is also an expression: `let x = if a { 1 } else { 2 }`, with `else if`. `else` is required, each branch is one expression of the same type, and only the chosen branch runs
- Compound assignment: `+=`, `-=`, `*=`, `/=`, `%=` on variables, fields and elements (`grid[r][c] += 1`), with the same checks as `a = a + b`
- Constants: `const N: i64 = 10` and `pub const` at the top level, for integers, floats, `bool` and `str`; computed at compile time (`E270_CONST_EVAL`)

## Seeded property tests and replay

Any pure function named `prop_*` (or `test_prop_*`) with scalar parameters and a `pre`/`post` contract becomes a property test:

```isurus
pub fn prop_small(x: i64) -> i64
    pre x >= 0 && x <= 100000
    post (r) => r <= 10
{
    return x
}
```

`isurus test` runs `test_*` unit tests plus every `prop_*` function with `--seeds N` deterministic inputs (default 64). A failure is shrunk to a minimal counterexample and prints a portable `isr1_<hex>` replay token:

```console
$ isurus test --seed isr1_9e3779b97f4a7c15 --seeds 64 props.isr
  [FAIL] prop_small: property counterexample (...): violated post 'r <= 10' on (x=11); replay: isurus test --seed isr1_9e3779b97f4a7c15
```

The same token works with `isurus fuzz --seed <token>`; decimal and `0x` hex seeds are also accepted. Defaults are deterministic across Linux, macOS, and Windows.

## Attestations

`isurus attest <file.isr>` emits a deterministic `isurus.attest/v1` document recording the source SHA-256, compiler version, capabilities, `ffi_scopes`, and counts of functions, contracts, properties, invariants, secret boundaries and `declassify` sites.

```console
$ isurus attest pages.isr --out pages.attest
$ isurus attest --verify pages.attest pages.isr --allow-unsigned
attestation: ok (module pages, source digest verified, unsigned (allowed))
```

Add `--key <file>` (or `ISURUS_SIGNING_KEY`) to append an ML-DSA-65 signature; verification then requires a valid signature and rejects modified bodies. `--ai` prints the attestation (or verification result) as JSON, and the MCP tool `isurus_attest` returns the unsigned JSON attestation.

- Checked `i64` arithmetic: `+`, `-`, `*`, `/`, `%`, unary `-` trap with exit code `106` on overflow or division by zero; use `wrapping_add`, `wrapping_sub`, `wrapping_mul`, `wrapping_neg` for explicit two's-complement wrapping
- Unsigned arithmetic is also checked. Integer bitwise operators are `&`, `|`, `^`, `~`, `<<`, `>>`; `rotl` and `rotr` rotate within the width of the value's type. Counts outside that width are rejected for literals and trap with exit `102` at runtime.
- `bytes[N]` copies by value. For example, `let mut buffer: bytes[4] = bytes_zero()` creates four zero bytes. Read with `buffer[0]` or `buffer.get(0)`, write with `buffer.set(0, 255)`, and get the length with `buffer.len()`.

## DAG multi-file modules

```isurus
mod app
import v06_math
```

The loader resolves `<mod>.isr` in topological order, exposes only `pub` declarations, and rejects import cycles at compile time (`E211_CIRCULAR_IMPORT`, `E212_IMPORT_NOT_FOUND`).

## Perceus RC collections

- `vec[T]`: `vec[T]()`, `[1, 2, 3]`, `push`, `pop`, `get`, `len`, `swap(i, j)`, `sort()`, `sort_by(|a: T, b: T| ...)`, `insert(i, x)`, `remove(i)`, slices `v[a..b]` (an independent copy), bounds-checked `v[i]` and `v[i] = x`, `for x in v`
- `map[K, V]`: `map[K, V]()` with `i64`, `bool`, or `str` keys, plus `set`, `get`, `has`, `remove`, `len`. Lookups use a hash index; iteration follows insertion order
- Memory behavior in `runtime/isurus_rt.h`: in-place mutation when `rc == 1`, copy-on-write when `rc > 1`, telemetry via `rc_live()` and `rc_reuses()`.

### Recursive types

A `struct` or `enum` may refer to itself, directly or through other types. A binary search tree:

```
struct Tree { v: i64, left: opt[Tree], right: opt[Tree] }

fn insert(t: opt[Tree], v: i64) -> Tree {
    match t {
        None => { return Tree { v: v, left: None, right: None } }
        Some(n) => {
            let mut m = n
            if v < m.v {
                m.left = Some(insert(m.left, v))
            } else {
                m.right = Some(insert(m.right, v))
            }
            return m
        }
    }
}
```

`vec`, `map` and enums work the same way:

```
struct Node { val: i64, kids: vec[Node] }
enum Expr { Num(i64), Neg(Expr) }
```

- A type must have a finite value. `struct A { next: A }` and `enum E { X(E) }` are rejected (`E228_CYCLIC_TYPE`); write `next: opt[A]`, or add a variant that stops. Loops through `chan`, `Task`, function types and map keys are rejected too.
- Values are copied when written, so `n.kids.push(n)` adds a copy of `n` as it was. Nothing can contain itself.
- To `push`, `pop`, `set` or `remove` inside such a value, hold it in a `let mut` variable. A parameter, loop variable or `match` binding is read-only.
- A tree or list is shared, not copied, when you assign it, and changing one copy never changes another.
- Releasing a very deep value is safe on any stack size. `==` and `debug` stop past 1000 levels and `to_json` past 64, with exit code `108`.
- The WebAssembly, WGSL and Cranelift backends do not support recursive types.

## Structured concurrency

```isurus
scope {
  spawn worker("a")
  spawn worker("b")
}
```

The `spawn f(x)` statement is valid only inside a lexical `scope { ... }` (`E209_SPAWN_OUTSIDE_SCOPE`). All spawned native threads (POSIX pthreads / Win32 threads) join before exiting the scope. `let t = spawn f(x)` runs `f` on a thread pool, and `await t` returns its result.

Both forms accept `vec`, `map`, `str`, and structs, enums, `opt`, `res` and channels of them. The thread gets its own value: a write on either side after `spawn` is not seen by the other. No data is copied until one side writes.

A task can be awaited once. The first `await t` gets the result. A second one, through `t` or any copy of it, stops the program with `ISURUS CONCURRENCY FAILURE: task was already awaited` (exit `104`). The same holds when two threads await one task, and for `t` after `async_timeout_task(t, ms)` or `async_race_2(t, u)`. Tasks can be kept in a `vec[Task[T]]` or a struct field. Await every task: one that is never awaited keeps its result until the program ends.

```isurus
let mut v: vec[i64] = [1, 2, 3]
let t = spawn total(v)
v.push(4)              // total still sees 3 elements
print_i64(await t)     // 6
```

`E215_NON_SEND_SPAWN_ARG` rejects iterators, `dyn` values, raw pointers, `linear` values inside a `vec` or `map`, task handles whose result is a `vec` or `map`, and closures that may have captured one of these.

Channels (`chan[T]`) support timeout and cancel-aware operations in addition to `chan_send`, `chan_try_send`, `chan_recv`, `chan_try_recv`, `chan_close`, and `chan_len`:

- `chan_send_timeout(c, v, timeout_ms) -> bool` and `chan_recv_timeout(c, timeout_ms) -> opt[T]`: `timeout_ms < 0` blocks forever, `0` is a non-blocking attempt; timeout, closed channel, or an empty closed channel returns `false`/`None`.
- `chan_send_cancel(c, v, cancel_handle) -> bool` and `chan_recv_cancel(c, cancel_handle) -> opt[T]`: pass a raw `i64` handle from `cancel_new(...)`; cancelling or reaching the token deadline returns `false`/`None`.

Cancellation triggers do not directly wake a channel wait; the runtime polls with bounded timed waits (up to 50 ms) and re-checks cancellation. A zero handle means no cancellation.

## Loop invariants and `isurus prove`

Loops accept one or more `invariant <expr>` clauses, either repeated or comma-separated:

```isurus
for x in 0..n
    invariant acc >= 0
    invariant x >= 0, x <= n
{
    acc = acc + 1
}
```

Every invariant must have type `bool` (`E202_TYPE_MISMATCH`) and must not depend on `secret[T]` (`E217_SECRET_IN_CONTROL_FLOW`). `isurus prove` emits inductive SMT-LIB2 obligations (`base_case`, `inductive_step`, `exit_condition`) for a single top-level `while` loop or integer range `for` loop (`a..b` / `a..=b`) with invariants; `--emit-smt2` prints them without needing Z3. Nested loops, non-range `for` loops, and unannotated loops are not inductively proved, and inductive proofs establish partial correctness only (no termination check).

## Capability-gated standard library

| Function | Signature | Capability |
| --- | --- | --- |
| `print`, `print_i64`, `print_f64`, `print_bool` | `(str \| i64 \| f64 \| bool) -> ()` | `IO` |
| `fs_read` | `(str) -> res[str, str]` | `FS.Read` |
| `fs_write`, `fs_remove` | `(str, str) -> res[i64, str]` / `(str) -> res[i64, str]` | `FS.Write` |
| `fs_exists` | `(str) -> bool` | `FS.Read` |
| `env_get`, `args_len`, `args_get` | `(str) -> opt[str]` / `() -> i64` / `(i64) -> opt[str]` | `Env` |
| `clock_now_ms` | `() -> i64` | `Clock` |
| `http_get` | `(str) -> res[str, str]` | `Net.Http` |
| `http_post` | `(str, str) -> res[str, str]` | `Net.Http` |
| `proc_run` | `(str) -> res[str, str]` | `Proc` |
| `proc_status` | `(str) -> res[i64, str]` | `Proc` |
| `http_serve_once`, `http_serve_n` | `(i64, str) -> res[str, str]` / `(i64, i64, str) -> res[i64, str]` | `Net.Listen` |
| `httpd_listen`, `httpd_port`, `httpd_serve`, `httpd_stop` | concurrent HTTP server | `Net.Listen` |
| `tcp_listen`, `tcp_listen_addr` | `(i64) -> i64` / `(str, i64) -> i64` (bind loopback, or an explicit IPv4 literal such as `0.0.0.0`) | `Net.Listen` |
| `str_len`, `str_concat`, `str_contains`, `str_trim`, `str_eq`, `str_starts_with`, `str_slice` | pure string utilities | pure |
| `i64_to_str`, `i64_to_f64`, `f64_to_i64`, `f64_to_str`, `f64_abs` | pure numeric conversions & math | pure |
| `wrapping_add`, `wrapping_sub`, `wrapping_mul`, `wrapping_neg` | `(i64, i64) -> i64` / `(i64) -> i64` explicit wrapping arithmetic | pure |
| `print_u8`, `print_u32`, `print_u64` | Print the corresponding unsigned type in decimal | `IO` |
| `json_get` | `(str, str) -> opt[str]` | pure |
| `assert`, `assert_eq`, `assert_str_eq` | unit test assertions | pure |
| `str_replace`, `path_join`, `stdin_read_line` | string replace, cross-OS path join, stdin line read | pure / `IO` |
| `csprng_u64`, `csprng_bytes` | OS CSPRNG random `u64` / `bytes[N]` | `Crypto.Rng` |
| `crypto_blake2b`, `crypto_blake2b_keyed`, `crypto_aead_encrypt`, `crypto_aead_decrypt`, `crypto_kdf` | RFC 7693 BLAKE2b-256, XChaCha20-Poly1305 AEAD, iterated KDF | pure (`secret[bytes[32]]`) |
| `crypto_argon2id(password, salt, memory_kib, passes)` | Argon2id (RFC 9106) for passwords; `memory_kib` 19456 and `passes` 2 are a common minimum | pure (`secret[bytes[32]]`) |
| `honey_encrypt`, `honey_decrypt`, `deception_alert`, `deception_pow_verify` | Honey Encryption, canary alerts, adaptive PoW verification | pure / `Deception.Alert` / `Deception.Tarpit` |
| `ai_infer`, `ai_infer_retry` | AI inference returning `res[untrusted[str], str]` with retry/fallback | `AI.Infer` |
| `ai_embed`, `ml_dot`, `ml_cosine_sim` | Normalized embeddings and native ML vector similarity | `AI.Embed` / pure |
| `human_approve`, `autonomy_budget_check` | Risk-tiered human escalation and autonomous step budget check | `Human.Approve` / pure |

## PostgreSQL

`examples/pg_backend.isr` is a complete program: a table, parameters, rows into a struct and a transaction. `pg_query` still works as before. New code should use a pool.

| Function | Signature | Capability |
| --- | --- | --- |
| `pg_pool` | `(host: str, port: i64, user: str, db: str, password: secret[str], options: str) -> res[i64, str]` | `Net` |
| `pg_pool_close` | `(pool: i64) -> bool` | `Net` |
| `pg_acquire` | `(pool: i64) -> res[i64, str]` | `Net` |
| `pg_release` | `(conn: i64) -> bool` | `Net` |
| `pg_exec` | `(pool_or_conn: i64, sql: str, params: vec[PgParam]) -> res[PgRows, str]` | `Net` |
| `pg_begin`, `pg_commit`, `pg_rollback` | `(conn: i64) -> res[bool, str]` | `Net` |
| `pg_text` | `(str \| untrusted[str]) -> PgParam` | pure |
| `pg_int`, `pg_float`, `pg_bool`, `pg_null` | `(i64)`, `(f64)`, `(bool)`, `()` `-> PgParam` | pure |

```text
struct PgParam { value: untrusted[str], is_null: bool }
struct PgRow   { columns: vec[str], values: vec[opt[str]] }
struct PgRows  { columns: vec[str], rows: vec[PgRow], affected: i64 }
```

**Parameters.** Write `$1`, `$2` in the SQL and pass the values in `params`. They are sent apart from the SQL text, so `untrusted[str]` values are safe there. SQL that is `untrusted[str]` does not compile (`E223_UNTRUSTED_SINK`). One call runs one statement.

**Rows.** Values arrive as text. `None` is NULL and `Some("")` is an empty string. `affected` is the row count the server reports. Put `#[derive(Row)]` on a struct to get `<Struct>_from_row(row) -> res[<Struct>, str]`. Fields are matched by column name. Field types are `i64`, `u8`, `u32`, `u64`, `f32`, `f64`, `bool`, `str`, `secret[str]`, `untrusted[str]` and `opt[...]` of these. The error names the column when it is missing, has the wrong type, or is NULL for a field that is not `opt`.

**Pool.** Threads and tasks may share a pool handle. A connection handle belongs to one user at a time. Every connection from `pg_acquire` must be given back with `pg_release`. There are no destructors, so a connection that is not released stays in use. Releasing a connection with an open transaction rolls it back. Broken connections are dropped and replaced. Nothing is retried for you. Session state such as `SET` and temporary tables is not reset between users.

**Transactions.** They need a connection from `pg_acquire`. A statement that leaves a transaction open on a pool handle is an error. `pg_commit` on a failed transaction rolls back and returns `Err`.

**Options.** `options` is `""` or `key=value` pairs separated by spaces. Unknown keys and bad values are errors.

| Key | Default | Meaning |
| --- | --- | --- |
| `max` | `4` | Most connections, 1 to 256 |
| `wait_ms` | `5000` | Longest wait for a free connection |
| `connect_ms` | `5000` | Time limit to connect and sign in |
| `timeout_ms` | `30000` | Time limit for one statement. The connection is dropped when it passes |
| `max_result_bytes` | `16777216` | A larger result is an error. It is never cut short |
| `tls` | `off` | `off` or `verify-full` |
| `allow_md5` | `0` | Answer an MD5 request |
| `allow_cleartext` | `0` | Send a cleartext password, only over TLS or to loopback |
| `allow_no_auth` | `0` | Accept a server that does not ask for the password you gave |
| `prepare` | `1` | Each connection keeps its last 64 statements prepared, so the server plans them once. Set `0` behind a proxy that shares one connection between clients per transaction |

**Sign-in.** SCRAM-SHA-256 is used and the server must prove it knows the password. There is no channel binding (`SCRAM-SHA-256-PLUS`) and no SASLprep, so a non-ASCII password may be refused.

**TLS.** `tls` is off by default. Set `tls=verify-full` for any server that is not on this machine. It checks the certificate and the host name. It needs OpenSSL at build time: `ISURUS_CC_FLAGS=-DISURUS_TLS_ENABLE_OPENSSL ISURUS_CC_LINK_FLAGS="-lssl -lcrypto"`. Without it the pool fails to open. `SSL_CERT_FILE` names a private CA.

**Policy.** `[policy].allow_hosts` applies to the host of `pg_pool`, and now also of `pg_query`.

**Limits.** No Unix sockets, no `COPY`, no `LISTEN`/`NOTIFY`, no binary values. Host name lookup is not covered by `connect_ms`. A program's own `pg_*` function or `Pg*` type with the same name wins over the built-in one.

## HTTP server

`httpd_serve` runs a handler written in Isurus on several worker threads.

```isurus
import http_server

fn api(req: Request) -> Response {
    let mut routes: vec[str] = vec[str]()
    routes.push("GET /users/:id")
    let hit = route(req, routes)
    if hit.index < 0 {
        return route_error(hit)
    }
    match path_param(hit, "id") {
        Some(id) => return text_response(200, trust(id)),
        None => return bad_request("no id"),
    }
}

fn main() uses [IO, Net.Listen] {
    match httpd_listen("127.0.0.1", 8080) {
        Ok(server) => {
            let served = httpd_serve(server, server_config(), api)
            match served {
                Ok(n) => print(f"served {n}"),
                Err(e) => print(e),
            }
        }
        Err(e) => print(e),
    }
}
```

- Everything in `Request` comes from the client and is `untrusted[str]`. Use `trust(...)` after checking it.
- For JSON, decode with a derived function and answer 400 on failure: `match User_from_json(trust(req.body)) { Ok(u) => ..., Err(e) => return bad_request(e) }`.
- The caller of `httpd_serve` must declare the handler's capabilities.
- A closure handler may capture numbers, `str`, `vec`, `map`, channels and structs of them. A one-slot `chan[str]` works as a lock around shared data.
- A trap in a handler ends the process. It does not become a 500.
- Ctrl+C, SIGTERM and `httpd_stop(server)` finish running requests and return.

See `examples/v34_http_json_api.isr` and `SPEC.md` for limits and defaults.

## Diagnostic codes

| Code | Condition |
| --- | --- |
| `E204_MISSING_CAPABILITY` | Effectful call missing from function `uses [...]` |
| `E206_UNKNOWN_CAPABILITY` | Unrecognized capability name in `uses [...]` |
| `E207_NON_EXHAUSTIVE_MATCH` | Missing variant arm in `match` |
| `E208_INVALID_TRY_OP` | `?` used in a function with incompatible return type |
| `E209_SPAWN_OUTSIDE_SCOPE` | `spawn` used outside a lexical `scope { ... }` |
| `E210_POLICY_DENIED_CAPABILITY` | Capability rejected by `--allow`, `--deny`, or `isurus.toml` |
| `E211_CIRCULAR_IMPORT` | Cycle detected in module `import` graph |
| `E212_IMPORT_NOT_FOUND` | Referenced module file does not exist |
| `E213_INVALID_MANIFEST` | Missing or malformed `isurus.toml` |
| `E214_DEPENDENCY_CAP_EXCEEDED` | Dependency declares a capability outside its `[dep_caps]` budget |
| `E215_NON_SEND_SPAWN_ARG` | A value that may not cross threads (iterator, `dyn`, raw pointer, shared `linear` value) passed to `spawn` |
| `E216_SECRET_LEAK` | `secret[T]` passed to an I/O, network, filesystem, process, or AI prompt sink |
| `E217_SECRET_IN_CONTROL_FLOW` | `secret[T]` used in branch, loop, ordering comparison, or index |
| `E219_USE_AFTER_MOVE` | Reusing a consumed `linear struct` value |
| `E220_MISSING_DECLASSIFY` | Mixing `secret[T]` with `T` without explicit `declassify(...)` |
| `E221_CAPABILITY_SCOPE_EXCEEDED` | Call target or callee exceeds static scoped capability in `uses [...]` |
| `E222_RAW_ENV_SECRET` | Raw `env_get(...)` passed directly into `secret(...)` |
| `E223_UNTRUSTED_SINK` | `untrusted[T]` passed to privileged sink without `trust(...)` |
| `E224_CANARY_SECRET_MIX` | Mixing `canary[T]` honeytoken with real `secret[T]` |
| `E225_REAL_SECRET_IN_LURE` | Deception lure function accepts real `secret[T]` parameter |
| `E226_FORBIDDEN_LURE_CAPABILITY` | Deception lure declares privileged capability (`FS.*`/`Proc`/`KeyStore`/`FFI`) |
| `E227_AI_POLICY_EXCEEDED` | AI model in scoped `AI.Infer`/`AI.Embed` disallowed by `isurus.toml` `[ai].allow_models` |
