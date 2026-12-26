# Changelog

All notable changes to `isurus` (`isurus`) are documented here.
For the full historical changelog across earlier releases, see [`docs/changelog.md`](docs/changelog.md).

## [Unreleased]

### Added
- `crypto_argon2id(password, salt, memory_kib, passes)`: Argon2id (RFC 9106) for passwords (`tests/argon2id.rs`). `crypto_kdf` is not memory-hard and is not meant for them.
- `examples/backend_api`: a notes API with login, PostgreSQL and concurrent requests, its specification, a conformance test and a load generator. `bench/backend_api` has the same API in Go and Rust.
- PostgreSQL for backends: a connection pool (`pg_pool`, `pg_acquire`, `pg_release`), parameterised statements (`pg_exec`), transactions (`pg_begin`, `pg_commit`, `pg_rollback`), `NULL`-aware rows, `#[derive(Row)]`, SCRAM-SHA-256 sign-in and optional verified TLS through OpenSSL (`tests/pg_driver.rs`, `examples/pg_backend.isr`).
- Recursion through `opt[...]`, `res[...]` and enum payloads, with no new syntax: `struct Tree { left: opt[Tree] }`, `enum Expr { Neg(Expr) }`. The compiler boxes what needs a box (`tests/recursive_types.rs`). `E228_CYCLIC_TYPE` is now for types with no finite value and for cycles through shared handles.
- A concurrent HTTP server: `httpd_listen`, `httpd_port`, `httpd_serve`, `httpd_stop` and the built-in module `http_server` (types, replies, routing with path parameters). The handler is written in Isurus and runs on worker threads; request data is `untrusted[str]`; limits, timeouts and graceful shutdown are built in (`tests/http_serve.rs`, `examples/v34_http_json_api.isr`). All four need `Net.Listen`.

### Changed
- Threads that work with `str` values no longer wait for one global lock. A program that splits and joins strings on four threads ran about 9 times faster in our test. Single-threaded speed is unchanged.
- PostgreSQL connections keep up to 64 statements prepared (`prepare=0` turns it off).
- `vec`, `map`, and structs, enums, `opt`, `res` and channels holding them may now be passed to `spawn` (both forms). Nothing is copied at the boundary; a write copies a buffer that is still shared (`tests/cross_thread_values.rs`).
- `E215_NON_SEND_SPAWN_ARG` now says which value may not cross, and why. It now also rejects a `fn` argument whose closure may have captured an iterator, a `dyn` value, a raw pointer or a `linear` value in a `vec` or `map`.
- Programs that do not call `rc_reuses()` no longer count in-place reuses. With several threads writing vectors, that shared counter took most of the run time.
- `pg_query` now refuses a host that is not in `[policy].allow_hosts`.

### Fixed
- `return` inside a `match` arm or `for` body no longer leaks the temporary values of the `match` or `for` head, as in `match pg_exec(db, sql, []) { Ok(_) => return 1, ... }`.
- A local variable named like a top-level function was compiled as that function, and the C did not build.
- `reactor_server_*` sockets had no timeouts, so as many silent clients as workers stopped the server, and large replies could be cut off.
- JSON text with an escaped U+0000 (`"a\u0000b"`) is no longer cut short at that point. A derived `_from_json` returns an error for such a value, `json_get_str` returns `None`, and such a key matches nothing.
- `json_is_valid` and derived `_from_json` now reject invalid UTF-8, as RFC 8259 requires.
- `json_escape`, `json_quote` and derived `_to_json` now write U+FFFD for each byte that is not valid UTF-8. Before, they passed it through and the result was not valid JSON.
- The build cache now takes `CC` and the `ISURUS_*` build variables into account. Before, a build with `ISURUS_CC_FLAGS` set, for example for TLS or a sanitizer, could return an older binary built without those flags.
- `let t = spawn x` for a variable, field or element now takes its own reference to the value.
- The result of a `spawn f(x)` statement is now released.
- `pre` clauses on trait methods are now checked. Before, they were accepted and ignored.
- A trait method called on a temporary, such as `make().total()`, no longer leaks the temporary (`tests/trait_methods.rs`).
- A trait method that returns a struct no longer fails to compile with gcc.
- Discarding the result of a program function call, such as `f()?`, no longer leaks a returned `vec`, `res` or struct value.
- Awaiting a task twice, through the handle or a copy of it, no longer reads freed memory or returns zero. The program stops with `ISURUS CONCURRENCY FAILURE: task was already awaited` (exit `104`). The same applies after `async_timeout_task` and `async_race_2`.
- A task that could not be queued was dropped silently. It now runs on the thread that spawned it.
- Tasks that await their own subtasks no longer deadlock when they outnumber the 8 pool threads.
- A task that spawns while `main` is returning, and a runtime failure inside a task, no longer hang the program.
- `vec[Task[T]]` and structs with a `Task` field now compile.

## [3.3.1] - 2026-12-26

### Added
- Recursive data types. A `struct` or `enum` may refer to itself, directly or through other types, when every such cycle passes through `vec[...]` or `map[K, ...]` values, generic types included (`tests/recursive_types.rs`). Releasing a deep value does not use the call stack. `==`, `debug` and `to_json` on recursive types stop with `ISURUS DEPTH FAILURE` (exit `108`) past 1000 levels (64 for JSON). `push`, `pop`, `set` and `remove` on a recursive value need a `let mut` variable that owns it (`E203_IMMUTABLE_ASSIGN`). The WebAssembly, WGSL and Cranelift backends do not support these types, and `isurus prove` reports `UNSUPPORTED`. `E228_CYCLIC_TYPE` now says which cycles are rejected and why.
- `vec[T]` element mutation: `v[i] = x` (including `grid[r][c] = x`, `s.items[i] = x` and `v[i].field = x`), `v.swap(i, j)` and a stable `v.sort()` for integers, floats and `str` (`tests/vec_mutation.rs`).
- Compound assignment `+=`, `-=`, `*=`, `/=`, `%=` on variables, fields and elements, evaluating each index once.
- Top-level `const` and `pub const` (integers, floats, `bool`, `str`), evaluated at compile time. New diagnostic `E270_CONST_EVAL`.
- `if` as an expression: `let x = if a { 1 } else { 2 }`.
- `v.sort_by(before)`, `v.insert(i, x)`, `v.remove(i)` and the slice `v[a..b]` (`tests/everyday_syntax.rs`).
- `isurus build --release --stack-trace` (also `run`) keeps the call stack in a release build.
- On a terminal, diagnostics show the source line with an ASCII marker under the problem, and `isurus test` ends with a pass/fail bar. Piped output and `--ai` are unchanged. `ISURUS_DISPLAY=rich|plain` overrides the choice and `NO_COLOR` turns colour off.

### Changed
- `map[K, V]` finds keys through a hash index instead of a scan. Iteration order is unchanged. `str` keys use SipHash-1-3 with a random seed per process.
- `--release` builds no longer record the `.isr` call stack, so traps print the error without `Stack trace:`. Exit codes are unchanged. Programs that call `backtrace_capture` or `backtrace_depth` keep it.

### Fixed
- Memory corruption when a `str` was shared with a task started by `let t = spawn f(s)`: reference counts were not atomic there (`tests/hash_map_and_threads.rs`).
- `isurus keygen` and `isurus attest` could fail when several processes used them for the first time at once.
- `let t = spawn f(x)` now rejects `vec`, `map` and other values that cannot cross threads with `E215_NON_SEND_SPAWN_ARG`, as the statement form already did.
- `v[i].push(x)`, `pop`, `set` and `remove` through an index on a `let mut` variable no longer change copies of the vector, and `v[i].field.push(x)` now compiles.
- Use-after-free when the result of `v.first()` or `v.last()` outlived the vector.
- `v.push(x)` and `m.set(k, x)` take their reference on `x` before copying a shared buffer.
- Out-of-bounds read: a bounds check was dropped after `i < v.len()` even when `v` had since shrunk (for example `v.pop()` inside another expression or a loop body) or an inner binding shadowed `v`.
- Closure parameters that the body does not use no longer make the generated C warn.
- Use-after-free when the body of a `for x in v` or `for (k, v) in m` loop reassigned or changed the collection. The loop now holds its own reference and visits the elements the collection had when it started.

## [3.3.0] - 2026-12-26

### Wave 16–17 Production Parity Highlights (PRs #192–#200)
- **First-Class `extern "C"` C FFI Interop (PR #197)**: `extern "C"` blocks, `pub extern "C" fn`, nominal `opaque type`, `#[repr(C)]`, `#[link(...)]`, variadics, typed pointers (`Ptr[T]`, `MutPtr[T]`, `c_str`), `uses [FFI("<lib>")]` capability enforcement, `isurus bindgen` v2, and pure-Isurus packages (`isurus_ffi`, `isurus_zlib`, `isurus_sqlite3`, `isurus_libsodium`) benchmarking `0.92x–0.97x` native C99.
- **Async I/O C10K+ Reactor, Live HTTP/2 & TLS 1.3 (PR #194, #195, #196)**: Non-blocking `epoll`/`kqueue`/`WSAPoll` reactor (`56 B`/conn, O(1) hashed timer wheel, `219,555.8 req/s` under 10K idle sockets), Live HTTP/2 server, Live OpenSSL 3 TLS 1.3 termination (`81,603.3 req/s`, ALPN/SNI/mTLS/hot cert reload), Realtime WS/SSE hub, zero-drop graceful shutdown, and zero-leak live soak + fault-injection verification (`tests/soak_fault_injection_test.py`).
- **Developer Experience, DAP & Pure-Rust WASM/WASI (PR #193)**: `isurus fmt`, `isurus doc` (offline HTML/MD/JSON), `isurus bench` (Welch's t-test & baseline regression), Pure-Rust DAP 1.65 debugger (`isurus dap` + VS Code F5 + GDB/LLDB Pretty Printers v2), Pure-Rust WebAssembly 1.0 backend (`--target wasm32-wasi|wasm32-browser`), and offline in-browser WASM Playground.
- **Ecosystem, Multi-Package Workspaces & Cross-Compilation (PR #192, #198)**: `isurus targets` (9 aliases) + Managed Zig `0.13.0` auto-bootstrapper, `isurus build --workspace` (completing `check`/`test`/`build --workspace`), 6 ML-DSA-65 signed core packages (`isurus_sql_migrate`, `isurus_sql_query`, `isurus_oauth2_oidc`, `isurus_otel_otlp`, `isurus_protobuf`, `isurus_grpc`), and 5-workload cross-language parity (`str_len` `0.69x` Rust / `0.12x` C99, `str_concat` `0.95x` Rust, `collatz` `1.02x` C99).
- **Crypto Audit Hardening (PR #198)**: Upgraded default password KDF `ISURUS_ARGON2_DEFAULT_ALG` to RFC 9106 / OWASP `ISURUS_ARGON2_ID` (54/54 KAT assertions under strict C99 & ASan+UBSan) and added `docs/CRYPTO_AUDIT_PACKAGE.md`.
- **Cross-OS CI Maintenance (PR #199, #200)**: Migrated retired `macos-14` runners to `macos-15` and fixed `dsymutil` object retention for macOS ARM64 DWARF verification.

### Added
- Channel timeout and cancellation-aware operations (`chan_send_timeout`, `chan_recv_timeout`, `chan_send_cancel`, `chan_recv_cancel`) with type-checked `i64` timeout/cancel handles across Linux, macOS, and Windows (`tests/async_channels.rs`).
- Loop invariants now support multiple clauses per loop (`invariant A invariant B` or comma-separated), and `isurus prove` emits inductive SMT-LIB2 obligations (`base_case`, `inductive_step`, `exit_condition`) for `for` range loops (`a..b` / `a..=b`) in addition to `while` loops (`tests/prove_for_range.rs`).
- Web backend packages: `packages/sse` (RFC-compatible SSE formatter/parser with limits and header-injection rejection, 10/10 tests), `packages/multipart` (zero-capability multipart/form-data parser with boundary validation, limits, and traversal rejection, 7/7 tests), and `packages/session_manage` (HMAC-signed session tokens, expiry/skew checks, rotation, CSPRNG session IDs, and hardened `__Host-` cookie helpers, 7/7 tests).
- Seeded `prop_*` property tests in `isurus test` (`--seeds N`, default 64) and deterministic `isr1_` replay tokens (`--seed` accepts decimal, `0x` hex, or a replay token) shared with `isurus fuzz`; failures shrink to a minimal counterexample, `isurus fuzz --ai` reports its replay seed, and the `isurus test`/`isurus_fuzz` MCP tools accept `seed` (and `isurus_test` accepts `seeds`).
- `isurus attest <file.isr>` emits a deterministic `isurus.attest/v1` document recording the source SHA-256, compiler version, capabilities, `ffi_scopes`, and counts of functions, contracts, properties, invariants, secret boundaries and `declassify` sites; `--key <file>` (or `ISURUS_SIGNING_KEY`) appends an ML-DSA-65 signature, `--out <file>` writes the document, and `--ai` prints JSON. `isurus attest --verify <file.attest> [<file.isr>] [--allow-unsigned]` verifies the schema, signature, and optional source digest, and MCP exposes `isurus_attest`.
- `for .. in` loops (`01b759b`, `tests/for_in_ergonomics.rs`): exclusive (`a..b`) and inclusive (`a..=b`) `i64` ranges (with overflow-safe `i64::MAX..=i64::MAX`), `for (k, v) in map` / `for k in map` iteration, and `for b in bytes[N]` byte iteration, all supporting `break` and `continue`.
- `f"..."` string interpolation (`0378d4a`, `tests/fstring_interpolation.rs`): supports `{expr}` interpolation for `str`, `i64`, `u8`, `u32`, `u64`, `f32`, `f64`, and `bool`, literal `{{`/`}}` brace escapes, and nested quotes/`f"..."` strings; rejects `secret[T]` with `E216_SECRET_LEAK`, unsupported types (including `untrusted[T]`) with `E202_TYPE_MISMATCH`, and non-literal `f"..."` in `#[no_heap]` with `E262_NO_HEAP_VIOLATION`.
- Expanded `#[derive(Json)]` (`5965cd1`, `tests/derive_json.rs`): supports `enum` declarations (unit variants as JSON strings and single-payload variants as single-key objects), unsigned integers (`u8`, `u32`, `u64`) with strict range/token checks, `f32`, `opt[T]`, `vec[T]`, and `map[str, V]` fields.
- `examples/v33_ergonomics_serde.isr`: showcase combining `for .. in`, `f"..."` interpolation, and expanded `#[derive(Json)]`.
- Packages `jsonrpc`, `yaml`, `md` and `diff`. None needs a capability.
- `examples/agent_tools`: a tool server that does no damage when an agent obeys a poisoned document.

### Fixed
- `isurus fmt` removed parentheses that change the meaning of an expression, such as `a && (b || c)` and `x - (y - z)`. Contract messages and `isurus doc` had the same problem.
- `isurus fmt` silently deleted comments, closure bodies, traits and impls. It now leaves such a file unchanged and exits with 1. The MCP tool `isurus_fmt` returns an error, and the language server returns no edits.
- `isurus test` printed `failed=0` when a test stopped the whole process. It now reports that test as failed and counts the tests that did not run.

Post-`v3.2.0` changes on `main` (`c738dd4..f13342a`, PRs #146–#166):

### Waves G–S (PRs #154–#166)
- **Wave S (PR #166, `f13342a`)**: fixed generic struct `#[derive(Json)]` ordering bug (`tests/derive_json.rs` 10/10, 0 ignored), added `isurus_jwt_verify_hs256` (`tests/test_jwt_hs256.c` 26/26 ASan+UBSan), verified Ed25519 JWT on vendored `monocypher` (`tests/test_jwt_ed25519.c` 17/17 ASan+UBSan), added `ISURUS_HTTP_MAX_HEADERS` + `isurus_http_has_cl_te_conflict` (`tests/test_http_cl_te.c`), added thread-safe `isurus_cancel_token` (`tests/test_cancel_token.c`), added `tests/test_reactor_mod.c` (31/31), wired Wave R C99 tests into CI, recorded `docs/audits/phase_d13_wave_r_bench.md`, and updated `SPEC.md` and `ROADMAP.md`.
- **Wave R (PR #165, `e59fa2f`)**: added `MSG_NOSIGNAL` in reactor send helpers, RFC 2104 `isurus_hmac_sha256` (5/5 RFC 4231), strict unpadded RFC 4648 `isurus_base64url_{encode,decode}`, `isurus_reactor_mod`, `isurus_mono_ms`/`isurus_deadline_expired`, `tests/derive_json.rs` (9/9 + 1 ignored generic bug), `tests/test_derive_json_fuzz.c` (173/173, 1,000 PRNG inputs), `ISURUS_DEFINE_OPT_RC`/`ISURUS_DEFINE_RES_RC` emit, `v32_rest_api.c` dead-section cut (-1,200 lines / -17.4% bytes), and single-pass `isurus update --fail-on-escalation`.
- **Wave Q (PR #164, `87aa647`)**: shipped `#[derive(Json)]` MVP E2E (`src/checker.rs` + `src/codegen_c.rs`, 0 warnings), fixed `isurus update --fail-on-escalation` lockfile safety (`tests/pkg_ux_cli.rs` 7/7), added opt-in `ISURUS_DEFINE_OPT_RC`/`ISURUS_DEFINE_RES_RC` macros, added fast CI lint guards (~0.026s), added `packaging/homebrew/` starter, and saved JWT/HTTP2/concurrency/`v32`-bloat audit plans.
- **Wave P (PR #163, `cdd0c84`)**: added `ItemAttrs` + `StructDecl::derives` in `src/ast.rs`/`src/parser.rs`, added `tests/pkg_ux_cli.rs` (7/7), fixed `src/prove.rs` unbound-var fallback, added Windows zip support to `install.sh` and `setup-isurus`, recorded `docs/audits/phase_d13_wave_o_bench.md` (`str_heavy` -41.3%), upgraded `editors/vscode/` grammar/config, and synced `AGENTS.md`, `STABILITY.md`, `CHANGELOG.md`, and `ROADMAP.md`.
- **Wave O (PR #162, `628b1b5`)**: wired `add`/`update`/`remove` CLI (0 warnings), lockfile tests (8/8), OS-aware FFI `verify.sh`, CI reactor step, `prove` `eval_block_return` if-merge, `README.md` `v3.2.0` sync, tree-sitter / `setup-isurus` starters, and rt-cache & JSON-derive specs.
- **Wave N (PR #161, `ef4b624`)**: HTTP fuzz 101/101 + CI, relock `kv_wal` (40/40 SBOM), manifest/lockfile pkg-UX foundation, dev `-O1`, `prove` if-merge, `STABILITY.md`, `install.sh`, and cross-OS CI audit.
- **Wave M (PR #160, `2f4ea86`)**: fixed 9 HTTP/JSON bugs + `%25` double-encoding, gated stdlib wrappers (-56% C size), wired `password_policy`, `prove` axioms, SBOM tree-hash, `SPEC.md` cleanup, and CI updates.
- **Wave L (PR #159, `1380440`)**: `policy_new` rename, `sbom_manifest` kit wiring, CI Wave K, `SPEC.md` error codes, strbuf fuzz, `gen_sbom`, and Phase C/D audits.
- **Wave K (PR #158, `9c3b5a6`)**: renamed `ValidationResult`, CI Wave J, 7 AppSec 0-cap packages, and `appsec_pipeline_kit`.
- **Wave J (PR #157, `a59a1ea`)**: `E263` loader tests, CI Wave I, 7 AppSec 0-cap packages, and `defense_in_depth_kit`.
- **Wave I (PR #156, `ae37681`)**: added `E263_SYMBOL_CONFLICT` diagnostic in `src/loader.rs` (preserving diamond deduplication), updated `.github/workflows/ci.yml` for Wave H packages and `examples/http_conditional_kit`, added 7 pure 0-cap packages (`oauth_scope`, `audit_event`, `ip_cidr`, `url_ssrf_guard`, `json_patch_guard`, `graphql_guard`, `sbom_manifest`), and `examples/zero_trust_edge_kit`.
- **Wave H (PR #155, `e52ba01`)**: fixed `ISURUS_NOOP_RC` use-after-free for `vec[Struct]` and `map[K,V]` with `str`/RC fields in `src/codegen_c.rs`, updated CI for Wave G and `examples/api_web_edge_kit`, renamed colliding `ParseResult` structs (`EtagParseResult`, `CacheControlParseResult`, `RangeParseResult`), added 7 pure 0-cap packages (`http_date`, `csrf_policy`, `circuit_breaker`, `structured_log`, `http_forwarded`, `mime_sniff`, `tenant_isolation`), and `examples/http_conditional_kit`.
- **Wave G (PR #154, `78806b1`)**: fixed all 7 semantic edge cases in `isurus_raw_json_get` (`test_json_get_fuzz` 2055/2055 pass, 0 findings), fixed C99 codegen ordering for structs containing `vec[T]` fields (renamed `CodegenC` -> `CGen`), updated CI for Wave F, `security_gateway_kit`, and `test_json_get_fuzz` (ASan+UBSan), added 6 pure 0-cap packages (`http_etag`, `content_negotiation`, `http_cache_control`, `jwt_policy`, `http_range`, `health_probe`), and `examples/api_web_edge_kit`.

### Phases A–F & Post-Tag Ecosystem/CI (PRs #146–#153)
- **Phase F (PR #153, `97a172d`)**: wired fused JSON helpers (`json_raw_field_{raw,str,i64,bool}`, `json_raw_object_{1,2,3}`) and `strbuf` JSON helpers (`strbuf_{reset,reserve,push_i64,push_json_str,finish_own}`) into checker, `codegen_c`, `no_heap`, and `json_codec`; wired pure `i64` two-branch `isurus_i64_select` into `Stmt::If` codegen; added `bench/http_baselines/isurus_server_reactor_v2.isr` (8,785 req/s keep-alive, 140 KiB RSS) and `REACTOR_V2_REPORT.md`; added `tests/test_json_get_fuzz.c` (ASan+UBSan, 2,048/2,048 pass); added 4 pure 0-cap packages (`url_query`, `cookie_policy`, `pagination`, `retry_budget`) and `examples/security_gateway_kit`.
- **Phase E (PR #152, `1345cfb`)**: JSON `strbuf` 1.00x C99 parity, nested `json_get` fix, keep-alive 9,178 rps, reactor status API, `i64_select`, and 4 security packages.
- **Phase D (PR #151, `ee96a77`)**: JSON 3.81x/7.3x-RSS fast path, `arena_reset` TLS fix, reactor 6,051 rps, HTTP keep-alive, and 4 Phase B packages.
- **Phase A (PR #150, `fba37a8`)**: `str_len` 2.79x, codegen toposort, 9 pure DB/Redis packages, hardened SQLite/PG shims, and HTTP bench.
- **Roadmap (PR #149, `9668a3f`)**: added 20-item post-`v3.2.0` main-product readiness roadmap (`ROADMAP.md`).
- **Cap-diff & CI (PR #148, `6036b92`)**: added `--old-record`/`--new-record` support to `isurus cap-diff` and live Postgres/SQLite CI job.
- **HTTP client & CI (PR #147, `a667fd0`)**: added pure `http_client` package, loop invariant proof fixture, and full backend CI.
- **Ecosystem (PR #146, `0168c0c`)**: added `env_config`, `openapi`, `api_service_kit` (Docker/Caddy), and WinGet `3.2.0` manifests (`packaging/winget/3.2.0/`).

## [v3.2.0] - 2026-12-23

Tag `v3.2.0` @ `c738dd4` (shallow clone; commits prior to `f7663be` are not present in this repository's git history).

### Changed
- **Release bump (PR #145, `c738dd4`)**: bumped Isurus crate (`Cargo.toml`, `Cargo.lock`) and VS Code extension (`editors/vscode/package.json`, `editors/vscode/package-lock.json`) to `3.2.0`; added `invariant` syntax highlighting in `editors/vscode/syntaxes/isurus.tmLanguage.json`.
- **Included base commit (PR #144, `f7663be`, grafted)**: fast `str_len` + pre-seeded `range_opt`, `obs_log` & `db_migrate` packages, and `cap-diff` CLI.

## [v3.1.2]
- _Release date and commit history not available in this shallow clone (no `v3.1.2` tag; commits prior to `f7663be` are omitted)._ WinGet manifests exist under `packaging/winget/3.1.2/`.

## [v3.1.1]
- _Release date and commit history not available in this shallow clone (no `v3.1.1` tag; commits prior to `f7663be` are omitted)._ Referenced by `bench/results_v311.json`.

## [v3.1.0]
- _Release date and commit history not available in this shallow clone (no `v3.1.0` tag; commits prior to `f7663be` are omitted)._

## [v3.0.0]
- _Release date and commit history not available in this shallow clone (no `v3.0.0` tag; commits prior to `f7663be` are omitted)._ WinGet manifests exist under `packaging/winget/3.0.0/`; `ROADMAP.md` records baseline `v3.0.0` @ `fb228c4`.

## [v2.8.0] - 2026-12-23

Release notes: [`docs/RELEASE_NOTES_v2.8.0.md`](docs/RELEASE_NOTES_v2.8.0.md)

### Added (Wave 2 — PR #111, `68204bb`)
- **Signed package revocation (`isurus yank`)**: ML-DSA-65 signed, immutable sibling `<version>.yank` records bound to `record_sha256` and the original schema-2+ publisher key (`src/publish.rs`, `src/registry.rs`, `src/lockfile.rs`, `src/resolver.rs`).
- **Yanked lockfile warnings (`W252_PKG_YANKED`)**: `isurus audit` detects yanked dependencies in `isurus.lock` and emits SARIF `"level":"warning"` diagnostics (`src/audit.rs`).
- **Cache garbage collection (`isurus cache gc`)**: `--max-mb`, `--max-age-days`, `--dry-run`, `--manifest` with atomic `.gc.lock`, `.use-<pid>` lease markers, `.atime/` tracking, `*.isr_hash` sidecar protection, deterministic `(last_used_secs, fingerprint)` eviction, and stale marker reaping (`src/cache.rs`).
- **Backend routing (`isurus run --backend <auto|cranelift|c99>`)**: routes runs through `isurus-cranelift` when available with C99 fallback/enforcement and checks for C99-only flags (`--hardened`, `--target`, `--record`).
- **Target matrix builds (`isurus build --targets <a,b,c>`)**: builds multiple target triples and writes `SHA256SUMS` atomically (`src/main.rs`).
- **Stdlib encoders & route params**: `csv_encode_field`, `csv_encode_row`, `toml_encode_kv`, and `http_route_param` (`src/checker.rs`, `src/codegen_c.rs`, `runtime/isurus_rt.h`).

### Security & Hardening (Wave 2 — PR #111, `68204bb`)
- Added `isurus_path_has_parent_segment`, `isurus_http_path_has_traversal` (including percent-encoded traversal checks), strict UTF-8 decoding for route parameters, `ISURUS_HWKEY_STRICT_HW`, and overflow-checked `isurus_str_format_i64` in `runtime/isurus_rt.h`.

### Added & Fixed (PR #109, `493105b`)
- **Hardened C99 builds (`--hardened`)**: target/compiler-aware PIE, Full RELRO, NX stack, stack canary, `_FORTIFY_SOURCE=3` (`=2` fallback), CET/BTI, `-fzero-call-used-regs=used-gpr`, and opt-in Clang CFI (`ISURUS_ENABLE_CFI=1`), preserving `check_native_min_cc` (`E255_NATIVE_CC_UNSUPPORTED`).
- **Hybrid PQC signatures**: `Ed25519 + ML-DSA-65` (`runtime/isurus_hybrid_sig.h`, `runtime/isurus_hybrid_sig_core.h`, `tests/hybrid_sig.rs`).
- **Unix `hwkey` probes**: `macos_keychain`, `tpm2_tss2`, and `secret_tool` probes with thread-local error buffers and fail-closed `E245_HWKEY_BACKEND_UNAVAILABLE`.
- **Deception runtime**: SHA-256 PoW (`isurus_deception_pow_*`) and bounded tarpit helper; GCC 15 `-Werror=unterminated-string-initialization` fix for `isurus-pow-v1` tag.
- **FFI, TCC & YDIR v1**: scoped `FFI("<id>")` capability, `src/native_spec.rs` (`E254_INVALID_NATIVE_SPEC`), `CompilerKind::Tcc` (`src/cc.rs`), `src/codegen_ydir.rs`, and standalone `tools/isurus-cranelift/` with direct YDIR v1 evaluator (`--run`).
- **Language & compiler**: `\xNN` ASCII hex escapes (`E101_LEX_ERROR`), `continue`/`break` (`E252`/`E253`), arbitrary-depth RC-safe `Stmt::FieldAssign`, integer literal `match` patterns, `--debug` `#line` directives, and SIMD/string-replace optimizations.
- **Perceus RC & memory safety**: struct RC helpers (`isurus_struct_<Name>_inc/_dec`), Group-2 `isurus_rt.h` leak fixes, `isurus_str_own` wrappers at Isurus-facing boundaries, immortal static string RC elision, struct field collection handle write-back, and releasing owned temp `str` args in `print()`.
- **CLI/UX**: reject unknown flags in `emit-c` and top-level, clearer struct comma diagnostic, `vec.at` hint, and octal-escaping control bytes in `c_escape`.

## [v2.7.0]
- See [`docs/changelog.md#v270`](docs/changelog.md#v270) for v2.7.0 and earlier release history.
