# Isurus v0.6 — One-Page Language Specification (AI-Native 90/10)

## 1. Design Invariants
- **90/10 Split:** AI writes 90% of the code (`isurus check --ai`, `isurus fmt`, `isurus fuzz`, `isurus mcp`); humans audit 10% (`isurus audit`, `isurus audit --diff`, `--allow`/`--deny` policies).
- **DAG Modules:** Multi-file `import <mod>` resolves `<mod>.isr` in strict topological DAG order; circular imports fail at compile time (`E211_CIRCULAR_IMPORT`). Only `pub` declarations are exported.
- **Perceus Reference Counting:** Value semantics by default; `vec[T]` and `map[K, V]` use deterministic RC with unique in-place reuse (`rc == 1`) and copy-on-write on shared aliases (`rc > 1`).
- **Structured Concurrency:** `spawn fn(args...)` is only valid inside `scope { ... }` (`E209_SPAWN_OUTSIDE_SCOPE`), with automatic lexical thread join.

## 2. Types & Stdlib
- Primitives: `i64`, `bool`, `str`, `unit`
- User types: `struct`, tagged `enum`; Generics: `opt[T]`, `res[T, E]`, `vec[T]`, `map[K, V]` (`K` in `i64 | bool | str`)
- Capability-gated stdlib (`uses [...]`, enforced transitively `E204` + policy `E210`):
  - `IO`: `print`, `print_i64`, `print_bool`
  - `FS.Read`: `fs_read(path: str) -> res[str, str]`
  - `FS.Write`: `fs_write(path: str, content: str) -> res[i64, str]`
  - `Env`: `env_get(key: str) -> opt[str]`
  - `Clock`: `clock_now_ms() -> i64`

## 3. CLI & MCP Commands
```text
isurus mcp                                              # JSON-RPC 2.0 stdio MCP server (16 tools)
isurus fmt [--check | --stdout] <file.isr>   # keeps comments; refuses only if the output would change the program or drop a comment
isurus check [--ai] [--allow <caps>] [--deny <caps>] <file.isr>
isurus audit <file.isr>
isurus audit --diff [--ai] <old.isr> <new.isr>
isurus attest <file.isr> [--key <file>] [--out <file>] [--ai]
isurus attest --verify <file.attest> [<file.isr>] [--allow-unsigned] [--ai]
isurus fuzz [--ai] [--iters N] [--seed <u64|0xhex|isr1_token>] <file.isr>
isurus test [--ai] [--seeds N] [--seed <u64|0xhex|isr1_token>] <file.isr>
isurus emit-c <file.isr>
isurus build [--allow <caps>] [--deny <caps>] <file.isr> [-o <out>]
isurus run [--allow <caps>] [--deny <caps>] <file.isr>
```

- **Seeded property tests & replay tokens**: `isurus test` runs `test_*` unit tests and also exercises every pure `prop_*` (or `test_prop_*`) function with fuzzable scalar parameters and a `pre`/`post` contract using `--seeds N` deterministic inputs (default 64). Failures are shrunk to a smaller input and the report prints an `isr1_<16 hex>` replay token; pass the token to `isurus test --seed <token>` or `isurus fuzz --seed <token>` to reproduce the exact run. `isurus fuzz` reports its seed as an `isr1_` token in human and `--ai` JSON output, and accepts decimal, `0x` hex, or `isr1_` values for `--seed`. Default seeds are stable across Linux, macOS, and Windows.
- **Attestations (`isurus.attest/v1`)**: `isurus attest <file.isr>` checks the module and emits a deterministic key/value document containing `module`, `source_sha256` (exact file bytes), `compiler`, function/contract/property/invariant/secret-boundary counts, `capabilities`, and `ffi_scopes`. `--key <file>` or `ISURUS_SIGNING_KEY` appends an `[signature]` section with an ML-DSA-65 signature over the exact body bytes; `--out <file>` writes the document and `--ai` prints the equivalent JSON. `isurus attest --verify <file.attest> [<file.isr>]` validates the schema and signature, rejects unsigned documents unless `--allow-unsigned` is passed, and checks the source digest when a source file is given (exit `1` on failure; `--ai` prints `{"ok":...}`). The MCP tool `isurus_attest` returns the unsigned JSON attestation for a module.

## v0.7 Additions
- **Network & Process Stdlib**:
  - `http_get(url: str) -> res[str, str]` and `http_post(url: str, body: str) -> res[str, str]` (require `uses [Net.Http]`; pure POSIX TCP HTTP/1.0 client in `runtime/isurus_rt.h`)
  - `proc_run(cmd: str) -> res[str, str]` and `proc_status(cmd: str) -> res[i64, str]` (require `uses [Proc]`)
- **Project Manifest (`isurus.toml`)**:
  - Zero-dependency TOML manifest (`[package]`, `[policy]`, `[fuzz]`) auto-discovered when no `<file.isr>` is passed or via `--manifest <path>`, plus `isurus init [dir]` (`E213_INVALID_MANIFEST`)
- **AI Self-Repair Benchmark**:
  - Reproducible live harness in `bench/self_repair_bench.py` comparing `isurus mcp` JSON-RPC self-repair loops against `rustc --error-format=json`


## v0.8 – v1.0.0 Frozen Specification
- **v0.8**: Pure `str_*` (`str_len`, `str_concat`, `str_contains`, `str_trim`, `str_eq`, `i64_to_str`) & `json_get` stdlib; built-in `isurus test [--ai]` + `assert`/`assert_eq`/`assert_str_eq` + 8th MCP tool `isurus_test`; `Net.Listen` (`http_serve_once`).
- **v0.9**: Scoped runtime capability guards (`allow_hosts`, `allow_paths` in `isurus.toml`); deterministic `isurus.lock` lockfiles (`isurus lock`) enforcing `[dep_caps]` budgets (`E214_DEPENDENCY_CAP_EXCEEDED`); zero-dependency `isurus lsp` Language Server (`publishDiagnostics`, `hover`).
- **v1.0.0 Stability Guarantee**: Grammar, capability identifiers, `--ai` JSON diagnostic schema (`E204`–`E214`), `isurus.toml` / `isurus.lock` schemas, and the 8-tool `isurus mcp` JSON-RPC 2.0 interface are frozen for the `1.x` series.


## v1.1.0 Additions (Backward-Compatible `1.x`)
- **CLI Args, FS & String Stdlib**:
  - `args_len() -> i64` and `args_get(idx: i64) -> opt[str]` (requires `uses [CLI]`; `isurus run <file.isr> -- <args...>` forwards CLI arguments)
  - `fs_exists(path: str) -> bool` (`FS.Read`) and `fs_remove(path: str) -> res[i64, str]` (`FS.Write`), both enforced by `allow_paths`
  - Pure `str_starts_with(s: str, prefix: str) -> bool` and `str_slice(s: str, start: i64, end: i64) -> str`
- **4-Pillar Scoped Runtime Capability Sandbox**:
  - `isurus.toml` `[policy]` now enforces `allow_cmds` (`Proc` command prefix allowlist with shell-metacharacter rejection) and `allow_env` (`Env` exact key allowlist) alongside `allow_hosts` and `allow_paths`
- **Security & Editor Tooling**:
  - `isurus audit --sarif <file.isr>`: SARIF 2.1.0 JSON export for GitHub Code Scanning
  - `isurus lsp`: adds `textDocument/definition` (jump to `fn`/`struct`/`enum`) and `textDocument/formatting`
  - `isurus build --release`: compiles C99 output with `-O3 -DNDEBUG` and leaves out the `.isr` call stack; `--stack-trace` keeps it


## v1.2.0 Additions (Backward-Compatible `1.x`)
- **Floating-Point (`f64`) & Math Stdlib**:
  - `f64` primitive type (`double` in C99), float literals (`3.14`), unary `-`, binary `+`/`-`/`*`/`/` and comparisons (`<`/`<=`/`>`/`>=`/`==`/`!=`)
  - `print_f64(x: f64)` (`IO`), pure `i64_to_f64`, `f64_to_i64`, `f64_to_str`, `f64_abs`
- **User-Defined Generic Functions (`fn id[T](x: T) -> T`)**:
  - Zero-cost compile-time monomorphization (`src/mono.rs`) inferring type arguments at call sites and emitting specialized C99 functions with full type & capability checking
- **Compile-Time Data-Race Safety (`E215_NON_SEND_SPAWN_ARG`)**:
  - Numbers, `bool`, `str`, `bytes`, `vec`, `map`, `chan`, tensors, and `opt`, `res`, structs, enums and closures holding only these may cross threads: as `spawn` arguments in both forms, through channels, as task results and as closure captures. Values keep value semantics, so neither side sees the other's later writes. Nothing is copied at the boundary; reference counts are atomic once a second thread exists, and a write copies a buffer that is still shared
  - Rejected: iterators, `dyn` values, raw pointers, a `linear` value inside a `vec` or `map`, and a `Task` whose result holds a `vec` or `map`
  - `secret`, `untrusted` and `canary` follow the type they wrap
  - A closure's `fn` type does not say what it captured. A `fn` argument is rejected when any closure in the module with the same parameter and return types captures a rejected value
  - `spawn f()`, where `f` is a local closure, is not supported. Pass the closure to a function: `spawn run(f)`
- **Production Networking (`https://` TLS & Multi-Request Server)**:
  - `http_get` / `http_post` support `https://` TLS via zero-shell `fork`/`execvp` (`curl`), strictly gated by `allow_hosts`
  - `http_serve_n(port: i64, max_reqs: i64, body: str) -> res[i64, str]` (`Net.Listen`) serves `max_reqs` sequential HTTP/1.1 requests with `SO_REUSEADDR`
  - `tcp_listen_addr(host: str, port: i64) -> i64` (`Net.Listen`) binds an IPv4 literal (`"0.0.0.0"` for all interfaces, or a specific address) for multi-machine listeners; `tcp_listen(port)` keeps the loopback-only default

## v1.3.0 and v1.3.1 toolchain changes

The language syntax is unchanged. Native execution uses Windows threads and Winsock on Windows, and pthreads and POSIX sockets on macOS and Linux.

- `isurus --version` and `isurus -V` print the installed compiler version.
- `isurus emit-c` includes the runtime source. Compiling the generated C no longer requires a separate `isurus_rt.h`.
- `isurus build`, `isurus run`, `isurus test` and `isurus fuzz` use a host C compiler. Set `CC` to an executable path or name such as `zig`. Isurus adds the `cc` subcommand for Zig.
- `isurus check`, `isurus audit` and `isurus lsp` work without a C compiler. The browser playground checks a single file without executing it.

## v1.4.0 Additions (Backward-Compatible `1.x`)

Existing integer literals in the `i64` range still default to `i64` without an unsigned type context. The unsigned types and bitwise operators extend the language syntax.

- **Checked `i64` arithmetic (no C signed-overflow UB)**:
  - `+`, `-`, `*`, `/`, `%`, and unary `-` on `i64` lower to runtime helpers (`isurus_i64_add`, `isurus_i64_sub`, `isurus_i64_mul`, `isurus_i64_div`, `isurus_i64_mod`, `isurus_i64_neg`) instead of raw C operators.
  - Overflow, division/modulo by zero, and `INT64_MIN / -1` / `INT64_MIN % -1` / `-INT64_MIN` trap with exit code `106` and `ISURUS ARITHMETIC FAILURE` on stderr.
  - `f64` operators and comparisons are unchanged.
- **Explicit wrapping builtins (pure, no capability)**:
  - `wrapping_add(a: i64, b: i64) -> i64`, `wrapping_sub(a: i64, b: i64) -> i64`, `wrapping_mul(a: i64, b: i64) -> i64`, `wrapping_neg(a: i64) -> i64`
  - Two's-complement wrapping; never traps. Wrong arity/types report `E205_ARITY_MISMATCH` / `E202_TYPE_MISMATCH`.
- **Unsigned integers**: `u8` (alias `byte`), `u32`, and `u64`. Decimal literals adopt the expected unsigned type when supplied, and literals above `i64::MAX` default to `u64`. Out-of-range literals are rejected. Arithmetic (`+`, `-`, `*`, `/`, `%`) and comparisons require matching operand types; unsigned overflow, underflow, and division or remainder by zero trap with exit `106`.
  - `print_u8`, `print_u32`, and `print_u64` take the corresponding type and require `IO`.
  - Pure conversions `u8_to_i64` and `u32_to_i64` preserve the value. `u64_to_i64` and `i64_to_u64` reinterpret the 64-bit pattern.
- **Bitwise operations**: `&`, `|`, `^`, and unary `~` work on `i64`, `u8`, `u32`, and `u64`; the binary operands must match. `<<`, `>>`, `rotl(value, count)`, and `rotr(value, count)` accept an integer count and return the value's type. Left shifts discard high bits; unsigned right shifts fill with zero, while signed right shifts extend the sign bit. Rotations preserve all bits. A literal count outside `0..width-1` is rejected; an out-of-range runtime count traps with exit `102`.
  - From higher to lower precedence: unary, multiplicative, additive, shift, relational, equality, `&`, `^`, `|`, `&&`, `||`.
- **Fixed-size bytes**: `bytes[N]`, where `N` is a decimal integer literal from `1` to `1048576`, stores `N` bytes inline and copies by value. `bytes_zero()` needs an expected `bytes[N]` type and initializes every byte to zero. `.len()` returns `i64`; `.get(i)` and `[i]` return `u8`; `.set(i, value)` requires a mutable variable and a `u8` value. Indices are zero-based `i64` values, with bounds failures exiting `102`. `==` and `!=` compare contents of arrays of the same length.
- **Recursive types**: a `struct` or `enum` may refer to itself, directly or mutually, as long as it has a finite value: a struct needs every field, an enum at least one variant and `res` one side, while `opt`, `vec` and `map` can be empty. For example `struct Tree { v: i64, left: opt[Tree], right: opt[Tree] }`, `struct Node { val: i64, kids: vec[Node] }` or `enum Expr { Num(i64), Neg(Expr) }`. `struct A { a: A }` and `enum E { X(E) }` have no finite value and are rejected (`E228_CYCLIC_TYPE`), as are cycles through `chan`, `Task`, a function type or a map key.
  - Where a cycle does not pass through `vec` or `map`, the compiler stores the `opt`, `res` or enum payload on it in a reference-counted heap cell that is never written after it is built. This is not visible in the language: assigning `t.left = Some(x)` replaces the cell.
  - Such types are heap types, so `#[no_heap]` rejects them. They are `Send` when everything they hold is.
  - Values keep value semantics: storing a value inside itself stores a copy, so reference counts never form a cycle.
  - `push`, `pop`, `set` and `remove` on a recursive value require a `let mut` variable that owns it (`E203_IMMUTABLE_ASSIGN` otherwise).
  - Releasing a value uses a work list, not recursion, so depth is limited only by memory.
  - `==` and `debug` stop past 1000 nested values; `to_json` and `from_json` stop past 64 nested objects and arrays. `==`, `debug` and `to_json` exit with `108` and `ISURUS DEPTH FAILURE`; `from_json` returns `Err`.
  - Only the C99 backend supports them. `isurus prove` reports `UNSUPPORTED` for functions that take them.
- **Runtime exit codes**: `101` contract, `102` bounds, `103` OOM, `104` concurrency, `105` assertion, `106` arithmetic, `108` value too deep.
- **Task handles**: `let t = spawn f(x)` gives a `Task[T]`. The first `await` of a task gets its result. A later or concurrent `await` of the same task, through any copy of the handle, prints `ISURUS CONCURRENCY FAILURE: task was already awaited` and exits `104`. This is checked at run time, so one `await` in each branch of an `if` is valid. `async_timeout_task` and `async_race_2` use up the tasks passed to them, also when the timeout expires. A task that cannot be queued runs on the thread that spawned it. A task that is never awaited keeps its result until the program ends.

## v1.5 Secrets and Memory Hygiene

- `secret[T]`: wraps any value `T` with compile-time taint tracking (`secret(x)` to wrap, `declassify(x)` to explicitly unwrap).
- `ct_eq(a, b) -> bool`: constant-time comparison for `secret[T]`, `bytes[N]`, `str`, and primitives.
- Zeroize on drop: `isurus_zeroize` wipes `secret[T]` and `bytes[N]` locals on scope exit and early returns (`SecureZeroMemory` on Windows, volatile byte wipe + compiler barrier on Unix).
- Diagnostics:
  - `E216_SECRET_LEAK`: secret value passed to an I/O, formatting, network, filesystem, or process sink.
  - `E217_SECRET_IN_CONTROL_FLOW`: secret value used in `if`/`while` condition, `match` scrutinee, ordering comparison, or collection index.
  - `E220_MISSING_DECLASSIFY`: secret value mixed with non-secret `T` or returned where `T` is expected without explicit `declassify(...)`.

## v1.6 Crypto Capabilities

- Added capabilities `Crypto.Rng` and `Crypto.KeyStore` to `VALID_CAPS`.
- `csprng_u64() -> u64` and `csprng_bytes() -> bytes[N]` (requires `bytes[N]` type context) backed by OS CSPRNG (`BCryptGenRandom` on Windows, `arc4random_buf` on macOS/BSD, `getrandom` with `/dev/urandom` fallback on Linux). Strictly gated by `uses [Crypto.Rng]`.
- **High-Level C99 Crypto & Honey Encryption** (not independently audited):
  - `crypto_blake2b(data: str) -> bytes[32]` (RFC 7693 BLAKE2b-256) and `crypto_blake2b_keyed(key: secret[bytes[32]], data: str) -> bytes[32]`
  - `crypto_bytes_to_hex(b: bytes[32]) -> str`
  - `crypto_argon2id(password: secret[str], salt: bytes[16], memory_kib: u32, passes: u32) -> secret[bytes[32]]` (RFC 9106 Argon2id, one lane, through vendored Monocypher): use this for passwords. `memory_kib` is 8 to 4194303 and `passes` at least 1; any other value stops the program with exit code `101`. 19456 KiB and 2 passes are a common minimum for sign-in
  - `crypto_kdf(password: secret[str], salt: bytes[16], rounds: u32) -> secret[bytes[32]]` (iterated BLAKE2b, not memory-hard: not for passwords)
  - `crypto_aead_encrypt(key: secret[bytes[32]], nonce: bytes[24], plaintext: str) -> str` and `crypto_aead_decrypt(key: secret[bytes[32]], nonce: bytes[24], ciphertext_hex: str) -> res[str, str]` (RFC 8439 + HChaCha20 XChaCha20-Poly1305 with constant-time tag verification)
  - `honey_encrypt(key: secret[bytes[32]], nonce: bytes[24], plaintext: str) -> str` and `honey_decrypt(key: secret[bytes[32]], nonce: bytes[24], ciphertext_hex: str, decoy_prefix: str) -> str` (returns plausible deterministic decoy on wrong key instead of a decryption oracle)

- **FIPS 203 ML-KEM-768**:
  - `crypto_mlkem768_keygen() -> MlKem768KeyPair` requires `Crypto.Rng`. The result has `public_key: bytes[1184]` and `private_key: secret[bytes[2400]]`.
  - `crypto_mlkem768_encapsulate(public_key: bytes[1184]) -> res[MlKem768Encapsulation, str]` requires `Crypto.Rng`. The success value has `ciphertext: bytes[1088]` and `shared_secret: secret[bytes[32]]`. An invalid encapsulation key returns `Err`.
  - `crypto_mlkem768_decapsulate(private_key: secret[bytes[2400]], ciphertext: bytes[1088]) -> res[secret[bytes[32]], str]` is deterministic and requires no capability. An invalid decapsulation key returns `Err`. For a valid key, an invalid ciphertext produces an implicit-rejection secret in `Ok`; the API does not expose ciphertext validity.
  - Keys and ciphertexts use the FIPS 203 binary encodings. Key generation and encapsulation draw fresh OS entropy without writing it to record/replay traces. Secret fields remain tainted; generated C wipes backend work buffers and tracked secret locals at scope exit. ML-KEM alone does not authenticate the peer.

- **X-Wing hybrid KEM (X25519 + ML-KEM-768)** implements section 5 of the pinned
  [`draft-connolly-cfrg-xwing-kem-11`](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html),
  including its SHA3-256 combiner and binary encodings. This profile is an
  Internet-Draft revision.
  - `crypto_xwing_keygen() -> XWingKeyPair` requires `Crypto.Rng`. The result has `public_key: bytes[1216]` and `private_key: secret[bytes[32]]`.
  - `crypto_xwing_encapsulate(public_key: bytes[1216]) -> res[XWingEncapsulation, str]` requires `Crypto.Rng`. The success value has `ciphertext: bytes[1120]` and `shared_secret: secret[bytes[32]]`; an invalid ML-KEM component key returns `Err`.
  - `crypto_xwing_decapsulate(private_key: secret[bytes[32]], ciphertext: bytes[1120]) -> secret[bytes[32]]` requires no capability. The ML-KEM component uses implicit rejection, and the call does not expose a ciphertext-validity flag.
  - The private key is the draft's 32-byte seed; it is not an ML-KEM key or an X25519 scalar. X-Wing establishes a shared secret; it does not authenticate the peer.

## v1.7 Untrusted Taint, Raw-Env Guard, and Hardened Builds

- `untrusted[T]`: wraps external/AI/MCP values (`untrusted(x)` to wrap, `trust(x)` to unwrap after validation).
- `E222_RAW_ENV_SECRET`: rejects raw `env_get(...)` flowing directly into `secret(...)`.
- `E223_UNTRUSTED_SINK`: rejects `untrusted[T]` flowing into privileged sinks (`proc_run`, `proc_status`, `fs_read`, `fs_write`, `fs_remove`, `http_get`, `http_post`) without `trust(...)`.
- `isurus build --hardened`: compiles with `-DUR_HARDENED=1` (zero-oracle contract failure output) plus `-fstack-protector-strong` (Unix) or `/GS` (MSVC).
- **Static Scoped Capabilities (`E221_CAPABILITY_SCOPE_EXCEEDED`)**: capabilities in `uses [...]` accept an optional string-literal scope pattern such as `Net.Https("api.service.internal")`, `Net.Https("*.service.internal")`, or `FS.Read("./public/*")`. Unscoped capabilities satisfy scoped requirements; scoped callers cannot call out-of-scope targets or wider callees (`E221_CAPABILITY_SCOPE_EXCEEDED`). Exact scopes are preserved by `isurus fmt` and surfaced by `isurus audit` / `isurus audit --diff`.

## v1.9 General-Purpose Readiness (Practical Stdlib & Debugging)

- `str_replace(s, from, to) -> str` (pure): non-overlapping substring replacement.
- `path_join(a, b) -> str` (pure): cross-OS path joining handling `/` and `\`.
- `stdin_read_line() -> opt[str]` (`uses [IO]`): reads one line from stdin, trimming trailing `\r`/`\n`.
- `isurus build --debug`: compiles with debug symbols (`-g -O0` on Unix, `/Zi /Od` on MSVC) and emits `#line` source-map directives referencing `.isr` lines.

## Safe C FFI & Runtime Stack Traces (v1.9)

- `extern fn <name>(<params>) -> <ret> uses [FFI]` declares a foreign C function linked directly by symbol name. Omitting `uses [FFI]` is rejected with `E204_MISSING_CAPABILITY` (disallowed `FFI` capabilities under compiler or `[policy].allow_ffi` policy emit `E210_POLICY_DENIED_CAPABILITY`).
- Debug and default builds, and `--release --stack-trace`, maintain a lightweight thread-local `.isr` call stack (`isurus_frame_push` / `isurus_frame_pop`) and print `Stack trace:` frames on contract (`101`), bounds (`102`), and arithmetic (`106`) failures. Plain `--release` builds report the same error and exit code without the frames, unless the program calls `backtrace_capture` or `backtrace_depth`. Under `--hardened` (`-DUR_HARDENED=1`), frame tracking compiles to a zero-oracle no-op.

## Linear Types, Honeytokens & Deception Lures (v1.8)

- `linear struct Name { ... }` enforces single-use consumption; reusing a linear binding emits `E219_USE_AFTER_MOVE`.
- `canary[T]` marks honeytoken values constructed via `canary(x)`. Mixing `canary[T]` with `secret[T]` emits `E224_CANARY_SECRET_MIX`.
- Capabilities `Deception.Alert`, `Deception.Tarpit`, and `Crypto.HardwareKey` are valid in `uses [...]`.
- Functions declaring `Deception.Alert` or `Deception.Tarpit` are isolated lures: accepting `secret[T]` emits `E225_REAL_SECRET_IN_LURE`, and combining with `FS.Read`/`FS.Write`/`Proc`/`Crypto.KeyStore`/`Crypto.HardwareKey`/`FFI` emits `E226_FORBIDDEN_LURE_CAPABILITY`.
- Builtins: `deception_alert(tag: str) -> unit` (`uses [Deception.Alert]`), `deception_pow_verify(challenge: str, nonce: u64, zero_bits: u32) -> bool` (`uses [Deception.Tarpit]`).

## v2.0.0 AI-Native, ML Integration & Bounded Autonomy

- **AI & Autonomy Capabilities**: `AI.Infer`, `AI.Embed`, `AI.Tool`, and `Human.Approve` (all support static string-literal scopes such as `AI.Infer("llama3")`).
- **`isurus.toml` `[ai]` Policy (`E227_AI_POLICY_EXCEEDED`)**: `allow_models = [...]`, `local_only = true|false`, `max_tokens`, and `max_steps` enforced statically on scoped `AI.Infer`/`AI.Embed` declarations and at runtime via `ISURUS_POLICY_AI_ALLOW_MODELS` / `ISURUS_POLICY_AI_LOCAL_ONLY`.
- **AI & ML Builtins**:
  - `ai_infer(model: str, prompt: str) -> res[untrusted[str], str]` (`uses [AI.Infer]`): outputs are automatically tainted as `untrusted[str]` so prompt-injected responses cannot reach privileged sinks without validation (`E223_UNTRUSTED_SINK`), and `secret[T]` prompts are rejected (`E216_SECRET_LEAK`).
  - `ai_infer_retry(model: str, prompt: str, fallback_model: str, max_retries: i64) -> res[untrusted[str], str]` (`uses [AI.Infer]`): autonomous retry + fallback model execution.
  - `ai_embed(model: str, text: str) -> vec[f64]` (`uses [AI.Embed]`), pure `ml_dot(a: vec[f64], b: vec[f64]) -> f64`, and pure `ml_cosine_sim(a: vec[f64], b: vec[f64]) -> f64` (bounds-checked vector length matching, exit `102`).
  - `human_approve(action: str, detail: str) -> bool` (`uses [Human.Approve]`) and pure `autonomy_budget_check(step: i64, max_steps: i64) -> bool`.
- **Autonomy Gate & Context Packing**:
  - `isurus audit --diff --autonomy-gate <old.isr> <new.isr>`: emits JSON `{"auto_approve":true|false,...}` and exits `0` when no new capabilities or contract regressions are introduced (exit `2` when human escalation is required).
  - `isurus context <file.isr> [<fn_name>]` and 9th MCP tool `isurus_context_pack`: emit minimal exact signatures, types, capabilities, and contracts for single-pass AI editing.

## v2.5 Deterministic Record & Replay, `uncertain[T]`, Capability Ratchet & Formal Prover

- **Formal Contract Prover (`isurus prove`)**: `isurus prove [--emit-smt2 | --ai] [--fn <name>] <file.isr>` and 10th MCP tool `isurus_prove` translate pure integer/boolean `pre`/`post` contracts into SMT-LIB2 (`QF_NIA`) and optionally discharge them with `z3`. Single top-level `while` loops and integer range `for` loops with one or more `invariant` clauses are reduced to inductive obligations (`base_case`, `inductive_step`, `exit_condition`) instead of loop havoc; non-range `for` loops, nested loops, and unannotated loops remain conservative.
- **Deterministic Capability-Boundary Record & Replay**:
  - `isurus run --record <trace.ytrace> <file.isr>` records every non-deterministic capability boundary (`Clock` via `clock_now_ms`, `Crypto.Rng` via `csprng_u64`, and `AI.Infer` via `ai_infer`/`ai_infer_retry`) into a line-delimited `.ytrace` file.
  - `isurus replay <trace.ytrace> <file.isr>` replays the recorded boundary responses offline at zero API cost; sequence or capability mismatches abort with exit code `107`.
- **Probabilistic Type `uncertain[T]` (`E248_UNCERTAIN_UNHANDLED`)**:
  - `uncertain[T]` wraps a value together with an `f64` confidence score: `uncertain(val, conf) -> uncertain[T]`, `confidence_of(u) -> f64`, and `settle(u, min_conf) -> opt[T]` (returns `Some(val)` iff `confidence >= min_conf`, else `None`).
  - Passing `uncertain[T]` where a deterministic `T` is expected is rejected at compile time with `E248_UNCERTAIN_UNHANDLED`.
- **Capability Ratchet (`E247_CAPABILITY_RATCHET`)**:
  - Once a function invokes `ai_infer` or `ai_infer_retry`, calling high-impact mutation sinks (`proc_run`, `proc_status`, `fs_write`, `fs_remove`) later in the same function without declaring `Human.Approve` is rejected statically with `E247_CAPABILITY_RATCHET`.

## v2.6 Living Systems Clock, Hybrid PQC Envelopes & MCP v2

- **Living Systems Clock (`sleep_ms`)**:
  - `sleep_ms(ms: i64) -> unit` (`uses [Clock]`): cross-platform millisecond sleep (`Sleep` on Windows, `nanosleep` on POSIX) for periodic agent loops, rate limiting, and retry backoff.
- **Hybrid Post-Quantum Cryptography (PQC) Envelopes**:
  - `pqc_kem_keygen() -> secret[str]` (`uses [Crypto.Rng]`): generates a hybrid post-quantum KEM keypair envelope wrapped as `secret[str]`.
  - `pqc_kem_encap(pk_hex: str) -> str` (`uses [Crypto.Rng]`): encapsulates a fresh shared secret against a public key envelope, returning a ciphertext/shared-secret envelope.
  - `pqc_kem_decap(sk: secret[str], ct_hex: str) -> res[secret[bytes[32]], str]`: decapsulates a KEM ciphertext with the secret key, returning the 32-byte shared secret wrapped in `secret[bytes[32]]`.
  - `pqc_sign(sk: secret[str], msg: str) -> str`: produces a hybrid post-quantum signature over `msg` using `sk`.
  - `pqc_verify(pk_hex: str, msg: str, sig_hex: str) -> bool`: verifies a hybrid post-quantum signature in constant time (pure, no capability required).
- **MCP v2 Server (12 Tools)**:
  - `isurus_replay` (`trace_path`, `file_path`): invokes `isurus replay <trace_path> <file_path>` and returns JSON `{ "ok": bool, "exit_code": i32, "stdout": "...", "stderr": "..." }`.
  - `isurus_trace_diff` (`old_trace`, `new_trace`): compares two `.ytrace` recordings line-by-line (normalizing `\r\n`, including length mismatches) and returns JSON `{ "identical": bool, "old_events": N, "new_events": M, "diffs": [ { "index": i, "old": "...", "new": "..." } ] }`.

## v2.7 Package Registry, SemVer Resolution & Transitive Imports

- **Registry Dependencies**: `isurus.toml` `[dependencies]` accepts `{ version = "<semver range>" }` (optional `registry = "<url-or-dir>"`; otherwise `ISURUS_REGISTRY` or the default central registry). Path strings and `{ git = ..., tag|branch|rev = ... }` remain unchanged. Registry aliases must be valid package names and equal the canonical package name in v1.
- **Git-Backed Registry Index**: the central registry (`github.com/benthica/registry`, override with `ISURUS_REGISTRY`) is a Git repository with immutable records at `packages/<name>/<version>.toml` containing `schema = 1` or `schema = 2`, `name`, `version`, `git`, full 40-hex `rev`, `entry`, `checksum = "sha256:..."`, optional `[dependencies]` SemVer requirements, and for schema 2 a `[signature]` section (`algorithm = "ML-DSA-65"`, `public_key`, `sig`) over the exact record bytes preceding `[signature]`. `isurus keygen` creates the signing key, `isurus publish` writes a signed record, and `isurus registry verify [--require-signature]` validates an index. Publication is reviewed via PR; local directory registries using the same layout are supported. See `registry/README.md`.
- **SemVer Resolution (`E251_PKG_SOLVE_FAILED`)**: pure-Rust SemVer 2.0.0 parsing and precedence, ranges (`1.2.3`, `=`, `>`, `>=`, `<`, `<=`, `^` incl. `0.x`/`0.0.x`, `~`, `*`/`x` wildcards, comma-separated AND, prerelease opt-in). The resolver selects one version per package, prefers still-valid lock pins, otherwise chooses deterministic highest matching versions with backtracking, and reports conflicts/cycles with chains.
- **Lock Graph, Cache & Offline Verification**: `isurus lock` resolves the transitive graph, fetches each package into `.isr/packages/<name>/<version>` at its pinned commit (git `core.autocrlf=false` for cross-OS checksum stability), verifies the SHA-256 tree checksum and manifest/name/version/entry/dependency agreement, rejects symlinks/unsafe paths, and records `version`, `checksum`, `git`, `rev`, `registry = "..."`, `dependencies = ["name@range"]`, and `capabilities`. `isurus lock --check`, `isurus check`, `isurus build`, `isurus run`, `isurus test`, `isurus fuzz`, `isurus replay`, and `isurus audit` verify the lock offline (`E249_PKG_CHECKSUM_MISMATCH` on tampering, `E240_PKG_FETCH_FAILED` when the cache is missing). `isurus fetch` restores missing/tampered locked packages from pinned sources without consulting the registry index. `[dep_caps]` budgets (`E214_DEPENDENCY_CAP_EXCEEDED`) apply to every loaded module of direct and transitive registry packages.
- **Scoped Import Injection (`E250_PKG_IMPORT_AMBIGUOUS`)**: the loader resolves an `import <name>` first to a sibling `<name>.isr` and otherwise to a declared dependency alias bound to the verified package entry for the importing package; aliases are scoped per package. A local sibling colliding with a different package target reports `E250_PKG_IMPORT_AMBIGUOUS`.
- **Seed Packages**: `packages/web_health` (loopback HTTP health responder) and `packages/json_snapshot` (whole-file single-writer JSON snapshot helper) are dependency-free community seeds.

## v2.6 Package Checksums, Git Dependencies & Incremental Build Cache

- **Dependency Content Checksums (`E249_PKG_CHECKSUM_MISMATCH`)**: `isurus lock` records a deterministic `checksum = "sha256:<64 hex>"` per dependency in `isurus.lock`, computed with a pure-Rust SHA-256 over the sorted relative paths and bytes of the dependency source tree (for path dependencies: the entry `.isr` file plus transitively imported modules; for git dependencies: every file in the checkout except `.git`). The legacy `hash = "fnv1a64:..."` field is preserved. `isurus lock --check`, `isurus build`, and `isurus check` (when a `isurus.lock` exists next to the manifest) verify the checksum without network access and report `E249_PKG_CHECKSUM_MISMATCH` on tampering. Lockfiles without `checksum` fields remain readable and verifiable (legacy compatibility); git lock entries require a checksum.
- **Git Dependencies**: `isurus.toml` `[dependencies]` accepts inline tables alongside existing path strings:
  ```toml
  [dependencies]
  mathlib = "deps/mathlib/lib.isr"                      # path dependency (unchanged)
  gitlib = { git = "https://host/repo.git", tag = "v1.2.3" }  # also: branch = "...", rev = "<sha>"
  ```
  `tag` (annotated or lightweight), `branch`, `rev`, or default `HEAD` resolve to an exact 40-hex commit via `git ls-remote` (all git invocations use argument vectors, never a shell). `isurus lock` fetches the pinned commit into `.isr/deps/<name>` and writes `path`, `git`, `rev`, `reference` (`tag:...`/`branch:...`/`rev:...`/`HEAD`), `version`, `hash`, `checksum`, and `capabilities` into `isurus.lock`. When the existing lockfile pins the same URL + requested reference and the cache already holds that commit, `isurus lock` reuses the pin without network access (offline re-lock). `isurus lock --check` never accesses the network; a missing/moved cache or modified checkout reports `E240_PKG_FETCH_FAILED` / `E242_PKG_VERSION_CONFLICT` / `E249_PKG_CHECKSUM_MISMATCH`. `[dep_caps]` budgets (`E214_DEPENDENCY_CAP_EXCEEDED`) apply to fetched git dependencies.
- **Incremental Build Cache**: `isurus build` caches compiled binaries in `<project>/.isr/cache/<fingerprint>.bin`, keyed by SHA-256 over compiler version, root + imported module source trees, path dependency trees, `isurus.toml` and `isurus.lock` content, effective policy macros, build flags (`--release`, `--hardened`, `--debug`, `--stack-trace`), `--target`, and the output path. On a hit the cached binary is copied to the output path and C compilation is skipped, printing `isurus: cached build -> <out>` to stderr. Any input or flag change invalidates the entry. Cache writes use temp-file-then-rename. Disable with `isurus build --no-cache` or `ISURUS_NO_CACHE=1`. The `.isr_hash` sidecar is still written for compatibility.

## v2.6 Practical Standard Library: Strict JSON, CLI Flags & UTC Time

- **Pure JSON (RFC 8259) Access & Encoding** (no capability):
  - `json_is_valid(json: str) -> bool` strictly validates a complete JSON document (objects, arrays, strings, numbers, `true`/`false`/`null`; rejects trailing data, leading zeros, trailing commas, raw control characters, invalid UTF-8; nesting depth limit 64).
  - `json_has_key(json: str, key: str) -> bool` checks top-level object membership.
  - `json_get_str(json: str, key: str) -> opt[str]` returns a top-level string member fully decoded (`\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, `\uXXXX` with UTF-16 surrogate pairs; unpaired surrogates map to U+FFFD). A value with an escaped U+0000 gives `None`, because `str` cannot hold it.
  - `json_get_i64(json: str, key: str) -> opt[i64]` returns a top-level integer token only (rejects fractions/exponents, leading zeros, and out-of-range values; supports full `i64` range).
  - `json_get_bool(json: str, key: str) -> opt[bool]` returns a top-level boolean member.
  - `json_array_len(json: str) -> opt[i64]` and `json_array_at(json: str, idx: i64) -> opt[str]` inspect a root JSON array; `json_array_at` returns the raw JSON text of element `idx` (`None` for negative/out-of-range indices).
  - `json_quote(s: str) -> str` encodes `s` as a quoted JSON string literal, escaping quotes, backslashes, `\b`/`\f`/`\n`/`\r`/`\t`, and all other control characters as `\u00XX`.
  - `json_encode_bool(b: bool) -> str` returns `"true"`/`"false"`.
  - `json_array_build(items: vec[str]) -> str` joins raw JSON value texts into an array; `json_object_build(keys: vec[str], vals: vec[str]) -> str` encodes plain keys (escaping them as JSON strings) paired with raw JSON value texts (truncated to the shorter vector).
  - `json_escape(s: str) -> str` now escapes all control characters (`\b`, `\f`, `\u00XX`) in addition to `"`, `\`, `\n`, `\r`, `\t`.
- **CLI Flag Parsing** (`uses [Env]`):
  - `cli_flag(name: str) -> opt[str]` scans forwarded process arguments (after the program name) for the first `--name=value`, `--name value` (where `value` does not start with `--`), or bare `--name` (`Some("")`); leading dashes in `name` are optional, and missing flags return `None`.
  - `cli_has_flag(name: str) -> bool` reports whether `--name` or `--name=...` is present.
- **UTC Datetime Formatting & Parsing** (pure, proleptic Gregorian, no OS timezone APIs):
  - `time_format_utc(ms: i64, fmt: str) -> str` formats Unix milliseconds since `1970-01-01T00:00:00Z` with `%Y` (4-digit year), `%y`, `%m`, `%d`, `%H`, `%M`, `%S`, `%s` (Unix seconds, floor), and `%%`; unknown directives are preserved; negative timestamps floor toward the prior second/day.
  - `time_parse_utc(s: str) -> res[i64, str]` parses `YYYY-MM-DD` optionally followed by `T`/`t`/space and `HH:MM:SS`, optional fractional seconds (millisecond precision, truncated), and optional `Z`/`z` or `±HH:MM` offset (no suffix means UTC); validates real calendar dates including Gregorian leap years and returns Unix milliseconds.
  - `clock_now_s() -> i64` and `clock_now_ns() -> i64` (`uses [Clock]`) read the wall clock at second/nanosecond precision and are trace-recorded for `isurus run --record` / `isurus replay` like `clock_now_ms`.
- **Embedded FIPS-204 ML-DSA-65 Signatures** (vendored single-file C99 `mldsa-native` v2.1.0):
  - `crypto_mldsa65_keygen() -> MlDsa65KeyPair` (`uses [Crypto.Rng]`): `{ public_key: bytes[1952], private_key: secret[bytes[4032]] }`.
  - `crypto_mldsa65_sign(private_key: secret[bytes[4032]], msg: str) -> res[bytes[3309], str]` (`uses [Crypto.Rng]`).
  - `crypto_mldsa65_verify(public_key: bytes[1952], msg: str, sig: bytes[3309]) -> bool` (pure, no capability required).

## Native `f32` and Shaped Tensors (`tensor[T, ...]`)

- **`f32` primitive** (`float` in C99): float literals adopt `f32` when an expected `f32` type context is present. Supports unary `-`, binary `+`/`-`/`*`/`/` and comparisons, plus pure conversions `i64_to_f32`, `f32_to_i64`, `f32_to_f64` (widen), `f64_to_f32` (narrow), `f32_to_str`, and `f32_abs`. `print_f32(x: f32) -> unit` requires `IO`.
- **Static shaped tensors**: `tensor[T, D0, D1, ...]` where `T` is `f32`, `f64`, or `i64`, rank is `1..8`, each dimension is a positive integer literal `1..=1048576`, and the total element count is at most `1048576`. Tensors store fixed-size data inline (no RC), copy by value, and are `Send` when their element type is `Send`.
- **Contextual constructors**:
  - `tensor_zeros()` requires an expected `tensor[E, ...]` type and fills all elements with zero.
  - `tensor_fill(value)` requires an expected tensor type and fills all elements with `value`.
  - `tensor_from_vec(v: vec[E])` requires an expected tensor type; when `v` is a vector literal with a statically known length, a length mismatch is rejected at compile time (`E202_TYPE_MISMATCH`), otherwise it is checked at runtime (exit `102`).
- **Methods**:
  - Shape metadata: `.rank() -> i64`, `.len() -> i64` (total element count), `.dim(axis: i64) -> i64` (axis bounds exit `102`).
  - Element access: `.get(i0, ..., in) -> E` and `.set(i0, ..., in, value)` (requires a mutable variable receiver, `E203_IMMUTABLE_ASSIGN` otherwise); one index per dimension, all zero-based `i64` with bounds failures exiting `102`. Rank-1 tensors also support `t[i]` indexing.
  - Elementwise/math: `.add(other)`, `.sub(other)` (same shape), `.scale(s: E)`, `.relu()`, `.sum() -> E`, `.to_vec() -> vec[E]`.
  - Linear algebra: `.matmul(other)` requires rank-2 tensors with matching inner dimensions and returns the statically computed rank-2 shape; `.matvec(v)` requires a rank-2 tensor and rank-1 vector with matching dimension and returns a rank-1 tensor. Shape mismatches are rejected at compile time (`E202_TYPE_MISMATCH`).

## Ergonomics: `for .. in` Loops & `f"..."` String Interpolation

- **`for .. in` Loops** (`src/parser.rs`, `src/checker.rs`, `src/codegen_c.rs`):
  - **Integer Ranges**: `for i in a..b { ... }` (exclusive `[a, b)`) and `for i in a..=b { ... }` (inclusive `[a, b]`), where `a` and `b` are `i64` expressions. Empty ranges (`a >= b` for `..`, `a > b` for `..=`) execute zero iterations, and inclusive `i64::MAX..=i64::MAX` iterates once without overflow.
  - **Map Iteration**: `for (k, v) in m { ... }` binds each key-value pair of `m: map[K, V]`, and `for k in m { ... }` binds each key `k: K`. Keys come in insertion order; `remove` moves the last entry into the gap. Lookups take constant time on average: maps with more than 8 entries keep a hash index whose seed is random per process.
  - **Fixed-Size Byte Iteration**: `for b in buf { ... }` iterates over each `b: u8` element of `buf: bytes[N]` in index order `0..N`.
  - Loop control flow (`break` and `continue`) is supported across all `for .. in` forms; `_` may be used as an unused loop binding.
- **`f"..."` String Interpolation** (`src/lexer.rs`, `src/parser.rs`, `src/checker.rs`, `src/codegen_c.rs`):
  - **Syntax**: `f"..."` embeds `{expr}` placeholders evaluated as arbitrary Isurus expressions (including nested quotes and nested `f"..."` strings). Literal braces are escaped as `{{` and `}}`.
  - **Supported Expression Types**: `str`, `i64`, `u8`, `u32`, `u64`, `f32`, `f64`, and `bool`.
  - **Security & Type Diagnostics**:
    - Interpolating a `secret[T]` expression is rejected with `E216_SECRET_LEAK` to prevent accidental secret leakage into formatted strings.
    - Interpolating unsupported types (such as `untrusted[T]`, structs, enums, or collections) is rejected with `E202_TYPE_MISMATCH`.
    - Non-literal `f"..."` expressions inside `#[no_heap]` functions are rejected with `E262_NO_HEAP_VIOLATION`.

## Compound Assignment, Constants & `if` Expressions

- **`+=`, `-=`, `*=`, `/=`, `%=`** work on a local, a field, an element or a nested place (`grid[r][c]`, `s.items[i]`, `v[i].f`). `a op= b` types, checks and traps like `a = a op b`, including the `let mut` rule (`E203_IMMUTABLE_ASSIGN`). Index expressions are evaluated exactly once. They apply to numeric types only.
- **Constants**: `const NAME: T = expr` and `pub const NAME: T = expr` at the top level, where `T` is an integer type, `f32`, `f64`, `bool` or `str`. The initializer is built from literals, other constants and operators, and is evaluated at compile time. Importers see `pub const` as they see `pub fn`. Overflow, division by zero, an out-of-range shift, a cycle and anything else that isn't a constant expression are rejected (`E270_CONST_EVAL`, or `E202`/`E203`/`E263` for type errors, assignment and name conflicts). A local binding, parameter or pattern can't reuse a constant's name (`E263_SYMBOL_CONFLICT`). `const` is a keyword only where an item starts, so it remains usable as an identifier.
- **`if` expressions**: `let x = if a { 1 } else if b { 2 } else { 3 }`, usable anywhere a value is. `else` is required, each branch is a single expression, all branches have the same type, and only the chosen branch is evaluated. Secret and untrusted values, linear moves and capabilities are checked as for the `if` statement. `isurus prove` reports functions that use one as `UNSUPPORTED`, and the WebAssembly, WGSL and Cranelift backends don't support it.

## `vec[T]` Element Mutation

- **`v[i] = x`** replaces an element. The target can be nested: `grid[r][c] = x`, `s.items[i] = x`, `v[i].field = x`.
- **`v.swap(i, j)`** exchanges two elements.
- **`v.sort()`** sorts in ascending order, in place. It is stable, takes `O(n log n)` time, and accepts elements of type `i64`, `u8`, `u32`, `u64`, `f32`, `f64` and `str`. `str` compares by bytes; `NaN` sorts last. A trait method named `sort` or `swap` that the program defines for the same type takes precedence.
- **`v.sort_by(before)`** sorts in place with `before: fn(T, T) -> bool`, which returns `true` when its first argument goes first: `v.sort_by(|a: P, b: P| a.age < b.age)`. It is stable and works for any element type except linear ones. The comparator may capture and may read the vector through another binding; while it runs, the vector is unchanged. A comparator that gives inconsistent answers leaves the elements in some order, each still present once. The caller needs the capabilities the comparator uses.
- **`v.insert(i, x)`** places `x` before element `i` (`0 <= i <= len`). **`v.remove(i)`** takes out element `i` (`0 <= i < len`) and returns it. Both are `O(len)`.
- **`v[a..b]`** is a new `vec[T]` holding elements `a` up to but not including `b` (`0 <= a <= b <= len`). It is an independent value. It can't be assigned to, and linear elements can't be sliced.
- **Evaluation order:** `remove`, slices and `if` expressions run before the other operands of the expression they appear in. With `v = [1, 2]`, `v[0] * 10 + v.remove(0)` is `21`. Bind the result with `let` first when the order matters.
- A trait method named `sort_by`, `insert` or `remove` that the program defines for the same type takes precedence.
- The variable at the root of the target must be `let mut` (`E203_IMMUTABLE_ASSIGN`). Indices are checked at run time (exit `102`), and a `secret[i64]` index is rejected (`E217_SECRET_IN_CONTROL_FLOW`).
- Vectors keep value semantics: a write copies the buffer first if another value shares it. The indices and `x` are evaluated before the write.
- A `for .. in` loop over a vector or map visits the elements it had when the loop started, even if the body changes the variable.
- `map[K, V]` and `bytes[N]` use `.set(...)` instead. `#[no_heap]` functions can't write elements (`E262_NO_HEAP_VIOLATION`), and `isurus prove` reports functions that do as `UNSUPPORTED`. The WebAssembly, WGSL and Cranelift backends don't support these operations.

## Channels, Cancellation & Loop Invariants (v3.2.x Additions)

- **Channel timeout and cancel-aware operations** (`runtime/isurus_rt.h`, `src/checker.rs`, `src/codegen_c.rs`; type-checked intrinsics, no extra capability):
  - `chan_send_timeout(ch: chan[T], value: T, timeout_ms: i64) -> bool` waits up to `timeout_ms` milliseconds for space; returns `false` on timeout, closed channel, or overflow-safe expiry.
  - `chan_recv_timeout(ch: chan[T], timeout_ms: i64) -> opt[T]` waits up to `timeout_ms` milliseconds for an element; returns `None` on timeout or closed/empty channel.
  - `chan_send_cancel(ch: chan[T], value: T, cancel: i64) -> bool` and `chan_recv_cancel(ch: chan[T], cancel: i64) -> opt[T]` accept a raw cancel-token handle created by `cancel_new(...)` and abort with `false`/`None` when cancelled, deadline-expired, or the channel is closed/empty. A zero handle means no cancellation; callers are responsible for passing valid handles created by `cancel_new`.
  - Timeout semantics: `timeout_ms < 0` blocks indefinitely, `0` is a non-blocking attempt; `chan_send`, `chan_try_send`, `chan_recv`, `chan_try_recv`, `chan_close`, and `chan_len` are unchanged.
- **Multiple `invariant` clauses** (`src/ast.rs`, `src/parser.rs`, `src/fmt.rs`, `src/checker.rs`): a loop may declare repeated `invariant` clauses (`invariant A invariant B`) or comma-separated expressions (`invariant A, B`); all are conjoined, formatted back one clause per invariant, type-checked as `bool`, and rejected with `E217_SECRET_IN_CONTROL_FLOW` if secret-tainted.
- **Range-loop inductive proofs** (`src/prove.rs`): `for x in a..b invariant ...` and `for x in a..=b invariant ...` are modeled with the loop variable bound to `a` on entry, guard `(< x b)` / `(<= x b)`, synthesized increment `(+ x 1)` after the body, and exit assertion `(not guard)`. `for x in vec invariant ...`, nested loops, and unannotated loops are not inductively proved and fall back to conservative behavior. Inductive proofs show partial correctness only (no termination measure) and require Z3 to discharge; `--emit-smt2` works without Z3.

## `#[derive(Json)]` / `@derive(Json)`

- **Syntax & Placement** (`src/parser.rs`): Attach `#[derive(Json)]` or `@derive(Json)` (optional trailing comma inside `(...)` allowed) directly to a `struct` or `enum` declaration. Applying `#[derive(...)]` or `@derive(...)` to `extern fn`, `trait`, `impl`, `fn`, or trait methods is a parse error (`#[derive(...)] is only supported on struct and enum declarations`). Only `Json` is recognized on enums, and `Json` and `Row` (see PostgreSQL Built-ins) on structs; any other derive name is rejected with `E201_UNKNOWN_SYMBOL` (`unknown derive '<name>' on struct/enum '<Name>'`; patch hint lists the supported derives).
- **Generated Functions** (`src/checker.rs`, `src/codegen_c.rs`): For each valid derived type `<T>`, two pure (`uses []`, no capability required) functions are synthesized and forward-declared in C so nested derived types compile in any declaration order:
  - `<T>_to_json(v: <T>) -> str`: Encodes `<T>` as JSON (object with fields in declaration order for structs; `"Variant"` for unit enum variants, `{"Variant": payload}` for single-payload enum variants).
  - `<T>_from_json(raw: str) -> res[<T>, str]`: Strictly validates and decodes JSON into `<T>`.
  - If either function name collides with an existing function, compilation fails with `E263_SYMBOL_CONFLICT` (`derived function '<name>' conflicts with an existing function`).
- **Supported Field & Payload Types**:
  - Primitives: `i64`, `u8`, `u32`, `u64`, `f32`, `f64`, `bool`, `str`.
  - Composites: nested `#[derive(Json)]` / `@derive(Json)` structs and enums, `opt[T]`, `vec[T]`, and `map[str, V]` (for supported element/value types `T`, `V`).
  - `str` values are JSON-escaped on encode and decoded on parse; `bool` values encode as `true`/`false` and require exact literal `true` or `false` tokens on decode.
  - `u8`, `u32`, and `u64` require exact integer JSON tokens within their unsigned bounds (`0..=255`, `0..=4294967295`, `0..=18446744073709551615`), rejecting negatives, fractions, leading zeros, and overflow.
- **Floating-Point Non-Finite Handling (`f32` / `f64`)** (`src/codegen_c.rs`): Uses a portable C99 check (`isurus_json_isfinite`: `x == x && (x - x) == 0.0`, no `<math.h>`/`-lm` dependency).
  - Encode: Finite `f64` values are formatted with `snprintf("%.17g")` (and `f32` with `snprintf("%.9g")`); non-finite values (`NaN`, `±Inf`) encode as JSON `null`.
  - Decode: Requires the raw token to start with `-` or `'0'..'9'`, consumes the entire token via `strtod`/`strtof`, and rejects non-finite results (including overflow to `±Inf`) as `invalid type for field: <field>`. Consequently, `null` encoded from a non-finite float is rejected on decode.
- **Validation, Depth Limit & Unknown Fields** (`src/codegen_c.rs`, `runtime/isurus_rt.h`):
  - Top-level `<T>_from_json` first validates syntax via `isurus_raw_json_is_valid(raw)` (returns `Err("invalid json")` on malformed JSON or input exceeding `ISURUS_MAX_JSON_DEPTH`).
  - Structs check for a root `'{'` (`Err("expected json object")`); enums accept a JSON string for unit variants or a single-key JSON object for payload variants (`Err("unknown enum variant")`, `Err("expected single-key object for enum")`, `Err("expected enum variant object")`, `Err("expected enum json string or object")`).
  - Recursive nested decoding tracks `depth` against `ISURUS_MAX_JSON_DEPTH` (default `64` in `runtime/isurus_rt.h`), returning `Err("json nesting depth exceeded")` when `depth >= ISURUS_MAX_JSON_DEPTH`.
  - Missing required struct fields return `Err("missing field: <field>")`; field/payload type mismatches, and a `str` with an escaped U+0000, return `Err("invalid type for field: <field>")`. Unknown/extra JSON object fields on structs are silently ignored. On failure, already-decoded managed (RC) fields are released before returning `Err`.
- **Rejected Targets & Types** (`src/checker.rs`):
  - `linear struct`: Rejected with `E202_TYPE_MISMATCH` (`#[derive(Json)] is not supported on linear struct '<S>'`).
  - `secret[T]` fields/variants: Forbidden and rejected with `E202_TYPE_MISMATCH` (`secret[T] cannot be auto-serialized`).
  - Other unsupported types (e.g., `res[T, E]`, `map[K, V]` where `K != str`, non-derived structs/enums): Rejected with `E202_TYPE_MISMATCH`.
  - Generic structs and generic enums: Rejected with `E202_TYPE_MISMATCH` (`#[derive(Json)] is not supported on generic struct/enum '<T>'`). `src/mono.rs` defers derived generics past monomorphization so `check_and_register_derives` enforces this check (verified in `tests/derive_json.rs`).

## PostgreSQL Built-ins

Full behaviour is in `docs/language.md`.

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

- `net` calls require `uses [Net]`. `pg_pool` and `pg_query` also check `[policy].allow_hosts`.
- The SQL argument of `pg_exec` rejects `untrusted[...]` (`E223_UNTRUSTED_SINK`). `pg_pool`, `pg_exec` and `pg_text` reject `secret[T]` (`E216_SECRET_LEAK`), except the `password` argument, which requires `secret[str]`.
- These built-ins cannot be used as values. A program's own function or type with the same name wins.
- `#[derive(Row)]` on a non-linear, non-generic struct generates `<S>_from_row(PgRow) -> res[S, str]`.
- Sign-in is SCRAM-SHA-256 with server signature verification. MD5, cleartext and no authentication are each opt-in. Cleartext is never sent unencrypted off loopback.

## Concurrent HTTP server (`httpd_serve`)

An HTTP/1.1 server whose handler is written in Isurus and runs on several worker threads at once. `import http_server` gives the types and helpers. The module is built into the compiler (`packages/http_server/lib.isr`); a local `http_server.isr` or a dependency of that name replaces it.

Built-ins, all `uses [Net.Listen]`:

- `httpd_listen(host: str, port: i64) -> res[i64, str]` opens a listener. `host` is an IPv4 address or `"localhost"`; `""` means `127.0.0.1`. Port `0` picks a free port.
- `httpd_port(server: i64) -> i64` returns the port, or `-1` for a handle that is not open.
- `httpd_serve(server: i64, config: ServerConfig, handler: fn(Request) -> Response) -> res[i64, str]` serves until stopped, then returns the number of requests handled.
- `httpd_stop(server: i64) -> bool` stops the server from any thread, including from its own handler. Called before `httpd_serve`, it makes `httpd_serve` return at once.

Types:

- `Request { method, path, query: untrusted[str], headers: vec[RequestHeader], body: untrusted[str] }`. `RequestHeader` holds an `untrusted[str]` name (lower-cased) and value. Passing any of them where a `str` is expected needs `trust(...)` (`E223_UNTRUSTED_SINK`).
- `Response { status: i64, headers: vec[Header], body: str }`, `Header { name: str, value: str }`.
- `ServerConfig`, from `server_config()`:

| Field | Default | Allowed |
| --- | --- | --- |
| `workers` | 4 | 1..256 |
| `max_connections` | 1024 | 1..65536 |
| `max_header_bytes` | 16384 | 256..1048576 |
| `max_body_bytes` | 1048576 | 0..1073741824 |
| `header_timeout_ms` | 5000 | 1..3600000 |
| `request_timeout_ms` | 10000 | 1..3600000 |
| `idle_timeout_ms` | 30000 | 1..3600000 |
| `write_timeout_ms` | 10000 | 1..3600000 |
| `drain_timeout_ms` | 10000 | 0..3600000 |
| `max_requests_per_connection` | 1000 | 1 or more |

Helpers: `text_response`, `json_response`, `respond(status, content_type, body)`, `error_response(status, message)`, `bad_request(message)`, `with_header(resp, name, value)`, `request_header(req, name)`, `route(req, table)`, `path_param(hit, name)`, `route_error(hit)`.

**The handler.** It must be a top-level function or a closure written in the call, so that what it captures can be checked. A closure that needs capabilities is written `fn(req: Request) -> Response uses [..] { .. }`. The caller of `httpd_serve` must declare every capability of the handler (`E204_MISSING_CAPABILITY`, `E221_CAPABILITY_SCOPE_EXCEEDED`), so `isurus audit` lists them. Captured values are shared by all workers: they must be `Send`, and must not be function values or linear values (`E215_NON_SEND_SPAWN_ARG`). Captured bindings are immutable. A `chan[T]` with one slot works as a lock around shared state.

**Routing.** `route(req, table)` takes entries such as `"GET /users/:id"`. `RouteHit.index` is the matching entry, `-1` for no such path and `-2` for a path that does not take the method. `route_error(hit)` answers 404, or 405 with `Allow`. Paths are compared byte for byte, without percent-decoding. `HEAD` matches `GET` entries.

**Connections.** One thread does all socket I/O without blocking; workers only run the handler. A slow or silent client holds a connection, never a worker. Keep-alive and pipelining are supported; pipelined requests are handled one at a time, in order. When `max_connections` is reached, the longest-idle connection is closed to make room.

**Limits and refusals.** The headers must arrive within `header_timeout_ms` of the first byte, and the whole request within `request_timeout_ms`; later bytes do not extend either (408). Oversized headers or trailers, or more than 100 header lines, get 431. A body over `max_body_bytes` gets 413. The server answers 400 to a bare CR or LF, folded header lines, white space before a colon, a missing or repeated `Host` in HTTP/1.1, a repeated or non-numeric `Content-Length`, both `Content-Length` and `Transfer-Encoding`, `Transfer-Encoding` in HTTP/1.0, bad chunk framing, an absolute-form target, and a body that holds a NUL byte (`str` cannot carry one). A `Transfer-Encoding` other than `chunked` gets 501, another `Expect` than `100-continue` 417, another major or minor version 505. The connection is closed after any of these.

**Replies.** A header name that is not a token, a header value with CR, LF or another control character, a `Content-Length` or `Transfer-Encoding` header set by the handler, or a status outside 200..599 turns the reply into a 500. The reason goes to stderr without the data.

**Traps.** A trap in a handler (bounds, overflow, contract, `assert`) ends the whole process with its usual exit code. It is not turned into a 500. Unwinding one request would skip the reference-count releases and secret zeroing of its frames, and could leave a channel used as a lock taken for good.

**Shutdown.** `httpd_stop`, SIGINT or SIGTERM (Ctrl+C or Ctrl+Break on Windows) close the listener and idle connections. Requests already arriving, queued or running are finished and answered with `Connection: close`, for up to `drain_timeout_ms`. A second signal stops waiting. If a handler is still running at the deadline, its client is cut off and `httpd_serve` returns `Err`; the thread cannot be killed, so return from `main` soon after. A handler's running time is not otherwise limited.

**Not included.** TLS, HTTP/2, IPv6, streaming bodies, WebSocket upgrade. Memory for buffered bodies can reach `max_connections * max_body_bytes`. The Windows code is compiled with MinGW but has not been run.

## Diagnostic Error Code Catalog (`E2xx` Supplement)

Implemented `E2xx_*` diagnostic codes present in `src/` that were not yet named in the sections above (source paths verified against `src/`):

| Code | Source | Trigger Condition |
| --- | --- | --- |
| `E201_UNKNOWN_SYMBOL` | `src/checker.rs`, `src/loader.rs` | Reference to an undefined function, variable, type, trait, or trait bound |
| `E204_MISSING_CAPABILITY` | `src/checker.rs` | Function, `spawn`, indirect call, trait method, `csprng_bytes`, or `extern fn` lacks required `uses [...]` capability (note: short form `E204` is referenced above) |
| `E206_UNKNOWN_CAPABILITY` | `src/checker.rs` | Function declares an unrecognized capability identifier in `uses [...]` |
| `E207_NON_EXHAUSTIVE_MATCH` | `src/checker.rs` | `match` expression does not cover all variants/cases of the scrutinee type |
| `E208_INVALID_TRY_OP` | `src/checker.rs` | `?` operator used on `opt[T]` or `res[T, E]` inside a function with an incompatible return type |
| `E210_POLICY_DENIED_CAPABILITY` | `src/policy.rs` | Function declares or invokes a capability forbidden by `--allow`/`--deny` or manifest policy (short form `E210` is referenced above) |
| `E212_IMPORT_NOT_FOUND` | `src/loader.rs`, `src/lockfile.rs` | Imported module `<mod>.isr` or declared dependency path cannot be found |
| `E228_CYCLIC_TYPE` | `src/checker.rs` | A recursive type has no finite value, or refers to itself through `chan`, `Task`, a function type or a map key |
| `E229_MISSING_TRAIT_IMPL` | `src/checker.rs` | `impl` block omits a required method declared by the trait |
| `E230_TRAIT_SIG_MISMATCH` | `src/checker.rs` | Trait `impl` method signature (params, return type, or `uses`) does not match the trait declaration |
| `E231_DUPLICATE_TRAIT_IMPL` | `src/checker.rs` | Duplicate `impl` of the same trait for the same target type |
| `E232_DIV_BY_ZERO` | `src/checker.rs` | Division or modulo by a statically proven zero divisor |
| `E233_SHIFT_OUT_OF_RANGE` | `src/checker.rs` | Shift amount interval is outside `0..width-1` for the operand integer type |
| `E234_PRECONDITION_VIOLATED` | `src/checker.rs` | Call arguments statically violate the callee's `pre` contract |
| `E235_POSTCONDITION_VIOLATED` | `src/checker.rs` | Return value interval statically violates the function's `post` contract |
| `E236_CONTRADICTORY_PRE` | `src/checker.rs` | Function `pre` contract is statically contradictory (always false) |
| `E237_CLOSURE_CAPTURE_MOVE` | `src/checker.rs` | Closure captures an already-moved `linear` variable |
| `E238_CLOSURE_NON_SEND_CAPTURE` | `src/checker.rs` | `spawn` calls a local closure by name, and it captures a `vec`, `map` or a value that may not cross threads |
| `E239_CLOSURE_CAP_ESCAPE` | `src/checker.rs` | Closure declares a capability that exceeds the enclosing function's `uses [...]` scope |
| `E241_PKG_CHECKSUM_MISMATCH` | `src/lockfile.rs` | Legacy `fnv1a64` dependency `hash` mismatch during lockfile verification (SHA-256 `checksum` uses `E249_PKG_CHECKSUM_MISMATCH`) |
| `E243_PKG_INVALID_LOCKFILE` | `src/lockfile.rs` | Malformed or incomplete `[[dependency]]` entry in `isurus.lock` |
| `E244_HWKEY_EXPORT_FORBIDDEN` | `src/checker.rs` | Attempt to export private key material from a `Crypto.HardwareKey` handle |
| `E246_HWKEY_RAW_ENV_ORIGIN` | `src/checker.rs` | Raw `env_get(...)` value used directly as a hardware key origin |
| `E252_CONTINUE_OUTSIDE_LOOP` | `src/checker.rs` | `continue` used outside a `while` or `for` loop |
| `E253_BREAK_OUTSIDE_LOOP` | `src/checker.rs` | `break` used outside a `while` or `for` loop |
| `E254_INVALID_NATIVE_SPEC` | `src/native_spec.rs` | Invalid native FFI wrapper specification in manifest or lockfile |
| `E255_NATIVE_CC_UNSUPPORTED` | `src/cc.rs` | Active C compiler does not satisfy a wrapper's `native_min_cc` requirement |
| `E256_CLOSURE_MUT_CAPTURE` | `src/checker.rs` | Closure attempts to capture a mutable variable |
| `E260_TRAIT_BOUND_NOT_SATISFIED` | `src/checker.rs` | Concrete type argument at a generic call site does not satisfy the declared trait bound |
| `E262_NO_HEAP_VIOLATION` | `src/no_heap.rs` | Function annotated with `no_heap` / `#[no_heap]` / `@no_heap` uses a heap/RC-allocating type or builtin |
| `E263_SYMBOL_CONFLICT` | `src/loader.rs`, `src/checker.rs` | Loaded dependency introduces a struct, enum, trait, or function name that conflicts with an existing symbol, or a derived `<Struct>_to_json` / `<Struct>_from_json` conflicts with an existing function |
| `E270_CONST_EVAL` | `src/lower.rs` | A `const` initializer isn't a constant expression, overflows, divides by zero, forms a cycle, or declares an unsupported type |
