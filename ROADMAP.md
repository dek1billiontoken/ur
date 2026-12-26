# Isurus Roadmap (v3.0.0 → v3.1)

Baseline: `isurus 3.0.0` (`benthica/isurus`, `main` @ `fb228c4`, matching `Cargo.toml` and `README.md`). This document tracks the
remaining work to make Isurus safe for crypto, ledger, and network-facing code —
where the compiler, not the reviewer, catches the classic footguns (overflow UB,
key leaks, nonce reuse, timing leaks, poisoned dependencies, and AI-agent
attack surfaces).

Existing `1.x` syntax, schemas, and contracts stay backward-compatible (see
`AGENTS.md` and `SPEC.md`).

Legend: `[x]` shipped · `[~]` partially shipped · `[ ]` planned

---

## Already shipped (v0.1 – v1.3.1)

- [x] Type & effect core: `struct`, tagged `enum`, exhaustive `match`,
  `opt[T]`/`res[T, E]` + `?`, `pre`/`post` runtime contracts, transitive
  capabilities (`uses [...]`).
- [x] DAG multi-file modules (`import`, `pub`-only visibility, cycle detection
  `E211_CIRCULAR_IMPORT`, `E212_IMPORT_NOT_FOUND`).
- [x] Perceus RC for `vec[T]` / `map[K, V]` with unique in-place reuse and COW.
- [x] Structured concurrency: `scope { spawn fn(...) }`, non-`Send` argument
  check `E215_NON_SEND_SPAWN_ARG`. `vec` and `map` may cross threads.
- [x] Generics (monomorphized generic functions), `f64` + math stdlib.
- [x] Project manifest `isurus.toml`, runtime policies `allow_hosts`, `allow_paths`,
  `allow_cmds`, `allow_env`, and `isurus.lock` dependency capability budgets
  (`E214_DEPENDENCY_CAP_EXCEEDED`).
- [x] Tooling: `isurus fmt`, `isurus test`, `isurus fuzz`, `isurus audit --diff` / `--sarif`,
  `isurus mcp` (8 tools), `isurus lsp`, `isurus --version`, HTTP/HTTPS client, HTTP server.

---

## v1.4 — Numeric and byte safety foundation

Why first: every secret type, cipher, hash, and nonce needs unsigned integers,
fixed-size byte arrays, and arithmetic that C compilers cannot optimize away.

- [x] **1. Checked arithmetic by default** (shipped in v1.4.0 work)
  - `i64` `+`, `-`, `*`, `/`, `%`, and unary `-` lower to runtime helpers
    (`isurus_i64_*` in `runtime/isurus_rt.h`) instead of raw C operators; traps with
    exit code `106` on overflow, division/modulo by zero, `INT64_MIN / -1`,
    `INT64_MIN % -1`, and `-INT64_MIN`.
  - Uses `__builtin_*_overflow` where available with a portable fallback.
  - Explicit escape hatch: `wrapping_add`, `wrapping_sub`, `wrapping_mul`,
    `wrapping_neg` builtins (later optional `+%`/`-%`/`*%` operators).
  - Covered by `v14_*` tests in `tests/integration.rs`.
- [x] **2. Unsigned integers, fixed-size bytes, bitwise operators**
  - New types: `u8` (alias `byte`), `u32`, `u64` — literals, printing, `audit`,
    checked arithmetic, C99 lowering.
  - Fixed-size byte arrays `bytes[N]` for keys, hashes, nonces. Unlike `str`
    (`const char*`, truncates at `\0`), `bytes[N]` is value-semantic,
    null-byte-safe, and has compile-time length.
  - Bitwise `&`, `|`, `^`, `~`, `<<`, `>>` with static shift-range checking;
    builtins `rotl(x, n)` / `rotr(x, n)`.
  - Bounds failures reuse exit code `102`.

## v1.5 — Secrets and memory hygiene

- [x] **3. `secret[T]` with taint tracking in the type checker**
  - Reject `print(secret)`, printing builtins on secrets, implicit
    `secret -> str`, and mixing `secret[T]` with `T` without unwrapping.
  - Only explicit `declassify(x)` or a crypto boundary may reveal a secret;
    `isurus audit` lists secret values and declassify sites.
  - Proposed codes: `E216_SECRET_LEAK`, `E220_MISSING_DECLASSIFY`.
- [x] **4. Constant-time comparison and secret-safe control flow**
  - Equality on `secret[T]`/`bytes[N]` lowers to constant-time `ct_eq`
    (`isurus_rt.h` string equality currently uses `strcmp` and `isurus_rt.h` has no
    constant-time helper).
  - Reject secrets in `if`/`while` conditions, `match` scrutinees, and
    array/vector indices.
  - Proposed codes: `E217_SECRET_IN_CONTROL_FLOW`,
    `E218_SECRET_COMPARE_NOT_CONST_TIME`.
- [x] **5. Zeroize on drop, move-only secrets**
  - Emit wipes (`SecureZeroMemory` / `explicit_bzero`, volatile fallback) when
    `secret[T]`/`bytes[N]` owners leave scope, including early returns.
  - Optional `mlock`/`VirtualLock`; reject accidental copies.

## v1.6 — Crypto capabilities and audited primitives

- [x] **7. `Crypto.Rng` and `Crypto.KeyStore` capabilities**
  - Current `VALID_CAPS`: `IO`, `FS.Read`, `FS.Write`, `Net.Http`, `Net.Https`,
    `Net.Listen`, `Env`, `Clock`, `Proc`, `FFI`.
  - Add `Crypto.Rng` backed by OS CSPRNG (`BCryptGenRandom` / `getrandom`) and
    `Crypto.KeyStore`; expose no predictable `rand()`.
- [x] **8. Misuse-resistant standard crypto API** (shipped: RFC 7693 BLAKE2b-256, keyed BLAKE2b, XChaCha20-Poly1305 AEAD, iterated KDF in strict ISO C99)
  - Vendor an audited single-file C99 implementation (Monocypher or HACL*) into
    the embedded runtime; expose high-level APIs only: `XChaCha20-Poly1305`,
    `BLAKE2b`/`BLAKE3`, `Argon2id`, `Ed25519`, `X25519`.
  - Every call requires a capability; key material must be
    `secret[T]`/`bytes[N]`. RFC/NIST test vectors.

## v1.7 — Modern attack defenses

- [x] **11. Scoped (attenuated) capabilities** (shipped: static scopes + `E221_CAPABILITY_SCOPE_EXCEEDED`)
  - Runtime policies `allow_hosts`, `allow_paths`, `allow_cmds`, `allow_env`
    already exist in `isurus.toml` / `isurus.lock`.
  - Remaining: static target scopes in the language, e.g.
    `Net.Https("api.service.internal")`, `FS.Read("./public/*")`, verified by
    the checker and printed by `isurus audit --diff`.
  - Proposed code: `E221_CAPABILITY_SCOPE_EXCEEDED`.
- [~] **12. Hybrid Post-Quantum Cryptography**
  - ML-KEM-768 (FIPS 203) key generation, encapsulation, and decapsulation
    use the pinned portable `mlkem-native` backend with NIST ACVP known-answer
    tests.
  - `X25519 + ML-KEM-768` uses X-Wing as specified in the pinned CFRG
    Internet-Draft `draft-connolly-cfrg-xwing-kem-11`, with its published
    known-answer vector.
  - Shipped (`5ae6393`): hybrid `Ed25519 + ML-DSA-65` signatures
    (`runtime/isurus_hybrid_sig.h`, `runtime/isurus_hybrid_sig_core.h`,
    `tests/hybrid_sig.rs`), RFC 8032 verified — 5,619 keygen/s, 2,033 sign/s,
    3,837 verify/s, 0/1,000 false accepts.
  - Remaining: standardized IETF/CFRG hybrid signature draft alignment and
    external HSM/provider bindings.
- [~] **13. Non-exportable hardware-bound keys and raw-Env guard** (`Crypto.HardwareKey` cap + raw-Env `E222_RAW_ENV_SECRET` + Unix provider probes shipped)
  - `Crypto.HardwareKey` (TPM/DPAPI, Secure Enclave, Kernel Keyring, PKCS#11).
  - Reject raw `Env` reads flowing directly into key constructors.
  - Proposed code: `E222_RAW_ENV_SECRET`.
  - Shipped (`5ae6393`): Unix `hwkey` provider probes (`macos_keychain`,
    `tpm2_tss2`, `secret_tool`) with fail-closed `E245_HWKEY_BACKEND_UNAVAILABLE`
    diagnostics when no backend is enabled.
  - Remaining: native external library bindings (`ISURUS_HWKEY_ENABLE_KEYCHAIN`,
    `ISURUS_HWKEY_ENABLE_TPM2`, `ISURUS_HWKEY_ENABLE_SECRET_TOOL`) and Windows
    asymmetric provider support.
- [x] **14. `untrusted[T]` taint tracking for AI/MCP inputs**
  - Network/CLI/file/tool inputs start as `untrusted[str]`/`untrusted[bytes]`;
    cannot reach `Proc` args, `FS.*` paths, `Net.*` URLs, or privileged sinks
    until validated by a function with a `post` contract.
  - Proposed code: `E223_UNTRUSTED_SINK`.
- [~] **15. Side-channel barriers and `--hardened` builds** (`--hardened` zero-oracle + compiler/target-aware flags shipped)
  - Compiler fences/register wipes around secret boundaries; `--hardened`:
    strip contract internals from error output (zero-oracle) and per-build
    randomization of struct field order, enum tags, and internal symbols
    (Moving Target Defense).
  - Shipped (`1916daa`): target- and compiler-aware `--hardened` flags in
    `src/cc.rs` — PIE (`-fPIE`/`-pie`), Full RELRO (`-Wl,-z,relro,-z,now`),
    NX stack (`-Wl,-z,noexecstack`), stack canary, `-U_FORTIFY_SOURCE` +
    `-D_FORTIFY_SOURCE=3` (`=2` fallback), CET `endbr64`
    (`-fcf-protection=full` on x86_64; `-mbranch-protection=standard` on
    aarch64 Linux), `-fzero-call-used-regs=used-gpr`, and opt-in Clang CFI
    (`ISURUS_ENABLE_CFI=1`), preserving `check_native_min_cc` (`E255`).
  - Remaining: default-on CFI and full cross-target MTD parity.

## v1.8 — Use-once resources, input bounds, and AI deception

- [x] **6. Linear / use-once types** (`linear struct` + `E219_USE_AFTER_MOVE` shipped)
  - `linear Nonce`, `linear Asset`: move-only, consumed exactly once, never
    dropped silently — prevents nonce/`k` reuse and double-spend.
  - Proposed code: `E219_USE_AFTER_MOVE`.
- [~] **10. Resource bounds and contract hardening** (bounded C99 parsers + interval prover fallback shipped)
  - Bounded parsing and explicit size limits (`ISURUS_MAX_PARSE_BYTES`,
    `ISURUS_MAX_JSON_DEPTH`, `ISURUS_MAX_CSV_COLS`, `ISURUS_MAX_TOML_LINES`);
    `res[T, E]` / `opt[T]` for external input paths; audited `exit(101)`
    contract traps (confined to `pre`/`post` checks via `isurus_contract_fail`).
  - Static range/refinement checks of simple `pre`/`post` in `isurus check`
    (`E234`–`E236`) and built-in path-sensitive interval/counterexample fallback
    in `isurus prove` when Z3 is unavailable; fuzz evidence.
- [x] **16. First-class honeytokens (`canary[T]`)** (`canary[T]`, `E224_CANARY_SECRET_MIX`, `Deception.Alert` shipped)
  - Separate from `secret[T]`; mixing is rejected
    (proposed `E224_CANARY_SECRET_MIX`); touching a canary fires `Deception.Alert`.
- [x] **17. Honey Encryption (`honey_encrypt` / `honey_decrypt`)** (shipped)
  - Wrong keys yield plausible fake plaintext with `canary[T]` material instead
    of a decryption oracle.
- [~] **18. Adaptive PoW puzzles and low-memory tarpits** (`Deception.Tarpit` + SHA-256 `deception_pow_verify` + bounded tarpit shipped)
  - `Deception.Tarpit`: calibrated client puzzles for automated floods and
    non-blocking byte-drip tarpits.
  - Shipped (`d698a47`): adaptive FIPS 180-4 SHA-256 PoW
    (`isurus_deception_pow_difficulty`, `isurus_deception_pow_issue`,
    `isurus_deception_pow_verify_sha256`, 1.16M H/s) and bounded non-blocking
    tarpit helper.
  - Remaining: async reactor-integrated tarpit scheduling and HTTP middleware
    hooks.
- [x] **19. Capability-isolated multi-stage breadcrumb lures** (`E225_REAL_SECRET_IN_LURE` & `E226_FORBIDDEN_LURE_CAPABILITY` shipped)
  - Declarative stealth lures in `stdlib/deception` ending in a `canary[T]`.
  - Compiler-enforced golden rules: lure handlers cannot accept real `secret[T]`
    (`E225_REAL_SECRET_IN_LURE`) and cannot declare `FS.*`, `Proc`,
    `Crypto.KeyStore`, `Crypto.HardwareKey`, `FFI` (`E226_FORBIDDEN_LURE_CAPABILITY`).

## v1.9 — General-purpose language readiness

Why: beyond security and crypto primitives, everyday applications (CLIs, web
services, parsers, daemons, and bindings to existing C ecosystems) need complete
memory management, abstraction mechanisms, stdlib breadth, debugging, FFI, and
dependency tooling. (Low-level numeric/byte types and bitwise operators are
already tracked under v1.4 item 2.)

- [~] **20. Full memory management coverage** (`check_type_cycles` + immortal static string RC elision + borrowed wrapper unwrap retain / `isurus_str_dec` hardening `#101` shipped; dynamic `str` Perceus RC remaining)
  - Extend Perceus RC and leak-free reclamation beyond `vec[T]` / `map[K, V]` to
    all heap-allocated values (including dynamically constructed `str` from
    concatenation, formatting, and file/network reads; `runtime/isurus_rt.h` still
    uses `malloc` for dynamic strings).
  - Shipped: static reference cycle detection (`check_type_cycles` in
    `src/checker.rs`) alongside DAG cycle checks in module loading
    (`src/loader.rs`) and package resolution (`src/resolver.rs`, `src/lockfile.rs`).
  - Shipped (`75e094b`): `ISURUS_DEFINE_MAP_set` overwrite UAF fix (retain new value
    before decrementing old), `isurus_str_own` wrapping across 15 runtime helpers
    (24 return sites), `is_borrowed_alias` tracking for `.get`/`.at` and `?`, and
    temporary `_dec` cleanup for `map.set`/`vec.push` arguments.
  - Shipped (`02f0ad3`): Perceus immortal static string RC elision (803M ops/s)
    and empty-table atomic fast path (`isurus_str_rc_live_fast` in
    `runtime/isurus_rt.h`).
- [x] **21. First-class functions, closures, and interfaces (traits)** (shipped: `ExprKind::Closure` + `trait`/`impl` with `E229`–`E231`)
  - Shipped: closures (`ExprKind::Closure`) with capability, linear-capture, and
    `Send` spawn checks in `src/checker.rs`.
  - Shipped: `trait` and `impl` declarations with signature/completeness checks
    (`E229_MISSING_TRAIT_IMPL`, `E230_TRAIT_SIG_MISMATCH`, `E231_DUPLICATE_TRAIT_IMPL`).
- [~] **22. Practical standard library** (`str_replace`, `str_split`/`str_join` `#105`, `path_join`, `stdin_read_line`, strict JSON, `regex_match`, `csv_parse_field`, `toml_get`, `CLI`-gated flags `#103`, UTC/ISO-8601 datetime, `SIGINT`/`SIGTERM`, TCP incl. `tcp_connect_timeout` `#104`, durable FS/WAL `#97`, and `epoll`/`kqueue`/`WSAPoll` reactor shipped)
  - Text & serialization: full UTF-8 helpers, string formatting, JSON/CSV/TOML
    parsing & encoding, and regex. (Shipped: strict RFC 8259 JSON validation, typed
    accessors with full escape/surrogate decoding, array access, `json_quote`,
    `json_encode_bool`, `json_array_build`/`json_object_build`, control-char-safe
    `json_escape`, `regex_match`, `csv_parse_field`, and `toml_get`. Remaining:
    CSV/TOML encoders and broader string formatting.)
  - Filesystem & OS: directory traversal, cross-OS path manipulation, streaming
    stdin/stdout, CLI flag parsing, and signal handling (`SIGINT`/`SIGTERM`). (Shipped:
    `args_len`/`args_get`/`cli_flag`/`cli_has_flag` for `--name=value`, `--name value`, and bare flags under
    `CLI` (`#103`; adopted in `benthica/sonar#6`, `benthica/seabox#11`); `stdin_read_line`; `path_join`; `signal_trap_int`/`signal_interrupted`
    handling both `SIGINT` and `SIGTERM`. Remaining: directory traversal and
    streaming stdout.)
  - Networking & time: complete HTTP server routing, raw TCP/UDP and WebSocket
    helpers, datetime/timezone formatting, and async I/O (`epoll`/`kqueue`/`IOCP`)
    so servers scale without spawning one OS thread per connection. (Shipped: pure
    proleptic-Gregorian UTC `time_format_utc`/`time_parse_utc`,
    `time_format_iso8601`/`time_parse_iso8601`, `Clock`-gated `clock_now_ms`/
    `clock_now_s`/`clock_now_ns`, `tcp_listen`/`tcp_connect_timeout`/`tcp_accept_timeout`/
    `tcp_read_timeout`/`tcp_write_all_timeout`/`tcp_close`, and
    `reactor_new`/`reactor_add`/`reactor_del`/`reactor_poll`/`reactor_close`
    backed by `epoll`/`kqueue`/`WSAPoll`. Remaining: timezone conversion,
    HTTP routing, and WebSocket helpers.)
- [x] **23. Debugging, source maps, and stack traces** (`--debug` `-g`/`/Zi`, `#line` source maps, and `.isr` runtime stack traces shipped)
  - Emit C line directives (`#line`) mapping generated C99 back to `.isr` source
    lines and support debug-symbol builds (`-g`).
  - Report readable `.isr` stack traces on contract failures, arithmetic traps,
    and bounds failures; explore DAP/GDB/LLDB integration.
  - Shipped (`75e094b`): statement-level `#line` directives gated by `--debug`
    (`emit_c_with_options`, escaping module names via `c_escape`).
- [~] **24. Safe C FFI (`extern fn`)** (`extern fn` declarations gated by `uses [FFI]` and direct C99 linking shipped)
  - Explicit `extern fn` declarations with safe type marshaling across the C99
    boundary (SQLite, zlib, TLS/crypto libraries, OS/GPU APIs), strictly gated
    by `uses [FFI]`.
  - Keep FFI boundaries visible in `isurus audit` and `isurus.lock` capability budgets.
  - Proposed (`75e094b`): [`docs/superpowers/specs/2026-12-23-ffi-registry-wrappers-and-tiny-cc-design.md`](docs/superpowers/specs/2026-12-23-ffi-registry-wrappers-and-tiny-cc-design.md)
    (scoped `FFI("<id>")`, `[native]` registry `schema = 3`, curated wrappers
    `sqlite`/`tls`/`http2`/`zstd`/`blas`, optional tiny C toolchain `zig`/`tcc`,
    `E254`/`E255`).
- [~] **25. Package management and incremental builds**
  - Git/registry dependency fetching, semver resolution, and content checksums in
    `isurus.lock` alongside existing capability budgets.
    - Shipped (v2.5.1): declarative git dependencies
      `dep = { git = "<url>", tag|branch|rev = "<ref>" }` in `isurus.toml`
      (`tag`/`branch`/`rev` resolve to a pinned 40-hex commit `rev`; annotated and
      lightweight tags supported); fetch into project-local `.isr/deps/<name>`
      using `git` argument vectors (no shell); pin `git`/`rev`/`reference` plus
      deterministic SHA-256 content `checksum = "sha256:..."` (sorted relative
      paths + bytes, pure-Rust SHA-256) in `isurus.lock`; offline `isurus lock` /
      `isurus lock --check` reuse and verify the cached checkout; tampering reports
      `E249_PKG_CHECKSUM_MISMATCH` (legacy lockfiles without `checksum` remain
      readable); `isurus build` / `isurus check` preflight-verify `isurus.lock` when
      present; `[dep_caps]` budgets (`E214`) apply to fetched git deps too.
    - Shipped (v2.7): Git-backed package registry with immutable reviewed
      per-version records (`packages/<name>/<version>.toml`), local-directory
      registry support for development/CI, `{ version = "<semver range>" }`
      registry dependencies (optional `registry = "<url-or-dir>"`), SemVer 2.0
      parsing/precedence/ranges (`^`, `~`, wildcards, comparators, AND,
      prerelease opt-in), deterministic backtracking resolution with lock-pin
      preference, transitive package graph persisted in `isurus.lock`, verified
      `.isr/packages/<name>/<version>` cache, offline `isurus fetch` restore,
      scoped package import injection into the loader (`E250_PKG_IMPORT_AMBIGUOUS`),
      solver diagnostics (`E251_PKG_SOLVE_FAILED`), `[dep_caps]` enforcement on
      every loaded package module, and seed packages (`web_health`,
      `json_snapshot`).
    - Shipped (v2.7): signed registry provenance. `isurus keygen` creates an
      ML-DSA-65 keypair at `~/.isr/keys/mldsa65.key`; `isurus publish` writes an
      immutable `schema = 2` record with a `[signature]` section over the exact
      record body and verifies it before writing; `isurus registry verify
      [--require-signature]` validates an index (used by central-registry CI).
      The central index lives at `github.com/benthica/registry`.
    - Remaining: package yank workflow, and namespaced/multi-version package
      support.
  - Incremental module compilation / build caching and single-command
    cross-compilation targets.
    - Shipped: project-local `.isr/cache/` build cache keyed by SHA-256 over
      compiler version, root + imported module sources, path dependency trees,
      `isurus.toml`/`isurus.lock` content, effective policy, build flags
      (`--release`/`--hardened`/`--debug`), target triple, and output path;
      cache hits copy the cached binary atomically and skip C compilation
      (`isurus: cached build -> <out>` on stderr); temp-then-rename writes; disable
      with `--no-cache` or `ISURUS_NO_CACHE=1`.
    - Remaining: per-module incremental C compilation, content-addressed cache
      eviction/GC, and a single-command multi-target cross-compilation matrix
      (`--target` already supports one triple per invocation).

## v2.0 — AI-native, ML integration, and bounded autonomy

Why: make AI and ML first-class citizens inside Isurus programs while letting AI
operate autonomously 90–99% of the time within compiler-verified boundaries —
reserving human attention for high-impact goals, policies, and out-of-bounds
escalations rather than constant manual approvals.

- [x] **26. Typed AI inference & contract-checked outputs (`ai_infer`)** (shipped: `ai_infer` returns `res[untrusted[str], str]`, `E223` sink guard + `E216` secret prompt guard)
  - Invoke local or remote models with a Isurus `struct`/`enum` as the target output
    type; the compiler generates the structured schema and validates `post`
    contracts automatically, returning `res[T, AiError]`.
  - Model outputs enter as `untrusted[T]` by default so prompt-injected or
    hallucinated data cannot reach privileged sinks (`Proc`, `FS.Write`, `Net.*`)
    without passing a contract-verified validator; `secret[T]` values cannot flow
    into external prompts without explicit `declassify`.
- [x] **27. AI capabilities, model allowlists, and cost/token budgets** (shipped: `AI.Infer`, `AI.Embed`, `AI.Tool`, `isurus.toml` `[ai]`, `E227_AI_POLICY_EXCEEDED`)
  - Add `AI.Infer`, `AI.Embed`, and `AI.Tool` capabilities separate from raw
    `Net.Http`/`Net.Https`.
  - Enforce `allow_models`, `local_only`, `max_tokens`, and `max_cost` policies
    in `isurus.toml` and `isurus.lock` (proposed `E227_AI_POLICY_EXCEEDED`).
- [x] **28. Native ML tensors & local inference bridge** (shipped: `f32`, shaped `tensor[T, ...]` with static shape checks, tensor/matmul ops, `ai_embed`, `ml_dot`, `ml_cosine_sim`, and `extern fn` C99 bridge)
  - Add numeric/tensor primitives (`f32`, shaped `tensor[T]` with static/checked
    dimensions) and safe C99 FFI bindings for local ML runtimes (e.g. ONNX
    Runtime, `llama.cpp`, SIMD/GPU kernels) without heavy Python glue.
- [x] **29. Risk-tiered bounded autonomy (`Full Auto` → `Guarded Auto` → `Escalate`)** (shipped: `Human.Approve`, `human_approve`, `autonomy_budget_check`)
  - **Level 0 (Full Auto)**: pure logic, scoped reads, bounded `AI.Infer`, and
    automated `isurus check --ai` / `isurus test` / `isurus fuzz` self-repair run to
    completion without interrupting humans.
  - **Level 1 (Guarded Auto)**: side-effecting actions within `isurus.toml` quotas
    and `pre`/`post` bounds (e.g. scoped file edits, allowlisted APIs, spend
    caps) execute autonomously with structured audit logging and automatic
    rollback on contract/runtime failure.
  - **Level 2 (Escalate via `uses [Human.Approve]`)**: pause and present a
    concise semantic summary (diff, capabilities, impact) to a human *only* when
    an action exceeds autonomous quotas, requests new capabilities, or touches
    irreversible critical resources.
- [x] **30. Self-healing agent loops & automatic fallback** (shipped: `ai_infer_retry` with fallback model + retry budget)
  - Built-in policy-driven retry/self-repair (`max_retries`, `max_steps`,
    `timeout`, fallback to secondary/local model) when an AI call violates its
    output schema or `post` contract — keeping autonomous workflows running
    without stalling on transient model errors.
- [x] **31. Automated verification & capability-safe auto-approval** (shipped: `isurus audit --diff --autonomy-gate`)
  - Extend `isurus audit --diff` + `isurus test` + `isurus fuzz` with a machine-readable
    autonomy gate: changes produced by AI that add zero new capabilities,
    preserve existing contracts, and pass tests/fuzzing can auto-approve and
    ship without manual line-by-line review.
- [x] **32. Compiler-assisted context packing (`isurus mcp` + minimal exact context)** (shipped: `isurus context` + 9th MCP tool `isurus_context_pack`)
  - Add a context-packing endpoint in `isurus mcp` and CLI that emits the minimal
    exact slice of signatures, types, contracts, and diagnostic patches needed
    for an AI agent to implement or repair a target function in one pass.

## v3.1 — Performance, Ecosystem FFI, and Deterministic GPU Kernels

Baseline: `isurus 3.0.0` (`benthica/isurus`, `main` @ `fb228c4`, `Cargo.toml` / `README.md`). All v3.1 work preserves
zero external Rust crate dependencies, strict ISO C99 runtime compatibility,
backward-compatible `1.x`–`3.x` syntax/schemas, and `--ai` JSON diagnostics.

Legend: `[x]` shipped · `[~]` partially shipped · `[ ]` planned

> **Diagnostic code allocation (proposed):** Existing codes run through
> `E260_TRAIT_BOUND_NOT_SATISFIED`. v3.1 proposes `E261`–`E272`; finalize and
> document each in `SPEC.md` before release.

---

### Track 1 — Memory Discipline, Portable SIMD, and Source-Level Debug Fidelity

Goal: eliminate avoidable retain/release traffic in hot loops, unlock
allocation-free embedded/kernel compilation, vectorize `f32`/`bytes` kernels
in strict ISO C99, and produce full DWARF/source-map debug fidelity.

#### 1.1 Perceus Borrow Inference (`borrow` / RC elision)
- [ ] Infer read-only borrow parameters in `src/checker.rs` and lower to
  no-retain/no-release calls in `src/codegen.rs`, extending the existing
  immortal static string RC elision (`runtime/isurus_rt.h`) and
  `is_borrowed_alias` tracking.
- [ ] Preserve leak-free reclamation and COW uniqueness checks for `vec[T]`,
  `map[K, V]`, and dynamic `str`.
- [ ] Reject escaping borrows or storing borrowed aliases inside owned structs
  (`E261_BORROW_ESCAPE`).

#### 1.2 `#[no_heap]` Attribute & Allocation-Free Verification
- [ ] Add `#[no_heap]` function/module attribute verified statically across the
  transitive call graph: reject `vec_new`, `map_new`, dynamic `str` concat/fmt,
  and heap-allocating stdlib calls (`E262_HEAP_ALLOC_IN_NO_HEAP`).
- [ ] Emit zero `malloc`/`calloc`/`realloc` calls in generated C99 for
  `#[no_heap]` translation units; support link-time guard
  (`-DISURUS_NO_HEAP=1`).

#### 1.3 Portable SIMD Intrinsics (ISO C99 Backend)
- [~] Shipped (`fb228c4`): `runtime/isurus_simd.h` with UBSan-clean `isurus_vec4i`
  wrapping arithmetic (routes `add`/`sub`/`mul`/`fma`/`hsum` through `isurus_vec4u`
  via `memcpy`), verified in CI under ASan/UBSan/LSan across default,
  `-DISURUS_SIMD_SCALAR -pedantic-errors`, and `-march=native` modes
  (`bench/test_simd_adv.c`).
- [ ] Lower fixed-width vector ops (`simd_f32x4`, `simd_dot_f32`,
  `simd_axpy_f32`, `simd_eq_bytes`) to architecture-guarded C99 kernels:
  AVX2 (`__AVX2__`), SSE2 (`__SSE2__`), ARM NEON (`__ARM_NEON`), and a
  deterministic portable scalar fallback (`-O2`, strict IEEE 754 order).
- [ ] Keep `secret[T]` / `bytes[N]` comparisons constant-time (`ct_eq`) even
  when SIMD-accelerated (`E263_SIMD_UNSUPPORTED_TYPE`).

#### 1.4 `#line` DWARF Source Maps & Debugger Parity
- [ ] Extend statement-level `#line` emission (`--debug` / `-g` / `/Zi`) to
  expressions, match arms, contract traps (`pre`/`post`), and macro/monomorphized
  generics so GDB/LLDB/WinDbg resolve exact `.isr` line numbers.
- [ ] Emit runtime `.isr` symbol mapping table for contract (`101`), bounds
  (`102`), and checked arithmetic (`106`) stack traces with bounded compile-time
  and binary-size overhead.

#### Track 1 Exit Criteria & Benchmark Targets
| Metric | Baseline (`v3.0.0`) | Target (`v3.1.0`) | Measurement |
| :--- | :--- | :--- | :--- |
| Borrowed-call RC traffic (hot loop) | Retain/release per call | **0** RC ops on inferred borrows | Codegen AST/C99 count + ASan/LSan |
| `#[no_heap]` dynamic allocations | Unchecked | **0** `malloc`/`calloc`/`realloc` symbols | `nm` / link guard + `E262` negative tests |
| SIMD vs scalar `f32` dot-product (`1M` elems) | `1.0x` (scalar) | **≥ 2.5x** speedup (x86_64 AVX2/SSE2) | `bench/bench_v31_perf.py` (parity `< 1e-3`) |
| `#line` + `-g` compile-time overhead | Unmeasured | **≤ +25%** wall time vs baseline C99 | `bench/bench_v31_perf.py` |
| `#line` runtime overhead | Unmeasured | **≤ +2%** hot-loop time | `bench/bench_v31_perf.py` |
| DWARF line resolution (`gdb`/`lldb`) | Statement-level only | **100%** trap sites map to `.isr:line` | Integration test suite |

---

### Track 2 — Ecosystem FFI, Zero-Supply-Chain Registry, and MCP/LSP v3.1

Goal: make C library onboarding deterministic, remove ambient supply-chain risk
from package resolution, and bring AI-agent tooling (`mcp`/`lsp`) to full
v3.1 parity.

#### 2.1 `isurus bindgen` (Safe C Header → `.isr` Extern Bindings)
- [ ] Pure-Rust C99 header subset parser (structs, enums, typedefs, function
  prototypes) emitting capability-gated `extern fn ... uses [FFI("<id>")]`
  bindings with `isurus.toml` `[native]` metadata.
- [ ] Reject unsafe variadic/raw-pointer signatures without explicit wrapper
  annotation (`E264_BINDGEN_UNSAFE_SIG`).
- [ ] Deterministic output formatting (`isurus fmt`-clean) verified by snapshot
  tests.

#### 2.2 Zero-Supply-Chain Registry Hardening
- [ ] Enforce mandatory ML-DSA-65 signature verification on `isurus lock` /
  `isurus fetch` by default (`--require-signature` becomes default; explicit
  `--allow-unsigned-dev` escape hatch for local dev indexes only).
- [ ] Add package yank records (`yanked = true` in `packages/<name>/<version>.toml`),
  reproducible content-addressed tarball/tree checksums (`sha256:...`), and
  offline air-gap mirror mode (`--offline`, `E265_REGISTRY_YANKED`,
  `E266_REGISTRY_SIGNATURE_REQUIRED`).
- [ ] Lock `[dep_caps]` budgets transitively so newly introduced FFI or network
  capabilities fail closed at `isurus check` (`E214_DEPENDENCY_CAP_EXCEEDED`).

#### 2.3 MCP & LSP v3.1 Tooling Upgrades
- [ ] Extend `isurus mcp` (16 tools → 17 tools): add `isurus_bench_summary`
  while keeping `isurus_check` p50 latency sub-2ms on
  small/medium files.
- [ ] Extend `isurus lsp`: inlay hints for inferred borrows / `uses [...]`
  capabilities, quick-fix code actions for `E204`/`E221`/`E261`/`E262`, and
  workspace-wide `goto-def` across locked registry packages.

#### Track 2 Exit Criteria & Benchmark Targets
| Metric | Baseline (`v3.0.0`) | Target (`v3.1.0`) | Measurement |
| :--- | :--- | :--- | :--- |
| `isurus bindgen` header coverage | Manual `extern fn` | **100%** of curated `sqlite`/`zstd`/`blas` prototypes | Golden snapshot tests |
| Registry signature enforcement | Opt-in flag | **Default-on** ML-DSA-65 + yank rejection | `isurus registry verify` + `E265`/`E266` |
| `isurus check` CLI latency (small/med/large) | `1.54 / 2.63 / 23.55 ms` | **≤ 2.0 / 3.5 / 25.0 ms** (no regression) | `bench/bench_v31_perf.py` |
| `isurus mcp` `isurus_check` p50 | `0.35 / 1.52 / 7.99 ms` | **≤ 0.5 / 2.0 / 9.0 ms** | `bench/self_repair_bench.py` |
| AI self-repair 1-round rate | `10/10 (100%)` | **10/10 (100%)** (no regression) | `bench/self_repair_bench.py` |

---

### Track 3 — `--target wgsl` and Shoal Deterministic GPU Kernels

Goal: compile pure, `#[no_heap]` tensor/compute kernels to WebGPU Shading
Language (WGSL) with deterministic floating-point semantics and capability
isolation, powering `benthica/shoal`.

#### 3.1 `--target wgsl` Compiler Backend
- [ ] Emit standalone WGSL compute shaders (`@compute @workgroup_size(...)`)
  from pure (`uses []`), `#[no_heap]` Isurus kernels with static array/tensor
  bounds.
- [ ] Reject capabilities (`IO`, `FS.*`, `Net.*`, `FFI`), dynamic heap types,
  and recursion inside WGSL targets (`E267_WGSL_FORBIDDEN_CAPABILITY`,
  `E268_WGSL_DYNAMIC_ALLOC`, `E269_WGSL_RECURSION`).
- [ ] Validate generated WGSL syntax and binding layouts deterministically in
  pure Rust (zero external shader compiler dependency).

#### 3.2 Shoal Deterministic GPU Kernels
- [ ] Provide deterministic fixed-order reduction semantics (pairwise/tree
  reduction with explicit workgroup barrier order) so CPU C99 and GPU WGSL
  kernels agree within documented IEEE 754 tolerance (`<= 1e-5` relative error
  for `f32` matvec/relu/scale/sum).
- [ ] Integrate BLAKE2b-256 checkpoint hashing over kernel outputs in
  `benthica/shoal` companion PR so GPU runs remain auditable and reproducible.
- [ ] Emit capability-isolated host dispatch stubs (`uses [GPU.Compute]` proposed;
  `E270_GPU_BINDING_MISMATCH` on buffer/shape mismatch).

#### Track 3 Exit Criteria & Benchmark Targets
| Metric | Baseline (`v3.0.0`) | Target (`v3.1.0`) | Measurement |
| :--- | :--- | :--- | :--- |
| WGSL codegen validity | N/A | **100%** pass built-in validator + `naga-cli`/`tint` CI smoke | `tests/wgsl_*.rs` |
| CPU ↔ WGSL numerical parity (`f32`) | N/A | Max relative error **≤ 1e-5** on matvec/relu/sum | Shoal parity suite |
| Determinism across repeated runs | N/A | **Bit-identical** BLAKE2b-256 checkpoint hash | Shoal checkpoint test |
| Forbidden op rejection | N/A | **100%** rejected (`E267`–`E270`) | Negative checker tests |

---

### Cross-Track Release Gates (`v3.1.0`)

- [ ] **Zero external Rust crate dependencies** (`Cargo.toml` `[dependencies]` empty).
- [x] **Strict ISO C99 runtime & `isurus_simd.h` UBSan fix (`fb228c4`)**: passes
  `-Wall -Wextra -Werror` with ASan/UBSan/LSan (all 3 SIMD modes).
- [x] **Z3 contract proof CI gate (`fb228c4`)**: Ubuntu CI installs `z3` and runs
  `isurus prove examples/contracts.isr`.
- [ ] **WGSL shader CI gate**: add `naga-cli` (and/or `tint`) smoke validation
  for `--target wgsl` generated shaders (`tests/wgsl_*.rs`).
- [ ] **Cross-platform CI green** on Linux, macOS, and Windows (4-OS matrix).
- [ ] **Benchmarks archived**: `bench/self_repair_bench.py`,
  `bench/backend_parity_bench.py`, and `bench/bench_v31_perf.py` results
  recorded without regression vs `v3.0.0`.
- [ ] **Lockstep ecosystem check (`ENGINE.md`)**: companion PRs/checks green
  across `benthica/shoal` (Track 3 WGSL kernels), `benthica/sonar` (Track 1
  SIMD/borrow + Track 2 registry), `benthica/seabox` (`#[no_heap]` + MCP v3.1),
  and `benthica/registry` (signature enforcement & yank records).
- [ ] **Docs & spec sync**: `SPEC.md` documents `E261`–`E270`, `README.md`
  version bumped to `v3.1.0`, `CHANGELOG.md` updated.

### v3.1 All 10 Integration Tracks (`agent_01`–`agent_10`)

| Agent | Track | Primary Artifact(s) | Scope / Target Repo |
| :--- | :--- | :--- | :--- |
| `agent_01` | Track 1 | `perceus_opt.rs` | Perceus borrow inference & RC elision (`benthica/isurus`) |
| `agent_02` | Track 1 | `no_heap.rs` | `#[no_heap]` / `@no_heap` static allocation-free check (`benthica/isurus`) |
| `agent_03` | Track 1 | `isurus_simd.h`, `simd.rs`, `test_simd.c` | Portable C99 SIMD intrinsics; UBSan `vec4u` fix shipped in `fb228c4` (`benthica/isurus`) |
| `agent_04` | Track 1 | `line_map.rs` | `#line` DWARF source maps & debugger parity (`benthica/isurus`) |
| `agent_05` | Track 2 | `bindgen.rs` | `isurus bindgen` safe C99 header → `.isr` extern bindings (`benthica/isurus`) |
| `agent_06` | Track 2 | `verify_registry.py`, `validate.yml`, `PROVENANCE.md` | Zero-supply-chain registry hardening & ML-DSA-65 enforcement (`benthica/registry`) |
| `agent_07` | Track 2 | `mcp_v31_tools.rs`, `lsp_v31_hints.rs` | MCP v3.1 tools & LSP inlay hints / quick-fixes (`benthica/isurus`) |
| `agent_08` | Track 3 | `codegen_wgsl.rs` | `isurus build --target wgsl` backend (`benthica/isurus`) |
| `agent_09` | Track 3 | `gpu_kernels.isr`, `verify_wgsl_parity.py`, `wgsl/` | Shoal deterministic GPU kernels & CPU↔WGSL parity (`benthica/shoal`) |
| `agent_10` | Cross-Track | `v31_roadmap_section.md`, `bench_v31_perf.py`, `INTEGRATION.md` | `ROADMAP.md`/`ENGINE.md` integration & v3.1 perf bench (`fb228c4`, `benthica/isurus`) |

---

## Later — tooling and execution

- [~] Cranelift fast dev backend (spec:
  [`docs/superpowers/specs/2026-12-23-cranelift-backend-design.md`](docs/superpowers/specs/2026-12-23-cranelift-backend-design.md)):
  - Shipped (`77aad63`): standalone `tools/isurus-cranelift/` YDIR v1 validator
    (zero root crate deps, 15/15 CLI cases, exit `75` fallback to C99 backend).
  - Remaining: enabling `cranelift-*` crates for live JIT lowering and
    automatic `--backend <auto|cranelift|c99>` routing.
- [x] Tooling latency baseline (verified on `feat/mega-swarm-all`):
  - `isurus check` (debug): `1.54 ms` small / `2.63 ms` medium / `23.55 ms` large.
  - `isurus mcp` `isurus_check` (p50): `0.35 ms` small / `1.52 ms` medium / `7.99 ms` large.

---

## Shipped in `v3.3.1` (2026-12-26)

- `[x]` **Safety fix**: atomic reference counts for `str` shared with `let t = spawn f(s)`; `E215` on that form too.
- `[x]` **Recursive types** through `vec[...]` and `map[K, ...]`.
- `[x]` **Everyday syntax**: element assignment, `sort`, `sort_by`, `+=`, `const`, `if` expressions, `insert`, `remove`, slices.
- `[x]` **Performance**: hash-indexed `map[K, V]`; release builds without call-stack bookkeeping.

---

## Shipped in `v3.3.0` (2026-12-26, `533c08d`, PRs #192–#201)

All Wave 16–17 production parity tracks have shipped in **`v3.3.0`**:
- `[x]` **First-Class `extern "C"` C FFI Interop (PR #197)**: `extern "C"`, `opaque type`, `#[repr(C)]`, `#[link(...)]`, `isurus bindgen` v2, `0.92x–0.97x` C99 parity.
- `[x]` **Async I/O C10K+ Reactor, Live HTTP/2 & Live TLS 1.3 (PR #194–#196, #198)**: `epoll`/`kqueue`/`WSAPoll` (`219.5k req/s` @ 10K idle), Live H2/TLS 1.3 (`81.6k req/s`), WS/SSE hub, zero-drop graceful shutdown, zero-leak soak + fault injection.
- `[x]` **DX, Native DAP Debugger & Pure-Rust WASM/WASI (PR #193)**: `fmt`, `doc`, `bench`, `dap`, GDB/LLDB Pretty Printers v2, `wasm32-wasi`/`wasm32-browser` + offline Playground.
- `[x]` **Ecosystem, Multi-Package Workspaces & Cross-Compilation (PR #192, #198)**: `isurus build --workspace`, 9 cross-compile target aliases + Managed Zig 0.13.0, 6 ML-DSA-65 signed core packages.
- `[x]` **Crypto Audit Hardening & Cross-Language Parity (PR #198)**: RFC 9106 `ISURUS_ARGON2_ID` default + `docs/CRYPTO_AUDIT_PACKAGE.md`, 5-workload `bench/CROSS_LANG.md` (`str_len` 0.69x Rust, `collatz` 1.02x C99).

## Main-Product Readiness Roadmap (Post-`v3.2.0` Archive)

Already shipped on `main` through `PR #148` (`6036b92`, latest published tag
`v3.2.0` @ `c738dd4`): `while ... invariant` inductive SMT proofs (`base_case`,
`inductive_step`, `exit_condition`), `capabilities` + `[provenance]` in signed
publish records, `isurus cap-diff` (including `--old-record`/`--new-record`),
fast thread-safe `isurus_str_len` (`5.50× → 1.76×` vs Rust, `2.08×` faster than
C99 `strlen`), core backend packages (`http_router`, `http_guard`,
`http_client`, `json_codec`, `json_snapshot`, `obs_log`, `db_migrate`,
`env_config`, `openapi`, `ffi_sqlite`, `ffi_postgres`),
`examples/api_service_kit/`, and the `db-integration` CI job (`postgres:16-alpine`
+ SQLite).

The 20 items below track what remains before Isurus reaches main-product parity
with established systems and backend ecosystems (do **not** bump versions or
publish releases until these core milestones are ready and explicitly requested).

### Phase A — Runtime, Benchmarks & Live DB
- [ ] **1. HTTP/JSON load benchmark:** measure req/sec, p50/p99 latency, and RAM
  under concurrent load vs Rust Axum, Go `net/http`, and C99.
- [ ] **2. Close remaining CPU gaps:** narrow `str_len` (`1.76×` vs Rust) and
  `collatz` (`~1.46×–1.55×` vs Rust from checked `3*n+1` and `steps+1`).
- [ ] **3. Live `.isr` → SQLite / Postgres FFI end-to-end CI test:** execute
  `sqlite_open`/`pg_connect`, insert, query, and close inside CI (beyond
  `verify.sh` and CLI checks).
- [ ] **4. DB connection pool, async DB driver, and Redis client.**

### Phase B — Backend Ergonomics & Protocols
- [ ] **5. Typed JSON serde:** automatic struct ↔ JSON derivation instead of
  manual `json_codec` encoding/decoding.
- [x] **6. Seamless cross-package imports:** let `examples/api_service_kit/`
  import `http_router`, `http_guard`, `obs_log`, `openapi`, and `env_config`
  directly instead of single-file bundling.
- [x] **7. JWT verification:** HMAC and Ed25519 verification extending
  `packages/http_guard`.
- [ ] **8. HTTP/1.1 keep-alive / chunked, HTTP/2, and native TLS** verified
  under load testing.
- [ ] **15. Web & streaming protocols:** full WebSocket client/server, SSE,
  multipart uploads, cookies/sessions, gRPC/Protobuf, and OpenTelemetry
  distributed tracing.
  - [~] `packages/sse`, `packages/multipart`, and `packages/session_manage`
    shipped with package tests; WebSocket, gRPC/Protobuf, and live OTel
    exporter remain.

### Phase C — Ecosystem, Supply Chain & Package UX
- [ ] **9. Re-sign `benthica/registry` `0.3.0.toml` (`shoal`/`sonar`)** with
  the maintainer `ML-DSA-65` private key (replacing legacy `0.2.0.toml`).
- [ ] **10. External onboarding tooling:** `benthica/setup-isurus` GitHub
  Action, `benthica/homebrew-tap`, `curl | sh` installer, and Tree-sitter
  grammar for Neovim/Zed/Helix.
- [ ] **16. Enterprise supply-chain & build security:** CycloneDX/SPDX SBOM,
  reproducible cross-OS builds, key rotation/revocation UX, and DoS/OOM
  resource limits.
- [ ] **17. Complete package manager UX:** `isurus add`, `isurus update` with
  automatic `cap-diff` warning, `isurus remove`, workspaces, and private
  registry mirror support.

### Phase D — Compiler, Verification, Diagnostics & Parity
- [ ] **11. Production async/concurrency runtime:** work-stealing scheduler,
  timers, cancellation, backpressure, and graceful shutdown.
  - [~] Channel timeout/cancel-aware operations (`chan_send_timeout`,
    `chan_recv_timeout`, `chan_send_cancel`, `chan_recv_cancel`) shipped and
    tested in `tests/async_channels.rs`; full work-stealing scheduler and
    graceful shutdown remain.
- [ ] **12. Debugger, stack trace & crash diagnostics:** Linux/macOS dSYM/Windows
  PDB line maps, GDB/LLDB pretty-printers, heap profiler, and continuous
  fuzzing for parser/checker/HTTP/JSON.
- [ ] **13. Compile speed & incremental build:** cross-module caching, reduce
  `str_*` compile time (from `~140–218 ms` vs C99 `~45–63 ms`), and
  differential testing.
- [ ] **14. Formal verification expansion:** `invariant` on `for` loops, nested
  loops, multiple invariants per loop, function calls in contracts, and
  `vec`/slice axioms.
  - [~] Multiple `invariant` clauses per loop and inductive proofs for integer
    range `for` loops (`a..b` / `a..=b`) shipped with CLI tests
    (`tests/prove_for_range.rs`); nested loops, `vec` loops, and broader
    contracts remain.
- [ ] **18. Formal language spec & stability guarantee:** complete language
  reference, error code catalog, SemVer/breaking-change, and deprecation policy.
- [ ] **19. Full cross-platform parity:** CI tests for `ffi_sqlite`,
  `ffi_postgres`, reactor, and line maps on macOS and Windows (not only Linux).
- [ ] **20. Docs site, web playground & real production dogfooding app.**

### Post-Wave S Live Status Snapshot (`f13342a`, PRs `#150`–`#166`)

Synced against `main` after Waves A–S (`f13342a`). All 20 roadmap bullets above are preserved verbatim; status codes: `[x]` shipped · `[~]` partial · `[ ]` blocked/external.

| # | Item | Status | Evidence (Paths / PRs) | Honest Remaining Blocker(s) |
| ---: | :--- | :---: | :--- | :--- |
| 1 | HTTP/JSON load benchmark | `[~]` | `bench/http_load_bench.py`, `bench/HTTP_BENCH.md`, `bench/merge_http_bench.py`, `.github/workflows/http_bench.yml`, `bench/http_baselines/` (`#150`–`#152`); archived Windows/MSVC matrix `bench/http_baselines/windows_msvc_results.json` (isurus keep-alive+close, rust-std, go-nethttp) recorded in `HTTP_BENCH.md` §3 | C99 baseline (POSIX sockets) and RSS sampling unavailable on Windows; keep-alive baselines for rust/go (both force `Connection: close`); `http_bench.yml` calls a matrix interface that `http_load_bench.py` does not implement yet |
| 2 | Close remaining CPU gaps | `[~]` | `bench/COLLATZ_BRANCH_REPORT.md`, `bench/I64_SELECT_REPORT.md` (`isurus_i64_select` XOR-mask `cmov`, `#152`), `str_len` (`#150`) | Checked-overflow trap overhead (`3*n+1`, `steps+1`, ~13.6 ms gap vs Rust) and remaining `str_len` gap |
| 3 | Live `.isr` → SQLite / Postgres E2E CI | `[x]` | `.github/workflows/ci.yml:227-281` (`db-integration` w/ `postgres:16-alpine` + SQLite), `packages/ffi_{sqlite,postgres}/verify.sh` OS-aware (`#148`, `#150`, `#162`) | Linux-only in `db-integration`; macOS/Windows parity tracked in #19 |
| 4 | DB pool, async DB driver & Redis client | `[~]` | Pure 0-cap packages: `packages/db_{pool,async,retry,tx,health}`, `packages/sql_builder`, `packages/redis_{client,resp3,cache}` (`#150`); live Redis TCP E2E `packages/redis_client/test_redis_live_e2e.isr` (PING/SET/GET/DEL, verified locally against a RESP stub) wired to a `redis:7-alpine` service in the `db-integration` CI job | Live networked async DB driver E2E against Postgres in CI |
| 5 | Typed JSON serde | `[x]` | `docs/audits/phase_b05_{json_derive_spec,opt_res_rc_audit,opt_res_rc_plan}.md`, `#[derive(Json)]` E2E (`src/ast.rs`, `src/parser.rs`, `src/checker.rs`, `src/codegen_c.rs`, `#163`–`#165`, `5965cd1`), `tests/derive_json.rs` (scalars incl. `u8`/`u32`/`u64`/`f32`, nested structs, `enum` unit & payload variants, `opt[T]`, `vec[T]`, `vec[vec[T]]`, `vec[opt[T]]`, `opt[Named]`, `map[str, V]`, null handling and error paths), `tests/test_derive_json_fuzz.c` (173/173 checks, 1,000 PRNG fuzz inputs), `ISURUS_DEFINE_OPT_RC`/`ISURUS_DEFINE_RES_RC` emit (`runtime/isurus_rt.h`, `src/codegen_c.rs`), `examples/v33_ergonomics_serde.isr`, `packages/json_codec` (`#151`, `#152`) | Done |
| 6 | Seamless cross-package imports | `[x]` | `src/loader.rs` `E263_SYMBOL_CONFLICT` + `SPEC.md:302` (`#156`, `#157`); `examples/appsec_pipeline_kit/` wired to `sbom_manifest` & `password_policy` (`#159`, `#160`); `examples/api_service_kit/` now imports `http_router`, `http_guard`, `obs_log`, `openapi` and `env_config` directly via `isurus.toml` + `isurus.lock` | None |
| 7 | JWT verification | `[x]` | `docs/audits/phase_b07_jwt_crypto_plan.md` (`#164`), `isurus_hmac_sha256` (`runtime/isurus_rt.h:3078`, `tests/test_hmac_sha256.c` 5/5 RFC 4231 vectors, `#165`), strict `isurus_base64url_{encode,decode}` (`#165`), `isurus_jwt_verify_hs256` (`tests/test_jwt_hs256.c` 26/26, `#166`), Ed25519 JWT verifier test on vendored `monocypher` (`tests/test_jwt_ed25519.c` 17/17, `#166`), `packages/{jwt_policy,auth_claims,http_guard}`, `.isr` builtins `hmac_sha256` / `hmac_sha256_b64url` / `base64url_encode` (`tests/integration.rs::v32_hmac_sha256_and_base64url_builtins`, RFC 4231 case 2), `base64url_decode` / `hmac_sha256_verify_b64url` / `ed25519_verify_b64url` (`tests/integration.rs::v32_base64url_decode_and_jwt_signature_verify`, RFC 8032 vector 1), shared `runtime/isurus_ed25519.h`, `http_guard::{verify_jwt_hs256,verify_jwt_ed25519,verify_bearer_jwt_*}` (8/8 package tests) | Done |
| 8 | HTTP/1.1 keep-alive/chunked, HTTP/2 & TLS | `[~]` | Keep-alive (`#151`, `#152`), 9 HTTP/JSON bug fixes + `%25` (`#160`), `tests/test_http_parse_fuzz.c` in CI (`.github/workflows/ci.yml:205-206`, `#161`), `docs/audits/phase_b08_http2_tls_plan.md` (`#164`), `MSG_NOSIGNAL` send guards (`runtime/isurus_rt.h:4601,8107,8195`, `#165`), `isurus_reactor_mod` (`#165`, `tests/test_reactor_mod.c` 31/31 `#166`), `ISURUS_HTTP_MAX_HEADERS` + `isurus_http_has_cl_te_conflict` (`tests/test_http_cl_te.c`, `#166`), `packages/ffi_tls` | HTTP/2, chunked load testing, and load-tested native TLS (`ffi_tls`) |
| 9 | Re-sign `benthica/registry` `0.3.0.toml` | `[ ]` | Not in this repo (external `benthica/registry`) | Maintainer `ML-DSA-65` private key signing in external registry repo |
| 10 | External onboarding tooling | `[~]` | `install.sh` w/ Windows zip (`#161`, `#163`), `.github/actions/setup-isurus/action.yml` w/ Windows zip (`#162`, `#163`), `editors/vscode/{language-configuration.json,syntaxes/isurus.tmLanguage.json}` (`#163`), `editors/tree-sitter-isurus/` (`#162`), `packaging/homebrew/{isurus.rb,README.md}` (`#164`), `.github/workflows/winget.yml` | Publishing external `benthica/setup-isurus` & `benthica/homebrew-tap` repos and editor registry listings |
| 11 | Production async/concurrency runtime | `[~]` | `epoll`/`kqueue`/`WSAPoll` reactor + `isurus_reactor_mod` (`runtime/isurus_rt.h`, `#165`), reactor status/v2 (`#152`, `#153`), explicit CI reactor step (`.github/workflows/ci.yml:51-58`, `#162`), `docs/audits/phase_d11_runtime_concurrency_spec.md` (`#164`), `isurus_mono_ms`/`isurus_deadline_expired` (`#165`), thread-safe `isurus_cancel_token` (`tests/test_cancel_token.c`, `#166`) | Work-stealing scheduler, `.isr`-exposed timers, cancellation, backpressure, graceful shutdown |
| 12 | Debugger, stack trace & crash diagnostics | `[~]` | `src/line_map.rs` (Linux DWARF), `asan-ubsan-lsan` CI fuzzers (`test_json_get_fuzz.c`, `test_strbuf_fuzz.c`, `test_http_parse_fuzz.c`; `#153`, `#159`, `#161`) | macOS dSYM / Windows PDB line-map E2E tests, GDB/LLDB pretty-printers, heap profiler, parser/checker fuzzing |
| 13 | Compile speed & incremental build | `[~]` | `docs/audits/phase_d13_{compile_latency,rt_obj_cache_spec,wave_o_bench,v32_bloat_audit}.md` (`#159`, `#162`–`#164`), gated stdlib wrappers `-56.0%` C size on `str_heavy` (`#160`), dev `-O1` (`#161`), `str_heavy` dev build `238.50 → 139.92 ms` (`-41.3%`, `#163`), `v32_rest_api.c` dead-section decoupling (`-1,200 L` / `-44,384 B` / `-17.4%`, `#165`), `docs/audits/phase_d13_wave_r_bench.md` (`#166`) | Precompiled `isurus_rt` object cache implementation, per-module incremental C compile, differential testing |
| 14 | Formal verification expansion | `[~]` | `docs/audits/phase_d14_invariant_audit.md` (`#159`), `src/prove.rs` axioms (`#160`), `if`-merge (`#161`), `eval_block_return` `if`-merge (`#162`), `src/prove.rs` unbound-var fix (`#163`) | `for` loops, nested loops, multiple `invariant` clauses, full callee triggers, `vec`/slice axioms, audit soundness fixes |
| 15 | Web & streaming protocols | `[~]` | `packages/{cookie_policy,otel_trace,content_negotiation,mime_sniff,http_range,http_cache_control,http_etag,http_forwarded,cors_policy,csp_headers,csrf_policy}` | Full WebSocket client/server, SSE, multipart uploads, sessions, gRPC/Protobuf, live OTel exporter |
| 16 | Enterprise supply-chain & build security | `[~]` | `tools/gen_sbom.py` CycloneDX + tree-hash verified in CI (`.github/workflows/ci.yml:211-217`, `#159`, `#160`), `packages/sbom_manifest`, relocked `pq_vault`/`micro_mind` (`#161`) | SPDX output, reproducible cross-OS binary builds, key rotation/revocation UX, DoS/OOM limits |
| 17 | Complete package manager UX | `[~]` | `docs/audits/phase_c17_pkg_ux_spec.md` (`#159`), `src/manifest.rs` + `src/lockfile.rs` (`#161`), `cmd_add`/`cmd_remove`/`cmd_update` wired in `src/main.rs` (`#162`), `tests/pkg_ux_cli.rs` (7/7, `#163`), fail-on-escalation lockfile safety (`#164`), single-pass `update` via `LockUpdateResult::serialized` + `write_lockfile` (`src/lockfile.rs`, `src/main.rs`, `#165`) | Automatic `cap-diff` warning polish, workspaces, private registry mirror support |
| 18 | Formal language spec & stability guarantee | `[~]` | `SPEC.md` cleanup + `E263_SYMBOL_CONFLICT` (`#159`, `#160`), `STABILITY.md` (`#161`, `#163`), `README.md` synced to `v3.2.0` (`#162`), `AGENTS.md` synced to `v3.2.0` (`#163`), `SPEC.md` `#[derive(Json)]` section (`#166`), `CHANGELOG.md` updated through Wave S | Full language reference audit and pre-`v3.2.0` shallow-clone changelog backfill |
| 19 | Full cross-platform parity | `[~]` | `docs/audits/phase_d19_cross_platform_ci.md` (`#161`), CI reactor step on all 3 OSes (`.github/workflows/ci.yml:51-58`, `#162`), OS-aware `ffi_sqlite`/`ffi_postgres` `verify.sh` (`#162`), fast Wave N–P artifact lint step (`.github/workflows/ci.yml:32`, `#164`) | macOS/Windows `db-integration` (shim compile + E2E), dSYM/PDB line-map E2E, non-Linux `z3`/sanitizer jobs |
| 20 | Docs site, playground & dogfooding app | `[~]` | `docs/`, `playground/`, `docs/playground.html`, kit examples (`api_service_kit`, `appsec_pipeline_kit`, `defense_in_depth_kit`, `zero_trust_edge_kit`, etc.) | Live hosted production dogfooding application with real traffic |

Additional post-snapshot features: seeded `prop_*` property tests with `isr1_` replay tokens (`isurus test --seeds/--seed`, `isurus fuzz --seed`, MCP `isurus_test`/`isurus_fuzz`), and deterministic `isurus.attest/v1` attestations (`isurus attest`, `--key`, `--verify`, `--allow-unsigned`, `--ai`, MCP `isurus_attest`, `src/attest.rs`, `tests/attest_cli.rs`). Also: channel timeout/cancel-aware operations (`chan_send_timeout`, `chan_recv_timeout`, `chan_send_cancel`, `chan_recv_cancel`, `tests/async_channels.rs`), multiple loop `invariant` clauses plus inductive proofs for range `for` loops (`src/prove.rs`, `tests/prove_for_range.rs`), and web packages `packages/{sse,multipart,session_manage}`.

---

## Cross-cutting rules

- No feature ships without: checker diagnostics (`--ai` JSON), tests in
  `tests/integration.rs`, `SPEC.md`/`README.md` sync, and CI coverage across
  Linux, macOS, and Windows.
- Proposed diagnostic codes continue at `E261` (existing codes run through
  `E260_TRAIT_BOUND_NOT_SATISFIED`); document each in `SPEC.md` before release.
- CI gates: `z3` (`isurus prove examples/contracts.isr`), ASan/UBSan/LSan
  including `runtime/isurus_simd.h` (all 3 modes), `bench/bench_v31_perf.py`,
  and `naga-cli` smoke validation for WGSL targets.
- Zero external Rust crate dependencies; strict ISO C99 runtime.
