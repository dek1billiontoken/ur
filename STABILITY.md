# Isurus Stability & Compatibility Policy (`STABILITY.md`)

> **Status:** Package tier policy for **ROADMAP Phase D #18** (Formal language spec & stability guarantee).
> **Repository baseline:** `isurus` crate version `3.3.1` (`Cargo.toml`); this version is not yet tagged.

This document defines Isurus's stability tiers, Semantic Versioning (SemVer 2.0.0) rules, breaking-change boundaries, error-code compatibility, and deprecation policy.

---

## 1. Stability Tiers

The terms in this section apply to individual packages as well as selected runtime and product surfaces. **Stable** means the listed package passed every promotion gate below; it does not certify deployments, operational readiness, or security beyond the tested scope. **Experimental** is the default and means no compatibility promise is made. `packages/TIERS.toml` is the machine-readable source of truth; package manifests are deliberately unchanged because manifest contents contribute to package tree checksums and registry signatures.

### Checkable package promotion gates

A package is `stable` only when all of these are true:

1. Its named Isurus test file exists and is invoked by the required Linux CI workflow. The test must exercise public behavior and pass in CI.
2. Its `README.md` documents the public API and declared capabilities (including an explicit zero-capability statement where applicable).
3. The package is used by a checked-in example or another package, with that file recorded in the index.
4. A maintainer has checked the repository's open defect reports and known failing CI results and recorded `defects = "none-known"`. A newly known defect returns the package to experimental until resolved and the gates are reviewed again.
5. The package directory has one explicit tier entry. Missing, duplicate, stale, malformed, or incomplete entries fail `scripts/check_package_tiers.py`.

The generated lists below are checked in CI against `packages/TIERS.toml`. To refresh the human-readable list after a deliberate index change, run `python scripts/check_package_tiers.py --write-docs`, then run it without arguments to verify. A new package starts experimental.

An `isurus` CLI warning for experimental dependencies could make these tiers easier to discover; that is a follow-up and is not part of this policy change.

### Runtime and product surfaces

The index also records selected non-package surfaces. Raft, Kafka, and QUIC/HTTP3 are experimental by maintainer decision, regardless of where their code is stored. AMQP, MQTT, NATS, CRDT, LSM, the listed scheduler, job, and rate-limiter runtime headers, and all listed `products/isurus-*` applications are also experimental because the package-level promotion gates do not establish a production support commitment for those systems. Other runtime APIs inherit no package tier from this list.

<!-- package-tiers:start -->
## Package tiers

This list is generated from [`packages/TIERS.toml`](packages/TIERS.toml).

### Stable (10)

- `circuit_breaker` — test `packages/circuit_breaker/test_circuit_breaker.isr`; documented in `packages/circuit_breaker/README.md`; used by `examples/zero_trust_edge_kit/isurus.toml`; defects: none-known.
- `db_pool` — test `packages/db_pool/test_db_pool.isr`; documented in `packages/db_pool/README.md`; used by `examples/backend_stack_kit/isurus.toml`; defects: none-known.
- `diff` — test `packages/diff/test_diff.isr`; documented in `packages/diff/README.md`; used by `examples/agent_tools/isurus.toml`; defects: none-known.
- `env_config` — test `packages/env_config/test_env_config.isr`; documented in `packages/env_config/README.md`; used by `examples/api_service_kit/isurus.toml`; defects: none-known.
- `feature_flags` — test `packages/feature_flags/test_feature_flags.isr`; documented in `packages/feature_flags/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `http_guard` — test `packages/http_guard/test_http_guard.isr`; documented in `packages/http_guard/README.md`; used by `examples/api_service_kit/isurus.toml`; defects: none-known.
- `jsonrpc` — test `packages/jsonrpc/test_jsonrpc.isr`; documented in `packages/jsonrpc/README.md`; used by `examples/agent_tools/isurus.toml`; defects: none-known.
- `md` — test `packages/md/test_md.isr`; documented in `packages/md/README.md`; used by `examples/agent_tools/isurus.toml`; defects: none-known.
- `retry_budget` — test `packages/retry_budget/test_retry_budget.isr`; documented in `packages/retry_budget/README.md`; used by `examples/api_web_edge_kit/isurus.toml`; defects: none-known.
- `yaml` — test `packages/yaml/test_yaml.isr`; documented in `packages/yaml/README.md`; used by `examples/agent_tools/isurus.toml`; defects: none-known.

### Experimental (101)

- `api_key_policy` — experimental; promotion evidence is incomplete.
- `audit_event` — experimental; promotion evidence is incomplete.
- `auth_claims` — experimental; promotion evidence is incomplete.
- `content_negotiation` — experimental; promotion evidence is incomplete.
- `cookie_policy` — experimental; promotion evidence is incomplete.
- `cors_policy` — experimental; promotion evidence is incomplete.
- `csp_headers` — experimental; promotion evidence is incomplete.
- `csrf_policy` — experimental; promotion evidence is incomplete.
- `daemon_lifecycle` — experimental; promotion evidence is incomplete.
- `db_async` — experimental; promotion evidence is incomplete.
- `db_health` — experimental; promotion evidence is incomplete.
- `db_migrate` — experimental; promotion evidence is incomplete.
- `db_retry` — experimental; promotion evidence is incomplete.
- `db_tx` — experimental; promotion evidence is incomplete.
- `email_header_guard` — experimental; promotion evidence is incomplete.
- `ffi_postgres` — experimental; promotion evidence is incomplete.
- `ffi_sqlite` — experimental; promotion evidence is incomplete.
- `ffi_tls` — experimental; promotion evidence is incomplete.
- `ffi_zstd` — experimental; promotion evidence is incomplete.
- `graphql_guard` — experimental; promotion evidence is incomplete.
- `health_probe` — experimental; promotion evidence is incomplete.
- `html_safe` — experimental; promotion evidence is incomplete.
- `http_basic_auth` — experimental; promotion evidence is incomplete.
- `http_cache_control` — experimental; promotion evidence is incomplete.
- `http_client` — experimental; promotion evidence is incomplete.
- `http_date` — experimental; promotion evidence is incomplete.
- `http_etag` — experimental; promotion evidence is incomplete.
- `http_forwarded` — experimental; promotion evidence is incomplete.
- `http_method_override` — experimental; promotion evidence is incomplete.
- `http_problem` — experimental; promotion evidence is incomplete.
- `http_range` — experimental; promotion evidence is incomplete.
- `http_redirect_guard` — experimental; promotion evidence is incomplete.
- `http_router` — experimental; promotion evidence is incomplete.
- `http_security_headers` — experimental; promotion evidence is incomplete.
- `idempotency_store` — experimental; promotion evidence is incomplete.
- `ip_cidr` — experimental; promotion evidence is incomplete.
- `isurus_async_std` — experimental; promotion evidence is incomplete.
- `isurus_async_structured` — experimental; promotion evidence is incomplete.
- `isurus_concurrency` — experimental; promotion evidence is incomplete.
- `isurus_config_12factor` — experimental; promotion evidence is incomplete.
- `isurus_errors` — experimental; promotion evidence is incomplete.
- `isurus_ffi` — experimental; promotion evidence is incomplete.
- `isurus_grpc` — experimental; promotion evidence is incomplete.
- `isurus_h2_tls` — experimental; promotion evidence is incomplete.
- `isurus_http_resilient` — experimental; promotion evidence is incomplete.
- `isurus_iter` — experimental; promotion evidence is incomplete.
- `isurus_libsodium` — experimental; promotion evidence is incomplete.
- `isurus_net_server` — experimental; promotion evidence is incomplete.
- `isurus_oauth2_oidc` — experimental; promotion evidence is incomplete.
- `isurus_observability` — experimental; promotion evidence is incomplete.
- `isurus_orm` — experimental; promotion evidence is incomplete.
- `isurus_otel_otlp` — experimental; promotion evidence is incomplete.
- `isurus_pqc_fips` — experimental; promotion evidence is incomplete.
- `isurus_protobuf` — experimental; promotion evidence is incomplete.
- `isurus_sql_migrate` — experimental; promotion evidence is incomplete.
- `isurus_sql_query` — experimental; promotion evidence is incomplete.
- `isurus_sqlite3` — experimental; promotion evidence is incomplete.
- `isurus_stack_auth` — experimental; promotion evidence is incomplete.
- `isurus_stack_kv` — experimental; promotion evidence is incomplete.
- `isurus_stack_web` — experimental; promotion evidence is incomplete.
- `isurus_std_stack` — experimental; promotion evidence is incomplete.
- `isurus_zlib` — experimental; promotion evidence is incomplete.
- `json_codec` — experimental; promotion evidence is incomplete.
- `json_patch_guard` — experimental; promotion evidence is incomplete.
- `json_snapshot` — experimental; promotion evidence is incomplete.
- `jwt_policy` — experimental; promotion evidence is incomplete.
- `kv_wal` — experimental; promotion evidence is incomplete.
- `log_redaction` — experimental; promotion evidence is incomplete.
- `micro_mind` — experimental; promotion evidence is incomplete.
- `mime_sniff` — experimental; promotion evidence is incomplete.
- `multipart` — experimental; promotion evidence is incomplete.
- `oauth_scope` — experimental; promotion evidence is incomplete.
- `obs_log` — experimental; promotion evidence is incomplete.
- `openapi` — experimental; promotion evidence is incomplete.
- `openapi_spec` — experimental; promotion evidence is incomplete.
- `ops_telemetry` — experimental; promotion evidence is incomplete.
- `otel_exporter` — experimental; promotion evidence is incomplete.
- `otel_trace` — experimental; promotion evidence is incomplete.
- `pagination` — experimental; promotion evidence is incomplete.
- `password_policy` — experimental; promotion evidence is incomplete.
- `path_traversal_guard` — experimental; promotion evidence is incomplete.
- `rate_limit` — experimental; promotion evidence is incomplete.
- `rate_limit_key` — experimental; promotion evidence is incomplete.
- `redis_cache` — experimental; promotion evidence is incomplete.
- `redis_client` — experimental; promotion evidence is incomplete.
- `redis_resp3` — experimental; promotion evidence is incomplete.
- `sbom_manifest` — experimental; promotion evidence is incomplete.
- `secrets_env_guard` — experimental; promotion evidence is incomplete.
- `session_manage` — experimental; promotion evidence is incomplete.
- `sql_builder` — experimental; promotion evidence is incomplete.
- `sql_guard` — experimental; promotion evidence is incomplete.
- `sse` — experimental; promotion evidence is incomplete.
- `stream_guard` — experimental; promotion evidence is incomplete.
- `structured_log` — experimental; promotion evidence is incomplete.
- `tenant_isolation` — experimental; promotion evidence is incomplete.
- `url_query` — experimental; promotion evidence is incomplete.
- `url_ssrf_guard` — experimental; promotion evidence is incomplete.
- `web_health` — experimental; promotion evidence is incomplete.
- `webhook_hmac_policy` — experimental; promotion evidence is incomplete.
- `webhook_sig` — experimental; promotion evidence is incomplete.
- `worker_scheduler` — experimental; promotion evidence is incomplete.
<!-- package-tiers:end -->

---

## 2. Semantic Versioning (`SemVer 2.0.0`) Policy

Isurus uses **SemVer 2.0.0** for both the compiler crate (`Cargo.toml`) and registry dependency resolution (`src/semver.rs`, `SPEC.md`):

- **`MAJOR` (`X.0.0`)**: Breaking changes to Tier 1 surfaces (core syntax, type/capability semantics, frozen stdlib signatures, CLI/MCP/LSP/manifest schemas, or removal of deprecated features).
- **`MINOR` (`x.Y.0`)**: Backward-compatible additions (new syntax, builtins, stdlib functions, optional flags, new MCP tools, new diagnostic codes, new additive JSON fields, or experimental Tier 3 updates).
- **`PATCH` (`x.y.Z`)**: Bug fixes, performance improvements, documentation updates, security fixes, and internal compiler/runtime refactors with no intended breaking change to Tier 1 contracts.
- **Pre-`1.0.0` packages (`0.y.z`)**: Minor bumps (`0.y.0`) may contain breaking changes; patch bumps (`0.y.z`) should remain compatible. Isurus's SemVer resolver enforces standard `^0.y.z` and `^0.0.z` caret semantics and requires explicit opt-in for prerelease versions (`-alpha`, `-rc`, etc.).

---

## 3. Breaking-Change Rules

### Considered Breaking (Require `MAJOR` for Tier 1)
1. **Language & Grammar**: Rejecting previously valid `.isr` syntax, changing operator precedence, or altering default integer/float literal typing rules.
2. **Capabilities & Effects**: Requiring a *new* capability in `uses [...]` for an existing builtin or stdlib function, or widening the implicit capability footprint of a package (caught by `isurus cap-diff` / `E214_DEPENDENCY_CAP_EXCEEDED`).
3. **Stdlib & Types**: Removing or renaming a public builtin/type, changing parameter/return types, or altering `secret[T]` / `untrusted[T]` / `canary[T]` / `linear` / `uncertain[T]` semantics in a way that breaks valid Tier 1 programs.
4. **Error Codes & Schemas**: Removing, renaming, or repurposing a documented `E2xx_*` diagnostic code; removing or changing the type of existing fields in `--ai` JSON, SARIF 2.1.0, `isurus.toml`, `isurus.lock` (legacy lockfiles without `checksum` remain readable per `SPEC.md`), or the 16 `isurus mcp` tool contracts.
5. **Runtime Exit Codes**: Changing the meaning of documented exit codes (`101`–`107`).
6. **Security Weakening**: Relaxing default capability, taint, `Send`, or checked-arithmetic guarantees without an explicit opt-in escape hatch (e.g., `wrapping_*`, `declassify`, `trust`).

### Generally Non-Breaking (`MINOR` or `PATCH`)
1. Adding new optional syntax, keywords (when non-conflicting), builtins, stdlib helpers, or CLI flags.
2. Adding new `E2xx_*` / `W2xx_*` diagnostic codes for previously undefined or invalid code.
3. Adding new optional fields to `--ai` JSON, SARIF, `isurus.toml`, `isurus.lock`, or registry records (preserving existing `schema = 1` / `schema = 2` readers).
4. Adding new tools to `isurus mcp` without altering the 16 existing tool schemas.
5. Tightening static analysis to fix a proven compiler soundness or security bug (e.g., a missed `secret[T]` leak, capability bypass, or memory-safety bug). Such fixes are called out explicitly in release notes.
6. Changes to **Tier 3 (Experimental)** features (`--target wgsl`, Cranelift/YDIR v1).

---

## 4. Error-Code & Runtime Exit-Code Compatibility

### Compiler Diagnostics (`E2xx` / `W2xx`)
- **Stable identifier format**: `E<digits>_<UPPER_SNAKE_CASE>` for errors and `W<digits>_<UPPER_SNAKE_CASE>` for warnings (e.g., `E204_MISSING_CAPABILITY`, `E221_CAPABILITY_SCOPE_EXCEEDED`, `E249_PKG_CHECKSUM_MISMATCH`, `W252_PKG_YANKED`).
- **Immutability**: Once documented in `SPEC.md`, a diagnostic code is never silently repurposed for an unrelated condition. If a check is retired, its code is reserved (tombstoned) rather than reused.
- **Current allocation & note**: `SPEC.md` documents implemented codes through `E263_SYMBOL_CONFLICT` (with `E262_NO_HEAP_VIOLATION` in `src/no_heap.rs` and `E263_SYMBOL_CONFLICT` in `src/loader.rs`). Note that `ROADMAP.md` still references `E260` as the last existing code and proposes `E261`–`E270` for v3.1/WGSL work; new codes should verify uniqueness against `src/` and be recorded in `SPEC.md` before release.
- **Short vs. full form**: Tooling and callers should match on the full code string where available; any documented prefix aliases (e.g., `E204`, `E210`) must remain stable.

### Runtime Exit Codes (Frozen)
Per `SPEC.md`, generated binaries reserve the following deterministic trap exit codes:

| Exit Code | Meaning |
| :--- | :--- |
| `101` | Contract failure (`pre` / `post` violation) |
| `102` | Bounds / shift-range / tensor-shape runtime failure |
| `103` | Out-of-memory (OOM) |
| `104` | Concurrency runtime failure |
| `105` | Built-in `assert*` failure |
| `106` | Checked integer arithmetic failure (overflow, underflow, div/mod by zero) |
| `107` | Deterministic replay mismatch (`isurus replay`) |

In addition, `tools/isurus-cranelift/` uses exit code `75` to signal fallback to the C99 backend (`ROADMAP.md`).

---

## 5. Deprecation Policy & Window

> **Policy Status:** The repository currently implements package revocation (`isurus yank` + `W252_PKG_YANKED`) but has no prior written deprecation timeline for language/CLI features. The window below is the **proposed standard policy** for Phase D #18 and requires maintainer sign-off before taking effect as a binding commitment.

### Lifecycle
1. **Announce & Warn**: Mark the feature deprecated in `SPEC.md`, `CHANGELOG.md`, and release notes, naming the replacement and earliest removal version. Emit a compiler/audit warning (non-fatal under default checks; surfaced in `--ai` JSON and SARIF `"level":"warning"`).
2. **Deprecation Window (Proposed)**:
   - **Tier 1 (Core Language, Stdlib, CLI/MCP/Manifest schemas)**: Minimum **2 minor releases** *or* **6 months** (whichever is longer), and removal only in the next **`MAJOR`** release (`X.0.0`).
   - **Tier 2 (0-cap Packages / FFI Shims)**: Deprecated via release notes and, for published registry versions with critical bugs or security issues, via signed **`isurus yank`** (`<version>.yank`, ML-DSA-65 signed, triggering `W252_PKG_YANKED` in `isurus audit`). Removed only on a package `MAJOR` bump (or `0.x` minor bump).
   - **Tier 3 (Experimental)**: No mandatory window; best-effort notice of **1 minor release** when practical.
3. **Security Exceptions**: Active security vulnerabilities, soundness holes, or memory-safety bugs may bypass the standard deprecation window and be fixed or yanked immediately, with migration guidance in the release notes.

### Package Revocation & Lockfile Stability
- Registry records (`packages/<name>/<version>.toml`) are **immutable** once published.
- Deprecated/unsafe versions are marked with a signed sibling `<version>.yank` record (`isurus yank`) bound to `record_sha256` and the original schema-2+ publisher key (`CHANGELOG.md`).
- Existing `isurus.lock` files continue to build offline with warnings (`W252_PKG_YANKED`) unless a checksum fails (`E249_PKG_CHECKSUM_MISMATCH` / legacy `E241_PKG_CHECKSUM_MISMATCH`) or a policy explicitly blocks yanked dependencies.
- Manifest migrations that alter dependency capabilities are auditable via `isurus cap-diff` (including `--old-record` / `--new-record`).
