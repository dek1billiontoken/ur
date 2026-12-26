# Isurus Stability & Compatibility Policy (`STABILITY.md`)

> **Status:** Draft policy artifact for **ROADMAP Phase D #18** (Formal language spec & stability guarantee).
> **Repository baseline:** `isurus` crate version `3.3.0` (`Cargo.toml`; published tag `v3.3.0` @ `533c08d`).
> *Note:* This policy anchors on `Cargo.toml` (`3.3.0`) and does not claim unshipped commitments. (`README.md`, `AGENTS.md`, `CHANGELOG.md`, and `docs/RELEASE_NOTES_v3.3.0.md` are synced to `v3.3.0`.)

This document defines Isurus's stability tiers, Semantic Versioning (SemVer 2.0.0) rules, breaking-change boundaries, error-code compatibility, and deprecation policy.

---

## 1. Stability Tiers

| Tier | Surface | Repository Anchors | Guarantee | Breaking Changes Allowed |
| :--- | :--- | :--- | :--- | :--- |
| **Stable (Tier 1)** | **Core Language & Type/Effect System** | `src/lexer.rs`, `src/parser.rs`, `src/checker.rs`, `src/mono.rs`, `SPEC.md` | Backward-compatible across the current major series (extending the `v1.0.0` freeze recorded in `SPEC.md`). | Major version only (`X.0.0`), except soundness/security fixes. |
| **Stable (Tier 1)** | **Core Stdlib & Capability Builtins** | `src/checker.rs`, `src/codegen_c.rs`, `runtime/isurus_rt.h`, `SPEC.md` | Signatures, capability requirements (`uses [...]`), and runtime exit codes remain backward-compatible. | Major version only (`X.0.0`), except security/UB fixes. |
| **Stable (Tier 1)** | **CLI Schemas, MCP (16 tools), LSP & Manifests** | `src/diag.rs`, `src/audit.rs`, `src/mcp.rs`, `src/lsp.rs`, `src/manifest.rs`, `src/lockfile.rs` | `--ai` JSON diagnostic schema, SARIF 2.1.0 export, `isurus.toml` / `isurus.lock` schemas, and the 16 `isurus mcp` tools remain additive-only within a major series. | Major version only (`X.0.0`). |
| **Package-Versioned (Tier 2)** | **0-cap Pure Packages** | `packages/*` (e.g., `json_codec`, `json_snapshot`, `http_router`, `http_guard`, `env_config`, `openapi`, `sql_builder`, `auth_claims`, `rate_limit`, etc.) | Each package is versioned independently under SemVer 2.0.0 in its own manifest and registry record (`packages/<name>/<version>.toml`), verified with SHA-256 tree checksums and `isurus lock`. Pure `0-cap` packages declare no side-effect capabilities; adding a capability is a breaking escalation surfaced by `isurus cap-diff` and blocked by `[dep_caps]` (`E214_DEPENDENCY_CAP_EXCEEDED`). | Per-package major version bump (or `0.x` minor bump before `1.0.0`). |
| **Evolving / Platform-Dependent (Tier 2)** | **FFI Shims & Native Wrappers** | `extern fn ... uses [FFI]` / `FFI("<id>")`, `src/native_spec.rs`, `src/bindgen.rs`, `src/cc.rs`, `packages/ffi_sqlite`, `packages/ffi_postgres`, `packages/ffi_tls`, `packages/ffi_zstd` | Core `extern fn` syntax and `uses [FFI]` gating (`E204_MISSING_CAPABILITY`) are Stable. Individual `ffi_*` wrapper packages, `[native]` registry schema details (`E254_INVALID_NATIVE_SPEC`), `native_min_cc` checks (`E255_NATIVE_CC_UNSUPPORTED`), and `isurus bindgen` output formatting may evolve between minor releases. Full cross-platform CI parity (macOS/Windows) for `ffi_sqlite` and `ffi_postgres` is tracked under Phase D #19. | Minor version allowed for wrapper internals or `bindgen` output while `0.x`/evolving; major version once promoted to Tier 1. |
| **Experimental (Tier 3)** | **`--target wgsl` Backend** | `src/codegen_wgsl.rs`, `ROADMAP.md` (Track 3) | Opt-in GPU shader emission. Generated WGSL, diagnostic codes, binding layouts, and `GPU.Compute` host dispatch stubs carry no backward-compatibility guarantee yet. | Any release (documented in release notes). |
| **Experimental (Tier 3)** | **Cranelift / YDIR v1 Backend** | `src/codegen_ydir.rs`, `tools/isurus-cranelift/`, `--backend <auto\|cranelift\|c99>` | Standalone YDIR v1 evaluator/validator with exit-`75` fallback to the C99 backend (`ROADMAP.md`, `CHANGELOG.md`). Live JIT lowering is incomplete; C99 remains the authoritative reference backend. | Any release (documented in release notes). |
| **Draft-Pinned (Special)** | **X-Wing Hybrid KEM Profile** | `runtime/isurus_xwing.h`, `SPEC.md` | Pinned to IETF draft `draft-connolly-cfrg-xwing-kem-11`. If the finalized RFC changes wire encodings or combiners, Isurus will introduce a versioned or renamed profile rather than silently breaking existing callers. | Opt-in new API or major version. |

### Tier Promotion Criteria (Grounded in `ROADMAP.md`)
A feature promotes to **Stable (Tier 1)** only when it meets the repository's cross-cutting gates:
1. Checker diagnostics with `--ai` JSON output documented in `SPEC.md`.
2. Automated tests in `tests/` (including negative diagnostic tests).
3. CI green across Linux, macOS, and Windows (plus `z3` and ASan/UBSan/LSan where applicable).
4. Zero external Rust crate dependencies (`Cargo.toml` `[dependencies]` remains empty) and strict ISO C99 runtime cleanliness (`-std=c99 -Wall -Wextra -Werror`).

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
