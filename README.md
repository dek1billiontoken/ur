<p align="center">
  <img src="assets/banner.jpg" alt="Isurus" width="100%">
</p>

<p align="center">
  <b>A systems language where every function declares what it can touch.</b>
</p>

<p align="center">
  <a href="https://benthica.github.io/isurus/playground">Try it in your browser</a> ·
  <a href="#get-started">Get started</a> ·
  <a href="https://benthica.github.io/isurus/">Docs</a> ·
  <a href="https://benthica.github.io/isurus/th/">ภาษาไทย</a> ·
  <a href="https://benthica.github.io/isurus/zh/">中文</a>
</p>

> [!WARNING]
> **Isurus's cryptography has not been independently audited.** Read [Known limits](#known-limits) before you use it for anything sensitive.

Isurus is built for code that AI agents write and people review. It compiles to C99 and runs on Linux, macOS and Windows. The compiler is written in Rust with no external crates.

- **Visible side effects.** A function that reads files, uses the network or starts a process must say so in its signature. The compiler rejects it otherwise.
- **Tainted AI output.** Model replies have the type `untrusted[str]`. They can't reach a shell command or a file path until your code explicitly trusts them.
- **Contracts that find bugs.** Write `pre` and `post` conditions, and `isurus fuzz` searches for inputs that break them.
- **Short reviews.** `isurus audit --diff` lists the permissions a change adds, and can stop CI until a person approves them.
- **Made for agents.** Errors are available as JSON with a suggested fix, and an MCP server is built in.

## Get started

**1. Install Isurus.**

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/benthica/setup-isurus/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/benthica/setup-isurus/main/install.ps1 | iex
```

Both scripts check the download against its published SHA-256 checksum. On Linux and macOS, Isurus goes in `~/.local/bin`; add that to your `PATH` if it isn't there.

**2. Have a C compiler.** `run`, `build`, `test` and `fuzz` need one: Clang, GCC, MSVC or [Zig](https://ziglang.org/download/). Set `CC` to choose. `check`, `audit` and `fmt` work without one.

**3. Create and run a project.**

```sh
isurus init my_app
cd my_app
isurus run
```

It prints `hello from my_app`.

<details>
<summary>Other ways to install</summary>

- **Homebrew, on macOS and Linux:** `brew install benthica/tap/isurus`
- **Scoop, on Windows:** `scoop bucket add benthica https://github.com/benthica/scoop-bucket`, then `scoop install isurus`
- **Prebuilt binaries:** [GitHub Releases](https://github.com/benthica/isurus/releases/latest) has Linux and macOS builds for x86-64 and arm64, and Windows for x86-64.
- **From source, with Cargo:** `cargo install --locked --git https://github.com/benthica/isurus --tag v3.3.1 isurus`
- **GitHub Actions:** `uses: benthica/setup-isurus@2e74ff0d5298aa0c33d4b4d3bab0555cb6389bef`. The [action's](https://github.com/benthica/setup-isurus) `v1` tag is out of date and can't install Isurus 3.3.1.
- **VS Code:** download the `.vsix` from [Releases](https://github.com/benthica/isurus/releases/latest). See the [extension guide](editors/vscode/README.md).

</details>

## Examples

Save each example in an empty folder under the file name shown. The first three are wrong on purpose, to show what Isurus catches.

### Catch a hidden side effect

`load_config` reads a file but doesn't declare it. Save this as `config.isr`:

```isurus
mod config

fn load_config() -> str {
    match fs_read("config.txt") {
        Ok(text) => return text,
        Err(e) => return e,
    }
}

pub fn main()
    uses [IO]
{
    print(load_config())
}
```

```console
$ isurus check config.isr
[E204_MISSING_CAPABILITY] config.isr:4:11: call to 'fs_read' requires capability 'FS.Read'
  hint: add 'FS.Read' to caller signature: uses [FS.Read]
```

Capabilities can be narrower, such as `FS.Read("./public/*")` or `Net.Https("api.example.com")`.

### Find a bug the test missed

The test passes, but `page_count` rounds down when the last page is partly full. Save this as `pages.isr`:

```isurus
mod pages

pub fn page_count(rows: i64) -> i64
    pre  rows >= 0 && rows <= 1000000
    post (pages) => pages * 25 >= rows
{
    return rows / 25
}

fn test_full_pages() -> bool {
    return page_count(50) == 2
}
```

```console
$ isurus test pages.isr
  [PASS] test_full_pages
TEST: total=1, passed=1, failed=0

$ isurus fuzz pages.isr
FUZZ: targets=1, passed=1, skipped_pre=0, failed=1
  [FAIL] page_count(rows=1) violated post-contract 'pages * 25 >= rows' (line 5)
```

Change the body to `return (rows + 24) / 25` and `isurus fuzz` passes.

### Keep model output away from the shell

This function runs whatever the model replies. Save it as `agent.isr`. Checking it doesn't call a model.

```isurus
mod agent

pub fn run_suggestion(prompt: str) -> res[str, str]
    uses [AI.Infer("llama3"), Proc]
{
    let reply: untrusted[str] = ai_infer("llama3", prompt)?
    return proc_run(reply)
}
```

```console
$ isurus check agent.isr
[E223_UNTRUSTED_SINK] agent.isr:7:21: cannot pass untrusted value of type untrusted[str] to privileged sink 'proc_run' without validation
  hint: validate the input with a contracted helper and unwrap via trust(...)
[E247_CAPABILITY_RATCHET] agent.isr:7:12: capability ratchet: 'proc_run' cannot be invoked after AI.Infer in the same function without 'Human.Approve'
  hint: add 'Human.Approve' to uses [...] and gate the mutation with human_approve(...), or isolate the side effect in a pure/approved boundary
```

### Review what a change is allowed to do

Save this as `old.isr`:

```isurus
mod report

pub fn save(path: str, text: str) -> res[i64, str]
    uses [FS.Write]
{
    return fs_write(path, text)
}
```

Copy it to `new.isr` and change the `uses` line to `uses [FS.Write, Net.Https("example.com")]`. Then compare the two:

```console
$ isurus audit --diff old.isr new.isr
AUDIT DIFF report -> report (risks: 2, total changes: 2)
  [RISK] CAPABILITY_ADDED (report): module gained capability 'Net.Https("example.com")'
  [RISK] FN_CAPABILITY_ADDED (save): function gained capability 'Net.Https("example.com")'
```

In CI, add `--autonomy-gate`. It exits with 0 if the change adds no capabilities and weakens no contracts, and 2 if a person should look.

More programs are in [`examples/`](examples/), including [agent tools that stay harmless when the agent is fooled](examples/agent_tools/README.md), an [MCP firewall](examples/mcp_firewall/README.md) and an [API service](examples/api_service_kit/README.md).

## Use it with an AI agent

Give your agent the [Isurus skill](.agents/skills/isurus/SKILL.md), or connect the MCP server:

```json
{
  "mcpServers": {
    "isurus": { "command": "isurus", "args": ["mcp"] }
  }
}
```

`isurus check --ai` and `isurus test --ai` print JSON. `isurus context <file> <function>` prints only the signatures and contracts an agent needs to work on one function. `isurus attest <file.isr>` records the source SHA-256, capability surface, contracts, properties and secret-boundary metrics in a deterministic `isurus.attest/v1` document; pass `--key <file>` to sign it with ML-DSA-65 and `isurus attest --verify <file.attest> <file.isr>` to verify both the signature and the source digest.

## Commands

| Command | What it does |
|---|---|
| `isurus init` | Create a project |
| `isurus check` | Check types, capabilities, taint and policy |
| `isurus run`, `isurus build` | Run a program, or build a native binary |
| `isurus test`, `isurus fuzz` | Run `test_*` unit tests and seeded `prop_*` property tests, or search for inputs that break contracts; failures shrink and report an `isr1_` replay seed (`--seed`) |
| `isurus prove` | Try to prove contracts for all inputs (needs [Z3](https://github.com/Z3Prover/z3)) |
| `isurus audit` | Summarize capabilities and contracts, compare versions or export SARIF |
| `isurus attest` | Emit a deterministic, optionally ML-DSA-65-signed attestation of source digest, capabilities, contracts and secret boundaries (`--verify` checks it) |
| `isurus fmt` | Format code, keeping comments, closures, traits, impls and attributes |
| `isurus lock`, `isurus fetch` | Pin dependencies, or restore them |
| `isurus run --record`, `isurus replay` | Record a run, then replay it offline |
| `isurus emit-c` | Print the generated C |
| `isurus mcp`, `isurus lsp` | Start the MCP server or the language server |

Run `isurus --help` for all commands and options.

On a terminal, errors also show the source line:

```text
[E203_IMMUTABLE_ASSIGN] main.isr:7:6: cannot assign to an element of immutable variable 'v'
   |
 7 |     v[0] = 9
   |      ^
  hint: declare with 'let mut v = ...'
```

Piped output leaves the excerpt out. Set `ISURUS_DISPLAY=rich` or `plain` to choose yourself, and `NO_COLOR=1` to turn colour off.

## Libraries

The [`packages/`](packages/) folder has more than 70 libraries. Most need no capabilities: they parse, check or build values, and your program does the I/O.

| Area | Packages |
|---|---|
| HTTP | [`http_router`](packages/http_router/), [`http_client`](packages/http_client/), [`http_guard`](packages/http_guard/), [`http_problem`](packages/http_problem/), [`content_negotiation`](packages/content_negotiation/), [`cookie_policy`](packages/cookie_policy/), [`url_query`](packages/url_query/), [`openapi`](packages/openapi/), [`sse`](packages/sse/), [`multipart`](packages/multipart/), [`session_manage`](packages/session_manage/) |
| Databases | [`ffi_sqlite`](packages/ffi_sqlite/), [`ffi_postgres`](packages/ffi_postgres/), [`sql_builder`](packages/sql_builder/), [`db_pool`](packages/db_pool/), [`db_tx`](packages/db_tx/), [`db_migrate`](packages/db_migrate/), [`redis_client`](packages/redis_client/), [`redis_cache`](packages/redis_cache/) |
| Agent tools and text | [`jsonrpc`](packages/jsonrpc/), [`yaml`](packages/yaml/), [`md`](packages/md/), [`diff`](packages/diff/) |
| Data and configuration | [`json_codec`](packages/json_codec/), [`json_snapshot`](packages/json_snapshot/), [`env_config`](packages/env_config/), [`pagination`](packages/pagination/), [`feature_flags`](packages/feature_flags/) |
| Sign-in and access | [`jwt_policy`](packages/jwt_policy/), [`auth_claims`](packages/auth_claims/), [`oauth_scope`](packages/oauth_scope/), [`api_key_policy`](packages/api_key_policy/), [`password_policy`](packages/password_policy/), [`csrf_policy`](packages/csrf_policy/), [`tenant_isolation`](packages/tenant_isolation/) |
| Safety checks | [`url_ssrf_guard`](packages/url_ssrf_guard/), [`path_traversal_guard`](packages/path_traversal_guard/), [`sql_guard`](packages/sql_guard/), [`graphql_guard`](packages/graphql_guard/), [`cors_policy`](packages/cors_policy/), [`csp_headers`](packages/csp_headers/), [`log_redaction`](packages/log_redaction/) |
| Reliability | [`rate_limit`](packages/rate_limit/), [`circuit_breaker`](packages/circuit_breaker/), [`retry_budget`](packages/retry_budget/), [`idempotency_store`](packages/idempotency_store/), [`health_probe`](packages/health_probe/) |
| Logs and tracing | [`structured_log`](packages/structured_log/), [`obs_log`](packages/obs_log/), [`audit_event`](packages/audit_event/), [`otel_trace`](packages/otel_trace/) |
| C FFI & Native | [`isurus_ffi`](packages/isurus_ffi/), [`isurus_zlib`](packages/isurus_zlib/), [`isurus_sqlite3`](packages/isurus_sqlite3/), [`isurus_libsodium`](packages/isurus_libsodium/) |
| Networking & RPC | [`isurus_net_server`](packages/isurus_net_server/), [`isurus_h2_tls`](packages/isurus_h2_tls/), [`isurus_protobuf`](packages/isurus_protobuf/), [`isurus_grpc`](packages/isurus_grpc/) |
| Cloud & SQL | [`isurus_sql_migrate`](packages/isurus_sql_migrate/), [`isurus_sql_query`](packages/isurus_sql_query/), [`isurus_oauth2_oidc`](packages/isurus_oauth2_oidc/), [`isurus_otel_otlp`](packages/isurus_otel_otlp/) |

The SQLite and PostgreSQL packages call the native C libraries. To publish your own package, see the [registry guide](registry/README.md).

## Known limits

- **Cryptography:** no independent third-party audit covers Isurus's cryptography yet and Isurus is not FIPS validated. `runtime/isurus_crypto_audited.h` routes BLAKE2b (RFC 7693), XChaCha20-Poly1305 AEAD, and Argon2id (RFC 9106) through pinned [Monocypher 4.0.2](runtime/vendor/README.md) (with optional libsodium Argon2id); ML-KEM-768, ML-DSA-65, and X25519 come from pinned upstream sources. See the [Cryptography Audit Package](docs/CRYPTO_AUDIT_PACKAGE.md).
- **Passwords:** use `isurus_crypto_kdf_argon2` (defaults to **Argon2id**, 64 MiB, 3 passes) for password hashing; legacy `crypto_kdf` is not memory-hard and is for non-password key derivation only.
- **Capabilities are not an OS sandbox.** The compiler checks Isurus code. C code called through `FFI` and programs started through `Proc` have all the privileges of your process.
- **`trust(...)` is your promise.** The compiler doesn't check that you validated the value first.
- **Fuzzing is not proof.** A clean `isurus fuzz` means it found no failing input, not that none exists.
- **Packages and systems components:** only packages explicitly listed as stable in the [stability policy](STABILITY.md) meet its promotion criteria. All other packages, protocol implementations, and product applications are experimental and are not represented as production ready.
- **Experimental compiler features:** WGSL and Cranelift backends can change at any time. See the [stability policy](STABILITY.md).

## Performance

In [v3.3.0 benchmarks on Linux](bench/CROSS_LANG.md) (`-O2`), `str_len` runs at **0.69x Rust / 0.12x C99**, `str_concat` at **0.95x Rust / 1.00x C99**, and `collatz` at **1.02x C99 / 1.25x Rust** with `17–22 KiB` binaries. First-class `extern "C"` FFI runs at **0.92x–0.97x native C99** ([report](bench/WAVE16_FFI_BENCHMARK.md)), and the C10K `epoll` server sustains **219,555.8 req/s** while holding 10,000 idle sockets and **81,603.3 req/s** over live TLS 1.3 ([C10K report](bench/WAVE16_C10K_BENCHMARK.md), [soak report](bench/PRODUCTION_SOAK_REPORT.md)).

## Learn more

- [Getting started](https://benthica.github.io/isurus/getting-started) and [tutorial](https://benthica.github.io/isurus/tutorial)
- [Language specification](SPEC.md)
- [v3.3.1 Release Notes](docs/RELEASE_NOTES_v3.3.1.md), [Changelog](CHANGELOG.md), and [roadmap](ROADMAP.md)
- Deployment and integration guides: [C FFI Interop](docs/WAVE16_C_FFI_INTEROP.md) · [C10K / HTTP/2 / TLS 1.3](docs/WAVE16_C10K_PRODUCTION_NETWORKING.md) · [DX, DAP & WASM/WASI](docs/WAVE16_DX_TOOLING_DAP_WASM.md) · [Cross-Compilation](docs/CROSS_COMPILATION.md) · [Crypto Audit Package](docs/CRYPTO_AUDIT_PACKAGE.md)
- [Guide for agents working on the compiler](AGENTS.md)
- [Other Benthica projects](https://github.com/benthica), including apps written in Isurus

To work on the compiler, run `cargo build --release` and `cargo test --release`.

## License

[MIT](LICENSE)
