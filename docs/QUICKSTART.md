# Isurus 5-Minute Quickstart

Isurus is a systems language that compiles to strict ISO C99, with compile-time capability checks, `pre`/`post` contracts, inline lambdas, and a zero-dependency Rust compiler.

> **Security note:** Isurus's cryptography has not been independently audited. Review the repository [README](../README.md) before using it for sensitive workloads.

---

## 1. Install Isurus

Choose one installer (both `install.sh` and `install.ps1` verify SHA-256 checksums before extracting):

- **Linux & macOS (`install.sh`):**
  ```sh
  curl -fsSL https://raw.githubusercontent.com/benthica/setup-isurus/main/install.sh | sh
  ```
  *(Or directly from the repo release: `curl -fsSL https://github.com/benthica/isurus/releases/latest/download/install.sh | bash`)*

- **Windows PowerShell (`install.ps1`):**
  ```powershell
  irm https://raw.githubusercontent.com/benthica/setup-isurus/main/install.ps1 | iex
  ```

- **Homebrew (macOS & Linux):**
  ```sh
  brew install benthica/tap/isurus
  ```

- **Scoop (Windows):**
  ```powershell
  scoop bucket add benthica https://github.com/benthica/scoop-bucket
  scoop install isurus
  ```

Verify your compiler and ensure a C99 compiler (`clang`, `gcc`, MSVC, or `zig`) is on your `PATH` for `run`, `build`, `test`, and `fuzz`:

```sh
isurus --version
```

> `isurus check`, `isurus audit`, and `isurus fmt` work without a C compiler.

---

## 2. Create a Project (`isurus init`)

```sh
isurus init my_app
cd my_app
isurus run
```

`isurus init` scaffolds:
- `isurus.toml` — package metadata, `[policy]` capability allow/deny rules, and `[fuzz]` defaults
- `src/main.isr` — starter entrypoint with `uses [IO]`

Default `isurus.toml`:

```toml
[package]
name = "my_app"
version = "0.1.0"
entry = "src/main.isr"

[policy]
allow = ["IO"]
deny = ["Proc", "Net.Http", "FFI"]

[fuzz]
iters = 500
```

Run `isurus check`, `isurus run`, or `isurus build` with no file argument and Isurus loads `./isurus.toml` automatically.

---

## 3. Dependencies & Locked Builds (`isurus add` / `--locked`)

Isurus includes a zero-dependency package manager and a content-addressed SHA-256 incremental build cache:

```sh
# Add a local path package
isurus add mathlib --path ../mathlib

# Or add a versioned dependency shorthand
isurus add isurus_http_resilient@^1.0.0

# Remove a dependency and prune isurus.lock
isurus remove mathlib
```

Both `add` commands update `[dependencies]` in `isurus.toml` and refresh `isurus.lock` with deterministic SHA-256 tree checksums.

In CI and production, enforce lockfile integrity with `--locked`:

```sh
isurus check --locked src/main.isr
isurus build --locked src/main.isr -o my_app
```

If `isurus.lock` is missing, stale, or tampered with, compilation fails with `E243_PKG_INVALID_LOCKFILE`. To bypass the incremental `.isr/cache/` build cache, pass `--no-cache`. See [PACKAGE_AND_INCREMENTAL_GUIDE.md](PACKAGE_AND_INCREMENTAL_GUIDE.md) for details.

---

## 4. Inline Lambdas & `vec.map` / `filter` / `fold`

Isurus supports concise inline lambdas (`|x| ...`, `|a, b| ...`, `|| ...`), capturing closures, named function references, and higher-order methods on `vec[T]`:

```isurus
mod lambdas_quickstart

pub fn main() uses [IO] {
    let nums = [1, 2, 3, 4, 5]
    let scale = 10

    let evens = nums.filter(|x| x % 2 == 0)
    let scaled = evens.map(|x| x * scale)
    let total = scaled.fold(0, |acc, x| acc + x)

    print(f"count={scaled.len()} total={total}")
    print(f"any_gt4={nums.any(|x| x > 4)} all_pos={nums.all(|x| x > 0)}")
}
```

- Single-expression bodies desugar to `{ return <expr>; }`.
- Parameter and return types are inferred from the enclosing `vec[T]` method context.
- Block bodies use `{ return ... }` for multi-statement logic.
- Mutable captures (`E256_CLOSURE_MUT_CAPTURE`) and capability escapes (`E239_CLOSURE_CAP_ESCAPE`) are rejected at compile time.

See [GENERICS_AND_CLOSURES.md](GENERICS_AND_CLOSURES.md) for full type inference and Perceus RC guarantees.

---

## 5. Capability Model (`uses [IO, Net, Crypto.Rng]`)

Every function declares the side effects it can perform via `uses [...]`. Omitting a required capability produces `E204_MISSING_CAPABILITY`:

```isurus
mod caps_quickstart

pub fn fetch_status(host: str, port: i64) -> str uses [Net] {
    match http_live_request(host, port, "GET", "/health", "") {
        Ok(body) => return body,
        Err(e) => return e,
    }
}

pub fn sign_notice(msg: str) -> bool uses [Crypto.Rng] {
    let kp = crypto_mldsa65_keygen()
    match crypto_mldsa65_sign(kp.private_key, msg) {
        Ok(sig) => return crypto_mldsa65_verify(kp.public_key, msg, sig),
        Err(_e) => return false,
    }
}

pub fn main() uses [IO, Net, Crypto.Rng] {
    let ok = sign_notice("hello isurus")
    print(f"signed={ok}")
    print(fetch_status("127.0.0.1", 8080))
}
```

Capabilities can also be scoped narrowly:
- `FS.Read("./public/*")` — restrict file reads to a path glob
- `Net.Https("api.example.com")` — restrict outbound HTTPS to a specific host
- `FFI("<id>")` — scope native C interop calls

Run `isurus audit` (or `isurus audit --diff`) to inspect capability changes before merging.

---

## 6. VS Code Extension Setup

Isurus ships a zero-dependency VS Code extension at `editors/vscode-isurus/` (and release `.vsix` bundles under GitHub Releases):

```sh
cd editors/vscode-isurus
npm run check      # syntax-check src/extension.js
npm run package    # build vscode-isurus-3.3.0.vsix via @vscode/vsce
code --install-extension vscode-isurus-3.3.0.vsix
```

Key settings in VS Code `settings.json`:

```json
{
  "isurus.lsp.enable": true,
  "isurus.lsp.path": "isurus",
  "isurus.formatOnSave": false
}
```

The built-in `isurus lsp` server provides live diagnostics, hover signatures/contracts, go-to-definition, document outline, completion (`.` and `:` triggers), formatting, and inlay hints. See [DISTRIBUTION_AND_IDE_GUIDE.md](DISTRIBUTION_AND_IDE_GUIDE.md) and [IDE_DEBUGGING_GUIDE.md](IDE_DEBUGGING_GUIDE.md) for LLDB/GDB setup.

---

## 7. Testing & Formal Proofs (`isurus test` / `isurus prove`)

Write unit tests (`test_*`), contracts (`pre`/`post`), and property tests (`prop_*`) right beside your code:

```isurus
mod math_check

pub fn clamp_nonneg(x: i64) -> i64
    post (r) => r >= 0
{
    if x < 0 {
        return 0
    }
    return x
}

fn test_clamp_nonneg() -> bool {
    return clamp_nonneg(-5) == 0 && clamp_nonneg(7) == 7
}
```

Run tests, seeded property fuzzing, and SMT-LIB2 proofs:

```sh
isurus test math_check.isr                 # run test_* and seeded prop_* tests (--seeds N)
isurus fuzz math_check.isr --ai            # search for contract counterexamples (prints isr1_ replay seed)
isurus prove math_check.isr                # emit/verify SMT-LIB2 proof obligations (with z3 if installed)
```

---

## Next Steps

- [Wave 12–14 Developer Guide](WAVE14_GUIDE.md) — PQC, structured concurrency, live TCP/HTTP, closures, match patterns, and LSP status
- [Browser Playground](../playground/index.html) — offline-ready interactive examples
- [Package & Incremental Guide](PACKAGE_AND_INCREMENTAL_GUIDE.md)
- [Async Runtime Architecture](ASYNC_RUNTIME_ARCHITECTURE.md)
- [TLS 1.3 & Connection Pooling Guide](TLS_AND_POOLING_GUIDE.md)
