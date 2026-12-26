# Isurus Wave 16: DX Tooling, Native DAP, Pretty Printers & WebAssembly

Wave 16 delivers Cargo/Go-parity developer experience across formatting, documentation, benchmarking, debugging, IDE integration, and WebAssembly 1.0 execution—all with **zero external Rust crates** (`std` only) and **zero external CDNs**.

## 1. Formatting (`isurus fmt`)

```bash
isurus fmt src/main.isr
isurus fmt --check src/main.isr
isurus fmt --stdout src/main.isr
```

- Canonical 4-space indentation, deterministic brace spacing, and import ordering.
- Integrated into VS Code via `DocumentFormattingEditProvider` and the `isurus.formatDocument` command (`isurus.fmt.enable`).

## 2. Documentation Generator (`isurus doc`)

```bash
# Single file Markdown (default)
isurus doc src/geom.isr

# Structured JSON output
isurus doc src/geom.isr --format json --out geom.json

# Searchable static HTML documentation site (recursive .isr scan)
isurus doc src/ --format html --out-dir docs/ --title "My Isurus API"

# Include non-pub items
isurus doc src/ --format html --out-dir docs/ --include-private
```

- Extracts `//!` module-level docs and `///` item-level docs.
- Parses `@param`, `@return`/`@returns`, `@example`, `@deprecated`, and `@effect`.
- Emits `index.html`, `<module>.html`, `search_index.json`, and self-contained `search.js` (client-side fuzzy/substring search, dark/light toggle, strict HTML/XSS escaping, zero CDNs).

## 3. Benchmarking (`isurus bench`)

```bash
isurus bench path/to/file.isr
```

- Discovers and runs `fn bench_*()` functions and reports measured execution throughput and latency.
- Also available directly inside the browser playground's **Bench (bench)** tab using real WebAssembly 1.0 execution.

## 4. Native DAP Server (`isurus dap`)

```bash
isurus dap
```

- Speaks **Debug Adapter Protocol (DAP 1.65)** over stdin/stdout with `Content-Length: N\r\n\r\n{json}` framing.
- Supports `initialize`, `launch`, `attach`, `setBreakpoints`, `configurationDone`, `threads`, `stackTrace`, `scopes`, `variables`, `evaluate`, `continue`, `next`, `stepIn`, `stepOut`, `pause`, `disconnect`, and `terminate`.
- Uses `gdb --interpreter=mi3` when requested for native binaries and falls back cleanly to built-in deterministic `.isr` line-map inspection mode when `gdb` is unavailable.
- Includes the **Isurus C99 Pretty Formatter** for `str`/`IsrStr`, `vec`/`IsrVec`, `Option`, `Result`, `dyn Trait`, `IsrTask`, `Map`, and Perceus RC headers.
- Security invariant: `secret[T]` (`isurus_secret_*`) values are always redacted as `<REDACTED secret[T]>` with zero child fields exposed.

## 5. GDB & LLDB Pretty Printers v2

- `tools/debug/isurus_gdb.py` — GDB pretty-printers + `isurus-rc` and `isurus-bt` commands.
- `tools/debug/isurus_lldb.py` — LLDB summary/synthetic providers + `isurus-rc` and `isurus-bt` commands.
- `tools/debug/isurus_debug_launch.json` — three ready-to-use launch configs:
  1. `Isurus: Debug (Native DAP)` (`type: "isurus"`)
  2. `Isurus: Debug with LLDB + Pretty Printers` (`type: "lldb"`)
  3. `Isurus: Debug with GDB + Pretty Printers` (`type: "cppdbg"`)

Both Python modules expose pure-stdlib standalone formatting functions for direct testing without `gdb` or `lldb` installed.

## 6. VS Code Extension DAP & DX Integration

Updated manifests and handlers for both `editors/vscode/` and `editors/vscode-isurus/`:

- Debugger contribution: `type: "isurus"`, `label: "Isurus Native Debugger (DAP)"`, `launch`/`attach` schemas, `initialConfigurations`, and `configurationSnippets`.
- `IsurusDebugAdapterDescriptorFactory` spawning `isurus dap` + `IsurusDebugConfigurationProvider` for zero-config F5 debugging.
- DX commands: `isurus.formatDocument`, `isurus.generateDocs`, `isurus.runBenchmarks`, `isurus.buildWasm`, `isurus.debugCurrentFile`.
- Settings: `isurus.debug.backend`, `isurus.fmt.enable`, `isurus.wasm.defaultTarget`.
- Zero new npm runtime dependencies.

## 7. WebAssembly Targets, Playground & Edge Runtime

- Targets: `--target wasm32-wasi` and `--target wasm32-freestanding` / browser runtime.
- **Offline Playground (`playground/index.html`)**: embeds a pure vanilla-JS Isurus-to-WebAssembly 1.0 binary compiler, executes real bytecode with `WebAssembly.instantiate()`, validates with `WebAssembly.validate()`, and offers **Run (WASM)**, **WAT**, **Format (fmt)**, **Docs (doc)**, and **Bench (bench)** tabs plus 6 built-in examples, `.wasm` download, and shareable `#code=...` URLs.
- **Edge Worker Example (`examples/isurus_wasm_edge/`)**: Cloudflare Workers / WinterCG ES module (`worker.mjs`) with local Node.js verification:

```bash
isurus build examples/isurus_wasm_edge/edge_handler.isr --target wasm32-wasi -o edge_handler.wasm
node examples/isurus_wasm_edge/worker.mjs --self-test ./edge_handler.wasm
```

## 8. Unified Verification

```bash
./scripts/verify_wave16.sh
```

Runs Rust unit tests (when `cargo` is invoked on the integrated repo), Track 02 doc site test, Track 04 DAP protocol test, Track 05 pretty printer tests, Track 06 VS Code parity & `node --check` tests, Track 09 Playground WASM Node.js tests, and Edge Worker syntax check.
