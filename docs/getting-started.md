---
lang: en
alt_url: /th/getting-started
title: Quick start
---

# Quick start

[Download Isurus](./download) and put the executable on your PATH. To compile the compiler from source, install Rust and a C compiler and run the following commands. They build the 3.3.0 release.

```bash
git clone --branch v3.3.0 https://github.com/benthica/isurus.git
cd isurus
cargo test --locked --release
cargo install --locked --path .
```

## Initialize a project

Create a project directory containing `isurus.toml` and `src/main.isr`:

```bash
isurus init my_app
cd my_app
```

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

When no `.isr` file is passed, `isurus` loads `./isurus.toml` automatically (or pass `--manifest <path>`):

```bash
isurus check
isurus run
isurus build
isurus audit
isurus fuzz --ai
```

## Command reference

| Command | Action |
| --- | --- |
| `isurus init [dir]` | Scaffold `isurus.toml` and `src/main.isr` |
| `isurus check [--ai] [--manifest <isurus.toml>] [--allow <caps>] [--deny <caps>] [<file.isr>]` | Check types, capabilities, and policy |
| `isurus run [--release] [--manifest <isurus.toml>] [<file.isr>] [-- <args...>]` | Compile to ISO C99 native binary and execute with optional CLI args |
| `isurus build [--release] [--manifest <isurus.toml>] [<file.isr>] [-o <out>]` | Build a native binary (`--release` enables `-O3 -DNDEBUG`) |
| `isurus audit [--sarif] [--manifest <isurus.toml>] [<file.isr>]` | Print the 10% human audit surface (or SARIF 2.1.0 JSON) |
| `isurus audit --diff [--ai] <old.isr> <new.isr>` | Compare capability and contract changes between revisions |
| `isurus attest <file.isr> [--key <file>] [--out <file>] [--ai]` | Emit a deterministic, optionally ML-DSA-65-signed `isurus.attest/v1` attestation |
| `isurus attest --verify <file.attest> [<file.isr>] [--allow-unsigned] [--ai]` | Verify an attestation signature and optional source digest |
| `isurus test [--ai] [--seeds N] [--seed <token>] [<file.isr>]` | Run `test_*` unit tests and seeded `prop_*` property tests |
| `isurus fuzz [--ai] [--iters N] [--seed <token>] [<file.isr>]` | Fuzz pure contracted functions for counterexamples with a reproducible `isr1_` seed |
| `isurus lock [--ai] [--manifest <isurus.toml>]` | Generate `isurus.lock` and verify `[dep_caps]` budgets |
| `isurus lsp` | Start the built-in Language Server over stdio |
| `isurus fmt [--check \| --stdout] <file.isr>` | Format source to canonical layout |
| `isurus mcp` | Start the 16-tool JSON-RPC 2.0 MCP stdio server |

## Connect an agent over MCP

```json
{
  "mcpServers": {
    "isurus": {
      "command": "/path/to/isurus",
      "args": ["mcp"]
    }
  }
}
```

Tools exposed by `isurus mcp`: `isurus_check`, `isurus_audit`, `isurus_audit_diff`, `isurus_fuzz`, `isurus_test`, `isurus_attest`, `isurus_fmt`, `isurus_emit_c`, `isurus_run`, `isurus_context_pack`, `isurus_prove`, `isurus_replay`, `isurus_trace_diff`, `isurus_bindgen_preview`, `isurus_audit_capabilities`, and `isurus_wgsl_preview`.
