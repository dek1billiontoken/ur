# Isurus v3.3.1 Release Notes

- **Release Tag:** `v3.3.1`
- **Date:** 2026-12-26
- **Compiler Invariant:** Zero external Rust crates (`Cargo.toml` `[dependencies]` empty), strict ISO C99

Upgrade if you use `let t = spawn f(s)` with a `str`: v3.3.0 can corrupt memory there. v3.3.0 was also published without binaries, so installers could not download it.

## Fixes

- **Memory corruption:** a `str` shared with a task started by `let t = spawn f(s)` had reference counts that were not atomic. Programs could print garbage or compute wrong results.
- `let t = spawn f(x)` now rejects `vec`, `map` and other values that cannot cross threads (`E215_NON_SEND_SPAWN_ARG`), as the statement form already did.
- Out-of-bounds read when a bounds check was dropped after the vector had shrunk.
- Use-after-free when a loop body changed the collection it was looping over, and when the result of `v.first()` or `v.last()` outlived the vector.
- Writing through an index (`v[i].push(x)`) no longer changes copies of the vector.
- `isurus keygen` and `isurus attest` no longer fail when several processes use them for the first time at once.

## New

- Recursive `struct` and `enum` types, when the cycle passes through `vec[...]` or `map[K, ...]`.
- `v[i] = x`, `v.swap`, `v.sort`, `v.sort_by`, `v.insert`, `v.remove` and slices `v[a..b]`.
- `+=`, `-=`, `*=`, `/=`, `%=`; top-level `const`; `if` as an expression.
- Diagnostics on a terminal show the source line. Piped output and `--ai` are unchanged.
- `isurus build --release --stack-trace`.

## Performance

Measured on one Linux machine, median of repeated runs:

| Program | Before | v3.3.1 |
| --- | --- | --- |
| `map[i64, i64]`, 20,000 keys | 119 ms | 2.5 ms |
| `fib(42)`, `--release` | 5.1 s | 1.2 s |

## Behaviour changes

- `--release` builds print runtime errors without `Stack trace:`. Exit codes are unchanged. Add `--stack-trace` to keep it; programs that call `backtrace_capture` or `backtrace_depth` keep it automatically.
- Code that passed a `vec` or `map` to `let t = spawn f(x)` no longer compiles.

`str` keys in `map` are hashed with SipHash-1-3, adapted from the [reference implementation](https://github.com/veorq/SipHash) under MIT. The full list is in the [changelog](../CHANGELOG.md).
