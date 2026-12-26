# `isurus_c10k_prod_server`

End-to-end production edge gateway and telemetry service example for **Wave 16 Track 10**, written in **Isurus v3.2.0 + Wave 15** features with least-privilege capabilities (`allow = ["IO"]`).

For the full C10K reactor, HTTP/2, TLS 1.3, WebSocket/SSE, graceful shutdown, and Linux kernel tuning architecture guide, see [`../../docs/WAVE16_C10K_PRODUCTION_NETWORKING.md`](../../docs/WAVE16_C10K_PRODUCTION_NETWORKING.md).

## What It Demonstrates

1. **`dyn Trait` middleware & handler dispatch** (`RequestHandler` implemented by `HealthHandler`, `MetricsHandler`, and `ApiProxyHandler`, dispatched via `vec[dyn RequestHandler]` fat-pointer vtables).
2. **Zero-allocation `vec.iter()` fusion pipeline** (`.skip()`, `.filter()`, `.map()`, `.take()`, `.sum()`, `.count()`, `.fold()`, `.any()`, `.all()`, `.find()` lowered to a single C99 loop).
3. **`Result` / `Option` combinators + programmable backtraces** (`.map()`, `.map_err()`, `.and_then()`, `.context()`, `.unwrap_or()`, `backtrace_depth()`, and `backtrace_capture()`).
4. **Structured `async` fan-out / fan-in** (spawning concurrent `probe_backend_async` and `format_shard_status_async` tasks and awaiting `Task[T]` handles).
5. **Graceful shutdown & probe state machine** (`Running -> Draining -> Stopped` handling `SIGTERM`/`SIGINT` and flipping `/readyz` from `200` to `503` while keeping `/healthz` alive until in-flight requests drain to `0`).

## Verification

From the repository root:

```bash
# 1. Static type, borrow, and capability check
./target/debug/isurus check --manifest examples/isurus_c10k_prod_server/isurus.toml

# 2. Run all 5 automated test functions
./target/debug/isurus test --manifest examples/isurus_c10k_prod_server/isurus.toml

# 3. Emit strict ISO C99 and run with ASan + UBSan (0 leaks, 0 warnings)
./target/debug/isurus emit-c examples/isurus_c10k_prod_server/src/main.isr > /tmp/c10k_prod.c
gcc -std=c99 -O2 -Wall -Wextra -Werror -pthread -fsanitize=address,undefined /tmp/c10k_prod.c -o /tmp/c10k_prod
/tmp/c10k_prod
```
