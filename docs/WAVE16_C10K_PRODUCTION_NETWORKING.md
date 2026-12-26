# Wave 16: C10K Production Networking Architecture & Operations Guide

This guide documents the architecture, memory budgets, protocol engines, graceful shutdown choreography, and Linux kernel tuning required to operate **`benthica/isurus`** services at **C10K–C100K** concurrency. Every Isurus runtime struct, macro, and invariant referenced below corresponds directly to the strict ISO C99 header-only modules in `runtime/` (`-std=c99 -O2 -Wall -Wextra -Werror -pthread`, zero `-lm`).

See [`examples/isurus_c10k_prod_server/`](../examples/isurus_c10k_prod_server/) for a runnable Isurus v3.2.0 + Wave 15 example combining `dyn Trait` middleware dispatch, zero-alloc `vec.iter()` telemetry pipelines, `Result`/`Option` combinators + `backtrace_capture()`, structured `async` fan-out, and a `/healthz` + `/readyz` graceful shutdown state machine.

---

## Executive Architecture Comparison

| Dimension | **Isurus C10K Reactor** (`runtime/*.h`) | **Go `netpoller`** (`net/http`, runtime goroutines) | **Rust `Tokio` / `Hyper`** (multi-thread work-stealing) |
|---|---|---|---|
| **Concurrency model** | Shared-nothing per-core reactors (`SO_REUSEPORT` shards) + optional work-stealing pool (`isurus_async_runtime_t`) | M:N green-thread scheduler with global/local runqueues & STW GC safepoints | M:N poll-based futures with work-stealing executor & `Arc`/mutex task handoff |
| **Multiplexer** | Linux `epoll`, macOS/BSD `kqueue`, POSIX `poll`, Win32 `WSAPoll` | Linux `epoll`, macOS/BSD `kqueue`, Windows IOCP (`netpoll`) | `mio` -> Linux `epoll`, macOS/BSD `kqueue`, Windows IOCP/AFD |
| **Memory management** | Perceus deterministic RC + bounded C99 connection tables (`calloc` once at startup) | Tracing GC (2–4 KiB growable goroutine stacks + heap escape objects) | Compile-time ownership + heap-allocated async state machines (`Pin<Box<dyn Future>>`) |
| **Idle connection footprint (userspace)** | **~160 B struct** + configurable `rbuf`/`wbuf` rings (defaults: `16 KiB` + `16 KiB` in `isurus_reactor_net.h`) | **~6–12 KiB** (2 KiB+ goroutine stack ×2 reader/writer + `net.Conn` + `bufio` buffers) | **~4–12 KiB** (socket state + `ReadBuf`/framed buffers + task future) |
| **Timer expiration** | Monotonic `CLOCK_MONOTONIC` sweeping (`isurus_rnet_now_ms()`) & O(1) hierarchical hashed timer wheel design | Runtime 4-ary timer heap (per-P since Go 1.14) | `tokio::time` hierarchical hashed timer wheel (64 slots × 6 levels, 1 ms tick) |
| **HTTP/2 engine** | `runtime/isurus_h2_mux.h` + `isurus_h2_proto.h` (RFC 9113 + RFC 7541 Appendix B Huffman) | `golang.org/x/net/http2` | `h2` + `hyper` |
| **TLS 1.3 engine** | `runtime/isurus_tls_server.h` + `isurus_https_client.h` (`-DISURUS_TLS_ENABLE_OPENSSL` / `-DISURUS_TLS_OPENSSL`) | `crypto/tls` (pure Go) | `rustls` or `native-tls`/`openssl` |
| **Tail-latency predictability** | Zero GC pauses; bounded O(1) free-list (`free_stack[]`) & explicit backpressure (`503`/drop) | Sub-ms GC assist/mark pauses under allocation spikes | Zero GC pauses; occasional allocator/cross-core wake jitter |

---

## 1. Multi-Core `SO_REUSEPORT` Reactors, Event Loops & O(1) Timer Wheel

### 1.1 Shared-Nothing Per-Core Sharding

`runtime/isurus_reactor_net.h` implements a bounded, non-blocking reactor (`isurus_rnet_t`) supporting:
- **Linux**: `epoll` (`ISURUS_RNET_BACKEND_EPOLL`)
- **macOS / FreeBSD / NetBSD / OpenBSD**: `kqueue` (`ISURUS_RNET_BACKEND_KQUEUE`)
- **Other POSIX**: `poll` (`ISURUS_RNET_BACKEND_POLL`)
- **Windows**: `WSAPoll` (`ISURUS_RNET_BACKEND_WSAPOLL`)

Each listener socket is configured with `O_NONBLOCK` / `FIONBIO`, `FD_CLOEXEC`, `SO_REUSEADDR`, `TCP_NODELAY`, and `SO_NOSIGPIPE` (where available). To scale across `N` CPU cores without cross-core accept contention or cache-line bouncing on `conns[]` and `free_stack[]`, production deployments run **one `isurus_rnet_t` shard per core** sharing the same bound port via `SO_REUSEPORT` (Linux 3.9+ hashes incoming 4-tuples in the kernel straight to the shard's accept queue).

For blocking or CPU-bound fan-out tasks, `runtime/isurus_async_runtime.h` provides a complementary multi-worker work-stealing threadpool (`isurus_async_runtime_t`):
- Owner fast path: LIFO `pop_bottom` on a growable power-of-two deque (`isurus_async_deque_t`).
- Thief path: FIFO `steal_top` from `(worker_id + i) % num_workers`.
- Strict ISO C99 thread safety via per-deque mutexes (no C11 `<stdatomic.h>` dependency).
- Verified benchmark on Linux 6.12 x86_64 (2 vCPU, GCC 12.2.0): **1,200 tasks / 4 workers in 5.26 ms (228,331 tasks/s, 873 steals)** under `-O2`, and **19.24 ms (62,377 tasks/s, 0 leaks, 0 UB)** under ASan+UBSan.

### 1.2 O(1) Hierarchical Hashed Timer Wheel

While the single-reactor baseline sweeps `conns[]` every `ISURUS_RNET_DEFAULT_SWEEP_MS` (`100 ms`), scaling idle-timeout tracking to 100k+ connections benefits from replacing O(N) linear scans with an **O(1) hierarchical hashed timer wheel** (analogous to Tokio's 6-level × 64-slot wheel):
- Each connection slot stores an intrusive doubly-linked node `(prev, next, expires_tick)`.
- Insert/refresh on I/O activity (`last_activity_ms = isurus_rnet_now_ms()`): **O(1)** unlink + relink.
- Advance tick every `100 ms` (or `10 ms` for tight SLAs): only the expiring bucket is drained.
- Immune to wall-clock NTP jumps because all timestamps come from `CLOCK_MONOTONIC` / `GetTickCount64()`.

### 1.3 Exact Memory-Per-Connection Breakdown (10k / 100k Idle Connections)

In `runtime/isurus_reactor_net.h`, each connection slot is `isurus_rnet_conn_t`:
- Scalar fields (`fd`, `slot`, `gen`, 6× `bool`, `created_ms`, `last_activity_ms`, `requests_served`, `conn_ctx`): **~64 bytes** (with 64-bit alignment padding).
- Two `isurus_rnet_ring_t` headers (`rbuf`, `wbuf`, 6 fields × 8 bytes each): **96 bytes** (`48 B × 2`).
- Total `sizeof(isurus_rnet_conn_t)` ≈ **160 bytes** (exact size depends on ABI padding; `free_stack[]` adds `4 bytes` per slot).
- Ring buffers are allocated at `read_buf_size` + `write_buf_size` (power-of-two rounded up, minimum `64 B`; default `ISURUS_RNET_DEFAULT_READ_BUF = 16384U`, `ISURUS_RNET_DEFAULT_WRITE_BUF = 16384U`).

| Configuration (per-conn `rbuf` + `wbuf`) | Userspace / Conn | **10,000 Idle Conns** | **100,000 Idle Conns** |
|---|---|---|---|
| **Default reactor** (`16 KiB + 16 KiB`) | `32,932 B` (~32.2 KiB) | **~321.6 MiB** | **~3.14 GiB** |
| **Lean C10K profile** (`4 KiB + 4 KiB`) | `8,356 B` (~8.2 KiB) | **~81.6 MiB** | **~796.9 MiB** |
| **Ultra-dense idle profile** (`1 KiB + 1 KiB`) | `2,212 B` (~2.2 KiB) | **~21.6 MiB** | **~210.9 MiB** |
| **Go `net/http` baseline** (2 goroutines + buffers) | `~8–12 KiB` | **~80–120 MiB** | **~800 MiB–1.2 GiB** |
| **Rust `Tokio`/`Hyper` baseline** | `~4–10 KiB` | **~40–100 MiB** | **~400 MiB–1.0 GiB** |

> **Kernel overhead note**: Add Linux kernel TCP socket memory (`~4–8 KiB` minimum `sk_buff`/socket struct + dynamic `rmem`/`wmem` buffers when active) on top of userspace totals. For 100k idle TLS 1.3 sockets, OpenSSL `SSL*` objects add ~`20–40 KiB` per active connection unless read/write BIO buffers are released or tuned (`SSL_MODE_RELEASE_BUFFERS`).

---

## 2. Live HTTP/2 (`h2c` & `h2`) Multiplexing, HPACK & `GOAWAY` Draining

`runtime/isurus_h2_mux.h` and `runtime/isurus_h2_proto.h` implement an RFC 9113 HTTP/2 multiplexed connection engine with zero external dependencies:

- **HPACK Compression (`RFC 7541`)**: Full Appendix B Huffman code table (`ISURUS_HPACK_HUFF_TABLE[257]`, 256 byte symbols + `ISURUS_HPACK_HUFF_EOS`) paired with dynamic table eviction bounded by `SETTINGS_HEADER_TABLE_SIZE` (default `4,096 B`) to prevent compression-bomb DoS.
- **Multiplexing**: Single TCP/TLS connection carries concurrent odd-numbered client streams (`1, 3, 5, ...`) with independent state machines (`idle -> open -> half-closed -> closed`).
- **Flow Control Windows**: Tracks both connection-level and per-stream send/receive windows (RFC 9113 initial window `65,535 B`). Enforcing a minimum window floor (`>= 16,384 B`, validated in `examples/isurus_c10k_prod_server/src/main.isr`) prevents pathological frame amplification.
- **`GOAWAY` Graceful Draining**: On `SIGTERM`, emit `GOAWAY` with `last_stream_id = highest_started_stream` and error code `NO_ERROR (0x0)`. Existing streams complete normally while new streams above `last_stream_id` are cleanly refused for transparent client retry on another replica.
- **Comparison**:
  - **Isurus**: Strict ISO C99 framing & Huffman table, explicit zero-dep `isurus_h2_mux.h` coexisting with `isurus_rt.h`.
  - **Go**: Mature `x/net/http2`, but per-stream goroutines amplify memory on abusive `MAX_CONCURRENT_STREAMS`.
  - **Rust**: `h2` crate powers `hyper`/`tonic` with battle-tested RST_STREAM flood protection (CVE-2023-44487 Rapid Reset mitigations).

---

## 3. Live TLS 1.3 Server Termination, ALPN, SNI, mTLS & Hot Cert Reload

`runtime/isurus_tls_server.h` provides native TLS 1.2/1.3 server termination and custom-CA client verification in strict ISO C99:

- **Build Modes**:
  - Default zero-dep build: fails closed with `ISURUS_TLS_ERR_DISABLED`.
  - OpenSSL mode (`-DISURUS_TLS_ENABLE_OPENSSL` on server, `-DISURUS_TLS_OPENSSL` on client): links `-lssl -lcrypto`.
- **ALPN Negotiation (`RFC 7301`)**: `isurus_tls_alpn_select_cb` selects `"h2"` or `"http/1.1"` according to `srv_ctx->alpn_mask` (`ISURUS_TLS_ALPN_H2`, `ISURUS_TLS_ALPN_HTTP11`) and `srv_ctx->prefer_h2`. Length-prefixed lists are encoded safely with `isurus_tls_alpn_encode_list()`.
- **SNI Routing & Client Verification**:
  - Client helper (`runtime/isurus_https_client.h`) enforces `TLS1_3_VERSION` minimum (`SSL_CTX_set_min_proto_version`), skips SNI for IP literals per RFC 6066, and enables `SSL_VERIFY_PEER` + `X509_VERIFY_PARAM_set1_host` / `set1_ip_asc` by default.
  - Server SNI callback selects the matching `isurus_tls_server_ctx_t` per hostname (`api.edge.internal` -> `h2`, `legacy.edge.internal` -> `http/1.1`).
- **mTLS Client Authentication**: Require client certificates via `SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, ...)` with a pinned internal CA bundle (`ca_bundle_path`).
- **Zero-Downtime Hot Certificate Reload**:
  1. Load the new PEM certificate chain + private key into a **fresh** `SSL_CTX` and verify key/cert consistency (`X509` match).
  2. Atomically swap the active `SSL_CTX*` pointer for **new** TLS handshakes (holding an RC/epoch reference).
  3. Keep the old `SSL_CTX` alive until existing connections referencing it close, guaranteeing zero dropped handshakes and zero use-after-free.

---

## 4. Event-Driven WebSocket & SSE Pub-Sub Hub with Backpressure

### 4.1 WebSocket (`runtime/isurus_ws_full.h`, RFC 6455)
- Complete FIPS 180-4 SHA-1 + RFC 4648 Base64 `Sec-WebSocket-Accept` handshake validation (CRLF-injection safe, constant-time compare).
- Server unmasking enforcement (RFC 6455 §5.1), fragmentation/continuation reassembly with interleaved control frames, strict RFC 3629 UTF-8 validation on text frames & close reasons.
- Automatic `Ping -> Pong` reply and `Close` echo handshake (`1000`, `1001 Going Away` during shutdown drain).
- Hard payload ceiling (`ISURUS_WSF_DEFAULT_MAX_PAYLOAD = 16 MiB`, `ISURUS_WSF_MAX_CONTROL_PAYLOAD = 125 B`).

### 4.2 Server-Sent Events (`runtime/isurus_sse.h`, WHATWG EventSource)
- Wire encoder rejects `\r`, `\n`, `\0` in `event:` and `id:` fields (`ISURUS_SSE_ERR_INJECTION`), splits multi-line `data:` safely, and emits `: keepalive\n\n` heartbeats (`ISURUS_SSE_KEEPALIVE_FRAME`).
- Incremental streaming parser handles arbitrary chunk boundaries (down to 1-byte reads), UTF-8 BOM stripping, and `Last-Event-ID` tracking.
- **Thread-safe Pub/Sub Broker**: Ring-buffer history for `Last-Event-ID` replay + **bounded per-subscriber queues with slow-consumer drop counters**.

### 4.3 Backpressure & Slow-Consumer Eviction Policy
When a subscriber's write ring buffer exceeds its high-water mark (e.g., `80%` full):
1. Increment `slow_consumer_drops` counter.
2. For **lossy telemetry streams** (SSE metrics/logs): drop the oldest unread frame or coalesce updates.
3. For **strict ordered streams** (WebSocket RPC/state): send Close `1008` (Policy Violation) or `1001` (Going Away) and evict the socket immediately so one stalled mobile client never causes unbounded RSS growth or head-of-line blocking for healthy subscribers.

---

## 5. Zero-Drop Graceful Shutdown & Kubernetes `preStop` Checklist

`runtime/isurus_shutdown.h` provides a POSIX/Win32 graceful shutdown controller (`isurus_shutdown_t`) designed for zero-drop rolling deploys:

1. **Async-Signal-Safe Self-Pipe**: `isurus_shutdown_posix_handler` catches `SIGTERM`/`SIGINT`, sets `volatile sig_atomic_t isurus_shutdown_sig_flag = 1`, saves/restores `errno`, and writes 1 byte to `isurus_shutdown_pipe_wfd` so `epoll_wait`/`kevent` wakes immediately without polling lag.
2. **Ordered Shutdown Hooks**: Up to `ISURUS_SHUTDOWN_MAX_HOOKS` (`256`) priority-ordered hooks with FIFO tie-breaking (e.g., `priority=10` stop listener accept, `priority=50` drain workers, `priority=90` close DB pools).
3. **Health/Readiness Probe Flip**:
   - `RUNNING`: `/healthz -> 200`, `/readyz -> 200`.
   - `DRAINING` (triggered on `SIGTERM`/`SIGINT` when `in_flight > 0`): `/healthz -> 200` (keeps container alive during drain), **`/readyz -> 503`** (removes Pod from Service Endpoints).
   - `STOPPED` (when `in_flight == 0` or hard deadline expires): `/healthz -> 503`, `/readyz -> 503`, execute hooks, exit `0`.

### Kubernetes Pod Spec Checklist

```yaml
spec:
  terminationGracePeriodSeconds: 45
  containers:
    - name: isurus-edge
      readinessProbe:
        httpGet: { path: /readyz, port: 8080 }
        periodSeconds: 2
        failureThreshold: 1
      livenessProbe:
        httpGet: { path: /healthz, port: 8080 }
        periodSeconds: 5
        failureThreshold: 3
      lifecycle:
        preStop:
          exec:
            # Allow kube-proxy / Ingress to observe endpoint removal before SIGTERM arrives
            command: ["sh", "-c", "sleep 5"]
```

- Set `terminationGracePeriodSeconds` > `preStop sleep (5s) + max drain timeout (e.g. 30s) + hook cleanup buffer (10s)`.
- Never return `503` from `/healthz` during `DRAINING` — doing so causes kubelet to `SIGKILL` in-flight requests prematurely.

---

## 6. Linux Kernel Tuning Guide (C10K / C100K)

Apply via `/etc/sysctl.d/99-isurus-c10k.conf` (`sysctl --system`) and verify `limits.conf` / systemd `LimitNOFILE`:

```ini
# Maximum queued incoming TCP connections (match reactor listen_backlog)
net.core.somaxconn = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.core.netdev_max_backlog = 65535

# Ephemeral port range for outbound upstream/proxy pools
net.ipv4.ip_local_port_range = 10240 65535

# Safe TIME_WAIT reuse for outbound client sockets (keep tcp_tw_recycle unset — removed in Linux 4.12)
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15

# Default/max TCP socket buffer autotuning (balanced for C10K+ without OOM)
net.core.rmem_default = 65536
net.core.wmem_default = 65536
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 65536 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216

# System-wide file descriptor ceiling
fs.file-max = 2097152
```

### Per-Process Descriptor Limit
```bash
# Interactive shell
ulimit -n 200000

# systemd unit (/etc/systemd/system/isurus-edge.service)
# [Service]
# LimitNOFILE=200000
```

### Quick Diagnostic Commands
```bash
# Verify current reactor socket state distribution
ss -s

# Check ephemeral port exhaustion & TIME_WAIT count
ss -tan | awk '{print $1}' | sort | uniq -c | sort -rn

# Confirm open fd headroom vs max_conns
cat /proc/$(pidof isurus-edge)/limits | grep "Max open files"
ls /proc/$(pidof isurus-edge)/fd | wc -l
```

---

## 7. Jekyll / Liquid Safety Note for Isurus F-Strings

When embedding literal double-brace snippets in docs published with GitHub Pages Jekyll, wrap them in `raw`/`endraw` Liquid tags so template rendering never strips braces:

{% raw %}
```isurus
fn format_metric_json(route: str, status: i64) -> str {
    return f"{{\"route\":\"{route}\",\"status\":{status}}}"
}
```
{% endraw %}
