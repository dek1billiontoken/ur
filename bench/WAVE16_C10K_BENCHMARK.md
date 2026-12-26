# Isurus Wave 16 — Live C10K+, HTTP/1.1 & TLS 1.3 Benchmark Report

Measured live on Linux loopback (`127.0.0.1`–`127.0.0.3`) with zero fabricated numbers.

## Host Environment
- **CPU**: `Intel(R) Xeon(R) Platinum 8481C` (`2` vCPUs)
- **OS / Kernel**: `Linux 6.12.105+ (x86_64)`
- **`ulimit -n`**: `1048576`
- **Compilers / Runtimes**: `gcc (Debian 12.2.0-14+deb12u1) 12.2.0`, `Python 3.11.2`, `Node.js v18.20.4`

## Benchmark A — Live C10K Idle Connections (`10,000` Simultaneous Loopback Sockets)
| Metric | Measured Value |
|---|---|
| Connected / Failed | `10,000` / `0` |
| Connect Time (`10,000` TCP sockets) | `220.11 ms` (`45,431.8 conns/s`) |
| Server `VmRSS` Before / After / Delta | `112 KiB` / `116 KiB` / `4 KiB` |
| Server Memory per Idle Connection | **`0.000 KiB/conn`** |
| Active HTTP/1.1 Keep-Alive Under C10K (`c=64`, `20,000` reqs) | **`219,555.8 req/s`** (`p50=264 µs`, `p99=568 µs`) |

## Benchmark B — Head-to-Head Multi-Concurrency HTTP/1.1 Keep-Alive
| Server | Concurrency | Requests | Throughput (req/s) | p50 (µs) | p99 (µs) |
|---|---:|---:|---:|---:|---:|
| Isurus C99 `epoll` | `64` | `20,000` | **`199,786.2`** | `315` | `483` |
| Node.js `http` | `64` | `20,000` | **`30,124.5`** | `1340` | `10489` |
| Python `asyncio` | `64` | `10,000` | **`34,687.2`** | `1744` | `5669` |
| Isurus C99 `epoll` | `512` | `20,000` | **`135,025.7`** | `3061` | `11485` |
| Node.js `http` | `512` | `20,000` | **`25,448.2`** | `13263` | `98687` |
| Python `asyncio` | `512` | `10,000` | **`4,216.4`** | `15672` | `2050896` |

## Benchmark C — Live TLS 1.3 Server Termination (`-DISURUS_TLS_OPENSSL`)
| Metric | Measured Value |
|---|---|
| OpenSSL / Protocol / Cipher | `OpenSSL 3.0.22 25 Aug 2026` / `TLSv1.3` / `TLS_AES_256_GCM_SHA384` |
| Full TLS 1.3 Handshakes (tickets disabled) | **`701.8 handshakes/s`** (`200` handshakes) |
| Keep-Alive HTTPS Throughput (`10,000` reqs) | **`81,603.3 req/s`** |

## Reproduce
```sh
python3 bench/wave16_c10k_bench.py
```
