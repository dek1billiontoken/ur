# Notes API baselines

Go and Rust implementations of `examples/backend_api/SPEC.md`. They give the
Isurus server something to be compared with. They are not part of the root Cargo
package, and root `[dependencies]` stays empty.

- `go/`: `net/http` and `pgx/v5` with `pgxpool`.
- `rust/`: `axum` and `tokio-postgres` with `deadpool-postgres`. It has its own
  `[workspace]` and `Cargo.lock`.

## Run

```sh
examples/backend_api/run.sh go
examples/backend_api/run.sh rust
examples/backend_api/run.sh isurus           # needs examples/backend_api/server.isr
examples/backend_api/run.sh cmd ./my-server  # any program that follows the spec
```

`run.sh` needs Postgres 16 (`PGBIN`, default `/usr/lib/postgresql/16/bin`),
Python 3, `curl`, a C compiler, and Go or Cargo for the baselines. Settings:
`SKIP_LOAD=1`, `LOAD_CONNS`, `LOAD_WARMUP`, `LOAD_SECONDS`, `DB_POOL_SIZE`,
`KDF_ROUNDS`, `KEEP_LOGS=dir`.

The conformance test also runs alone against a server that is already up:

```sh
python3 examples/backend_api/conformance.py http://127.0.0.1:8080
```

`--token-ttl N` (with `N <= 30`) turns on the expiry test. `--pg-dsn` turns on
the check that no password or token is stored in clear.

## Load test

`examples/backend_api/loadgen.c` is a closed-loop generator: one thread and one
keep-alive connection per client, one request in flight on each. Every client has
its own user with 50 seeded notes.

| Mix | Requests |
| --- | --- |
| read-heavy | 45% get one note, 45% list 20, 10% create |
| write-heavy | 50% create, 30% delete, 20% get one note |

Login and signup are not in the mixes, so password hashing cost does not show in
these numbers.

## Measured (provisional)

2026-12-26. **Other builds and tests were running on the machine during every
run.** Measure again on a quiet machine before comparing anything.

Setup: 4 cores (Intel Xeon 2.10 GHz, virtual machine), 15 GiB, Linux 6.18,
Postgres 16.16 with default settings (`fsync` on), Go 1.27.5, rustc 1.100.1.
Server, Postgres and generator on the same machine over loopback. 32
connections, pool of 16, 3 s warm-up, 10 s measured. No errors and no
reconnects in any run.

| Server | Mix | Run | Requests/s | p50 ms | p99 ms |
| --- | --- | --- | ---: | ---: | ---: |
| Go | read | 1 | 6777 | 3.60 | 18.48 |
| Go | read | 2 | 8002 | 3.14 | 15.63 |
| Rust | read | 1 | 9362 | 3.19 | 7.25 |
| Rust | read | 2 | 7998 | 2.84 | 10.75 |
| Go | write | 1 | 4550 | 6.28 | 20.60 |
| Go | write | 2 | 4427 | 6.56 | 20.04 |
| Rust | write | 1 | 6376 | 4.57 | 12.13 |
| Rust | write | 2 | 5527 | 5.35 | 14.81 |

Earlier runs the same day ranged from 3500 to 11000 requests/s for the same
binaries, so the spread from other work is far larger than the difference
between Go and Rust. These numbers do not rank them.

### Is the generator the bottleneck?

No. Against a stub that answers with canned replies, the same generator on the
same machine reached 165,000 to 480,000 requests/s, at least 20 times any server
result. While loading a real server it used 0.08 to 0.17 of one core. It still
shares the 4 cores with the server and Postgres, as any same-machine test does.
