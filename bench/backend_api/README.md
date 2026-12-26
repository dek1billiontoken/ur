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
examples/backend_api/run.sh isurus
examples/backend_api/run.sh cmd ./my-server  # any program that follows the spec
```

`run.sh` needs Postgres 16 (`PGBIN`, default `/usr/lib/postgresql/16/bin`),
Python 3, `curl`, a C compiler, and Go or Cargo for the baselines. Settings:
`SKIP_LOAD=1`, `LOAD_CONNS`, `LOAD_WARMUP`, `LOAD_SECONDS`, `DB_POOL_SIZE`,
`ARGON2_MEMORY_KIB`, `ARGON2_PASSES`, `KEEP_LOGS=dir`.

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

## Measured

2026-12-26, on an otherwise idle machine: 4 cores (Intel Xeon 2.10 GHz, virtual
machine), 15 GiB, Linux 6.18, Postgres 16.16 with default settings (`fsync` on),
Go 1.27.5, rustc 1.100.1, gcc 13. Server, Postgres and generator on the same
machine over loopback. 32 connections, pool of 16, 2 s warm-up, 5 s measured, the
three servers in turn. No errors in any run. Requests per second (p99 in ms):

| Mix | Run | Isurus | Go | Rust |
| --- | --- | ---: | ---: | ---: |
| read | 1 | 13114 (4.95) | 13528 (6.58) | 16000 (4.99) |
| read | 2 | 13673 (4.78) | 13829 (6.37) | 17553 (3.81) |
| read | 3 | 14180 (4.55) | 14101 (6.11) | 16106 (4.74) |
| write | 1 | 11550 (5.30) | 8567 (8.35) | 11664 (5.45) |
| write | 2 | 11345 (5.41) | 9399 (7.56) | 12451 (4.95) |
| write | 3 | 11966 (4.91) | 9755 (7.27) | 11655 (5.64) |

Postgres takes much of the machine in every run, so this compares whole small
backends, not the languages alone. Results on another machine will differ.

### Is the generator the bottleneck?

No. Against a stub that answers with canned replies, the same generator on the
same machine reached about 600,000 requests/s, over 30 times any server result. While
loading a real server it used about 0.2 of one core. It still
shares the 4 cores with the server and Postgres, as any same-machine test does.
