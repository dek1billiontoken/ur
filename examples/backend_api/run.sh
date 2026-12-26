#!/usr/bin/env bash
# Starts a private Postgres 16, starts one Notes API implementation, runs the
# conformance test and the load test, and stops everything it started.
#
#   run.sh go | rust | isurus
#   run.sh cmd PROGRAM [ARGS...]     any server that follows SPEC.md "Process contract"
#
# Settings (environment): PGBIN, SKIP_LOAD=1, LOAD_CONNS (32), LOAD_WARMUP (3),
# LOAD_SECONDS (10, warm-up plus this at most 20), DB_POOL_SIZE (16),
# ARGON2_MEMORY_KIB (19456), ARGON2_PASSES (2), KEEP_LOGS=DIR.
# Run it as a normal user, or as root: Postgres then runs as `postgres` or `nobody`.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
PGBIN=${PGBIN:-/usr/lib/postgresql/16/bin}
IMPL=${1:?usage: run.sh go|rust|isurus|cmd PROGRAM...}
shift

[ -x "$PGBIN/initdb" ] || { echo "no Postgres in $PGBIN (set PGBIN)" >&2; exit 2; }

WORK=$(mktemp -d)
SERVER_PID=""
STUB_PID=""
PG_STARTED=""

if [ "$(id -u)" = 0 ]; then
    PGOS=$(id -u postgres >/dev/null 2>&1 && echo postgres || echo nobody)
    as_pg() { (cd "$WORK" && HOME="$WORK/pg" runuser -u "$PGOS" -- "$@"); }
else
    PGOS=""
    as_pg() { "$@"; }
fi

stop_server() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
        SERVER_PID=""
    fi
}

cleanup() {
    status=$?
    stop_server
    if [ -n "$STUB_PID" ]; then kill "$STUB_PID" 2>/dev/null || true; fi
    if [ -n "$PG_STARTED" ]; then
        as_pg "$PGBIN/pg_ctl" -D "$WORK/pg/data" -m immediate -w stop >/dev/null 2>&1 || true
    fi
    if [ -n "${KEEP_LOGS:-}" ]; then
        mkdir -p "$KEEP_LOGS" && cp "$WORK"/*.log "$WORK"/pg/*.log "$KEEP_LOGS"/ 2>/dev/null || true
    fi
    if [ "$status" != 0 ] && [ -s "$WORK/server.log" ]; then
        echo "--- last lines of the server log ---" >&2
        tail -20 "$WORK/server.log" >&2
    fi
    rm -rf "$WORK"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

free_port() {
    python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'
}

# ---- build the server before anything is started
case "$IMPL" in
    go)
        GO=$(command -v go || echo /usr/local/go/bin/go)
        (cd "$ROOT/bench/backend_api/go" && GOFLAGS=-p=1 "$GO" build -o "$WORK/server" .)
        SERVER=("$WORK/server") ;;
    rust)
        RUST_TARGET=${RUST_BASELINE_TARGET:-$ROOT/target/backend_api_rust}
        CARGO_TARGET_DIR="$RUST_TARGET" cargo build --release --locked -j1 \
            --manifest-path "$ROOT/bench/backend_api/rust/Cargo.toml"
        SERVER=("$RUST_TARGET/release/notes-api-baseline") ;;
    isurus)
        SRC="$HERE/server.isr"
        [ -f "$SRC" ] || { echo "$SRC does not exist yet" >&2; exit 2; }
        if [ -z "${ISURUS:-}" ]; then
            (cd "$ROOT" && cargo build --release -j1)
            ISURUS=$ROOT/target/release/isurus
        fi
        "$ISURUS" build --release "$SRC" -o "$WORK/server"
        SERVER=("$WORK/server") ;;
    cmd)
        [ "$#" -gt 0 ] || { echo "run.sh cmd needs a program" >&2; exit 2; }
        SERVER=("$@") ;;
    *) echo "unknown implementation: $IMPL" >&2; exit 2 ;;
esac
LOADGEN="$WORK/loadgen"
"${CC:-cc}" -std=c99 -O2 -Wall -Wextra -Werror -pthread "$HERE/loadgen.c" -o "$LOADGEN"

# ---- private Postgres
# The password exists only in this process, its children and, for a moment, a
# mode 600 file. It never appears on a command line.
PASSWORD=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
chmod 755 "$WORK"
mkdir -m 700 "$WORK/pg"
(umask 077; printf '%s\n' "$PASSWORD" > "$WORK/pg/pwfile")
if [ -n "$PGOS" ]; then chown -R "$PGOS" "$WORK/pg"; fi
PGPORT=$(free_port)
as_pg "$PGBIN/initdb" -D "$WORK/pg/data" -U admin --auth=scram-sha-256 --pwfile="$WORK/pg/pwfile" \
    -E UTF8 --locale=C >"$WORK/initdb.log"
rm -f "$WORK/pg/pwfile"
PG_STARTED=1
as_pg "$PGBIN/pg_ctl" -D "$WORK/pg/data" -l "$WORK/pg/postgres.log" -w start \
    -o "-p $PGPORT -c listen_addresses=127.0.0.1 -c unix_socket_directories='' -c max_connections=100" >/dev/null

export PGHOST=127.0.0.1 PGPORT PGSSLMODE=disable PGPASSWORD="$PASSWORD"
printf "CREATE ROLE notes LOGIN PASSWORD '%s';\nCREATE DATABASE notes OWNER notes;\n" "$PASSWORD" |
    "$PGBIN/psql" -X -q -w -v ON_ERROR_STOP=1 -U admin -d postgres
export PGUSER=notes PGDATABASE=notes
"$PGBIN/psql" -X -q -w -v ON_ERROR_STOP=1 -f "$HERE/schema.sql"
"$PGBIN/psql" -X -At -w -c 'SHOW server_version'

export DB_POOL_SIZE=${DB_POOL_SIZE:-16} ARGON2_MEMORY_KIB=${ARGON2_MEMORY_KIB:-19456} ARGON2_PASSES=${ARGON2_PASSES:-2}

start_server() { # $1 = token lifetime
    PORT=$(free_port)
    export PORT
    TOKEN_TTL_SECONDS=$1 "${SERVER[@]}" >>"$WORK/server.log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 200); do
        kill -0 "$SERVER_PID" 2>/dev/null || { echo "server exited at start" >&2; exit 1; }
        if curl -fsS --noproxy '*' -m 2 "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then return; fi
        sleep 0.05
    done
    echo "server did not become healthy" >&2
    exit 1
}

PATH="$PATH:$PGBIN"
failed=0

echo "== token expiry (TOKEN_TTL_SECONDS=4)"
start_server 4
python3 "$HERE/conformance.py" "http://127.0.0.1:$PORT" --token-ttl 4 -k expired_token -k normal_flow || failed=1
stop_server

echo "== conformance"
start_server 3600
python3 "$HERE/conformance.py" "http://127.0.0.1:$PORT" --token-ttl 3600 --pg-dsn "dbname=notes" || failed=1

if [ "${SKIP_LOAD:-}" != 1 ]; then
    conns=${LOAD_CONNS:-32}
    warm=${LOAD_WARMUP:-3}
    secs=${LOAD_SECONDS:-10}
    for mix in read write; do
        echo "== load: $mix-heavy"
        "$LOADGEN" "$PORT" "$mix" -c "$conns" -w "$warm" -d "$secs" || failed=1
    done
    kill -0 "$SERVER_PID" 2>/dev/null || { echo "server died under load" >&2; failed=1; }
    stop_server
    # The same generator against a canned reply: its own ceiling on this machine.
    PORT=$(free_port)
    "$LOADGEN" "$PORT" stub &
    STUB_PID=$!
    sleep 0.3
    for mix in read write; do
        echo "== generator ceiling: $mix-heavy against a stub"
        "$LOADGEN" "$PORT" "$mix" -c "$conns" -w 1 -d 5 || failed=1
    done
fi

[ "$failed" = 0 ] && echo "RESULT: PASS ($IMPL)" || echo "RESULT: FAIL ($IMPL)"
exit "$failed"
