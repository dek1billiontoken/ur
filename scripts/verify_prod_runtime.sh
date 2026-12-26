#!/usr/bin/env bash
set -euo pipefail

# Production Runtime Verification Script
# Compiles and executes all 11 strict ISO C99 production runtime test suites.
# Usage: scripts/verify_prod_runtime.sh [--asan]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

USE_ASAN=0
if [[ "${1:-}" == "--asan" ]]; then
  USE_ASAN=1
fi

OUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/isurus_prod_verify.XXXXXX")"
trap 'rm -rf "$OUT_DIR"' EXIT

BASE_FLAGS=(-std=c99 -O2 -Wall -Wextra -Werror -pthread -Iruntime -Iruntime/vendor)
if [[ "$USE_ASAN" -eq 1 ]]; then
  BASE_FLAGS+=(-fsanitize=address,undefined -fno-omit-frame-pointer -O1 -g)
fi

TESTS=(
  "test_graceful_shutdown:"
  "test_worker_scheduler:"
  "test_ws_full:"
  "test_log_otel:"
  "test_crypto_audited:runtime/vendor/monocypher.c"
  "test_heap_prof:"
  "test_h2_mux:"
  "test_h2_proto:"
  "test_tls_server:"
  "test_tls_transport:"
  "test_prod_runtime_e2e:runtime/vendor/monocypher.c"
)

PASS=0
for entry in "${TESTS[@]}"; do
  name="${entry%%:*}"
  extra="${entry#*:}"
  bin="$OUT_DIR/$name"
  echo "=== [build+run] $name ==="
  if [[ -n "$extra" ]]; then
    cc "${BASE_FLAGS[@]}" "tests/${name}.c" "$extra" -o "$bin"
  else
    cc "${BASE_FLAGS[@]}" "tests/${name}.c" -o "$bin"
  fi
  "$bin"
  PASS=$((PASS + 1))
done

echo ""
echo "PROD RUNTIME VERIFY: ${PASS}/${#TESTS[@]} suites PASSED (asan=${USE_ASAN})"
