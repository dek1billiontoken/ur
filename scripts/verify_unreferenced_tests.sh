#!/usr/bin/env bash
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
ISURUS_BIN="${ISURUS_BIN:-$ROOT/target/debug/isurus}"
CC="${CC:-cc}"
NODE="${NODE:-node}"
PYTHON="${PYTHON:-python3}"
JOBS="${TEST_JOBS:-3}"
ISURUS_CC_FLAGS="${ISURUS_CC_FLAGS:--std=c99 -Wall -Wextra -Werror -pthread -fsanitize=address,undefined -fno-omit-frame-pointer}"
export ISURUS_CC_FLAGS
if [[ ! "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
  echo "TEST_JOBS must be a positive integer (got '$JOBS')" >&2
  exit 2
fi
if [[ ! -x "$ISURUS_BIN" ]]; then
  echo "isurus binary not found/executable: $ISURUS_BIN" >&2
  exit 2
fi

OUT="$(mktemp -d "${TMPDIR:-/tmp}/isurus-test-coverage.XXXXXX")"
trap 'rm -rf "$OUT"' EXIT

# All supported test formats are discovered from tests/. A format that is not
# handled below is an error so new test files cannot silently disappear.
mapfile -d '' ALL_FILES < <(find tests -maxdepth 1 -type f -print0 | sort -z)
DISCOVERED=()
for file in "${ALL_FILES[@]}"; do
  case "${file##*.}" in
    c|isr|py|mjs|rs|sh) DISCOVERED+=("$file") ;;
    txt) ;; # ACVP and X-Wing vector data, consumed by Rust conformance tests.
    *) echo "Unclassified file under tests/: $file" >&2; exit 2 ;;
  esac
done
UNCLASSIFIED=()
for file in "${DISCOVERED[@]}"; do
  case "$file" in
    *.c|*.isr|*.py|*.mjs|*.rs|*.sh) ;;
    *) UNCLASSIFIED+=("$file") ;;
  esac
done
if ((${#UNCLASSIFIED[@]})); then
  printf 'Unclassified tests (add an execution rule):\n' >&2
  printf '  %s\n' "${UNCLASSIFIED[@]}" >&2
  exit 2
fi

# The existing workflow/scripts are the coverage registry for tests that are
# already run. Any discovered test not named there is run by this runner.
SELECTED=()
COVERED=0
for file in "${DISCOVERED[@]}"; do
  if [[ "$file" == *.rs ]]; then
    COVERED=$((COVERED + 1)) # cargo test discovers Rust tests automatically.
  elif grep -rlF -- "$(basename "$file")" .github/workflows scripts 2>/dev/null | grep -vFq "scripts/verify_unreferenced_tests.sh"; then
    COVERED=$((COVERED + 1))
  else
    SELECTED+=("$file")
  fi
done

printf 'Test inventory: %d discovered, %d referenced by existing CI/scripts, %d selected here (max jobs %s)\n' \
  "${#DISCOVERED[@]}" "$COVERED" "${#SELECTED[@]}" "$JOBS"
echo 'Service dependencies: none among selected tests; live PostgreSQL/Redis C fixtures use local mock sockets.'

run_test() {
  local file="$1"
  local name="$(basename "$file")"
  local bin="$OUT/${name%.*}"
  local -a flags=(-std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pthread -I. -Iruntime -Iruntime/vendor -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer)
  local -a extra_sources=()
  local -a extra_libs=()

  case "$file" in
    *.c)
      # The only audited crypto C test with an out-of-line vendored source.
      if [[ "$name" == test_jwt_ed25519.c ]]; then
        extra_sources+=(runtime/vendor/monocypher.c)
      fi
      local -a variants=(default)
      case "$name" in
        test_tls_server.c|test_tls_transport.c|tls_server_live_test.c)
          variants=(default openssl)
          ;;
      esac
      for variant in "${variants[@]}"; do
        local -a variant_flags=("${flags[@]}") variant_libs=("${extra_libs[@]}")
        local variant_bin="$bin-$variant"
        if [[ "$variant" == openssl ]]; then
          case "$name" in
            test_tls_server.c) variant_flags+=(-DISURUS_TLS_ENABLE_OPENSSL) ;;
            test_tls_transport.c|tls_server_live_test.c)
              variant_flags+=(-DISURUS_TLS_OPENSSL)
              ;;
          esac
          variant_libs+=(-lssl -lcrypto)
        fi
        "$CC" "${variant_flags[@]}" "$file" "${extra_sources[@]}" "${variant_libs[@]}" -lm -o "$variant_bin" || return $?
        ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=1:halt_on_error=1}" \
        UBSAN_OPTIONS="${UBSAN_OPTIONS:-print_stacktrace=1:halt_on_error=1}" "$variant_bin" || return $?
      done
      ;;
    *.isr)
      case "$name" in
        ffi_extern_c_test.isr)
          "$ISURUS_BIN" build --allow 'IO,FFI("mini_c_sdk"),FFI("z")' \
            --c-source tests/fixtures/mini_c_sdk.c "$file" -o "$bin" && "$bin"
          ;;
        wave16_bench_test.isr)
          "$ISURUS_BIN" bench --warmup 1 --samples 3 --json "$file"
          ;;
        *)
          "$ISURUS_BIN" test --allow 'IO,Net,Net.Listen,Crypto.Rng' "$file"
          ;;
      esac
      ;;
    *.py)
      case "$name" in
        lsp_code_actions_test.py|wave15_fmt_lsp_test.py|wave16_fmt_lsp_test.py|wave16_lsp_net_test.py)
          ISURUS_BIN="$ISURUS_BIN" "$PYTHON" "$file" "$ISURUS_BIN"
          ;;
        *) ISURUS_BIN="$ISURUS_BIN" "$PYTHON" "$file" ;;
      esac
      ;;
    *.mjs)
      ISURUS_BIN="$ISURUS_BIN" "$NODE" "$file"
      ;;
    *.sh)
      ISURUS_BIN="$ISURUS_BIN" bash "$file"
      ;;
    *)
      echo "No execution rule for $file" >&2
      return 2
      ;;
  esac
}

# Keep local and CI resource use bounded. Store one log and exit code per test.
run_batch() {
  local -a pids=() names=()
  local file name pid status index
  for file in "$@"; do
    name="$(basename "$file")"
    (run_test "$file" >"$OUT/$name.log" 2>&1; echo "$?" >"$OUT/$name.status") &
    pids+=("$!")
    names+=("$name")
    if ((${#pids[@]} >= JOBS)); then
      wait "${pids[0]}" || true
      pids=("${pids[@]:1}")
      names=("${names[@]:1}")
    fi
  done
  for pid in "${pids[@]}"; do wait "$pid" || true; done
}
run_batch "${SELECTED[@]}"

PASS=0
FAIL=0
for file in "${SELECTED[@]}"; do
  name="$(basename "$file")"
  status_file="$OUT/$name.status"
  if [[ -f "$status_file" ]] && [[ "$(<"$status_file")" == 0 ]]; then
    printf 'PASS %s\n' "$name"
    PASS=$((PASS + 1))
  else
    printf 'FAIL %s\n' "$name"
    [[ -f "$OUT/$name.log" ]] && cat "$OUT/$name.log"
    FAIL=$((FAIL + 1))
  fi
done
printf 'Unreferenced test summary: %d passed, %d failed, %d total\n' "$PASS" "$FAIL" "${#SELECTED[@]}"
((FAIL == 0))
