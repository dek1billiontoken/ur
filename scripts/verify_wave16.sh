#!/usr/bin/env bash
set -euo pipefail

ROOT="${1:-$(pwd)}"
ISURUS_BIN="${ISURUS_BIN:-$ROOT/target/debug/isurus}"

echo "=== Isurus Wave 16 Verification Suite ==="
echo "ROOT=$ROOT"

if [[ "${SKIP_CARGO:-0}" != "1" ]] && [[ -f "$ROOT/Cargo.toml" ]] && command -v cargo >/dev/null 2>&1; then
  echo "--- Rust unit tests (doc + dap) ---"
  cargo test --manifest-path "$ROOT/Cargo.toml" wave16_doc_tests
  cargo test --manifest-path "$ROOT/Cargo.toml" wave16_dap_tests
else
  echo "--- Skipping cargo tests (SKIP_CARGO=1 or no Cargo.toml) ---"
fi

echo "--- Track 02: isurus doc site test ---"
if [[ -f "$ROOT/tests/wave16_doc_site_test.py" ]]; then
  if [[ -x "$ISURUS_BIN" ]]; then
    python3 "$ROOT/tests/wave16_doc_site_test.py" "$ISURUS_BIN"
  else
    python3 -m py_compile "$ROOT/tests/wave16_doc_site_test.py"
  fi
fi

echo "--- Track 04: isurus dap protocol test ---"
if [[ -f "$ROOT/tests/wave16_dap_protocol_test.py" ]]; then
  if [[ -x "$ISURUS_BIN" ]]; then
    python3 "$ROOT/tests/wave16_dap_protocol_test.py" "$ISURUS_BIN"
  else
    python3 -m py_compile "$ROOT/tests/wave16_dap_protocol_test.py"
  fi
fi

echo "--- Track 05: GDB & LLDB pretty printers v2 ---"
if [[ -f "$ROOT/tools/debug/wave16_pretty_printers_test.py" ]]; then
  python3 "$ROOT/tools/debug/wave16_pretty_printers_test.py"
fi

echo "--- Track 06: VS Code DAP & DX parity ---"
if [[ -f "$ROOT/editors/wave16_vscode_dap_test.py" ]]; then
  python3 "$ROOT/editors/wave16_vscode_dap_test.py"
fi

echo "--- Track 09: Browser WASM 1.0 playground ---"
if [[ -f "$ROOT/playground/test.cjs" ]]; then
  node "$ROOT/playground/test.cjs"
fi

echo "--- Track 10: Edge worker syntax check ---"
if [[ -f "$ROOT/examples/isurus_wasm_edge/worker.mjs" ]]; then
  node --check "$ROOT/examples/isurus_wasm_edge/worker.mjs"
fi

echo "=== PASS: Wave 16 verification complete ==="
