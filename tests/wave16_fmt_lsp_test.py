#!/usr/bin/env python3
"""Integration test for Wave 16 C FFI fmt idempotency and LSP features.

Verifies:
  1. `isurus fmt` idempotency and `--check` on Wave 16 FFI syntax:
     - `#[link(lib = "...")]`, `#[repr(C)]`
     - `opaque type Foo;`
     - `extern "C" { ... }` blocks and variadic `...` params
     - `pub extern "C" fn ...` callback exports
     - `Ptr[T]`, `MutPtr[T]`, `c_str`, `c_int`, `c_size`, etc.
  2. LSP `documentSymbol`, `completion`, `hover`, and `codeAction` (quick-fix
     for missing `uses [FFI("...")]`).
  3. VS Code TextMate grammar JSON validity and coverage of Wave 16 tokens.
"""

import json
import os
import subprocess
import sys
import tempfile

WAVE16_SAMPLE = """mod wave16_ffi_demo

#[repr(C)]
pub struct CPoint {
    x: c_int,
    y: c_int,
}

opaque type Sqlite3Db;

#[link(lib = "sqlite3")]
extern "C" {
    fn sqlite3_open(filename: c_str, pp_db: MutPtr[Ptr[Sqlite3Db]]) -> c_int uses [FFI("sqlite3")]
    fn sqlite3_close(db: MutPtr[Sqlite3Db]) -> c_int uses [FFI("sqlite3")]
}

#[link(lib = "c")]
extern "C" fn printf(fmt: c_str, ...) -> c_int uses [FFI("c")]

pub extern "C" fn on_tick(code: c_int) -> c_int {
    return code
}

fn call_missing_cap(db: MutPtr[Sqlite3Db]) -> c_int {
    return sqlite3_close(db)
}

fn main() -> i64 uses [FFI("sqlite3"), FFI("c")] {
    let p: Ptr[Sqlite3Db] = ptr_null()
    let is_null = ptr_is_null(p)
    if is_null {
        return 0
    }
    return 1
}
"""


def send_msg(proc, payload):
    body = json.dumps(payload).encode("utf-8")
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
    proc.stdin.write(header + body)
    proc.stdin.flush()


def recv_msg(proc):
    content_length = None
    while True:
        line = proc.stdout.readline()
        if not line:
            raise EOFError("Unexpected EOF from isurus lsp stdout")
        text = line.decode("ascii", errors="replace").strip()
        if text == "":
            break
        if text.lower().startswith("content-length:"):
            content_length = int(text.split(":", 1)[1].strip())
    if content_length is None:
        raise ValueError("Missing Content-Length header")
    body = proc.stdout.read(content_length)
    return json.loads(body.decode("utf-8"))


def check_fmt_idempotent(binary):
    with tempfile.TemporaryDirectory(prefix="isurus_w16_fmt_") as tmpdir:
        path = os.path.join(tmpdir, "wave16_ffi_demo.isr")
        with open(path, "w", encoding="utf-8") as f:
            f.write(WAVE16_SAMPLE)

        r1 = subprocess.run([binary, "fmt", path], capture_output=True, text=True, timeout=30)
        assert r1.returncode == 0, f"fmt pass 1 failed: stdout={r1.stdout!r} stderr={r1.stderr!r}"
        with open(path, "r", encoding="utf-8") as f:
            once = f.read()

        r2 = subprocess.run([binary, "fmt", path], capture_output=True, text=True, timeout=30)
        assert r2.returncode == 0, f"fmt pass 2 failed: stdout={r2.stdout!r} stderr={r2.stderr!r}"
        with open(path, "r", encoding="utf-8") as f:
            twice = f.read()
        assert twice == once, f"fmt not idempotent:\n--- once ---\n{once}\n--- twice ---\n{twice}"

        rc = subprocess.run([binary, "fmt", "--check", path], capture_output=True, text=True, timeout=30)
        assert rc.returncode == 0, f"fmt --check failed: stdout={rc.stdout!r} stderr={rc.stderr!r}"

        for token in (
            "#[repr(C)]",
            "opaque type Sqlite3Db;",
            "#[link(lib = \"sqlite3\")]",
            "extern \"C\"",
            "...",
            "pub extern \"C\" fn on_tick",
            "Ptr[Sqlite3Db]",
            "MutPtr[Sqlite3Db]",
            "c_str",
            "c_int",
        ):
            assert token in once, f"formatted output lost required token {token!r}:\n{once}"


def check_lsp_wave16(binary):
    proc = subprocess.Popen(
        [binary, "lsp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        send_msg(proc, {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"capabilities": {}},
        })
        init_resp = recv_msg(proc)
        assert init_resp.get("id") == 1, init_resp

        uri = "file:///tmp/wave16_ffi_demo.isr"
        send_msg(proc, {
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": uri,
                    "languageId": "isurus",
                    "version": 1,
                    "text": WAVE16_SAMPLE,
                }
            },
        })
        diag_notif = recv_msg(proc)
        assert diag_notif.get("method") == "textDocument/publishDiagnostics", diag_notif

        # 1. Document symbols
        send_msg(proc, {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/documentSymbol",
            "params": {"textDocument": {"uri": uri}},
        })
        sym_resp = recv_msg(proc)
        assert sym_resp.get("id") == 2, sym_resp
        sym_names = {s["name"] for s in sym_resp["result"]}
        for expected in ("CPoint", "Sqlite3Db", "sqlite3_open", "sqlite3_close", "printf", "on_tick", "main"):
            assert expected in sym_names, f"missing document symbol {expected!r} in {sym_names}"

        # 2. Completions (empty prefix inside main)
        send_msg(proc, {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "textDocument/completion",
            "params": {
                "textDocument": {"uri": uri},
                "position": {"line": 28, "character": 0},
            },
        })
        comp_resp = recv_msg(proc)
        assert comp_resp.get("id") == 3, comp_resp
        labels = {item["label"] for item in comp_resp["result"]}
        for expected in (
            "opaque",
            "extern",
            "Ptr",
            "MutPtr",
            "c_str",
            "c_int",
            "c_size",
            "ptr_null",
            "ptr_is_null",
            "ptr_cast",
            "cstr_from_str",
            "str_from_cstr",
            "ffi_sizeof",
            "ffi_errno",
        ):
            assert expected in labels, f"missing completion {expected!r}"

        # 3. Hover checks (opaque type, C struct, intrinsic)
        hover_cases = [
            (8, 14, "Sqlite3Db"),
            (3, 12, "CPoint"),
            (28, 28, "ptr_null"),
        ]
        req_id = 10
        for line, col, needle in hover_cases:
            send_msg(proc, {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "textDocument/hover",
                "params": {
                    "textDocument": {"uri": uri},
                    "position": {"line": line, "character": col},
                },
            })
            resp = recv_msg(proc)
            assert resp.get("id") == req_id, resp
            result = resp.get("result")
            assert result is not None, f"null hover for {needle} at {line}:{col}"
            value = result["contents"]["value"]
            assert needle in value, f"expected {needle!r} in hover {value!r}"
            req_id += 1

        # 4. Code action quick-fix for missing uses [FFI("sqlite3")] on call_missing_cap (line 24)
        send_msg(proc, {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "textDocument/codeAction",
            "params": {
                "textDocument": {"uri": uri},
                "range": {
                    "start": {"line": 24, "character": 0},
                    "end": {"line": 24, "character": 40},
                },
                "context": {"diagnostics": []},
            },
        })
        ca_resp = recv_msg(proc)
        assert ca_resp.get("id") == req_id, ca_resp
        titles = [a["title"] for a in ca_resp.get("result", [])]
        assert any('FFI("sqlite3")' in t for t in titles), f"missing FFI quick-fix in {titles}"
        req_id += 1

        # Shutdown cleanly
        send_msg(proc, {"jsonrpc": "2.0", "id": req_id, "method": "shutdown", "params": None})
        shut = recv_msg(proc)
        assert shut.get("id") == req_id and shut.get("result") is None, shut
        send_msg(proc, {"jsonrpc": "2.0", "method": "exit", "params": None})
        proc.wait(timeout=5)
        assert proc.returncode == 0, f"unexpected LSP exit code: {proc.returncode}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def check_tm_grammar(repo_root):
    grammar_path = os.path.join(repo_root, "editors", "vscode", "syntaxes", "isurus.tmLanguage.json")
    assert os.path.exists(grammar_path), f"missing grammar: {grammar_path}"
    with open(grammar_path, "r", encoding="utf-8") as f:
        text = f.read()
    data = json.loads(text)
    assert data.get("scopeName") == "source.isurus"
    for token in ("opaque", "extern", "Ptr", "MutPtr", "c_int", "c_str", "c_size"):
        assert token in text, f"missing Wave 16 grammar token {token!r} in {grammar_path}"


def main():
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    binary = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        repo_root, "target", "debug", "isurus"
    )
    assert os.path.exists(binary), f"isurus binary not found: {binary}"

    check_fmt_idempotent(binary)
    check_lsp_wave16(binary)
    check_tm_grammar(repo_root)
    print("PASS: wave16_fmt_lsp_test.py")


if __name__ == "__main__":
    main()
