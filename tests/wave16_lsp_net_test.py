#!/usr/bin/env python3
"""Wave 16 Track 9: LSP completion & hover test for C10K reactor built-ins."""
import json
import subprocess
import sys


def send_msg(proc, obj):
    body = json.dumps(obj).encode("utf-8")
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("utf-8")
    proc.stdin.write(header + body)
    proc.stdin.flush()


def recv_msg(proc):
    headers = {}
    while True:
        line = proc.stdout.readline().decode("utf-8")
        if not line:
            return None
        if line in ("\r\n", "\n"):
            break
        k, v = line.split(":", 1)
        headers[k.strip().lower()] = v.strip()
    n = int(headers.get("content-length", "0"))
    body = proc.stdout.read(n).decode("utf-8")
    return json.loads(body)


def main():
    bin_path = sys.argv[1] if len(sys.argv) > 1 else "target/debug/isurus"
    proc = subprocess.Popen(
        [bin_path, "lsp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"capabilities": {}},
        })
        init_resp = recv_msg(proc)
        assert init_resp and "result" in init_resp, f"bad init: {init_resp}"

        doc_text = (
            "mod wave16_lsp_test\n"
            "fn main() uses [Net] {\n"
            "    let b: str = reactor_backend_name()\n"
            "    let s: i64 = reactor_server_new(2, 5000)\n"
            "    let d: i64 = reactor_server_drain(s, 1000)\n"
            "    let p = reactor_\n"
            "}\n"
        )
        uri = "file:///tmp/wave16_lsp_test.isr"
        send_msg(proc, {
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": uri, "languageId": "isurus", "version": 1, "text": doc_text}},
        })
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 2, "method": "textDocument/completion",
            "params": {"textDocument": {"uri": uri}, "position": {"line": 5, "character": 20}},
        })
        comp_resp = None
        for _ in range(5):
            m = recv_msg(proc)
            if m and m.get("id") == 2:
                comp_resp = m
                break
        assert comp_resp is not None, "no completion response"
        items = comp_resp["result"]
        if isinstance(items, dict):
            items = items.get("items", [])
        by_label = {it["label"]: it for it in items}
        expected = [
            "reactor_server_new",
            "reactor_server_route",
            "reactor_server_start",
            "reactor_server_active_conns",
            "reactor_server_total_reqs",
            "reactor_server_is_draining",
            "reactor_server_drain",
            "reactor_server_close",
            "reactor_backend_name",
        ]
        for name in expected:
            assert name in by_label, f"missing completion item: {name}"
            assert by_label[name].get("kind") == 3, f"expected kind=3 for {name}"

        for req_id, (line, col, sym) in enumerate([
            (2, 22, "reactor_backend_name"),
            (3, 22, "reactor_server_new"),
            (4, 22, "reactor_server_drain"),
        ], start=10):
            send_msg(proc, {
                "jsonrpc": "2.0", "id": req_id, "method": "textDocument/hover",
                "params": {"textDocument": {"uri": uri}, "position": {"line": line, "character": col}},
            })
            hresp = None
            for _ in range(5):
                m = recv_msg(proc)
                if m and m.get("id") == req_id:
                    hresp = m
                    break
            assert hresp and hresp.get("result"), f"no hover for {sym}: {hresp}"
            val = json.dumps(hresp["result"])
            assert sym in val, f"hover missing {sym}: {val}"

        print("PASS: wave16_lsp_net_test.py")
        print(f"  lsp completion (kind=3): {len(expected)} reactor built-ins")
        print("  lsp hover: reactor_server_new, reactor_server_drain, reactor_backend_name")
    finally:
        proc.terminate()
        proc.wait(timeout=5)


if __name__ == "__main__":
    main()
