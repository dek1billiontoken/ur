#!/usr/bin/env python3
"""End-to-end DAP 1.65 protocol test for Isurus Wave 16 Track 04 (`isurus dap`).

Verifies the full stdio session lifecycle using `Content-Length` framing:
  initialize -> launch -> setBreakpoints -> configurationDone ->
  threads -> stackTrace -> scopes -> variables -> evaluate -> disconnect

Checks Isurus C99 pretty-formatting for str, vec, Option, Result, and
Perceus RC headers, plus expandable child `variablesReference` lookups.

Usage:
  python3 wave16_dap_protocol_test.py [path/to/isurus]
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile


SAMPLE_PROGRAM = """mod dap_demo

pub fn main() -> i64 {
    let greeting = "hello isurus"
    return 0
}
"""


def send_dap(proc: subprocess.Popen[bytes], payload: dict) -> None:
    body = json.dumps(payload).encode("utf-8")
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
    assert proc.stdin is not None
    proc.stdin.write(header + body)
    proc.stdin.flush()


def recv_dap(proc: subprocess.Popen[bytes]) -> dict:
    assert proc.stdout is not None
    content_length = None
    while True:
        line = proc.stdout.readline()
        if not line:
            raise EOFError("DAP server closed stdout unexpectedly")
        text = line.decode("ascii", errors="replace").strip()
        if text == "":
            break
        if text.lower().startswith("content-length:"):
            content_length = int(text.split(":", 1)[1].strip())
    if content_length is None:
        raise ValueError("missing Content-Length header in DAP message")
    raw = proc.stdout.read(content_length)
    return json.loads(raw.decode("utf-8"))


def expect_response(proc: subprocess.Popen[bytes], command: str, seq: int) -> tuple[dict, list[dict]]:
    events: list[dict] = []
    while True:
        msg = recv_dap(proc)
        if msg.get("type") == "event":
            events.append(msg)
            continue
        if msg.get("type") == "response" and msg.get("request_seq") == seq:
            assert msg.get("success") is True, f"{command} failed: {msg}"
            assert msg.get("command") == command, f"expected {command}, got {msg}"
            return msg, events
        raise AssertionError(f"unexpected DAP message while awaiting {command}: {msg}")


def main() -> int:
    binary = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("ISURUS_BIN", "isurus")
    if shutil.which(binary) is None and not os.path.isfile(binary):
        print(f"error: isurus binary not found: {binary}", file=sys.stderr)
        return 2

    tmp = tempfile.mkdtemp(prefix="isurus_w16_dap_")
    proc = None
    try:
        prog_path = os.path.join(tmp, "dap_demo.isr")
        with open(prog_path, "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_PROGRAM)

        proc = subprocess.Popen(
            [binary, "dap"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # 1. initialize
        send_dap(proc, {"seq": 1, "type": "request", "command": "initialize", "arguments": {"adapterID": "isurus"}})
        init_resp, _ = expect_response(proc, "initialize", 1)
        assert init_resp["body"]["supportsConfigurationDoneRequest"] is True
        init_evt = recv_dap(proc)
        assert init_evt["type"] == "event" and init_evt["event"] == "initialized"

        # 2. launch
        send_dap(proc, {
            "seq": 2,
            "type": "request",
            "command": "launch",
            "arguments": {"program": prog_path, "stopOnEntry": True},
        })
        expect_response(proc, "launch", 2)

        # 3. setBreakpoints
        send_dap(proc, {
            "seq": 3,
            "type": "request",
            "command": "setBreakpoints",
            "arguments": {"source": {"path": prog_path}, "breakpoints": [{"line": 4}]},
        })
        bp_resp, _ = expect_response(proc, "setBreakpoints", 3)
        bps = bp_resp["body"]["breakpoints"]
        assert len(bps) == 1 and bps[0]["verified"] is True and bps[0]["line"] == 4

        # 4. configurationDone -> stopped(entry)
        send_dap(proc, {"seq": 4, "type": "request", "command": "configurationDone"})
        expect_response(proc, "configurationDone", 4)
        stopped_evt = recv_dap(proc)
        assert stopped_evt["type"] == "event" and stopped_evt["event"] == "stopped"
        assert stopped_evt["body"]["reason"] == "entry"

        # 5. threads
        send_dap(proc, {"seq": 5, "type": "request", "command": "threads"})
        threads_resp, _ = expect_response(proc, "threads", 5)
        assert len(threads_resp["body"]["threads"]) >= 1

        # 6. stackTrace
        send_dap(proc, {"seq": 6, "type": "request", "command": "stackTrace", "arguments": {"threadId": 1}})
        st_resp, _ = expect_response(proc, "stackTrace", 6)
        frames = st_resp["body"]["stackFrames"]
        assert len(frames) >= 1 and frames[0]["source"]["path"] == prog_path

        # 7. scopes
        send_dap(proc, {"seq": 7, "type": "request", "command": "scopes", "arguments": {"frameId": 1}})
        scopes_resp, _ = expect_response(proc, "scopes", 7)
        scope_names = [s["name"] for s in scopes_resp["body"]["scopes"]]
        assert {"Locals", "Arguments", "Runtime"}.issubset(set(scope_names))

        # 8. variables (verify pretty-printed str, vec, Option, Result)
        locals_ref = next(s["variablesReference"] for s in scopes_resp["body"]["scopes"] if s["name"] == "Locals")
        send_dap(proc, {"seq": 8, "type": "request", "command": "variables", "arguments": {"variablesReference": locals_ref}})
        vars_resp, _ = expect_response(proc, "variables", 8)
        vars_by_name = {v["name"]: v for v in vars_resp["body"]["variables"]}
        assert "hello isurus" in vars_by_name["greeting"]["value"]
        assert "vec(rc=" in vars_by_name["items"]["value"]
        assert vars_by_name["items"]["variablesReference"] > 0
        assert vars_by_name["maybe_val"]["value"].startswith("Some(")
        assert vars_by_name["outcome"]["value"].startswith("Ok(")

        # Expand vec child variables
        send_dap(proc, {
            "seq": 9,
            "type": "request",
            "command": "variables",
            "arguments": {"variablesReference": vars_by_name["items"]["variablesReference"]},
        })
        vec_children_resp, _ = expect_response(proc, "variables", 9)
        child_names = {c["name"] for c in vec_children_resp["body"]["variables"]}
        assert {"hdr.rc", "len", "cap", "[0]"}.issubset(child_names)

        # 9. evaluate
        send_dap(proc, {"seq": 10, "type": "request", "command": "evaluate", "arguments": {"expression": "maybe_val"}})
        eval_resp, _ = expect_response(proc, "evaluate", 10)
        assert eval_resp["body"]["result"].startswith("Some(")

        # 10. disconnect
        send_dap(proc, {"seq": 11, "type": "request", "command": "disconnect"})
        expect_response(proc, "disconnect", 11)
        term_evt = recv_dap(proc)
        assert term_evt["type"] == "event" and term_evt["event"] == "terminated"

        exit_code = proc.wait(timeout=5)
        assert exit_code == 0, f"dap server exited with {exit_code}"
        print("PASS: Wave 16 Track 04 isurus dap protocol test succeeded.")
        return 0
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
