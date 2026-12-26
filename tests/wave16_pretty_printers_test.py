#!/usr/bin/env python3
"""Unit tests for Isurus Wave 16 Track 05 GDB & LLDB pretty printers v2."""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEBUG_DIR = os.path.normpath(os.path.join(HERE, "..", "tools", "debug"))
if os.path.isdir(DEBUG_DIR):
    HERE = DEBUG_DIR
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import isurus_gdb  # noqa: E402
import isurus_lldb  # noqa: E402


def verify_module(mod, label: str) -> None:
    # 1. str / IsrStr
    s, kids = mod.format_value("IsrStr", {"data": "hello\nworld", "len": 11, "hdr": {"rc": 1}})
    assert s == '"hello\\nworld" (len=11, rc=1)', f"{label} str mismatch: {s}"
    assert any(k == "rc" and v == 1 for k, v in kids)

    # Truncation check
    long_s, _ = mod.format_str({"data": "a" * 300, "len": 300}, max_len=10)
    assert long_s.startswith('"aaaaaaaaaa..."'), f"{label} truncation failed: {long_s}"

    # 2. vec / IsrVec / Vec_*
    v, vkids = mod.format_value(
        "Vec_i64",
        {"hdr": {"rc": 2}, "len": 3, "cap": 4, "data": [10, 20, 30]},
    )
    assert "vec[" in v and "len=3, cap=4" in v and "10, 20, 30" in v, f"{label} vec: {v}"
    assert vkids == [("[0]", 10), ("[1]", 20), ("[2]", 30)], f"{label} vec kids: {vkids}"

    # 3. Option_*
    o_some, o_kids = mod.format_value("Option_i64", {"is_some": True, "value": 42})
    assert o_some == "Some(42)" and o_kids == [("value", 42)]
    o_none, on_kids = mod.format_value("Option_i64", {"is_some": False, "value": 0})
    assert o_none == "None" and on_kids == []

    # 4. Result_*
    r_ok, ok_kids = mod.format_value("Result_i64_str", {"is_ok": True, "data": {"ok": 200}})
    assert r_ok == "Ok(200)" and ok_kids == [("ok", 200)]
    r_err, err_kids = mod.format_value("Result_i64_str", {"is_ok": False, "data": {"err": "boom"}})
    assert r_err == "Err('boom')" and err_kids == [("err", "boom")]

    # 5. dyn_* fat pointer
    d, dkids = mod.format_value(
        "dyn_Display",
        {"data": 0x1000, "vtable": {"addr": 0x2000, "rc_inc": 0x2010, "rc_dec": 0x2020}},
    )
    assert "dyn Display" in d and "0x1000" in d and "0x2000" in d and "0x2010" in d and "0x2020" in d
    assert len(dkids) == 4

    # 6. Task_* / IsrTask
    t, tkids = mod.format_value("IsrTask", {"id": 7, "state": "running", "cancelled": False})
    assert "Task(id=7, state=running, cancelled=false)" == t, f"{label} task: {t}"
    assert any(k == "cancelled" and v is False for k, v in tkids)

    # 7. Map_* and Set_*
    m, mkids = mod.format_value(
        "Map_str_i64",
        {"len": 2, "cap": 4, "entries": [{"key": "a", "val": 1}, {"key": "b", "val": 2}]},
    )
    assert "Map[" in m and "len=2" in m and "'a': 1" in m, f"{label} map: {m}"
    assert len(mkids) == 4

    st, stkids = mod.format_value("Set_i64", {"len": 2, "data": [3, 4]})
    assert "Set[" in st and "len=2" in st and "3, 4" in st, f"{label} set: {st}"
    assert stkids == [("[0]", 3), ("[1]", 4)]

    # 8. Security invariant: secret[T] MUST be redacted
    sec, sec_kids = mod.format_value("isurus_secret_str", {"value": "topsecret"})
    assert sec == "<REDACTED secret[str]>" and sec_kids == [], f"{label} secret leak: {sec}"


def verify_launch_json() -> None:
    path = os.path.join(HERE, "isurus_debug_launch.json")
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    assert data["version"] == "0.2.0"
    cfgs = data["configurations"]
    by_name = {c["name"]: c for c in cfgs}
    assert "Isurus: Debug (Native DAP)" in by_name
    assert by_name["Isurus: Debug (Native DAP)"]["type"] == "isurus"
    assert "Isurus: Debug with LLDB + Pretty Printers" in by_name
    assert by_name["Isurus: Debug with LLDB + Pretty Printers"]["type"] == "lldb"
    assert "Isurus: Debug with GDB + Pretty Printers" in by_name
    assert by_name["Isurus: Debug with GDB + Pretty Printers"]["type"] == "cppdbg"


def main() -> int:
    verify_module(isurus_gdb, "gdb")
    verify_module(isurus_lldb, "lldb")
    verify_launch_json()
    print("PASS: Track 05 GDB & LLDB pretty printers v2 + launch.json verified (100%).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
