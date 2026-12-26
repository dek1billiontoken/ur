#!/usr/bin/env python3
"""Verification suite for Isurus Wave 16 Track 06 VS Code DAP & DX integration.

Checks:
  1. Valid JSON in vscode/package.json and vscode-isurus/package.json
  2. `node --check` syntax validation on all JS files (when node is installed)
  3. DAP debugger contribution (`type: "isurus"`), launch/attach attrs,
     initialConfigurations, and configurationSnippets
  4. Required Wave 16 settings (`isurus.debug.backend`, `isurus.fmt.enable`,
     `isurus.wasm.defaultTarget`)
  5. 100% command ID parity between package.json and registerCommand(...) calls
"""

import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EDITORS_DIR = os.path.normpath(os.path.join(HERE, "..", "editors"))
if os.path.isdir(os.path.join(EDITORS_DIR, "vscode")):
    HERE = EDITORS_DIR

REQUIRED_SETTINGS = {
    "isurus.debug.backend",
    "isurus.fmt.enable",
    "isurus.wasm.defaultTarget",
}

REQUIRED_COMMANDS = {
    "isurus.formatDocument",
    "isurus.generateDocs",
    "isurus.runBenchmarks",
    "isurus.buildWasm",
    "isurus.debugCurrentFile",
}


def check_extension(name: str, pkg_path: str, js_paths: list[str], allow_deps: set[str]) -> None:
    with open(pkg_path, "r", encoding="utf-8") as fh:
        pkg = json.load(fh)

    # Zero new npm runtime dependencies
    deps = set((pkg.get("dependencies") or {}).keys())
    extra = deps - allow_deps
    assert not extra, f"{name}: unexpected runtime dependencies added: {extra}"

    # Debugger contribution
    debuggers = pkg["contributes"]["debuggers"]
    isr_dbg = [d for d in debuggers if d.get("type") == "isurus"]
    assert len(isr_dbg) == 1, f"{name}: missing isurus debugger contribution"
    dbg = isr_dbg[0]
    assert "isurus" in dbg.get("languages", [])
    assert "launch" in dbg["configurationAttributes"]
    assert "attach" in dbg["configurationAttributes"]
    assert len(dbg.get("initialConfigurations", [])) >= 1
    assert len(dbg.get("configurationSnippets", [])) >= 1

    # Settings
    props = set(pkg["contributes"]["configuration"]["properties"].keys())
    missing_settings = REQUIRED_SETTINGS - props
    assert not missing_settings, f"{name}: missing settings {missing_settings}"

    # Commands parity
    pkg_cmds = {c["command"] for c in pkg["contributes"]["commands"]}
    missing_req = REQUIRED_COMMANDS - pkg_cmds
    assert not missing_req, f"{name}: missing required commands {missing_req}"

    combined_js = ""
    for jp in js_paths:
        with open(jp, "r", encoding="utf-8") as fh:
            combined_js += "\n" + fh.read()

    registered = set(re.findall(r"registerCommand\(\s*['\"]([^'\"]+)['\"]", combined_js))
    assert pkg_cmds == registered, (
        f"{name}: command mismatch!\n  in package.json only: {pkg_cmds - registered}\n"
        f"  in JS only: {registered - pkg_cmds}"
    )

    # DAP factory + provider presence
    assert "IsurusDebugAdapterDescriptorFactory" in combined_js
    assert "IsurusDebugConfigurationProvider" in combined_js
    assert "DebugAdapterExecutable" in combined_js
    assert "'dap'" in combined_js or '"dap"' in combined_js

    # node --check
    if shutil.which("node"):
        for jp in js_paths:
            proc = subprocess.run(["node", "--check", jp], capture_output=True, text=True)
            assert proc.returncode == 0, f"node --check failed for {jp}:\n{proc.stderr}"


def main() -> int:
    check_extension(
        "vscode",
        os.path.join(HERE, "vscode", "package.json"),
        [os.path.join(HERE, "vscode", "extension.js")],
        allow_deps={"vscode-languageclient"},
    )
    check_extension(
        "vscode-isurus",
        os.path.join(HERE, "vscode-isurus", "package.json"),
        [
            os.path.join(HERE, "vscode-isurus", "src", "extension.js"),
            os.path.join(HERE, "vscode-isurus", "src", "dap.js"),
        ],
        allow_deps=set(),
    )
    node_status = "with node --check" if shutil.which("node") else "(node not installed, skipped syntax check)"
    print(f"PASS: Track 06 VS Code DAP & DX integration verified 100% {node_status}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
