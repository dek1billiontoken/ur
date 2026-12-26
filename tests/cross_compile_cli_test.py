#!/usr/bin/env python3
"""End-to-end CLI integration test suite for Isurus Wave 16 Cross-Compilation.

Stdlib only. Usage:
    ISURUS_BIN=/path/to/isurus python3 /tmp/wave16_agent_2/cross_compile_cli_test.py
    python3 /tmp/wave16_agent_2/cross_compile_cli_test.py --bin /path/to/isurus
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

EXPECTED_ALIASES = {
    "linux-amd64": "x86_64-unknown-linux-gnu",
    "linux-arm64": "aarch64-unknown-linux-gnu",
    "linux-musl-amd64": "x86_64-unknown-linux-musl",
    "linux-musl-arm64": "aarch64-unknown-linux-musl",
    "macos-amd64": "x86_64-apple-darwin",
    "macos-arm64": "aarch64-apple-darwin",
    "windows-amd64": "x86_64-pc-windows-gnu",
    "windows-arm64": "aarch64-pc-windows-gnu",
    "wasm32": "wasm32-unknown-unknown",
}

HELLO_ISR = """mod hello

pub fn main() uses [IO] {
  print("wave16 cross-compile ok")
}
"""

ISURUS_BIN = "isurus"


def resolve_isurus_bin(explicit: str | None) -> str:
    if explicit:
        return explicit
    env_bin = os.environ.get("ISURUS_BIN")
    if env_bin:
        return env_bin
    for candidate in (
        "/tmp/wave16/isurus/target/release/isurus",
        "/tmp/wave16/isurus/target/debug/isurus",
        shutil.which("isurus") or "",
    ):
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return "isurus"


def run_cmd(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [ISURUS_BIN, *args],
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
        timeout=60,
    )


class CrossCompileCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="isurus_w16_t2_"))
        self.hello_path = self.tmpdir / "hello.isr"
        self.hello_path.write_text(HELLO_ISR, encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_targets_text_output(self) -> None:
        proc = run_cmd(["targets"])
        self.assertEqual(proc.returncode, 0, msg=f"stderr: {proc.stderr}")
        for alias, triple in EXPECTED_ALIASES.items():
            self.assertIn(alias, proc.stdout, msg=f"missing alias {alias}")
            self.assertIn(triple, proc.stdout, msg=f"missing triple {triple}")

    def test_targets_json_and_alias(self) -> None:
        for cmd in (["targets", "--json"], ["target", "list", "--json"]):
            proc = run_cmd(cmd)
            self.assertEqual(proc.returncode, 0, msg=f"{cmd} stderr: {proc.stderr}")
            data = json.loads(proc.stdout)
            self.assertIn("targets", data)
            by_alias = {item["alias"]: item for item in data["targets"]}
            self.assertEqual(set(by_alias.keys()), set(EXPECTED_ALIASES.keys()))
            for alias, triple in EXPECTED_ALIASES.items():
                self.assertEqual(by_alias[alias]["triple"], triple)
                self.assertIn("zig_triple", by_alias[alias])
                self.assertIn("backend", by_alias[alias])

    def test_toolchain_status_json(self) -> None:
        proc = run_cmd(["toolchain", "status", "--json"])
        self.assertEqual(proc.returncode, 0, msg=f"stderr: {proc.stderr}")
        data = json.loads(proc.stdout)
        for key in ("host", "native_cc", "managed_zig", "system_zig", "cache_dir"):
            self.assertIn(key, data)

    def test_toolchain_install_zig_dry_run(self) -> None:
        proc = run_cmd(["toolchain", "install", "zig", "--dry-run"])
        self.assertEqual(proc.returncode, 0, msg=f"stderr: {proc.stderr}")
        combined = (proc.stdout + proc.stderr).lower()
        self.assertIn("zig", combined)

    def test_build_native_host_alias_executes(self) -> None:
        out_bin = self.tmpdir / "hello_amd64"
        proc = run_cmd(
            [
                "build",
                "--no-manifest",
                "--no-cache",
                "--target",
                "linux-amd64",
                str(self.hello_path),
                "-o",
                str(out_bin),
            ]
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr: {proc.stderr}")
        self.assertTrue(out_bin.is_file(), msg="output binary was not created")
        run_res = subprocess.run([str(out_bin)], text=True, capture_output=True, timeout=15)
        self.assertEqual(run_res.returncode, 0, msg=f"binary stderr: {run_res.stderr}")
        self.assertIn("wave16 cross-compile ok", run_res.stdout)

    def test_build_invalid_target_rejected(self) -> None:
        out_bin = self.tmpdir / "should_not_exist"
        proc = run_cmd(
            [
                "build",
                "--no-manifest",
                "--no-cache",
                "--target",
                "invalid!target",
                str(self.hello_path),
                "-o",
                str(out_bin),
            ]
        )
        self.assertNotEqual(proc.returncode, 0, msg="invalid!target must be rejected")
        self.assertFalse(out_bin.exists())

    def test_build_targets_matrix_output(self) -> None:
        dist_dir = self.tmpdir / "dist"
        proc = run_cmd(
            [
                "build",
                "--no-manifest",
                "--no-cache",
                "--targets",
                "linux-amd64",
                str(self.hello_path),
                "-o",
                str(dist_dir),
            ]
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr: {proc.stderr}")
        sums_file = dist_dir / "SHA256SUMS"
        self.assertTrue(sums_file.is_file(), msg="SHA256SUMS missing")
        sums_text = sums_file.read_text(encoding="utf-8")
        self.assertIn("x86_64-unknown-linux-gnu/hello", sums_text)
        artifact = dist_dir / "x86_64-unknown-linux-gnu" / "hello"
        self.assertTrue(artifact.is_file(), msg=f"matrix artifact missing: {artifact}")
        combined = proc.stdout + proc.stderr
        self.assertIn("TARGET", combined)
        self.assertIn("BACKEND", combined)
        self.assertIn("SHA256", combined)

    def test_doctor_json_includes_cross_toolchain(self) -> None:
        proc = run_cmd(["doctor", "--json", "--no-manifest"])
        self.assertEqual(proc.returncode, 0, msg=f"stderr: {proc.stderr}")
        data = json.loads(proc.stdout)
        self.assertIn("checks", data)
        names = [c.get("name") for c in data["checks"]]
        self.assertIn(
            "cross_toolchain",
            names,
            msg=f"expected cross_toolchain check in doctor output, got {names}",
        )
        entry = next(c for c in data["checks"] if c.get("name") == "cross_toolchain")
        self.assertIn(entry.get("status"), ("ok", "warn", "fail", "skip"))
        self.assertTrue(entry.get("detail"))


def main() -> int:
    global ISURUS_BIN
    parser = argparse.ArgumentParser(description="Wave 16 cross-compile CLI integration tests")
    parser.add_argument("--bin", dest="isurus_bin", default=None, help="Path to isurus binary")
    args, remaining = parser.parse_known_args()
    ISURUS_BIN = resolve_isurus_bin(args.isurus_bin)
    unittest.main(argv=[sys.argv[0], *remaining], verbosity=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
