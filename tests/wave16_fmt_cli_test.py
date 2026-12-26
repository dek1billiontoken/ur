#!/usr/bin/env python3
"""Wave 16 Track 01 CLI test suite for `isurus fmt`."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path


def resolve_bin() -> str:
    env_bin = os.environ.get("ISURUS_BIN")
    if env_bin:
        return env_bin
    candidate = Path("target/release/isurus")
    if candidate.exists():
        return str(candidate)
    return str(Path("/tmp/wave16/isurus/target/release/isurus"))


ISURUS = resolve_bin()

MESSY_SRC = (
    "mod demo\n"
    "import zebra\n"
    "import alpha\n"
    "\n"
    "struct Point {\n"
    "x: i64,\n"
    "y: i64,\n"
    "}\n"
    "\n"
    "fn add(a: i64, b: i64) -> i64 {\n"
    "return a + b\n"
    "}\n"
)


def run_fmt(*args: str, stdin_data: str | None = None, cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [ISURUS, "fmt", *args],
        input=stdin_data,
        text=True,
        capture_output=True,
        cwd=cwd,
        timeout=30,
    )


def assert_eq(actual, expected, msg: str) -> None:
    if actual != expected:
        raise AssertionError(f"{msg}\n  expected: {expected!r}\n  actual:   {actual!r}")


def assert_in(needle: str, haystack: str, msg: str) -> None:
    if needle not in haystack:
        raise AssertionError(f"{msg}\n  missing: {needle!r}\n  in:\n{haystack}")


def test_stdout_and_idempotence(tmp: Path) -> None:
    f = tmp / "messy.isr"
    f.write_text(MESSY_SRC, encoding="utf-8")
    r1 = run_fmt("--stdout", str(f))
    assert_eq(r1.returncode, 0, f"--stdout failed: {r1.stderr}")
    assert_eq(f.read_text(encoding="utf-8"), MESSY_SRC, "--stdout must not mutate file")
    assert_in("    return a + b\n", r1.stdout, "default indent should be 4 spaces")
    r2 = run_fmt("--stdin", stdin_data=r1.stdout, cwd=str(tmp))
    assert_eq(r2.returncode, 0, f"--stdin idempotence failed: {r2.stderr}")
    assert_eq(r2.stdout, r1.stdout, "fmt(fmt(x)) must equal fmt(x)")


def test_check_and_diff(tmp: Path) -> None:
    f = tmp / "check.isr"
    f.write_text(MESSY_SRC, encoding="utf-8")
    assert_eq(run_fmt("--check", str(f)).returncode, 1, "--check must return 1 for unformatted file")
    rd = run_fmt("--diff", str(f))
    assert_in("--- a/", rd.stdout, "--diff header")
    assert_in("+++ b/", rd.stdout, "--diff header")
    assert_in("@@ ", rd.stdout, "--diff hunk")
    assert_eq(run_fmt(str(f)).returncode, 0, "in-place fmt failed")
    assert_eq(run_fmt("--check", str(f)).returncode, 0, "--check must return 0 after formatting")


def test_config_and_recursive(tmp: Path) -> None:
    proj = tmp / "proj"
    sub = proj / "src"
    sub.mkdir(parents=True)
    (proj / ".isurusfmt.toml").write_text(
        "indent_width = 2\ntrailing_commas = false\nsort_imports = true\n",
        encoding="utf-8",
    )
    f = sub / "app.isr"
    f.write_text(MESSY_SRC, encoding="utf-8")
    r = run_fmt("--stdout", str(f))
    assert_eq(r.returncode, 0, r.stderr)
    assert_in("import alpha\nimport zebra\n", r.stdout, "sort_imports")
    assert_in("  x: i64,\n  y: i64\n", r.stdout, "trailing_commas=false")
    assert_in("  return a + b\n", r.stdout, "indent_width=2")


def main() -> int:
    if not Path(ISURUS).exists():
        print(f"ERROR: isurus binary not found at {ISURUS} (set ISURUS_BIN)", file=sys.stderr)
        return 2
    failed = 0
    with tempfile.TemporaryDirectory(prefix="isurus_w16_fmt_cli_") as td:
        tmp = Path(td)
        for name, fn in [
            ("stdout_and_idempotence", test_stdout_and_idempotence),
            ("check_and_diff", test_check_and_diff),
            ("config_and_recursive", test_config_and_recursive),
        ]:
            try:
                fn(tmp)
                print(f"PASS: {name}")
            except Exception as exc:
                failed += 1
                print(f"FAIL: {name}: {exc}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
