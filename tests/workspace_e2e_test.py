#!/usr/bin/env python3
"""End-to-end test for Isurus multi-package workspaces (check, test, build --workspace)."""
import os
import subprocess
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ISURUS = Path(os.environ.get("ISURUS_BIN") or str(REPO_ROOT / "target" / "release" / "isurus"))


def run(cmd, cwd):
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        raise AssertionError(
            f"command failed ({res.returncode}): {' '.join(map(str, cmd))}\n"
            f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    return res


def main():
    assert ISURUS.exists(), f"missing release binary: {ISURUS}"
    with tempfile.TemporaryDirectory(prefix="isurus_ws_e2e_") as tmp:
        root = Path(tmp)
        (root / "isurus.toml").write_text(
            '[package]\nname = "ws_root"\nversion = "0.1.0"\n\n'
            '[workspace]\nmembers = ["crates/alpha", "crates/beta"]\n'
        )
        for name, val in [("alpha", 41), ("beta", 99)]:
            pkg_dir = root / "crates" / name
            (pkg_dir / "src").mkdir(parents=True)
            (pkg_dir / "isurus.toml").write_text(
                f'[package]\nname = "{name}"\nversion = "0.1.0"\nentry = "src/main.isr"\n\n'
                '[capabilities]\nallow = ["IO"]\n'
            )
            (pkg_dir / "src" / "main.isr").write_text(
                f"mod {name}\n\n"
                f"fn compute(x: i64) -> i64 {{\n    return x + 1\n}}\n\n"
                f"fn test_{name}() -> bool {{\n    return compute({val}) == {val + 1}\n}}\n\n"
                f"pub fn main() -> i64\n    uses [IO]\n{{\n"
                f"    print(i64_to_str(compute({val})))\n"
                f"    return 0\n}}\n"
            )

        # 1. check --workspace
        chk = run([str(ISURUS), "check", "--workspace"], cwd=root)
        assert "workspace check: 2 passed, 0 failed (2 total)" in chk.stdout, chk.stdout

        # 2. test --workspace
        tst = run([str(ISURUS), "test", "--workspace"], cwd=root)
        assert "workspace test: 2 passed, 0 failed (2 total)" in tst.stdout, tst.stdout

        # 3. build --workspace -o <out_dir>
        out_dir = root / "ws_out"
        bld = run([str(ISURUS), "build", "--workspace", "-o", str(out_dir)], cwd=root)
        assert "workspace build: 2 passed, 0 failed (2 total)" in bld.stdout, bld.stdout

        # 4. Run both built binaries and verify exact output
        for name, expected in [("alpha", "42"), ("beta", "100")]:
            bin_path = out_dir / name
            assert bin_path.exists(), f"missing built binary {bin_path}"
            r = run([str(bin_path)], cwd=root)
            assert r.stdout.strip() == expected, f"{name}: got {r.stdout!r}, expected {expected!r}"

    print("PASS workspace_e2e_test (check + test + build --workspace + binary execution)")


if __name__ == "__main__":
    main()
