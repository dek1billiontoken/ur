#!/usr/bin/env python3
"""Wave 16 Track 03 CLI test suite for `isurus bench`.

Tests:
  - Discovering and executing `bench_*` functions in wave16_bench_test.isr
  - --filter matching
  - --json output schema validation
  - --save-baseline and --compare round-trip
  - --fail-on-regression-pct behavior

Binary lookup: ISURUS_BIN env var, else target/release/isurus.
"""

import json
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
BENCH_FILE = Path(__file__).resolve().parent / "wave16_bench_test.isr"


def run_bench(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [ISURUS, "bench", *args],
        text=True,
        capture_output=True,
        timeout=60,
    )


def assert_eq(actual, expected, msg: str) -> None:
    if actual != expected:
        raise AssertionError(f"{msg}\n  expected: {expected!r}\n  actual:   {actual!r}")


def assert_in(needle: str, haystack: str, msg: str) -> None:
    if needle not in haystack:
        raise AssertionError(f"{msg}\n  missing: {needle!r}\n  in:\n{haystack}")


def test_table_and_filter() -> None:
    r = run_bench(
        "--warmup", "5",
        "--samples", "3",
        "--min-time-ms", "1",
        str(BENCH_FILE),
    )
    assert_eq(r.returncode, 0, f"bench table run failed: {r.stderr}")
    for name in ("bench_sum_loop", "bench_fib_iter", "bench_xor_mix"):
        assert_in(name, r.stdout, f"missing benchmark {name}")

    rf = run_bench(
        "--filter", "fib",
        "--warmup", "5",
        "--samples", "3",
        "--min-time-ms", "1",
        str(BENCH_FILE),
    )
    assert_eq(rf.returncode, 0, f"bench --filter failed: {rf.stderr}")
    assert_in("bench_fib_iter", rf.stdout, "filtered benchmark should appear")
    if "bench_sum_loop" in rf.stdout:
        raise AssertionError("bench_sum_loop should have been filtered out")


def test_json_and_baseline(tmp: Path) -> None:
    baseline = tmp / "baseline.json"
    r = run_bench(
        "--json",
        "--warmup", "5",
        "--samples", "4",
        "--min-time-ms", "1",
        "--save-baseline", str(baseline),
        str(BENCH_FILE),
    )
    assert_eq(r.returncode, 0, f"bench --json failed: {r.stderr}")
    data = json.loads(r.stdout)
    assert_eq(data.get("version"), 1, "baseline version should be 1")
    benches = data.get("benchmarks", [])
    assert_eq(len(benches), 3, "expected 3 benchmarks in JSON output")
    for b in benches:
        for key in (
            "name",
            "min_ns",
            "max_ns",
            "mean_ns",
            "median_ns",
            "stddev_ns",
            "p95_ns",
            "p99_ns",
            "ops_per_sec",
            "iters_per_sample",
            "samples_ns",
        ):
            if key not in b:
                raise AssertionError(f"missing key {key!r} in benchmark JSON: {b}")

    # Compare against saved baseline
    rc = run_bench(
        "--warmup", "5",
        "--samples", "4",
        "--min-time-ms", "1",
        "--compare", str(baseline),
        str(BENCH_FILE),
    )
    assert_eq(rc.returncode, 0, f"bench --compare failed: {rc.stderr}")
    assert_in("Welch t", rc.stdout, "comparison table should include Welch t column")

    # Synthetic ultra-fast baseline should trigger regression failure with threshold 0.1%
    fast_base = json.loads(baseline.read_text(encoding="utf-8"))
    for b in fast_base["benchmarks"]:
        b["mean_ns"] = 0.0001
        b["median_ns"] = 0.0001
        b["samples_ns"] = [0.0001, 0.0001, 0.0001, 0.0001]
    fast_path = tmp / "fast_baseline.json"
    fast_path.write_text(json.dumps(fast_base), encoding="utf-8")

    rr = run_bench(
        "--warmup", "5",
        "--samples", "3",
        "--min-time-ms", "1",
        "--compare", str(fast_path),
        "--fail-on-regression-pct", "0.1",
        str(BENCH_FILE),
    )
    assert_eq(rr.returncode, 1, "expected exit code 1 on regression above threshold")
    assert_in("REGRESSED", rr.stdout, "regression output should mark REGRESSED")


def main() -> int:
    if not Path(ISURUS).exists():
        print(f"ERROR: isurus binary not found at {ISURUS} (set ISURUS_BIN)", file=sys.stderr)
        return 2
    failed = 0
    with tempfile.TemporaryDirectory(prefix="isurus_w16_bench_cli_") as td:
        tmp = Path(td)
        for name, fn in [
            ("table_and_filter", test_table_and_filter),
            ("json_and_baseline", lambda: test_json_and_baseline(tmp)),
        ]:
            try:
                fn()
                print(f"PASS: {name}")
            except Exception as exc:
                failed += 1
                print(f"FAIL: {name}: {exc}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
