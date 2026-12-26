#!/usr/bin/env python3
"""Validate the package tier inventory and its generated STABILITY.md list."""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
INDEX = ROOT / "packages" / "TIERS.toml"
DOC = ROOT / "STABILITY.md"
START = "<!-- package-tiers:start -->"
END = "<!-- package-tiers:end -->"


def load_index() -> tuple[list[dict], list[dict]]:
    data = tomllib.loads(INDEX.read_text(encoding="utf-8"))
    return data.get("package", []), data.get("surface", [])


def rendered_list(packages: list[dict]) -> str:
    groups = {tier: [] for tier in ("stable", "experimental")}
    for item in packages:
        groups[item["tier"]].append(item)
    lines = ["## Package tiers", "", "This list is generated from [`packages/TIERS.toml`](packages/TIERS.toml).", ""]
    for tier, title in (("stable", "Stable"), ("experimental", "Experimental")):
        lines.extend((f"### {title} ({len(groups[tier])})", ""))
        for item in groups[tier]:
            if tier == "stable":
                lines.append(
                    f"- `{item['name']}` — test `{item['test']}`; documented in `{item['docs']}`; "
                    f"used by `{item['used_by']}`; defects: {item['defects']}."
                )
            else:
                lines.append(f"- `{item['name']}` — experimental; promotion evidence is incomplete.")
        lines.append("")
    return "\n".join(lines).rstrip()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write-docs", action="store_true", help="update the generated list in STABILITY.md")
    args = parser.parse_args()
    errors: list[str] = []
    packages, surfaces = load_index()
    by_name: dict[str, dict] = {}
    for item in packages:
        name = item.get("name", "")
        if name in by_name:
            errors.append(f"duplicate package tier: {name}")
        by_name[name] = item
        if item.get("tier") not in ("stable", "experimental"):
            errors.append(f"{name}: tier must be stable or experimental")

    actual = {p.name for p in (ROOT / "packages").iterdir() if p.is_dir()}
    missing, stale = sorted(actual - by_name.keys()), sorted(by_name.keys() - actual)
    if missing:
        errors.append("packages without a tier: " + ", ".join(missing))
    if stale:
        errors.append("tier entries without a package directory: " + ", ".join(stale))

    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for item in packages:
        if item.get("tier") != "stable":
            continue
        name = item["name"]
        for key in ("test", "docs", "used_by"):
            path = item.get(key)
            if not path or not (ROOT / path).is_file():
                errors.append(f"{name}: stable evidence `{key}` must name an existing file")
        docs_path = ROOT / item.get("docs", "")
        if docs_path.is_file():
            docs_text = docs_path.read_text(encoding="utf-8")
            if not re.search(r"^#+\s+API(?:\s|$)", docs_text, re.I | re.M):
                errors.append(f"{name}: stable README must document an API section")
            if not re.search(r"^#+\s+Capabilities?(?:\s|$)", docs_text, re.I | re.M):
                errors.append(f"{name}: stable README must document capabilities")
        test = item.get("test", "")
        if test and test not in ci and not (
            name in ci
            and '"$ISURUS_BIN" test "packages/$pkg/test_${pkg}.isr"' in ci
            and pathlib.PurePosixPath(test).name == f"test_{name}.isr"
        ):
            errors.append(f"{name}: stable test `{test}` is not wired into CI")
        if item.get("defects") != "none-known":
            errors.append(f"{name}: stable package must record defects = \"none-known\"")
        used_by = item.get("used_by", "")
        if used_by:
            if pathlib.PurePosixPath(used_by).name != "isurus.toml":
                errors.append(f"{name}: used_by must be a package or example isurus.toml")
            else:
                try:
                    used_manifest = tomllib.loads((ROOT / used_by).read_text(encoding="utf-8"))
                    if name not in used_manifest.get("dependencies", {}):
                        errors.append(f"{name}: used_by manifest has no dependency on the package")
                except (OSError, tomllib.TOMLDecodeError):
                    errors.append(f"{name}: used_by manifest is invalid TOML")

    surface_tiers = {item.get("name"): item.get("tier") for item in surfaces}
    for item in surfaces:
        if item.get("tier") not in ("stable", "experimental"):
            errors.append(f"surface {item.get('name')}: tier must be stable or experimental")
    for required in ("Raft", "Kafka", "QUIC/HTTP3"):
        if surface_tiers.get(required) != "experimental":
            errors.append(f"surface {required} must remain experimental")
    for item in surfaces:
        path = ROOT / item.get("path", "")
        if not path.exists():
            errors.append(f"surface {item.get('name')}: path `{item.get('path')}` does not exist")

    doc = DOC.read_text(encoding="utf-8")
    if doc.count(START) != 1 or doc.count(END) != 1:
        errors.append("STABILITY.md must contain one generated-list marker pair")
    else:
        before, rest = doc.split(START, 1)
        _, after = rest.split(END, 1)
        generated = rendered_list(packages)
        expected = f"{before}{START}\n{generated}\n{END}{after}"
        if args.write_docs:
            DOC.write_text(expected, encoding="utf-8", newline="\n")
        elif expected != doc:
            errors.append("STABILITY.md package list is stale; run python scripts/check_package_tiers.py --write-docs")

    if errors:
        print("package tier check failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print(f"package tiers verified: {sum(x['tier'] == 'stable' for x in packages)} stable, "
          f"{sum(x['tier'] == 'experimental' for x in packages)} experimental; "
          f"{len(surfaces)} runtime/product surfaces recorded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
