#!/usr/bin/env python3
"""End-to-end verification suite for Isurus Wave 16 Track 02: `isurus doc`.

Verifies:
  1. `isurus doc <dir> --format html --out-dir <out> --title <name>`
     (recursive .isr scanning, index.html, module HTML, search_index.json, search.js)
  2. `isurus doc <file.isr> --format json` (valid JSON, doc tags, escaping)
  3. `isurus doc <file.isr> --format md` (Markdown compatibility + structured tags)
  4. `--include-private` visibility filtering
  5. Basic HTML validity, zero external CDNs, and XSS escaping

Usage:
  python3 wave16_doc_site_test.py [path/to/isurus]
"""

from html.parser import HTMLParser
import json
import os
import shutil
import subprocess
import sys
import tempfile


SAMPLE_GEOM = """//! Core geometry primitives for Wave 16 tests.
mod geom

/// A 2D point with <script>alert("xss")</script> in doc.
pub struct Point {
    x: i64,
    y: i64,
}

/// Result of classifying a point relative to the origin.
pub enum Quad {
    Origin,
    Offset(i64),
}

/// Compute squared distance from origin.
/// @param p Input point.
/// @return Non-negative squared magnitude.
/// @effect IO Emits diagnostic trace.
/// @deprecated Use norm_sq instead.
/// @example
/// let d = dist_sq(p)
pub fn dist_sq(p: Point) -> i64
    pre p.x >= 0
    post (r) => r >= 0
    uses [IO]
{
    return p.x * p.x + p.y * p.y
}

fn private_helper(x: i64) -> i64 {
    return x + 1
}
"""

SAMPLE_CAPS = """//! Linear capability helpers.
mod caps

/// Exclusive OS handle.
pub linear struct Handle {
    fd: i64,
}

/// Inspect a handle without consuming it.
pub fn inspect(h: Handle) -> i64 {
    return h.fd
}
"""


class SimpleHTMLValidator(HTMLParser):
    """Lightweight HTML5 structure and external-CDN checker."""

    VOID_TAGS = {
        "area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "param", "source", "track", "wbr",
    }

    def __init__(self) -> None:
        super().__init__()
        self.stack: list[str] = []
        self.errors: list[str] = []
        self.external_urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in self.VOID_TAGS:
            self.stack.append(tag)
        for key, val in attrs:
            if key in ("src", "href") and val and (
                val.startswith("http://") or val.startswith("https://")
            ):
                self.external_urls.append(val)

    def handle_endtag(self, tag: str) -> None:
        if tag in self.VOID_TAGS:
            return
        if not self.stack:
            self.errors.append(f"unexpected closing tag </{tag}>")
            return
        top = self.stack.pop()
        if top != tag:
            self.errors.append(f"mismatched tag: expected </{top}>, got </{tag}>")


def run_isurus(binary: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [binary, *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"command failed ({proc.returncode}): {binary} {' '.join(args)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def check_html_file(path: str) -> str:
    with open(path, "r", encoding="utf-8") as fh:
        content = fh.read()
    assert content.lstrip().startswith("<!DOCTYPE html>"), f"{path} missing doctype"
    validator = SimpleHTMLValidator()
    validator.feed(content)
    assert not validator.errors, f"{path} HTML errors: {validator.errors}"
    assert not validator.stack, f"{path} unclosed HTML tags: {validator.stack}"
    assert not validator.external_urls, f"{path} has external URLs: {validator.external_urls}"
    return content


def main() -> int:
    binary = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("ISURUS_BIN", "isurus")
    if shutil.which(binary) is None and not os.path.isfile(binary):
        print(f"error: isurus binary not found: {binary}", file=sys.stderr)
        return 2

    tmp = tempfile.mkdtemp(prefix="isurus_w16_doc_site_")
    try:
        src_dir = os.path.join(tmp, "src")
        nested_dir = os.path.join(src_dir, "sub")
        out_dir = os.path.join(tmp, "site")
        os.makedirs(nested_dir, exist_ok=True)

        geom_path = os.path.join(src_dir, "geom.isr")
        caps_path = os.path.join(nested_dir, "caps.isr")
        with open(geom_path, "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_GEOM)
        with open(caps_path, "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_CAPS)

        # 1. HTML site generation with recursive directory scan
        run_isurus(
            binary,
            ["doc", src_dir, "--format", "html", "--out-dir", out_dir, "--title", "W16 Test Docs"],
        )

        index_html = check_html_file(os.path.join(out_dir, "index.html"))
        geom_html = check_html_file(os.path.join(out_dir, "geom.html"))
        caps_html = check_html_file(os.path.join(out_dir, "caps.html"))

        assert "W16 Test Docs" in index_html
        assert "geom.html" in index_html and "caps.html" in index_html
        assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in geom_html
        assert '<script>alert("xss")</script>' not in geom_html
        assert "dist_sq" in geom_html
        assert "private_helper" not in geom_html, "private item should be hidden by default"
        assert "theme-toggle" in geom_html
        assert "Handle" in caps_html and "linear" in caps_html

        # Search index + search.js
        with open(os.path.join(out_dir, "search_index.json"), "r", encoding="utf-8") as fh:
            search_index = json.load(fh)
        names = {entry["name"] for entry in search_index}
        assert {"geom", "Point", "Quad", "dist_sq", "caps", "Handle", "inspect"}.issubset(names), (
            f"missing entries in search_index.json: {names}"
        )
        with open(os.path.join(out_dir, "search.js"), "r", encoding="utf-8") as fh:
            search_js = fh.read()
        assert "fuzzyScore" in search_js
        assert "ISURUS_SEARCH_INDEX" in search_js

        # 2. JSON format + --include-private
        json_pub = json.loads(run_isurus(binary, ["doc", geom_path, "--format", "json"]).stdout)
        assert json_pub["module"] == "geom"
        pub_fn_names = [f["name"] for f in json_pub["functions"]]
        assert "dist_sq" in pub_fn_names
        assert "private_helper" not in pub_fn_names

        json_all = json.loads(
            run_isurus(binary, ["doc", geom_path, "--format", "json", "--include-private"]).stdout
        )
        all_fn_names = [f["name"] for f in json_all["functions"]]
        assert "private_helper" in all_fn_names

        dist_entry = next(f for f in json_all["functions"] if f["name"] == "dist_sq")
        assert dist_entry["uses"] == ["IO"]
        assert dist_entry["doc"]["returns"] == "Non-negative squared magnitude."
        assert dist_entry["doc"]["deprecated"] == "Use norm_sq instead."
        assert len(dist_entry["doc"]["params"]) == 1
        assert len(dist_entry["doc"]["examples"]) == 1

        # 3. Markdown format
        md = run_isurus(binary, ["doc", geom_path, "--format", "md", "--include-private"]).stdout
        assert "# Module `geom`" in md
        assert "Core geometry primitives for Wave 16 tests." in md
        assert "**Parameters:**" in md
        assert "**Returns:**" in md
        assert "**Effects:**" in md
        assert "**Deprecated:**" in md
        assert "**Example:**" in md
        assert "private_helper" in md

        print("PASS: Wave 16 Track 02 isurus doc verification succeeded.")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
