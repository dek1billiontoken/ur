#!/usr/bin/env node
/**
 * Wave 16 Track 08 E2E test suite for `isurus build --target wasm32-wasi|wasm32-browser`.
 *
 * Compiles all 4 programs in ./programs/, validates every binary with
 * WebAssembly.validate(), executes via isurus_wasi_host.mjs, and asserts exact outputs.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { runWasmBytes } from "../runtime/isurus_wasi_host.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROGRAMS_DIR = path.join(__dirname, "wave16_wasm_programs");

const ISURUS_BIN =
  process.env.ISURUS_BIN ??
  (fs.existsSync("target/release/isurus")
    ? "target/release/isurus"
    : "/tmp/wave16/isurus/target/release/isurus");

const CASES = [
  {
    file: "hello_wasi.isr",
    expectedStdout: "Hello from Isurus WASM!\n42\n",
    browserCall: null,
  },
  {
    file: "fib_wasm.isr",
    expectedStdout: "55\n",
    browserCall: { name: "fib", args: [10], expected: 55n },
  },
  {
    file: "loops_math_wasm.isr",
    expectedStdout: "55\n5\n",
    browserCall: { name: "sum_range", args: [10], expected: 55n },
  },
  {
    file: "struct_edge_wasm.isr",
    expectedStdout: "42\n",
    browserCall: { name: "point_sum", args: [17, 25], expected: 42n },
  },
];

async function main() {
  if (!fs.existsSync(ISURUS_BIN)) {
    console.error(`ERROR: isurus binary not found at ${ISURUS_BIN} (set ISURUS_BIN)`);
    process.exit(2);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "isurus_w16_wasm_e2e_"));
  try {
    for (const tc of CASES) {
      const srcPath = path.join(PROGRAMS_DIR, tc.file);
      const stem = path.basename(tc.file, ".isr");

      // 1. WASI Preview 1 build + validate + execute
      const wasiOut = path.join(tmpDir, `${stem}.wasi.wasm`);
      execFileSync(ISURUS_BIN, ["build", srcPath, "--target", "wasm32-wasi", "-o", wasiOut], {
        stdio: "pipe",
      });
      const wasiBytes = fs.readFileSync(wasiOut);
      assert.equal(WebAssembly.validate(wasiBytes), true, `${tc.file} (wasi) failed WebAssembly.validate()`);
      const wasiRes = await runWasmBytes(wasiBytes, { mode: "wasi" });
      assert.equal(wasiRes.exitCode, 0, `${tc.file} (wasi) exited with ${wasiRes.exitCode}`);
      assert.equal(wasiRes.stdout, tc.expectedStdout, `${tc.file} (wasi) stdout mismatch`);
      console.log(`PASS: ${tc.file} [wasm32-wasi]`);

      // 2. Browser build + validate + execute
      const browserOut = path.join(tmpDir, `${stem}.browser.wasm`);
      execFileSync(ISURUS_BIN, ["build", srcPath, "--target", "wasm32-browser", "-o", browserOut], {
        stdio: "pipe",
      });
      const browserBytes = fs.readFileSync(browserOut);
      assert.equal(WebAssembly.validate(browserBytes), true, `${tc.file} (browser) failed WebAssembly.validate()`);
      if (tc.browserCall) {
        const res = await runWasmBytes(browserBytes, {
          mode: "browser",
          call: tc.browserCall.name,
          callArgs: tc.browserCall.args,
        });
        assert.equal(
          res.returnValue,
          tc.browserCall.expected,
          `${tc.file} (browser) ${tc.browserCall.name} return mismatch`
        );
      } else {
        const res = await runWasmBytes(browserBytes, { mode: "browser" });
        assert.equal(res.stdout, tc.expectedStdout, `${tc.file} (browser) stdout mismatch`);
      }
      console.log(`PASS: ${tc.file} [wasm32-browser]`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("FAIL:", err);
  process.exit(1);
});
