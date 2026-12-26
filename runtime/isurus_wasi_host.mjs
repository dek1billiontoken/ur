#!/usr/bin/env node
/**
 * Zero-dependency Node.js / Edge-compatible host runner for Isurus WASM 1.0 binaries.
 *
 * Supports:
 *   - WASI Preview 1 (`wasi_snapshot_preview1`: fd_write, clock_time_get, proc_exit)
 *   - Browser ABI (`env`: isurus_print, isurus_print_i64, isurus_print_f64)
 *
 * Usage:
 *   node isurus_wasi_host.mjs <file.wasm> [--mode wasi|browser] [--call fnName arg1 ...]
 */

import fs from "node:fs";
import process from "node:process";

const decoder = new TextDecoder("utf-8");

class WasiExitError extends Error {
  constructor(code) {
    super(`proc_exit(${code})`);
    this.exitCode = code;
  }
}

export function createImports(getMemory, options = {}) {
  const onStdout = options.onStdout ?? ((text) => process.stdout.write(text));
  const onExit = options.onExit ?? null;

  const wasi_snapshot_preview1 = {
    fd_write(fd, iovsPtr, iovsLen, nwrittenPtr) {
      const mem = getMemory();
      if (!mem) return 8; // EBADF
      const view = new DataView(mem.buffer);
      const bytes = new Uint8Array(mem.buffer);
      let written = 0;
      let out = "";
      for (let i = 0; i < iovsLen; i++) {
        const ptr = view.getUint32(iovsPtr + i * 8, true);
        const len = view.getUint32(iovsPtr + i * 8 + 4, true);
        out += decoder.decode(bytes.subarray(ptr, ptr + len));
        written += len;
      }
      if (fd === 1 || fd === 2) {
        if (fd === 1) {
          onStdout(out);
        } else {
          process.stderr.write(out);
        }
      }
      view.setUint32(nwrittenPtr, written, true);
      return 0; // ESUCCESS
    },

    clock_time_get(_id, _precision, timeOutPtr) {
      const mem = getMemory();
      if (!mem) return 28;
      const view = new DataView(mem.buffer);
      const nowNs = BigInt(Date.now()) * 1_000_000n;
      view.setBigUint64(timeOutPtr, nowNs, true);
      return 0;
    },

    proc_exit(code) {
      if (onExit) {
        onExit(code);
      }
      throw new WasiExitError(code);
    },
  };

  const env = {
    isurus_print(ptr, len) {
      const mem = getMemory();
      if (!mem) return;
      const bytes = new Uint8Array(mem.buffer);
      onStdout(decoder.decode(bytes.subarray(ptr, ptr + len)));
    },
    isurus_print_i64(val) {
      onStdout(String(val));
    },
    isurus_print_f64(val) {
      onStdout(String(val));
    },
  };

  return { wasi_snapshot_preview1, env };
}

export async function runWasmBytes(wasmBytes, { mode = "wasi", call = null, callArgs = [] } = {}) {
  let memory = null;
  let stdout = "";
  let exitCode = 0;

  const imports = createImports(() => memory, {
    onStdout: (chunk) => {
      stdout += chunk;
    },
    onExit: (code) => {
      exitCode = code;
    },
  });

  const { instance } = await WebAssembly.instantiate(wasmBytes, imports);
  memory = instance.exports.memory ?? null;

  let returnValue = undefined;
  if (call) {
    const fn = instance.exports[call];
    if (typeof fn !== "function") {
      throw new Error(`Exported function '${call}' not found in WASM module`);
    }
    const coerced = callArgs.map((a) => (typeof a === "bigint" ? a : BigInt(a)));
    returnValue = fn(...coerced);
  } else if (mode === "wasi" && typeof instance.exports._start === "function") {
    try {
      instance.exports._start();
    } catch (err) {
      if (err instanceof WasiExitError) {
        exitCode = err.exitCode;
      } else {
        throw err;
      }
    }
  } else if (typeof instance.exports.main === "function") {
    returnValue = instance.exports.main();
    if (typeof returnValue === "bigint") {
      exitCode = Number(returnValue);
    }
  } else {
    throw new Error("No '_start' or 'main' export found (use --call <fnName>)");
  }

  return { stdout, exitCode, returnValue, exports: Object.keys(instance.exports) };
}

function parseCliArgs(argv) {
  let file = null;
  let mode = "wasi";
  let call = null;
  const callArgs = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--mode" && i + 1 < argv.length) {
      mode = argv[++i];
    } else if (arg.startsWith("--mode=")) {
      mode = arg.slice("--mode=".length);
    } else if (arg === "--call" && i + 1 < argv.length) {
      call = argv[++i];
      for (let j = i + 1; j < argv.length; j++) {
        callArgs.push(argv[j]);
      }
      break;
    } else if (!arg.startsWith("-")) {
      file = arg;
    }
  }
  return { file, mode, call, callArgs };
}

const isMain = process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(new URL(import.meta.url));
if (isMain) {
  const { file, mode, call, callArgs } = parseCliArgs(process.argv.slice(2));
  if (!file) {
    console.error("Usage: node isurus_wasi_host.mjs <file.wasm> [--mode wasi|browser] [--call fnName arg1 ...]");
    process.exit(1);
  }
  const bytes = fs.readFileSync(file);
  const res = await runWasmBytes(bytes, { mode, call, callArgs });
  if (res.stdout.length > 0) {
    process.stdout.write(res.stdout);
  }
  if (call && res.returnValue !== undefined) {
    console.log(String(res.returnValue));
  }
  process.exit(res.exitCode);
}
