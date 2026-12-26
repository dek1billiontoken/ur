'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const htmlPath = path.join(__dirname, 'index.html');
const html = fs.readFileSync(htmlPath, 'utf8');

// Zero external CDNs check
assert.ok(!/https?:\/\/[^\s"']*cdn/i.test(html), 'playground must not reference external CDNs');

const match = html.match(/<script id="isurus-wasm-engine">([\s\S]*?)<\/script>/);
assert.ok(match, 'missing <script id="isurus-wasm-engine"> block');

const ctx = {
  globalThis: null,
  TextEncoder,
  TextDecoder,
  WebAssembly,
  Buffer,
  BigInt,
  performance: require('node:perf_hooks').performance,
};
ctx.globalThis = ctx;
vm.runInNewContext(match[1], ctx);

const E = ctx.IsurusWasmEngine;
assert.ok(E && typeof E.compileToWasm === 'function' && typeof E.runWasm === 'function');

(async () => {
  // 1. Hello WASM
  const hello = await E.runWasm(E.EXAMPLES.hello);
  assert.deepEqual(Array.from(hello.bytes.slice(0, 8)), [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  assert.equal(WebAssembly.validate(hello.bytes), true);
  assert.equal(hello.stdout, 'Hello from Isurus WASM!\n42\n');
  assert.equal(hello.returnValue, 42);
  assert.match(hello.wat, /\(module/);
  assert.match(hello.wat, /\(export "add"\)/);

  // 2. Recursive Fibonacci
  const fib = await E.runWasm(E.EXAMPLES.fib);
  assert.equal(WebAssembly.validate(fib.bytes), true);
  assert.equal(fib.returnValue, 55);
  assert.equal(fib.stdout, 'fib(10) =\n55\n');

  // 3. Loops & Primes (2..30 has 10 primes: 2,3,5,7,11,13,17,19,23,29)
  const primes = await E.runWasm(E.EXAMPLES.primes);
  assert.equal(WebAssembly.validate(primes.bytes), true);
  assert.equal(primes.returnValue, 10);

  // 4. Structs & Math
  const structs = await E.runWasm(E.EXAMPLES.structs);
  assert.equal(WebAssembly.validate(structs.bytes), true);
  assert.equal(structs.returnValue, 25);

  // 5. Formatter
  const ugly = 'mod x\npub fn f(a: i64) -> i64 {\nlet y=a+1\nreturn y\n}\n';
  const formatted = E.formatIsurus(ugly);
  assert.match(formatted, /    let y=a\+1/);
  assert.match(formatted, /    return y/);

  // 6. Doc extractor
  const docs = E.extractDocs(E.EXAMPLES.docs);
  assert.match(docs, /# Module `math_docs`/);
  assert.match(docs, /Square an integer\./);
  assert.match(docs, /Cube an integer\./);

  // 7. Microbenchmark
  const bench = await E.runBenchmarks(E.EXAMPLES.bench);
  assert.equal(bench.results.length, 1);
  assert.equal(bench.results[0].name, 'bench_sum_200');
  assert.ok(bench.results[0].opsPerSec > 0);

  console.log(
    `PASS: Track 09 Playground WASM 1.0 tests passed (hello=${hello.bytes.length}B, fib=${fib.bytes.length}B, primes=${primes.bytes.length}B, bench=${bench.results[0].opsPerSec} ops/s).`
  );
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
