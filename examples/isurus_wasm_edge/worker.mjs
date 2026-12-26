import fs from 'node:fs/promises';

const WASI_IMPORTS = {
  env: {
      isurus_print: () => {},
      isurus_print_i64: () => {},
      isurus_print_f64: () => {},
    print_i64: () => {},
    print_str: () => {},
    println: () => {},
  },
};

async function instantiateEdgeModule(wasmBytes) {
  const { instance } = await WebAssembly.instantiate(wasmBytes, WASI_IMPORTS);
  return instance.exports;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const wasmBytes = env?.EDGE_WASM_BYTES
      ? env.EDGE_WASM_BYTES
      : new Uint8Array(await fs.readFile(new URL('./edge_handler.wasm', import.meta.url)));
    const exports = await instantiateEdgeModule(wasmBytes);

    if (url.pathname === '/fib') {
      const n = Number(url.searchParams.get('n') ?? '10');
      const result = Number(exports.compute_fib(BigInt(Math.max(0, Math.min(n, 90)))));
      return Response.json({ n, result });
    }

    if (url.pathname === '/rate-limit') {
      const tokens = Number(url.searchParams.get('tokens') ?? '10');
      const cost = Number(url.searchParams.get('cost') ?? '1');
      const allowed = Number(exports.rate_limit_allow(BigInt(tokens), BigInt(cost))) === 1;
      return Response.json({ tokens, cost, allowed }, { status: allowed ? 200 : 429 });
    }

    return Response.json({
      service: 'isurus-wasm-edge',
      endpoints: ['/fib?n=10', '/rate-limit?tokens=10&cost=1'],
    });
  },
};

async function selfTest(wasmPath) {
  const wasmBytes = await fs.readFile(wasmPath);
  if (!WebAssembly.validate(wasmBytes)) {
    throw new Error(`Invalid WebAssembly binary: ${wasmPath}`);
  }
  const exports = await instantiateEdgeModule(wasmBytes);
  const allowed = Number(exports.rate_limit_allow(10n, 3n));
  const denied = Number(exports.rate_limit_allow(2n, 5n));
  const fib10 = Number(exports.compute_fib(10n));
  if (allowed !== 1 || denied !== 0 || fib10 !== 55) {
    throw new Error(`Unexpected results: allowed=${allowed}, denied=${denied}, fib10=${fib10}`);
  }
  console.log(`PASS: edge_handler.wasm self-test OK (allowed=${allowed}, denied=${denied}, fib(10)=${fib10})`);
}

if (typeof process !== 'undefined' && process.argv && process.argv[2] === '--self-test') {
  const wasmPath = process.argv[3];
  if (!wasmPath) {
    console.error('Usage: node worker.mjs --self-test <path-to-edge_handler.wasm>');
    process.exit(2);
  }
  selfTest(wasmPath).catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
