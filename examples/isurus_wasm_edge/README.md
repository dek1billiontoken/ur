# Isurus WASM Edge Worker Example

Minimal Cloudflare Workers / WinterCG edge compute handler compiled from Isurus (`edge_handler.isr`) to WebAssembly 1.0.

## Build & Local Self-Test

```bash
isurus build edge_handler.isr --target wasm32-wasi -o edge_handler.wasm
node worker.mjs --self-test ./edge_handler.wasm
```

## Deploy with Wrangler

```bash
wrangler deploy
```
