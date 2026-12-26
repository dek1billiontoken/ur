# Release Checklist — `isurus` v3.3.0

> **Status:** **Released** — `v3.3.0` published on `2026-12-26` at `533c08d` (PR #201). See [`RELEASE_NOTES_v3.3.0.md`](RELEASE_NOTES_v3.3.0.md).
> **Reference workflow rules:** See `AGENTS.md` §"Git & Pull Request Workflow" and `.github/workflows/release.yml`.

---

## 1. Pre-Tag Code & Stability Gates

- [ ] **Zero-dependency invariant:** `Cargo.toml` `[dependencies]` remains empty.
- [ ] **Strict ISO C99 runtime cleanliness:**
  ```sh
  printf '#include "isurus_rt.h"\nint main(void) { isurus_print("ok"); return 0; }\n' > /tmp/isurus_strict.c
  cc -std=c99 -Wall -Wextra -Werror -pthread -I runtime /tmp/isurus_strict.c -o /tmp/isurus_strict && /tmp/isurus_strict
  rm -f /tmp/isurus_strict.c /tmp/isurus_strict
  ```
- [ ] **Soak / Load & Stability Tests Green:**
  - Channel timeout/cancel stress test (`tests/async_channels.rs`) passes with zero hangs or flakes.
  - HTTP/1.1 keep-alive / chunked / header-smuggling soak tests (`tests/test_http_parse_fuzz.c`, `tests/test_http_cl_te.c`, `tests/test_reactor_mod.c`, `tests/test_cancel_token.c`) pass under ASan+UBSan+LSan.
  - JSON/strbuf fuzzers (`tests/test_json_get_fuzz.c`, `tests/test_derive_json_fuzz.c`, `tests/test_strbuf_fuzz.c`) pass with 0 findings.
  - Long-running reactor/soak check confirms bounded RSS and clean shutdown.
- [ ] **Full OS CI Matrix Green on `main`** (`.github/workflows/ci.yml` — never release from an unverified commit; `release.yml` does not run the test suite):
  - [ ] `ubuntu-latest` (`cargo build --release --locked`, `cargo test --release --locked`, `z3`, `isurus fmt --check`, `isurus audit`, `isurus prove`)
  - [ ] `macos-15-intel` (including `kqueue` reactor test `v24_async_io_reactor` and `reactor_nonblocking_http_and_tarpit_drip_concurrently`)
  - [ ] `windows-latest` (including `WSAPoll` reactor test and `\r\n` normalization)
  - [ ] `asan-ubsan-lsan` sanitizer job
  - [ ] `db-integration` job (`postgres:16-alpine` + SQLite + `redis:7-alpine` live E2E)
  - [ ] Wave N–P artifact lint (`install.sh -n / --dry-run`, `tree-sitter-isurus/grammar.js`, `editors/vscode/**/*.json`, `setup-isurus/action.yml`)
- [ ] **Crypto Trust & Verification Gates:**
  - [ ] PQC conformance tests pass (`tests/mlkem.rs`, `tests/mldsa.rs`, `tests/hybrid_sig.rs`).
  - [ ] JWT & HMAC RFC vectors pass (`tests/test_hmac_sha256.c`, `tests/test_jwt_hs256.c`, `tests/test_jwt_ed25519.c`).
  - [ ] `isurus attest` / `--verify` (`tests/attest_cli.rs`) verified both signed (ML-DSA-65) and unsigned rejection modes.
  - [ ] `tools/gen_sbom.py` CycloneDX output and tree-hash verification green in CI.
  - [ ] Verify `isurus.lock` across `examples/` and `packages/` has no unexpected capability escalations (`isurus cap-diff`) or unacknowledged `W252_PKG_YANKED` warnings.

## 2. Docs & Metadata Sync (Release Prep PR)

- [ ] Bump version consistently in the release prep PR (only when authorized to cut `v3.3.0`):
  - `Cargo.toml` and `Cargo.lock` → `3.3.0`
  - `editors/vscode/package.json` and `editors/vscode/package-lock.json` → `3.3.0`
  - `packaging/winget/3.3.0/` manifests created and `.github/workflows/winget.yml` updated
- [ ] Update `CHANGELOG.md` (`[Unreleased]` → `[v3.3.0] - YYYY-MM-DD`) and `editors/vscode/CHANGELOG.md` (`[Unreleased]` → `3.3.0`).
- [ ] Reconcile `STABILITY.md` MCP tool count (currently documents 12 tools; update to 16 tools per `AGENTS.md` / `src/mcp.rs`).
- [ ] Verify `SPEC.md`, `README.md`, `ROADMAP.md`, and `docs/` match shipped `v3.3.0` syntax (`for .. in`, `f"..."`, expanded `#[derive(Json)]`, `prop_*` / `isr1_`, `isurus attest`, channel timeout/cancel, `for`-range invariants).

## 3. External Registry ML-DSA-65 Re-Sign (`ROADMAP.md` #9)

- [ ] In external repo `benthica/registry`:
  - Sign `0.3.0.toml` for `shoal` and `sonar` with the maintainer `ML-DSA-65` private key (replacing legacy `0.2.0.toml`).
  - Verify records with `isurus check` / signature verification and confirm `isurus cap-diff --old-record 0.2.0.toml --new-record 0.3.0.toml` shows no unexpected capability escalation.
  - Publish/merge the updated registry records.

## 4. Cut the `v3.3.0` GitHub Release

1. Resolve the full 40-character commit SHA on `main`:
   ```sh
   RELEASE_SHA="$(git rev-parse origin/main)"
   echo "$RELEASE_SHA"
   ```
2. Create the release targeting the exact verified SHA (per `AGENTS.md`):
   ```sh
   gh release create v3.3.0 --target "$RELEASE_SHA" --verify-tag --draft --generate-notes
   ```
3. Wait for `.github/workflows/release.yml` to finish all jobs:
   - 5 binary archives:
     - `isurus-linux-x86_64.tar.gz`
     - `isurus-linux-arm64.tar.gz`
     - `isurus-macos-arm64.tar.gz`
     - `isurus-macos-x86_64.tar.gz`
     - `isurus-windows-x86_64.zip`
   - `SHA256SUMS` (verify `sha256sum --check SHA256SUMS`)
   - `isurus-lang-3.3.0.vsix` + `isurus-lang-3.3.0.vsix.sha256`
4. Review release notes and publish the draft release.
5. Trigger `.github/workflows/crates.yml` via `workflow_dispatch` on `refs/tags/v3.3.0` to publish `isurus 3.3.0` to crates.io.

## 5. Packaging Updates & Smoke Tests

After `v3.3.0` is published:

```sh
gh release download v3.3.0 --repo benthica/isurus --pattern SHA256SUMS
python3 tools/update_packaging.py 3.3.0 SHA256SUMS
```

- [ ] **Homebrew (`benthica/homebrew-tap`):**
  - Copy updated `packaging/homebrew/isurus.rb` to `benthica/homebrew-tap` `Formula/isurus.rb`.
  - Verify `homebrew-formula` job in `.github/workflows/install.yml` passes on `ubuntu-latest` and `macos-latest` (`brew install` + `brew test`).
- [ ] **Scoop (`benthica/scoop-bucket`):**
  - Copy updated `packaging/scoop/isurus.json` to `benthica/scoop-bucket` `bucket/isurus.json`.
  - Verify `scoop-manifest` job in `.github/workflows/install.yml` passes on `windows-latest` (`scoop install` + `isurus --version`).
- [ ] **WinGet (`microsoft/winget-pkgs`):**
  - Verify `.github/workflows/winget.yml` passes against `packaging/winget/3.3.0/`.
- [ ] **VS Code Extension (`Bitx.isurus`):**
  - Confirm `isurus-lang-3.3.0.vsix` matches `.sha256`.
  - Run `editors/vscode/test/smoke.js` against the `v3.3.0` binary (checks `E204_MISSING_CAPABILITY` diagnostic, hover, go-to-def, document formatting, `isurus.check`, and `isurus.audit` tasks).
  - Verify Marketplace / OpenVSX publish logs (if `VSCE_PAT` / `OVSX_PAT` secrets are configured).
- [ ] **`benthica/setup-isurus` v2 Rollout (`ROADMAP.md` #10):**
  - Apply `tools/setup-isurus-v2/action.yml` + `README.md` to `benthica/setup-isurus`.
  - Confirm Linux/macOS/Windows matrix passes cold install, cache hit, and SHA-256 verification.
  - Tag `v2.0.0` and update the `v2` major tag.
- [ ] **Install Script Smoke Test (`.github/workflows/install.yml`):**
  - Verify `install-script` job passes on all 5 runners (`ubuntu-latest`, `ubuntu-24.04-arm`, `macos-latest`, `macos-15-intel`, `windows-latest`).

## 6. Post-Release Verification & Rollback Criteria

- [ ] Confirm `isurus --version` reports `3.3.0` via crates.io, `install.sh`, Homebrew, Scoop, and `setup-isurus@v2`.
- [ ] Confirm no critical regressions in `isurus check`, `isurus audit`, `isurus attest --verify`, or `isurus lsp`.
- **Rollback:** If a critical soundness, crypto, or packaging regression is found post-publish, yank the affected crate/package version (`cargo yank`, `isurus yank` for registry packages), mark the GitHub release notes with a warning, and ship `v3.3.1` from a hotfix branch rather than force-moving the `v3.3.0` tag.
