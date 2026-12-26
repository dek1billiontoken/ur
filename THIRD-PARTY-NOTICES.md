# Third-Party Notices

Isurus itself remains zero-dependency Pure Rust (`Cargo.toml` has no external
crates). The features below were designed after studying open-source projects;
no source code is copied into this repository unless explicitly listed.

## Design and algorithm references

- **proptest** (`proptest-rs/proptest`) — MIT / Apache-2.0. The seeded input
  generation, shrinking workflow, and `isr1_` replay seed exposed by
  `isurus test` (`prop_*` functions) and `isurus fuzz` were inspired by
  property-testing workflows popularized by proptest and QuickCheck. The
  implementation in `src/fuzz.rs` and `src/tester.rs` is original Rust code
  written for Isurus.
- **Blood** (`anomalyco/blood`) — MIT. The reproducible test/witness token
  workflow and `--seed` ergonomics were inspired by Blood's `std.tape`
  replay-shrink design. Isurus emits its own `isr1_` token format and shares no
  code with Blood.

## Vendored source

Upstream revisions, licence files and the changes made are listed in
[`runtime/vendor/README.md`](runtime/vendor/README.md).

- **mlkem-native** and **mldsa-native** (`pq-code-package`): ML-KEM-768 and
  ML-DSA-65. Terms in `runtime/vendor/mlkem_native.LICENSE` and
  `runtime/vendor/mldsa_native.LICENSE`.
- **Monocypher** (`LoupVaillant/Monocypher`): X25519, BLAKE2b, Argon2id and
  XChaCha20-Poly1305. Terms in `runtime/vendor/monocypher.LICENCE`.
- **SipHash** (`veorq/SipHash`), MIT, Copyright 2012-2024 JP Aumasson: hashing of
  `str` keys in `map[K, V]`, adapted in `runtime/isurus_rt.h`. Terms in
  `runtime/vendor/siphash.LICENSE`.
