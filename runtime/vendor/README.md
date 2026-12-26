# Embedded ML-KEM-768 backend

`mlkem_native.h` amalgamates the portable single compilation unit from
[`mlkem-native` v2.1.0](https://github.com/pq-code-package/mlkem-native/tree/4d69d6b0358e678e3a694ea1bb8404a41770f68e)
(commit `4d69d6b0358e678e3a694ea1bb8404a41770f68e`). The script
`import_mlkem.py` reads the pinned revision from a local upstream checkout and
inlines its portable source and headers; it does not rewrite the cryptographic
algorithms. The private integration uses the backend's caller-supplied entropy
API and Isurus's OS CSPRNG. The Isurus language does not expose deterministic
key generation or encapsulation.

See `mlkem_native.LICENSE` for upstream terms. Redistributors of generated
ML-KEM source or executables should include the applicable upstream notices.
The upstream implementation's formal-verification scope is described in its
README; using this backend does not make Isurus a FIPS-validated module.

## X-Wing backend

X-Wing reuses the embedded `mlkem-native` FIPS 202 and ML-KEM-768 functions
and calls the X25519 functions from unmodified
[Monocypher 4.0.2](https://github.com/LoupVaillant/Monocypher/tree/0d85f98c9d9b0227e42cf795cb527dff372b40a4)
(commit `0d85f98c9d9b0227e42cf795cb527dff372b40a4`). The compiler inlines the
upstream `monocypher.h` into `monocypher.c` for standalone generated C. See
`monocypher.LICENCE` for the upstream terms.

## Embedded ML-DSA-65 backend

`mldsa_native.h` amalgamates the portable single compilation unit from
[`mldsa-native` v2.1.0](https://github.com/pq-code-package/mldsa-native/tree/c9999d77599a9f0f0281ad745ad59a83f177b22c)
(commit `c9999d77599a9f0f0281ad745ad59a83f177b22c`). `import_mldsa.py` inlines its
portable FIPS-204 ML-DSA-65 source and headers using Isurus's OS CSPRNG.
See `mldsa_native.LICENSE` for upstream terms.

## SipHash

`isurus_siphash` in `../isurus_rt.h` is adapted from the
[SipHash reference implementation](https://github.com/veorq/SipHash/tree/32d067603b93b47828700880649198e0bfbbcffa)
(commit `32d067603b93b47828700880649198e0bfbbcffa`), which is available under CC0,
MIT or Apache-2.0 with LLVM exceptions; Isurus uses it under MIT (`siphash.LICENSE`).
Changes: the 128-bit output is removed, the key is two integers and the result is
one, the trailing bytes are read in a loop, and the default is SipHash-1-3.
`tests/hash_map_and_threads.rs` checks the SipHash-2-4 setting against the published
vectors. It hashes `map` keys only and is not exposed as a cryptographic function.
