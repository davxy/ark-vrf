# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.0] - Unreleased

### Added

- `SecretScalar` for the secret scalars: the secret key, the nonces and the
  Pedersen blinding factor.
- `hedged-nonce` feature and `SecretKey::with_hedged_nonce`: the nonces of a
  hedged key also absorb 32 bytes of system randomness. Pedersen and Ring proofs
  of that key with no I/O pairs on the same additional data are then not
  linkable. Other keys stay deterministic.

### Changed

- `Suite::generator()` is now the constant `Suite::GENERATOR`.
- `Secret` and `Public` are renamed `SecretKey` and `PublicKey`.
- `VrfIo` and `SecretKey::vrf_io` are renamed `IoPair` and `io_pair`.
- `secret-split` draws its shares from `getrandom_or_panic`, the source of the
  ring backend: `thread_rng` with `std`, `OsRng` without it. `rand` is no
  longer a dependency.

### Removed

- `Input::from_affine`, and `from_affine_unchecked` from the public API. A
  prover-chosen `Input` lets the prover forge outputs. Use `Input::new`.

### Security

- Pedersen and Ring VRF derive the delinearization scalars after the key
  commitment `Yb`, so a prover cannot forge outputs by choosing its key after
  them. Proofs with two or more I/O pairs change.
- For proofs with two or more I/O pairs, earlier releases derive the same
  nonces, but a different challenge. Two proofs with the same key, I/O pairs
  and additional data, one from an earlier release and one from 0.7.0, disclose
  the secret key and the blinding factor. To prove such a message again, use a
  new key or `SecretKey::with_hedged_nonce`.
- `ring::BatchItem::new` and `BatchVerifier::push` return `Error::InvalidData`
  for a key commitment that made the ring backend panic.

## [0.6.2] - 2026-11-05

### Changed

- `Suite::Affine` requires `Group: utils::ProjectiveZ`. ark-vrf implements
  the new `ProjectiveZ` trait for the arkworks twisted Edwards and short
  Weierstrass points, so a suite on an arkworks curve needs no change.
- The ring test vectors of all suites use the domain size of spec
  section 5, |D| = 2048. Before, they used |D| = 512, the smallest domain
  for 8 keys.

### Fixed

- `VerifierKeyBuilder::new` and `append` return `Error::SrsLookupFailed` when
  the `SrsLookup` gives a number of points other than the range length.
  Before, the ring backend panicked.
- `RingSetup::from_pcs_params` returns `Error::RingCapacityExceeded` for a
  ring size whose domain size does not fit in a `usize`. Before, a release
  build wrapped the domain arithmetic and returned a setup that panicked on
  first use.
- The `dom_utils` domain size functions, and so `RingContext::new`, panic
  when the domain size does not fit in a `usize`. Before, a release build
  wrapped and gave a context with a wrong capacity.

### Security

- Tiny and Thin verify return `Error::VerificationFailure` when an off-curve
  public key or VRF input, which only the unchecked path lets through, gives
  a projective result with Z = 0, for example (0, 0) on a twisted Edwards
  suite. Before, Tiny verify panicked on it, and Thin verify accepted a proof
  of another key or input.

## [0.6.1] - 2026-10-23

### Security

- The KZG randomizer of each ring proof in a batch depends on every proof of
  the batch (`w3f-ring-proof` 0.0.11). Before, the randomizer of a proof was a
  function of that proof only, so a submitter who controlled the whole batch
  could make invalid ring proofs cancel (Wagner's k-sum). Single verification,
  the Pedersen and Thin batch verifiers, keys, ring commitments and the proof
  encoding do not change.

## [0.6.0] - 2026-10-20

### Added

- `RingSetup::keys` returns the prover key and the verifier key from one
  indexing pass, at half the cost of `prover_key` plus `verifier_key`.
- `CanonicalDeserializeExact`, implemented for every `CanonicalDeserialize` type: the
  five `deserialize_*` methods of that trait with `_exact` appended, on a
  byte string instead of a reader, with an error on trailing bytes, which
  the arkworks decoders leave unread.
- `suites::bandersnatch_v2`: a Bandersnatch SHA-512 Elligator2 suite
  (`Bandersnatch-SHA512-ELL2-v2`) with the 128 byte `Z_pad` that RFC 9380
  requires in `expand_message_xmd`. `suites::bandersnatch` does not change.

### Changed

- Proving and verification are functions of the proof types. The `Prover` and
  `Verifier` traits of the four schemes are gone: `Proof::prove(ios, ad,
  &secret)` (the Ring one also takes the `RingProver`) and
  `proof.verify(ios, ad, key)`, where the key is the `Public` for Tiny and
  Thin, nothing for Pedersen and the `RingVerifier` for Ring. The keys keep
  shortcuts: `Secret::prove_tiny`, `prove_thin`, `prove_pedersen`,
  `prove_ring`, `Public::verify_tiny` and `verify_thin`. The Thin and Ring
  `BatchItem::new` and `BatchVerifier::push` take the key last.
- Ring members are `Public` keys. `RingSetup::keys`, `prover_key`,
  `verifier_key` and `VerifierKeyBuilder::append` take any iterator of
  `Public` or `&Public` (for example `&ring`) instead of `&[AffinePoint]`, so
  the subgroup check of a key happens once, when the key is decoded.
  `Public::padding()` gives the ring padding point as a key.
- `Error` is `#[non_exhaustive]`: a `match` on it needs a wildcard arm, and
  a new variant is no longer a breaking change.
- Opaque types. `Public`, `Input` and `Output` are aliases of
  `PointWrapper<S, K>`. Its point and the fields of the proof types, of
  `RingSetup` and of `RingContext` are private, with accessors.
  Build values with the constructors, `prove` or deserialization.
- `Input` and `VrfIo` no longer serialize. A verifier that decodes a
  prover-chosen input point accepts a forgery: send the input data and call
  `Input::new` on both sides.
- `RingSetup::from_seed` and `from_rand` are renamed `from_seed_insecure` and
  `from_rand_insecure`. Whoever generates the KZG trapdoor can forge ring
  proofs; a deployment loads a trusted setup SRS with `from_pcs_params`.
- Fallible constructors: `Input::new` and `VerifierKeyBuilder::new`.
- `Suite::SECURITY_PARAMETER` (default 128) sizes the delinearization and
  batch scalars, the nonce expansion and the hash-to-curve field expansion.
  `Suite::CHALLENGE_LEN` (default `SECURITY_PARAMETER / 8`) sizes the
  challenge and may exceed the level up to the scalar width; the Tiny
  decoder then rejects a challenge encoding above the field order.
  `utils::CHALLENGE_LEN` is gone.
- `hash_to_curve_ell2_xmd` pads `expand_message_xmd` with the hash block
  size, as RFC 9380 requires. A custom suite that calls it gets new points.

### Fixed

- Malformed ring input returns an error instead of a panic: an identity
  member key, a ring size of 0, an SRS of the wrong length (decode a raw SRS
  file as `PcsParams` and call `from_pcs_params`) and a builder with more
  keys than slots. A prover index beyond the ring capacity wraps.
- `secret-split` builds `no_std`. It enabled `ark-std/getrandom`, which turns
  on `rand/std`; it now enables `rand/getrandom` and the application picks
  the `getrandom` backend: `getrandom/js` on `wasm32-unknown-unknown`,
  `getrandom/custom` or `rdrand` on bare metal.

### Security

- `secret-split` also covers public key derivation. The provers zeroize their
  nonces, challenge products, the ring blinding factor and the split scalars.
  Best effort: temporaries inside arkworks and the ring backend stay.
- Deserialization accepts one encoding per value, on the checked and on the
  unchecked path.
- Checked uncompressed deserialization of the ring proof and of
  `VerifierKeyBuilder` rejects a pairing point off the curve, which the
  arkworks BLS12-381 decoder accepts. Call `Valid::check` after decoding a
  `RingVerifierKey`, `RingCommitment` or `PcsVerifierParams` from untrusted
  bytes.
- `VerifierKeyBuilder` deserialization rejects a padding point other than
  `RingSuite::PADDING` and a capacity that no PIOP domain gives. A builder
  still defines the ring: load it only from a source trusted like a verifier
  key.

### Performance

- Tiny and Thin are faster with one I/O pair. Bandersnatch, one thread,
  `asm`: Tiny prove 186 us to 130 us, verify 196 us to 128 us; Thin prove
  180 us to 132 us, verify 176 us to 124 us.

## [0.5.3] - 2026-08-18

### Changed

- Improved `Error` ergonomics and variants.
- `Secret` hardening: `Debug` redacts the scalar, equality is evaluated in
  constant time, and key derivation zeroizes its temporary seed and scalar
  copies.
- Rename `thin::ThinVrfSuite` to `thin::ThinSuite`.
- Bump `w3f-ring-proof` dependency to 0.0.10.
- `RingSuite` now requires `BaseField: ring_proof::CondSelect`. The ring proof
  backend uses constant-time selection for the secret key bits during witness
  generation.

## [0.5.2] - 2026-08-12

### Added

- `RingContext::new_without_blinding(ring_size)`: runtime replacement for the
  removed `test-vectors` feature. Provers built from such a context generate
  deterministic (non zero-knowledge) proofs, still valid for verifiers using
  a regular context for the same ring size.

### Changed

- arkworks dependencies bumped to 0.6.
- Bump `w3f-ring-proof` dependency to 0.0.9.

### Removed

- `test-vectors` feature. Cargo features are additive: any crate in the
  dependency graph could enable it, silently disabling ring proof blinding
  for every other user of the same build.

### Security

- The group identity is now rejected as a public key: its secret scalar is
  zero and publicly known, so anyone can forge proofs verifying against it.
  `Public::from_affine`, checked deserialization, and the thin and tiny
  verifiers (including batch verification) return `Error::InvalidData` for
  identity keys.
- The group identity is now rejected as a VRF input or output point. The pair
  `(0, 0)` satisfies `O = x * I` for every secret key, so it binds its VRF
  output to no signer. `Input::from_affine`, `Output::from_affine`, checked
  deserialization of both, and all four verifiers (including batch
  verification) return `Error::InvalidData` for such a pair.
- The group identity is now rejected as a Pedersen key commitment. Its opening
  is the public `(0, 0)`, so anyone can build a proof that satisfies the
  commitment equation without a secret.

  The identity remains accepted for the nonce commitments `R` and `Ok`, which
  commit to nothing and are not part of the extraction argument. `Ok` is
  necessarily the identity when no I/O pair is supplied. This matches the
  Bandersnatch VRF specification, section 3.2, 3.3, 4.2 and 4.4 step 1.

## [0.5.1] - 2026-06-12

### Added

- `PcsVerifierParams` type alias for the PCS parameters required by the
  verifier: a few points, independent of ring size, extractable via
  `RingSetup::pcs_verifier_params()` or `VerifierKeyBuilder::pcs_verifier_params()`.
- `ring::verifier_key_from_commitment(commitment, pcs_params)` free function
  to reconstruct a `RingVerifierKey` from a ring commitment without access to
  the full SRS.

## [0.5.0] - 2026-04-27

### Added

- `RingContext` struct for lightweight ring proof parameter caching.
  Contains only the PIOP parameters needed for prover/verifier instance
  construction, without the KZG SRS required for key construction.
- Multi-ring batch verification: a single `ring::BatchVerifier` can now
  aggregate proofs from multiple rings sharing the same KZG SRS into one
  batched pairing check.
- `ring::BatchItem::new(verifier, ios, ad, proof)` and
  `pedersen::BatchItem::new(ios, ad, proof)` constructors for preparing
  batch items independently of any verifier instance.

### Changed

- Bump `w3f-ring-proof` dependency to 0.0.8.
- `RingProofParams` renamed to `RingSetup`.
- `Suite::SUITE_ID` is now a self-describing byte string (e.g.
  `b"Bandersnatch-SHA512-ELL2-v1"`) used directly as the transcript seed and
  hash-to-curve DST prefix, replacing the structured 4-byte
  `SuiteId { version, curve, hash, h2c }`. `Transcript::new` now takes
  `&[u8]`. Breaking change for custom `Suite` implementations.
- Hash-to-curve DST unified to `SUITE_ID || DomSep::HashToCurve` for both
  Try-And-Increment and Elligator2 paths, replacing the prior
  `"ECVRF_" || h2c_suite_id || suite_bytes` form. `hash_to_curve_ell2_xmd`
  and `hash_to_curve_ell2_xof` no longer take a separate `h2c_suite_id`
  argument. `DomSep::HashToCurveTai` is renamed to `HashToCurve` and shared
  across both paths; `ThinBatch`/`PedersenBatch` collapse into a single
  `BatchVerify`.
- `DigestXof` counter widened from `u32` to `u64`.
- Per-suite `BLINDING_BASE`, `ACCUMULATOR_BASE`, `PADDING` points and all
  test vectors regenerated under the new DSTs; previous values do not
  verify.

### Removed

- `RingProofParams::verifier_no_context` method, superseded by
  `RingContext::new`.
- `ring::BatchVerifier::prepare` and `pedersen::BatchVerifier::prepare`,
  superseded by `BatchItem::new` constructors.
- `SuiteId` struct and the `curve`/`hash`/`h2c` constant modules under
  `suites`, superseded by the byte-string `SUITE_ID`.

## [0.4.0] - 2026-04-02

This release follows
[draft-33](https://github.com/davxy/bandersnatch-vrf-spec/releases/tag/draft-33)
of the Bandersnatch VRF specification.

### Changed

- Renamed IETF VRF to **Tiny VRF**. The scheme now uses a single nonce commitment
  `R = k * I_m` on the delinearized merged input rather than separate commitments
  for the generator and each VRF input.
- Thin VRF is now described as a variant of Tiny VRF that stores the nonce
  commitment `R` instead of the challenge `c`, enabling batch verification at the
  cost of a slightly larger proof.
- Updated all test vectors to reflect the new Tiny VRF proof structure.

### Removed

- `Blake3Transcript` and the `blake3` feature/dependency.
- `bandersnatch_blake3` suite (including its test vectors).

## [0.3.0] - 2026-03-28

This release follows
[draft-32](https://github.com/davxy/bandersnatch-vrf-spec/releases/tag/draft-32)
of the Bandersnatch VRF specification.

### Added

- Pluggable `Transcript` trait for Fiat-Shamir transform, replacing the previous
  hard-coded hash constructions. Provided implementations: `HashTranscript` (SHA-512,
  SHA-256 via counter-mode XOF), `Blake3Transcript`, `Shake128Transcript`.
- `Suite::Transcript` associated type. Nonce generation, challenge derivation,
  and other hash-based operations now go through the transcript abstraction.
- Thin VRF scheme. Merges the Schnorr public-key and VRF I/O DLEQ into a
  single delinearized relation with a Schnorr-like proof (R, s). Supports batch
  verification via randomized multi-scalar multiplication.
- Multi-input IETF VRF using delinearized DLEQ. Proves multiple input-output
  pairs with a single proof via `delinearize` folding. N=1 is byte-identical
  to single-pair proving. N=0 reduces to a Schnorr signature over additional data.
- Straus multi-scalar multiplication (`utils::straus::short_msm`) for small
  point counts (n=2..5), with configurable window size. Used in IETF, Pedersen,
  and Thin VRF verification to replace independent scalar multiplications.

### Fixed

- Challenge serialization now validates that the value fits in `CHALLENGE_LEN`,
  rejecting proofs with oversized challenge values.

### Changed

- `Suite` trait now requires a `Transcript` associated type and `nonce`/`challenge`
  methods use the transcript rather than raw hash functions. This is a breaking change
  for custom `Suite` implementations.
- Removed `CHALLENGE_LEN` from the `Suite` trait; it is now a module-level constant
  (`utils::common::CHALLENGE_LEN`) fixed at 16 bytes (128-bit security).
- Challenge and blinding factor decoding now use suite codec (`scalar_decode`)
  instead of `from_be_bytes_mod_order`, so endianness follows the suite configuration.

## [0.2.2] - 2026-03-17

### Changed

- Nonce derivation now binds additional data (`ad`), preventing secret key
  recovery from two proofs over the same input with different `ad`. In the
  IETF scheme `ad` is included directly; in the Pedersen scheme the two secrets
  are cross-bound: `k` nonce includes `blinding || ad`, `kb` nonce includes
  `secret || ad`.

## [0.2.1] - 2026-02-19

### Changed

- Bump `w3f-ring-proof` dependency to 0.0.6.

### Removed

- `RingProofParams::clone_verifier_key` workaround, no longer needed as
  upstream `RingVerifierKey` now implements `Clone`.

## [0.2.0] - 2026-02-18

### Added

- Ring proof batch verification using random linear combination.
- Pedersen proof batch verification with 5N+2 point MSM.
- Domain size conversion utilities for ring proof parameters.
- Constant encoded lengths in codec for all proof and signature types.
- Comprehensive benchmarks for all VRF schemes (IETF, Pedersen, Ring).

### Changed

- `Input::from(Affine)` renamed to `Input::from_affine(Affine)`.
- Secret scalar field is now private.

### Fixed

- RFC-6979 nonce generation.

## [0.1.1] - 2025-12-12

### Added

- `secret-split` feature: scalar multiplication with secret split for side-channel
  defense. Secret scalar is split into the sum of two randomly mutating scalars.
- Ring verifier key builder for incremental ring construction.
- Optional cofactor clearing for RFC-9381 `hash_to_curve`.
- Unlocked `sha2` assembly feature.

### Changed

- Bump Rust edition to 2024.
- Improved secret scalar generation.
- Simplified ring proof trait bounds using associated type bounds.

## [0.1.0] - 2025-03-28

### Added

- IETF VRF compliant with RFC-9381 (ECVRF).
- Pedersen VRF with key-hiding properties.
- Ring VRF with signer anonymity using zk-SNARK membership proofs.
- Built-in suites: Ed25519, Secp256r1, Bandersnatch, JubJub, Baby-JubJub.
- Elligator 2 and Try-and-Increment hash-to-curve strategies.
- RFC-6979 deterministic nonce generation (optional).
- Codec trait for customizable serialization formats.
- Test vectors for all suites and schemes.
- `no_std` support.
- `parallel` and `asm` optimization features.

[0.7.0]: https://github.com/davxy/ark-vrf/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/davxy/ark-vrf/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/davxy/ark-vrf/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/davxy/ark-vrf/compare/v0.5.3...v0.6.0
[0.5.3]: https://github.com/davxy/ark-vrf/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/davxy/ark-vrf/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/davxy/ark-vrf/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/davxy/ark-vrf/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/davxy/ark-vrf/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/davxy/ark-vrf/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/davxy/ark-vrf/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/davxy/ark-vrf/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/davxy/ark-vrf/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/davxy/ark-vrf/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/davxy/ark-vrf/releases/tag/v0.1.0
