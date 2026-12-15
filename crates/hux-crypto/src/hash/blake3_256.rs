//! BLAKE3-256 — the raw primitive, for bulk state and Merkle hashing
//! ([ADR-0010](../../../../docs/adr/0010-hash-function-domains.md)).
//!
//! **This module is the only place in the workspace permitted to name `blake3`** (G1 task C4,
//! enforced by `scripts/check-primitive-encapsulation.sh`). Everything above it reaches BLAKE3
//! through [`crate::traits::Hasher`], which takes a registered [`super::domain::HashDomain`] on
//! every call — there is no undomained entry point outside this file.
//!
//! The crate is built with its `pure` feature: no C or assembly, so its bytes depend on neither
//! the C toolchain (G0-7) nor the ISA that compiled it. Pinned by `tests/kat/blake3_256.kat`, the
//! BLAKE3 team's own vectors.

/// BLAKE3 in its default hashing mode, 32-byte output. Exposed for the KAT; not for protocol use.
pub fn blake3_256(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// BLAKE3 in `derive_key` mode: `context` is hashed into the key schedule before any input, so
/// two contexts can never produce related outputs for any pair of inputs. This is what
/// [`crate::traits::Hasher`] uses for every domain (G2b decision D1).
pub fn blake3_256_in_context(context: &str, data: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}
