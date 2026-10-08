//! Hash and XOF primitives.
//!
//! Two hashes, split by domain ([ADR-0010](../../../../docs/adr/0010-hash-function-domains.md)):
//! **SHAKE-256** for identity and XOF use (`shake`), **BLAKE3-256** for bulk state and Merkle
//! hashing (`blake3_256`, from G2b). Protocol code reaches either through
//! [`crate::traits::Hasher`], always in a registered [`domain::HashDomain`].

pub mod blake3_256;
pub mod domain;
pub mod shake;
