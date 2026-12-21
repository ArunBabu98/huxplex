//! Wire forms of the `hux-crypto` types that appear inside signed objects.
//!
//! `hux-crypto` has no serde dependency and should not grow one, so its types cross the wire
//! through these newtypes. Every wire-visible identifier is encoded by its **registry code**
//! (`SigRole::index`, `SuiteVersion::as_u16`, `SignatureSchemeId::as_u16`, `Network::code`),
//! never by serde's declaration-order variant index — reordering an enum must not be able to
//! change a byte on the wire.
//!
//! Decoding is fail-closed: an unregistered role, version, scheme or network, or a key or
//! signature whose length is not the one its scheme declares, is a decode error. Nothing is
//! defaulted, and nothing reaches verification that the registry would not resolve.
//!
//! # Layouts (postcard: varints for integers, length-prefixed byte strings) — frozen at G2a
//!
//! ```text
//! WireSuite     = role: u32 ‖ version: u16                 (ADR-0011 rule 3′: both axes)
//! WireNetwork   = code: u8                                   (1 = mainnet, 2 = testnet)
//! WirePublicKey = scheme: u16 ‖ len ‖ bytes                  (len = scheme's public-key size)
//! WireSignature = scheme: u16 ‖ len ‖ bytes                  (len = scheme's signature size)
//! ```

use hux_crypto::{
    context::Network,
    publickey::PublicKey,
    signature::Signature,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
    traits,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

/// The `(role, version)` descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireSuite(pub AlgoSuite);

impl Serialize for WireSuite {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (self.0.role.index(), self.0.version.as_u16()).serialize(s)
    }
}

impl<'de> Deserialize<'de> for WireSuite {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (role, version) = <(u32, u16)>::deserialize(d)?;
        let role = SigRole::from_index(role)
            .ok_or_else(|| D::Error::custom(format!("unknown role {role}")))?;
        let version = SuiteVersion::from_u16(version)
            .ok_or_else(|| D::Error::custom(format!("unknown suite version {version}")))?;
        Ok(WireSuite(AlgoSuite::new(role, version)))
    }
}

/// A network, by registry code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireNetwork(pub Network);

impl Serialize for WireNetwork {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.code().serialize(s)
    }
}

impl<'de> Deserialize<'de> for WireNetwork {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let code = u8::deserialize(d)?;
        Network::from_code(code)
            .map(WireNetwork)
            .ok_or_else(|| D::Error::custom(format!("unknown network code {code}")))
    }
}

fn scheme<E: serde::de::Error>(raw: u16) -> Result<SignatureSchemeId, E> {
    SignatureSchemeId::from_u16(raw)
        .ok_or_else(|| E::custom(format!("unknown signature scheme {raw}")))
}

fn sizes<E: serde::de::Error>(scheme: SignatureSchemeId) -> Result<traits::SchemeSizes, E> {
    traits::verifier(scheme)
        .map(|v| v.sizes())
        .map_err(|e| E::custom(e.to_string()))
}

/// A public key: scheme, then exactly that scheme's key length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WirePublicKey(pub PublicKey);

impl Serialize for WirePublicKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (self.0.scheme.as_u16(), &self.0.bytes).serialize(s)
    }
}

impl<'de> Deserialize<'de> for WirePublicKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (raw, bytes) = <(u16, Vec<u8>)>::deserialize(d)?;
        let scheme = scheme::<D::Error>(raw)?;
        let expected = sizes::<D::Error>(scheme)?.public_key;
        if bytes.len() != expected {
            return Err(D::Error::custom(format!(
                "{scheme:?} public key must be {expected} bytes, got {}",
                bytes.len()
            )));
        }
        Ok(WirePublicKey(PublicKey { scheme, bytes }))
    }
}

/// A signature: scheme, then exactly that scheme's signature length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireSignature(pub Signature);

impl Serialize for WireSignature {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (self.0.scheme.as_u16(), &self.0.bytes).serialize(s)
    }
}

impl<'de> Deserialize<'de> for WireSignature {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (raw, bytes) = <(u16, Vec<u8>)>::deserialize(d)?;
        let scheme = scheme::<D::Error>(raw)?;
        let expected = sizes::<D::Error>(scheme)?.signature;
        if bytes.len() != expected {
            return Err(D::Error::custom(format!(
                "{scheme:?} signature must be {expected} bytes, got {}",
                bytes.len()
            )));
        }
        Ok(WireSignature(Signature { scheme, bytes }))
    }
}

// ─── Field adapters for the consensus types (G2b) ────────────────────────────────────────────
//
// The consensus types derive serde directly, with these on their `hux-crypto` fields. Each
// adapter encodes exactly as the `Wire*` newtype above, so a descriptor, key or signature has one
// layout wherever it appears — wire envelope or consensus object.

/// `(role, version)` as [`WireSuite`]; decoding also **requires the role the type is signed
/// under**, so a relabelled descriptor fails at decode, nested or not (G1-T6 for state types).
pub mod suite {
    use super::*;

    pub fn serialize<S: Serializer>(suite: &AlgoSuite, s: S) -> Result<S::Ok, S::Error> {
        WireSuite(*suite).serialize(s)
    }

    fn with_role<'de, D: Deserializer<'de>>(d: D, role: SigRole) -> Result<AlgoSuite, D::Error> {
        let WireSuite(suite) = WireSuite::deserialize(d)?;
        if suite.role != role {
            return Err(D::Error::custom(format!(
                "descriptor role {:?}, this type is signed under {role:?}",
                suite.role
            )));
        }
        Ok(suite)
    }

    pub fn transaction<'de, D: Deserializer<'de>>(d: D) -> Result<AlgoSuite, D::Error> {
        with_role(d, SigRole::Transaction)
    }

    pub fn quorum_cert<'de, D: Deserializer<'de>>(d: D) -> Result<AlgoSuite, D::Error> {
        with_role(d, SigRole::QuorumCert)
    }

    /// The long-lived identity role: what a `ValidatorRegistration` is signed under (G6 · S1).
    pub fn identity<'de, D: Deserializer<'de>>(d: D) -> Result<AlgoSuite, D::Error> {
        with_role(d, SigRole::Identity)
    }
}

/// A [`PublicKey`] as [`WirePublicKey`] (G6 · S1: a registration's identity key).
pub mod public_key {
    use super::*;

    pub fn serialize<S: Serializer>(key: &PublicKey, s: S) -> Result<S::Ok, S::Error> {
        (key.scheme.as_u16(), &key.bytes).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PublicKey, D::Error> {
        WirePublicKey::deserialize(d).map(|w| w.0)
    }
}

/// A sequence of [`PublicKey`]s, each as [`WirePublicKey`] (G6 · S1: a registration's vote keys).
pub mod public_keys {
    use super::*;

    pub fn serialize<S: Serializer>(keys: &[PublicKey], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(keys.iter().map(|key| (key.scheme.as_u16(), &key.bytes)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<PublicKey>, D::Error> {
        Vec::<WirePublicKey>::deserialize(d).map(|v| v.into_iter().map(|w| w.0).collect())
    }
}

/// A [`Network`] as [`WireNetwork`] (G6 · S1: the network a chain spec runs on).
pub mod network {
    use super::*;

    pub fn serialize<S: Serializer>(network: &Network, s: S) -> Result<S::Ok, S::Error> {
        WireNetwork(*network).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Network, D::Error> {
        WireNetwork::deserialize(d).map(|w| w.0)
    }
}

/// A [`Signature`] as [`WireSignature`].
pub mod signature {
    use super::*;

    pub fn serialize<S: Serializer>(sig: &Signature, s: S) -> Result<S::Ok, S::Error> {
        (sig.scheme.as_u16(), &sig.bytes).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Signature, D::Error> {
        WireSignature::deserialize(d).map(|w| w.0)
    }
}

/// A sequence of [`Signature`]s, each as [`WireSignature`].
pub mod signatures {
    use super::*;

    pub fn serialize<S: Serializer>(sigs: &[Signature], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(sigs.iter().map(|sig| (sig.scheme.as_u16(), &sig.bytes)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Signature>, D::Error> {
        Vec::<WireSignature>::deserialize(d).map(|v| v.into_iter().map(|w| w.0).collect())
    }
}
