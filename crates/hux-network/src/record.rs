//! The DHT's records and the rule a node holds them to (wire spec §4; G7 · S10, plan D21).
//!
//! A record is a [`DhtEntry`]. Two kinds are held, told apart by the key:
//!
//! | Kind | Key | Signed by | Value |
//! |---|---|---|---|
//! | a peer's | its `PeerId` (32 bytes) | its transport key, whose hash is that `PeerId` | its address(es) |
//! | a validator's | [`VALIDATOR_RECORD_PREFIX`] ‖ its `ValidatorId` | the `Transaction` key its registration binds (ADR-0027 §6) | [`ValidatorAddress`]: its node's `PeerId` and address |
//!
//! A peer's record is self-certifying, as it always was: whoever holds the transport key is that
//! peer. A validator's is certified by the chain: only the key the validator registered may
//! speak for it, and only to name the transport identity it registered. A node that knows the
//! validator set (every node of a chain does) refuses any other validator record **by name**
//! ([`RecordRefusal`]), when a peer stores one with it, when it fetches one, and when its own
//! application publishes one. That is what lets a joining node find the validators from one
//! bootstrap peer: no one else can file an address under a validator's name.
//!
//! The `Transaction` key never reaches a validator's node (ADR-0014, ADR-0027 §6), so a
//! validator's record is signed offline, as its registration is, and handed to the node to
//! publish. Its `seq` is fixed when it is signed: a moved validator signs a new record with a
//! higher one.

use std::net::SocketAddr;

use hux_consensus::ValidatorSet;
use hux_crypto::{context::Network, error::CryptoResult, signature::Keypair};
use hux_types::{
    codec::{Codec, CodecError, from_canonical, to_canonical},
    consensus::ValidatorId,
};
use serde::{Deserialize, Serialize};

use crate::{
    message::DhtEntry,
    peer::{PEER_ID_LEN, PeerId},
};

/// What a validator's record key starts with; its `ValidatorId` follows.
pub const VALIDATOR_RECORD_PREFIX: &[u8] = b"hux/validator/";

/// The most bytes a [`ValidatorAddress`] may encode to: a `PeerId` and an address in text.
pub const MAX_VALIDATOR_ADDRESS_LEN: usize = 128;

/// The key of validator `id`'s record.
pub fn validator_record_key(id: &ValidatorId) -> Vec<u8> {
    [VALIDATOR_RECORD_PREFIX, &id.0].concat()
}

/// The validator a record key names, if it is a validator record's key. `Some(None)` is a key
/// with the prefix but not a whole id after it: no validator's, and malformed.
fn validator_of(key: &[u8]) -> Option<Option<ValidatorId>> {
    let rest = key.strip_prefix(VALIDATOR_RECORD_PREFIX)?;
    Some(<[u8; 32]>::try_from(rest).ok().map(ValidatorId))
}

/// A validator record's value: where the validator's node listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorAddress {
    /// The node's transport identity: the one its registration names.
    pub peer: PeerId,
    /// Where it listens.
    pub address: SocketAddr,
}

/// The value on the wire: the `PeerId`'s bytes and the address in Rust's canonical text form, so
/// one address has one encoding.
#[derive(Serialize, Deserialize)]
struct AddressWire {
    peer: [u8; PEER_ID_LEN],
    address: String,
}

/// Pinned by `tests/wire/validator_address_v1.hex`; fuzzed by `decode_validator_address`.
impl Codec for ValidatorAddress {
    /// The canonical encoding.
    fn encode(&self) -> Vec<u8> {
        to_canonical(&AddressWire {
            peer: self.peer.id,
            address: self.address.to_string(),
        })
    }

    /// Decodes a value, refusing anything but the canonical encoding of a valid address.
    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let wire: AddressWire = from_canonical(bytes, MAX_VALIDATOR_ADDRESS_LEN)?;
        let address: SocketAddr = wire
            .address
            .parse()
            .map_err(|_| CodecError::Malformed(format!("`{}` is not an address", wire.address)))?;
        if address.to_string() != wire.address {
            return Err(CodecError::NonCanonical);
        }
        Ok(ValidatorAddress {
            peer: PeerId { id: wire.peer },
            address,
        })
    }
}

/// Signs validator `id`'s record with its `Transaction` key: `address`, at `seq`, on `network`.
pub fn sign_validator_record(
    tx_key: &Keypair,
    id: &ValidatorId,
    address: &ValidatorAddress,
    seq: u64,
    network: &str,
) -> CryptoResult<DhtEntry> {
    DhtEntry::sign_with_seq(
        tx_key,
        validator_record_key(id),
        address.encode(),
        seq,
        network,
    )
}

/// What a valid record is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordKind {
    /// A peer's own record.
    Peer(PeerId),
    /// A validator's record, and where it says the validator's node is.
    Validator(ValidatorId, ValidatorAddress),
}

/// Why a record is refused: each rule by name.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RecordRefusal {
    #[error("the record does not decode")]
    Malformed,
    #[error("the record is not stored under its own key")]
    Misfiled,
    #[error("the record is for another network")]
    WrongNetwork,
    #[error("the record's signature does not verify")]
    BadSignature,
    #[error("a peer's record must be keyed by its signer's PeerId")]
    NotTheSignersPeerId,
    #[error("a validator record is held only by a node that knows the validator set")]
    NoValidatorSet,
    #[error("no validator of this chain has the id the record is keyed by")]
    NotAValidator,
    #[error("a validator's record must be signed by its registered Transaction key")]
    NotTheRegisteredKey,
    #[error("a validator's record must name its registered transport identity")]
    NotTheRegisteredPeer,
    #[error("a validator's record holds no valid address")]
    BadAddress,
}

/// The rule (module documentation): `stored_key` is the key the record is stored or sought
/// under, `value` its bytes. A valid record is returned with what it is; anything else is
/// refused by name. The cheap checks come first, the signature last.
pub fn check_record(
    stored_key: &[u8],
    value: &[u8],
    network: Network,
    validators: Option<&ValidatorSet>,
) -> Result<(DhtEntry, RecordKind), RecordRefusal> {
    let entry = DhtEntry::decode(value).map_err(|_| RecordRefusal::Malformed)?;
    if entry.key != stored_key {
        return Err(RecordRefusal::Misfiled);
    }
    if entry.network != network {
        return Err(RecordRefusal::WrongNetwork);
    }
    let verified = |entry: &DhtEntry| match entry.verify() {
        Ok(true) => Ok(()),
        _ => Err(RecordRefusal::BadSignature),
    };
    match validator_of(&entry.key) {
        None => {
            let signer = PeerId::from_ml_dsa_pk(entry.signer_pk.clone());
            if entry.key != signer.id {
                return Err(RecordRefusal::NotTheSignersPeerId);
            }
            verified(&entry)?;
            Ok((entry, RecordKind::Peer(signer)))
        }
        Some(None) => Err(RecordRefusal::Malformed),
        Some(Some(id)) => {
            let set = validators.ok_or(RecordRefusal::NoValidatorSet)?;
            let terms = set
                .registration(&id)
                .ok_or(RecordRefusal::NotAValidator)?
                .terms();
            if entry.signer_pk != terms.tx_key {
                return Err(RecordRefusal::NotTheRegisteredKey);
            }
            verified(&entry)?;
            let address =
                ValidatorAddress::decode(&entry.value).map_err(|_| RecordRefusal::BadAddress)?;
            if address.peer.id != terms.transport {
                return Err(RecordRefusal::NotTheRegisteredPeer);
            }
            Ok((entry, RecordKind::Validator(id, address)))
        }
    }
}
