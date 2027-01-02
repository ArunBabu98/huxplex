//! The chain's authority, injected by the caller: **G7 · S4**
//! ([ADR-0027 §3](../../../../docs/adr/0027-g7-economy-and-devnet-foundations.md), G7 plan D8).
//!
//! The ledger checks a slash (`LogicProof` kind 4), and from S5 a quorum of validators, but the
//! validator set is consensus's: `hux-state` sits below `hux-consensus`, and must not name it.
//! So the ledger takes an [`Authority`] from its caller, as it already takes finality (G3 D12).
//! `hux-node` builds one from the chain spec, whose id genesis commits through the chain-spec
//! marker, so what the authority answers is a pure function of the chain: every honest node,
//! built from the same spec, gives every transaction the same verdict.
//!
//! An authority answers three questions:
//!
//! - **Who are the validators?** ([`Authority::validators`]): genesis holds each one to a bond
//!   of at least `min_bond`, and refuses a bond naming anyone else.
//! - **Does this evidence convict its offender?** ([`Authority::verify_evidence`]): every
//!   signature in it verifies under the offender's registered key for its height. The evidence's
//!   *shape* was checked when it was decoded; this is the signature step, as for a vote.
//! - **Which key signs for a validator's quorum votes?** ([`Authority::transaction_key`], G7 ·
//!   S5): the `Transaction` key its registration binds. A parameter change needs [`quorum`] of
//!   the validators' signatures under these keys.
//!
//! [`NoAuthority`] is the ledger's default, for a chain without a validator set (every chain the
//! G3 and G4 tests build). It names no validator and convicts no one, so on such a chain no bond
//! can be created, no slash can pass, and no quorum can be met.

use std::fmt;

use hux_crypto::publickey::PublicKey;
use hux_types::consensus::{Evidence, Hash32, ValidatorId};

/// The signatures a parameter change needs among `n` validators: ⌊2n/3⌋ + 1, consensus's own
/// quorum (ADR-0026 §1; ADR-0027 §4), so the validators who can change the parameters are exactly
/// those who can commit a block. `hux-node` checks the two agree.
pub fn quorum(n: usize) -> usize {
    2 * n / 3 + 1
}

/// What the ledger needs from the validator set (see the [module documentation](self)).
pub trait Authority: Send + Sync {
    /// The chain spec this authority was built from, by id: genesis refuses an authority whose
    /// spec is not the one it commits, so a node cannot check one chain's slashes under another
    /// chain's validators.
    fn chain_spec(&self) -> Option<Hash32>;

    /// The registered validators, in the set's order.
    fn validators(&self) -> &[ValidatorId];

    /// `Ok` if every signature in `evidence` verifies under its offender's registered key for
    /// the height it names. The error is a reason, for logs: the transaction's verdict is
    /// `BadEvidence` whatever it says, so no verdict depends on its wording.
    fn verify_evidence(&self, evidence: &Evidence) -> Result<(), String>;

    /// The `Transaction` key `validator`'s registration binds (G7 · S1, S5), or `None` if it is
    /// not a validator. A quorum signer's witness must verify under it.
    fn transaction_key(&self, validator: &ValidatorId) -> Option<&PublicKey>;
}

/// The authority of a chain without a validator set: no validators, no convictions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoAuthority;

impl Authority for NoAuthority {
    fn chain_spec(&self) -> Option<Hash32> {
        None
    }

    fn validators(&self) -> &[ValidatorId] {
        &[]
    }

    fn verify_evidence(&self, _: &Evidence) -> Result<(), String> {
        Err("this ledger has no validator set to check evidence against".into())
    }

    fn transaction_key(&self, _: &ValidatorId) -> Option<&PublicKey> {
        None
    }
}

impl fmt::Debug for dyn Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authority")
            .field("chain_spec", &self.chain_spec())
            .field("validators", &self.validators().len())
            .finish()
    }
}
