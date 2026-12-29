//! The chain's [`Authority`] over its validator set: **G7 · S4**
//! ([ADR-0027 §3](../../../docs/adr/0027-g7-economy-and-devnet-foundations.md), G7 plan D8).
//!
//! `hux-state` checks slashes but must not know consensus, so it takes an [`Authority`] from its
//! caller. This is that authority, built from the chain spec's [`ValidatorSet`]: it names the
//! set's validators, and convicts with [`verify_evidence`], the same check a node applies to
//! evidence gossiped on the consensus topic. One function decides both, so a piece of evidence
//! the node keeps is exactly one its ledger would burn a bond on.
//!
//! Every input is the chain spec, whose id genesis commits through the chain-spec marker, so
//! every honest node of a chain holds the same authority and gives every slash the same verdict.
//!
//! A quorum signer's key (G7 · S5) is the `Transaction` key the validator's registration binds,
//! read from the same spec.

use std::sync::Arc;

use hux_consensus::{qc::verify_evidence, set::ValidatorSet};
use hux_crypto::publickey::PublicKey;
use hux_state::authority::Authority;
use hux_types::consensus::{Evidence, Hash32, ValidatorId};

/// The [`Authority`] of the chain whose validator set is `set`.
#[derive(Clone, Debug)]
pub struct SetAuthority {
    set: Arc<ValidatorSet>,
    spec: Hash32,
}

impl SetAuthority {
    /// The authority of `set`'s chain.
    pub fn new(set: Arc<ValidatorSet>) -> Self {
        let spec = set.spec_id();
        SetAuthority { set, spec }
    }
}

impl Authority for SetAuthority {
    fn chain_spec(&self) -> Option<Hash32> {
        Some(self.spec)
    }

    fn validators(&self) -> &[ValidatorId] {
        self.set.ids()
    }

    fn verify_evidence(&self, evidence: &Evidence) -> Result<(), String> {
        verify_evidence(&self.set, evidence.clone())
            .map(drop)
            .map_err(|refusal| refusal.to_string())
    }

    fn transaction_key(&self, validator: &ValidatorId) -> Option<&PublicKey> {
        self.set
            .registration(validator)
            .map(|registration| &registration.terms().tx_key)
    }
}
