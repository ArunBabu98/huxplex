//! Huxplex — the consensus signer, gate **G6 · S2**
//! ([ADR-0026](../../../docs/adr/0026-g6-consensus-foundations.md) §4,
//! [plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md) D4, D21).
//!
//! The signer is **the only holder of vote keys**. Consensus code never sees one: it asks the
//! signer to sign a vote, and the signer either signs, hands back the vote it already signed for
//! that slot, or refuses. Its rules (ADR-0026 §4):
//!
//! 1. it refuses any `(height, round, phase)` that does not strictly advance its high-water
//!    mark (ADR-0014 rule 3);
//! 2. asked for the identical vote again, it returns the **stored** signature, so a restarted
//!    node re-broadcasts without a second signature;
//! 3. it **writes and syncs** the vote before the signature leaves it, so a crash at any instant
//!    leaves it unable to sign a conflicting one;
//! 4. it refuses past 50,000 signatures per key, and past its last registered epoch.
//!
//! # Why a crate of its own
//!
//! "Unconditional" means the guard holds whatever the consensus code does, buggy or
//! compromised. So the guard does not trust the core with anything: it keeps its own log, in its
//! own file, and decides from that alone. The core (`hux-consensus`) and the signer may not
//! depend on each other (`scripts/check-layering.sh`). In v1 the signer runs in the node's
//! process behind [`VoteSigner`]; a remote signer process is a later implementation of the same
//! trait. The lock Tendermint needs across restarts is derived from [`VoteSigner::signed_at`]:
//! the core reads what the signer remembers instead of remembering it itself.
//!
//! # Modules
//!
//! | Task | Module |
//! |---|---|
//! | S2 · the guard: what to answer, as a pure function | [`guard`] |
//! | S2 · the signer on its own redb log | [`store`] |
//! | S2 · vote keys per chain and epoch, for the offline machine; G7 · S1 · the identity and `Transaction` keys | [`keygen`] |

pub mod guard;
pub mod keygen;
pub mod store;

pub use guard::{Decision, Guard, SIGNATURE_CAP, SignRefusal, Slot};
pub use store::{LocalSigner, SignerError};

use hux_types::consensus::{BlockId, Vote};

/// The signer's whole interface to consensus (ADR-0026 §4): sign a vote, and say what was
/// signed. Nothing else crosses: no key, no way to reset the guard.
pub trait VoteSigner {
    /// Signs this validator's vote for `block_id` in `slot`, or returns the vote already signed
    /// for that slot if it names the same block, or refuses.
    fn sign(&mut self, slot: Slot, block_id: BlockId) -> Result<Vote, SignerError>;

    /// The votes signed at `height`, in slot order, if the signer still keeps that height (the
    /// last two heights signed; plan D21). The core derives Tendermint's lock from these: the
    /// highest-round non-`nil` `Commit` vote at the current height.
    fn signed_at(&self, height: u64) -> Result<Vec<Vote>, SignerError>;
}
