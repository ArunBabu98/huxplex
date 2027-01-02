//! The observing peer of G6-T5 ([plan](../../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D31): a network node subscribed to the consensus topic, with no validator behind it, that
//! recounts every message it receives with its own decoding, by author and by the height the
//! message names. What it recounts for a validator is checked against what that validator
//! reports it published.
//!
//! The recount writes ML-DSA-44's sizes out (FIPS 204), so it does not borrow the meter's
//! arithmetic: a signature is 2,420 raw bytes, a public key 1,312.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use hux_crypto::{
    bip32::{KeyPurpose, derive_mldsa_seed_for_purpose},
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
};
use hux_network::{
    message::GossipMessage,
    node::{Node, NodeConfig, NodeEvent, NodeHandle},
    peer::PeerId,
    topic::GossipTopic,
};
use hux_types::{
    codec::Codec,
    consensus::{ConsensusMessage, Evidence},
};
use tokio::task::JoinHandle;

use super::NET;

/// An ML-DSA-44 signature's bytes (FIPS 204, Table 2).
pub const SIG: u64 = 2_420;
/// An ML-DSA-44 public key's bytes (FIPS 204, Table 2).
pub const KEY: u64 = 1_312;

/// What the observer counted of one author's messages at one height.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    /// Envelopes received.
    pub envelopes: u64,
    /// Their encoded bytes.
    pub total: u64,
    /// The ML-DSA signatures in them: each envelope's own and its payload's.
    pub signatures: u64,
    /// The ML-DSA public keys in them: each envelope's sender key.
    pub keys: u64,
}

/// The height a consensus envelope's message names, and its tally; `None` if its payload is
/// not a consensus message.
fn recount(envelope: &GossipMessage) -> Option<(u64, Tally)> {
    let (height, in_payload) = match ConsensusMessage::decode(&envelope.payload).ok()? {
        ConsensusMessage::Vote(vote) => (vote.height, 1),
        ConsensusMessage::Proposal(proposal) => (
            proposal.pre_prepare().height,
            1 + proposal.proof().map_or(0, |qc| qc.sigs().len() as u64),
        ),
        // Two votes, each signed.
        ConsensusMessage::Evidence(evidence @ Evidence::DoubleSign(_)) => (evidence.height(), 2),
        // One signed PrePrepare (G7 · S2). Counted here from the kind, not through
        // `Evidence::signatures`, so this stays an independent oracle for the node's own count.
        ConsensusMessage::Evidence(Evidence::CausalRegression(regression)) => {
            (regression.height(), 1)
        }
    };
    Some((
        height,
        Tally {
            envelopes: 1,
            total: envelope.encode().len() as u64,
            signatures: 1 + in_payload,
            keys: 1,
        },
    ))
}

/// See the module documentation.
pub struct Observer {
    handle: NodeHandle,
    /// The peers it has received gossip from directly.
    heard: Arc<Mutex<BTreeSet<PeerId>>>,
    /// By author and height.
    tallies: Arc<Mutex<BTreeMap<(PeerId, u64), Tally>>>,
    drain: JoinHandle<()>,
}

impl Observer {
    /// Starts an observer whose transport seed is `seed`, dialling every peer in `bootstrap`.
    pub async fn start(seed: u8, bootstrap: Vec<(PeerId, SocketAddr)>) -> Observer {
        let seed = derive_mldsa_seed_for_purpose([seed; 64], KeyPurpose::Transport, 0);
        let keypair = Keypair::generate(SignatureSchemeId::Dilithium2, seed).unwrap();
        let mut config = NodeConfig::new(NET, keypair, "127.0.0.1:0".parse().unwrap());
        config.bootstrap = bootstrap;
        config.topics = vec![GossipTopic::consensus()];
        config.heartbeat = Duration::from_millis(200);
        let (handle, mut events) = Node::start(config).await.unwrap().split();
        let heard = Arc::new(Mutex::new(BTreeSet::new()));
        let tallies = Arc::new(Mutex::new(BTreeMap::new()));
        let (seen, counted) = (heard.clone(), tallies.clone());
        // Drained for as long as it runs, so the node never waits on a full channel.
        let drain = tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                let NodeEvent::Gossip {
                    message,
                    propagated_by,
                    ..
                } = event
                else {
                    continue;
                };
                seen.lock().unwrap().insert(propagated_by);
                if message.topic != GossipTopic::consensus() {
                    continue;
                }
                let Some((height, tally)) = recount(&message) else {
                    continue;
                };
                let author = PeerId::from_ml_dsa_pk(message.from.clone());
                let mut counted = counted.lock().unwrap();
                let entry: &mut Tally = counted.entry((author, height)).or_default();
                entry.envelopes += tally.envelopes;
                entry.total += tally.total;
                entry.signatures += tally.signatures;
                entry.keys += tally.keys;
            }
        });
        Observer {
            handle,
            heard,
            tallies,
            drain,
        }
    }

    /// Waits, at most `deadline`, until it has heard each of `peers` directly.
    pub async fn ready(&self, peers: &[PeerId], deadline: Duration) {
        let end = tokio::time::Instant::now() + deadline;
        while !peers.iter().all(|p| self.heard.lock().unwrap().contains(p)) {
            assert!(
                tokio::time::Instant::now() < end,
                "the observer never heard every validator"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// What it counted of `author`'s messages naming `height`.
    pub fn tally(&self, author: PeerId, height: u64) -> Tally {
        self.tallies
            .lock()
            .unwrap()
            .get(&(author, height))
            .copied()
            .unwrap_or_default()
    }

    pub fn peer_id(&self) -> PeerId {
        self.handle.peer_id()
    }

    pub fn stop(self) {
        self.drain.abort();
    }
}
