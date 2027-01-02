//! The node tests' fixture (G6 · S7): a chain of `n` validators with real identity, vote and
//! transport keys, real signers and real ledgers, and a deterministic in-process harness that
//! runs their engines over a bus on virtual time (plan D26).

#![allow(dead_code)]

pub mod adversary;
pub mod devnet;
pub mod live;
pub mod load;
pub mod observer;
pub mod watch;

/// The tests' RV64IM assembler, `hux-vm`'s own: for the soak's program (G7 · S13).
#[path = "../../../hux-vm/tests/common/asm.rs"]
pub mod asm;

use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use hux_consensus::{ValidatorSet, check_batch};
use hux_crypto::{
    bip32::{KeyPurpose, derive_mldsa_seed_for_purpose},
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_network::{peer::PeerId, peers::Offence};
use hux_node::{
    Caps, ConsensusStore, Effect, Engine, EngineConfig, Now, Timeouts, authority::SetAuthority,
};
use hux_signer::{LocalSigner, SignerError, keygen};
use hux_state::{
    builder,
    fee::hux_label,
    ledger::{GenesisConfig, Ledger},
    logic::{bond, bond_validator, is_parameters, owned_resource, parameters_resource},
    params::{LedgerParams, Parameters},
    store::{StateStore, memory::MemoryStore},
};
use hux_types::{
    codec::Codec,
    consensus::{
        Block, BlockRequest, BlockResponse, CausalStamp, ChainName, ChainSpec, Hash32,
        MAX_COMMITTED_BATCH, RegistrationTerms, Resource, Transaction, ValidatorId,
        ValidatorRegistration,
    },
};
use zeroize::Zeroizing;

pub const NET: Network = Network::Testnet;
/// Heights per vote-key epoch; two epochs are registered.
pub const EPOCH_HEIGHTS: u64 = 1_000;
pub const EPOCHS: u64 = 2;
/// The genesis wall clock: the harness's virtual time starts here.
pub const GENESIS_MS: u64 = 1_800_000_000_000;
/// A test label, named before G7 gave HUX a label of its own: not the fee asset
/// (`hux_state::fee::hux_label`), so it is held to exact balance like any other label.
const HUX: Hash32 = [0xA1; 32];
/// Coin owners, each given `COINS` genesis coins of 10.
pub const OWNERS: u8 = 8;
pub const COINS: u64 = 8;
/// Each validator's bond on a [`Chain::bonded`] chain (G7 · S4). The devnet's `gas_price` and
/// `min_bond` are 0, so any bond is enough; this one is distinct from every coin's quantity.
pub const BOND: u128 = 1_000_000;
/// Each fee coin on a [`Chain::economy`] chain: HUX, the fee asset, unlike [`coin`]'s label, so
/// a payment of one can pay its fee (G7 · S6). Distinct from [`BOND`] and every coin.
pub const FEE_COIN: u128 = 500_000;
/// Fee coins per owner on a [`Chain::economy`] chain.
pub const FEE_COINS: u64 = 4;

/// Timeouts short enough for tests, in the devnet's proportions.
pub const FAST: Timeouts = Timeouts {
    propose: Duration::from_millis(400),
    propose_delta: Duration::from_millis(200),
    vote: Duration::from_millis(200),
    vote_delta: Duration::from_millis(100),
    commit: Duration::from_millis(20),
    rebroadcast: Duration::from_millis(500),
    catch_up: Duration::from_millis(200),
    catch_up_request: Duration::from_secs(2),
    fetch_request: Duration::from_secs(2),
};

fn tx_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1)
}

fn qc_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1)
}

// ─── Keys and the chain ──────────────────────────────────────────────────────────────────────

/// One validator's keys.
pub struct Keys {
    pub id: ValidatorId,
    pub registration: ValidatorRegistration,
    master: Zeroizing<[u8; 64]>,
    pub transport_seed: Zeroizing<[u8; 32]>,
    pub peer: PeerId,
}

impl Keys {
    /// Validator `i`'s keys, with a registration for `chain` signed now: `epochs` vote keys, each
    /// for `epoch_heights` heights. SLH-DSA signing is randomised, so two calls give two
    /// registrations, and two chain specs.
    fn new(i: u8, chain: &ChainName, epoch_heights: u64, epochs: u64) -> Keys {
        let (master, transport_seed, peer) = Self::seeds(i);
        let identity =
            Keypair::generate_from_seed(SignatureSchemeId::SlhDsa128s, &[i; 48]).unwrap();
        let terms = RegistrationTerms {
            suite: AlgoSuite::new(SigRole::Identity, SuiteVersion::V1),
            chain: chain.clone(),
            epoch_heights,
            transport: peer.id,
            tx_suite: AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1),
            tx_key: keygen::transaction_keypair(&keygen::transaction_seed(&master, 0).unwrap())
                .unwrap()
                .public_key()
                .clone(),
            vote_suite: qc_suite(),
            vote_keys: keygen::vote_public_keys(&master, 0, epochs).unwrap(),
        };
        let registration = ValidatorRegistration::sign(&identity, NET, terms).unwrap();
        Self::with(registration, master, transport_seed, peer)
    }

    /// Validator `i`'s keys with a registration already made (one kept in a chain spec).
    fn registered(i: u8, registration: ValidatorRegistration) -> Keys {
        let (master, transport_seed, peer) = Self::seeds(i);
        assert_eq!(
            registration.terms().transport,
            peer.id,
            "another validator's registration"
        );
        Self::with(registration, master, transport_seed, peer)
    }

    /// The deterministic secrets of validator `i`: its vote-key master seed, its transport
    /// seed, and the `PeerId` that seed gives.
    fn seeds(i: u8) -> (Zeroizing<[u8; 64]>, Zeroizing<[u8; 32]>, PeerId) {
        let master = Zeroizing::new([i ^ 0x3C; 64]);
        let transport_seed = Zeroizing::new(derive_mldsa_seed_for_purpose(
            [i; 64],
            KeyPurpose::Transport,
            0,
        ));
        let transport = Keypair::generate(SignatureSchemeId::Dilithium2, *transport_seed).unwrap();
        let peer = PeerId::from_ml_dsa_pk(transport.public_key().clone());
        (master, transport_seed, peer)
    }

    fn with(
        registration: ValidatorRegistration,
        master: Zeroizing<[u8; 64]>,
        transport_seed: Zeroizing<[u8; 32]>,
        peer: PeerId,
    ) -> Keys {
        Keys {
            id: registration.validator_id(),
            registration,
            master,
            transport_seed,
            peer,
        }
    }

    /// The vote keypair for `epoch`: what an adversary holding its keys signs with directly.
    pub fn vote_key(&self, epoch: u64) -> Keypair {
        keygen::vote_keypair(&keygen::vote_seed(&self.master, 0, epoch).unwrap()).unwrap()
    }

    /// The `Transaction` keypair the registration binds (`tx_key`): what the validator signs a
    /// parameter change with (G7 · S5).
    pub fn tx_key(&self) -> Keypair {
        keygen::transaction_keypair(&keygen::transaction_seed(&self.master, 0).unwrap()).unwrap()
    }
}

/// A chain of validators and its genesis.
pub struct Chain {
    pub set: Arc<ValidatorSet>,
    /// In `ValidatorId` order: the set's order, so `keys[i]` is `set.ids()[i]`.
    pub keys: Vec<Keys>,
    pub genesis: GenesisConfig,
    /// Heights per vote-key epoch.
    pub epoch_heights: u64,
    /// The vote keys each validator registered, one per epoch from 0.
    pub epochs: u64,
}

impl Chain {
    /// `n` validators (identities `1..=n`), registered now with [`EPOCHS`] keys of
    /// [`EPOCH_HEIGHTS`] heights, and a genesis giving each owner its coins.
    pub fn new(n: u8, name: &str) -> Chain {
        Self::with_epochs(n, name, EPOCH_HEIGHTS, EPOCHS)
    }

    /// As [`Chain::new`], with `epochs` vote keys of `epoch_heights` heights each: the soak's
    /// short epochs, which make every validator rotate its vote key many times (D18, D32).
    pub fn with_epochs(n: u8, name: &str, epoch_heights: u64, epochs: u64) -> Chain {
        let chain = ChainName::new(name).unwrap();
        let keys: Vec<Keys> = (1..=n)
            .map(|i| Keys::new(i, &chain, epoch_heights, epochs))
            .collect();
        let spec = ChainSpec::new(
            NET,
            chain,
            epoch_heights,
            keys.iter().map(|k| k.registration.clone()).collect(),
        )
        .unwrap();
        Self::assemble(spec, keys)
    }

    /// The chain of a kept spec whose validators are identities `1..=n`: the same chain, and
    /// the same genesis, every run and on every architecture.
    pub fn from_spec(spec: ChainSpec) -> Chain {
        let keys = spec
            .validators()
            .iter()
            .map(|registration| {
                let i = (1..=u8::MAX)
                    .find(|&i| Keys::seeds(i).2.id == registration.terms().transport)
                    .expect("a fixture validator");
                Keys::registered(i, registration.clone())
            })
            .collect();
        Self::assemble(spec, keys)
    }

    fn assemble(spec: ChainSpec, mut keys: Vec<Keys>) -> Chain {
        keys.sort_by_key(|k| k.id);
        let epoch_heights = spec.epoch_heights();
        let epochs = keys[0].registration.terms().vote_keys.len() as u64;
        let set = Arc::new(ValidatorSet::from_spec(spec).unwrap());
        let genesis = GenesisConfig {
            suite: qc_suite(),
            allocations: (1..=OWNERS)
                .flat_map(|o| (0..COINS).map(move |i| coin(o, i)))
                .collect(),
            causal_stamp: CausalStamp {
                vclock: BTreeMap::from([(0, 0)]),
                hlc: GENESIS_MS,
            },
            timestamp: GENESIS_MS / 1_000,
            chain_spec: Some(set.spec_id()),
        };
        Chain {
            set,
            keys,
            genesis,
            epoch_heights,
            epochs,
        }
    }

    /// As [`Chain::new`], with each validator bonded at genesis with [`BOND`] HUX under the
    /// stake logic (G7 · S4, ADR-0027 §3): a chain whose evidence burns stake. Every chain made
    /// before G7, and every pinned one, stays unbonded.
    pub fn bonded(n: u8, name: &str) -> Chain {
        let mut chain = Self::new(n, name);
        let bonds: Vec<Resource> = chain
            .keys
            .iter()
            .map(|k| bond(tx_suite(), k.id, BOND, 0))
            .collect();
        chain.genesis.allocations.extend(bonds);
        chain
    }

    /// As [`Chain::new`], keeping its parameters in state from genesis, at [`params`]'s values
    /// (G7 · S5, ADR-0027 §4): a chain whose validators can change them by a quorum. Every chain
    /// made before, and every pinned one, keeps none.
    pub fn governed(n: u8, name: &str) -> Chain {
        let mut chain = Self::new(n, name);
        chain
            .genesis
            .allocations
            .push(parameters_resource(tx_suite(), &params().governed(), 0));
        chain
    }

    /// The economy's chain (G7 · S6): bonded as [`Chain::bonded`] is; governed as
    /// [`Chain::governed`] is, but its parameters pricing gas at `gas_price` from genesis; and each
    /// owner given [`FEE_COINS`] fee coins ([`fee_coin`]), so its payments can pay their fees
    /// ([`pay_fee`]). A chain that pays fees, slashes and changes its parameters.
    pub fn economy(n: u8, name: &str, gas_price: u64) -> Chain {
        let mut chain = Self::bonded(n, name);
        chain
            .genesis
            .allocations
            .push(parameters_resource(tx_suite(), &priced(gas_price), 0));
        chain
            .genesis
            .allocations
            .extend((1..=OWNERS).flat_map(|o| (0..FEE_COINS).map(move |i| fee_coin(o, i))));
        chain
    }

    /// The parameters resource genesis allocates, if the chain is governed.
    pub fn parameters(&self) -> Option<&Resource> {
        self.genesis.allocations.iter().find(|r| is_parameters(r))
    }

    /// Validator `i`'s bond, if the chain is bonded.
    pub fn bond(&self, i: usize) -> Option<&Resource> {
        let id = self.keys[i].id;
        self.genesis
            .allocations
            .iter()
            .find(|r| bond_validator(r) == Some(id))
    }

    /// An in-memory ledger at this chain's genesis, under its validator set as an engine's is:
    /// for a test that builds or judges blocks itself. A bonded genesis needs the set, since
    /// only a validator's bond is valid in one (G7 · S4).
    pub fn genesis_ledger(&self) -> Ledger<MemoryStore> {
        let mut ledger = memory_ledger();
        ledger.set_authority(Arc::new(SetAuthority::new(self.set.clone())));
        ledger.init_genesis(&self.genesis).unwrap();
        ledger
    }

    pub fn n(&self) -> usize {
        self.keys.len()
    }

    /// Validator `i`'s engine configuration.
    pub fn config(&self, i: usize, timeouts: Timeouts) -> EngineConfig {
        EngineConfig {
            set: self.set.clone(),
            me: self.keys[i].id,
            genesis: self.genesis.clone(),
            params: params(),
            timeouts,
            caps: Caps::DEVNET,
        }
    }

    /// Validator `i`'s signer on a log in `dir`, every registered key imported.
    pub fn signer(&self, i: usize, dir: &Path) -> LocalSigner {
        let keys = &self.keys[i];
        let mut signer =
            LocalSigner::open(dir.join("signer.redb"), NET, keys.registration.clone()).unwrap();
        for epoch in 0..self.epochs {
            // On a restart past a rotation, the signer refuses the keys it retired, as it must:
            // those are skipped, and the rest imported (a key already held is a no-op).
            match signer.import_key(epoch, &keygen::vote_seed(&keys.master, 0, epoch).unwrap()) {
                Ok(()) | Err(SignerError::KeyRetired { .. }) => {}
                Err(error) => panic!("importing epoch {epoch}'s key: {error}"),
            }
        }
        signer
    }

    /// A consensus store in memory for this chain.
    pub fn memory_store(&self) -> ConsensusStore {
        ConsensusStore::in_memory(NET, self.set.spec_id()).unwrap()
    }
}

pub fn params() -> LedgerParams {
    LedgerParams::devnet(NET)
}

/// An empty in-memory ledger; the engine gives it the genesis.
pub fn memory_ledger() -> Ledger<MemoryStore> {
    Ledger::open(MemoryStore::new(), params())
}

// ─── Transactions ────────────────────────────────────────────────────────────────────────────

pub fn owner_key(o: u8) -> Keypair {
    Keypair::generate(SignatureSchemeId::Dilithium2, [o; 32]).unwrap()
}

fn owned(owner: &Keypair, quantity: u128, nonce: u64) -> Resource {
    owned_resource(tx_suite(), owner.public_key(), HUX, quantity, nonce)
}

/// Owner `o`'s `i`-th genesis coin.
pub fn coin(o: u8, i: u64) -> Resource {
    owned(&owner_key(o), 10, u64::from(o) * 100 + i)
}

/// Owner `o` pays its `i`-th coin to the next owner: independent of every other `pay`.
pub fn pay(o: u8, i: u64) -> Transaction {
    let to = o % OWNERS + 1;
    builder::transfer(
        tx_suite(),
        NET,
        &[coin(o, i)],
        &[&owner_key(o)],
        vec![owned(&owner_key(to), 10, 10_000 + u64::from(o) * 100 + i)],
    )
    .unwrap()
}

/// [`pay`] with its witness made by the next owner's key instead of the coin's owner's: a
/// transaction whose own signature does not verify, at any tip where the coin is live (G7 D23).
pub fn forged_pay(o: u8, i: u64) -> Transaction {
    let to = o % OWNERS + 1;
    builder::transfer(
        tx_suite(),
        NET,
        &[coin(o, i)],
        &[&owner_key(to)],
        vec![owned(&owner_key(to), 10, 10_000 + u64::from(o) * 100 + i)],
    )
    .unwrap()
}

/// [`pay`]'s coin paid again, to its own owner: a double spend that conflicts with [`pay`].
pub fn pay_again(o: u8, i: u64) -> Transaction {
    builder::transfer(
        tx_suite(),
        NET,
        &[coin(o, i)],
        &[&owner_key(o)],
        vec![owned(&owner_key(o), 10, 20_000 + u64::from(o) * 100 + i)],
    )
    .unwrap()
}

/// The governed parameters at [`params`]'s values, but pricing gas at `gas_price`.
pub fn priced(gas_price: u64) -> Parameters {
    Parameters {
        gas_price,
        ..params().governed()
    }
}

/// Owner `o`'s `i`-th fee coin on a [`Chain::economy`] chain: [`FEE_COIN`] HUX.
pub fn fee_coin(o: u8, i: u64) -> Resource {
    let nonce = 50_000 + u64::from(o) * 100 + i;
    owned_resource(
        tx_suite(),
        owner_key(o).public_key(),
        hux_label(),
        FEE_COIN,
        nonce,
    )
}

/// Owner `o` pays its `i`-th fee coin to the next owner under a gas price of `gas_price`: all of
/// the coin but the fee, which burns (G7 · S3, D2). [`builder::paying`] finds the burn, so the
/// payment pays exactly its own fee; its burn is [`FEE_COIN`] less its one output's quantity.
/// Independent of every other `pay_fee` of another coin.
pub fn pay_fee(o: u8, i: u64, gas_price: u64) -> Transaction {
    let to = owner_key(o % OWNERS + 1);
    let nonce = 60_000 + u64::from(o) * 100 + i;
    let under = params().governed_by(&priced(gas_price));
    builder::paying(&under, |burn| {
        let left = FEE_COIN.checked_sub(burn).expect("a fee coin pays its fee");
        builder::transfer(
            tx_suite(),
            NET,
            &[fee_coin(o, i)],
            &[&owner_key(o)],
            vec![owned_resource(
                tx_suite(),
                to.public_key(),
                hux_label(),
                left,
                nonce,
            )],
        )
    })
    .unwrap()
}

/// The `k`-th of the `OWNERS × COINS` independent payments.
pub fn payment(k: u64) -> Transaction {
    pay((k % u64::from(OWNERS)) as u8 + 1, k / u64::from(OWNERS))
}

// ─── Scratch directories ─────────────────────────────────────────────────────────────────────

/// A scratch directory, removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let scratch =
            option_env!("CARGO_TARGET_TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
        let path = scratch.join(format!(
            "hux-node-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ─── The harness ─────────────────────────────────────────────────────────────────────────────

/// A message on the bus.
#[derive(Clone, Debug)]
pub enum Delivery {
    Consensus(Vec<u8>),
    Transaction(Vec<u8>),
    Block(
        hux_types::consensus::BlockId,
        Box<hux_types::consensus::Block>,
    ),
    /// A fetch that ended without a body: every peer asked had none or was cut off (D39).
    NoBlock(hux_types::consensus::BlockId),
}

/// What a validator does to a copy of a block before handing it over.
pub type Damage = fn(&mut Block);

/// Engines over an in-process bus on virtual time: every message is delivered in the order it
/// was sent, at once; time advances only to the next deadline when nothing is in flight. Single
/// threaded and seedless, so a run is the same run every time and on every architecture.
pub struct Harness<S: StateStore> {
    pub chain: Arc<Chain>,
    /// `None` for a stopped validator.
    pub engines: Vec<Option<Engine<S, LocalSigner>>>,
    pub clock: Duration,
    queue: VecDeque<(usize, usize, Delivery)>,
    /// `(to, from)` pairs whose messages are dropped.
    pub cut: Vec<(usize, usize)>,
    /// A validator that hands over damaged copies of blocks: who, to whom, and the damage.
    pub damage: Option<(usize, usize, Damage)>,
    /// Offences reported, by the reporter's index.
    pub penalties: Vec<(usize, PeerId, Offence)>,
    /// What each validator published on the consensus topic, by index.
    pub published: Vec<Vec<Vec<u8>>>,
    /// Each validator's timeouts: `FAST` unless a test sets them.
    pub timeouts: Vec<Timeouts>,
    dirs: Vec<TempDir>,
}

impl<S: StateStore> Harness<S> {
    pub fn now(&self) -> Now {
        Now {
            mono: self.clock,
            wall_ms: GENESIS_MS + u64::try_from(self.clock.as_millis()).unwrap(),
        }
    }

    pub fn engine(&self, i: usize) -> &Engine<S, LocalSigner> {
        self.engines[i].as_ref().expect("a running validator")
    }

    pub fn engine_mut(&mut self, i: usize) -> &mut Engine<S, LocalSigner> {
        self.engines[i].as_mut().expect("a running validator")
    }

    /// Validator `i`'s scratch directory.
    pub fn dir(&self, i: usize) -> &Path {
        self.dirs[i].path()
    }

    fn index_of(&self, peer: PeerId) -> Option<usize> {
        self.chain.keys.iter().position(|k| k.peer == peer)
    }

    /// Opens validator `i`'s engine on the given parts.
    pub fn open(
        &mut self,
        i: usize,
        ledger: Ledger<S>,
        signer: LocalSigner,
        store: ConsensusStore,
    ) {
        let engine = Engine::open(
            self.chain.config(i, self.timeouts[i]),
            ledger,
            signer,
            store,
            self.now(),
        )
        .unwrap();
        self.engines[i] = Some(engine);
        self.drain(i);
    }

    /// Stops validator `i`, returning its parts.
    pub fn stop(&mut self, i: usize) -> (Ledger<S>, LocalSigner, ConsensusStore) {
        self.queue.retain(|(to, from, _)| *to != i && *from != i);
        self.engines[i]
            .take()
            .expect("a running validator")
            .into_parts()
    }

    /// Carries out validator `i`'s effects: publications go on the bus, fetches and catch-ups
    /// are answered by the peers named.
    fn drain(&mut self, i: usize) {
        loop {
            let Some(engine) = self.engines[i].as_mut() else {
                return;
            };
            let effects = engine.take_effects();
            if effects.is_empty() {
                return;
            }
            for effect in effects {
                match effect {
                    Effect::PublishConsensus(bytes) => {
                        self.published[i].push(bytes.clone());
                        self.broadcast(i, Delivery::Consensus(bytes));
                    }
                    Effect::PublishTransaction(bytes) => {
                        self.broadcast(i, Delivery::Transaction(bytes));
                    }
                    Effect::Fetch { block, from } => {
                        let answer = from.iter().find_map(|peer| {
                            let j = self.index_of(*peer)?;
                            if self.cut.contains(&(i, j)) {
                                return None;
                            }
                            match self.engines[j]
                                .as_ref()?
                                .answer(&BlockRequest::GetBlock(block))
                            {
                                BlockResponse::Block(Some(mut b)) => {
                                    if let Some((server, victim, damage)) = self.damage
                                        && (server, victim) == (j, i)
                                    {
                                        damage(&mut b);
                                    }
                                    Some((j, *b))
                                }
                                _ => None,
                            }
                        });
                        // Either way the driver reports the fetch's end, as `node.rs` does (D39).
                        match answer {
                            Some((j, body)) => {
                                self.queue
                                    .push_back((i, j, Delivery::Block(block, Box::new(body))))
                            }
                            None => self.queue.push_back((i, i, Delivery::NoBlock(block))),
                        }
                    }
                    Effect::CatchUp { peer } => self.catch_up(i, peer),
                    Effect::Penalize { peer, offence } => self.penalties.push((i, peer, offence)),
                }
            }
        }
    }

    fn broadcast(&mut self, from: usize, delivery: Delivery) {
        for to in 0..self.engines.len() {
            if to != from && self.engines[to].is_some() && !self.cut.contains(&(to, from)) {
                self.queue.push_back((to, from, delivery.clone()));
            }
        }
    }

    /// S5's catch-up, in the harness: batches from `peer` checked with `check_batch`, applied
    /// through the engine, until `peer` has nothing newer.
    fn catch_up(&mut self, i: usize, peer: PeerId) {
        if let Some(j) = self.index_of(peer).filter(|j| self.engines[*j].is_some()) {
            loop {
                let tip = self.engine(i).tip();
                let request = BlockRequest::GetCommitted {
                    from: tip.height + 1,
                    max: MAX_COMMITTED_BATCH,
                };
                let BlockResponse::Committed(batch) = self.engine(j).answer(&request) else {
                    break;
                };
                if batch.is_empty() {
                    break;
                }
                let set = self.chain.set.clone();
                if check_batch(&set, tip, MAX_COMMITTED_BATCH as usize, &batch).is_err() {
                    break;
                }
                let engine = self.engine_mut(i);
                if batch
                    .iter()
                    .any(|entry| engine.apply_committed(entry).is_err())
                {
                    break;
                }
            }
        }
        let now = self.now();
        self.engine_mut(i).caught_up(now).unwrap();
    }

    /// Delivers everything in flight, then lets time pass to the next deadline. Returns `false`
    /// if nothing at all can happen any more.
    pub fn step(&mut self) -> bool {
        if let Some((to, from, delivery)) = self.queue.pop_front() {
            let now = self.now();
            let peer = self.chain.keys[from].peer;
            if let Some(engine) = self.engines[to].as_mut() {
                match delivery {
                    Delivery::Consensus(bytes) => {
                        engine.on_consensus(now, peer, peer, &bytes).unwrap();
                    }
                    Delivery::Transaction(bytes) => {
                        engine.on_transaction(peer, &bytes);
                    }
                    Delivery::Block(id, block) => {
                        engine.on_block(now, Some(peer), id, Some(*block)).unwrap();
                    }
                    Delivery::NoBlock(id) => engine.on_block(now, None, id, None).unwrap(),
                }
                self.drain(to);
            }
            return true;
        }
        let Some(next) = self
            .engines
            .iter()
            .flatten()
            .map(Engine::next_deadline)
            .min()
        else {
            return false;
        };
        self.clock = self.clock.max(next);
        let now = self.now();
        for i in 0..self.engines.len() {
            if let Some(engine) = self.engines[i].as_mut()
                && engine.next_deadline() <= now.mono
            {
                engine.tick(now).unwrap();
                self.drain(i);
            }
        }
        true
    }

    /// Steps until `done` holds; panics past `limit` steps or two minutes of virtual time, so a
    /// chain that is stuck (and only re-broadcasting) fails in seconds, by name.
    pub fn run_until(&mut self, limit: usize, mut done: impl FnMut(&Self) -> bool) {
        let deadline = self.clock + Duration::from_secs(120);
        for _ in 0..limit {
            if done(self) {
                return;
            }
            assert!(
                self.clock <= deadline,
                "stuck: not done after two minutes of virtual time, at {:?}; tips {:?}",
                self.clock,
                self.engines
                    .iter()
                    .map(|e| e.as_ref().map(|e| e.tip().height))
                    .collect::<Vec<_>>()
            );
            assert!(self.step(), "the harness ran dry");
        }
        panic!(
            "not done within {limit} steps (virtual time {:?})",
            self.clock
        );
    }

    /// Steps until every running validator's tip is at least `height`.
    pub fn run_to(&mut self, height: u64) {
        self.run_until(2_000_000, |h| {
            h.engines.iter().flatten().all(|e| e.tip().height >= height)
        });
    }

    /// Delivers consensus `bytes` to validator `i` now, as sent by validator `from`, ahead of
    /// anything in flight: a test's own message (a forged vote, an adversary's proposal).
    pub fn inject(&mut self, i: usize, from: usize, bytes: &[u8]) {
        let now = self.now();
        let peer = self.chain.keys[from].peer;
        self.engine_mut(i)
            .on_consensus(now, peer, peer, bytes)
            .unwrap();
        self.drain(i);
    }

    /// Submits `tx` to validator `i`.
    pub fn submit(&mut self, i: usize, tx: &Transaction) {
        self.engine_mut(i).submit(tx.encode()).unwrap();
        self.drain(i);
    }
}

impl<S: StateStore> Harness<S> {
    /// A harness for `n` validators of `chain`, each with a scratch directory, none started.
    pub fn empty(chain: Arc<Chain>, n: usize) -> Self {
        Harness {
            dirs: (0..n).map(|i| TempDir::new(&format!("v{i}"))).collect(),
            engines: (0..n).map(|_| None).collect(),
            published: vec![Vec::new(); n],
            timeouts: vec![FAST; n],
            chain,
            clock: Duration::ZERO,
            queue: VecDeque::new(),
            cut: Vec::new(),
            damage: None,
            penalties: Vec::new(),
        }
    }
}

impl Harness<MemoryStore> {
    /// Every validator of `chain` on in-memory ledgers and consensus stores, with signers on
    /// disk (the signer's log is redb's only).
    pub fn memory(chain: Arc<Chain>) -> Self {
        let n = chain.n();
        Self::memory_with(chain, vec![FAST; n])
    }

    /// [`Self::memory`], with each validator's own timeouts.
    pub fn memory_with(chain: Arc<Chain>, timeouts: Vec<Timeouts>) -> Self {
        let n = chain.n();
        let mut harness = Harness::empty(chain, n);
        harness.timeouts = timeouts;
        for i in 0..n {
            let signer = harness.chain.signer(i, harness.dir(i));
            let store = harness.chain.memory_store();
            harness.open(i, memory_ledger(), signer, store);
        }
        harness
    }
}

/// Whether every running validator's ledger holds the same blocks up to `height`.
pub fn agree<S: StateStore>(harness: &Harness<S>, height: u64) -> bool {
    (1..=height).all(|h| {
        let mut ids = harness
            .engines
            .iter()
            .flatten()
            .map(|e| e.ledger().store().block(h).unwrap().map(|b| b.id()));
        let first = ids.next().flatten();
        first.is_some() && ids.all(|id| id == first)
    })
}
