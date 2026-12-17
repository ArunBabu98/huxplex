//! Shared fixtures for the `hux-state` integration tests: keys, a genesis, helpers that build
//! and commit transactions and blocks, a fixture chain any store can hold, and temporary
//! directories. Each test file uses a subset, hence the `allow`.
#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use hux_crypto::{
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_state::{
    builder,
    ledger::{GenesisConfig, Ledger, Proposal},
    logic::{code_resource, owned_resource},
    params::LedgerParams,
    smt::reference_root,
    state::PendingState,
    stf::StfError,
    store::{StateStore, audit, memory::MemoryStore},
};
use hux_types::consensus::{
    Block, BlockHeader, BlockId, CausalStamp, Hash32, QuorumCertificate, Resource, Transaction,
    ValidatorId, Vote, VotePhase,
};

/// The network every fixture signs for.
pub const NET: Network = Network::Testnet;
/// Two labels, so balance is checked per label and not in aggregate.
pub const HUX: Hash32 = [0xA1; 32];
pub const GOLD: Hash32 = [0xB2; 32];

pub fn params() -> LedgerParams {
    LedgerParams::devnet(NET)
}

pub fn suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1)
}

/// An ML-DSA-44 keypair from a one-byte seed.
pub fn key(seed: u8) -> Keypair {
    Keypair::generate(SignatureSchemeId::Dilithium2, [seed; 32]).unwrap()
}

/// A signature-logic resource owned by `owner`.
pub fn owned(owner: &Keypair, label: Hash32, quantity: u128, nonce: u64) -> Resource {
    owned_resource(suite(), owner.public_key(), label, quantity, nonce)
}

// ─── Programs (G4 · S6) ──────────────────────────────────────────────────────────────────────

/// `addi a0, zero, 1`.
pub const LI_A0_1: u32 = 0x0010_0513;
/// `addi a7, zero, 0`: the host function id of `exit`.
pub const LI_A7_EXIT: u32 = 0x0000_0893;
/// `ecall`.
pub const ECALL: u32 = 0x0000_0073;
/// `addi t0, t0, 1`: filler, to make programs of a given size.
pub const NOP_ADD: u32 = 0x0012_8293;

/// An `HXRV` container running `words` from the first, with `data` and a 16-byte stack.
pub fn program_with(words: &[u32], data: &[u8]) -> Vec<u8> {
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    hux_vm::container::encode(0, &code, data, 0, 16)
}

/// The smallest program that accepts: `exit(1)`.
pub fn accepting_program() -> Vec<u8> {
    program_with(&[LI_A0_1, LI_A7_EXIT, ECALL], &[])
}

/// A valid program of `words` instructions that accepts, `seed` making it distinct.
pub fn program_of(words: usize, seed: u8) -> Vec<u8> {
    let mut code = vec![NOP_ADD; words.saturating_sub(3)];
    code.extend([LI_A0_1, LI_A7_EXIT, ECALL]);
    program_with(&code, &[seed])
}

/// The canonical code resource deploying `program` in the fixtures' suite.
pub fn code(program: Vec<u8>) -> Resource {
    code_resource(suite(), program)
}

/// A sealed, signed transfer.
pub fn transfer(inputs: &[Resource], owners: &[&Keypair], outputs: Vec<Resource>) -> Transaction {
    builder::transfer(suite(), NET, inputs, owners, outputs).unwrap()
}

/// Applies `txs` in order into one overlay and commits it: a block, minus the header (S6).
pub fn commit_block(store: &mut MemoryStore, txs: &[Transaction]) -> Result<(), StfError> {
    let mut pending = PendingState::open(&*store)?;
    for tx in txs {
        pending.apply(&params(), tx)?;
    }
    let changes = pending.into_changes()?;
    store.commit(changes)?;
    Ok(())
}

/// A store holding exactly `resources`, allocated at genesis.
pub fn genesis(resources: &[Resource]) -> MemoryStore {
    let mut store = MemoryStore::new();
    let mut pending = PendingState::open(&store).unwrap();
    pending.allocate(&params(), resources).unwrap();
    let changes = pending.into_changes().unwrap();
    store.commit(changes).unwrap();
    store
}

/// The stored roots are the reference roots of the stored sets, every live resource is stored
/// under its own commitment, and the store passes the full [`audit`] (S7): no orphan or missing
/// node, and the tip carries the stored roots.
pub fn assert_roots_match_sets(store: &MemoryStore) {
    audit(store).expect("the store fails its audit");
    let roots = store.roots().unwrap();
    let live: Vec<[u8; 32]> = store.live_resources().keys().map(|c| c.0).collect();
    let spent: Vec<[u8; 32]> = store.spent_nullifiers().iter().map(|n| n.0).collect();
    assert_eq!(
        roots.commitments.digest(),
        reference_root(&live),
        "CommitmentSet root"
    );
    assert_eq!(
        roots.nullifiers.digest(),
        reference_root(&spent),
        "NullifierSet root"
    );
    for (commitment, resource) in store.live_resources() {
        assert_eq!(resource.commitment(), *commitment);
    }
}

/// Alice and Bob, and a genesis with four resources: `a` and `a2` (100 HUX each) and `g` (7 GOLD)
/// for Alice, `b` (50 HUX) for Bob.
pub struct World {
    pub alice: Keypair,
    pub bob: Keypair,
    pub a: Resource,
    pub a2: Resource,
    pub g: Resource,
    pub b: Resource,
    pub store: MemoryStore,
}

impl World {
    pub fn new() -> Self {
        let alice = key(1);
        let bob = key(2);
        let a = owned(&alice, HUX, 100, 1);
        let a2 = owned(&alice, HUX, 100, 5);
        let g = owned(&alice, GOLD, 7, 3);
        let b = owned(&bob, HUX, 50, 2);
        let store = genesis(&[a.clone(), a2.clone(), g.clone(), b.clone()]);
        World {
            alice,
            bob,
            a,
            a2,
            g,
            b,
            store,
        }
    }
}

// ─── Blocks and the fixture chain (S6, S7) ──────────────────────────────────────────────────

/// The suite headers and QCs are signed under.
pub fn header_suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::QuorumCert, SuiteVersion::V1)
}

/// The genesis config every fixture chain starts from, allocating `allocations`.
pub fn config(allocations: Vec<Resource>) -> GenesisConfig {
    GenesisConfig {
        suite: header_suite(),
        allocations,
        causal_stamp: CausalStamp {
            vclock: BTreeMap::from([(0, 0)]),
            hlc: 1_800_000_000_000,
        },
        timestamp: 1_800_000_000,
    }
}

/// A one-signer certificate for `tip`. Its signatures and quorum are G6's to judge; the ledger
/// checks only that it is for the tip.
pub fn qc_for(tip: &BlockHeader) -> QuorumCertificate {
    qc_at(tip.height, tip.id())
}

/// A one-signer certificate for the block `block_id` at `height`, matching or not.
pub fn qc_at(height: u64, block_id: BlockId) -> QuorumCertificate {
    let validator = key(200);
    let vote = Vote::sign(
        &validator,
        header_suite(),
        NET,
        height,
        0,
        VotePhase::Commit,
        block_id,
        ValidatorId([200; 32]),
    )
    .unwrap();
    QuorumCertificate::from_votes(&[vote]).unwrap()
}

/// The next block's proposal on `tip`: its QC, and a causal stamp one tick ahead.
pub fn proposal(tip: &BlockHeader) -> Proposal {
    let mut causal_stamp = tip.causal_stamp.clone();
    *causal_stamp.vclock.entry(0).or_default() += 1;
    causal_stamp.hlc += 1_000;
    Proposal {
        qc: qc_for(tip),
        proposer: ValidatorId([7; 32]),
        causal_stamp,
        timestamp: tip.timestamp + 1,
    }
}

/// A ledger on `store` at the genesis of the world's four resources.
pub fn ledger_on<S: StateStore>(store: S, w: &World) -> Ledger<S> {
    let mut ledger = Ledger::open(store, params());
    ledger
        .init_genesis(&config(vec![
            w.a.clone(),
            w.a2.clone(),
            w.g.clone(),
            w.b.clone(),
        ]))
        .unwrap();
    ledger
}

/// Proposes `txs` on the tip and applies the block.
pub fn extend<S: StateStore>(ledger: &mut Ledger<S>, txs: Vec<Transaction>) -> Block {
    let tip = ledger.tip().unwrap().unwrap();
    let block = ledger.propose(txs, proposal(&tip)).unwrap();
    ledger.apply_block(&block).unwrap();
    block
}

/// The fixture chain on `store`: genesis, then five blocks of transfers among Alice, Bob and
/// Carol, one of them empty. Deterministic in everything that reaches a header: TxIds exclude
/// witnesses, so ML-DSA's randomized signatures do not move any root. Its final root and tip are
/// pinned in `tests/ledger.rs`.
pub fn chain_on<S: StateStore>(store: S) -> Ledger<S> {
    let w = World::new();
    let carol = key(3);
    let mut ledger = ledger_on(store, &w);
    let b1 = owned(&carol, HUX, 70, 40);
    let a1 = owned(&w.alice, HUX, 30, 41);
    extend(
        &mut ledger,
        vec![transfer(
            &[w.a.clone()],
            &[&w.alice],
            vec![b1.clone(), a1.clone()],
        )],
    );
    let g1 = owned(&w.bob, GOLD, 7, 42);
    let c1 = owned(&carol, HUX, 50, 43);
    extend(
        &mut ledger,
        vec![
            transfer(&[w.g.clone()], &[&w.alice], vec![g1.clone()]),
            transfer(&[w.b.clone()], &[&w.bob], vec![c1.clone()]),
        ],
    );
    extend(&mut ledger, vec![]);
    let merged = owned(&w.bob, HUX, 120, 44);
    extend(
        &mut ledger,
        vec![transfer(&[b1, c1], &[&carol, &carol], vec![merged.clone()])],
    );
    extend(
        &mut ledger,
        vec![transfer(
            &[merged, a1, w.a2.clone()],
            &[&w.bob, &w.alice, &w.alice],
            vec![owned(&w.alice, HUX, 250, 45)],
        )],
    );
    ledger
}

// ─── Temporary directories ──────────────────────────────────────────────────────────────────

/// A fresh directory under cargo's per-target scratch space, removed on drop. Unique per process
/// and per call, so parallel tests (and the crash test's child processes) never share one.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "hux-state-{name}-{}-{}",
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
