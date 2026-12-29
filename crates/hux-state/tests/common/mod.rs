//! Shared fixtures for the `hux-state` integration tests: keys, a genesis, helpers that build
//! and commit transactions and blocks, a fixture chain any store can hold, programs and the
//! resources they control (G4), the example programs (G4 · S9), and temporary directories.
//! Each test file uses a subset, hence the `allow`.
#![allow(dead_code)]

/// `hux-vm`'s test assembler (G4 plan D16), shared rather than copied: one assembler, checked
/// against the conformance suites' encodings by `hux-vm`'s own tests.
#[path = "../../../hux-vm/tests/common/asm.rs"]
pub mod asm;

/// `hux-vm`'s example programs (G4 · S9), shared the same way: one copy, which `hux-vm`'s tests
/// pin and `tests/examples.rs` spends through the ledger.
#[path = "../../../hux-vm/tests/common/examples.rs"]
pub mod examples;

/// G4-T4's chain and block generator (G4 · S8), shared with the `parallel_block` fuzz target.
pub mod blocks;

/// G7 · S4's staked chain: a validator set, bonds, and evidence against its validators.
pub mod stake;

/// G7 · S5's governed chain: the staked chain keeping its parameters in state, and changes.
pub mod governance;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use asm::{Asm, reg::*};
use hux_crypto::{
    context::Network,
    signature::Keypair,
    signaturescheme::SignatureSchemeId,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_state::{
    builder::{self, Spend, Unlock},
    ledger::{GenesisConfig, Ledger, Proposal},
    logic::{code_resource, owned_resource, program_id},
    params::LedgerParams,
    smt::reference_root,
    state::PendingState,
    stf::StfError,
    store::{StateStore, audit, memory::MemoryStore},
};
use hux_types::consensus::{
    Block, BlockHeader, BlockId, CausalStamp, Hash32, LogicProof, QuorumCertificate, Resource,
    Transaction, ValidatorId, Vote, VotePhase,
};
use hux_vm::host::{self, field, object};

/// The network every fixture signs for.
pub const NET: Network = Network::Testnet;
/// Two labels, so balance is checked per label and not in aggregate.
///
/// `HUX` is a test label, named before G7 gave HUX a label of its own: it is **not** the fee
/// asset, [`hux_state::fee::hux_label`], so check 9 holds it to exact balance like any other
/// label, and every pinned root keeps its meaning. G7's fee tests use the real label.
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

// ─── Programs that control resources (G4 · S7) ──────────────────────────────────────────────

/// A host id or constant as the assembler's `li` takes it.
const fn id(value: u64) -> i64 {
    value as i64
}

/// `exit(code)`: accepts for 1, rejects with `code` otherwise.
pub fn exiting(code: i64) -> Vec<u8> {
    let mut a = Asm::new();
    a.li(A0, code).host(id(host::EXIT));
    a.build()
}

/// Traps at once: a call to the first id of the reserved verifier range, at its second
/// instruction (`li a7` is one `addi`).
pub fn trapping() -> Vec<u8> {
    let mut a = Asm::new();
    a.host(id(*host::RESERVED.start()));
    a.build()
}

/// `loop {}`: runs out of any budget.
pub fn spinning() -> Vec<u8> {
    let mut a = Asm::new();
    a.label("spin").j("spin");
    a.build()
}

/// Unbounded recursion, 16 bytes of stack a frame: exhausts its 64 KiB stack in about 4,100
/// frames, some 60,000 gas.
pub fn recursing() -> Vec<u8> {
    let mut a = Asm::new();
    a.call("f").li(A0, 1).host(id(host::EXIT));
    a.label("f")
        .addi(SP, SP, -16)
        .sd(RA, SP, 8)
        .call("f")
        .ld(RA, SP, 8)
        .addi(SP, SP, 16)
        .ret();
    a.build()
}

/// The largest owner key [`sig_lock`] reads: an encoded ML-DSA-44 key is 1,315 bytes.
const KEY_MAX: i64 = 2040;

/// Reads the arguments, which must be exactly 8 bytes, into `[sp, sp+8)`, and this input's data,
/// at most [`KEY_MAX`] bytes, into `[sp+8, …)`, its length in `s0`; jumps to `reject` otherwise.
fn read_witness_and_key(a: &mut Asm) {
    a.addi(SP, SP, -(8 + KEY_MAX));
    a.host(id(host::INPUT_INDEX)).mv(S1, A0);
    a.li(A0, id(object::ARGS))
        .li(A1, 0)
        .li(A2, id(field::BYTES))
        .host(id(host::LEN));
    a.li(T0, 8).bne(A0, T0, "reject");
    a.li(A0, id(object::ARGS))
        .li(A1, 0)
        .li(A2, id(field::BYTES))
        .li(A3, 0)
        .mv(A4, SP)
        .li(A5, 8)
        .host(id(host::READ));
    a.li(A0, id(object::INPUTS))
        .mv(A1, S1)
        .li(A2, id(field::DATA))
        .host(id(host::LEN))
        .mv(S0, A0);
    a.li(T0, KEY_MAX).bltu(T0, S0, "reject");
    a.li(A0, id(object::INPUTS))
        .mv(A1, S1)
        .li(A2, id(field::DATA))
        .li(A3, 0)
        .addi(A4, SP, 8)
        .mv(A5, S0)
        .host(id(host::READ));
    // verify_witness(witness, key, key_len): 1 or 0 in a0.
    a.ld(A0, SP, 0)
        .addi(A1, SP, 8)
        .mv(A2, S0)
        .host(id(host::VERIFY_WITNESS));
}

/// **A signature lock written as a program**: accepts iff witness `w` verifies under the key in
/// this input's `data` (a `Codec(WirePublicKey)`, as signature logic stores it), where `w` is the
/// arguments, 8 bytes little-endian ([`witness_arg`]). It exits with `verify_witness`'s answer, so
/// a bad witness is `ProgramRejected { code: 0 }`. What signature logic does, as a program: the
/// way the tests own program-controlled resources.
pub fn sig_lock() -> Vec<u8> {
    let mut a = Asm::new();
    read_witness_and_key(&mut a);
    a.host(id(host::EXIT));
    a.label("reject").li(A0, 0).host(id(host::EXIT));
    a.build()
}

/// Verifies witness `w` under this input's key exactly as [`sig_lock`] does, then **accepts
/// whatever the answer**: a witness it fails to verify is not used (D12), so the transaction
/// stands or falls on check 13 alone.
pub fn attest() -> Vec<u8> {
    let mut a = Asm::new();
    read_witness_and_key(&mut a);
    a.li(A0, 1).host(id(host::EXIT));
    a.label("reject").li(A0, 0).host(id(host::EXIT));
    a.build()
}

/// Accepts after reading the first byte of the transaction id and running 10 more instructions
/// iff it is odd: a program whose gas depends on the id, and so on the declared gas the id
/// covers. The builder's dry run may then never settle (D8).
pub fn id_parity() -> Vec<u8> {
    let mut a = Asm::new();
    a.addi(SP, SP, -16);
    a.li(A0, id(object::TX_ID))
        .li(A1, 0)
        .li(A2, id(field::BYTES))
        .li(A3, 0)
        .mv(A4, SP)
        .li(A5, 1)
        .host(id(host::READ));
    // lbu t0, 0(sp); andi t0, t0, 1
    a.load(0b100, T0, SP, 0)
        .op_imm(hux_vm::isa::Alu::And, T0, T0, 1)
        .beq(T0, ZERO, "done");
    for _ in 0..10 {
        a.addi(T1, T1, 1);
    }
    a.label("done").li(A0, 1).host(id(host::EXIT));
    a.build()
}

/// The arguments [`sig_lock`] and [`attest`] take: witness `w`, 8 bytes little-endian.
pub fn witness_arg(w: u64) -> Vec<u8> {
    w.to_le_bytes().to_vec()
}

/// A resource under `program` holding `owner`'s key in its data, as [`sig_lock`] reads it (and
/// as [`hux_state::logic::owner_key`] parses it, so the tests can tell who owns what).
pub fn locked(
    program: &[u8],
    owner: &Keypair,
    label: Hash32,
    quantity: u128,
    nonce: u64,
) -> Resource {
    Resource {
        logic_ref: program_id(suite(), program),
        ..owned(owner, label, quantity, nonce)
    }
}

/// An input unlocked by signature, by witness `witness`.
pub fn by_signature(resource: &Resource, witness: u16) -> Spend<'static> {
    Spend {
        resource: resource.clone(),
        unlock: Unlock::Signature { witness },
    }
}

/// An input unlocked by `program`, with `args`.
pub fn by_program<'a>(resource: &Resource, program: &'a [u8], args: Vec<u8>) -> Spend<'a> {
    Spend {
        resource: resource.clone(),
        unlock: Unlock::Program { program, args },
    }
}

/// A complete transaction from the builder, its gas found by a dry run.
pub fn build(spends: &[Spend<'_>], outputs: Vec<Resource>, signers: &[&Keypair]) -> Transaction {
    builder::build(&params(), suite(), spends, outputs, signers).unwrap()
}

/// A transaction exactly as given, **with no dry run**: `proofs` for `inputs`, `gas` declared,
/// the weight's other dimensions sealed, signed by `signers`. The way to declare the wrong gas,
/// or to submit a program that will not accept.
pub fn assemble(
    inputs: &[Resource],
    proofs: Vec<LogicProof>,
    outputs: Vec<Resource>,
    signers: &[&Keypair],
    gas: u64,
) -> Transaction {
    let mut body = builder::body(suite(), NET, inputs, &outputs).unwrap();
    body.proofs = proofs;
    body.weight.wasm_gas = gas;
    builder::seal_weight(&mut body, &outputs, signers.len()).unwrap();
    builder::sign(body, outputs, signers, NET).unwrap()
}

/// A program proof with `args`.
pub fn program_proof(args: Vec<u8>) -> LogicProof {
    LogicProof::Program { bytes: args }
}

/// The programs the program world deploys.
pub struct Programs {
    pub accept: Vec<u8>,
    pub reject: Vec<u8>,
    pub trap: Vec<u8>,
    pub spin: Vec<u8>,
    pub recurse: Vec<u8>,
    pub sig_lock: Vec<u8>,
    pub attest: Vec<u8>,
}

impl Programs {
    pub fn new() -> Self {
        Programs {
            accept: exiting(1),
            reject: exiting(7),
            trap: trapping(),
            spin: spinning(),
            recurse: recursing(),
            sig_lock: sig_lock(),
            attest: attest(),
        }
    }

    /// Every one, in a fixed order.
    pub fn all(&self) -> [&Vec<u8>; 7] {
        [
            &self.accept,
            &self.reject,
            &self.trap,
            &self.spin,
            &self.recurse,
            &self.sig_lock,
            &self.attest,
        ]
    }
}

/// The [`World`] two blocks on: the first deploys every one of [`Programs`] (moving Alice's `g`
/// to `g1`), the second locks Alice's `a2` (100 HUX) under them. `a` and `b` are untouched.
pub struct ProgramWorld {
    pub w: World,
    pub p: Programs,
    /// Alice's 7 GOLD, moved by the deploy.
    pub g1: Resource,
    /// 30 HUX under `sig_lock`, Alice's key.
    pub signed: Resource,
    /// 20 HUX under `accept`: anyone may spend it.
    pub open: Resource,
    /// 10 HUX under `reject`.
    pub rejecting: Resource,
    /// 10 HUX under `trap`.
    pub trapping: Resource,
    /// 10 HUX under `spin`.
    pub spinning: Resource,
    /// 10 HUX under `recurse`.
    pub recursing: Resource,
    /// 10 HUX under `attest`, Alice's key.
    pub attested: Resource,
}

impl ProgramWorld {
    pub fn new() -> Self {
        let mut w = World::new();
        let p = Programs::new();
        let g1 = owned(&w.alice, GOLD, 7, 60);
        let mut deploy = vec![g1.clone()];
        deploy.extend(p.all().map(|program| code(program.clone())));
        let tx = transfer(&[w.g.clone()], &[&w.alice], deploy);
        commit_block(&mut w.store, &[tx]).unwrap();

        let alice = &w.alice;
        let signed = locked(&p.sig_lock, alice, HUX, 30, 61);
        let open = locked(&p.accept, alice, HUX, 20, 62);
        let rejecting = locked(&p.reject, alice, HUX, 10, 63);
        let trapping = locked(&p.trap, alice, HUX, 10, 64);
        let spinning = locked(&p.spin, alice, HUX, 10, 65);
        let recursing = locked(&p.recurse, alice, HUX, 10, 66);
        let attested = locked(&p.attest, alice, HUX, 10, 67);
        let lock = transfer(
            &[w.a2.clone()],
            &[alice],
            vec![
                signed.clone(),
                open.clone(),
                rejecting.clone(),
                trapping.clone(),
                spinning.clone(),
                recursing.clone(),
                attested.clone(),
            ],
        );
        commit_block(&mut w.store, &[lock]).unwrap();
        ProgramWorld {
            w,
            p,
            g1,
            signed,
            open,
            rejecting,
            trapping,
            spinning,
            recursing,
            attested,
        }
    }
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
        chain_spec: None,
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
///
/// Outside an integration test (the fuzz crate compiles this module too, G4 · S10) cargo sets no
/// scratch space, and the system's temporary directory stands in.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let scratch =
            option_env!("CARGO_TARGET_TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
        let path = scratch.join(format!(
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
