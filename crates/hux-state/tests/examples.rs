//! **The example programs work as intended**, through the ledger, and **G4-T1** at the ledger
//! (G4 · S9; plan S9, D14; ADR-0025 D5).
//!
//! The five examples of `hux-vm/tests/common/examples.rs` are deployed at genesis, resources
//! are locked under them in block 1 ([`Examples::new`]), and every case is one transaction
//! against that tip, accepted or refused by the ledger itself:
//!
//! | example | accepted | refused, each by its own exit code |
//! |---|---|---|
//! | hash lock | the preimage | any other |
//! | two of three | each of the three pairs, in either order | one key twice, a slot out of range, a stranger's key, a key in the wrong slot, a forged witness, malformed arguments |
//! | covenant | carried on whole; grown | leaked, escaped to another program, other data, another label, no output at its index |
//! | always reject | creating more under it (a burn) | ever spending it |
//! | capped delegate | the owner sweeping everything; the delegate moving exactly the cap, within the cap across two inputs, or adding to the account | one over the cap; the cap split across inputs; change sent to another account; another label; the delegate as owner; a stranger; a forged witness; an unknown mode; the owner's own spend in the same transaction counting against the delegate |
//!
//! **G4-T1** (D14 (1) and (3)): every case's verdict, declared gas and resulting `state_root`
//! are pinned line by line in `tests/vectors/examples_golden_v1.txt`, and a chain with
//! deployments and program spends replays on a fresh node to the same root at every height,
//! its final root and tip pinned. Roots and tips are deterministic although ML-DSA signatures
//! are randomized: a `TxId`, and so `tx_root`, excludes witnesses.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::examples::{self, DELEGATE, OWNER, exit};
use common::*;
use hux_crypto::signature::Keypair;
use hux_state::{
    builder::{self, BuildError, Spend, Unlock},
    ledger::{BlockError, InvalidBlock, Ledger},
    logic::program_id,
    stf::InvalidTx,
    store::{StateStore, memory::MemoryStore},
};
use hux_types::{
    codec::to_canonical,
    consensus::{Block, Hash32, LogicProof, Resource, Transaction},
    wire::WirePublicKey,
};
use hux_vm::{GasSchedule, Interpreter, Outcome, host::TxView};

/// The gas a refused spend declares: its programs reject before any budget runs out, and the
/// builder's dry run cannot find a gas for a spend that never accepts.
const PLENTY: u64 = 200_000;

/// The hash lock's preimage.
const PREIMAGE: &[u8] = b"the hash lock's preimage";

/// What the covenant's resource carries.
const VAULT: &[u8] = b"alice's vault";

/// The capped delegate's cap: 25 HUX a transaction.
const CAP: u128 = 25;

/// A label whose quantities pass 64 bits, so the examples' `u128` arithmetic is exercised: a
/// high word compared, a carry out of a sum, a borrow out of a difference.
const BIG: [u8; 32] = [0xC3; 32];

/// 2⁶⁴.
const TWO_64: u128 = 1 << 64;

/// The big account's cap: past 64 bits.
const BIG_CAP: u128 = TWO_64 + 20;

/// The examples, assembled once.
struct Programs {
    hash_lock: Vec<u8>,
    two_of_three: Vec<u8>,
    covenant: Vec<u8>,
    always_reject: Vec<u8>,
    capped_delegate: Vec<u8>,
}

impl Programs {
    fn new() -> Self {
        Programs {
            hash_lock: examples::hash_lock(),
            two_of_three: examples::two_of_three(),
            covenant: examples::covenant(),
            always_reject: examples::always_reject(),
            capped_delegate: examples::capped_delegate(),
        }
    }

    fn all(&self) -> [&Vec<u8>; 5] {
        [
            &self.hash_lock,
            &self.two_of_three,
            &self.covenant,
            &self.always_reject,
            &self.capped_delegate,
        ]
    }
}

/// `Codec(WirePublicKey)` of `key`: how the examples take keys.
fn encoded(key: &Keypair) -> Vec<u8> {
    to_canonical(&WirePublicKey(key.public_key().clone()))
}

/// A resource under `program`.
fn under(program: &[u8], label: [u8; 32], quantity: u128, data: Vec<u8>, nonce: u64) -> Resource {
    Resource {
        logic_ref: program_id(suite(), program),
        label,
        quantity,
        data,
        nonce,
        ..owned(&key(1), label, quantity, nonce)
    }
}

/// The world every case runs against: the examples deployed at genesis, and block 1 locking
/// Alice's funds under them.
struct Examples {
    ledger: Ledger<MemoryStore>,
    /// The genesis allocations, for a replica.
    allocations: Vec<Resource>,
    p: Programs,
    /// Alice owns most things; Bob and Carol share the two-of-three with her; Dave is her
    /// capped delegate; Eve is a stranger.
    alice: Keypair,
    bob: Keypair,
    carol: Keypair,
    dave: Keypair,
    eve: Keypair,
    /// Their encoded keys.
    ka: Vec<u8>,
    kb: Vec<u8>,
    kc: Vec<u8>,
    kd: Vec<u8>,
    ke: Vec<u8>,
    /// 40 HUX under the hash lock of [`PREIMAGE`].
    hl: Resource,
    /// 50 HUX under two of Alice, Bob and Carol.
    mof: Resource,
    /// 30 HUX under the covenant, carrying [`VAULT`].
    cov: Resource,
    /// 10 HUX burnt under always-reject.
    burn: Resource,
    /// Alice's account under the capped delegate (Dave, [`CAP`] HUX): two HUX resources of
    /// 100, and 5 GOLD.
    acct1: Resource,
    acct2: Resource,
    acct_gold: Resource,
    /// The account's data.
    account: Vec<u8>,
    /// Bob's account under the same delegate: 100 HUX.
    other_acct: Resource,
    /// Alice's 20 HUX under signature logic.
    alice_hux: Resource,
    /// Alice's 5 GOLD under signature logic.
    alice_gold: Resource,
    /// 2⁶⁵ + 7 BIG under the covenant, carrying [`VAULT`].
    cov_big: Resource,
    /// Alice's BIG account under the capped delegate (Dave, [`BIG_CAP`]): 2⁶⁴ + 10 and 2⁶⁴ − 1,
    /// whose sum carries into the high word.
    big1: Resource,
    big2: Resource,
    /// The big account's data.
    big_account: Vec<u8>,
}

impl Examples {
    fn new() -> Self {
        let (alice, bob, carol, dave, eve) = (key(1), key(2), key(3), key(4), key(5));
        let (ka, kb, kc, kd, ke) = (
            encoded(&alice),
            encoded(&bob),
            encoded(&carol),
            encoded(&dave),
            encoded(&eve),
        );
        let p = Programs::new();
        let funds = owned(&alice, HUX, 500, 1);
        let alice_hux = owned(&alice, HUX, 20, 2);
        let gold = owned(&alice, GOLD, 10, 3);
        let big = owned(&alice, BIG, 1 << 67, 5);
        let mut allocations = vec![
            funds.clone(),
            alice_hux.clone(),
            gold.clone(),
            owned(&bob, HUX, 50, 4),
            big.clone(),
        ];
        allocations.extend(p.all().map(|program| code(program.clone())));
        let mut ledger = Ledger::open(MemoryStore::new(), params());
        ledger.init_genesis(&config(allocations.clone())).unwrap();

        let account = examples::delegate_data(HUX, CAP, &ka, &kd);
        let hl = under(
            &p.hash_lock,
            HUX,
            40,
            examples::hash_lock_data(PREIMAGE),
            10,
        );
        let mof = under(
            &p.two_of_three,
            HUX,
            50,
            examples::two_of_three_data([&ka, &kb, &kc]),
            11,
        );
        let cov = under(&p.covenant, HUX, 30, VAULT.to_vec(), 12);
        let burn = under(&p.always_reject, HUX, 10, vec![], 13);
        let acct1 = under(&p.capped_delegate, HUX, 100, account.clone(), 14);
        let acct2 = under(&p.capped_delegate, HUX, 100, account.clone(), 15);
        let other_acct = under(
            &p.capped_delegate,
            HUX,
            100,
            examples::delegate_data(HUX, CAP, &kb, &kd),
            16,
        );
        let acct_gold = under(&p.capped_delegate, GOLD, 5, account.clone(), 17);
        let alice_gold = owned(&alice, GOLD, 5, 19);
        let big_account = examples::delegate_data(BIG, BIG_CAP, &ka, &kd);
        let cov_big = under(&p.covenant, BIG, 2 * TWO_64 + 7, VAULT.to_vec(), 20);
        let big1 = under(
            &p.capped_delegate,
            BIG,
            TWO_64 + 10,
            big_account.clone(),
            21,
        );
        let big2 = under(&p.capped_delegate, BIG, TWO_64 - 1, big_account.clone(), 22);
        // What is left of Alice's 2⁶⁷: 2⁶⁷ − (2⁶⁵ + 7) − (2⁶⁴ + 10) − (2⁶⁴ − 1).
        let big_change = owned(&alice, BIG, (1 << 67) - 4 * TWO_64 - 16, 23);
        let lock = transfer(
            &[funds, gold, big],
            &[&alice, &alice, &alice],
            vec![
                hl.clone(),
                mof.clone(),
                cov.clone(),
                burn.clone(),
                acct1.clone(),
                acct2.clone(),
                other_acct.clone(),
                acct_gold.clone(),
                owned(&alice, HUX, 70, 18),
                alice_gold.clone(),
                cov_big.clone(),
                big1.clone(),
                big2.clone(),
                big_change,
            ],
        );
        extend(&mut ledger, vec![lock]);
        Examples {
            ledger,
            allocations,
            p,
            alice,
            bob,
            carol,
            dave,
            eve,
            ka,
            kb,
            kc,
            kd,
            ke,
            hl,
            mof,
            cov,
            burn,
            acct1,
            acct2,
            acct_gold,
            account,
            other_acct,
            alice_hux,
            alice_gold,
            cov_big,
            big1,
            big2,
            big_account,
        }
    }

    /// A HUX resource in Alice's account under the capped delegate.
    fn in_account(&self, quantity: u128, nonce: u64) -> Resource {
        under(
            &self.p.capped_delegate,
            HUX,
            quantity,
            self.account.clone(),
            nonce,
        )
    }

    /// A resource under the covenant.
    fn vault(&self, label: [u8; 32], quantity: u128, data: &[u8], nonce: u64) -> Resource {
        under(&self.p.covenant, label, quantity, data.to_vec(), nonce)
    }

    /// The ledger's verdict on `tx` alone at the tip.
    fn verdict(&self, tx: &Transaction) -> Result<Block, BlockError> {
        let tip = self.ledger.tip().unwrap().unwrap();
        self.ledger.propose(vec![tx.clone()], proposal(&tip))
    }
}

/// A transaction spending `spends` into `outputs`, signed by `signers` (witness `i` is
/// `signers[i]`). Its gas is found by the builder's dry run when its programs accept, and is
/// [`PLENTY`] when they do not, so that the ledger itself refuses it.
fn transaction(spends: &[Spend<'_>], outputs: Vec<Resource>, signers: &[&Keypair]) -> Transaction {
    match builder::build(&params(), suite(), spends, outputs.clone(), signers) {
        Ok(tx) => tx,
        Err(BuildError::DryRun(_)) => {
            let inputs: Vec<Resource> = spends.iter().map(|s| s.resource.clone()).collect();
            let proofs = spends
                .iter()
                .map(|s| match &s.unlock {
                    Unlock::Signature { witness } => LogicProof::Signature { witness: *witness },
                    Unlock::Program { args, .. } => program_proof(args.clone()),
                })
                .collect();
            assemble(&inputs, proofs, outputs, signers, PLENTY)
        }
        Err(other) => panic!("cannot build: {other}"),
    }
}

/// What a case should come to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// The ledger accepts it.
    Valid,
    /// The program of input `input` rejects it with `code`.
    Rejected { input: usize, code: u64 },
}

/// One case: a transaction against the world's tip, and its intended verdict.
struct Case {
    name: &'static str,
    tx: Transaction,
    expect: Expect,
}

/// Every case, in a fixed order. Output nonces are fresh: 1000 upwards.
fn cases(w: &Examples) -> Vec<Case> {
    let p = &w.p;
    let mut nonce = 1000;
    let mut n = || {
        nonce += 1;
        nonce
    };
    let mut cases = Vec::new();
    let mut case = |name, tx, expect| cases.push(Case { name, tx, expect });
    use Expect::{Rejected, Valid};
    let rejected = |code| Rejected { input: 0, code };

    // ── the hash lock ──
    let opens = |args: &[u8], n: u64| {
        let spends = [by_program(&w.hl, &p.hash_lock, args.to_vec())];
        transaction(&spends, vec![owned(&w.bob, HUX, 40, n)], &[])
    };
    case(
        "hash lock: its preimage opens it",
        opens(PREIMAGE, n()),
        Valid,
    );
    case(
        "hash lock: another does not",
        opens(b"a guess", n()),
        rejected(0),
    );

    // ── two of three ── (slots: 0 Alice, 1 Bob, 2 Carol)
    let pair = |args: Vec<u8>, signers: &[&Keypair], n: u64| {
        let spends = [by_program(&w.mof, &p.two_of_three, args)];
        transaction(&spends, vec![owned(&w.carol, HUX, 50, n)], signers)
    };
    let args = examples::two_of_three_args;
    let (alice, bob, carol, eve) = (&w.alice, &w.bob, &w.carol, &w.eve);
    case(
        "two of three: Alice and Bob",
        pair(args(0, 0, &w.ka, 1, 1, &w.kb), &[alice, bob], n()),
        Valid,
    );
    case(
        "two of three: Bob and Carol",
        pair(args(0, 1, &w.kb, 1, 2, &w.kc), &[bob, carol], n()),
        Valid,
    );
    case(
        "two of three: Carol and Alice, in that order",
        pair(args(0, 2, &w.kc, 1, 0, &w.ka), &[carol, alice], n()),
        Valid,
    );
    case(
        "two of three: one key twice",
        pair(args(0, 0, &w.ka, 0, 0, &w.ka), &[alice], n()),
        rejected(exit::BAD_KEY_INDEX),
    );
    case(
        "two of three: a slot out of range",
        pair(args(0, 0, &w.ka, 1, 3, &w.kb), &[alice, bob], n()),
        rejected(exit::BAD_KEY_INDEX),
    );
    case(
        "two of three: a stranger's key",
        pair(args(0, 0, &w.ke, 1, 1, &w.kb), &[eve, bob], n()),
        rejected(exit::WRONG_KEY),
    );
    case(
        "two of three: a key in the wrong slot",
        pair(args(0, 1, &w.ka, 1, 0, &w.kb), &[alice, bob], n()),
        rejected(exit::WRONG_KEY),
    );
    case(
        "two of three: a forged witness",
        pair(args(0, 0, &w.ka, 1, 1, &w.kb), &[alice, eve], n()),
        rejected(exit::BAD_SIGNATURE),
    );
    let mut odd = args(0, 0, &w.ka, 1, 1, &w.kb);
    odd.push(0);
    case(
        "two of three: malformed arguments",
        pair(odd, &[alice, bob], n()),
        rejected(exit::MALFORMED),
    );

    // ── the covenant ──
    let moved = |extra: &[Spend<'_>], outputs: Vec<Resource>, signers: &[&Keypair]| {
        let mut spends = vec![by_program(&w.cov, &p.covenant, vec![])];
        spends.extend(extra.iter().cloned());
        transaction(&spends, outputs, signers)
    };
    case(
        "covenant: carried on whole",
        moved(&[], vec![w.vault(HUX, 30, VAULT, n())], &[]),
        Valid,
    );
    case(
        "covenant: grown by another input",
        moved(
            &[by_signature(&w.alice_hux, 0)],
            vec![w.vault(HUX, 50, VAULT, n())],
            &[alice],
        ),
        Valid,
    );
    case(
        "covenant: leaked",
        moved(
            &[],
            vec![w.vault(HUX, 20, VAULT, n()), owned(bob, HUX, 10, n())],
            &[],
        ),
        rejected(exit::LESS_QUANTITY),
    );
    case(
        "covenant: escaped to signature logic",
        moved(&[], vec![owned(bob, HUX, 30, n())], &[]),
        rejected(exit::OTHER_PROGRAM),
    );
    case(
        "covenant: other data",
        moved(&[], vec![w.vault(HUX, 30, b"bob's vault", n())], &[]),
        rejected(exit::OTHER_DATA),
    );
    case(
        "covenant: another label",
        moved(
            &[by_signature(&w.alice_gold, 0)],
            vec![w.vault(GOLD, 5, VAULT, n()), owned(alice, HUX, 30, n())],
            &[alice],
        ),
        rejected(exit::OTHER_LABEL),
    );
    let moved_big = |outputs: Vec<Resource>| {
        transaction(&[by_program(&w.cov_big, &p.covenant, vec![])], outputs, &[])
    };
    case(
        "covenant: a quantity past 64 bits carried on whole",
        moved_big(vec![w.vault(BIG, 2 * TWO_64 + 7, VAULT, n())]),
        Valid,
    );
    case(
        "covenant: past 64 bits, one less in the low word",
        moved_big(vec![
            w.vault(BIG, 2 * TWO_64 + 6, VAULT, n()),
            owned(alice, BIG, 1, n()),
        ]),
        rejected(exit::LESS_QUANTITY),
    );
    case(
        "covenant: past 64 bits, less in the high word",
        moved_big(vec![
            w.vault(BIG, TWO_64 + 7, VAULT, n()),
            owned(alice, BIG, TWO_64, n()),
        ]),
        rejected(exit::LESS_QUANTITY),
    );
    case(
        "covenant: no output at its index",
        transaction(
            &[
                by_signature(&w.alice_hux, 0),
                by_program(&w.cov, &p.covenant, vec![]),
            ],
            vec![owned(bob, HUX, 50, n())],
            &[alice],
        ),
        Rejected {
            input: 1,
            code: exit::NO_OUTPUT,
        },
    );

    // ── always reject ──
    case(
        "always reject: never spent",
        transaction(
            &[by_program(&w.burn, &p.always_reject, vec![])],
            vec![owned(alice, HUX, 10, n())],
            &[],
        ),
        rejected(0),
    );
    case(
        "always reject: more may be burnt",
        transaction(
            &[by_signature(&w.alice_hux, 0)],
            vec![under(&p.always_reject, HUX, 20, vec![], n())],
            &[alice],
        ),
        Valid,
    );

    // ── the capped delegate ── (Alice owns the account, Dave is its delegate, CAP = 25)
    let dave = &w.dave;
    let as_owner = || examples::delegate_args(OWNER, 0, &w.ka);
    let as_delegate = || examples::delegate_args(DELEGATE, 0, &w.kd);
    let spend = |resource: &Resource, args: Vec<u8>| by_program(resource, &p.capped_delegate, args);
    case(
        "capped delegate: the owner sweeps everything",
        transaction(
            &[
                spend(&w.acct1, as_owner()),
                spend(&w.acct2, as_owner()),
                spend(&w.acct_gold, as_owner()),
            ],
            vec![owned(alice, HUX, 200, n()), owned(alice, GOLD, 5, n())],
            &[alice],
        ),
        Valid,
    );
    case(
        "capped delegate: the delegate moves exactly the cap",
        transaction(
            &[spend(&w.acct1, as_delegate())],
            vec![w.in_account(75, n()), owned(eve, HUX, 25, n())],
            &[dave],
        ),
        Valid,
    );
    case(
        "capped delegate: the delegate moves one over",
        transaction(
            &[spend(&w.acct1, as_delegate())],
            vec![w.in_account(74, n()), owned(eve, HUX, 26, n())],
            &[dave],
        ),
        rejected(exit::OVER_CAP),
    );
    case(
        "capped delegate: within the cap across two inputs",
        transaction(
            &[
                spend(&w.acct1, as_delegate()),
                spend(&w.acct2, as_delegate()),
            ],
            vec![w.in_account(180, n()), owned(eve, HUX, 20, n())],
            &[dave],
        ),
        Valid,
    );
    case(
        "capped delegate: the cap split across inputs is still one cap",
        transaction(
            &[
                spend(&w.acct1, as_delegate()),
                spend(&w.acct2, as_delegate()),
            ],
            vec![w.in_account(160, n()), owned(eve, HUX, 40, n())],
            &[dave],
        ),
        rejected(exit::OVER_CAP),
    );
    case(
        "capped delegate: change sent to another account counts as leaving",
        transaction(
            &[spend(&w.acct1, as_delegate())],
            vec![
                under(&p.capped_delegate, HUX, 90, w.other_acct.data.clone(), n()),
                owned(eve, HUX, 10, n()),
            ],
            &[dave],
        ),
        rejected(exit::OVER_CAP),
    );
    case(
        "capped delegate: the delegate adds to the account",
        transaction(
            &[
                spend(&w.acct1, as_delegate()),
                by_signature(&w.alice_hux, 1),
            ],
            vec![w.in_account(120, n())],
            &[dave, alice],
        ),
        Valid,
    );
    case(
        "capped delegate: another label the owner moves does not count against the delegate",
        transaction(
            &[
                spend(&w.acct1, examples::delegate_args(DELEGATE, 0, &w.kd)),
                spend(&w.acct_gold, examples::delegate_args(OWNER, 1, &w.ka)),
            ],
            vec![
                w.in_account(75, n()),
                owned(eve, HUX, 25, n()),
                owned(alice, GOLD, 5, n()),
            ],
            &[dave, alice],
        ),
        Valid,
    );
    let big = |back: u128, out: u128, n1: u64, n2: u64| {
        transaction(
            &[spend(&w.big1, as_delegate()), spend(&w.big2, as_delegate())],
            vec![
                under(&p.capped_delegate, BIG, back, w.big_account.clone(), n1),
                owned(eve, BIG, out, n2),
            ],
            &[dave],
        )
    };
    // In: (2⁶⁴ + 10) + (2⁶⁴ − 1) = 2⁶⁵ + 9, a carry. Back 2⁶⁴ − 11: a borrow out of the low
    // word; the difference is exactly the cap, 2⁶⁴ + 20.
    case(
        "capped delegate: a cap past 64 bits, moved exactly",
        big(TWO_64 - 11, BIG_CAP, n(), n()),
        Valid,
    );
    case(
        "capped delegate: a cap past 64 bits, moved one over",
        big(TWO_64 - 12, BIG_CAP + 1, n(), n()),
        rejected(exit::OVER_CAP),
    );
    case(
        "capped delegate: the delegate cannot move another label",
        transaction(
            &[spend(&w.acct_gold, as_delegate())],
            vec![owned(eve, GOLD, 5, n())],
            &[dave],
        ),
        rejected(exit::OTHER_LABEL),
    );
    case(
        "capped delegate: the delegate is not the owner",
        transaction(
            &[spend(&w.acct1, examples::delegate_args(OWNER, 0, &w.kd))],
            vec![owned(eve, HUX, 100, n())],
            &[dave],
        ),
        rejected(exit::WRONG_KEY),
    );
    case(
        "capped delegate: a stranger is not the delegate",
        transaction(
            &[spend(&w.acct1, examples::delegate_args(DELEGATE, 0, &w.ke))],
            vec![w.in_account(90, n()), owned(eve, HUX, 10, n())],
            &[eve],
        ),
        rejected(exit::WRONG_KEY),
    );
    case(
        "capped delegate: a forged witness",
        transaction(
            &[spend(&w.acct1, as_delegate())],
            vec![w.in_account(90, n()), owned(eve, HUX, 10, n())],
            &[eve],
        ),
        rejected(exit::BAD_SIGNATURE),
    );
    case(
        "capped delegate: an unknown mode",
        transaction(
            &[spend(&w.acct1, examples::delegate_args(2, 0, &w.kd))],
            vec![w.in_account(90, n()), owned(eve, HUX, 10, n())],
            &[dave],
        ),
        rejected(exit::UNKNOWN_MODE),
    );
    case(
        "capped delegate: the owner's spend counts against the delegate's",
        transaction(
            &[
                spend(&w.acct1, examples::delegate_args(OWNER, 0, &w.ka)),
                spend(&w.acct2, examples::delegate_args(DELEGATE, 1, &w.kd)),
            ],
            vec![owned(eve, HUX, 200, n())],
            &[alice, dave],
        ),
        Rejected {
            input: 1,
            code: exit::OVER_CAP,
        },
    );
    cases
}

/// Checks every case whose name starts with `prefix` against its intended verdict, and that
/// there is at least one of each.
fn assert_cases(prefix: &str) {
    let w = Examples::new();
    let mut valid = 0;
    let mut refused = 0;
    for case in cases(&w).into_iter().filter(|c| c.name.starts_with(prefix)) {
        let verdict = w.verdict(&case.tx);
        match case.expect {
            Expect::Valid => {
                assert!(verdict.is_ok(), "{}: {verdict:?}", case.name);
                valid += 1;
            }
            Expect::Rejected { input, code } => {
                assert_eq!(
                    verdict.unwrap_err(),
                    BlockError::Invalid(InvalidBlock::Transaction {
                        index: 0,
                        error: InvalidTx::ProgramRejected { input, code },
                    }),
                    "{}",
                    case.name
                );
                refused += 1;
            }
        }
    }
    assert!(
        valid > 0 && refused > 0,
        "{prefix}: {valid} valid, {refused} refused"
    );
}

#[test]
fn the_hash_lock_opens_to_its_preimage_only() {
    assert_cases("hash lock");
}

#[test]
fn two_of_three_needs_two_distinct_keys_of_its_three() {
    assert_cases("two of three");
}

#[test]
fn the_covenant_keeps_value_under_it() {
    assert_cases("covenant");
}

#[test]
fn always_reject_is_a_burn() {
    assert_cases("always reject");
}

#[test]
fn the_capped_delegate_moves_at_most_its_cap_and_the_owner_anything() {
    assert_cases("capped delegate");
}

/// Where the example cases are pinned.
const GOLDEN: &str = "tests/vectors/examples_golden_v1.txt";

/// Each program input of `tx` run alone on the VM, against the transaction's view of that input
/// at the per-transaction limit: its outcome, exact gas and verified witnesses. What the ledger
/// reports of a refusal is only its code; this is the whole run, so the golden file pins the gas
/// of refused spends too. Also returns the runs' total gas.
fn runs(w: &Examples, tx: &Transaction) -> (String, u64) {
    let live = w.ledger.store().live_resources();
    let inputs: Vec<Resource> = tx.body.consumed.iter().map(|c| live[c].clone()).collect();
    let programs: BTreeMap<Hash32, &Vec<u8>> =
        w.p.all()
            .into_iter()
            .map(|program| (program_id(suite(), program), program))
            .collect();
    let mut shown = Vec::new();
    let mut total = 0;
    for (index, proof) in tx.body.proofs.iter().enumerate() {
        if !matches!(proof, LogicProof::Program { .. }) {
            continue;
        }
        let view = TxView::new(tx, &inputs, index, NET).expect("a view");
        let execution = Interpreter::new(GasSchedule::V1)
            .load(programs[&inputs[index].logic_ref])
            .expect("a valid example")
            .run(&view, 1_000_000);
        total += match execution.outcome {
            Outcome::Accepted { gas } | Outcome::Rejected { gas, .. } => gas,
            _ => 0,
        };
        shown.push(format!(
            "input {index} {:?} verified {:?}",
            execution.outcome, execution.verified_witnesses
        ));
    }
    (shown.join("; "), total)
}

/// **G4-T1, the golden corpus at the ledger**: every case's verdict, declared gas, the
/// `state_root` it leads to, and each of its program runs, pinned. Also checks that the cases
/// reach every exit code the examples define.
#[test]
fn g4_t1_the_example_cases_are_pinned() {
    let w = Examples::new();
    let cases = cases(&w);
    let mut lines = Vec::new();
    let mut codes = BTreeSet::new();
    for case in &cases {
        let gas = case.tx.body.weight.wasm_gas;
        let (runs, total) = runs(&w, &case.tx);
        let line = match w.verdict(&case.tx) {
            Ok(block) => {
                // A valid transaction declares exactly what its programs consume (check 12).
                assert_eq!(total, gas, "{}", case.name);
                format!(
                    "{}: valid, gas {gas}, root {}; runs: {runs}",
                    case.name,
                    hex::encode(block.header.state_root)
                )
            }
            Err(error) => {
                if let BlockError::Invalid(InvalidBlock::Transaction {
                    error: InvalidTx::ProgramRejected { code, .. },
                    ..
                }) = &error
                {
                    codes.insert(*code);
                }
                format!("{}: {error:?}, gas {gas}; runs: {runs}", case.name)
            }
        };
        lines.push(line);
    }
    let path = format!("{}/{GOLDEN}", env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("HUX_BLESS").is_some() {
        let mut text = String::from(
            "# G4-T1's example cases (crates/hux-state/tests/examples.rs): each case's verdict,\n\
             # declared gas, the state_root a block of it leads to, and each program input's run\n\
             # alone on the VM. A changed line is a change to execution, gas or the state\n\
             # transition: a fork. Rewritten only with HUX_BLESS=1.\n",
        );
        for line in &lines {
            text.push_str(line);
            text.push('\n');
        }
        std::fs::write(&path, text).expect("the golden file is writable");
    }
    let pinned: Vec<String> = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(str::to_owned)
        .collect();
    for (now, then) in lines.iter().zip(&pinned) {
        assert_eq!(now, then);
    }
    assert_eq!(lines.len(), pinned.len(), "the cases changed in number");

    let every = BTreeSet::from([
        0,
        exit::MALFORMED,
        exit::BAD_KEY_INDEX,
        exit::WRONG_KEY,
        exit::BAD_SIGNATURE,
        exit::NO_OUTPUT,
        exit::OTHER_PROGRAM,
        exit::OTHER_LABEL,
        exit::OTHER_DATA,
        exit::LESS_QUANTITY,
        exit::OVER_CAP,
        exit::UNKNOWN_MODE,
    ]);
    assert_eq!(codes, every, "some exit code is never reached");
}

/// The case named `name`'s transaction.
fn pick(cases: &[Case], name: &str) -> Transaction {
    cases
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no case {name}"))
        .tx
        .clone()
}

/// **G4-T1, the replay** (D14 (3)): a chain with deployments and program spends. Genesis
/// deploys the examples; block 1 locks funds under them; block 2 opens the hash lock, spends
/// the two-of-three, carries the covenant on and burns more; block 3 has the delegate move its
/// cap, in HUX and in quantities past 64 bits; block 4 has the owner sweep the account, the
/// delegate's change included, and carries the covenant on again. A second node replays it from the same genesis and reaches the same
/// root at every height; the final root and tip are pinned.
#[test]
fn g4_t1_a_chain_with_programs_replays_to_a_pinned_root() {
    let mut w = Examples::new();
    let cases = cases(&w);
    let covenant_moved = pick(&cases, "covenant: carried on whole");
    let delegate_moved = pick(
        &cases,
        "capped delegate: the delegate moves exactly the cap",
    );
    let block2 = vec![
        pick(&cases, "hash lock: its preimage opens it"),
        pick(&cases, "two of three: Alice and Bob"),
        covenant_moved.clone(),
        pick(&cases, "always reject: more may be burnt"),
    ];
    extend(&mut w.ledger, block2);
    extend(
        &mut w.ledger,
        vec![
            delegate_moved.clone(),
            pick(&cases, "capped delegate: a cap past 64 bits, moved exactly"),
        ],
    );
    // Block 4 spends what blocks 2 and 3 created.
    let change = delegate_moved.outputs[0].clone();
    let vault = covenant_moved.outputs[0].clone();
    let owner = || examples::delegate_args(OWNER, 0, &w.ka);
    let sweep = transaction(
        &[
            by_program(&change, &w.p.capped_delegate, owner()),
            by_program(&w.acct2, &w.p.capped_delegate, owner()),
            by_program(&w.acct_gold, &w.p.capped_delegate, owner()),
        ],
        vec![
            owned(&w.alice, HUX, 175, 2001),
            owned(&w.alice, GOLD, 5, 2002),
        ],
        &[&w.alice],
    );
    let again = transaction(
        &[by_program(&vault, &w.p.covenant, vec![])],
        vec![w.vault(HUX, 30, VAULT, 2003)],
        &[],
    );
    extend(&mut w.ledger, vec![sweep, again]);
    let source = &w.ledger;
    let tip = source.tip().unwrap().unwrap();
    assert_eq!(tip.height, 4);

    let mut replica = Ledger::open(MemoryStore::new(), params());
    replica
        .init_genesis(&config(w.allocations.clone()))
        .unwrap();
    assert_eq!(
        replica.tip().unwrap().unwrap(),
        source.store().block(0).unwrap().unwrap().header
    );
    for height in 1..=tip.height {
        let block = source.store().block(height).unwrap().unwrap();
        replica.apply_block(&block).unwrap();
        assert_eq!(
            replica.tip().unwrap().unwrap(),
            block.header,
            "height {height}"
        );
        assert_roots_match_sets(replica.store());
    }
    assert_eq!(
        replica.store().live_resources(),
        source.store().live_resources()
    );
    assert_eq!(
        hex::encode(tip.state_root),
        "83cd24078dc59851c6bb7b5584a1af5c4aa770b1fc97d8b32249008d4f67b990",
        "the replayed root moved"
    );
    assert_eq!(
        hex::encode(tip.id().0),
        "54816895038a553e684aabe6c592f5c057c4c9cf295b2a719e44f09f07ddb00d",
        "the tip moved"
    );
}
