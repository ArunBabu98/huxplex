//! **G7 · S14** — a block and its copies ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md)
//! D31): which refusals condemn a block, and which only the copy in hand.
//!
//! A `BlockId` covers the header, the transactions' bodies and the state, not the parent's
//! certificate or any witness. Whoever hands over a block can damage those without changing its
//! id, so a validator must not take such a refusal for the block's.
//!
//! | Test | Property |
//! |---|---|
//! | `no_damage_to_a_valid_block_condemns_it` | for valid blocks of every kind of transaction, every damage to a certificate or a witness keeps the id and the `tx_root`, and is either accepted or refused as the copy's: [`InvalidBlock::holds_for_every_copy`] is `false` |
//! | `a_block_refused_for_itself_is_refused_in_every_copy` | for invalid blocks whose refusal is the block's, no damage makes a valid copy, and the copies whose witnesses are untouched are refused the same |
//! | `a_wrong_weight_is_the_copys_only_in_its_length` | a wrong declaration is the block's unless only the bytes, which count witnesses, differ; a block over its limits likewise |

mod common;

use std::collections::BTreeMap;

use common::{blocks::*, governance::*, stake::*, *};
use hux_crypto::signature::Signature;
use hux_state::{
    builder,
    ledger::{BlockError, InvalidBlock, Ledger},
    stf::{Dimension, InvalidTx},
    store::memory::MemoryStore,
};
use hux_types::{
    codec::Codec,
    consensus::{Block, BlockId, Transaction, TxWeight},
};

/// `block`'s copies with one thing damaged that its id does not cover, each with a name.
fn damaged(block: &Block) -> Vec<(String, Block)> {
    let mut copies = Vec::new();
    let (height, parent) = (block.header.height - 1, block.header.parent);
    for (name, qc) in [
        ("no certificate", None),
        (
            "another block's certificate",
            Some(qc_at(height, BlockId([9; 32]))),
        ),
        (
            "another height's certificate",
            Some(qc_at(height + 1, parent)),
        ),
    ] {
        copies.push((
            name.into(),
            Block {
                qc,
                ..block.clone()
            },
        ));
    }
    for (t, tx) in block.body.iter().enumerate() {
        let junk = Signature {
            scheme: key(1).public_key().scheme,
            bytes: vec![0xAB; 2_420],
        };
        let mut add = |name: String, damage: &dyn Fn(&mut Transaction)| {
            let mut copy = block.clone();
            damage(&mut copy.body[t]);
            copies.push((format!("transaction {t}, {name}"), copy));
        };
        add("a witness added".into(), &|tx| {
            tx.witnesses.push(junk.clone());
        });
        for w in 0..tx.witnesses.len() {
            add(format!("witness {w} altered"), &|tx| {
                tx.witnesses[w].bytes[17] ^= 1;
            });
            add(format!("witness {w} another's"), &|tx| {
                tx.witnesses[w] = junk.clone();
            });
            add(format!("witness {w} cut short"), &|tx| {
                tx.witnesses[w].bytes.pop();
            });
            add(format!("witness {w} removed"), &|tx| {
                tx.witnesses.remove(w);
            });
            add(format!("witness {w} repeated"), &|tx| {
                tx.witnesses.insert(w, tx.witnesses[w].clone());
            });
            add(format!("witness {w} moved last"), &|tx| {
                let moved = tx.witnesses.remove(w);
                tx.witnesses.push(moved);
            });
            // Two witnesses of one's length, so the weight is still the declared one.
            add(format!("witness {w} split in two"), &|tx| {
                let len = tx.encode().len();
                let rest = tx.witnesses[w].bytes.split_off(1_000);
                tx.witnesses.insert(
                    w + 1,
                    Signature {
                        scheme: junk.scheme,
                        bytes: rest,
                    },
                );
                let over = tx.encode().len() - len;
                let kept = tx.witnesses[w + 1].bytes.len() - over;
                tx.witnesses[w + 1].bytes.truncate(kept);
                assert_eq!(tx.encode().len(), len);
            });
        }
    }
    for (name, copy) in &copies {
        assert_eq!(copy.id(), block.id(), "{name}: the id covers it");
        assert_eq!(
            copy.compute_tx_root(),
            block.header.tx_root,
            "{name}: the tx_root covers it"
        );
    }
    copies
}

fn check(ledger: &Ledger<MemoryStore>, block: &Block) -> Result<(), InvalidBlock> {
    match ledger.check_block_on(block, 2).0 {
        Ok(_) => Ok(()),
        Err(BlockError::Invalid(why)) => Err(why),
        Err(BlockError::Store(error)) => panic!("a copy must never fail the store: {error}"),
    }
}

fn block_on(ledger: &Ledger<MemoryStore>, txs: Vec<Transaction>) -> Block {
    let tip = ledger.tip().unwrap().unwrap();
    ledger.propose(txs, proposal(&tip)).unwrap()
}

/// The name of a refusal's variant, the transaction's inside a block's.
fn name(why: &InvalidBlock) -> String {
    verdict_name(&Err(BlockError::Invalid(why.clone())))
        .trim_end_matches(')')
        .into()
}

#[test]
fn no_damage_to_a_valid_block_condemns_it() {
    // G4-T4's valid blocks: signatures, programs that verify witnesses, chained spends, deploys.
    let base = Base::new();
    let tip = base.ledger.tip().unwrap().unwrap();
    let proposal = proposal(&tip);
    let mut rng = Rng(0x0067_4734_0000_0001);
    let mut worlds: Vec<(Ledger<MemoryStore>, Block)> = Vec::new();
    let seeded: Vec<Block> = (0..24)
        .map(|n| generate(&base, &mut rng, n))
        .map(|case| block_of(&base.ledger, &case, &proposal))
        .filter(|block| check(&base.ledger, block).is_ok())
        .collect();
    assert!(seeded.len() >= 8, "{} valid blocks", seeded.len());
    // A program that accepts whatever its witness check says: a bad witness is then unused.
    let (alice, attest) = (key(1), attest());
    let coin = owned(&alice, HUX, 100, 1);
    let mut attested = Ledger::open(MemoryStore::new(), params());
    attested
        .init_genesis(&config(vec![code(attest.clone()), coin.clone()]))
        .unwrap();
    let under = locked(&attest, &alice, HUX, 100, 2);
    extend(
        &mut attested,
        vec![transfer(&[coin], &[&alice], vec![under.clone()])],
    );
    let spend = build(
        &[by_program(&under, &attest, witness_arg(0))],
        vec![owned(&alice, HUX, 100, 3)],
        &[&alice],
    );
    let block = block_on(&attested, vec![spend]);
    worlds.push((attested, block));
    // A parameter change under a quorum's signatures, and a slash, which carries no witness.
    let governed = governed_ledger(vec![]);
    let change = change(&parameters_at_genesis(), &priced(3), &[0, 1, 2]);
    let block = block_on(&governed, vec![change]);
    worlds.push((governed, block));
    let staked = staked_ledger(vec![]);
    let slash = builder::slash(NET, &bond_of(0), double_sign(0, 3)).unwrap();
    let block = block_on(&staked, vec![slash]);
    worlds.push((staked, block));

    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    let all = seeded
        .iter()
        .map(|block| (&base.ledger, block))
        .chain(worlds.iter().map(|(ledger, block)| (ledger, block)));
    for (ledger, block) in all {
        assert_eq!(check(ledger, block), Ok(()));
        for (damage, copy) in damaged(block) {
            match check(ledger, &copy) {
                Ok(()) => *tally.entry("valid".into()).or_default() += 1,
                Err(why) => {
                    assert!(
                        !why.holds_for_every_copy(),
                        "{damage}: {why} condemns a valid block"
                    );
                    *tally.entry(name(&why)).or_default() += 1;
                }
            }
        }
    }
    // Padded past the block's own limit, which is checked before any transaction's weight.
    let (ledger, block) = (&base.ledger, &seeded[0]);
    let mut padded = block.clone();
    padded.body[0].witnesses.push(Signature {
        scheme: key(1).public_key().scheme,
        bytes: vec![0; params().block_limits.bytes as usize],
    });
    assert_eq!(padded.id(), block.id());
    let why = check(ledger, &padded).unwrap_err();
    assert!(!why.holds_for_every_copy(), "{why} condemns a valid block");
    *tally.entry(name(&why)).or_default() += 1;

    eprintln!("copies of valid blocks: {tally:?}");
    for want in [
        "MissingQc",
        "QcNotForParent",
        "OverLimit",
        "WeightMismatch",
        "BadWitness",
        "ProgramRejected",
        "UnusedWitness",
        "QuorumShape",
        "QuorumBadSignature",
        "SlashShape",
    ] {
        assert!(tally.contains_key(want), "no copy ended {want}: {tally:?}");
    }
}

#[test]
fn a_block_refused_for_itself_is_refused_in_every_copy() {
    let base = Base::new();
    let tip = base.ledger.tip().unwrap().unwrap();
    let proposal = proposal(&tip);
    let mut rng = Rng(0x0067_4734_0000_0001);
    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    for n in 0..48 {
        let block = block_of(&base.ledger, &generate(&base, &mut rng, n), &proposal);
        let Err(why) = check(&base.ledger, &block) else {
            continue;
        };
        if !why.holds_for_every_copy() {
            continue;
        }
        *tally.entry(name(&why)).or_default() += 1;
        for (damage, copy) in damaged(&block) {
            assert!(
                check(&base.ledger, &copy).is_err(),
                "{damage}: a valid copy of a block refused for {why}"
            );
        }
        // Another certificate for the same parent is another good copy: refused the same.
        let recertified = Block {
            qc: Some(qc_for(&tip)),
            ..block
        };
        assert_eq!(check(&base.ledger, &recertified), Err(why));
    }
    eprintln!("blocks refused for themselves: {tally:?}");
    for want in ["InputNotLive", "StateRootMismatch"] {
        assert!(tally.contains_key(want), "no block ended {want}: {tally:?}");
    }
}

#[test]
fn a_wrong_weight_is_the_copys_only_in_its_length() {
    let computed = TxWeight {
        bytes: 3_000,
        inputs: 1,
        outputs: 2,
        wasm_gas: 5,
        causal_complexity: 0,
    };
    let holds = |declared| InvalidTx::WeightMismatch { declared, computed }.holds_for_every_copy();
    let bytes = TxWeight {
        bytes: 2_999,
        ..computed
    };
    assert!(!holds(bytes));
    for declared in [
        TxWeight {
            inputs: 2,
            ..computed
        },
        TxWeight {
            outputs: 1,
            ..computed
        },
        TxWeight {
            wasm_gas: 6,
            ..computed
        },
        TxWeight {
            causal_complexity: 1,
            ..computed
        },
        // Wrong in its length as well: still wrong in every copy.
        TxWeight { inputs: 2, ..bytes },
    ] {
        assert!(holds(declared), "{declared:?}");
    }
    for (dimension, every_copy) in [
        (Dimension::Bytes, false),
        (Dimension::Scalar, false),
        (Dimension::Inputs, true),
        (Dimension::Outputs, true),
        (Dimension::WasmGas, true),
        (Dimension::CausalComplexity, true),
    ] {
        assert_eq!(
            InvalidBlock::OverLimit(dimension).holds_for_every_copy(),
            every_copy,
            "{dimension:?}"
        );
    }
}
