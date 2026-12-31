//! The soak's transactions (G7 · S13, D26): payments that spend one another's outputs for as long
//! as the run lasts, and a program's.
//!
//! `hux-node load` pays each genesis coin once, which is minutes of load, not a day's. Here each
//! coin is a **lane**: a chain of payments, each spending the last one's output, paying its fee
//! from it. A lane's next payment is built before its last is known to have committed, and a
//! crash or a parameter change can lose a pooled payment, so a lane keeps every resource that
//! may be its live one, newest first to be tried. A node refuses a spend of a resource that is
//! not live, so the first one admitted says which was; nothing need be known of the chain.

use std::{
    collections::{BTreeSet, VecDeque},
    path::Path,
};

use hux_crypto::{
    signature::Keypair,
    suite::{AlgoSuite, SigRole, SuiteVersion},
};
use hux_node::tool::{
    keys,
    load::{PAID_NONCE, coins, params_at_genesis},
};
use hux_state::{
    builder::{self, BuildError, Spend, Unlock},
    fee::hux_label,
    ledger::GenesisConfig,
    logic::{code_resource, owned_resource, program_id},
    params::{LedgerParams, Parameters},
};
use hux_types::consensus::{Resource, Transaction, TxId};
use hux_vm::host;

use super::{
    NET,
    asm::{Asm, reg::*},
};

/// The most resources a lane keeps: each unanswered submission adds one, each admitted one
/// removes those older than what it spent.
const LANE: usize = 8;
/// Genesis coins merged into the program's resource, which pays every program transaction's fee.
const PROGRAM_COINS: usize = 64;
/// Turns of the program's loop: work an interpreter must do, at a few instructions a turn.
const PROGRAM_TURNS: i64 = 2_000;

fn suite() -> AlgoSuite {
    AlgoSuite::new(SigRole::Transaction, SuiteVersion::V1)
}

/// The soak's program: counts to [`PROGRAM_TURNS`], then accepts. It checks no owner, so anyone
/// may spend what it holds: it is there to be executed on every node, not to protect a coin.
fn counting_program() -> Vec<u8> {
    let mut a = Asm::new();
    a.li(T0, 0).li(T1, PROGRAM_TURNS);
    a.label("turn").addi(T0, T0, 1).bne(T0, T1, "turn");
    a.li(A0, 1).host(host::EXIT as i64);
    a.build()
}

/// What a node said to a submitted transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Admitted,
    Refused(String),
    /// No answer: the node may or may not have admitted it.
    Unanswered,
}

/// What came of the lanes' turns.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub admitted: u64,
    /// Turns in which every resource the lane might hold was refused: its last payment is still
    /// pooled, or the node is behind. The lane is tried again at its next turn.
    pub refused: u64,
    pub unanswered: u64,
}

/// The resources that may be a lane's live one, oldest first.
#[derive(Clone, Debug)]
struct Lane(VecDeque<Resource>);

impl Lane {
    fn of(resource: Resource) -> Lane {
        Lane(VecDeque::from([resource]))
    }

    /// Keeps `next`, dropping the oldest past [`LANE`].
    fn push(&mut self, next: Resource) {
        if !self.0.contains(&next) {
            self.0.push_back(next);
        }
        while self.0.len() > LANE {
            self.0.pop_front();
        }
    }

    /// One turn: offers a spend of each resource the lane may hold, newest first, until a node
    /// admits one or does not answer. `build` makes the spend, its first output the lane's next
    /// resource. Every transaction offered is added to `offered`, an admitted one to `admitted`.
    fn turn(
        &mut self,
        build: impl Fn(&Resource) -> Result<Transaction, BuildError>,
        submit: &mut dyn FnMut(&Transaction) -> Answer,
        sent: &mut Sent,
    ) {
        for i in (0..self.0.len()).rev() {
            let tx = build(&self.0[i]).expect("a lane can pay its fee");
            sent.offered.insert(tx.id());
            match submit(&tx) {
                Answer::Admitted => {
                    // It was live, so everything it descends from is spent.
                    self.0.drain(..i);
                    self.push(tx.outputs[0].clone());
                    sent.admitted.insert(tx.id());
                    sent.tally.admitted += 1;
                    return;
                }
                Answer::Unanswered => {
                    self.push(tx.outputs[0].clone());
                    sent.tally.unanswered += 1;
                    return;
                }
                Answer::Refused(_) => {}
            }
        }
        sent.tally.refused += 1;
    }
}

/// Every transaction offered, and every one a node admitted.
#[derive(Default)]
pub struct Sent {
    pub offered: BTreeSet<TxId>,
    pub admitted: BTreeSet<TxId>,
    pub tally: Tally,
}

/// The load. See the module documentation.
pub struct Load {
    key: Keypair,
    base: LedgerParams,
    lanes: Vec<Lane>,
    /// The lane whose turn is next.
    next: usize,
    program: Vec<u8>,
    program_lane: Option<Lane>,
    pub sent: Sent,
}

impl Load {
    /// The load of `genesis`'s coins, owned by the load key in `key_file`: the first
    /// [`PROGRAM_COINS`] for the program, a lane for each other.
    pub fn new(genesis: &GenesisConfig, key_file: &Path) -> Load {
        let key = keys::load_keypair(&keys::read_secret(key_file).unwrap()).unwrap();
        let coins = coins(genesis, &key);
        assert!(coins.len() > PROGRAM_COINS, "coins for the lanes too");
        Load {
            key,
            base: params_at_genesis(genesis, NET),
            lanes: coins.into_iter().map(Lane::of).collect(),
            next: 0,
            program: counting_program(),
            program_lane: None,
            sent: Sent::default(),
        }
    }

    /// The parameters at `gas_price`.
    fn params(&self, gas_price: u64) -> LedgerParams {
        self.base.governed_by(&Parameters {
            gas_price,
            ..self.base.governed()
        })
    }

    /// The load key's HUX: `quantity` of it, `nonce` making it fresh.
    fn own(&self, quantity: u128, nonce: u64) -> Resource {
        owned_resource(suite(), self.key.public_key(), hux_label(), quantity, nonce)
    }

    /// Deploys the program and puts [`PROGRAM_COINS`] coins under it, in two transactions: a
    /// resource may be created only under a program already live, so `submit` is called with
    /// the second until a node admits it, `pause` between tries.
    pub fn deploy(
        &mut self,
        gas_price: u64,
        submit: &mut dyn FnMut(&Transaction) -> Answer,
        mut pause: impl FnMut(),
    ) {
        let params = self.params(gas_price);
        let coins: Vec<Resource> = self
            .lanes
            .drain(..PROGRAM_COINS)
            .map(|lane| lane.0[0].clone())
            .collect();
        let deploy = {
            let coin = coins[0].clone();
            builder::paying(&params, |burn| {
                let change = self.own(coin.quantity - burn, coin.nonce + PAID_NONCE);
                let code = code_resource(suite(), self.program.clone());
                builder::transfer(
                    suite(),
                    NET,
                    std::slice::from_ref(&coin),
                    &[&self.key],
                    vec![change, code],
                )
            })
            .unwrap()
        };
        let mut merged = coins;
        merged[0] = deploy.outputs[0].clone();
        let total: u128 = merged.iter().map(|r| r.quantity).sum();
        let owners = vec![&self.key; merged.len()];
        let fund = builder::paying(&params, |burn| {
            let held = Resource {
                logic_ref: program_id(suite(), &self.program),
                ..self.own(total - burn, 0)
            };
            builder::transfer(suite(), NET, &merged, &owners, vec![held])
        })
        .unwrap();
        for tx in [&deploy, &fund] {
            self.sent.offered.insert(tx.id());
            loop {
                match submit(tx) {
                    Answer::Admitted => break,
                    // An unanswered one may have been admitted: then its copy is refused.
                    Answer::Refused(why) if why.contains("already in the pool") => break,
                    Answer::Refused(_) | Answer::Unanswered => pause(),
                }
            }
            self.sent.admitted.insert(tx.id());
            self.sent.tally.admitted += 1;
        }
        self.program_lane = Some(Lane::of(fund.outputs[0].clone()));
    }

    /// The next lane's payment, to itself, paying its fee at `gas_price`.
    pub fn pay(&mut self, gas_price: u64, submit: &mut dyn FnMut(&Transaction) -> Answer) {
        let params = self.params(gas_price);
        let at = self.next;
        self.next = (at + 1) % self.lanes.len();
        let mut lane = std::mem::replace(&mut self.lanes[at], Lane(VecDeque::new()));
        let mut sent = std::mem::take(&mut self.sent);
        lane.turn(
            |coin| {
                builder::paying(&params, |burn| {
                    let left = coin
                        .quantity
                        .checked_sub(burn)
                        .ok_or(BuildError::FeeOverflow)?;
                    builder::transfer(
                        suite(),
                        NET,
                        std::slice::from_ref(coin),
                        &[&self.key],
                        vec![self.own(left, coin.nonce + PAID_NONCE)],
                    )
                })
            },
            submit,
            &mut sent,
        );
        self.sent = sent;
        self.lanes[at] = lane;
    }

    /// A transaction that runs the program: spends its resource to a new one under it.
    pub fn run_program(&mut self, gas_price: u64, submit: &mut dyn FnMut(&Transaction) -> Answer) {
        let params = self.params(gas_price);
        let Some(mut lane) = self.program_lane.take() else {
            return;
        };
        let mut sent = std::mem::take(&mut self.sent);
        lane.turn(
            |held| {
                builder::paying(&params, |burn| {
                    let next = Resource {
                        quantity: held
                            .quantity
                            .checked_sub(burn)
                            .ok_or(BuildError::FeeOverflow)?,
                        nonce: held.nonce + 1,
                        ..held.clone()
                    };
                    let spend = Spend {
                        resource: held.clone(),
                        unlock: Unlock::Program {
                            program: &self.program,
                            args: Vec::new(),
                        },
                    };
                    builder::build(&params, suite(), &[spend], vec![next], &[])
                })
            },
            submit,
            &mut sent,
        );
        self.sent = sent;
        self.program_lane = Some(lane);
    }
}
