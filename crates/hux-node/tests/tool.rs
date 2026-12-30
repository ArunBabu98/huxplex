//! **G7 · S8, S10** — the binary's offline tools ([plan](../../../docs/18-implementation-plan/09-g7-devnet.md)
//! D7, D9, D19, D21): what `hux-node keys`, `register`, `record`, `genesis` and `load` make,
//! checked directly.
//!
//! | What must hold | Test |
//! |---|---|
//! | a key directory is the owner's alone, its two secrets fresh and never overwritten, nor any file a tool writes; a secret of the wrong length is refused | `a_key_directory_is_private_fresh_and_never_overwritten` |
//! | a registration is signed by the identity key, for its network alone, and binds the transport identity, the `Transaction` key and every vote key of the master seed; each exported vote seed is that epoch's registered key | `a_registration_binds_what_the_secrets_derive` |
//! | the devnet genesis bonds every validator, keeps the parameters in state at its gas price, gives the load key its coins, and commits its chain spec; its file round-trips and refuses other bytes | `the_devnet_genesis_carries_the_economy_and_its_file_round_trips` |
//! | each load payment spends one load coin and pays exactly its fee; a ledger at that genesis admits every one, and refuses a second spend; more payments than coins are refused | `load_payments_are_admitted_once_each` |
//! | a payment never creates a coin genesis holds, even when gas is free and the fee takes nothing from the coin | `a_payment_never_creates_a_coin_genesis_holds` |
//! | **S10**: a validator's record, signed offline, is one every node holds: filed under its id, signed by its registered `Transaction` key, naming its transport identity and address; another validator's keys cannot sign one in its name, and the record is for its network alone | `a_validator_record_is_signed_by_the_key_its_registration_binds` |

mod common;

use std::{os::unix::fs::PermissionsExt, sync::Arc};

use common::TempDir;
use hux_consensus::ValidatorSet;
use hux_crypto::context::Network;
use hux_network::record::{
    RecordKind, RecordRefusal, ValidatorAddress, check_record, validator_record_key,
};
use hux_node::{
    Caps, Mempool, Refusal,
    authority::SetAuthority,
    tool::{
        ToolError,
        genesis::{self, Recipe},
        keys, load,
    },
};
use hux_signer::keygen;
use hux_state::{
    fee::{fee, hux_label},
    ledger::Ledger,
    logic::{bond_validator, read_parameters},
    params::LedgerParams,
    store::memory::MemoryStore,
};
use hux_types::{
    codec::Codec,
    consensus::{ChainName, ValidatorRegistration},
};

const NET: Network = Network::Testnet;

fn terms(chain: &ChainName) -> keys::Terms<'_> {
    keys::Terms {
        network: NET,
        chain,
        epoch_heights: 1_000,
        epochs: 3,
    }
}

/// `n` validators' key directories under `dir`, and their registrations.
fn validators(dir: &std::path::Path, n: usize) -> Vec<ValidatorRegistration> {
    let chain = ChainName::new("devnet").unwrap();
    (0..n)
        .map(|i| {
            let keys_dir = dir.join(format!("v{i}"));
            keys::create(&keys_dir).unwrap();
            keys::registration(&keys_dir, &terms(&chain)).unwrap()
        })
        .collect()
}

fn recipe(
    registrations: Vec<ValidatorRegistration>,
    load_key: &hux_crypto::signature::Keypair,
) -> Recipe {
    Recipe {
        network: NET,
        chain: ChainName::new("devnet").unwrap(),
        epoch_heights: 1_000,
        registrations,
        bond: 1_000_000,
        gas_price: 3,
        load_key: load_key.public_key().clone(),
        coins: 5,
        coin_value: 1_000_000,
        time_ms: 1_800_000_000_000,
    }
}

#[test]
fn a_key_directory_is_private_fresh_and_never_overwritten() {
    let dir = TempDir::new("tool-keys");
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    keys::create(&a).unwrap();
    keys::create(&b).unwrap();
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&a), 0o700, "the directory is the owner's alone");
    assert_eq!(mode(&a.join(keys::MASTER)), 0o600);
    assert_eq!(mode(&a.join(keys::TRANSPORT)), 0o600);
    assert_eq!(std::fs::read(a.join(keys::MASTER)).unwrap().len(), 64);
    assert_eq!(std::fs::read(a.join(keys::TRANSPORT)).unwrap().len(), 32);
    // Fresh: two directories share no secret.
    assert_ne!(*keys::master(&a).unwrap(), *keys::master(&b).unwrap());
    let master = std::fs::read(a.join(keys::MASTER)).unwrap();
    assert!(matches!(keys::create(&a), Err(ToolError::Exists(_))));
    assert_eq!(
        std::fs::read(a.join(keys::MASTER)).unwrap(),
        master,
        "never overwritten"
    );
    // A secret of the wrong length is refused, not truncated or padded.
    assert!(matches!(
        keys::read_secret::<32>(&a.join(keys::MASTER)),
        Err(ToolError::Malformed { .. })
    ));
    // Every file a tool writes (`keys vote` and `keys load` among them, with no directory check
    // of their own) goes through `write_new`, which refuses a path that exists by opening it
    // `create_new`: atomically, so a file made between a check and the write is not replaced.
    assert!(matches!(
        hux_node::tool::write_new(&a.join(keys::MASTER), b"other", true),
        Err(ToolError::Exists(_))
    ));
    assert_eq!(
        std::fs::read(a.join(keys::MASTER)).unwrap(),
        master,
        "write_new never overwrites"
    );
}

#[test]
fn a_registration_binds_what_the_secrets_derive() {
    let dir = TempDir::new("tool-reg");
    let keys_dir = dir.path().join("v");
    keys::create(&keys_dir).unwrap();
    let chain = ChainName::new("devnet").unwrap();
    let registration = keys::registration(&keys_dir, &terms(&chain)).unwrap();
    // The identity key signed it, on this network and no other; its bytes decode as written.
    assert!(registration.verify(NET).unwrap());
    assert!(!registration.verify(Network::Mainnet).unwrap());
    let decoded = ValidatorRegistration::decode(&registration.encode()).unwrap();
    assert_eq!(decoded, registration);
    let t = registration.terms();
    let transport = keys::read_secret::<32>(&keys_dir.join(keys::TRANSPORT)).unwrap();
    assert_eq!(t.transport, keys::peer_id(&transport).unwrap().id);
    let master = keys::master(&keys_dir).unwrap();
    let tx_key =
        keygen::transaction_keypair(&keygen::transaction_seed(&master, 0).unwrap()).unwrap();
    assert_eq!(&t.tx_key, tx_key.public_key());
    assert_eq!(t.vote_keys.len(), 3);
    for (epoch, registered) in t.vote_keys.iter().enumerate() {
        let seed = keys::vote_seed(&master, epoch as u64).unwrap();
        assert_eq!(
            keygen::vote_keypair(&seed).unwrap().public_key(),
            registered,
            "epoch {epoch}'s exported seed is not its registered key"
        );
    }
}

#[test]
fn the_devnet_genesis_carries_the_economy_and_its_file_round_trips() {
    let dir = TempDir::new("tool-genesis");
    let registrations = validators(dir.path(), 4);
    let load_key = keys::load_keypair(&hux_crypto::entropy::fresh_secret()).unwrap();
    let (spec, genesis) = genesis::make(recipe(registrations, &load_key)).unwrap();
    assert_eq!(genesis.chain_spec, Some(spec.id()));
    let set = ValidatorSet::from_spec(spec).unwrap();
    let bonded: Vec<_> = genesis
        .allocations
        .iter()
        .filter_map(bond_validator)
        .collect();
    assert_eq!(bonded, set.ids(), "each validator bonded, once");
    let parameters: Vec<_> = genesis
        .allocations
        .iter()
        .filter_map(read_parameters)
        .collect();
    assert_eq!(parameters, vec![genesis::parameters(NET, 3)]);
    let coins = load::coins(&genesis, &load_key);
    assert_eq!(coins.len(), 5);
    assert!(
        coins
            .iter()
            .all(|c| c.label == hux_label() && c.quantity == 1_000_000)
    );

    let bytes = genesis::encode(&genesis);
    assert_eq!(genesis::decode(&bytes).unwrap(), genesis);
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(
        genesis::decode(&longer).is_err(),
        "a trailing byte is refused"
    );
    assert!(
        genesis::decode(&bytes[..bytes.len() - 1]).is_err(),
        "a cut file is refused"
    );
}

#[test]
fn load_payments_are_admitted_once_each() {
    let dir = TempDir::new("tool-load");
    let load_key = keys::load_keypair(&hux_crypto::entropy::fresh_secret()).unwrap();
    let (spec, genesis) = genesis::make(recipe(validators(dir.path(), 1), &load_key)).unwrap();
    let set = Arc::new(ValidatorSet::from_spec(spec).unwrap());
    let mut ledger = Ledger::open(MemoryStore::new(), LedgerParams::devnet(NET));
    ledger.set_authority(Arc::new(SetAuthority::new(set)));
    ledger.init_genesis(&genesis).unwrap();

    assert!(matches!(
        load::payments(&genesis, NET, &load_key, 6),
        Err(ToolError::Invalid(_))
    ));
    let payments = load::payments(&genesis, NET, &load_key, 5).unwrap();
    let params = load::params_at_genesis(&genesis, NET);
    assert_eq!(params.gas_price, 3, "the genesis price is in force");
    let mut pool = Mempool::new(Caps::DEVNET);
    for (k, payment) in payments.iter().enumerate() {
        assert_eq!(payment.body.nullifiers.len(), 1, "one coin spent");
        let due = fee(&params, &payment.body.weight).unwrap();
        let paid = 1_000_000 - payment.outputs[0].quantity;
        assert!(
            paid >= due && due > 0,
            "payment {k} pays {paid}, owes {due}"
        );
        let admitted = pool.admit(&ledger, &payment.encode());
        assert!(
            matches!(admitted, Ok(id) if id == payment.id()),
            "payment {k}: {admitted:?}"
        );
    }
    // The same coins again: every payment's input is already claimed.
    let again = load::payments(&genesis, NET, &load_key, 1).unwrap();
    assert!(matches!(
        pool.admit(&ledger, &again[0].encode()),
        Err(Refusal::Duplicate | Refusal::Conflict { .. })
    ));
}

/// At gas price 0 a payment's coin keeps its whole value, so only its nonce (the spent coin's,
/// plus `load::PAID_NONCE`) keeps it from being the very coin it spends, a resource genesis
/// already holds.
#[test]
fn a_payment_never_creates_a_coin_genesis_holds() {
    let dir = TempDir::new("tool-load-free");
    let load_key = keys::load_keypair(&hux_crypto::entropy::fresh_secret()).unwrap();
    let mut free = recipe(validators(dir.path(), 1), &load_key);
    free.gas_price = 0;
    let (_, genesis) = genesis::make(free).unwrap();
    for payment in load::payments(&genesis, NET, &load_key, 5).unwrap() {
        for output in &payment.outputs {
            assert_eq!(output.quantity, 1_000_000, "free gas: the whole coin");
            assert!(
                !genesis.allocations.contains(output),
                "a payment creates a coin genesis holds: {output:?}"
            );
        }
    }
}

#[test]
fn a_validator_record_is_signed_by_the_key_its_registration_binds() {
    let dir = TempDir::new("tool-record");
    let registrations = validators(dir.path(), 4);
    let load_key = keys::load_keypair(&hux_crypto::entropy::fresh_secret()).unwrap();
    let (spec, _) = genesis::make(recipe(registrations.clone(), &load_key)).unwrap();
    let set = ValidatorSet::from_spec(spec).unwrap();
    let address = "127.0.0.1:7101".parse().unwrap();

    // Validator 1's record: filed under its id, which the tool reports, and held by any node
    // that holds the set, naming the registered transport identity at the given address.
    let (entry, id) = keys::record(&dir.path().join("v1"), NET, address, 7).unwrap();
    assert_eq!(id, registrations[1].validator_id());
    assert_eq!(entry.key, validator_record_key(&id));
    assert_eq!(entry.seq, 7);
    let (_, kind) = check_record(&entry.key, &entry.encode(), NET, Some(&set)).unwrap();
    let transport =
        keys::peer_id(&keys::read_secret(&dir.path().join("v1").join(keys::TRANSPORT)).unwrap())
            .unwrap();
    assert_eq!(
        kind,
        RecordKind::Validator(
            id,
            ValidatorAddress {
                peer: transport,
                address
            }
        )
    );
    assert_eq!(transport.id, registrations[1].terms().transport);

    // Validator 2's keys sign a record, then file it under validator 1's id: refused, by name.
    let (forged, _) = keys::record(&dir.path().join("v2"), NET, address, 8).unwrap();
    let misfiled = hux_network::message::DhtEntry::sign_with_seq(
        &keygen::transaction_keypair(
            &keygen::transaction_seed(
                &keys::master(&dir.path().join("v2")).unwrap(),
                keys::CHAIN_INDEX,
            )
            .unwrap(),
        )
        .unwrap(),
        validator_record_key(&id),
        forged.value.clone(),
        8,
        NET.as_str(),
    )
    .unwrap();
    assert_eq!(
        check_record(&misfiled.key, &misfiled.encode(), NET, Some(&set)).unwrap_err(),
        RecordRefusal::NotTheRegisteredKey
    );
    // For its network alone.
    assert_eq!(
        check_record(&entry.key, &entry.encode(), Network::Mainnet, Some(&set)).unwrap_err(),
        RecordRefusal::WrongNetwork
    );
}
