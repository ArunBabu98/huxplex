//! **G6 · S4** — the replay pin ([plan](../../../docs/18-implementation-plan/08-g6-qbft-consensus.md)
//! D20, as amended by D23).
//!
//! A 4-node simulated chain of 64 heights, from a fixed seed and chain spec, with GST late enough
//! that the first heights are decided while messages are still lost, duplicated and reordered (10
//! of the 64, three of them in round 1). Each height is pinned by the round it was decided in, the block, the
//! certificate's signers and the virtual time, in `tests/golden/sim_replay_v1.txt`, and must be
//! identical on the three architectures.
//!
//! Signatures are hedged, so their bytes are not pinned; nothing in the run depends on them. The
//! pin moves when anything the core decides, or when it decides it, changes: a rule, a timeout's
//! use, the leader order, the certificate's assembly. The ledger's `state_root` and tip `BlockId`
//! are pinned at S7, over the real ledger.
//!
//! A deliberate change re-pins with `HUX_WRITE_GOLDEN=1`, and says why in its commit.
//!
//! Re-pinned once, at G7 · S14 (plan D32): a block proposed for a round not yet reached is
//! validated when the round is, not when the proposal arrives, and the simulator draws a delay
//! for each validation, so every later draw moved. With that delay fixed at zero the two rules
//! gave the same 64 heights.

mod sim;

use sim::{Config, run};

const GOLDEN: &str = "tests/golden/sim_replay_v1.txt";
const SEED: u64 = 0x6464;
const HEIGHTS: u64 = 64;

/// The pinned run's network: asynchronous for 8 s, with drops and delays mild enough that heights
/// still commit before GST.
fn config() -> Config {
    let mut cfg = Config::new(4, HEIGHTS, SEED);
    cfg.gst = 8_000;
    cfg.max_delay = 400;
    cfg.drop = 100;
    cfg
}

/// The pinned run, one line per height.
fn replay() -> String {
    let report = run(&config()).unwrap_or_else(|v| panic!("{v}"));
    let mut text = format!(
        "# G6 S4 replay pin (D20, D23): n = 4, {HEIGHTS} heights, seed {SEED:#x}, GST at 8 s, \
         drops 10%, delays up to 400 ms before it.\n\
         # height round block-id-prefix signers-by-position decided-at-ms\n"
    );
    for d in &report.decided {
        let prefix: String = d.block.0[..16].iter().map(|b| format!("{b:02x}")).collect();
        text.push_str(&format!(
            "{:>2} r{} {} {:?} @{}\n",
            d.height, d.round, prefix, d.signers, d.at
        ));
    }
    text
}

#[test]
fn d20_a_64_height_simulated_chain_is_pinned() {
    let path = format!("{}/{GOLDEN}", env!("CARGO_MANIFEST_DIR"));
    let text = replay();
    assert_eq!(text.lines().count(), 2 + HEIGHTS as usize);
    if std::env::var("HUX_WRITE_GOLDEN").as_deref() == Ok("1") {
        std::fs::create_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
        std::fs::write(&path, &text).unwrap();
        return;
    }
    let pinned = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("missing {GOLDEN}: write it once with HUX_WRITE_GOLDEN=1"));
    assert!(
        text == pinned,
        "the simulated chain moved: what the core decides, or when, changed. If deliberate, \
         re-pin with HUX_WRITE_GOLDEN=1 and say why in the commit.\n--- pinned\n{pinned}\n--- now\n{text}"
    );
}
