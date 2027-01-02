//! The harness shared by every fuzz target — gate **G2b**, task **E8**, gate **G4**, task
//! **S10**, and gate **G6**, task **S10** ([G2b plan](../../docs/18-implementation-plan/05-g2b-consensus-encoding.md),
//! [G4 plan](../../docs/18-implementation-plan/07-g4-huxvm-execution.md),
//! [G6 plan](../../docs/18-implementation-plan/08-g6-qbft-consensus.md), [README](../README.md)).
//!
//! Two kinds of target share it. The **decoder targets** (this module, [`check`]) hold every
//! canonical decoder to one property. The **oracle targets** ([`vm`], [`parallel`],
//! [`consensus`]) hold consensus code to an independent statement of the same rule: the deploy
//! path and the interpreter to the reference, parallel validation to sequential, the consensus
//! core to the simulator's invariants. Both kinds have a canary ([`canary`]).
//!
//! # The decoder targets
//!
//! Each target in `fuzz_targets/` is one line: it hands libFuzzer's bytes to [`check`] for one
//! type that implements [`Codec`]. Keeping the property here, once, means every decoder is held
//! to exactly the same standard and a new target cannot quietly check less.
//!
//! # The property
//!
//! For any input `b` and any decoder `T::decode`:
//!
//! 1. **It never panics, aborts, overflows or exhausts memory.** libFuzzer, AddressSanitizer and
//!    the debug assertions cargo-fuzz enables (overflow checks included) turn each of those into
//!    a crash with a saved reproducer. This is what makes a decoder safe to expose to peers: the
//!    codec's decoders are the node's largest untrusted-input surface.
//! 2. **If it accepts `b`, then `encode(decode(b)) == b`.** This is the canonical-decode rule of
//!    [ADR-0011](../../docs/adr/0011-canonical-serialization.md) checked from the outside, against
//!    inputs nobody wrote by hand. It is also all of **G2-T4**'s second half: `encode` is a
//!    function, so if two inputs `a ≠ b` both decoded to one value `v`, then
//!    `a = encode(v) = b`, a contradiction. No separate "two inputs, one value" check is needed,
//!    and none would be stronger.
//!
//! `decode(encode(v)) == v` (G2-T1's other half) is *not* re-checked here: given (2), it is
//! `decode(b) == v` again for the same `b`, which says nothing new. The unit tests cover it over
//! constructed values, where it does.
//!
//! # What this does not check
//!
//! Semantic validity. A decoded `Transaction` may spend nothing, a `QuorumCertificate` may name
//! validators that do not exist: the encoding admits them, and the state transition (G3) and
//! consensus (G6) reject them. Signatures are not verified on decode either, which is why the
//! targets need no keys.
//!
//! # The canary
//!
//! With the crate feature `canary`, [`check`] panics as soon as a decoder **accepts** an input,
//! with a marker naming the type: `HUX-FUZZ-CANARY[<type name>]`. `scripts/fuzz.sh canary` runs
//! every target once on its own golden vectors and requires that crash, with that name. It proves
//! three things a green fuzz run cannot:
//!
//! - the target reaches the decoder (a harness that returned early would also never crash);
//! - the target is wired to the right decoder (a `Vote` decoder rejects a `Block` golden vector,
//!   so a mis-wired target never prints the expected name);
//! - a crash fails the CI step (the command's exit status is what the script checks).

#![forbid(unsafe_code)]

use std::fmt::Debug;

use hux_types::codec::Codec;

pub mod consensus;
pub mod economy;
pub mod node;
pub mod parallel;
pub mod vm;

/// `hux-vm`'s fixture transaction (G4 · S5), shared rather than copied: the view the VM targets
/// run programs against, the one the differential tests use.
#[allow(dead_code, missing_docs)]
#[path = "../../crates/hux-vm/tests/common/tx.rs"]
mod vm_tx;

/// `hux-state`'s test fixtures, shared the same way: G4-T4's chain and block generator, for the
/// parallel validation target.
#[allow(dead_code, missing_docs, clippy::all)]
#[path = "../../crates/hux-state/tests/common/mod.rs"]
mod state_fixtures;

/// `hux-consensus`'s simulator (G6 · S4), shared the same way: four real cores over a network in
/// virtual time, its invariants checked after every event, for the consensus target.
#[allow(dead_code, missing_docs, clippy::all)]
#[path = "../../crates/hux-consensus/tests/sim/mod.rs"]
mod sim;

/// The marker the `canary` build prints when a target reaches the code it is for. `scripts/fuzz.sh`
/// matches on it, so it is spelled once, here.
pub const CANARY_MARKER: &str = "HUX-FUZZ-CANARY";

/// In a `canary` build, panics with [`CANARY_MARKER`] and `what`: an oracle target calls it once
/// its input has reached the comparison it exists for (a program accepted, a program run to its
/// exit, a valid block validated both ways). `scripts/fuzz.sh canary` requires that crash on the
/// target's seeds, which proves the target reaches the deep path, not just its first refusal.
/// In any other build it does nothing.
pub fn canary(what: &str) {
    // `cfg!`, as in `check`: both builds compile it.
    if cfg!(feature = "canary") {
        panic!("{CANARY_MARKER}[{what}] the target reached its comparison");
    }
}

/// Runs the decoder for `T` on `data` and checks the property in the [module docs](self).
///
/// Returns quietly when the input is refused: refusal is the expected answer for almost every
/// input libFuzzer generates, and *how* it was refused is the unit tests' concern (G2-T2).
/// Panics, which libFuzzer records as a crash, only if an accepted input is not canonical, or, in
/// a `canary` build, if any input is accepted.
///
/// # Panics
///
/// - if `T::decode` accepts `data` and the value does not re-encode to exactly `data`;
/// - with the `canary` feature, whenever `T::decode` accepts `data`.
pub fn check<T: Codec + Debug>(data: &[u8]) {
    let Ok(value) = T::decode(data) else {
        return;
    };

    // `cfg!`, not `#[cfg]`: both builds compile the whole function, so neither can rot unseen.
    if cfg!(feature = "canary") {
        panic!(
            "{CANARY_MARKER}[{}] the decoder accepted a {}-byte input",
            std::any::type_name::<T>(),
            data.len()
        );
    }

    let encoded = value.encode();
    if encoded != data {
        // Not `assert_eq!` over the two byte strings: a block runs to megabytes, and libFuzzer
        // has already saved the input as the reproducer. The first differing offset and the
        // decoded value are what a reader needs.
        let first_difference = encoded
            .iter()
            .zip(data)
            .position(|(a, b)| a != b)
            .unwrap_or(encoded.len().min(data.len()));
        panic!(
            "non-canonical decode of {}: {} input bytes re-encode to {} bytes, first difference \
             at offset {first_difference}; decoded value: {value:?}",
            std::any::type_name::<T>(),
            data.len(),
            encoded.len(),
        );
    }
}
