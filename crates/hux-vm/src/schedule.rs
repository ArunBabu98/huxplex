//! The gas schedule: what each instruction, host call and instantiation costs (G4 plan D7,
//! ADR-0025 §3).
//!
//! A program that completes is charged exactly
//!
//! ```text
//! instantiation + Σ cost(executed instruction) + Σ cost(host call)
//! ```
//!
//! where an instruction's cost depends only on its [`CostClass`]. The charge is taken per basic
//! block, on entry, under the boundary rule ([`crate::meter`]); this module says only how much.
//!
//! # V1, calibrated
//!
//! [`GasSchedule::V1`]'s numbers come from calibration (`tests/calibrate.rs`): G4 · S5 on the
//! reference machine (Apple M4, `aarch64`), then G4 · S10 on every runner of the CI matrix
//! (`x86_64` and `aarch64` Linux, `aarch64` macOS), twice each. One gas is the time of one base
//! instruction in straight-line code in the interpreter, the **anchor**: 1.6 ns on the reference
//! machine, 1.8–4.2 ns on the runners, whose `x86_64` pool mixes CPU generations. Every other price is its operation's time in anchors, and
//! **V1 is at least the worst time measured on any of those machines, plus 10 %, rounded up**
//! ([ADR-0025's fourth amendment](../../../docs/adr/0025-g4-huxvm-foundations.md)):
//!
//! | price | V1 | worst measured, in anchors | where | |
//! |---|---:|---:|---|---|
//! | base instruction | 1 | 1 | | the anchor |
//! | branch, `jal`, `jalr` | 4 | 3.09 | M4 | each enters a block, and the entry is the cost |
//! | load or store | 2 | 1.01 | | D7's starting price kept as a floor |
//! | multiply | 2 | 1.31 | | 〃 |
//! | divide or remainder | 4 | 1.56 | | 〃: hardware dividers elsewhere are far slower |
//! | host call, fixed | 8 | 6.08 | M4 | |
//! | per chunk copied | 1 | 0.27 | | |
//! | `hash`, fixed beyond the call | 121 | 109.4 | `x86_64` Linux | deriving the domain's key, and a digest's finalisation |
//! | per chunk hashed | 18 | 16.1 | `aarch64` Linux | BLAKE3 |
//! | `verify_witness`, fixed | 30,576 | 27,796 | `aarch64` Linux | one ML-DSA-44 verification |
//! | per chunk of signed body | 45 | 40.1 | `x86_64` Linux | encoding and hashing the body |
//! | instantiation, fixed | 106 | 95.5 | `aarch64` Linux | |
//! | per deployed byte | 2 | 1.19 | `aarch64` Linux | validating and decoding it |
//! | per KiB of memory | 8 | 6.77 | M4 | zeroing it on a reused, resident arena (S10a) |
//!
//! Under V1, therefore, no measured workload costs more per gas than straight-line code on the
//! machine it ran on. ML-DSA verification is twice as slow, relative to the interpreter, on
//! `aarch64` Linux as elsewhere, and its price covers that. A price covers the worst platform the
//! chain runs on, because an undercharge costs that platform's validators time, where an
//! overcharge costs a program gas.
//!
//! **Memory is priced warm** (G4 · S10a, ADR-0025's fifth amendment). The interpreter reuses its
//! memory arenas across runs, so a run never pays the page faults of fresh memory. Those faults
//! cost 100–120 anchors a KiB on the Linux runners, where macOS hands out memory pre-zeroed for
//! about one, and the price was 143 a KiB while it had to cover them. Creating an arena pays them
//! once, at most once per concurrent worker: 0.7–0.8 ms on the Linux runners. That cost is
//! reported by the calibration and not priced, because no transaction can make it happen again.
//!
//! The instruction classes keep D7's starting prices although they measured no slower than a
//! base instruction: the interpreter's dispatch dominates, a lower price is only ever set on
//! evidence from every architecture the chain runs on, and the same asymmetry applies.
//!
//! **V1 is frozen**: G4 closed on 2026-12-18. A schedule never changes: a different price is a new schedule
//! and a protocol version change, because a program's gas is signed into its transaction (plan
//! D8).

use crate::profile::MAX_MEMORY;

/// The classes of instruction that the schedule prices. Every RV64IM instruction is in exactly
/// one; the HuxVM spec lists which.
///
/// The class is decided from the instruction alone, never from its operands, so an
/// instruction's cost is known before it runs and a block's cost is known at load.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CostClass {
    /// Integer arithmetic, logic, shifts and comparisons; `lui`, `auipc`; and `ecall` itself
    /// (the host function it calls is charged on top: [`GasSchedule::host_call`], whose fixed
    /// cost covers entering the block after a call that returns).
    Base,
    /// A control transfer: every branch, taken or not, `jal` and `jalr`. Each ends its block, so
    /// the next instruction is a block entry, which costs the interpreter as much as two to
    /// three base instructions (G4 · S5's and S10's calibrations).
    Control,
    /// A load or a store, of any width.
    Memory,
    /// `mul`, `mulh`, `mulhsu`, `mulhu`, `mulw`.
    Multiply,
    /// `div`, `divu`, `rem`, `remu` and their `w` forms.
    Divide,
}

impl CostClass {
    /// Every class, in a fixed order.
    pub const ALL: [CostClass; 5] = [
        CostClass::Base,
        CostClass::Control,
        CostClass::Memory,
        CostClass::Multiply,
        CostClass::Divide,
    ];
}

/// The unit host calls charge bytes in: a call that touches `n` bytes pays for
/// `ceil(n / CHUNK)` chunks. Copying or hashing one byte takes far less time than one gas
/// unit, so a per-byte integer price would overcharge by an order of magnitude; a chunk is
/// small enough that rounding up costs a caller at most one chunk's price.
pub const CHUNK: u64 = 32;

/// The number of [`CHUNK`]s `bytes` bytes occupy, rounding up.
pub const fn chunks(bytes: u64) -> u64 {
    bytes.div_ceil(CHUNK)
}

/// A gas schedule: the price of every chargeable thing. Pure data; see [`GasSchedule::V1`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasSchedule {
    /// The cost of a [`CostClass::Base`] instruction.
    pub base: u64,
    /// The cost of a [`CostClass::Control`] instruction.
    pub control: u64,
    /// The cost of a [`CostClass::Memory`] instruction.
    pub memory: u64,
    /// The cost of a [`CostClass::Multiply`] instruction.
    pub multiply: u64,
    /// The cost of a [`CostClass::Divide`] instruction.
    pub divide: u64,
    /// Every host call's fixed cost, on top of its `ecall` instruction.
    pub host_base: u64,
    /// Per [`CHUNK`] a host call copies: `read`'s bytes, and `verify_witness`'s key.
    pub copy_per_chunk: u64,
    /// `hash`'s fixed cost: finalising a digest, which costs as much as hashing a few chunks
    /// whatever the input's length.
    pub hash_base: u64,
    /// Per [`CHUNK`] `hash` hashes.
    pub hash_per_chunk: u64,
    /// `verify_witness`'s fixed cost: one ML-DSA verification.
    pub verify_base: u64,
    /// `verify_witness`'s cost per [`CHUNK`] of the signed body, which every verification
    /// encodes and hashes.
    pub verify_per_chunk: u64,
    /// Instantiation's fixed cost: starting a program at all.
    pub instantiate_base: u64,
    /// Instantiation's cost per byte of the deployed container: validating and loading it.
    pub instantiate_per_byte: u64,
    /// Instantiation's cost per KiB of declared memory, rounded up: allocating and zeroing it,
    /// and the page faults of touching it first where the OS maps fresh pages lazily.
    pub instantiate_per_kib: u64,
}

impl GasSchedule {
    /// The V1 schedule: D7's shape, with the prices G4 · S5 calibrated (see the
    /// [module documentation](self)).
    pub const V1: GasSchedule = GasSchedule {
        base: 1,
        control: 4,
        memory: 2,
        multiply: 2,
        divide: 4,
        host_base: 8,
        copy_per_chunk: 1,
        hash_base: 121,
        hash_per_chunk: 18,
        verify_base: 30_576,
        verify_per_chunk: 45,
        instantiate_base: 106,
        instantiate_per_byte: 2,
        instantiate_per_kib: 8,
    };

    /// The cost of one instruction of class `class`.
    pub const fn cost(&self, class: CostClass) -> u64 {
        match class {
            CostClass::Base => self.base,
            CostClass::Control => self.control,
            CostClass::Memory => self.memory,
            CostClass::Multiply => self.multiply,
            CostClass::Divide => self.divide,
        }
    }

    /// The cost of instantiating a program: a container of `deployed_len` bytes that declares
    /// `memory_len` bytes of memory.
    ///
    /// Charged before the first instruction runs. It cannot overflow for any valid program:
    /// both lengths are bounded by the profile (64 KiB and 1 MiB), and the schedule's prices
    /// are small; it saturates rather than wrap if a schedule's prices ever were not.
    pub const fn instantiate(&self, deployed_len: u64, memory_len: u64) -> u64 {
        let kib = memory_len.div_ceil(1024);
        self.instantiate_base
            .saturating_add(self.instantiate_per_byte.saturating_mul(deployed_len))
            .saturating_add(self.instantiate_per_kib.saturating_mul(kib))
    }

    /// The cost of a host call that touches no bytes: `exit`, `input_index`, `count`, `len`.
    pub const fn host_call(&self) -> u64 {
        self.host_base
    }

    /// The cost of `read`ing `len` bytes. Every byte-proportional charge saturates, so a
    /// hostile length cannot wrap a charge into a small one: it is charged in full, and runs
    /// out of gas.
    pub const fn read_call(&self, len: u64) -> u64 {
        self.host_base
            .saturating_add(self.copy_per_chunk.saturating_mul(chunks(len)))
    }

    /// The cost of `hash`ing `len` bytes.
    pub const fn hash_call(&self, len: u64) -> u64 {
        self.host_base
            .saturating_add(self.hash_base)
            .saturating_add(self.hash_per_chunk.saturating_mul(chunks(len)))
    }

    /// The cost of `verify_witness` with a key of `key_len` bytes, in a transaction whose signed
    /// body is `body_len` bytes.
    pub const fn verify_call(&self, key_len: u64, body_len: u64) -> u64 {
        self.host_base
            .saturating_add(self.verify_base)
            .saturating_add(self.copy_per_chunk.saturating_mul(chunks(key_len)))
            .saturating_add(self.verify_per_chunk.saturating_mul(chunks(body_len)))
    }
}

// The largest instantiation charge V1 can make fits easily in a u64, so budgets need no
// overflow handling beyond the saturating arithmetic above.
const _: () = {
    let worst = GasSchedule::V1.instantiate(crate::profile::MAX_PROGRAM_LEN as u64, MAX_MEMORY);
    assert!(worst < u32::MAX as u64);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_has_the_shape_d7_fixes() {
        let v1 = GasSchedule::V1;
        assert_eq!(v1.cost(CostClass::Base), 1);
        assert_eq!(v1.cost(CostClass::Control), 4);
        assert_eq!(v1.cost(CostClass::Memory), 2);
        assert_eq!(v1.cost(CostClass::Multiply), 2);
        assert_eq!(v1.cost(CostClass::Divide), 4);
        // Every class costs something, so every block costs something, and a loop cannot run
        // for free.
        for class in CostClass::ALL {
            assert!(v1.cost(class) > 0, "{class:?} is free");
        }
    }

    #[test]
    fn instantiation_charges_per_byte_and_per_started_kib() {
        let v1 = GasSchedule::V1;
        assert_eq!(v1.instantiate(0, 0), 106);
        assert_eq!(v1.instantiate(100, 0), 306);
        assert_eq!(v1.instantiate(0, 1), 114, "a started KiB is a whole KiB");
        assert_eq!(v1.instantiate(0, 1024), 114);
        assert_eq!(v1.instantiate(0, 1025), 122);
        assert_eq!(v1.instantiate(28, MAX_MEMORY), 106 + 2 * 28 + 8 * 1024);
    }

    #[test]
    fn host_calls_charge_by_started_chunk_and_saturate() {
        let v1 = GasSchedule::V1;
        assert_eq!(chunks(0), 0);
        assert_eq!(chunks(1), 1);
        assert_eq!(chunks(CHUNK), 1);
        assert_eq!(chunks(CHUNK + 1), 2);
        assert_eq!(v1.read_call(0), v1.host_base);
        assert_eq!(v1.read_call(33), v1.host_base + 2 * v1.copy_per_chunk);
        assert_eq!(
            v1.hash_call(64),
            v1.host_base + v1.hash_base + 2 * v1.hash_per_chunk
        );
        assert_eq!(
            v1.verify_call(32, 65),
            v1.host_base + v1.verify_base + v1.copy_per_chunk + 3 * v1.verify_per_chunk
        );
        // A hostile length is charged in full, never wrapped into a small charge: at V1's
        // prices it is about 2^59 gas, far past any budget …
        assert_eq!(
            v1.read_call(u64::MAX),
            v1.host_base + chunks(u64::MAX) * v1.copy_per_chunk
        );
        assert!(v1.hash_call(u64::MAX) > u64::MAX / CHUNK);
        // … and with prices large enough to overflow, every charge saturates.
        let dear = GasSchedule {
            copy_per_chunk: u64::MAX / 2,
            hash_per_chunk: u64::MAX / 2,
            verify_per_chunk: u64::MAX / 2,
            ..v1
        };
        assert_eq!(dear.read_call(u64::MAX), u64::MAX);
        assert_eq!(dear.hash_call(u64::MAX), u64::MAX);
        assert_eq!(dear.verify_call(u64::MAX, 0), u64::MAX);
        assert_eq!(dear.verify_call(0, u64::MAX), u64::MAX);
    }
}
