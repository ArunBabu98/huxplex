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
//! # V1 is provisional
//!
//! [`GasSchedule::V1`] has the shape D7 fixes, with **provisional numbers**: 1 per instruction,
//! 2 for a load, store or multiply, 4 for a divide or remainder. G4 · S5 replaces them with
//! numbers calibrated against measured time on the reference machine, ML-DSA-44 verification
//! included, and only then is V1 frozen. Until then, no gas figure is a protocol value.
//!
//! Once frozen, a schedule never changes: a different price is a new schedule and a protocol
//! version change, because a program's gas is signed into its transaction (plan D8).

use crate::profile::MAX_MEMORY;

/// The classes of instruction that the schedule prices. Every RV64IM instruction is in exactly
/// one; the HuxVM spec lists which.
///
/// The class is decided from the instruction alone, never from its operands, so an
/// instruction's cost is known before it runs and a block's cost is known at load.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CostClass {
    /// Integer arithmetic, logic, shifts and comparisons; `lui`, `auipc`; every branch and jump;
    /// and `ecall` itself (the host function it calls is charged on top: [`GasSchedule::host_call`]).
    Base,
    /// A load or a store, of any width.
    Memory,
    /// `mul`, `mulh`, `mulhsu`, `mulhu`, `mulw`.
    Multiply,
    /// `div`, `divu`, `rem`, `remu` and their `w` forms.
    Divide,
}

impl CostClass {
    /// Every class, in a fixed order.
    pub const ALL: [CostClass; 4] = [
        CostClass::Base,
        CostClass::Memory,
        CostClass::Multiply,
        CostClass::Divide,
    ];
}

/// A gas schedule: the price of every chargeable thing. Pure data; see [`GasSchedule::V1`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasSchedule {
    /// The cost of a [`CostClass::Base`] instruction.
    pub base: u64,
    /// The cost of a [`CostClass::Memory`] instruction.
    pub memory: u64,
    /// The cost of a [`CostClass::Multiply`] instruction.
    pub multiply: u64,
    /// The cost of a [`CostClass::Divide`] instruction.
    pub divide: u64,
    /// Every host call's fixed cost, on top of its `ecall`. Per-function costs come with the
    /// host interface (S5).
    pub host_base: u64,
    /// A host call's cost per byte it reads, writes or hashes.
    pub host_per_byte: u64,
    /// Instantiation's fixed cost: starting a program at all.
    pub instantiate_base: u64,
    /// Instantiation's cost per byte of the deployed container: what it costs to load it.
    pub instantiate_per_byte: u64,
    /// Instantiation's cost per KiB of declared memory, rounded up: what it costs to zero it.
    pub instantiate_per_kib: u64,
}

impl GasSchedule {
    /// The V1 schedule, with the shape D7 fixes and **provisional** numbers (see the
    /// [module documentation](self)).
    pub const V1: GasSchedule = GasSchedule {
        base: 1,
        memory: 2,
        multiply: 2,
        divide: 4,
        host_base: 20,
        host_per_byte: 1,
        instantiate_base: 1_000,
        instantiate_per_byte: 1,
        instantiate_per_kib: 4,
    };

    /// The cost of one instruction of class `class`.
    pub const fn cost(&self, class: CostClass) -> u64 {
        match class {
            CostClass::Base => self.base,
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

    /// The cost of a host call that touches `bytes` bytes, on top of its `ecall`. Saturates, so
    /// a hostile length cannot wrap a charge into a small one.
    pub const fn host_call(&self, bytes: u64) -> u64 {
        self.host_base
            .saturating_add(self.host_per_byte.saturating_mul(bytes))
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
        assert_eq!(v1.instantiate(0, 0), 1_000);
        assert_eq!(v1.instantiate(100, 0), 1_100);
        assert_eq!(v1.instantiate(0, 1), 1_004, "a started KiB is a whole KiB");
        assert_eq!(v1.instantiate(0, 1024), 1_004);
        assert_eq!(v1.instantiate(0, 1025), 1_008);
        assert_eq!(v1.instantiate(28, MAX_MEMORY), 1_000 + 28 + 4 * 1024);
    }

    #[test]
    fn host_calls_saturate_instead_of_wrapping() {
        let v1 = GasSchedule::V1;
        assert_eq!(v1.host_call(0), 20);
        assert_eq!(v1.host_call(32), 52);
        assert_eq!(v1.host_call(u64::MAX), u64::MAX);
    }
}
