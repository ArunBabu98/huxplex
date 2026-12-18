//! Metering: the block-suffix costs the interpreter charges, computed once at load (ADR-0025 §3,
//! plan D3).
//!
//! # The boundary rule
//!
//! Gas is charged **per basic block, on entry**. A block ends at, and includes, the first
//! control transfer (a branch, `jal`, `jalr` or `ecall`) at or after its entry, or the last
//! instruction of the code if none comes first. Entering a block charges the cost of every
//! instruction from the entry to the block's end. If that charge exceeds the gas remaining, the
//! run ends out of gas before any instruction of the block runs; a trap inside a block whose
//! charge was paid is a trap.
//!
//! A block is entered at the program's entry point and after every control transfer: at a jump's
//! target, at the instruction after a branch not taken, and after an `ecall` returns. RISC-V can
//! jump to any instruction, so any instruction can be an entry, and [`block_costs`] gives the
//! charge for entering at each one.
//!
//! # Why a block that completes is charged exactly what it ran
//!
//! A block runs from its entry to its end unless it traps: nothing in between transfers control.
//! So a run that ends by `exit` (an `ecall`, the end of its last block) has run every instruction
//! it was charged for, and its gas is exactly Σ cost(executed instruction), as ADR-0025 §3 states.
//!
//! [`crate::reference`] implements the rule independently, instruction by instruction, and the
//! two must agree (D15).

use crate::isa::{Alu, Alu32, Instr};
use crate::schedule::{CostClass, GasSchedule};

/// The [`CostClass`] of `instr`. Decided by the instruction alone, never its operands.
pub fn class(instr: &Instr) -> CostClass {
    match instr {
        Instr::Load { .. } | Instr::Store { .. } => CostClass::Memory,
        Instr::Op { op, .. } => match op {
            Alu::Mul | Alu::Mulh | Alu::Mulhsu | Alu::Mulhu => CostClass::Multiply,
            Alu::Div | Alu::Divu | Alu::Rem | Alu::Remu => CostClass::Divide,
            Alu::Add
            | Alu::Sub
            | Alu::Sll
            | Alu::Slt
            | Alu::Sltu
            | Alu::Xor
            | Alu::Srl
            | Alu::Sra
            | Alu::Or
            | Alu::And => CostClass::Base,
        },
        Instr::Op32 { op, .. } => match op {
            Alu32::Mul => CostClass::Multiply,
            Alu32::Div | Alu32::Divu | Alu32::Rem | Alu32::Remu => CostClass::Divide,
            Alu32::Add | Alu32::Sub | Alu32::Sll | Alu32::Srl | Alu32::Sra => CostClass::Base,
        },
        // OpImm and OpImm32 carry only base operations: the M extension has no immediate forms.
        Instr::OpImm { .. }
        | Instr::OpImm32 { .. }
        | Instr::Lui { .. }
        | Instr::Auipc { .. }
        | Instr::Ecall => CostClass::Base,
        Instr::Jal { .. } | Instr::Jalr { .. } | Instr::Branch { .. } => CostClass::Control,
    }
}

/// Whether `instr` ends its basic block: it is a control transfer, after which the next
/// instruction to run is not known until it runs.
pub fn ends_block(instr: &Instr) -> bool {
    matches!(
        instr,
        Instr::Jal { .. } | Instr::Jalr { .. } | Instr::Branch { .. } | Instr::Ecall
    )
}

/// The charge for entering a block at each instruction of `code`: element `i` is the cost of
/// instructions `i` up to and including the end of `i`'s block.
///
/// One backward pass. Every element is at most the code's length times the largest price, far
/// below `u64::MAX` for any valid program (at most 16 Ki instructions); it saturates rather than
/// wraps if a schedule's prices ever were not small.
pub fn block_costs(code: &[Instr], schedule: &GasSchedule) -> Vec<u64> {
    let mut costs = vec![0u64; code.len()];
    // The cost of the rest of the block after instruction `i`; zero past a block's end.
    let mut rest = 0u64;
    for (i, instr) in code.iter().enumerate().rev() {
        if ends_block(instr) {
            rest = 0;
        }
        let cost = schedule.cost(class(instr)).saturating_add(rest);
        costs[i] = cost;
        rest = cost;
    }
    costs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isa::{Cond, LoadWidth};

    const ADD: Instr = Instr::OpImm {
        op: Alu::Add,
        rd: 1,
        rs1: 1,
        imm: 1,
    };
    const LOAD: Instr = Instr::Load {
        width: LoadWidth::D,
        rd: 2,
        rs1: 2,
        imm: 0,
    };
    const DIV: Instr = Instr::Op {
        op: Alu::Div,
        rd: 3,
        rs1: 3,
        rs2: 4,
    };
    const BRANCH: Instr = Instr::Branch {
        cond: Cond::Ne,
        rs1: 1,
        rs2: 0,
        offset: -12,
    };

    #[test]
    fn a_block_ends_at_and_includes_its_control_transfer() {
        // add (1), ld (2), div (4), bne (4) | add (1), ecall (1) | add (1) to the end.
        let code = [ADD, LOAD, DIV, BRANCH, ADD, Instr::Ecall, ADD];
        assert_eq!(
            block_costs(&code, &GasSchedule::V1),
            [11, 10, 8, 4, 2, 1, 1],
            "each entry is charged from itself to its block's end, and no further"
        );
    }

    #[test]
    fn code_without_a_transfer_is_one_block_to_its_end() {
        let code = [ADD, ADD, LOAD];
        assert_eq!(block_costs(&code, &GasSchedule::V1), [4, 3, 2]);
    }

    #[test]
    fn mul_and_div_are_priced_in_both_widths() {
        let op32 = |op| Instr::Op32 {
            op,
            rd: 1,
            rs1: 1,
            rs2: 1,
        };
        assert_eq!(class(&op32(Alu32::Mul)), CostClass::Multiply);
        assert_eq!(class(&op32(Alu32::Remu)), CostClass::Divide);
        assert_eq!(class(&op32(Alu32::Sra)), CostClass::Base);
        assert_eq!(class(&DIV), CostClass::Divide);
    }

    #[test]
    fn every_control_transfer_but_ecall_is_priced_as_control() {
        let jal = Instr::Jal { rd: 1, offset: 8 };
        let jalr = Instr::Jalr {
            rd: 0,
            rs1: 1,
            imm: 0,
        };
        for instr in [BRANCH, jal, jalr] {
            assert!(ends_block(&instr));
            assert_eq!(class(&instr), CostClass::Control, "{instr:?}");
        }
        // ecall ends its block too, but the host call's own charge covers the entry after it.
        assert!(ends_block(&Instr::Ecall));
        assert_eq!(class(&Instr::Ecall), CostClass::Base);
    }
}
