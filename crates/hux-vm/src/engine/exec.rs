//! The interpreter's loop: a flat loop over decoded instructions (ADR-0025 §2–§3).
//!
//! # Shape
//!
//! Two nested loops and no recursion. The outer one is a **block entry**: it charges the block's
//! precomputed cost ([`crate::meter::block_costs`]) or stops out of gas. The inner one runs the
//! block's instructions without touching gas, until a control transfer (a branch, `jal`, `jalr`
//! or `ecall`) sets the next instruction and returns to the outer loop. So the native stack is
//! the same however deep the guest recurses or however long it runs, and the gas work is one
//! comparison per block.
//!
//! # Semantics
//!
//! Each arm implements its instruction from the RISC-V unprivileged ISA (20191213), on the
//! decoded form [`crate::isa::decode`] produced. [`crate::reference`] implements the same
//! instructions from the raw words, independently; the two must agree on every program (D15).
//!
//! The register file is 32 `u64`s. Writes go to it unconditionally and `x0` is cleared after
//! each, so `x0` reads as zero without a branch on every write.

use super::Loaded;
use super::memory::Memory;
use crate::host::{self, Host, HostStop, MemoryFault as Fault, TxView};
use crate::isa::{Alu, Alu32, Cond, Instr, LoadWidth, Reg, StoreWidth};
use crate::profile::{CODE_BASE, STACK_TOP};
use crate::vm::{Execution, Outcome, Trap};

/// How a run stopped.
enum Stop {
    Exit(u64),
    Trap(Trap),
    OutOfGas,
    StackExhausted,
}

/// The address of instruction `index`.
#[inline(always)]
fn pc(index: usize) -> u64 {
    CODE_BASE + 4 * index as u64
}

/// The index of the instruction a direct jump at `index` with byte `offset` lands on.
/// `validate_program` checked that it is an instruction in the code.
#[inline(always)]
fn direct_target(index: usize, offset: i64) -> usize {
    (index as i64 + (offset >> 2)) as usize
}

/// A memory fault at instruction `index`, as a stop.
#[cold]
fn fault(fault: Fault, index: usize, addr: u64) -> Stop {
    match fault {
        Fault::StackExhausted => Stop::StackExhausted,
        Fault::OutOfBounds => Stop::Trap(Trap::OutOfBounds {
            pc: pc(index),
            addr,
        }),
    }
}

/// `rd = value`, keeping `x0` zero.
#[inline(always)]
fn set(regs: &mut [u64; 32], rd: Reg, value: u64) {
    regs[usize::from(rd)] = value;
    regs[0] = 0;
}

/// A 32-bit result, sign-extended to 64 bits as every RV64 `w` instruction's is.
#[inline(always)]
fn sext32(value: u32) -> u64 {
    value as i32 as i64 as u64
}

/// The 64-bit operations of `OP` and `OP-IMM`, including the M extension's. Division follows
/// the M extension's table 7.1: by zero, a quotient of all ones and a remainder of the dividend;
/// on `MIN / −1`, a quotient of `MIN` and a remainder of 0. Shift amounts are masked to 6 bits.
#[inline(always)]
fn alu(op: Alu, a: u64, b: u64) -> u64 {
    let (sa, sb) = (a as i64, b as i64);
    match op {
        Alu::Add => a.wrapping_add(b),
        Alu::Sub => a.wrapping_sub(b),
        Alu::Sll => a.wrapping_shl(b as u32),
        Alu::Slt => u64::from(sa < sb),
        Alu::Sltu => u64::from(a < b),
        Alu::Xor => a ^ b,
        Alu::Srl => a.wrapping_shr(b as u32),
        Alu::Sra => sa.wrapping_shr(b as u32) as u64,
        Alu::Or => a | b,
        Alu::And => a & b,
        Alu::Mul => a.wrapping_mul(b),
        Alu::Mulh => ((i128::from(sa) * i128::from(sb)) >> 64) as u64,
        Alu::Mulhsu => ((i128::from(sa) * (b as i128)) >> 64) as u64,
        Alu::Mulhu => ((u128::from(a) * u128::from(b)) >> 64) as u64,
        Alu::Div => sa.checked_div(sb).unwrap_or(if sb == 0 { -1 } else { sa }) as u64,
        Alu::Divu => a.checked_div(b).unwrap_or(u64::MAX),
        Alu::Rem => sa.checked_rem(sb).unwrap_or(if sb == 0 { sa } else { 0 }) as u64,
        Alu::Remu => a.checked_rem(b).unwrap_or(a),
    }
}

/// The 32-bit operations of `OP-32` and `OP-IMM-32`, on the operands' low 32 bits, with the
/// result sign-extended (`divuw` and `remuw` included). Shift amounts are masked to 5 bits.
#[inline(always)]
fn alu32(op: Alu32, a: u64, b: u64) -> u64 {
    let (a, b) = (a as u32, b as u32);
    let (sa, sb) = (a as i32, b as i32);
    sext32(match op {
        Alu32::Add => a.wrapping_add(b),
        Alu32::Sub => a.wrapping_sub(b),
        Alu32::Sll => a.wrapping_shl(b),
        Alu32::Srl => a.wrapping_shr(b),
        Alu32::Sra => sa.wrapping_shr(b) as u32,
        Alu32::Mul => a.wrapping_mul(b),
        Alu32::Div => sa.checked_div(sb).unwrap_or(if sb == 0 { -1 } else { sa }) as u32,
        Alu32::Divu => a.checked_div(b).unwrap_or(u32::MAX),
        Alu32::Rem => sa.checked_rem(sb).unwrap_or(if sb == 0 { sa } else { 0 }) as u32,
        Alu32::Remu => a.checked_rem(b).unwrap_or(a),
    })
}

/// Whether a branch on `cond` is taken.
#[inline(always)]
fn taken(cond: Cond, a: u64, b: u64) -> bool {
    match cond {
        Cond::Eq => a == b,
        Cond::Ne => a != b,
        Cond::Lt => (a as i64) < (b as i64),
        Cond::Ge => (a as i64) >= (b as i64),
        Cond::Ltu => a < b,
        Cond::Geu => a >= b,
    }
}

/// Runs `loaded` against `view` with `gas`. See the [module documentation](self).
pub(super) fn run(loaded: &Loaded, view: &TxView<'_>, gas: u64) -> Execution {
    let Some(mut left) = gas.checked_sub(loaded.instantiation) else {
        return Execution {
            outcome: Outcome::OutOfGas,
            verified_witnesses: Vec::new(),
        };
    };
    let mut memory = Memory::new(&loaded.program);
    let mut regs = [0u64; 32];
    regs[2] = STACK_TOP; // sp
    let mut host = Host::new(view, &loaded.schedule);

    let stop = execute(loaded, &mut host, &mut regs, &mut memory, &mut left);
    let outcome = match stop {
        Stop::Exit(host::EXIT_ACCEPT) => Outcome::Accepted { gas: gas - left },
        Stop::Exit(code) => Outcome::Rejected {
            code,
            gas: gas - left,
        },
        Stop::Trap(trap) => Outcome::Trapped { trap },
        Stop::OutOfGas => Outcome::OutOfGas,
        Stop::StackExhausted => Outcome::StackExhausted,
    };
    Execution {
        outcome,
        verified_witnesses: host.into_verified(),
    }
}

/// The loop. Returns how the run stopped; `left` is the gas remaining when it did.
fn execute(
    loaded: &Loaded,
    host: &mut Host<'_>,
    regs: &mut [u64; 32],
    memory: &mut Memory,
    left: &mut u64,
) -> Stop {
    let code = loaded.program.instructions();
    let costs = &loaded.block_costs;
    let mut index = loaded.program.entry();

    loop {
        // A block entry: charge the block, from here to its end, or stop.
        let Some(&cost) = costs.get(index) else {
            return Stop::Trap(Trap::FellOffCode);
        };
        if let Err(stop) = charge(left, cost) {
            return stop;
        }

        // The block: straight-line instructions, then one control transfer.
        loop {
            let Some(&instr) = code.get(index) else {
                return Stop::Trap(Trap::FellOffCode);
            };
            match instr {
                Instr::Lui { rd, imm } => set(regs, rd, imm as u64),
                Instr::Auipc { rd, imm } => set(regs, rd, pc(index).wrapping_add(imm as u64)),
                Instr::OpImm { op, rd, rs1, imm } => {
                    set(regs, rd, alu(op, regs[usize::from(rs1)], imm as u64));
                }
                Instr::Op { op, rd, rs1, rs2 } => {
                    let value = alu(op, regs[usize::from(rs1)], regs[usize::from(rs2)]);
                    set(regs, rd, value);
                }
                Instr::OpImm32 { op, rd, rs1, imm } => {
                    set(regs, rd, alu32(op, regs[usize::from(rs1)], imm as u64));
                }
                Instr::Op32 { op, rd, rs1, rs2 } => {
                    let value = alu32(op, regs[usize::from(rs1)], regs[usize::from(rs2)]);
                    set(regs, rd, value);
                }
                Instr::Load {
                    width,
                    rd,
                    rs1,
                    imm,
                } => {
                    let addr = regs[usize::from(rs1)].wrapping_add(imm as u64);
                    let value = match width {
                        LoadWidth::B => memory.read::<1>(addr).map(|b| b[0] as i8 as u64),
                        LoadWidth::Bu => memory.read::<1>(addr).map(|b| u64::from(b[0])),
                        LoadWidth::H => {
                            memory.read::<2>(addr).map(|b| i16::from_le_bytes(b) as u64)
                        }
                        LoadWidth::Hu => memory
                            .read::<2>(addr)
                            .map(|b| u64::from(u16::from_le_bytes(b))),
                        LoadWidth::W => {
                            memory.read::<4>(addr).map(|b| i32::from_le_bytes(b) as u64)
                        }
                        LoadWidth::Wu => memory
                            .read::<4>(addr)
                            .map(|b| u64::from(u32::from_le_bytes(b))),
                        LoadWidth::D => memory.read::<8>(addr).map(u64::from_le_bytes),
                    };
                    match value {
                        Ok(value) => set(regs, rd, value),
                        Err(f) => return fault(f, index, addr),
                    }
                }
                Instr::Store {
                    width,
                    rs1,
                    rs2,
                    imm,
                } => {
                    let addr = regs[usize::from(rs1)].wrapping_add(imm as u64);
                    let value = regs[usize::from(rs2)];
                    let written = match width {
                        StoreWidth::B => memory.write(addr, [value as u8]),
                        StoreWidth::H => memory.write(addr, (value as u16).to_le_bytes()),
                        StoreWidth::W => memory.write(addr, (value as u32).to_le_bytes()),
                        StoreWidth::D => memory.write(addr, value.to_le_bytes()),
                    };
                    if let Err(f) = written {
                        return fault(f, index, addr);
                    }
                }

                // Control transfers: each sets `index` and ends the block.
                Instr::Jal { rd, offset } => {
                    set(regs, rd, pc(index) + 4);
                    index = direct_target(index, offset);
                    break;
                }
                Instr::Jalr { rd, rs1, imm } => {
                    // The target is read before rd is written: rd may be rs1.
                    let target = regs[usize::from(rs1)].wrapping_add(imm as u64) & !1;
                    let offset = target.wrapping_sub(CODE_BASE);
                    if offset % 4 != 0 || offset / 4 >= code.len() as u64 {
                        return Stop::Trap(Trap::BadJump {
                            pc: pc(index),
                            target,
                        });
                    }
                    set(regs, rd, pc(index) + 4);
                    index = (offset / 4) as usize;
                    break;
                }
                Instr::Branch {
                    cond,
                    rs1,
                    rs2,
                    offset,
                } => {
                    index = if taken(cond, regs[usize::from(rs1)], regs[usize::from(rs2)]) {
                        direct_target(index, offset)
                    } else {
                        index + 1
                    };
                    break;
                }
                Instr::Ecall => {
                    // The `ecall` was paid with its block; the function's own charge is the
                    // host's to take, before it acts (see `crate::host`).
                    if let Err(stop) = host.call(regs, memory, pc(index), left) {
                        return match stop {
                            HostStop::Exit(code) => Stop::Exit(code),
                            HostStop::Trap(trap) => Stop::Trap(trap),
                            HostStop::OutOfGas => Stop::OutOfGas,
                            HostStop::StackExhausted => Stop::StackExhausted,
                        };
                    }
                    index += 1;
                    break;
                }
            }
            index += 1;
        }
    }
}

/// Deducts `cost` from the gas remaining, or stops the run out of gas, deducting nothing.
#[inline(always)]
fn charge(left: &mut u64, cost: u64) -> Result<(), Stop> {
    if cost > *left {
        return Err(Stop::OutOfGas);
    }
    *left -= cost;
    Ok(())
}
