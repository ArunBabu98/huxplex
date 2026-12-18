//! RV64IM decoding: which 32-bit words are HuxVM instructions, and what each one names
//! ([profile](crate::profile), G4 plan D6).
//!
//! [`decode`] is an allowlist. It accepts exactly RV64I's integer instructions, the M extension
//! and `ecall`, in their standard encodings from the RISC-V unprivileged ISA (20191213), and
//! refuses every other word with an [`Illegal`] that names the class it belongs to. Refusal is
//! the default: a word is accepted only by an arm that names it, so an extension the ISA gains
//! later is refused without any change here.
//!
//! This module decides **validity only**. What an instruction does, and what it costs, are the
//! interpreter's and the gas schedule's (G4 · S3, S4). Immediates are decoded here, already
//! sign-extended, so that nothing downstream re-reads instruction bits.
//!
//! The decoding depends only on the word's major opcode (bits 6:0), `funct3` (bits 14:12) and
//! `funct7` (bits 31:25), plus, for `SYSTEM`, the whole word. `tests/profile.rs` checks it
//! against an independent transcription of the ISA's opcode tables over that whole space.

use std::fmt;

/// A register number, 0–31. `x0` always reads as zero, and writes to it are discarded.
pub type Reg = u8;

/// A decoded RV64IM instruction. Immediates and offsets are sign-extended to 64 bits.
///
/// The fields use the ISA's operand names: `rd` is the destination register, `rs1` and `rs2`
/// the sources, `imm` an immediate operand and `offset` a pc-relative byte offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instr {
    /// `lui`: `rd = imm`, where `imm` is the upper 20 bits, shifted left 12, sign-extended.
    Lui {
        /// Destination register.
        rd: Reg,
        /// The value written: a multiple of 4096 in `[-2^31, 2^31)`.
        imm: i64,
    },
    /// `auipc`: `rd = pc + imm`, with `imm` as for [`Instr::Lui`].
    Auipc {
        /// Destination register.
        rd: Reg,
        /// The offset added to this instruction's address.
        imm: i64,
    },
    /// `jal`: `rd = pc + 4; pc += offset`. A direct jump: its target is checked at deploy.
    Jal {
        /// Register that receives the return address.
        rd: Reg,
        /// Byte offset from this instruction: even, in `[-2^20, 2^20)`.
        offset: i64,
    },
    /// `jalr`: `t = (rs1 + imm) & !1; rd = pc + 4; pc = t`. An indirect jump: its target is
    /// computed, so it is checked when it executes.
    Jalr {
        /// Register that receives the return address.
        rd: Reg,
        /// Base register.
        rs1: Reg,
        /// Byte offset added to the base, in `[-2048, 2048)`.
        imm: i64,
    },
    /// A conditional branch: `if cond(rs1, rs2) { pc += offset }`. Direct: checked at deploy.
    Branch {
        /// The comparison.
        cond: Cond,
        /// First operand.
        rs1: Reg,
        /// Second operand.
        rs2: Reg,
        /// Byte offset from this instruction: even, in `[-4096, 4096)`.
        offset: i64,
    },
    /// A load: `rd = extend(memory[rs1 + imm])`.
    Load {
        /// How many bytes, and how they are extended to 64 bits.
        width: LoadWidth,
        /// Destination register.
        rd: Reg,
        /// Base register.
        rs1: Reg,
        /// Byte offset added to the base, in `[-2048, 2048)`.
        imm: i64,
    },
    /// A store: `memory[rs1 + imm] = low bytes of rs2`.
    Store {
        /// How many bytes.
        width: StoreWidth,
        /// Base register.
        rs1: Reg,
        /// The register stored.
        rs2: Reg,
        /// Byte offset added to the base, in `[-2048, 2048)`.
        imm: i64,
    },
    /// A 64-bit operation with an immediate: `rd = op(rs1, imm)`.
    OpImm {
        /// The operation: one of `add`, `slt`, `sltu`, `xor`, `or`, `and`, `sll`, `srl`, `sra`.
        op: Alu,
        /// Destination register.
        rd: Reg,
        /// Source register.
        rs1: Reg,
        /// The immediate, in `[-2048, 2048)`; for a shift, the amount, in `[0, 64)`.
        imm: i64,
    },
    /// A 64-bit operation on two registers: `rd = op(rs1, rs2)`.
    Op {
        /// The operation.
        op: Alu,
        /// Destination register.
        rd: Reg,
        /// First source register.
        rs1: Reg,
        /// Second source register.
        rs2: Reg,
    },
    /// A 32-bit operation with an immediate, result sign-extended: `rd = op32(rs1, imm)`.
    OpImm32 {
        /// The operation: one of `add`, `sll`, `srl`, `sra`.
        op: Alu32,
        /// Destination register.
        rd: Reg,
        /// Source register.
        rs1: Reg,
        /// The immediate, in `[-2048, 2048)`; for a shift, the amount, in `[0, 32)`.
        imm: i64,
    },
    /// A 32-bit operation on two registers, result sign-extended: `rd = op32(rs1, rs2)`.
    Op32 {
        /// The operation.
        op: Alu32,
        /// Destination register.
        rd: Reg,
        /// First source register.
        rs1: Reg,
        /// Second source register.
        rs2: Reg,
    },
    /// `ecall`: a host call. The function id is in `a7`, arguments in `a0`–`a5` (plan D9).
    Ecall,
}

/// A branch condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    /// `beq`: equal.
    Eq,
    /// `bne`: not equal.
    Ne,
    /// `blt`: less than, signed.
    Lt,
    /// `bge`: greater or equal, signed.
    Ge,
    /// `bltu`: less than, unsigned.
    Ltu,
    /// `bgeu`: greater or equal, unsigned.
    Geu,
}

/// A load's width and extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadWidth {
    /// `lb`: 8 bits, sign-extended.
    B,
    /// `lh`: 16 bits, sign-extended.
    H,
    /// `lw`: 32 bits, sign-extended.
    W,
    /// `ld`: 64 bits.
    D,
    /// `lbu`: 8 bits, zero-extended.
    Bu,
    /// `lhu`: 16 bits, zero-extended.
    Hu,
    /// `lwu`: 32 bits, zero-extended.
    Wu,
}

/// A store's width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreWidth {
    /// `sb`: 8 bits.
    B,
    /// `sh`: 16 bits.
    H,
    /// `sw`: 32 bits.
    W,
    /// `sd`: 64 bits.
    D,
}

/// A 64-bit operation: RV64I's `OP` and `OP-IMM`, and the M extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alu {
    /// `add`/`addi`.
    Add,
    /// `sub`.
    Sub,
    /// `sll`/`slli`: shift left logical.
    Sll,
    /// `slt`/`slti`: set if less than, signed.
    Slt,
    /// `sltu`/`sltiu`: set if less than, unsigned.
    Sltu,
    /// `xor`/`xori`.
    Xor,
    /// `srl`/`srli`: shift right logical.
    Srl,
    /// `sra`/`srai`: shift right arithmetic.
    Sra,
    /// `or`/`ori`.
    Or,
    /// `and`/`andi`.
    And,
    /// `mul`: the low 64 bits of the product.
    Mul,
    /// `mulh`: the high 64 bits, signed × signed.
    Mulh,
    /// `mulhsu`: the high 64 bits, signed × unsigned.
    Mulhsu,
    /// `mulhu`: the high 64 bits, unsigned × unsigned.
    Mulhu,
    /// `div`: signed division.
    Div,
    /// `divu`: unsigned division.
    Divu,
    /// `rem`: signed remainder.
    Rem,
    /// `remu`: unsigned remainder.
    Remu,
}

/// A 32-bit operation (`OP-32`, `OP-IMM-32`): computed on the low 32 bits of each operand, the
/// result sign-extended to 64 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alu32 {
    /// `addw`/`addiw`.
    Add,
    /// `subw`.
    Sub,
    /// `sllw`/`slliw`.
    Sll,
    /// `srlw`/`srliw`.
    Srl,
    /// `sraw`/`sraiw`.
    Sra,
    /// `mulw`.
    Mul,
    /// `divw`.
    Div,
    /// `divuw`.
    Divu,
    /// `remw`.
    Rem,
    /// `remuw`.
    Remu,
}

/// Why a word is not a HuxVM instruction: the class of encoding it belongs to.
///
/// The classes follow the ISA's opcode map, so a refusal says *which* extension or feature a
/// program tried to use, the information an author needs to fix a build (spike report §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Illegal {
    /// The low two bits are not `0b11`: a 16-bit compressed instruction (the C extension).
    Compressed,
    /// The low five bits are `0b11111`: an encoding longer than 32 bits.
    LongEncoding,
    /// The `AMO` opcode: atomics (the A extension).
    Atomic,
    /// The floating-point opcodes (`LOAD-FP`, `STORE-FP`, `OP-FP`, the fused multiply-adds): F,
    /// D, Q and Zfh. The V extension's loads and stores share `LOAD-FP` and `STORE-FP`, and are
    /// refused under this name too.
    Float,
    /// The `OP-V` opcode: vectors (the V extension).
    Vector,
    /// The `MISC-MEM` opcode: `fence`, `fence.i` and the cache-management instructions.
    Fence,
    /// A `SYSTEM` encoding with a non-zero `funct3` other than 4: a CSR instruction (Zicsr).
    /// CSRs include the counters, so this is also how a read of the clock (`rdtime`) or of the
    /// cycle count (`rdcycle`) is refused.
    Csr,
    /// `ebreak`: a breakpoint, which has no meaning without a debugger.
    Ebreak,
    /// Any other `SYSTEM` encoding: privileged instructions (`mret`, `wfi`, `sfence.vma`, …),
    /// the hypervisor's loads and stores, and reserved encodings.
    System,
    /// A major opcode RV64IM does not use: the custom opcodes and the reserved ones.
    Opcode,
    /// An RV64IM opcode whose function fields name nothing in RV64IM: another extension's
    /// instruction (such as B's `andn` or Zicond's `czero`), or a reserved encoding.
    Function,
}

impl Illegal {
    /// A short, stable name for the class, used in refusals and the HuxVM spec.
    pub const fn name(self) -> &'static str {
        match self {
            Illegal::Compressed => "compressed (C extension)",
            Illegal::LongEncoding => "longer than 32 bits",
            Illegal::Atomic => "atomic (A extension)",
            Illegal::Float => "floating point (F, D, Q, Zfh) or vector memory access",
            Illegal::Vector => "vector (V extension)",
            Illegal::Fence => "fence",
            Illegal::Csr => "CSR access (Zicsr), including counters and the clock",
            Illegal::Ebreak => "ebreak",
            Illegal::System => "privileged or reserved system instruction",
            Illegal::Opcode => "custom or reserved opcode",
            Illegal::Function => "not an RV64IM instruction (another extension, or reserved)",
        }
    }
}

impl fmt::Display for Illegal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The one `ecall` encoding: every field zero but the opcode.
pub const ECALL: u32 = 0x0000_0073;
/// The one `ebreak` encoding.
pub const EBREAK: u32 = 0x0010_0073;

/// Decodes one little-endian 32-bit word, or names the class of encoding that refuses it.
pub fn decode(word: u32) -> Result<Instr, Illegal> {
    if word & 0b11 != 0b11 {
        return Err(Illegal::Compressed);
    }
    if word & 0b1_1111 == 0b1_1111 {
        return Err(Illegal::LongEncoding);
    }

    let opcode = word & 0x7F;
    let rd = field(word, 7, 5) as Reg;
    let funct3 = field(word, 12, 3);
    let rs1 = field(word, 15, 5) as Reg;
    let rs2 = field(word, 20, 5) as Reg;
    let funct7 = field(word, 25, 7);

    Ok(match opcode {
        0x37 => Instr::Lui {
            rd,
            imm: imm_u(word),
        },
        0x17 => Instr::Auipc {
            rd,
            imm: imm_u(word),
        },
        0x6F => Instr::Jal {
            rd,
            offset: imm_j(word),
        },
        0x67 => match funct3 {
            0 => Instr::Jalr {
                rd,
                rs1,
                imm: imm_i(word),
            },
            _ => return Err(Illegal::Function),
        },
        0x63 => {
            let cond = match funct3 {
                0 => Cond::Eq,
                1 => Cond::Ne,
                4 => Cond::Lt,
                5 => Cond::Ge,
                6 => Cond::Ltu,
                7 => Cond::Geu,
                _ => return Err(Illegal::Function),
            };
            Instr::Branch {
                cond,
                rs1,
                rs2,
                offset: imm_b(word),
            }
        }
        0x03 => {
            let width = match funct3 {
                0 => LoadWidth::B,
                1 => LoadWidth::H,
                2 => LoadWidth::W,
                3 => LoadWidth::D,
                4 => LoadWidth::Bu,
                5 => LoadWidth::Hu,
                6 => LoadWidth::Wu,
                _ => return Err(Illegal::Function),
            };
            Instr::Load {
                width,
                rd,
                rs1,
                imm: imm_i(word),
            }
        }
        0x23 => {
            let width = match funct3 {
                0 => StoreWidth::B,
                1 => StoreWidth::H,
                2 => StoreWidth::W,
                3 => StoreWidth::D,
                _ => return Err(Illegal::Function),
            };
            Instr::Store {
                width,
                rs1,
                rs2,
                imm: imm_s(word),
            }
        }
        0x13 => {
            // RV64's immediate shifts take a 6-bit amount (bits 25:20), so the selector is
            // bits 31:26: zero for a logical shift, 0b010000 for an arithmetic one.
            let shamt = i64::from(field(word, 20, 6));
            let funct6 = field(word, 26, 6);
            let (op, imm) = match (funct3, funct6) {
                (0, _) => (Alu::Add, imm_i(word)),
                (2, _) => (Alu::Slt, imm_i(word)),
                (3, _) => (Alu::Sltu, imm_i(word)),
                (4, _) => (Alu::Xor, imm_i(word)),
                (6, _) => (Alu::Or, imm_i(word)),
                (7, _) => (Alu::And, imm_i(word)),
                (1, 0x00) => (Alu::Sll, shamt),
                (5, 0x00) => (Alu::Srl, shamt),
                (5, 0x10) => (Alu::Sra, shamt),
                _ => return Err(Illegal::Function),
            };
            Instr::OpImm { op, rd, rs1, imm }
        }
        0x1B => {
            // The 32-bit immediate shifts take a 5-bit amount (bits 24:20), so the selector is
            // all of funct7.
            let shamt = i64::from(field(word, 20, 5));
            let (op, imm) = match (funct3, funct7) {
                (0, _) => (Alu32::Add, imm_i(word)),
                (1, 0x00) => (Alu32::Sll, shamt),
                (5, 0x00) => (Alu32::Srl, shamt),
                (5, 0x20) => (Alu32::Sra, shamt),
                _ => return Err(Illegal::Function),
            };
            Instr::OpImm32 { op, rd, rs1, imm }
        }
        0x33 => {
            let op = match (funct7, funct3) {
                (0x00, 0) => Alu::Add,
                (0x20, 0) => Alu::Sub,
                (0x00, 1) => Alu::Sll,
                (0x00, 2) => Alu::Slt,
                (0x00, 3) => Alu::Sltu,
                (0x00, 4) => Alu::Xor,
                (0x00, 5) => Alu::Srl,
                (0x20, 5) => Alu::Sra,
                (0x00, 6) => Alu::Or,
                (0x00, 7) => Alu::And,
                (0x01, 0) => Alu::Mul,
                (0x01, 1) => Alu::Mulh,
                (0x01, 2) => Alu::Mulhsu,
                (0x01, 3) => Alu::Mulhu,
                (0x01, 4) => Alu::Div,
                (0x01, 5) => Alu::Divu,
                (0x01, 6) => Alu::Rem,
                (0x01, 7) => Alu::Remu,
                _ => return Err(Illegal::Function),
            };
            Instr::Op { op, rd, rs1, rs2 }
        }
        0x3B => {
            let op = match (funct7, funct3) {
                (0x00, 0) => Alu32::Add,
                (0x20, 0) => Alu32::Sub,
                (0x00, 1) => Alu32::Sll,
                (0x00, 5) => Alu32::Srl,
                (0x20, 5) => Alu32::Sra,
                (0x01, 0) => Alu32::Mul,
                (0x01, 4) => Alu32::Div,
                (0x01, 5) => Alu32::Divu,
                (0x01, 6) => Alu32::Rem,
                (0x01, 7) => Alu32::Remu,
                _ => return Err(Illegal::Function),
            };
            Instr::Op32 { op, rd, rs1, rs2 }
        }
        // SYSTEM: `ecall` is exactly one word. Everything else sharing the opcode is refused,
        // each class by its own name.
        0x73 => {
            return match (word, funct3) {
                (ECALL, _) => Ok(Instr::Ecall),
                (EBREAK, _) => Err(Illegal::Ebreak),
                (_, 0 | 4) => Err(Illegal::System),
                _ => Err(Illegal::Csr),
            };
        }
        0x2F => return Err(Illegal::Atomic),
        0x07 | 0x27 | 0x43 | 0x47 | 0x4B | 0x4F | 0x53 => return Err(Illegal::Float),
        0x57 => return Err(Illegal::Vector),
        0x0F => return Err(Illegal::Fence),
        _ => return Err(Illegal::Opcode),
    })
}

/// `len` bits of `word` starting at bit `at`.
const fn field(word: u32, at: u32, len: u32) -> u32 {
    (word >> at) & ((1 << len) - 1)
}

/// The I-type immediate: bits 31:20, sign-extended.
fn imm_i(word: u32) -> i64 {
    i64::from((word as i32) >> 20)
}

/// The S-type immediate: bits 31:25 and 11:7, sign-extended.
fn imm_s(word: u32) -> i64 {
    i64::from(((word as i32) >> 25) << 5) | i64::from(field(word, 7, 5))
}

/// The B-type offset: bits 31, 7, 30:25 and 11:8 as offset bits 12, 11, 10:5 and 4:1.
fn imm_b(word: u32) -> i64 {
    i64::from(((word as i32) >> 31) << 12)
        | i64::from(field(word, 7, 1) << 11)
        | i64::from(field(word, 25, 6) << 5)
        | i64::from(field(word, 8, 4) << 1)
}

/// The U-type immediate: bits 31:12 in place, sign-extended from bit 31.
fn imm_u(word: u32) -> i64 {
    i64::from((word & 0xFFFF_F000) as i32)
}

/// The J-type offset: bits 31, 19:12, 20 and 30:21 as offset bits 20, 19:12, 11 and 10:1.
fn imm_j(word: u32) -> i64 {
    i64::from(((word as i32) >> 31) << 20)
        | i64::from(field(word, 12, 8) << 12)
        | i64::from(field(word, 20, 1) << 11)
        | i64::from(field(word, 21, 10) << 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encodings produced by a standard assembler (GNU `as`, `-march=rv64im`), decoded to what
    /// the ISA says they mean. The immediates exercise every format's sign extension.
    #[test]
    fn standard_encodings_decode_to_their_meaning() {
        let cases: &[(u32, Instr)] = &[
            (0x0000_0073, Instr::Ecall),
            // addi a0, zero, 1
            (
                0x0010_0513,
                Instr::OpImm {
                    op: Alu::Add,
                    rd: 10,
                    rs1: 0,
                    imm: 1,
                },
            ),
            // addi a0, a0, -1
            (
                0xFFF5_0513,
                Instr::OpImm {
                    op: Alu::Add,
                    rd: 10,
                    rs1: 10,
                    imm: -1,
                },
            ),
            // ret = jalr zero, 0(ra)
            (
                0x0000_8067,
                Instr::Jalr {
                    rd: 0,
                    rs1: 1,
                    imm: 0,
                },
            ),
            // j . = jal zero, 0
            (0x0000_006F, Instr::Jal { rd: 0, offset: 0 }),
            // jal ra, -2048
            (
                0x801F_F0EF,
                Instr::Jal {
                    rd: 1,
                    offset: -2048,
                },
            ),
            // beq zero, zero, -4
            (
                0xFE00_0EE3,
                Instr::Branch {
                    cond: Cond::Eq,
                    rs1: 0,
                    rs2: 0,
                    offset: -4,
                },
            ),
            // sd ra, 8(sp)
            (
                0x0011_3423,
                Instr::Store {
                    width: StoreWidth::D,
                    rs1: 2,
                    rs2: 1,
                    imm: 8,
                },
            ),
            // sw a0, -4(sp)
            (
                0xFEA1_2E23,
                Instr::Store {
                    width: StoreWidth::W,
                    rs1: 2,
                    rs2: 10,
                    imm: -4,
                },
            ),
            // lbu a0, 0(a1)
            (
                0x0005_C503,
                Instr::Load {
                    width: LoadWidth::Bu,
                    rd: 10,
                    rs1: 11,
                    imm: 0,
                },
            ),
            // mul a0, a0, a1
            (
                0x02B5_0533,
                Instr::Op {
                    op: Alu::Mul,
                    rd: 10,
                    rs1: 10,
                    rs2: 11,
                },
            ),
            // sub a0, a0, a1
            (
                0x40B5_0533,
                Instr::Op {
                    op: Alu::Sub,
                    rd: 10,
                    rs1: 10,
                    rs2: 11,
                },
            ),
            // srai a0, a0, 63
            (
                0x43F5_5513,
                Instr::OpImm {
                    op: Alu::Sra,
                    rd: 10,
                    rs1: 10,
                    imm: 63,
                },
            ),
            // slli a0, zero, 32: bit 25 is the shift amount's sixth bit on RV64
            (
                0x0200_1513,
                Instr::OpImm {
                    op: Alu::Sll,
                    rd: 10,
                    rs1: 0,
                    imm: 32,
                },
            ),
            // sraiw a0, a0, 31
            (
                0x41F5_551B,
                Instr::OpImm32 {
                    op: Alu32::Sra,
                    rd: 10,
                    rs1: 10,
                    imm: 31,
                },
            ),
            // remuw a0, a0, a1
            (
                0x02B5_753B,
                Instr::Op32 {
                    op: Alu32::Remu,
                    rd: 10,
                    rs1: 10,
                    rs2: 11,
                },
            ),
            // lui a0, 0x80000: sign-extends on RV64
            (
                0x8000_0537,
                Instr::Lui {
                    rd: 10,
                    imm: -0x8000_0000,
                },
            ),
            // auipc t0, 0x1
            (0x0000_1297, Instr::Auipc { rd: 5, imm: 0x1000 }),
        ];
        for &(word, instr) in cases {
            assert_eq!(decode(word), Ok(instr), "{word:#010x}");
        }
    }

    /// One standard encoding of each refused class, refused under that class's name.
    #[test]
    fn each_refused_class_is_named() {
        let cases: &[(u32, Illegal, &str)] = &[
            (0x0000_0001, Illegal::Compressed, "c.nop"),
            (
                0x0000_001F,
                Illegal::LongEncoding,
                "a 48-bit encoding's first parcel",
            ),
            (0x1005_252F, Illegal::Atomic, "lr.w a0, (a0)"),
            (0x0000_2007, Illegal::Float, "flw f0, 0(zero)"),
            (0x02B5_7553, Illegal::Float, "fadd.d fa0, fa0, fa1"),
            (0x0200_0057, Illegal::Vector, "vadd.vv v0, v0, v0"),
            (0x0FF0_000F, Illegal::Fence, "fence"),
            (0x0000_100F, Illegal::Fence, "fence.i"),
            (0xC010_2573, Illegal::Csr, "rdtime a0"),
            (0xC000_2573, Illegal::Csr, "rdcycle a0"),
            (EBREAK, Illegal::Ebreak, "ebreak"),
            (0x3020_0073, Illegal::System, "mret"),
            (0x1050_0073, Illegal::System, "wfi"),
            (0x0000_000B, Illegal::Opcode, "custom-0"),
            (0x40B5_7533, Illegal::Function, "andn a0, a0, a1 (B)"),
            (0x0000_7003, Illegal::Function, "a load with funct3 7"),
            (0x0000_1067, Illegal::Function, "jalr with funct3 1"),
            (0x0400_1513, Illegal::Function, "slli with bit 26 set"),
        ];
        for &(word, class, what) in cases {
            assert_eq!(decode(word), Err(class), "{what}: {word:#010x}");
        }
    }
}
