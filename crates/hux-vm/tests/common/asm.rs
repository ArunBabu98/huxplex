//! A small RV64IM assembler for the tests (G4 plan D16): exact control of every instruction,
//! with no cross-compiler in the loop.
//!
//! It is a builder, not a text parser. Each method appends one instruction (or, for `li`, the
//! standard sequence) and returns `&mut Self` for chaining. Branch and jump targets are labels,
//! resolved by [`Asm::build`]. Encodings follow the RISC-V unprivileged ISA's instruction
//! formats. `tests/assembler.rs` checks them against encodings from a standard assembler, and
//! against the decoder.
//!
//! It panics on misuse (an undefined label, an immediate out of range), because it only runs in
//! tests. It is never on the deploy or execution path.

use std::collections::HashMap;

use hux_vm::{
    container,
    isa::{Alu, Alu32, Cond, ECALL, Instr, LoadWidth, Reg, StoreWidth},
    profile::DATA_BASE,
};

/// Register names in the standard ABI.
pub mod reg {
    use hux_vm::isa::Reg;

    pub const ZERO: Reg = 0;
    pub const RA: Reg = 1;
    pub const SP: Reg = 2;
    pub const T0: Reg = 5;
    pub const T1: Reg = 6;
    pub const T2: Reg = 7;
    pub const S0: Reg = 8;
    pub const S1: Reg = 9;
    pub const A0: Reg = 10;
    pub const A1: Reg = 11;
    pub const A2: Reg = 12;
    pub const A3: Reg = 13;
    pub const A4: Reg = 14;
    pub const A5: Reg = 15;
    pub const A6: Reg = 16;
    pub const A7: Reg = 17;
    pub const T3: Reg = 28;
    pub const T4: Reg = 29;
    pub const T5: Reg = 30;
    pub const T6: Reg = 31;
}

/// The default stack: 64 KiB.
pub const DEFAULT_STACK: u32 = 64 * 1024;

/// What a label reference patches.
#[derive(Clone, Copy)]
enum Fixup {
    Branch,
    Jal,
}

/// A program being assembled.
#[derive(Clone)]
pub struct Asm {
    words: Vec<u32>,
    labels: HashMap<String, usize>,
    fixups: Vec<(usize, String, Fixup)>,
    data: Vec<u8>,
    bss_len: u32,
    stack_len: u32,
}

impl Default for Asm {
    fn default() -> Self {
        Self::new()
    }
}

/// R-type: `funct7 ‖ rs2 ‖ rs1 ‖ funct3 ‖ rd ‖ opcode`.
pub fn r(funct7: u32, rs2: Reg, rs1: Reg, funct3: u32, rd: Reg, opcode: u32) -> u32 {
    funct7 << 25
        | u32::from(rs2) << 20
        | u32::from(rs1) << 15
        | funct3 << 12
        | u32::from(rd) << 7
        | opcode
}

/// I-type, with a signed 12-bit immediate.
pub fn i(imm: i64, rs1: Reg, funct3: u32, rd: Reg, opcode: u32) -> u32 {
    assert!(
        (-2048..2048).contains(&imm),
        "I-immediate {imm} out of range"
    );
    ((imm as u32) & 0xFFF) << 20 | u32::from(rs1) << 15 | funct3 << 12 | u32::from(rd) << 7 | opcode
}

/// S-type: a store, with a signed 12-bit immediate split around `rs2`/`rs1`.
pub fn s(imm: i64, rs2: Reg, rs1: Reg, funct3: u32) -> u32 {
    assert!(
        (-2048..2048).contains(&imm),
        "S-immediate {imm} out of range"
    );
    let imm = imm as u32;
    ((imm >> 5) & 0x7F) << 25
        | u32::from(rs2) << 20
        | u32::from(rs1) << 15
        | funct3 << 12
        | (imm & 0x1F) << 7
        | 0x23
}

/// B-type: a branch, with an even offset in `[-4096, 4096)`.
pub fn b(offset: i64, rs2: Reg, rs1: Reg, funct3: u32) -> u32 {
    assert!(
        (-4096..4096).contains(&offset) && offset % 2 == 0,
        "B-offset {offset} out of range"
    );
    let imm = offset as u32;
    ((imm >> 12) & 1) << 31
        | ((imm >> 5) & 0x3F) << 25
        | u32::from(rs2) << 20
        | u32::from(rs1) << 15
        | funct3 << 12
        | ((imm >> 1) & 0xF) << 8
        | ((imm >> 11) & 1) << 7
        | 0x63
}

/// J-type: `jal`, with an even offset in `[-2^20, 2^20)`.
pub fn j(offset: i64, rd: Reg) -> u32 {
    assert!(
        (-(1 << 20)..(1 << 20)).contains(&offset) && offset % 2 == 0,
        "J-offset {offset} out of range"
    );
    let imm = offset as u32;
    ((imm >> 20) & 1) << 31
        | ((imm >> 1) & 0x3FF) << 21
        | ((imm >> 11) & 1) << 20
        | ((imm >> 12) & 0xFF) << 12
        | u32::from(rd) << 7
        | 0x6F
}

/// Encodes a decoded instruction: the inverse of [`hux_vm::isa::decode`] on every word it
/// accepts. Written from the ISA's format tables and the methods below, never from the decoder,
/// so a round trip checks one against the other.
pub fn encode(instr: Instr) -> u32 {
    let mut a = Asm::new();
    match instr {
        Instr::Lui { rd, imm } => a.lui(rd, (imm >> 12) & 0xF_FFFF),
        Instr::Auipc { rd, imm } => a.auipc(rd, (imm >> 12) & 0xF_FFFF),
        Instr::Jal { rd, offset } => return j(offset, rd),
        Instr::Jalr { rd, rs1, imm } => a.jalr(rd, rs1, imm),
        Instr::Branch {
            cond,
            rs1,
            rs2,
            offset,
        } => {
            let funct3 = match cond {
                Cond::Eq => 0,
                Cond::Ne => 1,
                Cond::Lt => 4,
                Cond::Ge => 5,
                Cond::Ltu => 6,
                Cond::Geu => 7,
            };
            return b(offset, rs2, rs1, funct3);
        }
        Instr::Load {
            width,
            rd,
            rs1,
            imm,
        } => {
            let funct3 = match width {
                LoadWidth::B => 0,
                LoadWidth::H => 1,
                LoadWidth::W => 2,
                LoadWidth::D => 3,
                LoadWidth::Bu => 4,
                LoadWidth::Hu => 5,
                LoadWidth::Wu => 6,
            };
            a.load(funct3, rd, rs1, imm)
        }
        Instr::Store {
            width,
            rs1,
            rs2,
            imm,
        } => {
            let funct3 = match width {
                StoreWidth::B => 0,
                StoreWidth::H => 1,
                StoreWidth::W => 2,
                StoreWidth::D => 3,
            };
            a.store(funct3, rs2, rs1, imm)
        }
        Instr::OpImm { op, rd, rs1, imm } => a.op_imm(op, rd, rs1, imm),
        Instr::Op { op, rd, rs1, rs2 } => a.op(op, rd, rs1, rs2),
        Instr::OpImm32 { op, rd, rs1, imm } => a.op_imm32(op, rd, rs1, imm),
        Instr::Op32 { op, rd, rs1, rs2 } => a.op32(op, rd, rs1, rs2),
        Instr::Ecall => a.ecall(),
    };
    a.words[0]
}

impl Asm {
    /// An empty program with the default stack and no data.
    pub fn new() -> Self {
        Self {
            words: Vec::new(),
            labels: HashMap::new(),
            fixups: Vec::new(),
            data: Vec::new(),
            bss_len: 0,
            stack_len: DEFAULT_STACK,
        }
    }

    /// Appends a raw 32-bit word, valid or not: for testing refusals.
    pub fn word(&mut self, w: u32) -> &mut Self {
        self.words.push(w);
        self
    }

    /// The number of instructions emitted so far: the index the next one will have.
    pub fn len(&self) -> usize {
        self.words.len()
    }

    /// Whether no instruction has been emitted yet.
    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// Defines `name` at the next instruction.
    pub fn label(&mut self, name: &str) -> &mut Self {
        let previous = self.labels.insert(name.to_owned(), self.words.len());
        assert!(previous.is_none(), "label {name} defined twice");
        self
    }

    /// Sets the stack size.
    pub fn stack(&mut self, len: u32) -> &mut Self {
        self.stack_len = len;
        self
    }

    /// Sets the zeroed bytes after the data.
    pub fn bss(&mut self, len: u32) -> &mut Self {
        self.bss_len = len;
        self
    }

    /// Appends initialised data; returns its address.
    pub fn data(&mut self, bytes: &[u8]) -> u64 {
        let addr = DATA_BASE + self.data.len() as u64;
        self.data.extend_from_slice(bytes);
        addr
    }

    /// `rd = op(rs1, rs2)` for any 64-bit operation.
    pub fn op(&mut self, op: Alu, rd: Reg, rs1: Reg, rs2: Reg) -> &mut Self {
        let (funct7, funct3) = match op {
            Alu::Add => (0, 0),
            Alu::Sub => (0x20, 0),
            Alu::Sll => (0, 1),
            Alu::Slt => (0, 2),
            Alu::Sltu => (0, 3),
            Alu::Xor => (0, 4),
            Alu::Srl => (0, 5),
            Alu::Sra => (0x20, 5),
            Alu::Or => (0, 6),
            Alu::And => (0, 7),
            Alu::Mul => (1, 0),
            Alu::Mulh => (1, 1),
            Alu::Mulhsu => (1, 2),
            Alu::Mulhu => (1, 3),
            Alu::Div => (1, 4),
            Alu::Divu => (1, 5),
            Alu::Rem => (1, 6),
            Alu::Remu => (1, 7),
        };
        self.word(r(funct7, rs2, rs1, funct3, rd, 0x33))
    }

    /// `rd = op32(rs1, rs2)`, sign-extended.
    pub fn op32(&mut self, op: Alu32, rd: Reg, rs1: Reg, rs2: Reg) -> &mut Self {
        let (funct7, funct3) = match op {
            Alu32::Add => (0, 0),
            Alu32::Sub => (0x20, 0),
            Alu32::Sll => (0, 1),
            Alu32::Srl => (0, 5),
            Alu32::Sra => (0x20, 5),
            Alu32::Mul => (1, 0),
            Alu32::Div => (1, 4),
            Alu32::Divu => (1, 5),
            Alu32::Rem => (1, 6),
            Alu32::Remu => (1, 7),
        };
        self.word(r(funct7, rs2, rs1, funct3, rd, 0x3B))
    }

    /// `rd = op(rs1, imm)` for an operation with an immediate form; shifts take `0..64`.
    ///
    /// # Panics
    ///
    /// For an operation with no immediate form (`sub`, the M extension).
    pub fn op_imm(&mut self, op: Alu, rd: Reg, rs1: Reg, imm: i64) -> &mut Self {
        let funct3 = match op {
            Alu::Add => 0,
            Alu::Slt => 2,
            Alu::Sltu => 3,
            Alu::Xor => 4,
            Alu::Or => 6,
            Alu::And => 7,
            Alu::Sll | Alu::Srl | Alu::Sra => {
                // A 6-bit shift amount, with the selector in bits 31:26.
                assert!((0..64).contains(&imm), "shift amount {imm} out of range");
                let (funct6, funct3) = match op {
                    Alu::Sll => (0x00, 1),
                    Alu::Srl => (0x00, 5),
                    _ => (0x10, 5),
                };
                let field = funct6 << 6 | imm as u32;
                let w =
                    field << 20 | u32::from(rs1) << 15 | funct3 << 12 | u32::from(rd) << 7 | 0x13;
                return self.word(w);
            }
            other => panic!("{other:?} has no immediate form"),
        };
        self.word(i(imm, rs1, funct3, rd, 0x13))
    }

    /// `rd = op32(rs1, imm)` for `addiw`, `slliw`, `srliw`, `sraiw`.
    ///
    /// # Panics
    ///
    /// For any other operation.
    pub fn op_imm32(&mut self, op: Alu32, rd: Reg, rs1: Reg, imm: i64) -> &mut Self {
        match op {
            Alu32::Add => self.word(i(imm, rs1, 0, rd, 0x1B)),
            Alu32::Sll | Alu32::Srl | Alu32::Sra => {
                assert!((0..32).contains(&imm), "shift amount {imm} out of range");
                let (funct7, funct3) = match op {
                    Alu32::Sll => (0x00, 1),
                    Alu32::Srl => (0x00, 5),
                    _ => (0x20, 5),
                };
                self.word(r(funct7, imm as Reg, rs1, funct3, rd, 0x1B))
            }
            other => panic!("{other:?} has no immediate form"),
        }
    }

    /// `rd = rs1 + imm`.
    pub fn addi(&mut self, rd: Reg, rs1: Reg, imm: i64) -> &mut Self {
        self.op_imm(Alu::Add, rd, rs1, imm)
    }

    /// `rd = rs1 + rs2`.
    pub fn add(&mut self, rd: Reg, rs1: Reg, rs2: Reg) -> &mut Self {
        self.op(Alu::Add, rd, rs1, rs2)
    }

    /// `rd = rs`.
    pub fn mv(&mut self, rd: Reg, rs: Reg) -> &mut Self {
        self.addi(rd, rs, 0)
    }

    /// `rd = imm20 << 12`, sign-extended.
    pub fn lui(&mut self, rd: Reg, imm20: i64) -> &mut Self {
        assert!(
            (-(1 << 19)..(1 << 20)).contains(&imm20),
            "U-immediate {imm20} out of range"
        );
        self.word(((imm20 as u32) & 0xF_FFFF) << 12 | u32::from(rd) << 7 | 0x37)
    }

    /// `rd = pc + (imm20 << 12)`.
    pub fn auipc(&mut self, rd: Reg, imm20: i64) -> &mut Self {
        assert!(
            (-(1 << 19)..(1 << 20)).contains(&imm20),
            "U-immediate {imm20} out of range"
        );
        self.word(((imm20 as u32) & 0xF_FFFF) << 12 | u32::from(rd) << 7 | 0x17)
    }

    /// Loads any 64-bit constant, with the standard `lui`/`addiw`/`slli`/`addi` sequence.
    pub fn li(&mut self, rd: Reg, value: i64) -> &mut Self {
        if (-2048..2048).contains(&value) {
            return self.addi(rd, reg::ZERO, value);
        }
        if i32::try_from(value).is_ok() {
            // lui + addiw: addiw works modulo 2^32, so the carry from a negative low part is
            // absorbed even when the rounded upper part reaches 2^31.
            let lo = (value << 52) >> 52;
            let hi = ((value - lo) >> 12) & 0xF_FFFF;
            self.lui(rd, hi);
            if lo != 0 {
                self.op_imm32(Alu32::Add, rd, rd, lo);
            }
            return self;
        }
        // Exact modulo 2^64: `value - lo` may wrap (for example at i64::MAX), and the
        // `slli`/`addi` below wrap back by the same amount.
        let lo = (value << 52) >> 52;
        self.li(rd, value.wrapping_sub(lo) >> 12);
        self.op_imm(Alu::Sll, rd, rd, 12);
        if lo != 0 {
            self.addi(rd, rd, lo);
        }
        self
    }

    /// A load, `funct3` per the ISA: 0 `lb`, 1 `lh`, 2 `lw`, 3 `ld`, 4 `lbu`, 5 `lhu`, 6 `lwu`.
    pub fn load(&mut self, funct3: u32, rd: Reg, rs1: Reg, imm: i64) -> &mut Self {
        self.word(i(imm, rs1, funct3, rd, 0x03))
    }

    /// `rd = mem64[rs1 + imm]`.
    pub fn ld(&mut self, rd: Reg, rs1: Reg, imm: i64) -> &mut Self {
        self.load(3, rd, rs1, imm)
    }

    /// A store, `funct3` per the ISA: 0 `sb`, 1 `sh`, 2 `sw`, 3 `sd`.
    pub fn store(&mut self, funct3: u32, rs2: Reg, rs1: Reg, imm: i64) -> &mut Self {
        self.word(s(imm, rs2, rs1, funct3))
    }

    /// `mem64[rs1 + imm] = rs2`.
    pub fn sd(&mut self, rs2: Reg, rs1: Reg, imm: i64) -> &mut Self {
        self.store(3, rs2, rs1, imm)
    }

    /// A branch to `target`, `funct3` per the ISA: 0 `beq`, 1 `bne`, 4 `blt`, 5 `bge`, 6
    /// `bltu`, 7 `bgeu`.
    pub fn branch(&mut self, funct3: u32, rs1: Reg, rs2: Reg, target: &str) -> &mut Self {
        self.fixups
            .push((self.words.len(), target.to_owned(), Fixup::Branch));
        self.word(b(0, rs2, rs1, funct3))
    }

    /// Branch to `target` if `rs1 == rs2`.
    pub fn beq(&mut self, rs1: Reg, rs2: Reg, target: &str) -> &mut Self {
        self.branch(0, rs1, rs2, target)
    }

    /// Branch to `target` if `rs1 != rs2`.
    pub fn bne(&mut self, rs1: Reg, rs2: Reg, target: &str) -> &mut Self {
        self.branch(1, rs1, rs2, target)
    }

    /// Branch to `target` if `rs1 < rs2`, signed.
    pub fn blt(&mut self, rs1: Reg, rs2: Reg, target: &str) -> &mut Self {
        self.branch(4, rs1, rs2, target)
    }

    /// Branch to `target` if `rs1 < rs2`, unsigned.
    pub fn bltu(&mut self, rs1: Reg, rs2: Reg, target: &str) -> &mut Self {
        self.branch(6, rs1, rs2, target)
    }

    /// `rd = pc + 4; pc = target`.
    pub fn jal(&mut self, rd: Reg, target: &str) -> &mut Self {
        self.fixups
            .push((self.words.len(), target.to_owned(), Fixup::Jal));
        self.word(j(0, rd))
    }

    /// `pc = target`.
    pub fn j(&mut self, target: &str) -> &mut Self {
        self.jal(reg::ZERO, target)
    }

    /// Calls `target`, return address in `ra`.
    pub fn call(&mut self, target: &str) -> &mut Self {
        self.jal(reg::RA, target)
    }

    /// `t = (rs1 + imm) & !1; rd = pc + 4; pc = t`.
    pub fn jalr(&mut self, rd: Reg, rs1: Reg, imm: i64) -> &mut Self {
        self.word(i(imm, rs1, 0, rd, 0x67))
    }

    /// Returns through `ra`.
    pub fn ret(&mut self) -> &mut Self {
        self.jalr(reg::ZERO, reg::RA, 0)
    }

    /// A host call.
    pub fn ecall(&mut self) -> &mut Self {
        self.word(ECALL)
    }

    /// Host call `function`: sets `a7`, then `ecall`.
    pub fn host(&mut self, function: i64) -> &mut Self {
        self.li(reg::A7, function).ecall()
    }

    /// The code words, labels resolved.
    pub fn words(&self) -> Vec<u32> {
        let mut words = self.words.clone();
        for (at, label, kind) in &self.fixups {
            let target = *self
                .labels
                .get(label)
                .unwrap_or_else(|| panic!("undefined label {label}"));
            let offset = (target as i64 - *at as i64) * 4;
            let w = words[*at];
            words[*at] = match kind {
                Fixup::Branch => {
                    let (rs1, rs2, funct3) = ((w >> 15) & 0x1F, (w >> 20) & 0x1F, (w >> 12) & 7);
                    b(offset, rs2 as Reg, rs1 as Reg, funct3)
                }
                Fixup::Jal => j(offset, ((w >> 7) & 0x1F) as Reg),
            };
        }
        words
    }

    /// The container, entered at the first instruction.
    pub fn build(&self) -> Vec<u8> {
        self.build_entered_at(0)
    }

    /// The container, entered at instruction `entry`.
    pub fn build_entered_at(&self, entry: usize) -> Vec<u8> {
        let code: Vec<u8> = self.words().iter().flat_map(|w| w.to_le_bytes()).collect();
        container::encode(
            (entry * 4) as u32,
            &code,
            &self.data,
            self.bss_len,
            self.stack_len,
        )
    }
}
