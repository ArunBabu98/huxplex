//! The reference interpreter: the oracle that defines what a HuxVM program does and what it
//! costs (G4 plan D15, ADR-0025 §3).
//!
//! It is written to be **checked by reading**, not to be fast. Three rules keep it an
//! independent witness:
//!
//! 1. **Its own decoder.** It reads each instruction's fields from the raw 32-bit word, with the
//!    shifts and masks of the RISC-V unprivileged ISA manual (20191213) chapter 2 ("RV32I"), 5
//!    ("RV64I") and 7 ("M"), and never uses [`crate::isa`]. A wrong immediate or a swapped
//!    operand in the fast decoder cannot be copied here. (The spike shared one decoder between
//!    the two, so such a bug could not have been caught: spike report §6.7.)
//! 2. **Its own semantics and memory**: each instruction is a few lines on `u64` and `i128`,
//!    and memory is two byte vectors accessed one byte at a time.
//! 3. **The boundary rule, literally** ([`crate::meter`] has the definition): at every block
//!    entry it walks forward to the block's end, summing prices; if the sum exceeds the gas
//!    remaining the run is out of gas; otherwise it runs the block, charging each instruction as
//!    it executes it.
//!
//! The interpreter ([`crate::engine`]) must produce the same [`Outcome`] as [`run`], gas
//! included, on every program; `tests/engine.rs`, and from S10 a fuzz target, compare them.
//! `tests/conformance.rs` runs the official riscv-tests suites here, so the reference is itself
//! checked against the ISA's authors.
//!
//! # The machine
//!
//! At the first instruction every register is zero except `sp`, which is
//! [`STACK_TOP`]; the data is at
//! [`DATA_BASE`], followed by zeroed bss; the stack is zeroed and ends
//! at `STACK_TOP`; and `pc` is the container's entry point. Code is not data: no load or store
//! reaches it. Misaligned loads and stores are allowed (ADR-0025 §2).
//!
//! # Host calls
//!
//! The host functions ([`crate::host`]) are one implementation, shared with the interpreter: the
//! reference reaches them through its own memory. They are tested directly (`tests/host.rs`).

use crate::container;
use crate::host;
use crate::host::{GuestMemory, Host, HostStop, MemoryFault, TxView};
use crate::profile::{CODE_BASE, DATA_BASE, STACK_GUARD, STACK_TOP};
use crate::schedule::{CostClass, GasSchedule};
use crate::vm::{Execution, Outcome, Trap, Vm};

// Major opcodes: the ISA manual's table 24.1 ("RISC-V base opcode map"), bits 6:0.
const OPCODE_LOAD: u32 = 0b000_0011;
const OPCODE_OP_IMM: u32 = 0b001_0011;
const OPCODE_AUIPC: u32 = 0b001_0111;
const OPCODE_OP_IMM_32: u32 = 0b001_1011;
const OPCODE_STORE: u32 = 0b010_0011;
const OPCODE_OP: u32 = 0b011_0011;
const OPCODE_LUI: u32 = 0b011_0111;
const OPCODE_OP_32: u32 = 0b011_1011;
const OPCODE_BRANCH: u32 = 0b110_0011;
const OPCODE_JALR: u32 = 0b110_0111;
const OPCODE_JAL: u32 = 0b110_1111;
const OPCODE_SYSTEM: u32 = 0b111_0011;

/// The one `SYSTEM` word HuxVM accepts: `ecall`, all other fields zero.
const ECALL_WORD: u32 = 0x0000_0073;

/// The register numbers the reference names.
const SP: usize = 2;

/// The fields of one instruction word, cut out as the ISA manual's figure 2.3 ("RISC-V base
/// instruction formats") and figure 2.4 (immediates) draw them. Every immediate is
/// sign-extended to 64 bits, as the manual's instructions use them.
struct Fields {
    opcode: u32,
    rd: usize,
    funct3: u32,
    rs1: usize,
    rs2: usize,
    funct7: u32,
    /// I-type: `inst[31:20]`.
    imm_i: u64,
    /// S-type: `inst[31:25] | inst[11:7]`.
    imm_s: u64,
    /// B-type: `inst[31] | inst[7] | inst[30:25] | inst[11:8] | 0`.
    imm_b: u64,
    /// U-type: `inst[31:12] << 12`.
    imm_u: u64,
    /// J-type: `inst[31] | inst[19:12] | inst[20] | inst[30:21] | 0`.
    imm_j: u64,
}

/// Bits `hi..=lo` of `word`, shifted down to bit 0.
fn bits(word: u32, hi: u32, lo: u32) -> u32 {
    (word >> lo) & ((1u32 << (hi - lo + 1)) - 1)
}

/// `value`, whose lowest `width` bits are a two's-complement number, sign-extended to 64 bits.
fn sign_extend(value: u32, width: u32) -> u64 {
    let shift = 64 - width;
    (((value as u64) << shift) as i64 >> shift) as u64
}

impl Fields {
    fn of(word: u32) -> Fields {
        Fields {
            opcode: bits(word, 6, 0),
            rd: bits(word, 11, 7) as usize,
            funct3: bits(word, 14, 12),
            rs1: bits(word, 19, 15) as usize,
            rs2: bits(word, 24, 20) as usize,
            funct7: bits(word, 31, 25),
            imm_i: sign_extend(bits(word, 31, 20), 12),
            imm_s: sign_extend((bits(word, 31, 25) << 5) | bits(word, 11, 7), 12),
            imm_b: sign_extend(
                (bits(word, 31, 31) << 12)
                    | (bits(word, 7, 7) << 11)
                    | (bits(word, 30, 25) << 5)
                    | (bits(word, 11, 8) << 1),
                13,
            ),
            imm_u: sign_extend(bits(word, 31, 12) << 12, 32),
            imm_j: sign_extend(
                (bits(word, 31, 31) << 20)
                    | (bits(word, 19, 12) << 12)
                    | (bits(word, 20, 20) << 11)
                    | (bits(word, 30, 21) << 1),
                21,
            ),
        }
    }
}

/// The price class of `word`, read from its opcode and function fields alone.
fn cost_class(word: u32) -> CostClass {
    let f = Fields::of(word);
    match f.opcode {
        OPCODE_LOAD | OPCODE_STORE => CostClass::Memory,
        // In OP and OP-32, funct7 = 1 is the M extension: funct3 0–3 multiply, 4–7 divide or
        // remainder (ISA manual chapter 7).
        OPCODE_OP | OPCODE_OP_32 if f.funct7 == 1 && f.funct3 < 4 => CostClass::Multiply,
        OPCODE_OP | OPCODE_OP_32 if f.funct7 == 1 => CostClass::Divide,
        OPCODE_BRANCH | OPCODE_JAL | OPCODE_JALR => CostClass::Control,
        _ => CostClass::Base,
    }
}

/// Whether `word` ends its block: a branch, `jal`, `jalr` or `ecall`.
fn ends_block(word: u32) -> bool {
    matches!(
        bits(word, 6, 0),
        OPCODE_BRANCH | OPCODE_JAL | OPCODE_JALR | OPCODE_SYSTEM
    )
}

/// How a run stopped, before it is reported as an [`Outcome`].
enum Stop {
    Exit(u64),
    Trap(Trap),
    OutOfGas,
    StackExhausted,
}

/// What an instruction did to control flow.
enum Flow {
    /// Continue at the next instruction.
    Next,
    /// Continue at this address.
    Jump(u64),
}

/// The word at `pc` in `code`, if `pc` is an instruction there.
fn fetch(code: &[u8], pc: u64) -> Option<u32> {
    let offset = pc.checked_sub(CODE_BASE)?;
    if offset % 4 != 0 || offset >= code.len() as u64 {
        return None;
    }
    let at = offset as usize;
    let b = &code[at..at + 4];
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The charge for entering a block at `pc` in `code`: the prices of the instructions from `pc`
/// up to and including the first that ends a block, or to the end of the code.
fn walk_block(code: &[u8], schedule: &GasSchedule, mut pc: u64) -> u64 {
    let mut sum = 0u64;
    while let Some(word) = fetch(code, pc) {
        sum = sum.saturating_add(schedule.cost(cost_class(word)));
        if ends_block(word) {
            break;
        }
        pc += 4;
    }
    sum
}

/// The program's memory: data then bss from `DATA_BASE`, and the stack ending at `STACK_TOP`.
struct RefMemory {
    data: Vec<u8>,
    stack: Vec<u8>,
}

impl RefMemory {
    /// Where `len` bytes at `addr` live: `true` for the stack, `false` for the data, and the
    /// index of the first byte. An access must lie wholly in one region. If it does not, and
    /// its lowest byte is in the guard below the stack, the stack is exhausted; anything else
    /// is out of bounds.
    fn place(&self, addr: u64, len: u64) -> Result<(bool, usize), MemoryFault> {
        let stack_base = STACK_TOP - self.stack.len() as u64;
        let data_end = DATA_BASE + self.data.len() as u64;
        // An access that wraps past 2^64 is in no region.
        if let Some(end) = addr.checked_add(len) {
            if addr >= DATA_BASE && end <= data_end {
                return Ok((false, (addr - DATA_BASE) as usize));
            }
            if addr >= stack_base && end <= STACK_TOP {
                return Ok((true, (addr - stack_base) as usize));
            }
        }
        if addr >= stack_base - STACK_GUARD && addr < stack_base {
            return Err(MemoryFault::StackExhausted);
        }
        Err(MemoryFault::OutOfBounds)
    }
}

impl GuestMemory for RefMemory {
    fn bytes(&self, addr: u64, len: u64) -> Result<&[u8], MemoryFault> {
        let (in_stack, at) = self.place(addr, len)?;
        let region = if in_stack { &self.stack } else { &self.data };
        Ok(&region[at..at + len as usize])
    }

    fn bytes_mut(&mut self, addr: u64, len: u64) -> Result<&mut [u8], MemoryFault> {
        let (in_stack, at) = self.place(addr, len)?;
        let region = if in_stack {
            &mut self.stack
        } else {
            &mut self.data
        };
        Ok(&mut region[at..at + len as usize])
    }
}

/// The machine state.
struct Machine<'a> {
    /// The code, as raw little-endian words. Never readable as data.
    code: &'a [u8],
    regs: [u64; 32],
    pc: u64,
    memory: RefMemory,
    gas_left: u64,
    gas_used: u64,
    schedule: &'a GasSchedule,
    /// The host functions, shared with the interpreter (see `crate::host`).
    host: Host<'a>,
}

impl Machine<'_> {
    fn reg(&self, r: usize) -> u64 {
        self.regs[r]
    }

    /// Writes `value` to register `r`; writes to `x0` are discarded.
    fn set(&mut self, r: usize, value: u64) {
        if r != 0 {
            self.regs[r] = value;
        }
    }

    /// Deducts `cost` from the gas remaining, or stops out of gas without deducting.
    fn charge(&mut self, cost: u64) -> Result<(), Stop> {
        if cost > self.gas_left {
            return Err(Stop::OutOfGas);
        }
        self.gas_left -= cost;
        self.gas_used += cost;
        Ok(())
    }

    /// The word at `pc`, if `pc` is an instruction in the code.
    fn fetch(&self, pc: u64) -> Option<u32> {
        fetch(self.code, pc)
    }

    /// The charge for entering a block at `pc`.
    fn block_charge(&self, pc: u64) -> u64 {
        walk_block(self.code, self.schedule, pc)
    }

    /// A memory fault at the current instruction, as a stop.
    fn fault(&self, fault: MemoryFault, addr: u64) -> Stop {
        match fault {
            MemoryFault::StackExhausted => Stop::StackExhausted,
            MemoryFault::OutOfBounds => Stop::Trap(Trap::OutOfBounds { pc: self.pc, addr }),
        }
    }

    /// Reads `len` bytes at `addr` as a little-endian number, zero-extended.
    fn load(&mut self, addr: u64, len: u64) -> Result<u64, Stop> {
        let bytes = match self.memory.bytes(addr, len) {
            Ok(bytes) => bytes,
            Err(fault) => return Err(self.fault(fault, addr)),
        };
        let mut value = 0u64;
        for k in (0..len as usize).rev() {
            value = (value << 8) | u64::from(bytes[k]);
        }
        Ok(value)
    }

    /// Writes the low `len` bytes of `value` at `addr`, little-endian.
    fn store(&mut self, addr: u64, len: u64, value: u64) -> Result<(), Stop> {
        let pc = self.pc;
        let bytes = match self.memory.bytes_mut(addr, len) {
            Ok(bytes) => bytes,
            Err(MemoryFault::StackExhausted) => return Err(Stop::StackExhausted),
            Err(MemoryFault::OutOfBounds) => {
                return Err(Stop::Trap(Trap::OutOfBounds { pc, addr }));
            }
        };
        for (k, byte) in bytes.iter_mut().enumerate() {
            *byte = (value >> (8 * k)) as u8;
        }
        Ok(())
    }

    /// Runs the program from `pc` until it stops.
    fn run(&mut self) -> Stop {
        loop {
            // A block entry. Check the whole block's charge against what remains.
            if self.block_charge(self.pc) > self.gas_left {
                return Stop::OutOfGas;
            }
            // Run the block, charging each instruction as it runs.
            loop {
                let Some(word) = self.fetch(self.pc) else {
                    return Stop::Trap(Trap::FellOffCode);
                };
                // Cannot fail: the block's charge covered every instruction in it.
                if let Err(stop) = self.charge(self.schedule.cost(cost_class(word))) {
                    return stop;
                }
                let flow = match self.execute(word) {
                    Ok(flow) => flow,
                    Err(stop) => return stop,
                };
                match flow {
                    Flow::Next => self.pc += 4,
                    Flow::Jump(target) => self.pc = target,
                }
                if ends_block(word) {
                    break;
                }
            }
        }
    }

    /// A control transfer to `target`: it must be an instruction in the code.
    fn jump(&self, target: u64) -> Result<Flow, Stop> {
        match self.fetch(target) {
            Some(_) => Ok(Flow::Jump(target)),
            None => Err(Stop::Trap(Trap::BadJump {
                pc: self.pc,
                target,
            })),
        }
    }

    /// Executes one instruction at `self.pc`, per the ISA manual.
    fn execute(&mut self, word: u32) -> Result<Flow, Stop> {
        let f = Fields::of(word);
        let pc = self.pc;
        let rs1 = self.reg(f.rs1);
        let rs2 = self.reg(f.rs2);
        match f.opcode {
            // §2.4: LUI places the U-immediate in rd; AUIPC adds it to the pc.
            OPCODE_LUI => self.set(f.rd, f.imm_u),
            OPCODE_AUIPC => self.set(f.rd, pc.wrapping_add(f.imm_u)),

            // §2.5: JAL and JALR write pc + 4 to rd; JALR's target clears bit 0.
            OPCODE_JAL => {
                let flow = self.jump(pc.wrapping_add(f.imm_j))?;
                self.set(f.rd, pc + 4);
                return Ok(flow);
            }
            OPCODE_JALR => {
                let flow = self.jump(rs1.wrapping_add(f.imm_i) & !1)?;
                self.set(f.rd, pc + 4);
                return Ok(flow);
            }

            // §2.5: conditional branches.
            OPCODE_BRANCH => {
                let taken = match f.funct3 {
                    0b000 => rs1 == rs2,                   // beq
                    0b001 => rs1 != rs2,                   // bne
                    0b100 => (rs1 as i64) < (rs2 as i64),  // blt
                    0b101 => (rs1 as i64) >= (rs2 as i64), // bge
                    0b110 => rs1 < rs2,                    // bltu
                    0b111 => rs1 >= rs2,                   // bgeu
                    _ => unknown(word),
                };
                if taken {
                    return self.jump(pc.wrapping_add(f.imm_b));
                }
            }

            // §2.6 and §5.3: loads, sign- or zero-extending.
            OPCODE_LOAD => {
                let addr = rs1.wrapping_add(f.imm_i);
                let value = match f.funct3 {
                    0b000 => sign_extend(self.load(addr, 1)? as u32, 8), // lb
                    0b001 => sign_extend(self.load(addr, 2)? as u32, 16), // lh
                    0b010 => sign_extend(self.load(addr, 4)? as u32, 32), // lw
                    0b011 => self.load(addr, 8)?,                        // ld
                    0b100 => self.load(addr, 1)?,                        // lbu
                    0b101 => self.load(addr, 2)?,                        // lhu
                    0b110 => self.load(addr, 4)?,                        // lwu
                    _ => unknown(word),
                };
                self.set(f.rd, value);
            }

            // §2.6 and §5.3: stores of the low 1, 2, 4 or 8 bytes.
            OPCODE_STORE => {
                let addr = rs1.wrapping_add(f.imm_s);
                let len = match f.funct3 {
                    0b000 => 1, // sb
                    0b001 => 2, // sh
                    0b010 => 4, // sw
                    0b011 => 8, // sd
                    _ => unknown(word),
                };
                self.store(addr, len, rs2)?;
            }

            // §2.4 and §5.2: register-immediate operations. RV64 shifts take a 6-bit amount.
            OPCODE_OP_IMM => {
                let imm = f.imm_i;
                let shamt = (imm & 0x3F) as u32;
                let value = match (f.funct3, imm >> 6) {
                    (0b000, _) => rs1.wrapping_add(imm),                  // addi
                    (0b010, _) => u64::from((rs1 as i64) < (imm as i64)), // slti
                    (0b011, _) => u64::from(rs1 < imm),                   // sltiu
                    (0b100, _) => rs1 ^ imm,                              // xori
                    (0b110, _) => rs1 | imm,                              // ori
                    (0b111, _) => rs1 & imm,                              // andi
                    (0b001, 0b000000) => rs1 << shamt,                    // slli
                    (0b101, 0b000000) => rs1 >> shamt,                    // srli
                    (0b101, 0b010000) => ((rs1 as i64) >> shamt) as u64,  // srai
                    _ => unknown(word),
                };
                self.set(f.rd, value);
            }

            // §2.4, §5.2 and chapter 7: register-register operations. Shifts use rs2's low 6 bits.
            OPCODE_OP => {
                let shamt = (rs2 & 0x3F) as u32;
                let (a, b) = (rs1 as i64, rs2 as i64);
                let value = match (f.funct7, f.funct3) {
                    (0b000_0000, 0b000) => rs1.wrapping_add(rs2), // add
                    (0b010_0000, 0b000) => rs1.wrapping_sub(rs2), // sub
                    (0b000_0000, 0b001) => rs1 << shamt,          // sll
                    (0b000_0000, 0b010) => u64::from(a < b),      // slt
                    (0b000_0000, 0b011) => u64::from(rs1 < rs2),  // sltu
                    (0b000_0000, 0b100) => rs1 ^ rs2,             // xor
                    (0b000_0000, 0b101) => rs1 >> shamt,          // srl
                    (0b010_0000, 0b101) => (a >> shamt) as u64,   // sra
                    (0b000_0000, 0b110) => rs1 | rs2,             // or
                    (0b000_0000, 0b111) => rs1 & rs2,             // and
                    (0b000_0001, 0b000) => rs1.wrapping_mul(rs2), // mul
                    (0b000_0001, 0b001) => {
                        // mulh: the high 64 bits of signed × signed.
                        ((i128::from(a) * i128::from(b)) >> 64) as u64
                    }
                    (0b000_0001, 0b010) => {
                        // mulhsu: the high 64 bits of signed × unsigned.
                        ((i128::from(a) * i128::from(rs2)) >> 64) as u64
                    }
                    (0b000_0001, 0b011) => {
                        // mulhu: the high 64 bits of unsigned × unsigned.
                        ((u128::from(rs1) * u128::from(rs2)) >> 64) as u64
                    }
                    (0b000_0001, 0b100) => div_signed(a, b) as u64, // div
                    (0b000_0001, 0b101) => div_unsigned(rs1, rs2),  // divu
                    (0b000_0001, 0b110) => rem_signed(a, b) as u64, // rem
                    (0b000_0001, 0b111) => rem_unsigned(rs1, rs2),  // remu
                    _ => unknown(word),
                };
                self.set(f.rd, value);
            }

            // §5.2: 32-bit register-immediate operations; the result is sign-extended.
            OPCODE_OP_IMM_32 => {
                let x = rs1 as u32;
                let shamt = (f.imm_i & 0x1F) as u32;
                let value: u32 = match (f.funct3, f.imm_i >> 5 & 0x7F) {
                    (0b000, _) => x.wrapping_add(f.imm_i as u32), // addiw
                    (0b001, 0b000_0000) => x << shamt,            // slliw
                    (0b101, 0b000_0000) => x >> shamt,            // srliw
                    (0b101, 0b010_0000) => ((x as i32) >> shamt) as u32, // sraiw
                    _ => unknown(word),
                };
                self.set(f.rd, sign_extend(value, 32));
            }

            // §5.2 and chapter 7: 32-bit register-register operations; the result, including
            // divuw's and remuw's, is sign-extended. Shifts use rs2's low 5 bits.
            OPCODE_OP_32 => {
                let (x, y) = (rs1 as u32, rs2 as u32);
                let shamt = y & 0x1F;
                let value: u32 = match (f.funct7, f.funct3) {
                    (0b000_0000, 0b000) => x.wrapping_add(y),            // addw
                    (0b010_0000, 0b000) => x.wrapping_sub(y),            // subw
                    (0b000_0000, 0b001) => x << shamt,                   // sllw
                    (0b000_0000, 0b101) => x >> shamt,                   // srlw
                    (0b010_0000, 0b101) => ((x as i32) >> shamt) as u32, // sraw
                    (0b000_0001, 0b000) => x.wrapping_mul(y),            // mulw
                    (0b000_0001, 0b100) => {
                        div_signed(i64::from(x as i32), i64::from(y as i32)) as u32 // divw
                    }
                    (0b000_0001, 0b101) => div_unsigned(u64::from(x), u64::from(y)) as u32, // divuw
                    (0b000_0001, 0b110) => {
                        rem_signed(i64::from(x as i32), i64::from(y as i32)) as u32 // remw
                    }
                    (0b000_0001, 0b111) => rem_unsigned(u64::from(x), u64::from(y)) as u32, // remuw
                    _ => unknown(word),
                };
                self.set(f.rd, sign_extend(value, 32));
            }

            // §2.8: ECALL. The only SYSTEM word a valid program holds.
            OPCODE_SYSTEM if word == ECALL_WORD => return self.ecall(),

            _ => unknown(word),
        }
        Ok(Flow::Next)
    }

    /// A host call: the shared host functions, charged from the same budget.
    fn ecall(&mut self) -> Result<Flow, Stop> {
        let before = self.gas_left;
        let result = self.host.call(
            &mut self.regs,
            &mut self.memory,
            self.pc,
            &mut self.gas_left,
        );
        self.gas_used += before - self.gas_left;
        match result {
            Ok(()) => Ok(Flow::Next),
            Err(HostStop::Exit(code)) => Err(Stop::Exit(code)),
            Err(HostStop::Trap(trap)) => Err(Stop::Trap(trap)),
            Err(HostStop::OutOfGas) => Err(Stop::OutOfGas),
            Err(HostStop::StackExhausted) => Err(Stop::StackExhausted),
        }
    }
}

/// Signed division as the M extension defines it (ISA manual table 7.1): by zero gives −1,
/// and the one overflow, `MIN / −1`, gives `MIN`. The 32-bit forms use it on sign-extended
/// operands, whose quotient's low 32 bits are the ISA's result.
fn div_signed(a: i64, b: i64) -> i64 {
    if b == 0 {
        -1
    } else if a == i64::MIN && b == -1 {
        i64::MIN
    } else {
        a / b
    }
}

/// Unsigned division: by zero gives all ones.
fn div_unsigned(a: u64, b: u64) -> u64 {
    if b == 0 { u64::MAX } else { a / b }
}

/// Signed remainder, the sign of the dividend: by zero gives the dividend, and `MIN % −1`
/// gives 0.
fn rem_signed(a: i64, b: i64) -> i64 {
    if b == 0 {
        a
    } else if a == i64::MIN && b == -1 {
        0
    } else {
        a % b
    }
}

/// Unsigned remainder: by zero gives the dividend.
fn rem_unsigned(a: u64, b: u64) -> u64 {
    if b == 0 { a } else { a % b }
}

/// A word the reference does not know. `validate_program` accepted it, so the fast decoder
/// and the reference disagree about what RV64IM is: that is the bug, and the reference says so.
fn unknown(word: u32) -> ! {
    panic!("validate_program accepted {word:#010x}, which the reference does not decode")
}

/// Runs the valid program `bytes` against `view` with `gas` to spend, priced by `schedule`, and
/// returns how it ended and which witnesses it verified. The oracle the interpreter must match
/// (see the [module documentation](self)).
///
/// The instantiation charge comes first; if it exceeds `gas`, the run is out of gas before the
/// first instruction.
///
/// # Panics
///
/// If [`crate::validate_program`] refuses `bytes`: the reference runs only valid programs, as
/// the interpreter does. Also if the reference cannot decode a word the validator accepted,
/// which is a bug in one of them.
pub fn run(bytes: &[u8], view: &TxView<'_>, gas: u64, schedule: &GasSchedule) -> Execution {
    if let Err(refusal) = crate::validate_program(bytes) {
        panic!("the reference runs valid programs only: {refusal}");
    }
    let c = container::parse(bytes).expect("a valid program has valid framing");
    let mut data = c.data.to_vec();
    data.resize(c.data.len() + c.bss_len as usize, 0);
    let mut machine = Machine {
        code: c.code,
        regs: [0; 32],
        pc: CODE_BASE + u64::from(c.entry),
        memory: RefMemory {
            data,
            stack: vec![0; c.stack_len as usize],
        },
        gas_left: gas,
        gas_used: 0,
        schedule,
        host: Host::new(view, schedule),
    };
    machine.regs[SP] = STACK_TOP;

    let stop = match machine.charge(schedule.instantiate(bytes.len() as u64, c.memory_len())) {
        Ok(()) => machine.run(),
        Err(stop) => stop,
    };
    let outcome = match stop {
        Stop::Exit(host::EXIT_ACCEPT) => Outcome::Accepted {
            gas: machine.gas_used,
        },
        Stop::Exit(code) => Outcome::Rejected {
            code,
            gas: machine.gas_used,
        },
        Stop::Trap(trap) => Outcome::Trapped { trap },
        Stop::OutOfGas => Outcome::OutOfGas,
        Stop::StackExhausted => Outcome::StackExhausted,
    };
    Execution {
        outcome,
        verified_witnesses: machine.host.into_verified(),
    }
}

/// The reference as a [`Vm`]: validates with [`crate::validate_program`], then [`run`]s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reference {
    schedule: GasSchedule,
}

impl Reference {
    /// The reference, charging by `schedule`.
    pub const fn new(schedule: GasSchedule) -> Reference {
        Reference { schedule }
    }
}

impl Vm for Reference {
    fn run(
        &self,
        program: &[u8],
        view: &TxView<'_>,
        gas: u64,
    ) -> Result<Execution, crate::Refusal> {
        crate::validate_program(program)?;
        Ok(run(program, view, gas, &self.schedule))
    }
}

/// The charge, under `schedule`, for entering a block at instruction `index` of the valid
/// program `bytes`: the reference's own walk, for comparison with [`crate::meter::block_costs`].
///
/// # Panics
///
/// If `bytes` is not a valid program, or `index` is not an instruction in it.
pub fn block_charge(bytes: &[u8], index: usize, schedule: &GasSchedule) -> u64 {
    let c = container::parse(bytes).expect("block_charge needs a valid program");
    assert!(
        index < c.code.len() / 4,
        "instruction {index} is not in the code"
    );
    walk_block(c.code, schedule, CODE_BASE + 4 * index as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn immediates_are_cut_as_the_manual_draws_them() {
        // Hand-assembled from the manual's formats, with every immediate bit set where the
        // format allows, so each scattered field must land in place.
        // jal x0, -2: imm[20|10:1|11|19:12] all ones.
        assert_eq!(Fields::of(0xFFFF_F06F).imm_j as i64, -2);
        // beq x0, x0, -2: imm[12|10:5] and imm[4:1|11] all ones.
        assert_eq!(Fields::of(0xFE00_0FE3).imm_b as i64, -2);
        // sd x0, -1(x0): imm[11:5] and imm[4:0] all ones.
        assert_eq!(Fields::of(0xFE00_3FA3).imm_s as i64, -1);
        // addi x0, x0, -1.
        assert_eq!(Fields::of(0xFFF0_0013).imm_i as i64, -1);
        // lui x0, 0x80000: the top bit makes it negative on RV64.
        assert_eq!(Fields::of(0x8000_0037).imm_u, 0xFFFF_FFFF_8000_0000);
        // jal x0, 2048: only imm[11] set.
        assert_eq!(Fields::of(0x0010_006F).imm_j, 2048);
        // beq x0, x0, 2048: only imm[11] set, which B-type keeps in bit 7.
        assert_eq!(Fields::of(0x0000_0063 | (1 << 7)).imm_b, 2048);
    }

    #[test]
    fn division_has_the_ms_defined_results() {
        assert_eq!(div_signed(7, 0), -1);
        assert_eq!(div_unsigned(7, 0), u64::MAX);
        assert_eq!(rem_signed(-7, 0), -7);
        assert_eq!(rem_unsigned(7, 0), 7);
        assert_eq!(div_signed(i64::MIN, -1), i64::MIN);
        assert_eq!(rem_signed(i64::MIN, -1), 0);
        // Truncation toward zero; the remainder takes the dividend's sign.
        assert_eq!(div_signed(-7, 2), -3);
        assert_eq!(rem_signed(-7, 2), -1);
    }
}
