//! Shared fixtures for the `hux-vm` integration tests: the assembler, a reproducible RNG, a
//! transaction to run against, and the hand-written program corpus. Each test file uses a
//! subset, hence the `allow`.
#![allow(dead_code)]

pub mod asm;
pub mod tx;

use asm::{Asm, reg::*};
use hux_vm::isa::Reg;
use hux_vm::profile::{CODE_BASE, DATA_BASE};

/// The host interface's ids, as the assembler's `li` takes them: [`hux_vm::host`]'s.
pub mod host {
    use hux_vm::host as h;

    /// `exit(code)`: ends the program; 1 accepts.
    pub const EXIT: i64 = h::EXIT as i64;
    /// `input_index() -> index`.
    pub const INPUT_INDEX: i64 = h::INPUT_INDEX as i64;
    /// `count(object) -> n`.
    pub const COUNT: i64 = h::COUNT as i64;
    /// `len(object, index, field) -> n`.
    pub const LEN: i64 = h::LEN as i64;
    /// `read(object, index, field, offset, dst, len)`.
    pub const READ: i64 = h::READ as i64;
    /// `hash(src, len, dst)`.
    pub const HASH: i64 = h::HASH as i64;
    /// `verify_witness(witness, key, key_len) -> 0 | 1`.
    pub const VERIFY_WITNESS: i64 = h::VERIFY_WITNESS as i64;
    /// Object: the consumed resources.
    pub const INPUTS: i64 = h::object::INPUTS as i64;
    /// Object: the created resources.
    pub const OUTPUTS: i64 = h::object::OUTPUTS as i64;
    /// Object: this input's arguments.
    pub const ARGS: i64 = h::object::ARGS as i64;
    /// Object: the transaction id.
    pub const TX_ID: i64 = h::object::TX_ID as i64;
    /// Field: a resource's data.
    pub const DATA: i64 = h::field::DATA as i64;
    /// Field: the bytes of a one-item object.
    pub const BYTES: i64 = h::field::BYTES as i64;
}

/// SplitMix64: a reproducible generator, so every generated corpus is a pure function of its
/// seed on every architecture. Nothing here is cryptographic.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    /// A generator seeded with `seed`.
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// The next 32 random bits.
    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// A value in `0..n`, for `n > 0`. The modulo bias is irrelevant here.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    /// One element of `items`.
    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
}

/// A hash lock: accept iff the program-hash of the arguments equals this input's data (32
/// bytes); reject otherwise, including when the stored hash is not 32 bytes or the preimage is
/// over 256 bytes. The same predicate as the Rust-built fixture, on the frozen interface.
pub fn hash_lock() -> Vec<u8> {
    let mut a = Asm::new();
    // Frame: [sp, sp+32) expected hash, [sp+32, sp+64) digest, [sp+64, sp+320) preimage.
    a.addi(SP, SP, -320);
    a.host(host::INPUT_INDEX).mv(S1, A0);
    // The expected hash: this input's data, which must be 32 bytes.
    a.li(A0, host::INPUTS)
        .mv(A1, S1)
        .li(A2, host::DATA)
        .host(host::LEN);
    a.li(T0, 32).bne(A0, T0, "reject");
    a.li(A0, host::INPUTS)
        .mv(A1, S1)
        .li(A2, host::DATA)
        .li(A3, 0)
        .mv(A4, SP)
        .li(A5, 32)
        .host(host::READ);
    // The preimage: the arguments, at most 256 bytes.
    a.li(A0, host::ARGS)
        .li(A1, 0)
        .li(A2, host::BYTES)
        .host(host::LEN)
        .mv(S0, A0);
    a.li(T0, 256).bltu(T0, S0, "reject");
    a.li(A0, host::ARGS)
        .li(A1, 0)
        .li(A2, host::BYTES)
        .li(A3, 0)
        .addi(A4, SP, 64)
        .mv(A5, S0)
        .host(host::READ);
    a.addi(A0, SP, 64)
        .mv(A1, S0)
        .addi(A2, SP, 32)
        .host(host::HASH);
    a.li(T2, 0).label("compare");
    a.add(T3, SP, T2)
        .ld(T4, T3, 0)
        .ld(T5, T3, 32)
        .bne(T4, T5, "reject")
        .addi(T2, T2, 8)
        .li(T0, 32)
        .blt(T2, T0, "compare");
    a.li(A0, 1).host(host::EXIT);
    a.label("reject").li(A0, 0).host(host::EXIT);
    a.build()
}

/// `loop {}`: one instruction jumping to itself.
pub fn infinite_loop() -> Vec<u8> {
    let mut a = Asm::new();
    a.label("spin").j("spin");
    a.build()
}

/// Unbounded recursion, 16 bytes of stack per frame.
pub fn deep_recursion() -> Vec<u8> {
    let mut a = Asm::new();
    a.call("f").li(A0, 1).host(host::EXIT);
    a.label("f")
        .addi(SP, SP, -16)
        .sd(RA, SP, 8)
        .call("f")
        .ld(RA, SP, 8)
        .addi(SP, SP, 16)
        .ret();
    a.build()
}

/// Writes every double-word of a 512 KiB bss, then past its end.
pub fn memory_abuse() -> Vec<u8> {
    let mut a = Asm::new();
    a.bss(512 * 1024);
    a.li(T0, DATA_BASE as i64)
        .label("fill")
        .sd(T0, T0, 0)
        .addi(T0, T0, 8)
        .j("fill");
    a.build()
}

/// `len(ARGS, 0, BYTES)` forever: a loop whose every iteration is a host call.
pub fn host_loop() -> Vec<u8> {
    let mut a = Asm::new();
    a.label("again")
        .li(A0, host::ARGS)
        .li(A1, 0)
        .li(A2, host::BYTES)
        .host(host::LEN)
        .j("again");
    a.build()
}

/// The largest memory the profile admits, in one declaration: data, bss and stack summing to
/// exactly `MAX_MEMORY`, entered at its last instruction.
pub fn maximal_memory() -> Vec<u8> {
    let mut a = Asm::new();
    let data = [0xA5u8; 1000];
    a.data(&data);
    a.stack(64 * 1024);
    a.bss((hux_vm::profile::MAX_MEMORY - 1000 - 64 * 1024) as u32);
    a.li(A0, 1).host(host::EXIT);
    let last = a.words().len() - 1;
    a.build_entered_at(last)
}

/// The hand-written corpus, by name. Every program in it is valid.
pub fn corpus() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("hash_lock", hash_lock()),
        ("infinite_loop", infinite_loop()),
        ("deep_recursion", deep_recursion()),
        ("memory_abuse", memory_abuse()),
        ("host_loop", host_loop()),
        ("maximal_memory", maximal_memory()),
        ("rust_hash_lock", fixture("hashlock-rust.hxrv.hex")),
    ]
}

/// A binary fixture from `tests/vectors`, stored as hex lines.
pub fn fixture(name: &str) -> Vec<u8> {
    hex_file(&format!(
        "{}/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
}

/// The bytes of a file of hex text, whitespace ignored.
pub fn hex_file(path: &str) -> Vec<u8> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let hex: String = text.split_whitespace().collect();
    hex::decode(hex).unwrap_or_else(|e| panic!("{path}: {e}"))
}

// ── random runnable programs ────────────────────────────────────────────────────────────────

/// The registers random instructions write. Never `sp` or `s0`, so that stack and data
/// accesses mostly land where they aim, and never `a7` except to name a host call.
const SCRATCH: [Reg; 12] = [T0, T1, T2, S1, A0, A1, A2, A3, A4, A5, T3, T4];

/// The registers random instructions read: the scratch ones, plus `zero`, `sp` and `s0`.
const SOURCES: [Reg; 15] = [T0, T1, T2, S1, A0, A1, A2, A3, A4, A5, T3, T4, ZERO, SP, S0];

/// Bytes of initialised data in a random program; `s0` points at them.
pub const RANDOM_DATA_LEN: usize = 256;

/// A value at an edge of 64- or 32-bit arithmetic, or a random one.
pub fn interesting(rng: &mut Rng) -> i64 {
    match rng.below(12) {
        0 => 0,
        1 => 1,
        2 => -1,
        3 => i64::MIN,
        4 => i64::MAX,
        5 => i64::from(i32::MIN),
        6 => i64::from(i32::MAX),
        7 => i64::from(u32::MAX),
        8 => 0x8000_0000,
        9 => rng.below(64) as i64,
        _ => rng.next_u64() as i64,
    }
}

/// A random, valid, **runnable** program: random arithmetic of every class on edge values;
/// loads and stores to its data, its stack, the stack guard and wild addresses; branches and
/// jumps forwards and backwards (so loops, which the gas budget ends); `jalr` to computed
/// targets, good and bad; and host calls, known and not. It ends with `exit(1)` or
/// `exit(a0)`, chosen at random, if it gets there.
///
/// Built so that, over a few thousand seeds, every [`hux_vm::Outcome`] and every
/// [`hux_vm::Trap`] occurs; `tests/gas.rs` checks that it does.
pub fn random_program(rng: &mut Rng) -> Vec<u8> {
    let mut a = Asm::new();
    let data: Vec<u8> = (0..RANDOM_DATA_LEN).map(|_| rng.next_u32() as u8).collect();
    a.data(&data);
    a.bss(rng.below(4096) as u32);
    let stack = 16 * (1 + rng.below(256)) as u32;
    a.stack(stack);

    a.li(S0, DATA_BASE as i64);
    for r in SCRATCH {
        if rng.below(2) == 0 {
            a.li(r, interesting(rng));
        }
    }
    let body = 1 + rng.below(48) as usize;
    for i in 0..body {
        a.label(&format!("b{i}"));
        random_instruction(rng, &mut a, body);
    }
    a.label(&format!("b{body}"));
    // Accept half the time, so a run that gets here is as often accepted as rejected.
    if rng.below(2) == 0 {
        a.li(A0, 1);
    }
    a.li(A7, host::EXIT).ecall();
    a.build()
}

/// Appends one random instruction, or a short sequence that sets one up, to `a`. Branch and
/// jump targets are among the labels `b0`..=`b{body}`.
fn random_instruction(rng: &mut Rng, a: &mut Asm, body: usize) {
    use hux_vm::isa::{Alu, Alu32};
    const ALU: [Alu; 18] = [
        Alu::Add,
        Alu::Sub,
        Alu::Sll,
        Alu::Slt,
        Alu::Sltu,
        Alu::Xor,
        Alu::Srl,
        Alu::Sra,
        Alu::Or,
        Alu::And,
        Alu::Mul,
        Alu::Mulh,
        Alu::Mulhsu,
        Alu::Mulhu,
        Alu::Div,
        Alu::Divu,
        Alu::Rem,
        Alu::Remu,
    ];
    const ALU32: [Alu32; 10] = [
        Alu32::Add,
        Alu32::Sub,
        Alu32::Sll,
        Alu32::Srl,
        Alu32::Sra,
        Alu32::Mul,
        Alu32::Div,
        Alu32::Divu,
        Alu32::Rem,
        Alu32::Remu,
    ];
    let rd = rng.pick(&SCRATCH);
    let rs1 = rng.pick(&SOURCES);
    let rs2 = rng.pick(&SOURCES);
    let label = |rng: &mut Rng| format!("b{}", rng.below(body as u64 + 1));
    match rng.below(24) {
        0..=4 => {
            a.op(rng.pick(&ALU), rd, rs1, rs2);
        }
        5 | 6 => {
            a.op32(rng.pick(&ALU32), rd, rs1, rs2);
        }
        7 => match rng.pick(&[Alu::Sll, Alu::Srl, Alu::Sra, Alu::Add, Alu::Xor, Alu::Sltu]) {
            shift @ (Alu::Sll | Alu::Srl | Alu::Sra) => {
                a.op_imm(shift, rd, rs1, rng.below(64) as i64);
            }
            op => {
                a.op_imm(op, rd, rs1, rng.below(4096) as i64 - 2048);
            }
        },
        8 => match rng.pick(&[Alu32::Add, Alu32::Sll, Alu32::Srl, Alu32::Sra]) {
            Alu32::Add => {
                a.op_imm32(Alu32::Add, rd, rs1, rng.below(4096) as i64 - 2048);
            }
            shift => {
                a.op_imm32(shift, rd, rs1, rng.below(32) as i64);
            }
        },
        9 => {
            let imm20 = rng.below(1 << 20) as i64 - (1 << 19);
            if rng.below(2) == 0 {
                a.lui(rd, imm20);
            } else {
                a.auipc(rd, imm20);
            }
        }
        // Data: loads and stores inside the initialised data, misaligned as often as not.
        10 | 11 => {
            a.load(
                rng.below(7) as u32,
                rd,
                S0,
                rng.below(RANDOM_DATA_LEN as u64 - 8) as i64,
            );
        }
        12 => {
            a.store(
                rng.below(4) as u32,
                rs2,
                S0,
                rng.below(RANDOM_DATA_LEN as u64 - 8) as i64,
            );
        }
        // The stack, from sp downwards: inside it, or past it into the guard when it is small.
        13 => {
            let imm = -(rng.below(2048) as i64) - 1;
            if rng.below(2) == 0 {
                a.store(rng.below(4) as u32, rs2, SP, imm);
            } else {
                a.load(rng.below(7) as u32, rd, SP, imm);
            }
        }
        // A wild address: whatever a scratch register holds.
        14 => {
            if rng.below(2) == 0 {
                a.store(rng.below(4) as u32, rs2, rd, rng.below(4096) as i64 - 2048);
            } else {
                a.load(rng.below(7) as u32, rd, rs1, rng.below(4096) as i64 - 2048);
            }
        }
        15..=17 => {
            let funct3 = rng.pick(&[0u32, 1, 4, 5, 6, 7]);
            let target = label(rng);
            a.branch(funct3, rs1, rs2, &target);
        }
        18 => {
            let target = label(rng);
            a.jal(rng.pick(&[ZERO, rd]), &target);
        }
        // jalr to an instruction already emitted, plus 1 (which the ISA clears) half the time.
        19 => {
            let k = rng.below(a.len() as u64);
            let target = CODE_BASE as i64 + 4 * k as i64 + rng.below(2) as i64;
            a.li(T5, target).jalr(rng.pick(&[ZERO, RA]), T5, 0);
        }
        // jalr wherever a register points: almost always a bad jump.
        20 => {
            a.jalr(ZERO, rs1, rng.below(4096) as i64 - 2048);
        }
        // A host call: exit, or an id that names nothing.
        21 => {
            let wild = rng.next_u64() as i64;
            let id = rng.pick(&[host::EXIT, host::EXIT, 7, -1, wild]);
            a.li(A7, id).ecall();
        }
        _ => {
            a.li(rd, interesting(rng));
        }
    }
}
