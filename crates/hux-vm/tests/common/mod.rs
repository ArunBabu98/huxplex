//! Shared fixtures for the `hux-vm` integration tests: the assembler, a reproducible RNG, and
//! the hand-written program corpus. Each test file uses a subset, hence the `allow`.
#![allow(dead_code)]

pub mod asm;

use asm::{Asm, reg::*};
use hux_vm::profile::DATA_BASE;

/// Host function ids the corpus calls. **Provisional:** the host interface is frozen at G4 · S5
/// (plan D9). Validity does not depend on them, because an `ecall`'s function id is a register
/// value, checked when the call runs.
pub mod host {
    /// `exit(code)`: ends the program; 1 accepts.
    pub const EXIT: i64 = 0;
    /// `len(object, index) -> u64`.
    pub const LEN: i64 = 1;
    /// `read(object, index, offset, dst, len)`.
    pub const READ: i64 = 2;
    /// `hash(src, len, dst)`.
    pub const HASH: i64 = 3;
    /// Object id: the proof's arguments.
    pub const ARGS: i64 = 0;
    /// Object id: an input resource's data.
    pub const INPUT_DATA: i64 = 1;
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

/// A hash lock: accept iff the program-hash of the arguments equals the first input's data
/// (32 bytes); reject otherwise, including when the stored hash is not 32 bytes or the preimage
/// is over 256 bytes. The same predicate as the Rust-built fixture.
pub fn hash_lock() -> Vec<u8> {
    let mut a = Asm::new();
    // Frame: [sp, sp+32) expected hash, [sp+32, sp+64) digest, [sp+64, sp+320) preimage.
    a.addi(SP, SP, -320);
    a.li(A0, host::INPUT_DATA).li(A1, 0).host(host::LEN);
    a.li(T0, 32).bne(A0, T0, "reject");
    a.li(A0, host::INPUT_DATA)
        .li(A1, 0)
        .li(A2, 0)
        .mv(A3, SP)
        .li(A4, 32)
        .host(host::READ);
    a.li(A0, host::ARGS).li(A1, 0).host(host::LEN).mv(S0, A0);
    a.li(T0, 256).bltu(T0, S0, "reject");
    a.li(A0, host::ARGS)
        .li(A1, 0)
        .li(A2, 0)
        .addi(A3, SP, 64)
        .mv(A4, S0)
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

/// `len(ARGS, 0)` forever.
pub fn host_loop() -> Vec<u8> {
    let mut a = Asm::new();
    a.label("again")
        .li(A0, host::ARGS)
        .li(A1, 0)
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
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let hex: String = text.split_whitespace().collect();
    hex::decode(hex).unwrap_or_else(|e| panic!("{path}: {e}"))
}
