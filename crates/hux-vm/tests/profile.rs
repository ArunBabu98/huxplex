//! **G4 · S2**: the profile and `validate_program`, the consensus validity rule
//! ([plan](../../../docs/18-implementation-plan/07-g4-huxvm-execution.md) D6,
//! [ADR-0025](../../../docs/adr/0025-g4-huxvm-foundations.md) §2).
//!
//! | Test | Property |
//! |---|---|
//! | every refusal | each [`Refusal`] variant is produced by the one fault it names, on an otherwise valid program; an exhaustive `match` makes a new variant without a case a compile error |
//! | **G4-T3** (deploy half) | clock and counter reads, floats, atomics, vectors, fences, breakpoints, privileged and custom instructions are each refused at deploy, by name, where they stand |
//! | the decoder | over every (opcode, funct3, funct7), `decode` accepts exactly what an independent transcription of the ISA's tables accepts, refuses the rest under the right class, and every accepted word re-encodes to itself |
//! | corpus | every hand-written program, and a program built by rustc with the documented flags, is accepted and decoded as written |
//! | a real C build | the same Rust program built with the C extension is refused, as compressed |
//! | generated | seeded programs inside the profile are all accepted; with forbidden words mixed in, a program is refused **iff** it holds one, at the first one, under its class |
//! | cost | validation time per byte on adversarial shapes (ignored; run with `--release --ignored`) |

mod common;

use std::collections::HashSet;

use common::{
    Rng,
    asm::{self, Asm, encode, reg::*},
    corpus, fixture,
};
use hux_vm::{
    Refusal,
    container::{self, HEADER_LEN},
    isa::{EBREAK, ECALL, Illegal, decode},
    profile::{MAX_MEMORY, MAX_PROGRAM_LEN},
    validate_program,
};

// ── helpers ─────────────────────────────────────────────────────────────────────────────────

/// A small valid program: `li a0, 1; ecall; j 0`, with 8 bytes of data, 16 of bss and 64 of
/// stack. Every refusal case below is this program with one thing broken.
fn base() -> Asm {
    let mut a = Asm::new();
    a.label("top").li(A0, 1).ecall().j("top");
    a.data(&[1, 2, 3, 4, 5, 6, 7, 8]);
    a.bss(16).stack(64);
    a
}

/// `base()`'s container with the header's `u32` field at `at` set to `value`.
fn with_field(at: usize, value: u32) -> Vec<u8> {
    let mut bytes = base().build();
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    bytes
}

/// Header field offsets (container.rs).
const ENTRY: usize = 8;
const CODE_LEN: usize = 12;
const BSS_LEN: usize = 20;
const STACK_LEN: usize = 24;

/// `bytes` with the byte at `at` set to 0x80.
fn set_byte(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes[at] = 0x80;
    bytes
}

/// A container whose code is exactly `words`, with `base()`'s data, bss and stack.
fn code(words: &[u32]) -> Vec<u8> {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    container::encode(0, &bytes, &[1, 2, 3, 4, 5, 6, 7, 8], 16, 64)
}

/// The refusal for `bytes`; panics if the program is accepted.
fn refusal(bytes: &[u8]) -> Refusal {
    match validate_program(bytes) {
        Ok(_) => panic!("accepted"),
        Err(refusal) => refusal,
    }
}

/// The rule's name. Exhaustive on purpose: a new variant must be given a case here, and then
/// the table in `every_refusal_is_produced_by_its_own_fault` must produce it.
fn name(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::TooLarge { .. } => "too-large",
        Refusal::TruncatedHeader { .. } => "truncated-header",
        Refusal::BadMagic => "bad-magic",
        Refusal::BadVersion { .. } => "bad-version",
        Refusal::ReservedBytes => "reserved-bytes",
        Refusal::BadCodeLength { .. } => "bad-code-length",
        Refusal::LengthMismatch { .. } => "length-mismatch",
        Refusal::BadEntry { .. } => "bad-entry",
        Refusal::BadStackLength { .. } => "bad-stack-length",
        Refusal::TooMuchMemory { .. } => "too-much-memory",
        Refusal::IllegalInstruction { .. } => "illegal-instruction",
        Refusal::BadJumpTarget { .. } => "bad-jump-target",
    }
}

// ── every refusal ───────────────────────────────────────────────────────────────────────────

#[test]
fn every_refusal_is_produced_by_its_own_fault() {
    let valid = base().build();
    validate_program(&valid).expect("the base program is valid");
    let code_len = 3 * 4;

    let mut bad_magic = valid.clone();
    bad_magic[0] = b'X';
    let mut bad_version = valid.clone();
    bad_version[4] = 2;
    let mut trailing = valid.clone();
    trailing.push(0);
    // Data 8 and stack 64, with a bss that brings the total to one byte over the bound.
    let one_over = (MAX_MEMORY + 1 - 8 - 64) as u32;

    let cases: Vec<(&str, Vec<u8>, Refusal)> = vec![
        (
            "one byte over the bound",
            vec![0; MAX_PROGRAM_LEN + 1],
            Refusal::TooLarge {
                len: MAX_PROGRAM_LEN + 1,
            },
        ),
        (
            "a header cut short",
            valid[..HEADER_LEN - 1].to_vec(),
            Refusal::TruncatedHeader {
                len: HEADER_LEN - 1,
            },
        ),
        ("a wrong magic", bad_magic, Refusal::BadMagic),
        ("version 2", bad_version, Refusal::BadVersion { version: 2 }),
        (
            "reserved byte 5 set",
            set_byte(&valid, 5),
            Refusal::ReservedBytes,
        ),
        (
            "reserved byte 6 set",
            set_byte(&valid, 6),
            Refusal::ReservedBytes,
        ),
        (
            "reserved byte 7 set",
            set_byte(&valid, 7),
            Refusal::ReservedBytes,
        ),
        (
            "no code",
            container::encode(0, &[], &[], 0, 64),
            Refusal::BadCodeLength { code_len: 0 },
        ),
        (
            "code that is not whole words",
            with_field(CODE_LEN, 10),
            Refusal::BadCodeLength { code_len: 10 },
        ),
        (
            "a trailing byte",
            trailing,
            Refusal::LengthMismatch {
                len: valid.len() + 1,
                expected: valid.len() as u64,
            },
        ),
        (
            "an entry past the code",
            with_field(ENTRY, code_len),
            Refusal::BadEntry {
                entry: code_len,
                code_len,
            },
        ),
        (
            "an entry between instructions",
            with_field(ENTRY, 2),
            Refusal::BadEntry { entry: 2, code_len },
        ),
        (
            "no stack",
            with_field(STACK_LEN, 0),
            Refusal::BadStackLength { stack_len: 0 },
        ),
        (
            "a misaligned stack",
            with_field(STACK_LEN, 72),
            Refusal::BadStackLength { stack_len: 72 },
        ),
        (
            "one byte more memory than the profile allows",
            with_field(BSS_LEN, one_over),
            Refusal::TooMuchMemory {
                memory: MAX_MEMORY + 1,
            },
        ),
        (
            "an atomic in the middle of the code",
            code(&[asm::i(1, 0, 0, A0, 0x13), 0x1005_252F, ECALL]),
            Refusal::IllegalInstruction {
                offset: 4,
                word: 0x1005_252F,
                reason: Illegal::Atomic,
            },
        ),
        (
            "a jump past the end",
            code(&[ECALL, asm::j(8, ZERO)]),
            Refusal::BadJumpTarget {
                offset: 4,
                target: 12,
            },
        ),
        (
            "a branch before the start",
            code(&[ECALL, asm::b(-8, ZERO, ZERO, 0)]),
            Refusal::BadJumpTarget {
                offset: 4,
                target: -4,
            },
        ),
        (
            "a branch between instructions",
            code(&[asm::b(6, ZERO, ZERO, 1), ECALL, ECALL]),
            Refusal::BadJumpTarget {
                offset: 0,
                target: 6,
            },
        ),
    ];

    let mut produced = HashSet::new();
    for (what, bytes, want) in cases {
        let got = refusal(&bytes);
        assert_eq!(got, want, "{what}");
        assert_eq!(got.rule(), name(&got), "{what}: the rule's name");
        assert!(!got.to_string().is_empty(), "{what}: an empty message");
        produced.insert(got.rule());
    }
    // Every rule, produced at least once. The count is the number of arms in `name`.
    assert_eq!(produced.len(), 12, "a rule has no case: {produced:?}");
}

#[test]
fn the_memory_bound_is_inclusive() {
    // Exactly MAX_MEMORY is accepted; the case above shows one byte more is not.
    let mut a = base();
    a.bss((MAX_MEMORY - 8 - 64) as u32);
    let program = validate_program(&a.build()).expect("exactly the bound");
    assert_eq!(program.memory_len(), MAX_MEMORY);
}

#[test]
fn a_program_at_the_size_bound_is_accepted() {
    // The largest container: header, a jump back to the start, then data to the bound.
    let mut a = Asm::new();
    a.label("top").ecall().j("top");
    a.data(&vec![0x5A; MAX_PROGRAM_LEN - HEADER_LEN - 8]);
    let bytes = a.build();
    assert_eq!(bytes.len(), MAX_PROGRAM_LEN);
    validate_program(&bytes).expect("exactly the size bound");
}

// ── G4-T3, the deploy half ──────────────────────────────────────────────────────────────────

/// Every way out of the profile that an instruction offers, with a standard encoding.
const OUTSIDE: &[(u32, Illegal, &str)] = &[
    (0xC010_2573, Illegal::Csr, "rdtime a0: the wall clock"),
    (0xC000_2573, Illegal::Csr, "rdcycle a0: the cycle counter"),
    (
        0xC020_2573,
        Illegal::Csr,
        "rdinstret a0: the retired-instruction count",
    ),
    (0x3400_1573, Illegal::Csr, "csrrw a0, mscratch, zero"),
    (0x0000_2007, Illegal::Float, "flw f0, 0(zero)"),
    (0x02B5_7553, Illegal::Float, "fadd.d fa0, fa0, fa1"),
    (0x0000_3027, Illegal::Float, "fsd f0, 0(zero)"),
    (0x1005_252F, Illegal::Atomic, "lr.w a0, (a0)"),
    (0x08B5_252F, Illegal::Atomic, "amoswap.w a0, a1, (a0)"),
    (0x0200_0057, Illegal::Vector, "vadd.vv v0, v0, v0"),
    (0x0FF0_000F, Illegal::Fence, "fence"),
    (0x0000_100F, Illegal::Fence, "fence.i"),
    (EBREAK, Illegal::Ebreak, "ebreak"),
    (0x3020_0073, Illegal::System, "mret"),
    (0x1050_0073, Illegal::System, "wfi"),
    (0x1200_0073, Illegal::System, "sfence.vma"),
    (0x6000_4573, Illegal::System, "hlv.b a0, (zero)"),
    (0x0000_000B, Illegal::Opcode, "custom-0"),
    (0x0000_007B, Illegal::Opcode, "custom-3"),
    (0x4501, Illegal::Compressed, "c.li a0, 0"),
    (
        0x0000_003F,
        Illegal::LongEncoding,
        "a 64-bit encoding's first parcel",
    ),
    (
        0x40B5_7533,
        Illegal::Function,
        "andn a0, a0, a1 (B extension)",
    ),
    (
        0x0EB5_5533,
        Illegal::Function,
        "czero.eqz a0, a0, a1 (Zicond)",
    ),
];

#[test]
fn g4_t3_deploy_refuses_clock_reads_floats_atomics_and_privilege_by_name() {
    // Each word, placed after two valid instructions, refuses the program at its own offset,
    // under its own class, and the class's name is what the refusal says.
    for &(word, class, what) in OUTSIDE {
        let bytes = code(&[asm::i(1, 0, 0, A0, 0x13), ECALL, word, ECALL]);
        let got = refusal(&bytes);
        assert_eq!(
            got,
            Refusal::IllegalInstruction {
                offset: 8,
                word,
                reason: class,
            },
            "{what}"
        );
        assert!(
            got.to_string().contains(class.name()),
            "{what}: the message does not name the class: {got}"
        );
    }
    // Every class is reached, so no class is dead code in the refusal.
    let classes: HashSet<_> = OUTSIDE.iter().map(|&(_, class, _)| class).collect();
    assert_eq!(classes.len(), 11, "a class of Illegal has no case");
}

// ── the decoder against the ISA's tables ────────────────────────────────────────────────────

/// RV64IM's acceptance rule, transcribed from the opcode and function tables of the RISC-V
/// unprivileged ISA (20191213), chapters 2, 5 and 7 and the opcode map in chapter 24. Written
/// independently of `isa::decode`, as a table rather than a decoder.
fn rv64im_accepts(word: u32) -> bool {
    let opcode = word & 0x7F;
    let funct3 = (word >> 12) & 7;
    let funct7 = word >> 25;
    match opcode {
        0x37 | 0x17 | 0x6F => true,       // LUI, AUIPC, JAL
        0x67 => funct3 == 0,              // JALR
        0x63 => !matches!(funct3, 2 | 3), // BEQ BNE BLT BGE BLTU BGEU
        0x03 => funct3 != 7,              // LB LH LW LD LBU LHU LWU
        0x23 => funct3 <= 3,              // SB SH SW SD
        0x13 => match funct3 {
            1 => funct7 >> 1 == 0,                   // SLLI: imm[11:6] = 0
            5 => matches!(funct7 >> 1, 0x00 | 0x10), // SRLI, SRAI
            _ => true,                               // ADDI SLTI SLTIU XORI ORI ANDI
        },
        0x1B => match funct3 {
            0 => true,                          // ADDIW
            1 => funct7 == 0,                   // SLLIW
            5 => matches!(funct7, 0x00 | 0x20), // SRLIW, SRAIW
            _ => false,
        },
        0x33 => match funct7 {
            0x00 | 0x01 => true,             // the eight base ops; MUL…REMU
            0x20 => matches!(funct3, 0 | 5), // SUB, SRA
            _ => false,
        },
        0x3B => match funct7 {
            0x00 => matches!(funct3, 0 | 1 | 5),         // ADDW SLLW SRLW
            0x20 => matches!(funct3, 0 | 5),             // SUBW SRAW
            0x01 => matches!(funct3, 0 | 4 | 5 | 6 | 7), // MULW DIVW DIVUW REMW REMUW
            _ => false,
        },
        0x73 => word == ECALL,
        _ => false,
    }
}

/// The class a refused word belongs to, from the opcode map alone. Independent of
/// `isa::decode`.
fn class(word: u32) -> Illegal {
    let opcode = word & 0x7F;
    let funct3 = (word >> 12) & 7;
    if word & 0b11 != 0b11 {
        Illegal::Compressed
    } else if word & 0b1_1111 == 0b1_1111 {
        Illegal::LongEncoding
    } else if word == EBREAK {
        Illegal::Ebreak
    } else {
        match opcode {
            0x2F => Illegal::Atomic,
            0x07 | 0x27 | 0x43 | 0x47 | 0x4B | 0x4F | 0x53 => Illegal::Float,
            0x57 => Illegal::Vector,
            0x0F => Illegal::Fence,
            0x73 if matches!(funct3, 0 | 4) => Illegal::System,
            0x73 => Illegal::Csr,
            0x0B | 0x2B | 0x5B | 0x6B | 0x77 | 0x7B => Illegal::Opcode,
            _ => Illegal::Function,
        }
    }
}

#[test]
fn the_decoder_accepts_exactly_rv64im_and_classes_the_rest() {
    // Acceptance depends only on the opcode (bits 6:0), funct3 (14:12) and funct7 (31:25), and
    // for SYSTEM on the whole word. So: every combination of those three, each with four random
    // fillings of the remaining 15 bits (rd, rs1, rs2), plus the SYSTEM words that matter.
    let mut rng = Rng::new(0x5EED_0002);
    let mut accepted = 0u32;
    let mut words = vec![ECALL, EBREAK];
    for opcode in 0..128u32 {
        for funct3 in 0..8u32 {
            for funct7 in 0..128u32 {
                for _ in 0..4 {
                    let fill = rng.next_u32() & 0x01FF_8F80; // rs2, rs1, rd
                    words.push(funct7 << 25 | fill | funct3 << 12 | opcode);
                }
            }
        }
    }
    for word in words {
        match decode(word) {
            Ok(instr) => {
                assert!(rv64im_accepts(word), "{word:#010x} accepted as {instr:?}");
                // Operand extraction: re-encoding the decoded instruction gives the word back.
                assert_eq!(encode(instr), word, "{word:#010x} decoded as {instr:?}");
                accepted += 1;
            }
            Err(reason) => {
                assert!(!rv64im_accepts(word), "{word:#010x} refused as {reason:?}");
                assert_eq!(reason, class(word), "{word:#010x}");
            }
        }
    }
    // Not a vacuous sweep, and not a lucky one: the count is the tables' own, per opcode, in
    // (funct3, funct7) combinations × 4 fillings, plus `ecall`:
    //   LUI, AUIPC, JAL: 3 × 1024 = 3072      JALR: 128      BRANCH: 6 × 128 = 768
    //   LOAD: 7 × 128 = 896      STORE: 4 × 128 = 512
    //   OP-IMM: 6 × 128 + 2 + 4 = 774      OP-IMM-32: 128 + 1 + 2 = 131
    //   OP: 8 + 8 + 2 = 18      OP-32: 3 + 2 + 5 = 10
    //   (3072 + 128 + 768 + 896 + 512 + 774 + 131 + 18 + 10) × 4 + 1 = 25_237
    assert_eq!(accepted, 25_237);
}

#[test]
fn random_words_agree_with_the_tables() {
    // The structured sweep above pins the fields acceptance depends on; this one draws whole
    // words, so no assumption about which bits matter is built in.
    let mut rng = Rng::new(0x5EED_0003);
    for _ in 0..1_000_000 {
        let word = rng.next_u32();
        match decode(word) {
            Ok(instr) => {
                assert!(rv64im_accepts(word), "{word:#010x}");
                assert_eq!(encode(instr), word, "{word:#010x}");
            }
            Err(reason) => {
                assert!(!rv64im_accepts(word), "{word:#010x}");
                assert_eq!(reason, class(word), "{word:#010x}");
            }
        }
    }
}

// ── the corpus ──────────────────────────────────────────────────────────────────────────────

#[test]
fn the_hand_written_corpus_is_accepted_as_written() {
    for (name, bytes) in corpus() {
        let program = validate_program(&bytes).unwrap_or_else(|r| panic!("{name}: {r}"));
        let parsed = container::parse(&bytes).expect("the framing is valid");
        assert_eq!(program.deployed_len(), bytes.len(), "{name}");
        assert_eq!(program.entry() * 4, parsed.entry as usize, "{name}");
        assert_eq!(program.data(), parsed.data, "{name}");
        assert_eq!(program.bss_len(), parsed.bss_len, "{name}");
        assert_eq!(program.stack_len(), parsed.stack_len, "{name}");
        assert_eq!(program.memory_len(), parsed.memory_len(), "{name}");
        // Every instruction decoded is the word deployed, at its address.
        let words: Vec<u32> = parsed
            .code
            .chunks_exact(4)
            .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
            .collect();
        let encoded: Vec<u32> = program.instructions().iter().map(|&i| encode(i)).collect();
        assert_eq!(encoded, words, "{name}");
    }
}

#[test]
fn a_rust_build_with_the_c_extension_is_refused_as_compressed() {
    // The same hash lock as `rust_hash_lock` in the corpus, built without `-C
    // target-feature=-c,-a` (tests/vectors/README.md). Its first instruction is `c.addi sp,
    // -16`, and the refusal says so.
    let bytes = fixture("hashlock-rust-with-c.hxrv.hex");
    match refusal(&bytes) {
        Refusal::IllegalInstruction {
            offset: 0,
            reason: Illegal::Compressed,
            ..
        } => {}
        other => panic!("refused for the wrong reason: {other}"),
    }
}

// ── generated programs ──────────────────────────────────────────────────────────────────────

/// A random RV64IM word whose direct jump, if it is one, lands on an instruction among
/// `count`, from `index`.
fn valid_word(rng: &mut Rng, index: usize, count: usize) -> u32 {
    loop {
        let word = rng.next_u32();
        if !rv64im_accepts(word) {
            continue;
        }
        let target = rng.below(count as u64) as i64;
        let offset = (target - index as i64) * 4;
        return match word & 0x7F {
            0x6F if (-(1 << 20)..(1 << 20)).contains(&offset) => {
                asm::j(offset, ((word >> 7) & 0x1F) as u8)
            }
            0x63 if (-4096..4096).contains(&offset) => asm::b(
                offset,
                ((word >> 20) & 0x1F) as u8,
                ((word >> 15) & 0x1F) as u8,
                (word >> 12) & 7,
            ),
            // A jump whose drawn target is out of its range: draw again.
            0x6F | 0x63 => continue,
            _ => word,
        };
    }
}

/// A random word outside RV64IM, of a random class, and that class.
fn forbidden_word(rng: &mut Rng) -> (u32, Illegal) {
    let with_opcode = |rng: &mut Rng, opcode: u32| (rng.next_u32() & !0x7F) | opcode;
    let word = match rng.below(11) {
        0 => rng.next_u32() & !0b11 | rng.below(3) as u32,
        1 => rng.next_u32() | 0b1_1111,
        2 => with_opcode(rng, 0x2F),
        3 => {
            let opcode = rng.pick(&[0x07, 0x27, 0x43, 0x47, 0x4B, 0x4F, 0x53]);
            with_opcode(rng, opcode)
        }
        4 => with_opcode(rng, 0x57),
        5 => with_opcode(rng, 0x0F),
        6 => {
            let funct3 = rng.pick(&[1u32, 2, 3, 5, 6, 7]);
            with_opcode(rng, 0x73) & !0x7000 | funct3 << 12
        }
        7 => EBREAK,
        8 => loop {
            let word = with_opcode(rng, 0x73) & !0x7000 | rng.pick(&[0u32, 4]) << 12;
            if word != ECALL && word != EBREAK {
                break word;
            }
        },
        9 => {
            let opcode = rng.pick(&[0x0B, 0x2B, 0x5B, 0x6B, 0x77, 0x7B]);
            with_opcode(rng, opcode)
        }
        _ => loop {
            let opcode = rng.pick(&[0x67, 0x63, 0x03, 0x23, 0x13, 0x1B, 0x33, 0x3B]);
            let word = with_opcode(rng, opcode);
            if !rv64im_accepts(word) {
                break word;
            }
        },
    };
    (word, class(word))
}

/// A random container around `words`: random data, bss, stack and entry, all inside the
/// profile.
fn container_around(rng: &mut Rng, words: &[u32]) -> Vec<u8> {
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let data: Vec<u8> = (0..rng.below(64)).map(|_| rng.next_u32() as u8).collect();
    let stack = 16 * (1 + rng.below(4096)) as u32;
    let bss = rng.below(MAX_MEMORY - data.len() as u64 - u64::from(stack) + 1) as u32;
    let entry = 4 * rng.below(words.len() as u64) as u32;
    container::encode(entry, &code, &data, bss, stack)
}

#[test]
fn generated_programs_inside_the_profile_are_accepted() {
    let mut rng = Rng::new(0x5EED_0004);
    for seed in 0..2_000 {
        let count = 1 + rng.below(256) as usize;
        let words: Vec<u32> = (0..count).map(|i| valid_word(&mut rng, i, count)).collect();
        let bytes = container_around(&mut rng, &words);
        let program = validate_program(&bytes).unwrap_or_else(|r| panic!("seed {seed}: {r}"));
        let encoded: Vec<u32> = program.instructions().iter().map(|&i| encode(i)).collect();
        assert_eq!(encoded, words, "seed {seed}");
    }
}

#[test]
fn a_program_is_refused_iff_it_holds_a_forbidden_word() {
    // The generator knows where it put each forbidden word, so whether the program should be
    // refused, and at which offset, is decided by construction, not by the validator.
    let mut rng = Rng::new(0x5EED_0005);
    let mut refused = 0;
    for seed in 0..2_000 {
        let count = 1 + rng.below(256) as usize;
        let mut first_forbidden = None;
        let words: Vec<u32> = (0..count)
            .map(|i| {
                if rng.below(128) == 0 {
                    let (word, class) = forbidden_word(&mut rng);
                    first_forbidden.get_or_insert((i, word, class));
                    word
                } else {
                    valid_word(&mut rng, i, count)
                }
            })
            .collect();
        let bytes = container_around(&mut rng, &words);
        match (validate_program(&bytes), first_forbidden) {
            (Ok(_), None) => {}
            (Err(got), Some((index, word, reason))) => {
                assert_eq!(
                    got,
                    Refusal::IllegalInstruction {
                        offset: index as u32 * 4,
                        word,
                        reason,
                    },
                    "seed {seed}"
                );
                refused += 1;
            }
            (Ok(_), Some(first)) => panic!("seed {seed}: accepted, holding {first:?}"),
            (Err(got), None) => panic!("seed {seed}: refused a valid program: {got}"),
        }
    }
    // Both outcomes are exercised, not only one.
    assert!((500..1_500).contains(&refused), "{refused} of 2000 refused");
}

// ── cost ────────────────────────────────────────────────────────────────────────────────────

#[test]
#[ignore = "timing: run with `cargo test --release -p hux-vm -- --ignored --nocapture`"]
fn validation_time_per_byte_on_adversarial_shapes() {
    // The deploy path takes hostile bytes (ADR-0025 §4), so its worst case per byte is
    // measured, not assumed. Each shape is the largest container of its kind.
    let room = MAX_PROGRAM_LEN - HEADER_LEN;
    let words = room / 4;
    let shapes: Vec<(&str, Vec<u8>)> = vec![
        (
            "straight-line arithmetic",
            code_only(&vec![0x0015_0513; words]),
        ),
        ("every word a branch to the start", {
            let all: Vec<u32> = (0..words)
                .map(|i| asm::b(-((i as i64 * 4) % 4096), ZERO, ZERO, 0))
                .collect();
            code_only(&all)
        }),
        ("every word a jal to the start", {
            let all: Vec<u32> = (0..words).map(|i| asm::j(-(i as i64 * 4), ZERO)).collect();
            code_only(&all)
        }),
        ("valid until the last word", {
            let mut all = vec![0x0015_0513; words];
            *all.last_mut().unwrap() = 0x1005_252F;
            code_only(&all)
        }),
        ("one instruction, the rest data", {
            container::encode(0, &ECALL.to_le_bytes(), &vec![0; room - 4], 0, 16)
        }),
    ];
    for (name, bytes) in shapes {
        assert_eq!(bytes.len(), MAX_PROGRAM_LEN, "{name}");
        let rounds = 200;
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            std::hint::black_box(validate_program(std::hint::black_box(&bytes)).ok());
        }
        let per_byte = start.elapsed().as_nanos() as f64 / (rounds * bytes.len()) as f64;
        println!("{name:<36} {per_byte:>6.2} ns/byte");
    }
}

/// A container of exactly `words`, with a 16-byte stack and nothing else.
fn code_only(words: &[u32]) -> Vec<u8> {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    container::encode(0, &bytes, &[], 0, 16)
}
