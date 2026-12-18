//! The test assembler, checked against a standard one (G4 plan D16).
//!
//! The conformance vectors (`tests/conformance`) were assembled by LLVM's RISC-V assembler from
//! riscv-tests' sources. Every word in their code is an RV64IM instruction, and between them
//! they hold every RV64IM instruction. So decoding each word and re-encoding it with the test
//! assembler must give the word back, and if it does for all of them, the assembler encodes
//! every instruction the way a standard assembler does.
//!
//! This is what lets the hand-written programs in the other tests be trusted to say what they
//! appear to say.

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use common::asm::encode;
use hux_vm::container;
use hux_vm::isa::{self, Instr};

/// Every code word of every conformance vector.
fn conformance_words() -> Vec<(String, u32)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/conformance/vectors");
    let mut words = Vec::new();
    for suite in ["rv64ui", "rv64um"] {
        let mut paths: Vec<_> = std::fs::read_dir(root.join(suite))
            .expect("the conformance vectors")
            .map(|entry| entry.expect("a directory entry").path())
            .filter(|path| path.to_string_lossy().ends_with(".hxrv.hex"))
            .collect();
        paths.sort();
        for path in paths {
            let bytes = common::hex_file(&path.to_string_lossy());
            let parsed = container::parse(&bytes).expect("a valid container");
            let name = path
                .file_name()
                .expect("a name")
                .to_string_lossy()
                .into_owned();
            for chunk in parsed.code.chunks_exact(4) {
                let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                words.push((name.clone(), word));
            }
        }
    }
    words
}

/// The mnemonic-level name of an instruction: its variant and operation, without operands.
fn kind(instr: &Instr) -> String {
    match instr {
        Instr::Lui { .. } => "lui".into(),
        Instr::Auipc { .. } => "auipc".into(),
        Instr::Jal { .. } => "jal".into(),
        Instr::Jalr { .. } => "jalr".into(),
        Instr::Branch { cond, .. } => format!("branch {cond:?}"),
        Instr::Load { width, .. } => format!("load {width:?}"),
        Instr::Store { width, .. } => format!("store {width:?}"),
        Instr::OpImm { op, .. } => format!("op-imm {op:?}"),
        Instr::Op { op, .. } => format!("op {op:?}"),
        Instr::OpImm32 { op, .. } => format!("op-imm-32 {op:?}"),
        Instr::Op32 { op, .. } => format!("op-32 {op:?}"),
        Instr::Ecall => "ecall".into(),
    }
}

#[test]
fn the_assembler_encodes_every_conformance_word_as_llvm_did() {
    let words = conformance_words();
    assert!(words.len() > 10_000, "only {} words", words.len());
    for (file, word) in words {
        let instr = isa::decode(word).unwrap_or_else(|e| panic!("{file}: {word:#010x}: {e}"));
        assert_eq!(encode(instr), word, "{file}: {instr:?}");
    }
}

#[test]
fn the_conformance_words_hold_every_rv64im_instruction() {
    let seen: BTreeSet<String> = conformance_words()
        .iter()
        .map(|&(_, word)| kind(&isa::decode(word).expect("decodes")))
        .collect();
    // RV64I: 2 upper-immediate, 2 jumps, 6 branches, 7 loads, 4 stores, 9 register-immediate,
    // 10 register-register, 4 + 5 word forms, ecall: 50. M: 8 + 5: 13. In all, 63.
    assert_eq!(seen.len(), 63, "{seen:#?}");
}
