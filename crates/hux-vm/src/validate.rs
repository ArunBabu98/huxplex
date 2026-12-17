//! `validate_program`: the consensus validity rule for HuxVM programs (ADR-0025 §2, plan D6).
//!
//! A program is valid **iff** [`validate_program`] accepts it. The rule is one linear pass over
//! hostile bytes (ADR-0025 §4):
//!
//! 1. the container's framing ([`crate::container::parse`]), a constant-time header check;
//! 2. every code word, in address order: it must decode as RV64IM ([`crate::isa::decode`]), and
//!    if it is a direct jump (`jal` or a branch), its target must be an instruction in the code.
//!
//! The first failing check refuses the program, and the [`Refusal`] names its rule. The order
//! is fixed, so every node refuses a bad program for the same reason. Work and memory are linear
//! in the program's length: each word is decoded once, in constant time, and nothing is
//! allocated beyond one decoded instruction per word and a copy of the data.
//!
//! An indirect jump (`jalr`) computes its target, so it is checked when it executes. Which host
//! function an `ecall` invokes is a register value, so it too is checked when it executes.

use crate::container::{self, Container};
use crate::isa::{self, Illegal, Instr};
use crate::profile::INSTRUCTION_LEN;

/// Why a program is not valid. Each variant is one rule, named by [`Refusal::rule`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The container is longer than [`crate::profile::MAX_PROGRAM_LEN`].
    #[error("the program is {len} bytes, more than a code resource can hold")]
    TooLarge {
        /// The container's length.
        len: usize,
    },
    /// The container is shorter than its header.
    #[error("the program is {len} bytes, shorter than the container header")]
    TruncatedHeader {
        /// The container's length.
        len: usize,
    },
    /// The first four bytes are not `"HXRV"`.
    #[error("not an HXRV container")]
    BadMagic,
    /// The container version is not one this node reads.
    #[error("container version {version} is not supported")]
    BadVersion {
        /// The version byte.
        version: u8,
    },
    /// The header's reserved bytes are not zero.
    #[error("the container header's reserved bytes are not zero")]
    ReservedBytes,
    /// The code is empty, or not a whole number of 4-byte instructions.
    #[error("code length {code_len} is not a non-zero multiple of 4")]
    BadCodeLength {
        /// The header's `code_len`.
        code_len: u32,
    },
    /// The container is not exactly header, code and data.
    #[error("the program is {len} bytes, but its header describes {expected}")]
    LengthMismatch {
        /// The container's length.
        len: usize,
        /// The length the header describes.
        expected: u64,
    },
    /// The entry point is not an instruction in the code.
    #[error("entry offset {entry} is not an instruction in {code_len} bytes of code")]
    BadEntry {
        /// The header's `entry`.
        entry: u32,
        /// The header's `code_len`.
        code_len: u32,
    },
    /// The stack is empty, or not a multiple of 16 bytes.
    #[error("stack length {stack_len} is not a non-zero multiple of 16")]
    BadStackLength {
        /// The header's `stack_len`.
        stack_len: u32,
    },
    /// Data, bss and stack together exceed [`crate::profile::MAX_MEMORY`].
    #[error("the program declares {memory} bytes of memory, more than the profile allows")]
    TooMuchMemory {
        /// Data, bss and stack, in bytes.
        memory: u64,
    },
    /// A code word is not an RV64IM instruction.
    #[error("code offset {offset:#x}: {word:#010x} is {reason}")]
    IllegalInstruction {
        /// The word's byte offset within the code.
        offset: u32,
        /// The word.
        word: u32,
        /// The class of encoding it belongs to.
        reason: Illegal,
    },
    /// A `jal` or branch whose target is not an instruction in the code: outside it, or not on
    /// a 4-byte boundary.
    #[error("code offset {offset:#x}: the jump to code offset {target} is not an instruction")]
    BadJumpTarget {
        /// The jump's byte offset within the code.
        offset: u32,
        /// The target's byte offset within the code, as computed: it may be negative.
        target: i64,
    },
}

impl Refusal {
    /// The rule's stable name, as the HuxVM spec lists it. A name never changes meaning once
    /// published, because a refusal's reason is part of a transaction's error.
    pub const fn rule(&self) -> &'static str {
        match self {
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
}

/// A valid program: what [`validate_program`] accepted, decoded once and ready to run any
/// number of times.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    /// The deployed container's length in bytes, for the instantiation charge.
    len: usize,
    /// The index of the entry instruction in `code`.
    entry: usize,
    /// Every instruction, decoded. Instruction `i` is at `CODE_BASE + 4i`.
    code: Vec<Instr>,
    /// The initialised data.
    data: Vec<u8>,
    /// Zeroed bytes after the data.
    bss_len: u32,
    /// Bytes of stack.
    stack_len: u32,
}

impl Program {
    /// The deployed container's length in bytes: what instantiation is charged per byte for.
    pub fn deployed_len(&self) -> usize {
        self.len
    }

    /// The index, in [`Program::instructions`], of the first instruction to run.
    pub fn entry(&self) -> usize {
        self.entry
    }

    /// Every instruction, in address order. Never empty.
    pub fn instructions(&self) -> &[Instr] {
        &self.code
    }

    /// The initialised data, placed at [`crate::profile::DATA_BASE`].
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Zeroed bytes after the data.
    pub fn bss_len(&self) -> u32 {
        self.bss_len
    }

    /// Bytes of stack, ending at [`crate::profile::STACK_TOP`].
    pub fn stack_len(&self) -> u32 {
        self.stack_len
    }

    /// The memory the program declares: data, bss and stack.
    pub fn memory_len(&self) -> u64 {
        self.data.len() as u64 + u64::from(self.bss_len) + u64::from(self.stack_len)
    }
}

/// Decides whether `bytes` is a valid HuxVM program, and if so, decodes it.
///
/// This is the consensus validity rule: a code resource may be created only with a program it
/// accepts, and every node must accept and refuse exactly the same programs for the same reason.
/// See the [module documentation](self) for the checks and their order.
pub fn validate_program(bytes: &[u8]) -> Result<Program, Refusal> {
    let container = container::parse(bytes)?;
    let code = decode_code(&container)?;
    Ok(Program {
        len: bytes.len(),
        entry: (u64::from(container.entry) / INSTRUCTION_LEN) as usize,
        code,
        data: container.data.to_vec(),
        bss_len: container.bss_len,
        stack_len: container.stack_len,
    })
}

/// Decodes every word in address order. The first word that is not an instruction, or that is
/// a direct jump to somewhere that is not one, refuses the program.
fn decode_code(container: &Container<'_>) -> Result<Vec<Instr>, Refusal> {
    let count = container.code.len() / INSTRUCTION_LEN as usize;
    let mut code = Vec::with_capacity(count);
    for (index, bytes) in container
        .code
        .chunks_exact(INSTRUCTION_LEN as usize)
        .enumerate()
    {
        // The container holds at most MAX_PROGRAM_LEN (64 KiB) bytes, so offsets fit a u32.
        let offset = (index as u64 * INSTRUCTION_LEN) as u32;
        let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let instr = isa::decode(word).map_err(|reason| Refusal::IllegalInstruction {
            offset,
            word,
            reason,
        })?;
        if let Instr::Jal { offset: jump, .. } | Instr::Branch { offset: jump, .. } = instr {
            let target = i64::from(offset) + jump;
            if !is_instruction(target, container.code.len()) {
                return Err(Refusal::BadJumpTarget { offset, target });
            }
        }
        code.push(instr);
    }
    Ok(code)
}

/// Whether byte offset `target` is the start of an instruction in `code_len` bytes of code.
fn is_instruction(target: i64, code_len: usize) -> bool {
    // `target` is an instruction offset (< 64 Ki) plus a 21-bit jump offset, so it cannot
    // overflow, and a non-negative value fits in a u64.
    target >= 0 && (target as u64) % INSTRUCTION_LEN == 0 && (target as u64) < code_len as u64
}
