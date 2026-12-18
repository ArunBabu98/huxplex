//! The program container, `HXRV` v1: the bytes a code resource holds (G4 plan D6).
//!
//! ELF is not used on-chain. It has many optional parts, and each is a parser path a hostile
//! deployer could aim at. The container is instead one fixed header and two blobs, and every
//! header field is checked:
//!
//! ```text
//! offset  size  field
//!      0     4  magic       "HXRV"
//!      4     1  version     1
//!      5     3  reserved    zero
//!      8     4  entry       byte offset of the first instruction to run, within the code
//!     12     4  code_len    bytes of code: a non-zero multiple of 4
//!     16     4  data_len    bytes of initialised data
//!     20     4  bss_len     bytes of zeroed memory after the data
//!     24     4  stack_len   bytes of stack: a non-zero multiple of 16
//!     28     …  the code, then the data; nothing after
//! ```
//!
//! Integers are little-endian. Where each part goes in memory is fixed by the
//! [address map](crate::profile). [`parse`] checks the framing; [`crate::validate_program`]
//! checks it and then every instruction.

use crate::profile::{INSTRUCTION_LEN, MAX_MEMORY, MAX_PROGRAM_LEN, STACK_ALIGN};
use crate::validate::Refusal;

/// The four bytes every container starts with.
pub const MAGIC: [u8; 4] = *b"HXRV";
/// The container version this crate reads and writes.
pub const VERSION: u8 = 1;
/// The header's length in bytes.
pub const HEADER_LEN: usize = 28;

/// A container whose framing is valid: the header's fields, and the two blobs they frame.
///
/// Valid framing means: the container is no larger than [`MAX_PROGRAM_LEN`]; the magic, version
/// and reserved bytes are exact; the code is a non-zero whole number of instructions; the
/// container is exactly header, code and data; the entry point is an instruction in the code;
/// the stack is a non-zero multiple of [`STACK_ALIGN`]; and data, bss and stack together are at
/// most [`MAX_MEMORY`]. The instructions themselves are not yet checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Container<'a> {
    /// Byte offset of the entry instruction within [`Container::code`]: a multiple of 4.
    pub entry: u32,
    /// The code: a non-zero whole number of 32-bit little-endian words.
    pub code: &'a [u8],
    /// The initialised data, placed at [`crate::profile::DATA_BASE`].
    pub data: &'a [u8],
    /// Zeroed bytes after the data.
    pub bss_len: u32,
    /// Bytes of stack, ending at [`crate::profile::STACK_TOP`].
    pub stack_len: u32,
}

impl Container<'_> {
    /// The memory the program declares: data, bss and stack. At most [`MAX_MEMORY`].
    pub fn memory_len(&self) -> u64 {
        self.data.len() as u64 + u64::from(self.bss_len) + u64::from(self.stack_len)
    }
}

/// The little-endian `u32` at `at`. The caller has checked that four bytes are there.
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Parses `bytes` and checks the container's framing, in a fixed order that the HuxVM spec
/// gives, so the first failing check, and so the refusal, is the same on every node:
///
/// 1. size: `too-large`, then `truncated-header`;
/// 2. the fixed bytes: `bad-magic`, `bad-version`, `reserved-bytes`;
/// 3. the code and the length: `bad-code-length`, then `length-mismatch`;
/// 4. the entry point: `bad-entry`;
/// 5. memory: `bad-stack-length`, then `too-much-memory`.
///
/// Constant time apart from the slicing: it reads the header, never the blobs.
pub fn parse(bytes: &[u8]) -> Result<Container<'_>, Refusal> {
    if bytes.len() > MAX_PROGRAM_LEN {
        return Err(Refusal::TooLarge { len: bytes.len() });
    }
    if bytes.len() < HEADER_LEN {
        return Err(Refusal::TruncatedHeader { len: bytes.len() });
    }
    if bytes[0..4] != MAGIC {
        return Err(Refusal::BadMagic);
    }
    if bytes[4] != VERSION {
        return Err(Refusal::BadVersion { version: bytes[4] });
    }
    if bytes[5..8] != [0, 0, 0] {
        return Err(Refusal::ReservedBytes);
    }

    let entry = u32_at(bytes, 8);
    let code_len = u32_at(bytes, 12);
    let data_len = u32_at(bytes, 16);
    let bss_len = u32_at(bytes, 20);
    let stack_len = u32_at(bytes, 24);

    if code_len == 0 || u64::from(code_len) % INSTRUCTION_LEN != 0 {
        return Err(Refusal::BadCodeLength { code_len });
    }
    // Every field is a u32, so the sums below cannot overflow a u64.
    let expected = HEADER_LEN as u64 + u64::from(code_len) + u64::from(data_len);
    if bytes.len() as u64 != expected {
        return Err(Refusal::LengthMismatch {
            len: bytes.len(),
            expected,
        });
    }
    if u64::from(entry) % INSTRUCTION_LEN != 0 || entry >= code_len {
        return Err(Refusal::BadEntry { entry, code_len });
    }
    if stack_len == 0 || u64::from(stack_len) % STACK_ALIGN != 0 {
        return Err(Refusal::BadStackLength { stack_len });
    }
    let memory = u64::from(data_len) + u64::from(bss_len) + u64::from(stack_len);
    if memory > MAX_MEMORY {
        return Err(Refusal::TooMuchMemory { memory });
    }

    // The length check above makes these in bounds: code_len + data_len = len − HEADER_LEN.
    let code_end = HEADER_LEN + code_len as usize;
    Ok(Container {
        entry,
        code: &bytes[HEADER_LEN..code_end],
        data: &bytes[code_end..],
        bss_len,
        stack_len,
    })
}

/// Writes a container. The inverse of [`parse`] for every container `parse` accepts; it does
/// not check the result. For authoring tools and tests, never on the consensus path.
///
/// # Panics
///
/// If `code` or `data` is longer than `u32::MAX` bytes, which no valid container can be.
pub fn encode(entry: u32, code: &[u8], data: &[u8], bss_len: u32, stack_len: u32) -> Vec<u8> {
    let len = |blob: &[u8]| u32::try_from(blob.len()).expect("a blob longer than 4 GiB");
    let mut out = Vec::with_capacity(HEADER_LEN + code.len() + data.len());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&[VERSION, 0, 0, 0]);
    for value in [entry, len(code), len(data), bss_len, stack_len] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(code);
    out.extend_from_slice(data);
    out
}
