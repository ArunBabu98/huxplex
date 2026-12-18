//! The host interface v1: what a program can ask of the node, through `ecall` (plan D9).
//!
//! # Calling convention
//!
//! A host call is `ecall` with the function id in `a7` (x17) and its arguments in `a0`–`a5`
//! (x10–x15). A function with a result writes it to `a0`; a function without one changes no
//! register. An id that names no function traps when the call runs
//! ([`Trap::UnknownHostFunction`](crate::vm::Trap::UnknownHostFunction)): the id is a register
//! value, so it cannot be checked at deploy (ADR-0025 amendment of 2026-12-17).
//!
//! # The functions
//!
//! | id | function | result | charge |
//! |---:|---|---|---|
//! | 0 | [`EXIT`]`(code)` | ends the run | `host_base` |
//! | 1 | [`INPUT_INDEX`]`()` | this input's index | `host_base` |
//! | 2 | [`COUNT`]`(object)` | the object's number of items | `host_base` |
//! | 3 | [`LEN`]`(object, index, field)` | the field's length in bytes | `host_base` |
//! | 4 | [`READ`]`(object, index, field, offset, dst, len)` | none | `read_call(len)` |
//! | 5 | [`HASH`]`(src, len, dst)` | none | `hash_call(len)` |
//! | 6 | [`VERIFY_WITNESS`]`(witness, key, key_len)` | 1 or 0 | `verify_call(key_len, body)` |
//! | `0x100`–`0x1FF` | [`RESERVED`] for proof-verified logic (ADR-0025 §5) | traps | none |
//!
//! Every other id traps. The charges are [`GasSchedule`](crate::schedule::GasSchedule)'s.
//!
//! ## Objects and fields
//!
//! A program reads only the transaction it is validating, through typed fields, so it needs no
//! decoder for the ledger's encoding ([`object`], [`field`]):
//!
//! | object | items | fields |
//! |---|---|---|
//! | [`object::INPUTS`] | the consumed resources, in the body's order | every resource field |
//! | [`object::OUTPUTS`] | the created resources, in the body's order | every resource field |
//! | [`object::ARGS`] | one: this input's program proof, the bytes the spender supplied | [`field::BYTES`] |
//! | [`object::TX_ID`] | one: the transaction id, 32 bytes | [`field::BYTES`] |
//!
//! A resource's fields are [`field::LOGIC_REF`] (32 bytes), [`field::LABEL`] (32),
//! [`field::QUANTITY`] (16, little-endian), [`field::DATA`] (its length), [`field::NONCE`]
//! (8, little-endian) and [`field::COMMITMENT`] (32: the commitment the body names, so reading
//! it hashes nothing).
//!
//! # What each function does, in order
//!
//! A call is **charged first** ([`crate::host`]'s charges), then its arguments are checked in a
//! fixed order, and the first failure ends the run, before the call has any effect:
//!
//! - **`exit(code)`** ends the run: accepted if `code` is [`EXIT_ACCEPT`], rejected otherwise.
//! - **`input_index()`** returns the index, among the inputs, of the input this program runs for.
//! - **`count(object)`**: an unknown object traps (`unknown-object`).
//! - **`len(object, index, field)`**: unknown object; then an index at or past `count(object)`
//!   (`no-such-item`); then a field the object does not have (`unknown-field`).
//! - **`read(object, index, field, offset, dst, len)`** copies `len` bytes of the field, from
//!   `offset`, to memory at `dst`: the checks of `len`; then `offset + len` past the field's end
//!   (`read-out-of-range`); then the destination, as a store of `len` bytes would be checked.
//! - **`hash(src, len, dst)`** writes the 32-byte BLAKE3 hash, in the domain
//!   `huxplex:program-hash:v1`, of `len` bytes at `src`, to `dst`: the source as a load of
//!   `len` bytes; then the destination as a store of 32.
//! - **`verify_witness(witness, key, key_len)`** returns 1 iff `witnesses[witness]` is a valid
//!   signature by the key over the transaction's body, under `huxplex-{network}:tx:v1`: the
//!   signature logic's own check. The key is `key_len` bytes at `key`, checked as a load, in
//!   the encoding signature-logic resources carry, `Codec(WirePublicKey)`. A key that does not
//!   decode, of a scheme other than the transaction suite's, or a witness index past the end
//!   returns 0: these are facts about the data, not misuse of the interface, and 0 never
//!   accepts. A witness verified with result 1 is recorded as used (D12).
//!
//! A memory range is checked as one access: it must lie wholly in the data and bss or wholly
//! in the stack. If not, and its first byte is in the stack guard, the run is
//! [stack exhausted](crate::vm::Outcome::StackExhausted); otherwise it traps `out-of-bounds`.
//! A range of zero bytes is not checked: it touches nothing.

mod call;
mod view;

pub(crate) use call::{GuestMemory, Host, HostStop, MemoryFault};
pub use view::{TxView, ViewError};

use crate::isa::Reg;

/// The register that holds a host call's function id: `a7`.
pub const ID_REGISTER: Reg = 17;

/// The register that holds a host call's first argument, and receives its result: `a0`.
pub const ARG0_REGISTER: Reg = 10;

/// `exit(code)`: ends the program. Its outcome is [`crate::vm::Outcome::Accepted`] if `code` is
/// [`EXIT_ACCEPT`], and [`crate::vm::Outcome::Rejected`] with `code` otherwise.
pub const EXIT: u64 = 0;

/// `input_index() -> index`: which input, among the transaction's inputs, this run is for.
pub const INPUT_INDEX: u64 = 1;

/// `count(object) -> n`: how many items `object` has.
pub const COUNT: u64 = 2;

/// `len(object, index, field) -> n`: the length in bytes of a field of an item.
pub const LEN: u64 = 3;

/// `read(object, index, field, offset, dst, len)`: copies bytes of a field into memory.
pub const READ: u64 = 4;

/// `hash(src, len, dst)`: BLAKE3-256 of memory, in the domain `huxplex:program-hash:v1`.
pub const HASH: u64 = 5;

/// `verify_witness(witness, key, key_len) -> 0 | 1`: whether a witness is the key's
/// signature over this transaction.
pub const VERIFY_WITNESS: u64 = 6;

/// The ids reserved for proof-verified logic (ADR-0025 §5, plan D5): undefined in v1, so a call
/// to one traps like any unknown id. Reserved so that nothing else takes them.
pub const RESERVED: std::ops::RangeInclusive<u64> = 0x100..=0x1FF;

/// The `exit` code that accepts. Any other code rejects, so a program that exits with a zeroed
/// or forgotten register rejects: accepting is never the default.
pub const EXIT_ACCEPT: u64 = 1;

/// The objects a program can read (see the [module documentation](self)).
pub mod object {
    /// The consumed resources, in the body's order.
    pub const INPUTS: u64 = 0;
    /// The created resources, in the body's order.
    pub const OUTPUTS: u64 = 1;
    /// This input's program proof: the arguments the spender supplied. One item.
    pub const ARGS: u64 = 2;
    /// The transaction id. One item, 32 bytes.
    pub const TX_ID: u64 = 3;
}

/// The fields of an object's items (see the [module documentation](self)).
pub mod field {
    /// A resource's `logic_ref`: 32 bytes.
    pub const LOGIC_REF: u64 = 0;
    /// A resource's `label`: 32 bytes.
    pub const LABEL: u64 = 1;
    /// A resource's `quantity`: 16 bytes, little-endian.
    pub const QUANTITY: u64 = 2;
    /// A resource's `data`: its length.
    pub const DATA: u64 = 3;
    /// A resource's `nonce`: 8 bytes, little-endian.
    pub const NONCE: u64 = 4;
    /// A resource's commitment, as the body names it: 32 bytes.
    pub const COMMITMENT: u64 = 5;
    /// The bytes of a one-item object ([`super::object::ARGS`], [`super::object::TX_ID`]).
    pub const BYTES: u64 = 0;
}
