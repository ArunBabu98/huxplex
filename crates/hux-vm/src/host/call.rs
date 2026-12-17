//! The host functions themselves: one implementation, called by both the interpreter and the
//! reference through [`GuestMemory`] (plan D9).
//!
//! The two engines are independent in what D15 asks of them, the instruction set and the
//! memory model, and each implements [`GuestMemory`] over its own memory. The host functions
//! are one specification with one implementation: a second copy would only be a second place
//! for a bug. They are checked directly instead, function by function, with exact gas
//! (`tests/host.rs`).

use hux_crypto::{hash::domain::HashDomain, traits::state_hasher};
use hux_types::{codec::from_canonical, consensus::MAX_RESOURCE_LEN, wire::WirePublicKey};

use super::view::{Missing, TxView};
use super::{
    ARG0_REGISTER, COUNT, EXIT, HASH, ID_REGISTER, INPUT_INDEX, LEN, READ, VERIFY_WITNESS,
};
use crate::schedule::GasSchedule;
use crate::vm::Trap;

/// Why a memory range could not be accessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemoryFault {
    /// The range's first byte is in the guard below the stack.
    StackExhausted,
    /// Anything else outside the program's memory.
    OutOfBounds,
}

/// A program's memory, as the host functions reach it. Each engine implements it over its own
/// memory model, with the rule every load and store follows: a range is served iff it lies
/// wholly in one region, and a fault is classified by the range's first byte.
pub(crate) trait GuestMemory {
    /// The `len` bytes at `addr`. Never called with `len == 0`.
    fn bytes(&self, addr: u64, len: u64) -> Result<&[u8], MemoryFault>;
    /// The `len` bytes at `addr`, for writing. Never called with `len == 0`.
    fn bytes_mut(&mut self, addr: u64, len: u64) -> Result<&mut [u8], MemoryFault>;
}

/// How a host call stops the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostStop {
    /// `exit(code)`.
    Exit(u64),
    /// A trap.
    Trap(Trap),
    /// The call's charge exceeded the gas remaining.
    OutOfGas,
    /// A range's first byte is in the stack guard.
    StackExhausted,
}

/// The host side of one run: the view it reads, the schedule it charges by, and the witnesses
/// it has verified so far.
pub(crate) struct Host<'v> {
    view: &'v TxView<'v>,
    schedule: GasSchedule,
    verified: Vec<u32>,
}

/// The six argument registers, `a0`–`a5`.
fn args(regs: &[u64; 32]) -> [u64; 6] {
    let a0 = usize::from(ARG0_REGISTER);
    [
        regs[a0],
        regs[a0 + 1],
        regs[a0 + 2],
        regs[a0 + 3],
        regs[a0 + 4],
        regs[a0 + 5],
    ]
}

impl<'v> Host<'v> {
    /// The host for one run against `view`, charging by `schedule`.
    pub(crate) fn new(view: &'v TxView<'v>, schedule: &GasSchedule) -> Host<'v> {
        Host {
            view,
            schedule: *schedule,
            verified: Vec::new(),
        }
    }

    /// The witnesses verified during the run: ascending, each once.
    pub(crate) fn into_verified(mut self) -> Vec<u32> {
        self.verified.sort_unstable();
        self.verified.dedup();
        self.verified
    }

    /// Runs the host call the `ecall` at `pc` makes: charges it from `left`, checks it, and
    /// performs it. `Ok` if the program continues after it. Kept out of line, so the
    /// interpreter's loop stays small.
    #[inline(never)]
    pub(crate) fn call(
        &mut self,
        regs: &mut [u64; 32],
        memory: &mut impl GuestMemory,
        pc: u64,
        left: &mut u64,
    ) -> Result<(), HostStop> {
        let id = regs[usize::from(ID_REGISTER)];
        let [a0, a1, a2, a3, a4, a5] = args(regs);
        let s = &self.schedule;
        // The charge comes first, so a call that would fail is paid for, and a call too
        // expensive for the budget does nothing at all.
        let cost = match id {
            EXIT | INPUT_INDEX | COUNT | LEN => s.host_call(),
            READ => s.read_call(a5),
            HASH => s.hash_call(a1),
            VERIFY_WITNESS => s.verify_call(a2, self.view.body_len()),
            _ => return Err(HostStop::Trap(Trap::UnknownHostFunction { pc, id })),
        };
        if cost > *left {
            return Err(HostStop::OutOfGas);
        }
        *left -= cost;

        let result = match id {
            EXIT => return Err(HostStop::Exit(a0)),
            INPUT_INDEX => self.view.input_index() as u64,
            COUNT => self
                .view
                .count(a0)
                .ok_or(HostStop::Trap(Trap::UnknownObject { pc, object: a0 }))?,
            LEN => self.field(pc, a0, a1, a2)?.len() as u64,
            READ => {
                let (offset, dst, len) = (a3, a4, a5);
                let field = self.field(pc, a0, a1, a2)?;
                let end = offset
                    .checked_add(len)
                    .filter(|&end| end <= field.len() as u64);
                if end.is_none() {
                    return Err(HostStop::Trap(Trap::ReadOutOfRange { pc, offset, len }));
                }
                if len > 0 {
                    // offset + len ≤ field.len(), so both fit a usize.
                    let source = &field[offset as usize..(offset + len) as usize];
                    writable(memory, pc, dst, len)?.copy_from_slice(source);
                }
                return Ok(());
            }
            HASH => {
                let (src, len, dst) = (a0, a1, a2);
                let digest = if len == 0 {
                    state_hasher().hash(HashDomain::PROGRAM_HASH, &[])
                } else {
                    let source = readable(memory, pc, src, len)?;
                    state_hasher().hash(HashDomain::PROGRAM_HASH, source)
                };
                writable(memory, pc, dst, 32)?.copy_from_slice(&digest);
                return Ok(());
            }
            VERIFY_WITNESS => {
                let (witness, key, key_len) = (a0, a1, a2);
                let key = if key_len == 0 {
                    &[][..]
                } else {
                    readable(memory, pc, key, key_len)?
                };
                u64::from(self.verify_witness(witness, key))
            }
            // The charge above returned for every other id.
            _ => return Err(HostStop::Trap(Trap::UnknownHostFunction { pc, id })),
        };
        regs[usize::from(ARG0_REGISTER)] = result;
        Ok(())
    }

    /// The field a `len` or `read` at `pc` names, or the trap for the first part that names
    /// nothing.
    fn field(&self, pc: u64, object: u64, index: u64, field: u64) -> Result<&'v [u8], HostStop> {
        self.view.field(object, index, field).map_err(|missing| {
            HostStop::Trap(match missing {
                Missing::Object => Trap::UnknownObject { pc, object },
                Missing::Item => Trap::NoSuchItem { pc, index },
                Missing::Field => Trap::UnknownField { pc, field },
            })
        })
    }

    /// Whether `witnesses[witness]` is a valid signature over the body by the key encoded in
    /// `key`. Records the witness as verified if it is.
    fn verify_witness(&mut self, witness: u64, key: &[u8]) -> bool {
        let tx = self.view.transaction();
        let Ok(index) = usize::try_from(witness) else {
            return false;
        };
        if index >= tx.witnesses.len() {
            return false;
        }
        let Ok(WirePublicKey(key)) = from_canonical::<WirePublicKey>(key, MAX_RESOURCE_LEN) else {
            return false;
        };
        // The signature logic's own check: the scheme must be the suite's, and the signature
        // must verify over the canonical body under `tx:v1` on this network.
        let valid = matches!(
            tx.verify_witness(index, &key, self.view.network()),
            Ok(true)
        );
        if valid {
            // index < witnesses.len(), and a transaction is at most 1 MiB, so it fits a u32.
            self.verified.push(index as u32);
        }
        valid
    }
}

/// The `len > 0` bytes at `addr`, as a load at `pc` would reach them.
fn readable(memory: &impl GuestMemory, pc: u64, addr: u64, len: u64) -> Result<&[u8], HostStop> {
    memory
        .bytes(addr, len)
        .map_err(|fault| stop(fault, pc, addr))
}

/// The `len > 0` bytes at `addr`, as a store at `pc` would reach them.
fn writable(
    memory: &mut impl GuestMemory,
    pc: u64,
    addr: u64,
    len: u64,
) -> Result<&mut [u8], HostStop> {
    memory
        .bytes_mut(addr, len)
        .map_err(|fault| stop(fault, pc, addr))
}

/// A memory fault at `pc` on a range starting at `addr`, as a stop.
fn stop(fault: MemoryFault, pc: u64, addr: u64) -> HostStop {
    match fault {
        MemoryFault::StackExhausted => HostStop::StackExhausted,
        MemoryFault::OutOfBounds => HostStop::Trap(Trap::OutOfBounds { pc, addr }),
    }
}
