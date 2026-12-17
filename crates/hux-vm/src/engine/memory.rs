//! The interpreter's memory: the program's data and bss, and its stack (ADR-0025 §2–§3, the
//! [address map](crate::profile)).
//!
//! Two buffers, allocated zeroed at instantiation and never grown: data then bss from
//! [`DATA_BASE`], and the stack ending at [`STACK_TOP`]. An access is served iff all its bytes
//! lie in one of them. Every other access faults, and the fault is classified by the access's
//! lowest byte: in the guard below the stack it is [`Fault::StackExhausted`], anywhere else
//! [`Fault::OutOfBounds`]. Code is never in either buffer, so it is never data.
//!
//! A load or store is a fixed-size little-endian array of 1, 2, 4 or 8 bytes; a host call
//! reaches a range of any length through [`GuestMemory`], under the same rule. Misaligned
//! accesses are served like aligned ones.

use crate::host::{GuestMemory, MemoryFault as Fault};
use crate::profile::{DATA_BASE, STACK_GUARD, STACK_TOP};
use crate::validate::Program;

/// A program's memory for one run.
pub(crate) struct Memory {
    /// Data, then zeroed bss, from `DATA_BASE`.
    data: Vec<u8>,
    /// The stack, ending at `STACK_TOP`.
    stack: Vec<u8>,
    /// The stack's lowest address: `STACK_TOP - stack.len()`.
    stack_base: u64,
}

/// The index of an `n`-byte access at offset `off` into a buffer of `len` bytes, if it fits.
/// `off` is an address minus the buffer's base, wrapping, so an address below the base gives
/// a huge offset, which does not fit.
#[inline(always)]
fn fit(off: u64, n: u64, len: usize) -> Option<usize> {
    let len = len as u64;
    // off ≤ len first, so that len − off cannot underflow.
    (off <= len && len - off >= n).then_some(off as usize)
}

/// Which buffer an access is in.
#[derive(Clone, Copy)]
enum Region {
    Data,
    Stack,
}

impl Memory {
    /// The memory `program` declares, initialised: its data, then zeroed bss, and a zeroed
    /// stack. At most [`crate::profile::MAX_MEMORY`] bytes, as `validate_program` checked.
    pub(crate) fn new(program: &Program) -> Memory {
        let mut data = Vec::with_capacity(program.data().len() + program.bss_len() as usize);
        data.extend_from_slice(program.data());
        data.resize(program.data().len() + program.bss_len() as usize, 0);
        let stack = vec![0u8; program.stack_len() as usize];
        let stack_base = STACK_TOP - stack.len() as u64;
        Memory {
            data,
            stack,
            stack_base,
        }
    }

    /// How an access at `addr` that fits no buffer faults: by its lowest byte.
    #[cold]
    fn fault(&self, addr: u64) -> Fault {
        // addr is in [stack_base − GUARD, stack_base) iff stack_base − 1 − addr < GUARD, with
        // every address at or above stack_base wrapping to a value far above GUARD.
        if self.stack_base.wrapping_sub(addr).wrapping_sub(1) < STACK_GUARD {
            Fault::StackExhausted
        } else {
            Fault::OutOfBounds
        }
    }

    /// The buffer and index holding the `n` bytes at `addr`, or how the access faults.
    #[inline(always)]
    fn locate(&self, addr: u64, n: u64) -> Result<(Region, usize), Fault> {
        if let Some(at) = fit(addr.wrapping_sub(DATA_BASE), n, self.data.len()) {
            Ok((Region::Data, at))
        } else if let Some(at) = fit(addr.wrapping_sub(self.stack_base), n, self.stack.len()) {
            Ok((Region::Stack, at))
        } else {
            Err(self.fault(addr))
        }
    }

    /// The buffer `region` names.
    #[inline(always)]
    fn buffer(&self, region: Region) -> &[u8] {
        match region {
            Region::Data => &self.data,
            Region::Stack => &self.stack,
        }
    }

    /// The buffer `region` names, for writing.
    #[inline(always)]
    fn buffer_mut(&mut self, region: Region) -> &mut [u8] {
        match region {
            Region::Data => &mut self.data,
            Region::Stack => &mut self.stack,
        }
    }

    /// The `N` bytes at `addr`.
    #[inline(always)]
    pub(crate) fn read<const N: usize>(&self, addr: u64) -> Result<[u8; N], Fault> {
        let (region, at) = self.locate(addr, N as u64)?;
        let bytes = &self.buffer(region)[at..at + N];
        Ok(bytes.try_into().expect("a slice of N bytes"))
    }

    /// Writes `value` at `addr`.
    #[inline(always)]
    pub(crate) fn write<const N: usize>(&mut self, addr: u64, value: [u8; N]) -> Result<(), Fault> {
        let (region, at) = self.locate(addr, N as u64)?;
        self.buffer_mut(region)[at..at + N].copy_from_slice(&value);
        Ok(())
    }
}

impl GuestMemory for Memory {
    fn bytes(&self, addr: u64, len: u64) -> Result<&[u8], Fault> {
        let (region, at) = self.locate(addr, len)?;
        // `locate` checked that the range fits the buffer, so `len` fits a usize.
        Ok(&self.buffer(region)[at..at + len as usize])
    }

    fn bytes_mut(&mut self, addr: u64, len: u64) -> Result<&mut [u8], Fault> {
        let (region, at) = self.locate(addr, len)?;
        Ok(&mut self.buffer_mut(region)[at..at + len as usize])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container;

    /// A memory with 8 bytes of data, 8 of bss and 32 of stack.
    fn memory() -> Memory {
        let code = 0x0000_0073u32.to_le_bytes(); // ecall
        let bytes = container::encode(0, &code, &[1, 2, 3, 4, 5, 6, 7, 8], 8, 32);
        Memory::new(&crate::validate_program(&bytes).expect("valid"))
    }

    #[test]
    fn data_and_bss_are_one_region_and_the_stack_another() {
        let mut m = memory();
        assert_eq!(m.read::<8>(DATA_BASE), Ok([1, 2, 3, 4, 5, 6, 7, 8]));
        assert_eq!(m.read::<8>(DATA_BASE + 8), Ok([0; 8]), "bss is zeroed");
        // Misaligned, across the data/bss line: one region.
        assert_eq!(m.read::<4>(DATA_BASE + 6), Ok([7, 8, 0, 0]));
        assert_eq!(m.read::<1>(DATA_BASE + 16), Err(Fault::OutOfBounds));
        assert_eq!(m.read::<2>(DATA_BASE + 15), Err(Fault::OutOfBounds));
        m.write::<8>(STACK_TOP - 8, [9; 8]).expect("in the stack");
        assert_eq!(m.read::<8>(STACK_TOP - 8), Ok([9; 8]));
        assert_eq!(m.read::<1>(STACK_TOP), Err(Fault::OutOfBounds));
    }

    #[test]
    fn faults_are_classified_by_the_lowest_byte() {
        let m = memory();
        let base = STACK_TOP - 32;
        assert_eq!(m.read::<1>(base), Ok([0]));
        assert_eq!(m.read::<1>(base - 1), Err(Fault::StackExhausted));
        assert_eq!(m.read::<8>(base - 4), Err(Fault::StackExhausted));
        assert_eq!(m.read::<1>(base - STACK_GUARD), Err(Fault::StackExhausted));
        assert_eq!(m.read::<1>(base - STACK_GUARD - 1), Err(Fault::OutOfBounds));
        assert_eq!(m.read::<1>(0), Err(Fault::OutOfBounds));
        assert_eq!(m.read::<8>(u64::MAX - 3), Err(Fault::OutOfBounds));
    }
}
