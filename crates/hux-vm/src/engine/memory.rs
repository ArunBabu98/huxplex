//! The interpreter's memory: the program's data and bss, and its stack (ADR-0025 §2–§3, the
//! [address map](crate::profile)).
//!
//! Two buffers, fixed at instantiation and never grown: data then bss from [`DATA_BASE`], and the
//! stack ending at [`STACK_TOP`]. An access is served iff all its bytes lie in one of them. Every
//! other access faults, and the fault is classified by the access's lowest byte: in the guard
//! below the stack it is [`Fault::StackExhausted`], anywhere else [`Fault::OutOfBounds`]. Code is
//! never in either buffer, so it is never data.
//!
//! A load or store is a fixed-size little-endian array of 1, 2, 4 or 8 bytes; a host call
//! reaches a range of any length through [`GuestMemory`], under the same rule. Misaligned
//! accesses are served like aligned ones.
//!
//! # Arenas: memory reused across runs (G4 · S10a)
//!
//! The buffers come from a process-wide **pool of arenas** ([ADR-0025, fifth amendment]). An
//! arena is two buffers with capacity for [`MAX_MEMORY`], every byte written when the arena is
//! created, so its pages are resident. A run takes an arena from the pool, or creates one if every
//! arena is in use, and [`Memory::new`] then writes every byte the program declares: its data,
//! then zeroes through the end of its bss and its stack. When the [`Memory`] is dropped, however
//! the run ended, the arena goes back to the pool.
//!
//! **Why.** A fresh allocation may be served by fresh pages from the OS, and Linux maps those
//! lazily: the first write to each 4 KiB page faults, at 100–120 base instructions a KiB on the CI
//! runners. Whether a run paid that depended on the allocator, so the gas price had to assume it
//! always did. On a warm arena no run pays it, and the per-KiB price covers zeroing alone.
//!
//! **Why semantics do not change.** A buffer's *length* is the declared length, and every access
//! is checked against the length, never the capacity. Every byte below the length is written by
//! [`Memory::new`] before the first instruction runs, so nothing an earlier run left in an arena
//! is reachable. `tests/arena.rs` checks that across threads, after runs that dirty every byte.
//!
//! **What is not priced.** Creating an arena faults in its 2 MiB once. Arenas are never freed, so
//! that happens at most once per concurrent run for the life of the process, as many times as
//! there have ever been validation workers at once, and no transaction can make it happen again.
//! It is a bounded start-up cost of the node, reported by the calibration and not charged.
//!
//! [ADR-0025, fifth amendment]: ../../../../docs/adr/0025-g4-huxvm-foundations.md

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use crate::host::{GuestMemory, MemoryFault as Fault};
use crate::profile::{DATA_BASE, MAX_MEMORY, STACK_GUARD, STACK_TOP};
use crate::validate::Program;

/// Each buffer's capacity: the most memory a program can declare, so that no declared length
/// ever makes a buffer reallocate (which could hand it fresh pages again).
const CAPACITY: usize = MAX_MEMORY as usize;

/// The arenas no run is using. Arenas are pushed back when a run ends and never freed.
static POOL: Mutex<Vec<Arena>> = Mutex::new(Vec::new());

/// How many arenas this process has created: a diagnostic, never consensus.
static CREATED: AtomicUsize = AtomicUsize::new(0);

/// Two resident buffers with capacity for [`MAX_MEMORY`] each, empty between runs.
struct Arena {
    /// Becomes a run's data and bss.
    data: Vec<u8>,
    /// Becomes a run's stack.
    stack: Vec<u8>,
}

impl Arena {
    /// An arena whose every page is resident: each buffer is written in full once, then emptied.
    /// This is the one place memory is ever fresh, and the cost the calibration reports apart.
    #[expect(
        clippy::slow_vector_initialization,
        reason = "`vec![0; n]` asks the allocator for zeroed memory, which the OS maps lazily: the \
                  page faults an arena exists to pay once, up front"
    )]
    fn new() -> Arena {
        let resident = || {
            let mut buffer = Vec::with_capacity(CAPACITY);
            // Writing every byte, rather than asking the allocator for zeroed memory, is the
            // point: zeroed memory from the OS is mapped lazily, and would fault on first use.
            buffer.resize(CAPACITY, 0u8);
            buffer.clear();
            // The writes above are to memory that escapes into the pool; this keeps an
            // optimiser from reasoning otherwise.
            std::hint::black_box(buffer)
        };
        CREATED.fetch_add(1, Ordering::Relaxed);
        Arena {
            data: resident(),
            stack: resident(),
        }
    }

    /// An arena from the pool, or a new one if every arena is in use.
    fn take() -> Arena {
        // The lock is only ever held for one push or pop, which cannot panic, so the pool cannot
        // be left inconsistent; a poisoned lock is still usable.
        let pooled = POOL.lock().unwrap_or_else(PoisonError::into_inner).pop();
        pooled.unwrap_or_else(Arena::new)
    }

    /// Puts the arena back, for the next run.
    fn give_back(self) {
        POOL.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(self);
    }
}

/// How many memory arenas this process has created (G4 · S10a). At most the largest number of
/// runs that were ever in progress at once, since arenas are reused and never freed. A
/// diagnostic for tests and node telemetry; it has no effect on any run.
pub fn arenas_created() -> usize {
    CREATED.load(Ordering::Relaxed)
}

/// A program's memory for one run, in an arena it returns to the pool when dropped.
pub(crate) struct Memory {
    /// Data, then zeroed bss, from `DATA_BASE`. Its length is the declared data and bss.
    data: Vec<u8>,
    /// The stack, ending at `STACK_TOP`. Its length is the declared stack.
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
    /// stack, in an arena from the pool. At most [`MAX_MEMORY`] bytes, as `validate_program`
    /// checked, so neither buffer grows past the capacity it was created with.
    ///
    /// Every byte below each buffer's length is written here, whatever the arena held before:
    /// that is what makes reusing arenas invisible to programs.
    pub(crate) fn new(program: &Program) -> Memory {
        let Arena {
            mut data,
            mut stack,
        } = Arena::take();
        let data_len = program.data().len() + program.bss_len() as usize;
        debug_assert!(data_len <= CAPACITY && program.stack_len() as usize <= CAPACITY);
        // `clear` then `resize` writes every byte up to the new length: the data copied, then
        // zeroes for the bss; zeroes for the stack.
        data.clear();
        data.extend_from_slice(program.data());
        data.resize(data_len, 0);
        stack.clear();
        stack.resize(program.stack_len() as usize, 0);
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

impl Drop for Memory {
    /// Returns the arena to the pool, however the run ended.
    fn drop(&mut self) {
        Arena {
            data: std::mem::take(&mut self.data),
            stack: std::mem::take(&mut self.stack),
        }
        .give_back();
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
