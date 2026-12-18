//! **A hash lock, in ordinary Rust, on the host interface v1** (G4 · S9).
//!
//! The same predicate as the assembler example (`tests/common/examples.rs::hash_lock`): the
//! resource being consumed holds a 32-byte hash in its `data`; the spender reveals a preimage of
//! at most 256 bytes as the proof's arguments; the program accepts (exit code 1) iff the
//! program-hash of the arguments equals the stored hash, and rejects (exit code 0) otherwise.
//!
//! The host interface is v1's (G4 plan D9, frozen at S5): `ecall` with the function id in `a7`,
//! arguments in `a0`–`a5`, a result in `a0`. A guest SDK would hide the `unsafe` wrappers below;
//! they are here so that the vector is exactly what the compiler emits for this interface.
#![no_std]
#![no_main]

use core::arch::asm;

// Linked for its `memset`/`memcpy`/`memcmp`/`bcmp`, which replace compiler_builtins' compressed
// ones.
use rv_mem as _;

/// `exit(code)`: ends the program with its verdict; 1 accepts.
const EXIT: u64 = 0;
/// `input_index() -> index`: the input this run is for.
const INPUT_INDEX: u64 = 1;
/// `len(object, index, field) -> length`.
const LEN: u64 = 3;
/// `read(object, index, field, offset, dst, len)`.
const READ: u64 = 4;
/// `hash(src, len, dst)`: writes the 32-byte program-hash of `src` to `dst`.
const HASH: u64 = 5;

/// Object: the consumed resources.
const INPUTS: u64 = 0;
/// Object: this input's arguments, one item.
const ARGS: u64 = 2;
/// Field: a resource's data.
const DATA: u64 = 3;
/// Field: the bytes of a one-item object.
const BYTES: u64 = 0;

/// The longest preimage this program accepts; longer arguments are rejected, not truncated.
const MAX_PREIMAGE: usize = 256;

/// One host call: the VM reads `a7` for the function and `a0`–`a5` for its arguments, and
/// writes only `a0`.
///
/// # Safety
/// The pointers among the arguments must be valid for the access the function performs. The
/// VM checks every pointer anyway and traps on an invalid one, so a mistake here cannot reach
/// outside the program's own memory.
unsafe fn ecall(id: u64, args: [u64; 6]) -> u64 {
    let ret: u64;
    // SAFETY: `ecall` transfers control to the VM, which reads only the registers named here
    // and writes only `a0`.
    unsafe {
        asm!(
            "ecall",
            inlateout("a0") args[0] => ret,
            in("a1") args[1], in("a2") args[2], in("a3") args[3], in("a4") args[4],
            in("a5") args[5],
            in("a7") id,
            options(nostack),
        );
    }
    ret
}

/// Ends the program with `code` as its verdict.
fn exit(code: u64) -> ! {
    // SAFETY: `exit` takes no pointer.
    unsafe { ecall(EXIT, [code, 0, 0, 0, 0, 0]) };
    // The VM never returns from `exit`. If it did, spinning burns the gas budget, which also
    // ends the run deterministically.
    loop {}
}

/// The input this run is for.
fn input_index() -> u64 {
    // SAFETY: `input_index` takes no pointer.
    unsafe { ecall(INPUT_INDEX, [0; 6]) }
}

/// The length of `field` of item `index` of `object`.
fn len(object: u64, index: u64, field: u64) -> usize {
    // SAFETY: `len` takes no pointer.
    unsafe { ecall(LEN, [object, index, field, 0, 0, 0]) as usize }
}

/// Copies the first `dst.len()` bytes of `field` of item `index` of `object` into `dst`.
fn read(object: u64, index: u64, field: u64, dst: &mut [u8]) {
    let (ptr, n) = (dst.as_mut_ptr() as u64, dst.len() as u64);
    // SAFETY: `dst` is a valid, writable buffer of `dst.len()` bytes.
    unsafe { ecall(READ, [object, index, field, 0, ptr, n]) };
}

/// The program-hash of `src`.
fn hash(src: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let args = [
        src.as_ptr() as u64,
        src.len() as u64,
        out.as_mut_ptr() as u64,
        0,
        0,
        0,
    ];
    // SAFETY: `src` is readable for `src.len()` bytes and `out` writable for 32.
    unsafe { ecall(HASH, args) };
    out
}

/// The predicate: does the revealed preimage hash to the stored hash?
fn validate() -> u64 {
    let input = input_index();
    let mut expected = [0u8; 32];
    if len(INPUTS, input, DATA) != expected.len() {
        return 0;
    }
    read(INPUTS, input, DATA, &mut expected);

    let n = len(ARGS, 0, BYTES);
    if n > MAX_PREIMAGE {
        return 0;
    }
    let mut preimage = [0u8; MAX_PREIMAGE];
    read(ARGS, 0, BYTES, &mut preimage[..n]);

    u64::from(hash(&preimage[..n]) == expected)
}

/// The entry point the container names. The VM has already set `sp`.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    exit(validate())
}

/// A panic rejects. With `panic = "abort"` and no formatting, this pulls in no machinery.
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(0)
}
