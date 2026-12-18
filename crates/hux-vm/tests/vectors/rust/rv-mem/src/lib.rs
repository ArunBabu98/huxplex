//! `memset`, `memcpy`, `memmove`, `memcmp` and `bcmp` for HuxVM guest programs (from spike S0).
//!
//! `#![no_builtins]` stops LLVM from recognising these byte loops as calls to the very functions
//! they define, which would recurse forever. The loops are deliberately simple: a guest pays gas
//! per instruction, so the number of instructions matters more than speed, and a guest SDK can
//! replace them with word-at-a-time versions later.
#![no_std]
#![no_builtins]

/// Fills `n` bytes at `dst` with the low byte of `c`.
///
/// # Safety
/// `dst` must be valid for writes of `n` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dst: *mut u8, c: i32, n: usize) -> *mut u8 {
    let mut i = 0;
    while i < n {
        // SAFETY: `i < n`, and the caller guarantees `dst..dst + n` is writable.
        unsafe { *dst.add(i) = c as u8 };
        i += 1;
    }
    dst
}

/// Copies `n` bytes from `src` to `dst`; the ranges must not overlap.
///
/// # Safety
/// `src` must be valid for reads and `dst` for writes of `n` bytes, without overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0;
    while i < n {
        // SAFETY: `i < n`, within both ranges the caller guarantees.
        unsafe { *dst.add(i) = *src.add(i) };
        i += 1;
    }
    dst
}

/// Copies `n` bytes from `src` to `dst`; the ranges may overlap.
///
/// # Safety
/// `src` must be valid for reads and `dst` for writes of `n` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if (dst as usize) <= (src as usize) {
        // Copying forwards never overwrites a byte not yet read.
        // SAFETY: as for `memcpy`; forward order is correct when `dst <= src`.
        unsafe { memcpy(dst, src, n) }
    } else {
        let mut i = n;
        while i > 0 {
            i -= 1;
            // SAFETY: `i < n`; backward order is correct when `dst > src`.
            unsafe { *dst.add(i) = *src.add(i) };
        }
        dst
    }
}

/// Compares `n` bytes; returns the difference of the first unequal pair, or 0.
///
/// # Safety
/// `a` and `b` must be valid for reads of `n` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    let mut i = 0;
    while i < n {
        // SAFETY: `i < n`, within both ranges the caller guarantees.
        let (x, y) = unsafe { (*a.add(i), *b.add(i)) };
        if x != y {
            return i32::from(x) - i32::from(y);
        }
        i += 1;
    }
    0
}

/// Whether `n` bytes differ: zero iff equal. LLVM emits calls to it for `==` on byte arrays.
///
/// # Safety
/// `a` and `b` must be valid for reads of `n` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    // SAFETY: the same contract as `memcmp`.
    unsafe { memcmp(a, b, n) }
}
