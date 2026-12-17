// A HuxVM test environment for riscv-tests (https://github.com/riscv-software-src/riscv-tests).
//
// riscv-tests' stock environments run a program in machine mode: they set up trap vectors and
// CSRs, end with `fence`, and report through a `tohost` word. HuxVM has none of that: a program
// is user-level RV64IM, `fence` and CSRs are refused at deploy, and a program ends by calling
// the host's `exit`. This header replaces the stock `env/p/riscv_test.h` with exactly what the
// rv64ui and rv64um tests need and nothing the profile refuses.
//
// The contract with the test is riscv-tests' own:
//
// - `TESTNUM` (gp) holds the number of the case being run; a case that fails jumps to `fail`;
// - `RVTEST_PASS` and `RVTEST_FAIL` end the test.
//
// Here they end it through the host:
//
// - pass: `exit(1)`, which HuxVM reads as *accepted*;
// - fail: `exit(2 + 2 * TESTNUM)`, which is even and so never 1, and gives the failing case's
//   number back: `(code - 2) / 2`.
//
// The host function id (`exit` = 0, in a7) is provisional until the host interface is frozen at
// G4 · S5; if it changes, regenerate the vectors with `build.sh`.

#ifndef HUXVM_RISCV_TEST_H
#define HUXVM_RISCV_TEST_H

// The test macros read the register width from the compiler's predefined macro.
#ifndef __riscv_xlen
#define __riscv_xlen 64
#endif

// A test declares its environment with one of these. A user-level RV64 test needs no setup.
#define RVTEST_RV64U
#define RVTEST_RV32U

// The register the test macros keep the case number in, as in the stock environments.
#define TESTNUM gp

// The program starts here. `link.x` places `.text._start` first and makes `_start` the entry.
#define RVTEST_CODE_BEGIN                                               \
        .section .text._start, "ax", @progbits;                         \
        .globl _start;                                                  \
_start:

// The stock environment ends the code with `unimp`, a CSR write that HuxVM refuses at deploy.
// Every test ends in RVTEST_PASS or RVTEST_FAIL, which do not return, so nothing is needed.
#define RVTEST_CODE_END

// exit(1): accepted.
#define RVTEST_PASS                                                     \
        li a0, 1;                                                       \
        li a7, 0;                                                       \
        ecall

// exit(2 + 2 * TESTNUM): rejected, with the failing case's number recoverable from the code.
#define RVTEST_FAIL                                                     \
        slli a0, TESTNUM, 1;                                            \
        addi a0, a0, 2;                                                 \
        li a7, 0;                                                       \
        ecall

// The tests' data. No `tohost` section: HuxVM reports through `exit`. The signature labels are
// kept because some tests name them.
#define EXTRA_DATA
#define RVTEST_DATA_BEGIN                                               \
        EXTRA_DATA                                                      \
        .align 4; .global begin_signature; begin_signature:
#define RVTEST_DATA_END .align 4; .global end_signature; end_signature:

#endif
