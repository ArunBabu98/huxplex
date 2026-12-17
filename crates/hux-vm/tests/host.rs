//! The host interface v1, function by function (G4 · S5; plan D9, D12, G4-T3; ADR-0025 §4).
//!
//! The host functions are one implementation shared by both engines (plan D15), so they are
//! checked directly here, through programs: every run goes through the interpreter **and** the
//! reference, and the two must return the same [`Execution`], outcome, gas and verified
//! witnesses alike.
//!
//! - **Each function on valid use** returns exactly what the transaction holds: every field of
//!   every item, whole and in part, and nothing written past the bytes asked for.
//! - **Misuse traps, in the documented order**: object, then index, then field, then range,
//!   then memory, each with its own trap; a memory range follows the load and store rule,
//!   stack guard included.
//! - **G4-T3, the host half**: only ids 0–6 do anything. Every other id, the reserved range
//!   included, traps before any charge; swept over `0..=0x1FF`, at the 32- and 63-bit edges,
//!   and at random.
//! - **`verify_witness`** accepts exactly a valid signature by the given key over this body on
//!   this network, returns 0 for everything else (no trap), and records what it verified.
//! - **Exact gas**: each function's charge is its schedule price, taken before the call does
//!   anything; a call that returns ends its block, so the next instruction is charged as a block
//!   entry (S4's surviving mutant E13).
//! - **The hash lock**, the corpus's real program, accepts its preimage and nothing else.
//! - **The view** is refused for an inconsistent caller, and a view derived for another input
//!   (`for_input`, G4 · S7) is indistinguishable from one built for it.

mod common;

use common::asm::{Asm, reg::*};
use common::tx::{self, NETWORK, PREIMAGE};
use common::{Rng, host};
use hux_crypto::{context::Network, signature::Keypair, signaturescheme::SignatureSchemeId};
use hux_types::consensus::{LogicProof, Nullifier, Resource};
use hux_vm::host::{RESERVED, TxView, ViewError, field, object};
use hux_vm::profile::{CODE_BASE, DATA_BASE, STACK_GUARD, STACK_TOP};
use hux_vm::schedule::chunks;
use hux_vm::{Execution, GasSchedule, Interpreter, Outcome, Reference, Trap, Vm};

const V1: GasSchedule = GasSchedule::V1;
const INTERPRETER: Interpreter = Interpreter::new(V1);
const REFERENCE: Reference = Reference::new(V1);

/// A budget no test program comes near, except those meant to run out.
const BUDGET: u64 = 10_000_000;

/// The stack every test program declares: the assembler's default.
const STACK: u64 = common::asm::DEFAULT_STACK as u64;

// ── running ─────────────────────────────────────────────────────────────────────────────────

/// Runs `bytes` against `view` with `gas` on both engines, asserts that they agree in full, and
/// returns the execution.
fn run_on(view: &TxView<'_>, bytes: &[u8], gas: u64) -> Execution {
    let fast = INTERPRETER.run(bytes, view, gas).expect("a valid program");
    let oracle = REFERENCE.run(bytes, view, gas).expect("a valid program");
    assert_eq!(fast, oracle, "the engines disagree at budget {gas}");
    fast
}

/// [`run_on`] the fixture's input 0, with [`BUDGET`]; the outcome.
fn outcome(bytes: &[u8]) -> Outcome {
    run_on(tx::view(0), bytes, BUDGET).outcome
}

/// The code a run exited with: 1 if accepted. Panics on any other ending.
fn exit_code(outcome: Outcome) -> u64 {
    match outcome {
        Outcome::Accepted { .. } => 1,
        Outcome::Rejected { code, .. } => code,
        other => panic!("expected an exit, got {other:?}"),
    }
}

/// The gas a run that exited was charged.
fn gas_of(outcome: Outcome) -> u64 {
    match outcome {
        Outcome::Accepted { gas } | Outcome::Rejected { gas, .. } => gas,
        other => panic!("expected an exit, got {other:?}"),
    }
}

// ── assembling ──────────────────────────────────────────────────────────────────────────────

/// The argument registers, in order.
const ARGS: [u8; 6] = [A0, A1, A2, A3, A4, A5];

/// Appends a host call to `id` with `args` in `a0`… (the rest keep their values), and returns
/// the `ecall`'s address, which a trap in the call reports.
fn call(a: &mut Asm, id: u64, args: &[u64]) -> u64 {
    for (&register, &value) in ARGS.iter().zip(args) {
        a.li(register, value as i64);
    }
    a.li(A7, id as i64);
    let pc = CODE_BASE + 4 * a.len() as u64;
    a.ecall();
    pc
}

/// A program that makes one call and exits with its result: `exit(id(args))`.
fn exit_with(id: u64, args: &[u64]) -> (Vec<u8>, u64) {
    let mut a = Asm::new();
    let pc = call(&mut a, id, args);
    a.host(host::EXIT);
    (a.build(), pc)
}

/// The result `id(args)` returns on input 0 (as the exit code it is passed to).
fn returns(id: u64, args: &[u64]) -> u64 {
    exit_code(outcome(&exit_with(id, args).0))
}

/// The address a host-call trap reports.
fn pc_of(trap: Trap) -> u64 {
    match trap {
        Trap::UnknownHostFunction { pc, .. }
        | Trap::UnknownObject { pc, .. }
        | Trap::NoSuchItem { pc, .. }
        | Trap::UnknownField { pc, .. }
        | Trap::ReadOutOfRange { pc, .. }
        | Trap::OutOfBounds { pc, .. } => pc,
        other => panic!("{other:?} is not a host call's trap"),
    }
}

/// The trap `id(args)` ends in, on input 0, checked to be at the call.
fn traps(id: u64, args: &[u64]) -> Trap {
    let (bytes, pc) = exit_with(id, args);
    match outcome(&bytes) {
        Outcome::Trapped { trap } => {
            assert_eq!(pc_of(trap), pc, "{trap:?} is not at the call");
            trap
        }
        other => panic!("{id}({args:?}): expected a trap, got {other:?}"),
    }
}

/// Appends: exit(1) if the `n` bytes at `x` and at `y` are equal, exit(0) otherwise. Once per
/// program (it defines labels).
fn exit_if_equal(a: &mut Asm, x: u64, y: u64, n: usize) {
    a.li(T0, x as i64).li(T1, y as i64).li(T2, n as i64);
    a.label("compare")
        .beq(T2, ZERO, "equal")
        .load(4, T3, T0, 0) // lbu
        .load(4, T4, T1, 0)
        .bne(T3, T4, "differ")
        .addi(T0, T0, 1)
        .addi(T1, T1, 1)
        .addi(T2, T2, -1)
        .j("compare");
    a.label("equal").li(A0, 1).host(host::EXIT);
    a.label("differ").li(A0, 0).host(host::EXIT);
}

/// The guard byte read and hash destinations are surrounded by, to see that nothing outside
/// the bytes asked for is written.
const GUARD: u8 = 0xEE;

/// Whether `read(object, index, field, offset, dst, len)` on `view` writes exactly `expected`
/// at `dst`, and nothing around it.
fn reads(view: &TxView<'_>, address: [u64; 3], offset: u64, len: usize, expected: &[u8]) -> bool {
    let [object, index, field] = address;
    let mut a = Asm::new();
    let buffer = a.data(&vec![GUARD; len + 16]);
    let mut want = vec![GUARD; 8];
    want.extend_from_slice(expected);
    want.extend_from_slice(&[GUARD; 8]);
    let want_at = a.data(&want);
    call(
        &mut a,
        hux_vm::host::READ,
        &[object, index, field, offset, buffer + 8, len as u64],
    );
    exit_if_equal(&mut a, buffer, want_at, len + 16);
    exit_code(run_on(view, &a.build(), BUDGET).outcome) == 1
}

// ── the fixture, as the interface lays it out ────────────────────────────────────────────────

/// The fields of `resource` named by the body as `commitment`, in field order.
fn resource_fields(resource: &Resource, commitment: [u8; 32]) -> Vec<(u64, Vec<u8>)> {
    vec![
        (field::LOGIC_REF, resource.logic_ref.to_vec()),
        (field::LABEL, resource.label.to_vec()),
        (field::QUANTITY, resource.quantity.to_le_bytes().to_vec()),
        (field::DATA, resource.data.clone()),
        (field::NONCE, resource.nonce.to_le_bytes().to_vec()),
        (field::COMMITMENT, commitment.to_vec()),
    ]
}

/// Every field the fixture's view of input `input` offers: `([object, index, field], bytes)`.
fn every_field(input: usize) -> Vec<([u64; 3], Vec<u8>)> {
    let f = tx::fixture();
    let mut all = Vec::new();
    for (i, (r, c)) in f.inputs.iter().zip(&f.tx.body.consumed).enumerate() {
        for (field, bytes) in resource_fields(r, c.0) {
            all.push(([object::INPUTS, i as u64, field], bytes));
        }
    }
    for (i, (r, c)) in f.tx.outputs.iter().zip(&f.tx.body.created).enumerate() {
        for (field, bytes) in resource_fields(r, c.0) {
            all.push(([object::OUTPUTS, i as u64, field], bytes));
        }
    }
    let LogicProof::Program { bytes: args } = &f.tx.body.proofs[input] else {
        unreachable!("the fixture's proofs are programs");
    };
    all.push(([object::ARGS, 0, field::BYTES], args.clone()));
    all.push(([object::TX_ID, 0, field::BYTES], f.tx.id().0.to_vec()));
    all
}

// ── input_index, count, len, read ───────────────────────────────────────────────────────────

#[test]
fn input_index_is_the_input_the_view_is_for() {
    let (bytes, _) = exit_with(hux_vm::host::INPUT_INDEX, &[]);
    for index in 0..2 {
        let outcome = run_on(tx::view(index), &bytes, BUDGET).outcome;
        assert_eq!(exit_code(outcome), index as u64);
    }
}

#[test]
fn count_is_each_objects_number_of_items() {
    use hux_vm::host::COUNT;
    assert_eq!(returns(COUNT, &[object::INPUTS]), 2);
    assert_eq!(returns(COUNT, &[object::OUTPUTS]), 1);
    assert_eq!(returns(COUNT, &[object::ARGS]), 1);
    assert_eq!(returns(COUNT, &[object::TX_ID]), 1);
}

#[test]
fn len_is_each_fields_length() {
    for input in 0..2 {
        for ([object, index, field], bytes) in every_field(input) {
            let (program, _) = exit_with(hux_vm::host::LEN, &[object, index, field]);
            let outcome = run_on(tx::view(input), &program, BUDGET).outcome;
            assert_eq!(
                exit_code(outcome),
                bytes.len() as u64,
                "input {input}: len({object}, {index}, {field})"
            );
        }
    }
    // The fixed widths the interface promises.
    let widths = [32, 32, 16, 32, 8, 32]; // input 0's data is a 32-byte hash
    for (field, width) in (0..6).zip(widths) {
        assert_eq!(
            returns(hux_vm::host::LEN, &[object::INPUTS, 0, field]),
            width
        );
    }
}

#[test]
fn read_copies_exactly_the_bytes_asked_for() {
    for input in 0..2 {
        let view = tx::view(input);
        for (address, bytes) in every_field(input) {
            let n = bytes.len();
            // The whole field; then a middle slice; then the empty read at the end.
            assert!(reads(view, address, 0, n, &bytes), "{address:?}: whole");
            if n >= 3 {
                assert!(
                    reads(view, address, 1, n - 2, &bytes[1..n - 1]),
                    "{address:?}: middle"
                );
            }
            assert!(reads(view, address, n as u64, 0, &[]), "{address:?}: end");
        }
    }
    // And a wrong expectation is noticed: the comparison is not vacuous.
    let id = tx::fixture().tx.id().0;
    let mut wrong = id;
    wrong[31] ^= 1;
    assert!(!reads(tx::view(0), [object::TX_ID, 0, 0], 0, 32, &wrong));
}

#[test]
fn args_are_this_inputs_own() {
    // The same program sees a different argument on each input.
    let address = [object::ARGS, 0, field::BYTES];
    assert!(reads(tx::view(0), address, 0, PREIMAGE.len(), PREIMAGE));
    assert!(reads(tx::view(1), address, 0, 6, b"second"));
}

// ── hash ────────────────────────────────────────────────────────────────────────────────────

/// Whether `hash` of `input`, placed in data, writes its program-hash, and nothing around it.
fn hashes(input: &[u8]) -> bool {
    let mut a = Asm::new();
    let src = a.data(input);
    let buffer = a.data(&[GUARD; 48]);
    let mut want = vec![GUARD; 8];
    want.extend_from_slice(&tx::program_hash(input));
    want.extend_from_slice(&[GUARD; 8]);
    let want_at = a.data(&want);
    call(
        &mut a,
        hux_vm::host::HASH,
        &[src, input.len() as u64, buffer + 8],
    );
    exit_if_equal(&mut a, buffer, want_at, 48);
    exit_code(outcome(&a.build())) == 1
}

#[test]
fn hash_writes_the_program_hash_of_its_input() {
    let mut rng = Rng::new(0x5EED_0007);
    for len in [1usize, 31, 32, 33, 64, 1000] {
        let input: Vec<u8> = (0..len).map(|_| rng.next_u32() as u8).collect();
        assert!(hashes(&input), "{len} bytes");
    }
    // The empty input: its source is not read, so any address will do.
    let mut a = Asm::new();
    let buffer = a.data(&[0; 32]);
    let want_at = a.data(&tx::program_hash(&[]));
    call(&mut a, hux_vm::host::HASH, &[0xDEAD_0000, 0, buffer]);
    exit_if_equal(&mut a, buffer, want_at, 32);
    assert_eq!(exit_code(outcome(&a.build())), 1);
}

// ── misuse: objects, items, fields, ranges ──────────────────────────────────────────────────

/// A field address and the trap `len` and `read` of it end in.
fn bad_addresses() -> Vec<([u64; 3], Trap)> {
    use field::{BYTES, DATA};
    use object::{ARGS, INPUTS, OUTPUTS, TX_ID};
    let pc = 0; // filled in by the caller
    let object = |object| Trap::UnknownObject { pc, object };
    let item = |index| Trap::NoSuchItem { pc, index };
    let field = |field| Trap::UnknownField { pc, field };
    vec![
        // Unknown objects, whatever follows: the object is checked first.
        ([4, 0, 0], object(4)),
        ([4, 9, 9], object(4)),
        ([u64::MAX, 0, 0], object(u64::MAX)),
        ([1 << 32, 0, 0], object(1 << 32)), // not INPUTS, truncated
        // Items past the end, whatever the field: the index is checked second.
        ([INPUTS, 2, DATA], item(2)),
        ([INPUTS, 9, 99], item(9)),
        ([INPUTS, u64::MAX, DATA], item(u64::MAX)),
        ([INPUTS, 1 << 32, DATA], item(1 << 32)), // not item 0, truncated
        ([OUTPUTS, 1, DATA], item(1)),
        ([ARGS, 1, BYTES], item(1)),
        ([TX_ID, 1, BYTES], item(1)),
        // Fields an item does not have.
        ([INPUTS, 0, 6], field(6)),
        ([OUTPUTS, 0, u64::MAX], field(u64::MAX)),
        ([INPUTS, 0, 1 << 32], field(1 << 32)), // not LOGIC_REF, truncated
        ([ARGS, 0, 1], field(1)),
        ([TX_ID, 0, DATA], field(DATA)),
    ]
}

/// `trap` with its `pc` replaced by `pc`.
fn at(trap: Trap, pc: u64) -> Trap {
    match trap {
        Trap::UnknownObject { object, .. } => Trap::UnknownObject { pc, object },
        Trap::NoSuchItem { index, .. } => Trap::NoSuchItem { pc, index },
        Trap::UnknownField { field, .. } => Trap::UnknownField { pc, field },
        other => other,
    }
}

#[test]
fn an_address_that_names_nothing_traps_in_the_documented_order() {
    use hux_vm::host::{COUNT, LEN, READ};
    for (object, expected) in [(4, 4), (u64::MAX, u64::MAX), (1 << 32, 1 << 32)] {
        let trap = traps(COUNT, &[object]);
        assert_eq!(
            trap,
            at(
                Trap::UnknownObject {
                    pc: 0,
                    object: expected
                },
                pc_of(trap)
            )
        );
        assert_eq!(trap.name(), "unknown-object");
    }
    for ([object, index, field], expected) in bad_addresses() {
        let trap = traps(LEN, &[object, index, field]);
        assert_eq!(
            trap,
            at(expected, pc_of(trap)),
            "len{:?}",
            (object, index, field)
        );
        // read checks the address before the range and the destination, so an impossible
        // range and an unmapped destination do not change the trap.
        let trap = traps(READ, &[object, index, field, 1_000, 0, 8]);
        assert_eq!(
            trap,
            at(expected, pc_of(trap)),
            "read{:?}",
            (object, index, field)
        );
    }
    assert_eq!(traps(LEN, &[object::INPUTS, 2, 0]).name(), "no-such-item");
    assert_eq!(traps(LEN, &[object::INPUTS, 0, 6]).name(), "unknown-field");
}

#[test]
fn a_read_past_the_end_of_its_field_traps() {
    use hux_vm::host::READ;
    let id = [object::TX_ID, 0, field::BYTES]; // 32 bytes
    let [o, i, f] = id;
    let range = |offset, len| Trap::ReadOutOfRange { pc: 0, offset, len };
    for (offset, len) in [
        (0, 33),
        (1, 32),
        (32, 1),
        (33, 0),       // empty, but starting past the end
        (u64::MAX, 2), // offset + len overflows: not a small sum
        (2, u64::MAX - 1),
    ] {
        // A read of u64::MAX − 1 bytes is charged in full first, and runs out of gas.
        let (bytes, pc) = exit_with(READ, &[o, i, f, offset, DATA_BASE, len]);
        let got = outcome(&bytes);
        if len > BUDGET {
            assert_eq!(got, Outcome::OutOfGas, "({offset}, {len})");
            continue;
        }
        let Outcome::Trapped { trap } = got else {
            panic!("({offset}, {len}): {got:?}");
        };
        assert_eq!(pc_of(trap), pc);
        assert_eq!(
            trap,
            match range(offset, len) {
                Trap::ReadOutOfRange { offset, len, .. } =>
                    Trap::ReadOutOfRange { pc, offset, len },
                t => t,
            }
        );
        assert_eq!(trap.name(), "read-out-of-range");
    }
    // The range is checked before the destination: an unmapped one does not change the trap.
    assert!(matches!(
        traps(READ, &[o, i, f, 0, 0, 33]),
        Trap::ReadOutOfRange {
            offset: 0,
            len: 33,
            ..
        }
    ));
    // Every range that fits is served, including the empty ones at either end.
    for (offset, len) in [(0, 32), (0, 0), (32, 0), (31, 1), (8, 16)] {
        let mut a = Asm::new();
        let buffer = a.data(&[0; 32]);
        call(&mut a, READ, &[o, i, f, offset, buffer, len]);
        a.li(A0, 1).host(host::EXIT);
        assert_eq!(exit_code(outcome(&a.build())), 1, "({offset}, {len})");
    }
}

// ── misuse: memory ──────────────────────────────────────────────────────────────────────────

/// How an access faults, given the call's `pc` and the range's first byte.
type Fault = fn(u64, u64) -> Outcome;

/// Where a memory range can start, and what an 8-byte access there does: `None` if it is
/// served. The program declares 64 bytes of data and the default stack.
fn ranges(data: u64) -> Vec<(u64, Option<Fault>)> {
    let oob = |pc, addr| Outcome::Trapped {
        trap: Trap::OutOfBounds { pc, addr },
    };
    let exhausted = |_, _| Outcome::StackExhausted;
    let stack = STACK_TOP - STACK;
    vec![
        (data, None),
        (data + 56, None),
        (STACK_TOP - 8, None),
        (stack, None),
        (0, Some(oob)),
        (DATA_BASE - 8, Some(oob)),
        (data + 60, Some(oob)),     // straddles the end of the data
        (STACK_TOP - 4, Some(oob)), // straddles the top of the stack
        (STACK_TOP, Some(oob)),
        (CODE_BASE, Some(oob)),       // code is never data
        (stack - 8, Some(exhausted)), // in the guard
        (stack - 4, Some(exhausted)), // starts in the guard, ends in the stack
        (stack - STACK_GUARD, Some(exhausted)),
        (stack - STACK_GUARD - 8, Some(oob)), // below the guard
        (u64::MAX - 3, Some(oob)),            // wraps
    ]
}

/// Runs a program that declares 64 bytes of data (at the returned address) and then `body`,
/// which makes one call and returns its `ecall`'s address, then exits accepting.
fn memory_case(body: impl FnOnce(&mut Asm, u64) -> u64) -> (Outcome, u64) {
    let mut a = Asm::new();
    let data = a.data(&[0x5A; 64]);
    let pc = body(&mut a, data);
    a.li(A0, 1).host(host::EXIT);
    (outcome(&a.build()), pc)
}

#[test]
fn host_memory_follows_the_load_and_store_rule() {
    use hux_vm::host::{HASH, READ, VERIFY_WITNESS};
    let data = DATA_BASE; // the first data a program declares
    let id = [object::TX_ID, 0, field::BYTES];
    for (addr, fault) in ranges(data) {
        let check = |(got, pc): (Outcome, u64), what: &str| match fault {
            None => assert!(
                matches!(got, Outcome::Accepted { .. }),
                "{what} at {addr:#x}: {got:?}"
            ),
            Some(expected) => assert_eq!(got, expected(pc, addr), "{what} at {addr:#x}"),
        };
        // read's destination, as a store.
        check(
            memory_case(|a, _| call(a, READ, &[id[0], id[1], id[2], 0, addr, 8])),
            "read destination",
        );
        // hash's source, as a load …
        check(
            memory_case(|a, data| call(a, HASH, &[addr, 8, data])),
            "hash source",
        );
        // verify_witness's key, as a load (an 8-byte key decodes to nothing; the call
        // returns 0 and the program accepts regardless).
        check(
            memory_case(|a, _| call(a, VERIFY_WITNESS, &[0, addr, 8])),
            "verify key",
        );
    }
    // … and hash's destination, a store of 32 bytes, after a valid source.
    let stack = STACK_TOP - STACK;
    for (dst, served) in [
        (data, true),
        (data + 32, true), // ends exactly at the end of the 64 bytes
        (STACK_TOP - 32, true),
        (stack, true),
        (data + 40, false),      // straddles the end of the data
        (STACK_TOP - 24, false), // straddles the top of the stack
        (0, false),
        (CODE_BASE, false),
        (stack - 32, false), // in the guard
        (stack - 8, false),  // starts in the guard, ends in the stack
    ] {
        let (got, pc) = memory_case(|a, data| call(a, HASH, &[data, 8, dst]));
        let expected = if served {
            gas_of(got); // an exit, so served
            continue;
        } else if (stack - STACK_GUARD..stack).contains(&dst) {
            Outcome::StackExhausted
        } else {
            Outcome::Trapped {
                trap: Trap::OutOfBounds { pc, addr: dst },
            }
        };
        assert_eq!(got, expected, "hash destination at {dst:#x}");
    }
    // A range of zero bytes touches nothing, so it is not checked.
    for addr in [0, CODE_BASE, STACK_TOP - STACK - 8, u64::MAX] {
        let (got, _) = memory_case(|a, _| call(a, READ, &[id[0], id[1], id[2], 0, addr, 0]));
        assert!(
            matches!(got, Outcome::Accepted { .. }),
            "read of 0 at {addr:#x}"
        );
        let (got, _) = memory_case(|a, data| call(a, HASH, &[addr, 0, data]));
        assert!(
            matches!(got, Outcome::Accepted { .. }),
            "hash of 0 at {addr:#x}"
        );
        let (got, _) = memory_case(|a, _| call(a, VERIFY_WITNESS, &[0, addr, 0]));
        assert!(
            matches!(got, Outcome::Accepted { .. }),
            "key of 0 at {addr:#x}"
        );
    }
}

// ── G4-T3: ids ──────────────────────────────────────────────────────────────────────────────

/// Whether calling `id`, with every argument zero, traps as an unknown function at the call.
fn unknown(id: u64) -> bool {
    let mut a = Asm::new();
    let pc = call(&mut a, id, &[]);
    match outcome(&a.build()) {
        Outcome::Trapped {
            trap: Trap::UnknownHostFunction { pc: at, id: got },
        } => {
            assert_eq!((at, got), (pc, id));
            true
        }
        _ => false,
    }
}

#[test]
fn g4_t3_only_ids_0_to_6_do_anything() {
    assert_eq!(RESERVED, 0x100..=0x1FF);
    for id in 0..=0x1FF {
        assert_eq!(unknown(id), id > 6, "id {id:#x}");
    }
    // The edges a truncating or sign-confused dispatch would get wrong.
    for k in 0..=6 {
        for high in [1 << 8, 1 << 31, 1 << 32, 1 << 63, u64::MAX - 6] {
            assert!(unknown(high + k), "id {:#x}", high + k);
        }
    }
    let mut rng = Rng::new(0x5EED_0008);
    for _ in 0..500 {
        let id = rng.next_u64();
        assert_eq!(unknown(id), id > 6, "id {id:#x}");
    }
}

#[test]
fn an_unknown_id_traps_before_any_charge() {
    // A budget that covers the instructions and not one unit more: a known function runs out
    // of gas at its charge, an unknown one traps.
    for (id, ends) in [
        (0x100, "trap"),
        (0x1FF, "trap"),
        (7, "trap"),
        (1, "out of gas"),
    ] {
        let mut a = Asm::new();
        call(&mut a, id, &[]);
        let bytes = a.build();
        let instructions = INTERPRETER.load(&bytes).unwrap().instantiation() + a.len() as u64;
        let got = run_on(tx::view(0), &bytes, instructions).outcome;
        match ends {
            "trap" => assert!(
                matches!(
                    got,
                    Outcome::Trapped {
                        trap: Trap::UnknownHostFunction { .. }
                    }
                ),
                "{id}: {got:?}"
            ),
            _ => assert_eq!(got, Outcome::OutOfGas, "{id}"),
        }
    }
}

// ── verify_witness ──────────────────────────────────────────────────────────────────────────

/// A program that verifies each `(witness, key)` in turn, keeping the results as bits of `s0`
/// (call `k` sets bit `k` if it returned 1), and exits with `s0 + 2` (so it never accepts).
fn verifier(checks: &[(u64, &[u8])]) -> Vec<u8> {
    let mut a = Asm::new();
    for (k, &(witness, key)) in checks.iter().enumerate() {
        let at = if key.is_empty() { 0 } else { a.data(key) };
        call(
            &mut a,
            hux_vm::host::VERIFY_WITNESS,
            &[witness, at, key.len() as u64],
        );
        // s0 |= a0 << k, with only base instructions.
        for _ in 0..k {
            a.add(A0, A0, A0);
        }
        a.add(S0, S0, A0);
    }
    a.addi(A0, S0, 2).host(host::EXIT);
    a.build()
}

/// Runs [`verifier`] on `view`: one bool per check, and the witnesses recorded.
fn verify_on(view: &TxView<'_>, checks: &[(u64, &[u8])]) -> (Vec<bool>, Vec<u32>) {
    let execution = run_on(view, &verifier(checks), BUDGET);
    let bits = exit_code(execution.outcome) - 2;
    let results = (0..checks.len()).map(|k| bits >> k & 1 == 1).collect();
    (results, execution.verified_witnesses)
}

#[test]
fn verify_witness_accepts_exactly_a_valid_signature_by_the_key() {
    let f = tx::fixture();
    let [k1, k2] = [tx::encoded_key(&f.keys[0]), tx::encoded_key(&f.keys[1])];
    let view = tx::view(0);
    // Each witness by its own key; then crossed.
    assert_eq!(
        verify_on(view, &[(0, &k1), (1, &k2), (0, &k2), (1, &k1)]),
        (vec![true, true, false, false], vec![0, 1])
    );
    // Verifying twice records once.
    assert_eq!(
        verify_on(view, &[(1, &k2), (1, &k2)]),
        (vec![true, true], vec![1])
    );
    // Nothing verified, nothing recorded.
    assert_eq!(verify_on(view, &[(0, &k2)]), (vec![false], vec![]));
}

#[test]
fn verify_witness_returns_0_for_everything_else() {
    let f = tx::fixture();
    let k1 = tx::encoded_key(&f.keys[0]);
    let view = tx::view(0);
    // Witness indices past the end, including ones a truncation would bring back to 0.
    for witness in [2, 3, u64::from(u32::MAX), 1 << 32, u64::MAX] {
        assert_eq!(
            verify_on(view, &[(witness, &k1)]),
            (vec![false], vec![]),
            "{witness}"
        );
    }
    // Keys that do not decode: empty, truncated, one byte long, extended, garbage.
    let mut extended = k1.clone();
    extended.push(0);
    let garbage = vec![0xAB; k1.len()];
    for (name, key) in [
        ("empty", &[][..]),
        ("truncated", &k1[..k1.len() - 1]),
        ("one byte", &k1[..1]),
        ("extended", &extended[..]),
        ("garbage", &garbage[..]),
    ] {
        assert_eq!(
            verify_on(view, &[(0, key)]),
            (vec![false], vec![]),
            "{name}"
        );
    }
    // A key of another scheme: it decodes, but the suite signs with ML-DSA-44.
    let slh =
        Keypair::generate_from_seed(SignatureSchemeId::SlhDsa128s, &[3; 48]).expect("a keypair");
    let slh = tx::encoded_key(&slh);
    assert_eq!(verify_on(view, &[(0, &slh)]), (vec![false], vec![]));
    // The right key and witness, on the other network.
    let mainnet = TxView::new(&f.tx, &f.inputs, 0, Network::Mainnet).expect("a view");
    assert_eq!(verify_on(&mainnet, &[(0, &k1)]), (vec![false], vec![]));
    // The right key and witness, over another body: the witness signs the body, all of it.
    let mut other = f.tx.clone();
    other.body.nullifiers[0] = Nullifier([0xFF; 32]);
    let other_view = TxView::new(&other, &f.inputs, 0, NETWORK).expect("a view");
    assert_eq!(verify_on(&other_view, &[(0, &k1)]), (vec![false], vec![]));
    // And on the original, the same check is true: each case above differs in one thing.
    assert_eq!(verify_on(view, &[(0, &k1)]), (vec![true], vec![0]));
}

#[test]
fn a_verified_witness_is_recorded_whatever_the_outcome() {
    let f = tx::fixture();
    let k1 = tx::encoded_key(&f.keys[0]);
    // The verifier always rejects; the witness is still recorded as used (D12).
    let execution = run_on(tx::view(0), &verifier(&[(0, &k1)]), BUDGET);
    assert!(matches!(
        execution.outcome,
        Outcome::Rejected { code: 3, .. }
    ));
    assert_eq!(execution.verified_witnesses, vec![0]);
    // A run that verifies and then traps records it too.
    let mut a = Asm::new();
    let key = a.data(&k1);
    call(
        &mut a,
        hux_vm::host::VERIFY_WITNESS,
        &[0, key, k1.len() as u64],
    );
    a.ld(A0, ZERO, 0); // address 0: out of bounds
    let execution = run_on(tx::view(0), &a.build(), BUDGET);
    assert!(matches!(execution.outcome, Outcome::Trapped { .. }));
    assert_eq!(execution.verified_witnesses, vec![0]);
}

// ── gas ─────────────────────────────────────────────────────────────────────────────────────

/// The signed body's length, which prices `verify_witness`.
fn body_len() -> u64 {
    tx::fixture().tx.body.signing_bytes().len() as u64
}

/// Asserts that `a`, straight-line code of base instructions ending in `exit`, is charged
/// exactly instantiation + one per instruction + `host`, and runs out of gas one unit short.
fn assert_charges(label: &str, a: &Asm, host: u64) {
    let bytes = a.build();
    let exact = INTERPRETER.load(&bytes).unwrap().instantiation() + a.len() as u64 + host;
    let view = tx::view(0);
    assert_eq!(
        gas_of(run_on(view, &bytes, BUDGET).outcome),
        exact,
        "{label}"
    );
    assert_eq!(
        gas_of(run_on(view, &bytes, exact).outcome),
        exact,
        "{label}"
    );
    assert_eq!(
        run_on(view, &bytes, exact - 1).outcome,
        Outcome::OutOfGas,
        "{label}"
    );
}

#[test]
fn every_function_charges_exactly_its_price() {
    use hux_vm::host::{COUNT, EXIT, HASH, INPUT_INDEX, LEN, READ, VERIFY_WITNESS};
    let exit = V1.host_call();
    // Calls without bytes.
    for (id, args) in [
        (EXIT, vec![]),
        (INPUT_INDEX, vec![]),
        (COUNT, vec![object::OUTPUTS]),
        (LEN, vec![object::INPUTS, 1, field::DATA]),
    ] {
        let mut a = Asm::new();
        if id == EXIT {
            a.li(A0, 1); // exit(1): the call is the last instruction run
        }
        call(&mut a, id, &args);
        let host = if id == EXIT {
            exit
        } else {
            V1.host_call() + exit
        };
        if id != EXIT {
            a.li(A0, 1).host(host::EXIT);
        }
        assert_charges(&format!("id {id}"), &a, host);
    }
    // read, by its length (input 1's data is a 1,300-odd byte key), from various offsets: the
    // offset does not change the price.
    for (offset, len) in [
        (0, 0),
        (0, 1),
        (5, 32),
        (0, 33),
        (100, 64),
        (1, 65),
        (0, 1000),
    ] {
        let mut a = Asm::new();
        a.bss(1024);
        call(
            &mut a,
            READ,
            &[object::INPUTS, 1, field::DATA, offset, DATA_BASE, len],
        );
        a.li(A0, 1).host(host::EXIT);
        assert_eq!(
            V1.read_call(len),
            V1.host_base + chunks(len) * V1.copy_per_chunk
        );
        assert_charges(&format!("read {len}"), &a, V1.read_call(len) + exit);
    }
    // hash, by its length.
    for len in [0, 1, 32, 33, 64, 65, 1000] {
        let mut a = Asm::new();
        a.bss(1024);
        call(&mut a, HASH, &[DATA_BASE, len, DATA_BASE]);
        a.li(A0, 1).host(host::EXIT);
        assert_charges(&format!("hash {len}"), &a, V1.hash_call(len) + exit);
    }
    // verify_witness, by its key's length and the body's, whether or not it verifies.
    let f = tx::fixture();
    let k1 = tx::encoded_key(&f.keys[0]);
    for (witness, key_len, verifies) in [(0, k1.len(), true), (0, 40, false), (7, k1.len(), false)]
    {
        let mut a = Asm::new();
        let key = a.data(&k1[..key_len]);
        call(&mut a, VERIFY_WITNESS, &[witness, key, key_len as u64]);
        a.host(host::EXIT);
        let host = V1.verify_call(key_len as u64, body_len()) + exit;
        assert_charges(&format!("verify {witness} {key_len}"), &a, host);
        let accepted = matches!(outcome(&a.build()), Outcome::Accepted { .. });
        assert_eq!(accepted, verifies);
    }
}

#[test]
fn a_failing_call_is_charged_before_it_is_checked() {
    use hux_vm::host::{LEN, READ};
    // len of an unknown object: with gas for the instructions only, out of gas, not a trap.
    let mut a = Asm::new();
    call(&mut a, LEN, &[99, 0, 0]);
    let bytes = a.build();
    let instructions = INTERPRETER.load(&bytes).unwrap().instantiation() + a.len() as u64;
    assert_eq!(
        run_on(tx::view(0), &bytes, instructions).outcome,
        Outcome::OutOfGas
    );
    assert!(matches!(
        run_on(tx::view(0), &bytes, instructions + V1.host_base).outcome,
        Outcome::Trapped {
            trap: Trap::UnknownObject { .. }
        }
    ));
    // A read of 2^64 − 1 bytes from nowhere to nowhere is charged in full first, about 2^59
    // gas: out of gas at any budget short of that, before any check could trap …
    let (bytes, _) = exit_with(READ, &[99, 99, 99, 0, 0, u64::MAX]);
    assert_eq!(outcome(&bytes), Outcome::OutOfGas);
    assert_eq!(
        run_on(tx::view(0), &bytes, 1 << 58).outcome,
        Outcome::OutOfGas
    );
    // … and only a budget that pays for it reaches the checks.
    assert!(matches!(
        run_on(tx::view(0), &bytes, u64::MAX).outcome,
        Outcome::Trapped {
            trap: Trap::UnknownObject { object: 99, .. }
        }
    ));
}

#[test]
fn a_returning_call_ends_its_block() {
    // input_index returns, and the five instructions after it are a new block, charged when
    // it is entered: one unit short of the exact total is out of gas at every split of the
    // budget, and the exact total is accepted. (An engine that skipped the charge on return,
    // S4's surviving mutant E13, would accept for less.)
    let mut a = Asm::new();
    call(&mut a, hux_vm::host::INPUT_INDEX, &[]);
    for _ in 0..5 {
        a.addi(T0, T0, 1);
    }
    a.li(A0, 1).host(host::EXIT);
    assert_charges("input_index then a block", &a, 2 * V1.host_base);
    let bytes = a.build();
    let exact =
        INTERPRETER.load(&bytes).unwrap().instantiation() + a.len() as u64 + 2 * V1.host_base;
    for short in 1..=30 {
        assert_eq!(
            run_on(tx::view(0), &bytes, exact - short).outcome,
            Outcome::OutOfGas,
            "{short} short"
        );
    }
}

// ── the hash lock ───────────────────────────────────────────────────────────────────────────

/// The hash lock, run as the only input of a transaction whose input carries `data` and whose
/// argument is `args`.
fn hash_lock(data: Vec<u8>, args: &[u8]) -> Outcome {
    let inputs = [tx::resource(1, data, 1)];
    let transaction = tx::transaction(&inputs, &[args], vec![], &[]);
    let view = TxView::new(&transaction, &inputs, 0, NETWORK).expect("a view");
    run_on(&view, &common::hash_lock(), BUDGET).outcome
}

#[test]
fn the_hash_lock_opens_for_its_preimage_and_nothing_else() {
    let lock = |preimage: &[u8]| tx::program_hash(preimage).to_vec();
    assert!(matches!(
        hash_lock(lock(PREIMAGE), PREIMAGE),
        Outcome::Accepted { .. }
    ));
    assert!(matches!(
        run_on(tx::view(0), &common::hash_lock(), BUDGET).outcome,
        Outcome::Accepted { .. }
    ));
    let rejected = |outcome| matches!(outcome, Outcome::Rejected { code: 0, .. });
    // The wrong preimage; a preimage one byte short; the empty one.
    assert!(rejected(hash_lock(lock(PREIMAGE), b"open sesame")));
    assert!(rejected(hash_lock(
        lock(PREIMAGE),
        &PREIMAGE[..PREIMAGE.len() - 1]
    )));
    assert!(rejected(hash_lock(lock(PREIMAGE), b"")));
    // A stored hash that is not 32 bytes (input 1's data is a key).
    assert!(rejected(
        run_on(tx::view(1), &common::hash_lock(), BUDGET).outcome
    ));
    let mut long = lock(PREIMAGE);
    long.push(0);
    assert!(rejected(hash_lock(long, PREIMAGE)));
    // The lock's 256-byte limit: at the limit it opens, past it it does not, even for the
    // right preimage.
    let at_limit = [7u8; 256];
    assert!(matches!(
        hash_lock(lock(&at_limit), &at_limit),
        Outcome::Accepted { .. }
    ));
    let past = [7u8; 257];
    assert!(rejected(hash_lock(lock(&past), &past)));
    // The empty preimage, locked as such, opens.
    assert!(matches!(
        hash_lock(lock(b""), b""),
        Outcome::Accepted { .. }
    ));
}

// ── the view ────────────────────────────────────────────────────────────────────────────────

#[test]
fn a_view_is_refused_for_an_inconsistent_caller() {
    let f = tx::fixture();
    assert_eq!(
        TxView::new(&f.tx, &f.inputs[..1], 0, NETWORK).unwrap_err(),
        ViewError::InputCount {
            inputs: 1,
            consumed: 2
        }
    );
    assert_eq!(
        TxView::new(&f.tx, &f.inputs, 2, NETWORK).unwrap_err(),
        ViewError::NoSuchInput {
            index: 2,
            inputs: 2
        }
    );
    let mut signed = f.tx.clone();
    signed.body.proofs[1] = LogicProof::Signature { witness: 0 };
    assert_eq!(
        TxView::new(&signed, &f.inputs, 1, NETWORK).unwrap_err(),
        ViewError::NotAProgramProof { index: 1 }
    );
    // The other input is still a program's.
    assert!(TxView::new(&signed, &f.inputs, 0, NETWORK).is_ok());
    // A derived view is refused for the same reasons.
    let first = TxView::new(&signed, &f.inputs, 0, NETWORK).unwrap();
    assert_eq!(
        first.for_input(1).unwrap_err(),
        ViewError::NotAProgramProof { index: 1 }
    );
    assert_eq!(
        first.for_input(2).unwrap_err(),
        ViewError::NoSuchInput {
            index: 2,
            inputs: 2
        }
    );
    let view = tx::view(1);
    assert_eq!(view.input_index(), 1);
    assert_eq!(view.network(), NETWORK);
    assert_eq!(view.transaction(), &f.tx);
}

/// `for_input` (G4 · S7) derives the view of another input without encoding the body again. It
/// must be indistinguishable from the view [`TxView::new`] builds for that input: the same index,
/// arguments, fields, id and network, so the same verdicts and the same verified witnesses.
#[test]
fn a_derived_view_is_the_view_new_builds() {
    let f = tx::fixture();
    let [k1, k2] = [tx::encoded_key(&f.keys[0]), tx::encoded_key(&f.keys[1])];
    let (index_program, _) = exit_with(hux_vm::host::INPUT_INDEX, &[]);
    for from in 0..2 {
        let base = TxView::new(&f.tx, &f.inputs, from, NETWORK).unwrap();
        for to in 0..2 {
            let derived = base.for_input(to).unwrap();
            assert_eq!(derived.input_index(), to);
            assert_eq!(derived.network(), NETWORK);
            assert_eq!(derived.transaction(), &f.tx);
            assert_eq!(
                run_on(&derived, &index_program, BUDGET),
                run_on(tx::view(to), &index_program, BUDGET),
                "{from} → {to}: input_index"
            );
            for (address, bytes) in every_field(to) {
                assert!(
                    reads(&derived, address, 0, bytes.len(), &bytes),
                    "{from} → {to}: {address:?}"
                );
            }
            // Arguments are the derived input's own, not the base's.
            let args: &[u8] = if to == 0 { PREIMAGE } else { b"second" };
            assert!(reads(
                &derived,
                [object::ARGS, 0, field::BYTES],
                0,
                args.len(),
                args
            ));
            assert_eq!(
                verify_on(&derived, &[(0, &k1), (1, &k2), (0, &k2)]),
                (vec![true, true, false], vec![0, 1]),
                "{from} → {to}: verify_witness"
            );
        }
    }
}
