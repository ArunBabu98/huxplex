//! **The example programs** (G4 · S9): what a program on HuxVM v1 is for, each written in the
//! tests' assembler (plan D16) on the frozen host interface (plan D9).
//!
//! Shared by path: `hux-vm`'s tests run them against a fixed view (the golden corpus, G4-T1), and
//! `hux-state`'s tests deploy them and spend resources under them through the ledger, which is
//! where "works as intended" is decided (`hux-state/tests/examples.rs`). The HuxVM spec
//! (`docs/15-specifications/08-huxvm.md` §12) documents them from here.
//!
//! | program | a resource under it is spent when… | its `data` | the arguments |
//! |---|---|---|---|
//! | [`hash_lock`] | the arguments hash to the stored hash | [`hash_lock_data`]: the program-hash of a preimage | the preimage, ≤ 256 bytes |
//! | [`two_of_three`] | two distinct keys of three each sign | [`two_of_three_data`]: three key hashes | [`two_of_three_args`] |
//! | [`covenant`] | the output at the same index carries it on, whole | anything, ≤ [`COVENANT_DATA_MAX`] bytes | none |
//! | [`always_reject`] | never: a burn | anything | anything |
//! | [`capped_delegate`] | the owner signs; or the delegate signs and at most N of label L leaves | [`delegate_data`]: L, N and two key hashes | [`delegate_args`] |
//!
//! Keys are `Codec(WirePublicKey)` bytes, as `verify_witness` takes them. A program that names
//! keys stores only their **hashes** (the program-hash, as the `hash` host function computes
//! it), and the spender supplies the key itself in the arguments: the stored data stays small,
//! whatever the signature scheme, and a key is disclosed only when it is used.
//!
//! Every rejection exits with a code of [`exit`], one meaning per code across all five, so a
//! test can tell that a spend failed *for the intended reason*. (`hash_lock` and
//! `always_reject` exit with 0, as `verify_witness`'s "no" does.)
//!
//! Registers: besides the assembler's names, `s2` ([`B`]) holds the base of a program's buffers,
//! its zeroed bss, so every buffer is a 12-bit offset from it.
#![allow(dead_code)]

use hux_crypto::{hash::domain::HashDomain, traits::state_hasher};
use hux_vm::host::{self, field, object};
use hux_vm::isa::{Alu, Reg};
use hux_vm::profile::DATA_BASE;

use super::asm::{Asm, reg::*};

/// The rejection codes of the example programs: one meaning each.
pub mod exit {
    /// The resource's data, or the arguments, are not in the shape the program defines.
    pub const MALFORMED: u64 = 2;
    /// [`super::two_of_three`]: the two key indices are equal, or one is not 0, 1 or 2.
    pub const BAD_KEY_INDEX: u64 = 3;
    /// A key whose hash is not the one the data stores in the slot it claims.
    pub const WRONG_KEY: u64 = 4;
    /// A witness that does not verify under the key it is presented with.
    pub const BAD_SIGNATURE: u64 = 5;
    /// [`super::covenant`]: there is no output at this input's index.
    pub const NO_OUTPUT: u64 = 6;
    /// [`super::covenant`]: that output is under another program.
    pub const OTHER_PROGRAM: u64 = 7;
    /// [`super::covenant`]: that output has another label; [`super::capped_delegate`]: the
    /// delegate spends a resource whose label is not the capped one.
    pub const OTHER_LABEL: u64 = 8;
    /// [`super::covenant`]: that output has other data.
    pub const OTHER_DATA: u64 = 9;
    /// [`super::covenant`]: that output holds less than this input.
    pub const LESS_QUANTITY: u64 = 10;
    /// [`super::capped_delegate`]: more than the cap leaves the account.
    pub const OVER_CAP: u64 = 11;
    /// [`super::capped_delegate`]: the mode is neither owner nor delegate.
    pub const UNKNOWN_MODE: u64 = 12;
}

/// `s2`: the base of the program's buffers.
pub const B: Reg = 18;

/// The longest key the examples accept, in bytes: an encoded ML-DSA-44 key is 1,315.
pub const KEY_MAX: i64 = 2048;

/// The longest data [`covenant`] carries on.
pub const COVENANT_DATA_MAX: i64 = 1024;

/// [`delegate_args`]' mode for the owner, who is unrestricted.
pub const OWNER: u8 = 0;
/// [`delegate_args`]' mode for the delegate, who is capped.
pub const DELEGATE: u8 = 1;

/// A host id, object or field as the assembler's `li` takes it.
const fn id(value: u64) -> i64 {
    value as i64
}

// ── emitters: short sequences the programs share ────────────────────────────────────────────

/// `li s2, DATA_BASE`: [`B`] at the bss, which starts the data region when there is no data.
fn base(a: &mut Asm, bss: u32) {
    a.bss(bss);
    a.li(B, DATA_BASE as i64);
}

/// `a0 = len(object, index, field)`. `index` must not be `a0`–`a2`.
fn len(a: &mut Asm, object: u64, index: Reg, field: u64) {
    a.li(A0, id(object))
        .mv(A1, index)
        .li(A2, id(field))
        .host(id(host::LEN));
}

/// `read(object, index, field, 0, B + dst, n)`, with `n` in a register (not `a0`–`a4`).
fn read(a: &mut Asm, object: Reg, index: Reg, field: u64, dst: i64, n: Reg) {
    a.mv(A0, object)
        .mv(A1, index)
        .li(A2, id(field))
        .li(A3, 0)
        .addi(A4, B, dst)
        .mv(A5, n)
        .host(id(host::READ));
}

/// `read(object, index, field, 0, B + dst, n)`, with `object` and `n` constants.
fn read_n(a: &mut Asm, object: u64, index: Reg, field: u64, dst: i64, n: i64) {
    a.li(A0, id(object))
        .mv(A1, index)
        .li(A2, id(field))
        .li(A3, 0)
        .addi(A4, B, dst)
        .li(A5, n)
        .host(id(host::READ));
}

/// Compares `words` double-words at `x + x_off` and `y + y_off`, jumping to `fail` at the first
/// difference. Clobbers `t5` and `t6`.
fn compare(a: &mut Asm, x: Reg, x_off: i64, y: Reg, y_off: i64, words: i64, fail: &str) {
    for k in 0..words {
        a.ld(T5, x, x_off + 8 * k)
            .ld(T6, y, y_off + 8 * k)
            .bne(T5, T6, fail);
    }
}

/// `bgeu rs1, rs2, target`.
fn bgeu(a: &mut Asm, rs1: Reg, rs2: Reg, target: &str) {
    a.branch(0b111, rs1, rs2, target);
}

/// `lbu rd, imm(rs1)`.
fn lbu(a: &mut Asm, rd: Reg, rs1: Reg, imm: i64) {
    a.load(0b100, rd, rs1, imm);
}

/// The labels `name: li a0, code; exit` for every `(name, code)`.
fn rejections(a: &mut Asm, codes: &[(&str, u64)]) {
    for &(name, code) in codes {
        a.label(name).li(A0, code as i64).host(id(host::EXIT));
    }
}

/// `exit(1)` at the label `accept`.
fn accept(a: &mut Asm) {
    a.label("accept").li(A0, 1).host(id(host::EXIT));
}

// ── the programs ────────────────────────────────────────────────────────────────────────────

/// **A hash lock**: accepts iff the program-hash of the arguments equals this input's data (32
/// bytes); rejects with 0 otherwise, including when the stored hash is not 32 bytes or the
/// preimage is over 256 bytes. The same predicate as the Rust-built fixture
/// (`tests/vectors/hashlock-rust.hxrv.hex`).
pub fn hash_lock() -> Vec<u8> {
    let mut a = Asm::new();
    // Frame: [sp, sp+32) expected hash, [sp+32, sp+64) digest, [sp+64, sp+320) preimage.
    a.addi(SP, SP, -320);
    a.host(id(host::INPUT_INDEX)).mv(S1, A0);
    // The expected hash: this input's data, which must be 32 bytes.
    a.li(A0, id(object::INPUTS))
        .mv(A1, S1)
        .li(A2, id(field::DATA))
        .host(id(host::LEN));
    a.li(T0, 32).bne(A0, T0, "reject");
    a.li(A0, id(object::INPUTS))
        .mv(A1, S1)
        .li(A2, id(field::DATA))
        .li(A3, 0)
        .mv(A4, SP)
        .li(A5, 32)
        .host(id(host::READ));
    // The preimage: the arguments, at most 256 bytes.
    a.li(A0, id(object::ARGS))
        .li(A1, 0)
        .li(A2, id(field::BYTES))
        .host(id(host::LEN))
        .mv(S0, A0);
    a.li(T0, 256).bltu(T0, S0, "reject");
    a.li(A0, id(object::ARGS))
        .li(A1, 0)
        .li(A2, id(field::BYTES))
        .li(A3, 0)
        .addi(A4, SP, 64)
        .mv(A5, S0)
        .host(id(host::READ));
    a.addi(A0, SP, 64)
        .mv(A1, S0)
        .addi(A2, SP, 32)
        .host(id(host::HASH));
    a.li(T2, 0).label("compare");
    a.add(T3, SP, T2)
        .ld(T4, T3, 0)
        .ld(T5, T3, 32)
        .bne(T4, T5, "reject")
        .addi(T2, T2, 8)
        .li(T0, 32)
        .blt(T2, T0, "compare");
    a.li(A0, 1).host(id(host::EXIT));
    a.label("reject").li(A0, 0).host(id(host::EXIT));
    a.build()
}

/// **Two of three**: accepts iff two distinct keys of the three whose hashes this input's data
/// stores each verify a witness.
///
/// The data is exactly 96 bytes, three key hashes ([`two_of_three_data`]). The arguments are
/// `[wa, ka, wb, kb] ‖ key_a ‖ key_b` ([`two_of_three_args`]): witness `wa` must verify under
/// `key_a`, whose hash must be slot `ka`, and likewise for `b`; `ka ≠ kb`, each below 3; the two
/// keys have the same length, 1 to [`KEY_MAX`] bytes. Both witnesses count as used (D12).
pub fn two_of_three() -> Vec<u8> {
    const DATA: i64 = 0; // 96 bytes: the three key hashes
    const DIGEST: i64 = 96; // 32 bytes
    const ARGS: i64 = 128; // up to 4 + 2 × KEY_MAX bytes
    let mut a = Asm::new();
    base(&mut a, (ARGS + 4 + 2 * KEY_MAX) as u32);
    a.host(id(host::INPUT_INDEX)).mv(S1, A0);

    len(&mut a, object::INPUTS, S1, field::DATA);
    a.li(T0, 96).bne(A0, T0, "malformed");
    read_n(&mut a, object::INPUTS, S1, field::DATA, DATA, 96);

    // The arguments: 4 + 2K bytes, 1 ≤ K ≤ KEY_MAX. S0 = their length, then K.
    len(&mut a, object::ARGS, ZERO, field::BYTES);
    a.mv(S0, A0);
    a.li(T0, 6).bltu(S0, T0, "malformed");
    a.li(T0, 4 + 2 * KEY_MAX).bltu(T0, S0, "malformed");
    a.op_imm(Alu::And, T0, S0, 1).bne(T0, ZERO, "malformed");
    a.li(T1, id(object::ARGS));
    read(&mut a, T1, ZERO, field::BYTES, ARGS, S0);
    a.addi(S0, S0, -4).op_imm(Alu::Srl, S0, S0, 1);

    // The key indices: t0 = ka, t1 = kb, distinct and below 3.
    lbu(&mut a, T0, B, ARGS + 1);
    lbu(&mut a, T1, B, ARGS + 3);
    a.li(T2, 3);
    bgeu(&mut a, T0, T2, "bad_index");
    bgeu(&mut a, T1, T2, "bad_index");
    a.beq(T0, T1, "bad_index");

    // Each key's hash must be its slot's: slot k is at DATA + 32k.
    a.addi(A0, B, ARGS + 4)
        .mv(A1, S0)
        .addi(A2, B, DIGEST)
        .host(id(host::HASH));
    a.op_imm(Alu::Sll, T2, T0, 5).add(T2, T2, B);
    compare(&mut a, T2, DATA, B, DIGEST, 4, "wrong_key");
    a.addi(A0, B, ARGS + 4)
        .add(A0, A0, S0)
        .mv(A1, S0)
        .addi(A2, B, DIGEST)
        .host(id(host::HASH));
    a.op_imm(Alu::Sll, T2, T1, 5).add(T2, T2, B);
    compare(&mut a, T2, DATA, B, DIGEST, 4, "wrong_key");

    // And each witness must verify under its key.
    lbu(&mut a, A0, B, ARGS);
    a.addi(A1, B, ARGS + 4)
        .mv(A2, S0)
        .host(id(host::VERIFY_WITNESS));
    a.beq(A0, ZERO, "bad_signature");
    lbu(&mut a, A0, B, ARGS + 2);
    a.addi(A1, B, ARGS + 4)
        .add(A1, A1, S0)
        .mv(A2, S0)
        .host(id(host::VERIFY_WITNESS));
    a.beq(A0, ZERO, "bad_signature");
    accept(&mut a);
    rejections(
        &mut a,
        &[
            ("malformed", exit::MALFORMED),
            ("bad_index", exit::BAD_KEY_INDEX),
            ("wrong_key", exit::WRONG_KEY),
            ("bad_signature", exit::BAD_SIGNATURE),
        ],
    );
    a.build()
}

/// **A covenant on outputs**: accepts iff the output at this input's index carries the resource
/// on, whole: under this same program, with the same label and the same data, holding at least
/// this input's quantity. So value under it may move and grow, but never leave it.
///
/// Anyone may move such a resource: the covenant constrains where value goes, not who moves it
/// (pair it with a signature check for that). Matching input `i` with output `i`, rather than
/// with any output, is what stops two inputs from both claiming one output. Data longer than
/// [`COVENANT_DATA_MAX`] bytes is `MALFORMED`; the data is compared by length and program-hash.
pub fn covenant() -> Vec<u8> {
    const IN_LOGIC: i64 = 0;
    const OUT_LOGIC: i64 = 32;
    const IN_LABEL: i64 = 64;
    const OUT_LABEL: i64 = 96;
    const IN_QUANTITY: i64 = 128;
    const OUT_QUANTITY: i64 = 144;
    const IN_DIGEST: i64 = 160;
    const OUT_DIGEST: i64 = 192;
    const DATA: i64 = 224; // up to COVENANT_DATA_MAX bytes
    let mut a = Asm::new();
    base(&mut a, (DATA + COVENANT_DATA_MAX) as u32);
    a.host(id(host::INPUT_INDEX)).mv(S1, A0);

    // Output i must exist.
    a.li(A0, id(object::OUTPUTS)).host(id(host::COUNT));
    bgeu(&mut a, S1, A0, "no_output");

    // The same program, and the same label.
    read_n(&mut a, object::INPUTS, S1, field::LOGIC_REF, IN_LOGIC, 32);
    read_n(&mut a, object::OUTPUTS, S1, field::LOGIC_REF, OUT_LOGIC, 32);
    compare(&mut a, B, IN_LOGIC, B, OUT_LOGIC, 4, "other_program");
    read_n(&mut a, object::INPUTS, S1, field::LABEL, IN_LABEL, 32);
    read_n(&mut a, object::OUTPUTS, S1, field::LABEL, OUT_LABEL, 32);
    compare(&mut a, B, IN_LABEL, B, OUT_LABEL, 4, "other_label");

    // The same data: equal lengths (s0), then equal program-hashes.
    len(&mut a, object::INPUTS, S1, field::DATA);
    a.mv(S0, A0);
    a.li(T0, COVENANT_DATA_MAX).bltu(T0, S0, "malformed");
    len(&mut a, object::OUTPUTS, S1, field::DATA);
    a.bne(A0, S0, "other_data");
    for (which, digest) in [(object::INPUTS, IN_DIGEST), (object::OUTPUTS, OUT_DIGEST)] {
        a.li(T1, id(which));
        read(&mut a, T1, S1, field::DATA, DATA, S0);
        a.addi(A0, B, DATA)
            .mv(A1, S0)
            .addi(A2, B, digest)
            .host(id(host::HASH));
    }
    compare(&mut a, B, IN_DIGEST, B, OUT_DIGEST, 4, "other_data");

    // At least as much: out ≥ in, as u128 (little-endian: low word first).
    read_n(&mut a, object::INPUTS, S1, field::QUANTITY, IN_QUANTITY, 16);
    read_n(
        &mut a,
        object::OUTPUTS,
        S1,
        field::QUANTITY,
        OUT_QUANTITY,
        16,
    );
    a.ld(T0, B, IN_QUANTITY + 8).ld(T1, B, OUT_QUANTITY + 8);
    a.bltu(T1, T0, "less").bne(T1, T0, "accept");
    a.ld(T0, B, IN_QUANTITY).ld(T1, B, OUT_QUANTITY);
    a.bltu(T1, T0, "less");
    accept(&mut a);
    rejections(
        &mut a,
        &[
            ("malformed", exit::MALFORMED),
            ("no_output", exit::NO_OUTPUT),
            ("other_program", exit::OTHER_PROGRAM),
            ("other_label", exit::OTHER_LABEL),
            ("other_data", exit::OTHER_DATA),
            ("less", exit::LESS_QUANTITY),
        ],
    );
    a.build()
}

/// **Always reject**: exits with 0 whatever it is given. A resource under it can be created but
/// never spent: a provable burn.
pub fn always_reject() -> Vec<u8> {
    let mut a = Asm::new();
    a.li(A0, 0).host(id(host::EXIT));
    a.build()
}

/// **A capped delegate** (ADR-0025 D5: agent authority as resources and predicates). An
/// *account* is every resource under this program with the same data: label `L`, cap `N`, the
/// owner's key hash and the delegate's ([`delegate_data`], exactly 112 bytes). The arguments
/// are `[mode, witness] ‖ key` ([`delegate_args`]).
///
/// - **Owner** ([`OWNER`]): accepts iff `key` hashes to the owner's hash and the witness
///   verifies under it. Unrestricted.
/// - **Delegate** ([`DELEGATE`]): `key` must hash to the delegate's hash and the witness verify
///   under it; this input's label must be `L`; and at most `N` of `L` may leave the account in
///   the whole transaction: the quantity of `L` in the account's inputs, less that in outputs
///   back into the account, is at most `N`.
///
/// Summing over the whole transaction, in every input's run, is what stops a delegate from
/// splitting one spend across several inputs to multiply the cap. Everything of `L` leaving
/// the account counts, whoever unlocked it, so an owner's spend in the same transaction only
/// ever tightens the delegate's. The sums cannot overflow: the ledger has already summed every
/// label's inputs and outputs in `u128` (check 9) before any program runs (check 11).
pub fn capped_delegate() -> Vec<u8> {
    const DATA: i64 = 0; // 112: L (32) ‖ N (16, LE) ‖ owner hash (32) ‖ delegate hash (32)
    const CAP: i64 = DATA + 32;
    const OWNER_HASH: i64 = DATA + 48;
    const DELEGATE_HASH: i64 = DATA + 80;
    const LOGIC: i64 = 112; // this input's logic_ref, 32
    const DIGEST: i64 = 144; // 32
    const ITEM_LOGIC: i64 = 176; // an item's logic_ref, 32
    const ITEM_LABEL: i64 = 208; // an item's label, 32
    const ITEM_DATA: i64 = 240; // an item's data, 112
    const ITEM_QUANTITY: i64 = 352; // an item's quantity, 16
    const IN_SUM: i64 = 368; // the inputs' sum, 16
    const ARGS: i64 = 384; // up to 2 + KEY_MAX
    let mut a = Asm::new();
    base(&mut a, (ARGS + 2 + KEY_MAX + 6) as u32);
    a.host(id(host::INPUT_INDEX)).mv(S1, A0);

    len(&mut a, object::INPUTS, S1, field::DATA);
    a.li(T0, 112).bne(A0, T0, "malformed");
    read_n(&mut a, object::INPUTS, S1, field::DATA, DATA, 112);

    // The arguments: 2 + K bytes, 1 ≤ K ≤ KEY_MAX. S0 = their length, then K.
    len(&mut a, object::ARGS, ZERO, field::BYTES);
    a.mv(S0, A0);
    a.li(T0, 3).bltu(S0, T0, "malformed");
    a.li(T0, 2 + KEY_MAX).bltu(T0, S0, "malformed");
    a.li(T1, id(object::ARGS));
    read(&mut a, T1, ZERO, field::BYTES, ARGS, S0);
    a.addi(S0, S0, -2);
    a.addi(A0, B, ARGS + 2)
        .mv(A1, S0)
        .addi(A2, B, DIGEST)
        .host(id(host::HASH));

    // The mode: t0.
    lbu(&mut a, T0, B, ARGS);
    a.beq(T0, ZERO, "owner");
    a.li(T1, i64::from(DELEGATE)).bne(T0, T1, "unknown_mode");

    // The delegate: its key, its signature, and the capped label.
    compare(&mut a, B, DELEGATE_HASH, B, DIGEST, 4, "wrong_key");
    lbu(&mut a, A0, B, ARGS + 1);
    a.addi(A1, B, ARGS + 2)
        .mv(A2, S0)
        .host(id(host::VERIFY_WITNESS));
    a.beq(A0, ZERO, "bad_signature");
    read_n(&mut a, object::INPUTS, S1, field::LABEL, ITEM_LABEL, 32);
    compare(&mut a, B, ITEM_LABEL, B, DATA, 4, "other_label");

    // The cap: in = Σ the account's L inputs, out = Σ its L outputs; accept iff in − out ≤ N.
    read_n(&mut a, object::INPUTS, S1, field::LOGIC_REF, LOGIC, 32);
    a.li(S0, id(object::INPUTS)).call("sum");
    a.sd(T2, B, IN_SUM).sd(T3, B, IN_SUM + 8);
    a.li(S0, id(object::OUTPUTS)).call("sum");
    // t0, t1 = in (low, high); t2, t3 = out.
    a.ld(T0, B, IN_SUM).ld(T1, B, IN_SUM + 8);
    // in ≤ out: nothing left the account.
    a.bltu(T1, T3, "accept").bne(T1, T3, "shrank");
    bgeu(&mut a, T2, T0, "accept");
    // diff = in − out, as u128: t0 low, t1 high.
    a.label("shrank")
        .op(Alu::Sltu, T4, T0, T2)
        .op(Alu::Sub, T0, T0, T2)
        .op(Alu::Sub, T1, T1, T3)
        .op(Alu::Sub, T1, T1, T4);
    // diff ≤ N, N's low word at CAP and high at CAP + 8.
    a.ld(T2, B, CAP).ld(T3, B, CAP + 8);
    a.bltu(T1, T3, "accept").bne(T1, T3, "over_cap");
    a.bltu(T2, T0, "over_cap");
    accept(&mut a);

    // The owner: its key and its signature; nothing else.
    a.label("owner");
    compare(&mut a, B, OWNER_HASH, B, DIGEST, 4, "wrong_key");
    lbu(&mut a, A0, B, ARGS + 1);
    a.addi(A1, B, ARGS + 2)
        .mv(A2, S0)
        .host(id(host::VERIFY_WITNESS));
    a.beq(A0, ZERO, "bad_signature");
    a.j("accept");

    rejections(
        &mut a,
        &[
            ("malformed", exit::MALFORMED),
            ("wrong_key", exit::WRONG_KEY),
            ("bad_signature", exit::BAD_SIGNATURE),
            ("other_label", exit::OTHER_LABEL),
            ("over_cap", exit::OVER_CAP),
            ("unknown_mode", exit::UNKNOWN_MODE),
        ],
    );

    // sum: (t2 low, t3 high) = Σ quantity over the items of object s0 that are in the account
    // and of label L: logic_ref = LOGIC, label = L, data = DATA. t0 is the index, t1 the count.
    a.label("sum");
    a.mv(A0, S0).host(id(host::COUNT)).mv(T1, A0);
    a.li(T0, 0).li(T2, 0).li(T3, 0);
    a.beq(T1, ZERO, "sum_done");
    a.label("sum_loop");
    a.li(T4, 32);
    read(&mut a, S0, T0, field::LOGIC_REF, ITEM_LOGIC, T4);
    compare(&mut a, B, ITEM_LOGIC, B, LOGIC, 4, "sum_next");
    read(&mut a, S0, T0, field::LABEL, ITEM_LABEL, T4);
    compare(&mut a, B, ITEM_LABEL, B, DATA, 4, "sum_next");
    a.mv(A0, S0)
        .mv(A1, T0)
        .li(A2, id(field::DATA))
        .host(id(host::LEN));
    a.li(T4, 112).bne(A0, T4, "sum_next");
    read(&mut a, S0, T0, field::DATA, ITEM_DATA, T4);
    compare(&mut a, B, ITEM_DATA, B, DATA, 14, "sum_next");
    a.li(T4, 16);
    read(&mut a, S0, T0, field::QUANTITY, ITEM_QUANTITY, T4);
    // (t2, t3) += quantity, the carry out of the low word into the high.
    a.ld(T4, B, ITEM_QUANTITY)
        .add(T2, T2, T4)
        .op(Alu::Sltu, T4, T2, T4)
        .add(T3, T3, T4)
        .ld(T4, B, ITEM_QUANTITY + 8)
        .add(T3, T3, T4);
    a.label("sum_next").addi(T0, T0, 1).bltu(T0, T1, "sum_loop");
    a.label("sum_done").ret();
    a.build()
}

/// Every example, by name, in a fixed order.
pub fn examples() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("hash_lock", hash_lock()),
        ("two_of_three", two_of_three()),
        ("covenant", covenant()),
        ("always_reject", always_reject()),
        ("capped_delegate", capped_delegate()),
    ]
}

// ── the data and arguments they read ────────────────────────────────────────────────────────

/// The program-hash of `bytes`: what the `hash` host function computes, and how the examples
/// store keys.
pub fn key_hash(bytes: &[u8]) -> [u8; 32] {
    state_hasher().hash(HashDomain::PROGRAM_HASH, bytes)
}

/// [`hash_lock`]'s data: the program-hash of `preimage`.
pub fn hash_lock_data(preimage: &[u8]) -> Vec<u8> {
    key_hash(preimage).to_vec()
}

/// [`two_of_three`]'s data: the hashes of three encoded keys, slot 0 first.
pub fn two_of_three_data(keys: [&[u8]; 3]) -> Vec<u8> {
    keys.iter().flat_map(|key| key_hash(key)).collect()
}

/// [`two_of_three`]'s arguments: witness `wa` under `key_a` in slot `ka`, and `wb` under
/// `key_b` in slot `kb`. The keys must have the same length.
pub fn two_of_three_args(wa: u8, ka: u8, key_a: &[u8], wb: u8, kb: u8, key_b: &[u8]) -> Vec<u8> {
    assert_eq!(key_a.len(), key_b.len(), "the two keys have one length");
    let mut args = vec![wa, ka, wb, kb];
    args.extend_from_slice(key_a);
    args.extend_from_slice(key_b);
    args
}

/// [`capped_delegate`]'s data: label `label` capped at `cap` a transaction for the delegate,
/// whose encoded key is `delegate`; the owner's is `owner`.
pub fn delegate_data(label: [u8; 32], cap: u128, owner: &[u8], delegate: &[u8]) -> Vec<u8> {
    let mut data = label.to_vec();
    data.extend_from_slice(&cap.to_le_bytes());
    data.extend_from_slice(&key_hash(owner));
    data.extend_from_slice(&key_hash(delegate));
    data
}

/// [`capped_delegate`]'s arguments: `mode` ([`OWNER`] or [`DELEGATE`]), the witness to verify,
/// and the encoded key to verify it under.
pub fn delegate_args(mode: u8, witness: u8, key: &[u8]) -> Vec<u8> {
    let mut args = vec![mode, witness];
    args.extend_from_slice(key);
    args
}
