//! Calibration of the gas schedule (G4 · S5; plan D7): what each priced operation costs in time
//! on this machine, the prices that time implies, and the time per gas of every workload under
//! them.
//!
//! A measurement, not a check, so it is ignored by default. Run it in release:
//!
//! ```text
//! cargo test --release -p hux-vm --test calibrate -- --ignored --nocapture
//! ```
//!
//! It ends by comparing every price this machine implies to V1's. With `HUX_CALIBRATION_STRICT`
//! set, a price above V1's fails the run. `scripts/g4-gate.sh` set it on every runner of the CI
//! matrix until V1 was frozen at G4's close on 2026-12-18 (G4 · S10). Since the freeze it runs
//! this unset and reports a price above V1's as a finding for a later schedule, not a failure
//! (ADR-0025, seventh amendment).
//!
//! # Method
//!
//! Every workload is a real program run by the interpreter through [`Loaded::run`], so its time
//! includes everything a validator pays: dispatch, block charges, the host's checks. Most are a
//! pair of programs that differ only in how many times a loop runs; the difference in time and
//! in gas over the extra iterations is the workload's, with instantiation cancelled out. Gas is
//! not computed by hand: each program is run under each schedule and its charged gas read back.
//!
//! - **Instruction classes**: a loop of 64 instructions of one class (and the loop's own two).
//! - **Block ends**: 64 branches or jumps, so every instruction also enters a block: the most a
//!   base-priced instruction can cost.
//! - **Host calls**: a loop whose body is one call and the instructions setting its arguments.
//!   Byte-proportional calls run at two lengths; the slope is the price per chunk.
//! - **Instantiation**: an immediate `exit` (one run is the unit), small, with 1 MiB of memory,
//!   and as a 64 KiB program measured with its load: a validator that has not cached a program
//!   validates and decodes it on every run. And a run that **touches** every page of 1 MiB, in
//!   case a first store to a page costs more than the zeroing did.
//! - **Memory is measured warm** (G4 · S10a; ADR-0025, fifth amendment). The interpreter reuses
//!   its memory arenas across runs, so every run but a worker's first finds its pages resident,
//!   and the per-KiB price covers zeroing and first touch on that warm path. The cost of
//!   creating an arena, fresh pages faulted in once, is measured and **reported apart, not
//!   priced**: it is paid at most once per concurrent worker for the life of the process.
//!
//! Each time is the median of seven batches of at least 50 ms.
//!
//! # From times to prices
//!
//! The **anchor** is the time of one base instruction in straight-line code. A price is an
//! operation's time in anchors: rounded to nearest for instruction classes, rounded **up** for
//! host calls and instantiation, so they are never cheaper per nanosecond than straight-line
//! code. The report prints every workload's time per gas under V1 and under the
//! derived prices; worst against median is what the S0 must-have bounds (≤ 10×), and the worst
//! case is what the ledger's gas limits must be set from (plan D10, S7).

mod common;

use std::hint::black_box;
use std::time::Instant;

use common::asm::{Asm, reg::*};
use common::{host, tx};
use hux_vm::host::TxView;
use hux_vm::isa::{Alu, Alu32};
use hux_vm::profile::{DATA_BASE, MAX_MEMORY};
use hux_vm::schedule::{CHUNK, chunks};
use hux_vm::{GasSchedule, Interpreter, Loaded, Outcome};

const V1: GasSchedule = GasSchedule::V1;
const INTERPRETER: Interpreter = Interpreter::new(V1);

/// The median of seven batches, each at least 50 ms, of `f`'s time per call, in ns.
fn ns_per_call(mut f: impl FnMut()) -> f64 {
    f(); // warm up: caches, allocator
    let mut samples: Vec<f64> = (0..7)
        .map(|_| {
            let start = Instant::now();
            let mut calls = 0u64;
            while start.elapsed().as_millis() < 50 {
                f();
                calls += 1;
            }
            start.elapsed().as_nanos() as f64 / calls as f64
        })
        .collect();
    samples.sort_by(f64::total_cmp);
    samples[3]
}

/// The time of one run of `loaded` on `view`, in ns.
fn ns_per_run(loaded: &Loaded, view: &TxView<'_>) -> f64 {
    ns_per_call(|| {
        black_box(loaded.run(view, u64::MAX));
    })
}

/// The time, per KiB, of the first write to every 4 KiB of a fresh 64 MiB zeroed allocation,
/// in ns: the page faults that memory taken straight from the OS costs. Since S10a no run pays
/// this: only creating a memory arena does, once per concurrent worker. Reported, not priced.
fn ns_per_cold_kib() -> f64 {
    const LEN: usize = 64 << 20;
    let mut samples: Vec<f64> = (0..5)
        .map(|_| {
            let mut memory = vec![0u8; LEN];
            let start = Instant::now();
            for at in (0..LEN).step_by(4096) {
                memory[at] = 1;
            }
            black_box(&memory);
            start.elapsed().as_nanos() as f64 / (LEN / 1024) as f64
        })
        .collect();
    samples.sort_by(f64::total_cmp);
    samples[2]
}

/// The CPU this runs on, as the OS names it, or `"unknown"`. Printed with the report, because a
/// CI architecture is not one machine: GitHub's `x86_64` runners mix CPU generations, and a price
/// can be set by one of them (ADR-0025, sixth amendment).
fn cpu_model() -> String {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").ok();
    // The value of the first `/proc/cpuinfo` line whose key is `key`.
    let field = |key: &str| {
        cpuinfo.as_deref()?.lines().find_map(|line| {
            let (k, v) = line.split_once(':')?;
            (k.trim() == key).then(|| v.trim().to_owned())
        })
    };
    // A command's trimmed standard output, if it ran and printed anything.
    let run = |program: &str, args: &[&str]| {
        let out = std::process::Command::new(program)
            .args(args)
            .output()
            .ok()?;
        Some(String::from_utf8_lossy(&out.stdout).trim().to_owned()).filter(|s| !s.is_empty())
    };
    // `x86_64` Linux names its CPU in `/proc/cpuinfo`; some `aarch64` kernels do too.
    let linux = || field("model name").or_else(|| field("Model"));
    // Other `aarch64` Linux kernels give only numeric ids there, and `lscpu` names the core.
    let lscpu = || {
        run("lscpu", &[])?.lines().find_map(|line| {
            let (k, v) = line.split_once(':')?;
            (k.trim() == "Model name").then(|| v.trim().to_owned())
        })
    };
    // Failing that, the ids themselves (implementer 0x41 is Arm Ltd; the part names the core).
    let arm_ids = || {
        let (implementer, part) = (field("CPU implementer")?, field("CPU part")?);
        Some(format!("Arm implementer {implementer}, part {part}"))
    };
    let macos = || run("sysctl", &["-n", "machdep.cpu.brand_string"]);
    linux()
        .or_else(lscpu)
        .or_else(arm_ids)
        .or_else(macos)
        .unwrap_or_else(|| "unknown".to_owned())
}

/// The gas `bytes` is charged on `view` under `schedule`, run to its exit.
fn gas(schedule: &GasSchedule, bytes: &[u8], view: &TxView<'_>) -> u64 {
    let loaded = Interpreter::new(*schedule).load(bytes).expect("valid");
    match loaded.run(view, u64::MAX).outcome {
        Outcome::Accepted { gas } | Outcome::Rejected { gas, .. } => gas,
        other => panic!("a calibration program must exit: {other:?}"),
    }
}

/// How a program lays out its memory.
#[derive(Clone, Copy)]
struct Layout {
    bss: u32,
    stack: u32,
}

/// The layout of loop programs: room for 512 KiB reads and hashes.
const LOOPS: Layout = Layout {
    bss: 600 * 1024,
    stack: 64 * 1024,
};

/// A program that runs `setup` once, then `body` `iterations` times (`s1` counts down), then
/// exits accepting.
fn looped(
    layout: Layout,
    iterations: i64,
    setup: &dyn Fn(&mut Asm),
    body: &dyn Fn(&mut Asm),
) -> Vec<u8> {
    let mut a = Asm::new();
    a.bss(layout.bss).stack(layout.stack);
    setup(&mut a);
    a.li(S1, iterations).label("loop");
    body(&mut a);
    a.addi(S1, S1, -1).bne(S1, ZERO, "loop");
    a.label("never").li(A0, 1).host(host::EXIT);
    a.build()
}

/// A measured workload: a unit of work, its time, and the programs whose gas difference is
/// that unit's gas.
struct Workload<'v> {
    name: String,
    view: &'v TxView<'v>,
    /// The baseline program, if the unit is a difference; `None` if the unit is `many`'s run.
    few: Option<Vec<u8>>,
    many: Vec<u8>,
    /// How many units `many` does beyond `few`.
    units: f64,
    /// The time of one unit, in ns.
    ns: f64,
}

impl<'v> Workload<'v> {
    /// Measures `body` looped on `view`: 2,000 iterations' difference.
    fn looped(
        name: impl Into<String>,
        view: &'v TxView<'v>,
        setup: &dyn Fn(&mut Asm),
        body: &dyn Fn(&mut Asm),
    ) -> Self {
        Self::pair(
            name,
            view,
            looped(LOOPS, 100, setup, body),
            looped(LOOPS, 2_100, setup, body),
            2_000.0,
        )
    }

    /// Measures `many` against `few` on `view`, `units` apart.
    fn pair(
        name: impl Into<String>,
        view: &'v TxView<'v>,
        few: Vec<u8>,
        many: Vec<u8>,
        units: f64,
    ) -> Self {
        let ns = (ns_per_run(&INTERPRETER.load(&many).expect("valid"), view)
            - ns_per_run(&INTERPRETER.load(&few).expect("valid"), view))
            / units;
        Workload {
            name: name.into(),
            view,
            few: Some(few),
            many,
            units,
            ns,
        }
    }

    /// Measures one run of `bytes` on `view`; with its load, if `with_load`.
    fn run(name: impl Into<String>, view: &'v TxView<'v>, bytes: Vec<u8>, with_load: bool) -> Self {
        let mut ns = ns_per_run(&INTERPRETER.load(&bytes).expect("valid"), view);
        if with_load {
            ns += ns_per_call(|| {
                black_box(INTERPRETER.load(&bytes).expect("valid"));
            });
        }
        Workload {
            name: name.into(),
            view,
            few: None,
            many: bytes,
            units: 1.0,
            ns,
        }
    }

    /// The gas of one unit under `schedule`.
    fn gas(&self, schedule: &GasSchedule) -> f64 {
        let few = self
            .few
            .as_ref()
            .map_or(0, |few| gas(schedule, few, self.view));
        (gas(schedule, &self.many, self.view) - few) as f64 / self.units
    }

    /// The time of the instructions in one unit besides `calls` host calls, at `anchor` ns
    /// per base unit: the unit's gas under a schedule that prices only instructions, at 1 each.
    fn instruction_ns(&self, anchor: f64) -> f64 {
        let flat = GasSchedule {
            base: 1,
            control: 1,
            memory: 1,
            multiply: 1,
            divide: 1,
            host_base: 0,
            copy_per_chunk: 0,
            hash_base: 0,
            hash_per_chunk: 0,
            verify_base: 0,
            verify_per_chunk: 0,
            instantiate_base: 0,
            instantiate_per_byte: 0,
            instantiate_per_kib: 0,
        };
        self.gas(&flat) * anchor
    }
}

/// A loop body of 64 instructions, the `k`th emitted by `emit(a, k)`.
fn sixty_four(emit: impl Fn(&mut Asm, usize)) -> impl Fn(&mut Asm) {
    move |a: &mut Asm| {
        for k in 0..64 {
            emit(a, k);
        }
    }
}

#[test]
#[ignore = "a measurement, not a check: run in release"]
fn calibrate() {
    let fixture = tx::view(0);
    // A transaction with 512 KiB of arguments: long reads, and a long body for verify.
    let key = tx::key(1);
    let big_args = vec![0x5Au8; 512 * 1024];
    let big_inputs = [tx::resource(1, vec![], 1)];
    let big_tx = tx::transaction(&big_inputs, &[&big_args], vec![], &[&key]);
    let big = TxView::new(&big_tx, &big_inputs, 0, tx::NETWORK).expect("a view");
    let big: &TxView<'_> = &big;
    let small_body = tx::fixture().tx.body.signing_bytes().len() as u64;
    let big_body = big_tx.body.signing_bytes().len() as u64;
    let none = |_: &mut Asm| {};
    let operands = |a: &mut Asm| {
        a.li(T1, 0x1234_5678_9ABC).li(T2, 7).li(T6, 1);
    };

    // ── instructions ──
    let base = Workload::looped(
        "base: add, xor, sll, sltu",
        fixture,
        &operands,
        &sixty_four(|a, k| {
            a.op([Alu::Add, Alu::Xor, Alu::Sll, Alu::Sltu][k % 4], T0, T0, T2);
        }),
    );
    // The anchor: ns per base instruction, the loop's own two included (V1 prices them 1).
    let anchor = base.ns / base.gas(&V1);
    let memory = Workload::looped(
        "memory: ld, sd, lw, sb",
        fixture,
        &operands,
        &sixty_four(|a, k| {
            let off = -8 * (k as i64 % 8 + 1);
            match k % 4 {
                0 => a.ld(T0, SP, off),
                1 => a.sd(T0, SP, off),
                2 => a.load(2, T0, SP, off),
                _ => a.store(0, T0, SP, off),
            };
        }),
    );
    let multiply = Workload::looped(
        "multiply: mul, mulh, mulhu, mulw",
        fixture,
        &operands,
        &sixty_four(|a, k| {
            match k % 4 {
                0 => a.op(Alu::Mul, T0, T0, T1),
                1 => a.op(Alu::Mulh, T0, T0, T1),
                2 => a.op(Alu::Mulhu, T0, T0, T1),
                _ => a.op32(Alu32::Mul, T0, T0, T1),
            };
        }),
    );
    let divide = Workload::looped(
        "divide: div, remu, divw, divu by 0",
        fixture,
        &operands,
        &sixty_four(|a, k| {
            match k % 4 {
                0 => a.op(Alu::Div, T0, T1, T2),
                1 => a.op(Alu::Remu, T0, T1, T2),
                2 => a.op32(Alu32::Div, T0, T1, T2),
                _ => a.op(Alu::Divu, T0, T1, ZERO),
            };
        }),
    );
    let not_taken = Workload::looped(
        "block ends: branch not taken",
        fixture,
        &operands,
        &sixty_four(|a, _| {
            a.beq(T6, ZERO, "never");
        }),
    );
    let taken = Workload::looped("block ends: jump taken", fixture, &none, &|a: &mut Asm| {
        for k in 0..64 {
            let next = format!("j{k}");
            a.j(&next).label(&next);
        }
    });
    // ns per instruction of a class: the iteration less the loop's two base instructions.
    let per_instruction = |w: &Workload<'_>| (w.ns - 2.0 * anchor) / 64.0;

    // ── host calls ──
    let call = |name: &str, view, setup: &dyn Fn(&mut Asm), id: u64, args: Vec<i64>| {
        let body = move |a: &mut Asm| {
            for (r, &v) in [A0, A1, A2, A3, A4, A5].iter().zip(&args) {
                a.li(*r, v);
            }
            a.host(id as i64);
        };
        Workload::looped(name, view, setup, &body)
    };
    let input_index = call(
        "input_index",
        fixture,
        &none,
        hux_vm::host::INPUT_INDEX,
        vec![],
    );
    let count = call(
        "count",
        fixture,
        &none,
        hux_vm::host::COUNT,
        vec![host::INPUTS],
    );
    let len = call(
        "len",
        fixture,
        &none,
        hux_vm::host::LEN,
        vec![host::INPUTS, 1, host::DATA],
    );
    let long = 512 * 1024;
    let read = |n: i64| {
        let args = vec![host::ARGS, 0, host::BYTES, 0, DATA_BASE as i64, n];
        call(&format!("read {n} B"), big, &none, hux_vm::host::READ, args)
    };
    let (read_0, read_long) = (read(0), read(long));
    let hash = |n: i64| {
        let args = vec![DATA_BASE as i64, n, DATA_BASE as i64];
        call(&format!("hash {n} B"), big, &none, hux_vm::host::HASH, args)
    };
    let (hash_0, hash_long) = (hash(0), hash(long));
    let encoded = tx::encoded_key(&key);
    let key_len = encoded.len() as i64;
    let with_key = |a: &mut Asm| {
        let at = a.data(&encoded);
        a.li(S0, at as i64);
    };
    let verify = |view, body_len: u64| {
        let body = |a: &mut Asm| {
            a.li(A0, 0).mv(A1, S0).li(A2, key_len);
            a.host(hux_vm::host::VERIFY_WITNESS as i64);
        };
        Workload::looped(
            format!("verify_witness, body {body_len} B"),
            view,
            &with_key,
            &body,
        )
    };
    let (verify_short, verify_long) = (verify(fixture, small_body), verify(big, big_body));
    // A call's time: the iteration's, less its other instructions'.
    let host_ns = |w: &Workload<'_>| w.ns - w.instruction_ns(anchor);

    // ── instantiation ──
    let exit_program = |code_words: usize, data: usize, layout: Layout| {
        let mut a = Asm::new();
        a.stack(layout.stack).bss(layout.bss);
        a.data(&vec![0x77; data]);
        for _ in 0..code_words {
            a.addi(T0, T0, 1);
        }
        a.li(A0, 1).host(host::EXIT);
        a.build_entered_at(code_words)
    };
    let tiny = Layout { bss: 0, stack: 16 };
    let full = Layout {
        bss: (MAX_MEMORY - 16) as u32,
        stack: 16,
    };
    let minimal = Workload::run(
        "instantiate: minimal, loaded",
        fixture,
        exit_program(0, 0, tiny),
        true,
    );
    let big_memory = Workload::run(
        "instantiate: 1 MiB memory",
        fixture,
        exit_program(0, 0, full),
        false,
    );
    let big_code = Workload::run(
        "instantiate: 64 KiB of code, loaded",
        fixture,
        exit_program(16_000, 0, tiny),
        true,
    );
    let big_data = Workload::run(
        "instantiate: 64 KiB of data, loaded",
        fixture,
        exit_program(0, 64_000, tiny),
        true,
    );
    // Touching every 4 KiB page of 1 MiB, against storing to one page as often.
    let touch = |stride: i64| {
        let setup = move |a: &mut Asm| {
            a.li(T0, DATA_BASE as i64).li(T1, stride);
        };
        let body = |a: &mut Asm| {
            a.store(0, ZERO, T0, 0).add(T0, T0, T1);
        };
        looped(full, 255, &setup, &body)
    };
    let touched = Workload::pair(
        "instantiate: 1 MiB, every page touched",
        fixture,
        touch(0),
        touch(4096),
        1.0,
    );

    // ── prices ──
    let up = |ns: f64| (ns / anchor).ceil().max(1.0) as u64;
    let near = |ns: f64| (ns / anchor).round().max(1.0) as u64;
    let host_base_ns = [&input_index, &count, &len, &read_0]
        .iter()
        .map(|w| host_ns(w))
        .fold(0.0, f64::max);
    let read_chunk_ns = (host_ns(&read_long) - host_ns(&read_0)) / chunks(long as u64) as f64;
    let hash_chunk_ns = (host_ns(&hash_long) - host_ns(&hash_0)) / chunks(long as u64) as f64;
    let hash_base_ns = host_ns(&hash_0) - host_base_ns;
    let verify_chunk_ns = (host_ns(&verify_long) - host_ns(&verify_short))
        / (chunks(big_body) - chunks(small_body)) as f64;
    let verify_base_ns =
        host_ns(&verify_short) - host_base_ns - verify_chunk_ns * chunks(small_body) as f64;
    let minimal_len = exit_program(0, 0, tiny).len() as f64;
    let instantiate_base_ns = minimal.ns - minimal.instruction_ns(anchor) - host_base_ns;
    let per_byte_ns = [&big_code, &big_data]
        .iter()
        .map(|w| (w.ns - minimal.ns) / (w.many.len() as f64 - minimal_len))
        .fold(0.0, f64::max);
    let zero_kib_ns = (big_memory.ns - minimal.ns) / 1024.0;
    // The pair runs the same instructions, so its difference is the first touches alone.
    let touch_kib_ns = touched.ns / 1024.0;
    let cold_kib_ns = ns_per_cold_kib();
    let derived = GasSchedule {
        base: 1,
        control: up(per_instruction(&not_taken).max(per_instruction(&taken))),
        memory: near(per_instruction(&memory)),
        multiply: near(per_instruction(&multiply)),
        divide: near(per_instruction(&divide)),
        host_base: up(host_base_ns),
        copy_per_chunk: up(read_chunk_ns),
        hash_base: up(hash_base_ns),
        hash_per_chunk: up(hash_chunk_ns),
        verify_base: up(verify_base_ns),
        verify_per_chunk: up(verify_chunk_ns),
        instantiate_base: up(instantiate_base_ns),
        instantiate_per_byte: up(per_byte_ns),
        // Zeroing, plus first touch, on a warm arena: what every run pays (S10a). Fresh pages
        // are an arena's creation cost, reported below and not priced.
        // A pair's difference can come out slightly negative on a warm arena, where first
        // touch costs nothing: noise, which must never lower the price.
        instantiate_per_kib: up(zero_kib_ns + touch_kib_ns.max(0.0)),
    };

    // ── report ──
    println!("\ncpu: {}", cpu_model());
    println!("anchor: {anchor:.3} ns per base instruction (straight-line)");
    println!("\nper operation, ns:");
    for (name, ns) in [
        ("memory instruction", per_instruction(&memory)),
        ("multiply instruction", per_instruction(&multiply)),
        ("divide instruction", per_instruction(&divide)),
        (
            "branch not taken (block of one)",
            per_instruction(&not_taken),
        ),
        ("jump taken (block of one)", per_instruction(&taken)),
        ("host call, fixed (max of four)", host_base_ns),
        ("read, per chunk", read_chunk_ns),
        ("hash, fixed beyond a host call", hash_base_ns),
        ("hash, per chunk", hash_chunk_ns),
        ("verify_witness, fixed (ML-DSA-44)", verify_base_ns),
        ("verify_witness, per body chunk", verify_chunk_ns),
        ("instantiation, fixed", instantiate_base_ns),
        ("instantiation, per deployed byte", per_byte_ns),
        ("instantiation, per KiB zeroed", zero_kib_ns),
        ("instantiation, per KiB first touched", touch_kib_ns),
        ("fresh pages, per KiB (not priced)", cold_kib_ns),
    ] {
        println!("  {name:<38} {ns:>12.3}");
    }
    println!("  (chunk = {CHUNK} bytes; short body {small_body} B, long {big_body} B)");
    // An arena is two buffers of MAX_MEMORY, every page faulted in once when it is created.
    let arena_kib = 2.0 * MAX_MEMORY as f64 / 1024.0;
    println!(
        "  creating one memory arena, once per concurrent worker (not priced): {:.3} ms",
        cold_kib_ns * arena_kib / 1e6
    );

    let workloads = [
        &base,
        &memory,
        &multiply,
        &divide,
        &not_taken,
        &taken,
        &input_index,
        &count,
        &len,
        &read_0,
        &read_long,
        &hash_0,
        &hash_long,
        &verify_short,
        &verify_long,
        &minimal,
        &big_memory,
        &big_code,
        &big_data,
    ];
    println!(
        "\n{:<40} {:>12} {:>11} {:>8} {:>11} {:>8}",
        "workload (per unit)", "ns", "gas V1", "ns/gas", "gas new", "ns/gas"
    );
    let mut ratios = Vec::new();
    for w in workloads {
        let (old, new) = (w.gas(&V1), w.gas(&derived));
        ratios.push((w.ns / new, w.name.clone()));
        println!(
            "{:<40} {:>12.1} {:>11.1} {:>8.3} {:>11.1} {:>8.3}",
            w.name,
            w.ns,
            old,
            w.ns / old,
            new,
            w.ns / new
        );
    }
    ratios.sort_by(|a, b| a.0.total_cmp(&b.0));
    let median = ratios[ratios.len() / 2].0;
    let (worst, worst_name) = ratios.last().cloned().expect("workloads");
    println!(
        "\nunder the derived prices: median {median:.3} ns/gas, worst {worst:.3} ({worst_name}), \
         worst/median {:.2}",
        worst / median
    );
    println!("\nderived: {derived:#?}");

    // ── against V1 (G4 · S10) ──
    // A price this machine implies above V1's means V1 charges less than the operation's time
    // in anchors here: a program could buy more time per gas than straight-line code costs.
    let prices = [
        ("control", derived.control, V1.control),
        ("memory", derived.memory, V1.memory),
        ("multiply", derived.multiply, V1.multiply),
        ("divide", derived.divide, V1.divide),
        ("host_base", derived.host_base, V1.host_base),
        ("copy_per_chunk", derived.copy_per_chunk, V1.copy_per_chunk),
        ("hash_base", derived.hash_base, V1.hash_base),
        ("hash_per_chunk", derived.hash_per_chunk, V1.hash_per_chunk),
        ("verify_base", derived.verify_base, V1.verify_base),
        (
            "verify_per_chunk",
            derived.verify_per_chunk,
            V1.verify_per_chunk,
        ),
        (
            "instantiate_base",
            derived.instantiate_base,
            V1.instantiate_base,
        ),
        (
            "instantiate_per_byte",
            derived.instantiate_per_byte,
            V1.instantiate_per_byte,
        ),
        (
            "instantiate_per_kib",
            derived.instantiate_per_kib,
            V1.instantiate_per_kib,
        ),
    ];
    println!(
        "\nagainst V1 on {}: {:<22} {:>9} {:>9}",
        std::env::consts::ARCH,
        "price",
        "here",
        "V1"
    );
    let mut over = Vec::new();
    for (name, here, v1) in prices {
        let verdict = if here > v1 {
            over.push(name);
            "OVER"
        } else {
            "ok"
        };
        println!("  {name:<22} {here:>9} {v1:>9}  {verdict}");
    }
    // Until V1 was frozen, the gate (scripts/g4-gate.sh) ran this strictly: no price could exceed
    // V1's on any architecture of the matrix, or V1 was raised before G4 closed. Since the freeze
    // (2026-12-18) it runs it unset and reads the OVER rows above as findings (ADR-0025, seventh
    // amendment).
    if std::env::var_os("HUX_CALIBRATION_STRICT").is_some() {
        assert!(
            over.is_empty(),
            "prices this machine implies above V1's: {over:?}"
        );
    }
}
