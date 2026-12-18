//! The official RISC-V conformance tests, run on the reference interpreter (G4 plan D15,
//! ADR-0025 §2: "the suites run in G4 · S3, before anything depends on the semantics").
//!
//! From G4 · S4 they also run on the interpreter, which must pass them with exactly the
//! reference's gas.
//!
//! The vectors are riscv-tests' rv64ui and rv64um suites, every test but `fence` and `fence_i`
//! (whose instructions the profile refuses), built into HuxVM containers by
//! `tests/conformance/build.sh` and committed with their provenance
//! (`tests/conformance/vectors/PROVENANCE`). CI does not build them (D16).
//!
//! Each test checks itself, as riscv-tests are written to: every case computes a value and
//! compares it with the expected one, which the suite's authors wrote down; the first mismatch
//! exits with a code naming the case (`tests/conformance/env/riscv_test.h`). So a test passes
//! iff the program is **accepted**.
//!
//! riscv-arch-test is not used: its tests compare against signatures produced by running the
//! Sail reference model, which its repository does not hold, and its harness needs machine-mode
//! CSRs and trap handlers that HuxVM refuses. The README in `tests/conformance` records this.

mod common;

use std::path::{Path, PathBuf};

use hux_vm::{GasSchedule, Interpreter, Outcome, reference, validate_program};

/// Enough gas for the longest test several times over; the largest needs about 4,000.
const BUDGET: u64 = 1_000_000;

/// The suites, and how many tests each holds. Pinned, so a vector that goes missing fails here.
const SUITES: [(&str, usize); 2] = [("rv64ui", 53), ("rv64um", 13)];

/// The vectors of `suite`, sorted by name.
fn vectors(suite: &str) -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/conformance/vectors")
        .join(suite);
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.to_string_lossy().ends_with(".hxrv.hex"))
        .collect();
    paths.sort();
    paths
}

/// A vector's test name: `rv64ui/add`.
fn name(suite: &str, path: &Path) -> String {
    let file = path.file_name().expect("a file name").to_string_lossy();
    format!("{suite}/{}", file.trim_end_matches(".hxrv.hex"))
}

#[test]
fn every_vector_is_present() {
    for (suite, count) in SUITES {
        let names: Vec<String> = vectors(suite).iter().map(|p| name(suite, p)).collect();
        assert_eq!(names.len(), count, "{suite}: {names:?}");
    }
    let ui: Vec<String> = vectors("rv64ui")
        .iter()
        .map(|p| name("rv64ui", p))
        .collect();
    for excluded in ["rv64ui/fence", "rv64ui/fence_i"] {
        assert!(
            !ui.contains(&excluded.to_owned()),
            "{excluded} cannot be a HuxVM program"
        );
    }
}

#[test]
fn every_vector_is_a_valid_program() {
    for (suite, _) in SUITES {
        for path in vectors(suite) {
            let bytes = common::hex_file(&path.to_string_lossy());
            if let Err(refusal) = validate_program(&bytes) {
                panic!("{}: {refusal}", name(suite, &path));
            }
        }
    }
}

#[test]
fn riscv_tests_rv64ui_and_rv64um_pass_on_the_reference() {
    let mut failures = Vec::new();
    let mut passed = 0;
    for (suite, _) in SUITES {
        for path in vectors(suite) {
            let test = name(suite, &path);
            let bytes = common::hex_file(&path.to_string_lossy());
            match reference::run(&bytes, common::tx::view(0), BUDGET, &GasSchedule::V1).outcome {
                Outcome::Accepted { .. } => passed += 1,
                // The environment exits with 2 + 2 * TESTNUM when a case fails.
                Outcome::Rejected { code, .. } if code >= 2 && code % 2 == 0 => {
                    failures.push(format!("{test}: case {} failed", (code - 2) / 2));
                }
                other => failures.push(format!("{test}: {other:?}")),
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(passed, 66);
}

#[test]
fn riscv_tests_pass_on_the_interpreter_with_the_references_gas() {
    let interpreter = Interpreter::new(GasSchedule::V1);
    for (suite, _) in SUITES {
        for path in vectors(suite) {
            let test = name(suite, &path);
            let bytes = common::hex_file(&path.to_string_lossy());
            let fast = interpreter
                .load(&bytes)
                .expect("valid")
                .run(common::tx::view(0), BUDGET);
            assert!(
                matches!(fast.outcome, Outcome::Accepted { .. }),
                "{test}: {fast:?}"
            );
            assert_eq!(
                fast,
                reference::run(&bytes, common::tx::view(0), BUDGET, &GasSchedule::V1),
                "{test}"
            );
        }
    }
}

#[test]
fn every_vector_runs_the_same_twice() {
    for (suite, _) in SUITES {
        for path in vectors(suite) {
            let bytes = common::hex_file(&path.to_string_lossy());
            let first = reference::run(&bytes, common::tx::view(0), BUDGET, &GasSchedule::V1);
            let second = reference::run(&bytes, common::tx::view(0), BUDGET, &GasSchedule::V1);
            assert_eq!(first, second, "{}", name(suite, &path));
        }
    }
}
