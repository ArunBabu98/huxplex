# ADR-0023: Move the toolchain to rustc 1.88 and the transport to libp2p 0.57

- Status: Accepted
- Date: 2026-12-15
- Deciders: Founding architect, build, networking

## Context

**Layer 0 closed in CI on 2026-10-08** (run 37746269760), with `cargo-deny` green. Since then, the
RustSec database has published fourteen advisories against nine crates in our lockfile, and one
release in it (`pin-project-lite` 0.2.17) was yanked. The weekly `Security` run on `master` has
failed every week since 2026-11-23, and PR #27 (G2b) inherited the failure. Most advisories need only a patch release. Two did not:

| Advisory | Crate | Why it could not be patched in place |
|---|---|---|
| **RUSTSEC-2026-0534** | `libp2p-gossipsub` 0.49.5 | **Remote memory exhaustion.** A peer's PRUNE messages make a node record a backoff for every topic they name, including topics it never joined, for up to an hour and past disconnection. Peer scoring does not penalise it. The fix exists only in 0.50.1, which only **libp2p 0.57** depends on, and 0.57 (through `libp2p-identity` 0.3) requires **rustc 1.88**. We pin **1.85.0** |
| RUSTSEC-2026-0387 | `crypto-bigint` 0.5.5 | Timing side-channels in arithmetic meant to be constant-time. Reached through `bip32` 0.5 → `k256` 0.13, and used on secrets: BIP32 derivation adds scalars mod *n* to private keys. Fixed in crypto-bigint 0.7, which only `bip32` 0.6 uses |

The 1.88 bump is not new. ADR-0012, ADR-0019 and ADR-0021 each anticipated it ("the current libp2p
stack requires rustc 1.88"), and G5 avoided it by building on libp2p 0.56. That was the right call
while 0.56 was sound. It no longer is: **0534 is a remotely triggerable DoS on the transport G5
exists to harden**, and ADR-0012's threat model puts resource exhaustion by peers in scope (G5-T3).

## Decision

1. **Pin rustc 1.88.0** (`rust-toolchain.toml`, workspace `rust-version`). Not the newest stable
   (1.98.1 at this date): the smallest move that admits the fix. That keeps the codegen change
   and new-lint surface minimal, and a later bump stays its own decision.
2. **Move to libp2p 0.57.1** (`libp2p-gossipsub` 0.50.1, `libp2p-identity` 0.3.1). Same features;
   no source change was needed in `hux-network`.
3. **Move `bip32` to 0.6.0**, with features `alloc` + `secp256k1`. This retires 0387 at the source
   instead of accepting it in `deny.toml`, on one condition: **every derived seed is
   byte-identical.** That is a hard gate, because a changed derivation would silently re-key every
   validator.
4. **Patch-update the rest**: rustls 0.23.49, rustls-webpki 0.103.17, ctutils 0.4.9, tokio
   1.54.2, url 2.5.9, serde_json 1.0.157, pin-project-lite 0.2.19 (0.2.17 was yanked).
   `curve25519-dalek` moves 4.1.3 → 5.1.0 with libp2p, which clears RUSTSEC-2026-0620.
5. **Lift the `multibase` hold** (outstanding-work open item 4). It was held at 0.9.2 only
   because `base45` 3.2 needs rustc 1.88.
6. **Move the reproducible-build container** to `rust:1.88.0-bookworm`, pinned by digest (G0-7),
   and re-verify G0-T2.

**No `deny.toml` ignore is added.** Every advisory is fixed, not accepted.

## Verification

Each condition below is checked, not assumed; results as measured on `aarch64-apple-darwin`.

| Condition | Evidence |
|---|---|
| **HD derivation unchanged by `bip32` 0.6** | `tests/hd_derivation.rs` (8 tests) passes; `kat_ml_dsa_ml_kem.rs` derives through `derive_mldsa_seed` from committed fixtures; both walkthroughs, which print every purpose seed and `PeerId`, are **byte-identical** to their output before the change |
| **ADR-0021's identity mechanism holds on `libp2p-identity` 0.3.1** | `tests/transport.rs`: I3 `i3_conversion_is_total_and_lossless_in_both_directions`, I1 `i1_a_foreign_libp2p_peer_id_is_refused`; I4 is the compile-time ≤ 42-byte assertion in `peer.rs`, which still compiles |
| Suite unchanged | **271 passed · 0 failed · 59 ignored** + 3 doctests, identical to the Layer-0 close |
| Supply chain | `cargo deny check advisories licenses bans sources`: **all four ok**, with no new ignore |
| Network tests are not newly racy | `network` (9 tests) and `transport` (18 tests), **15 runs each: 30 of 30 passed**. This is necessary, not sufficient: local runs have hidden CI-only races before (R10, R11), so the CI matrix remains the evidence |
| G5-T6 amplification margin after the rustls / quinn moves | measured on the wire, 15 runs: client flight **2,744 B** every run, margin **147–162 B**. Unchanged from the Layer-0 close (147–161 B) |
| G0-T2 on the new toolchain | `scripts/check-reproducible.sh`: two clean checkouts give **byte-identical** `libhux_crypto`, `libhux_types`, `libhux_network` and `libaws_lc_sys`. The CI job re-checks it in the new `rust:1.88.0-bookworm` container |

## Consequences

- ➕ The node is no longer exposed to the PRUNE-backoff DoS, and the timing-variable bignum
  arithmetic is gone from key derivation.
- ➕ The toolchain item ADR-0012, ADR-0019 and ADR-0021 deferred is closed, and so is the
  `multibase` hold.
- ➖ Clippy 1.88 makes `uninlined_format_args` a default style lint: 19 mechanical fixes
  (`format!("{}", x)` → `format!("{x}")`), in `slh_dsa.rs`, `zk_stark.rs` and four test files.
- ➖ Reproducible-build artifacts change, because codegen changed. Hashes from before this ADR are
  not comparable with hashes after it; G0-T2 compares two builds at one commit, so it is unaffected.
- ⚠️ **The `fuzz/` crate (G2b · E8) carries its own lockfile**, which `scripts/fuzz.sh check`
  requires to match this one. G2b must run `scripts/fuzz.sh sync-lock` when it is rebased onto
  this change.
- ⚠️ **Toolchain bumps stay deliberate.** Each moves codegen, the container digest and possibly
  the lint set. This ADR is the template: say why, take the smallest step, re-verify G0-T2.

## Links
- Closes the toolchain consequence of [ADR-0012](0012-network-transport.md),
  [ADR-0019](0019-transport-authentication.md) and [ADR-0021](0021-peer-identity-across-libp2p.md)
- [ADR-0014](0014-validator-key-management.md) — the HD derivation `bip32` implements
- G0-7 / G0-T2: [`01-g0-repository-health.md`](../18-implementation-plan/01-g0-repository-health.md)
- [`20-completion/01-outstanding-work.md`](../20-completion/01-outstanding-work.md#open-items), item 4
