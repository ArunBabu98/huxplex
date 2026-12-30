#!/usr/bin/env bash
# G7-T5 — zero agent-economy code on the consensus-critical path: a dependency audit, in CI.
#
#   docs/18-implementation-plan/09-g7-devnet.md, D13 and D25 (the owner's four decisions):
#   "every crate of our own on the critical path must be on a closed list … and any package,
#    ours or third-party, whose name holds identity, visa, agent, intent or connector fails,
#    unless it is a third-party package on a short exact-name allowlist, each with its reason."
#
# Usage (from anywhere; paths are relative to the repository root):
#
#   scripts/check-critical-path.sh              the self-test, then the audit of this workspace
#   scripts/check-critical-path.sh --self-test  the self-test only
#
# What it reads. `cargo metadata --all-features` for the whole dependency graph, every target
# included, with every feature on, so that no feature flag can hide a dependency. From each root
# (ROOTS) it follows normal and build dependencies, which are what ships in the binary; it does
# not follow dev-dependencies, which only tests use, and a test is not consensus code.
#
# What fails, for every package reachable from a root:
#
# 1. **A crate of our own that is not on the closed list** (OURS). "Our own" is any package with
#    no registry or git source: a workspace member or a path dependency. A new crate on the
#    consensus path, whatever its name, is a review point: it fails here until someone has
#    looked at it and listed it. This is what a name list alone cannot do: an economy crate
#    named `hux-merit` holds none of the words below.
# 2. **A package whose name holds one of the economy's words** (WORDS: the identity, visa, agent,
#    intent and connector layers of the agent economy), ours or third-party, unless it is a
#    third-party package named exactly on ALLOWED, with its reason. The allowance is for
#    third-party packages only: a local crate named as an allowed one still fails.
# 3. **A root that is missing.** A renamed root would otherwise empty the audit, and an empty
#    audit passes.
#
# The self-test. A check that has never failed proves nothing (the plan: "fails on a seeded
# violation"). So the self-test runs first, every time: it writes throwaway workspaces of empty
# crates into a temporary directory, runs the real `cargo metadata` on each, offline, and holds
# the audit to its verdict on each: every seeded violation refused by the rule that must refuse
# it, naming the package, and the clean workspaces passed. A third-party package is a local one
# whose `source` the self-test rewrites to the crates.io registry's, the one field that tells
# them apart: offline, there is no registry to fetch from. The repository is never touched.
#
# Needs cargo and python3.
set -euo pipefail

cd "$(dirname "$0")/.."

case "${1:-}" in
  "") mode=all ;;
  --self-test) mode=self-test ;;
  *) echo "usage: $0 [--self-test]"; exit 2 ;;
esac

exec python3 - "$mode" <<'PY'
import json
import os
import subprocess
import sys
import tempfile

# ── The policy ─────────────────────────────────────────────────────────────────────────────────
# The consensus-critical crates: what decides, executes, stores and runs the chain.
ROOTS = ["hux-consensus", "hux-state", "hux-vm", "hux-node"]

# Every crate of our own allowed on the critical path. Add one only after reviewing it: is it
# consensus code, and does it carry nothing of the agent economy?
OURS = [
    "hux-crypto",
    "hux-types",
    "hux-consensus",
    "hux-signer",
    "hux-vm",
    "hux-state",
    "hux-network",
    "hux-node",
]

# The agent economy's layers (docs/01-vision): a package named for one does not belong here.
WORDS = ["identity", "visa", "agent", "intent", "connector"]

# Third-party packages whose names hold a word above, allowed by exact name, each with its reason.
ALLOWED = {
    "libp2p-identity": "libp2p's transport peer keys: a PeerId from a public key, the network's "
    "own identity, not an agent's",
}


def audit(metadata):
    """The violations in `metadata` (cargo metadata's JSON), each a line naming the package and
    the path that reaches it; empty when the critical path is clean."""
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    members = {packages[i]["name"]: i for i in metadata["workspace_members"]}
    violations = []
    # Breadth first from every root, keeping the first path that reaches each package.
    via = {}
    queue = []
    for root in ROOTS:
        if root not in members:
            violations.append(f"the root {root} is not a workspace member: has it been renamed?")
            continue
        via.setdefault(members[root], [root])
        queue.append(members[root])
    while queue:
        at = queue.pop(0)
        for dep in nodes[at]["deps"]:
            # `kind` is null for a normal dependency, "build" or "dev" otherwise.
            if not any(k["kind"] in (None, "build") for k in dep["dep_kinds"]):
                continue
            if dep["pkg"] not in via:
                via[dep["pkg"]] = via[at] + [packages[dep["pkg"]]["name"]]
                queue.append(dep["pkg"])
    for pid, path in sorted(via.items(), key=lambda kv: kv[1]):
        package = packages[pid]
        name, ours = package["name"], package["source"] is None
        route = " -> ".join(path)
        if ours and name not in OURS:
            violations.append(
                f"{name} is a crate of our own on the critical path, not on the closed list "
                f"(OURS): review it and list it, or keep it off the path ({route})"
            )
        word = next((w for w in WORDS if w in name.lower()), None)
        if word and (ours or name not in ALLOWED):
            violations.append(
                f"{name} names the agent economy ('{word}') and is on the critical path ({route})"
            )
    return violations


def metadata_of(manifest, offline):
    """`cargo metadata` of the workspace at `manifest`, every feature on, as JSON."""
    command = ["cargo", "metadata", "--format-version", "1", "--all-features", "--manifest-path", manifest]
    command += ["--offline"] if offline else ["--locked"]
    out = subprocess.run(command, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"cargo metadata failed for {manifest}:\n{out.stderr}")
    return json.loads(out.stdout)


# ── The self-test ──────────────────────────────────────────────────────────────────────────────
def workspace(directory, crates):
    """Writes a workspace of empty library crates to `directory`. `crates` maps each crate's name
    to its dependency lines, verbatim TOML: `[dependencies]` and the like included."""
    names = sorted(crates)
    with open(os.path.join(directory, "Cargo.toml"), "w") as f:
        f.write("[workspace]\nresolver = \"2\"\nmembers = [%s]\n" % ", ".join(f'"{n}"' for n in names))
    for name, deps in crates.items():
        os.makedirs(os.path.join(directory, name, "src"))
        with open(os.path.join(directory, name, "Cargo.toml"), "w") as f:
            f.write(f'[package]\nname = "{name}"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n\n{deps}\n')
        with open(os.path.join(directory, name, "src", "lib.rs"), "w") as f:
            f.write("")
    return os.path.join(directory, "Cargo.toml")


def on(*names):
    """Dependency lines on sibling crates `names`, by path."""
    return "[dependencies]\n" + "".join(f'{n} = {{ path = "../{n}" }}\n' for n in names)


# What each rule says, as the self-test recognises it in a violation.
UNLISTED, NAMED, MISSING = "not on the closed list", "names the agent economy", "is not a workspace member"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def self_test():
    # A clean critical path: the four roots over the crates below them, as today.
    clean = {
        "hux-types": "",
        "hux-consensus": on("hux-types"),
        "hux-vm": on("hux-types"),
        "hux-state": on("hux-vm", "hux-types"),
        "hux-node": on("hux-consensus", "hux-state"),
    }

    def with_(changes):
        return {**clean, **changes}

    # (what is seeded, the workspace, the crates standing for third-party packages, and each
    # violation it must cause as (the package named, the rule): none for a pass)
    cases = [
        ("a clean critical path", clean, [], []),
        ("an economy crate of our own reached through hux-state",
         with_({"hux-agent": "", "hux-state": on("hux-vm", "hux-types", "hux-agent")}), [],
         [("hux-agent", UNLISTED), ("hux-agent", NAMED)]),
        ("an economy crate reached only through a feature",
         with_({"hux-intent": "",
                "hux-vm": '[dependencies]\nhux-types = { path = "../hux-types" }\n'
                          'hux-intent = { path = "../hux-intent", optional = true }\n'
                          '[features]\nintents = ["dep:hux-intent"]'}), [],
         [("hux-intent", UNLISTED), ("hux-intent", NAMED)]),
        ("an economy crate under a listed crate: hux-types reaching hux-visa",
         with_({"hux-visa": "", "hux-types": on("hux-visa")}), [],
         [("hux-visa", UNLISTED), ("hux-visa", NAMED)]),
        ("an economy crate reached only as a build-dependency",
         with_({"hux-agent": "",
                "hux-state": on("hux-vm", "hux-types")
                + '[build-dependencies]\nhux-agent = { path = "../hux-agent" }'}), [],
         [("hux-agent", UNLISTED), ("hux-agent", NAMED)]),
        ("a crate of our own that is not listed, whatever its name",
         with_({"hux-merit": "", "hux-consensus": on("hux-types", "hux-merit")}), [],
         [("hux-merit", UNLISTED)]),
        ("a third-party economy package (the names alone catch it)",
         with_({"agent-sdk": "", "hux-state": on("hux-vm", "hux-types", "agent-sdk")}), ["agent-sdk"],
         [("agent-sdk", NAMED)]),
        ("a third-party package on the allowlist", with_({"libp2p-identity": "",
         "hux-node": on("hux-consensus", "hux-state", "libp2p-identity")}), ["libp2p-identity"], []),
        ("a local crate posing as the allowed third-party one", with_({"libp2p-identity": "",
         "hux-node": on("hux-consensus", "hux-state", "libp2p-identity")}), [],
         [("libp2p-identity", UNLISTED), ("libp2p-identity", NAMED)]),
        ("a root missing (hux-vm renamed)",
         {k if k != "hux-vm" else "hux-execution": v.replace("hux-vm", "hux-execution")
          for k, v in clean.items()}, [], [("hux-vm", MISSING), ("hux-execution", UNLISTED)]),
        ("an economy crate reached only as a dev-dependency",
         with_({"hux-connector": "",
                "hux-node": on("hux-consensus", "hux-state")
                + '[dev-dependencies]\nhux-connector = { path = "../hux-connector" }'}), [], []),
    ]
    failed = False
    for what, crates, third_party, expected in cases:
        with tempfile.TemporaryDirectory(prefix="hux-critical-path-") as directory:
            metadata = metadata_of(workspace(directory, crates), offline=True)
        for package in metadata["packages"]:
            if package["name"] in third_party:
                package["source"] = REGISTRY
        violations = audit(metadata)
        # Each expected violation found, and nothing else: a rule that refuses too much is as
        # wrong as one that refuses too little.
        missing = [f"{name} ({rule})" for name, rule in expected
                   if not any(v.startswith(name + " ") or f"root {name} " in v for v in violations if rule in v)]
        extra = [v for v in violations
                 if not any((v.startswith(name + " ") or f"root {name} " in v) and rule in v
                            for name, rule in expected)]
        ok = not missing and not extra
        if ok:
            verdict = f"refused {len(violations)} way(s), as it must" if expected else "passes"
        else:
            verdict = "; ".join([f"not refused: {m}" for m in missing] + [f"refused, wrongly: {e}" for e in extra])
        print(f"{'ok  ' if ok else 'FAIL'}  self-test, {what}: {verdict}")
        for v in violations if ok else []:
            print(f"        {v}")
        failed |= not ok
    if failed:
        sys.exit("\nG7-T5 self-test FAILED: the audit does not decide as D25 says.")
    print("G7-T5 self-test OK: every seeded violation refused by its rule, naming the package; "
          "the clean workspaces passed.\n")


# ── The audit of this workspace ────────────────────────────────────────────────────────────────
mode = sys.argv[1]
self_test()
if mode == "self-test":
    sys.exit(0)
violations = audit(metadata_of("Cargo.toml", offline=False))
for line in violations:
    print(f"FAIL  {line}")
if violations:
    sys.exit("\nG7-T5 FAILED: agent-economy or unreviewed code on the consensus-critical path "
             "(docs/18-implementation-plan/09-g7-devnet.md, D25).")
for name, why in ALLOWED.items():
    print(f"ok    allowed by name: {name} ({why})")
print(f"G7-T5 OK: nothing of the agent economy, and no unlisted crate of our own, is reachable "
      f"from {', '.join(ROOTS)}.")
PY
