#!/usr/bin/env python3
"""Rebuild Vault v2 and print its class hashes.

    python3 scripts/class_hashes.py                 build, print, compare
    python3 scripts/class_hashes.py --fresh-cache   also download the dependencies again
    python3 scripts/class_hashes.py --json          print the hashes as JSON only

Run it from anywhere: it works on the `vault-v2` folder it lives in. Needs
scarb, sncast and python3 (standard library only). The versions are pinned in
`.tool-versions` of the repository. The build goes into a new temporary
folder, so an existing `target/` is neither used nor changed. Nothing is sent
to any network and no node is asked.

Two things are checked:

1. The v1 vault class that this package builds for its tests comes out with
   the class hash of the v1 vault that runs on mainnet. v2 takes its
   signature verification from those same source files (`v1/src` is a link
   to the `src` folder of the repository), so this shows that the linked
   code is the deployed code.
2. `Scarb.lock` is used as committed.

The class hash and the compiled class hash of `QuantumVaultV2` are printed
and compared with `EXPECTED_V2`, the class declared on mainnet and run by the
Vault v2 contract there (see `deployments/mainnet.json`).

Exit code 0 means every check passed.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(ROOT)

# The class of the v1 vault on mainnet (see `scripts/class_hashes.py` of the
# repository, which also asks the node for it).
EXPECTED_V1 = {
    "class_hash": "0x044b90d90c4c38201355d07579de73879c59444ee4375f13c044c8959a60c7d7",
    "compiled_class_hash": "0x032c5a09ad8e7a5b932d7ba3d78fd20a65d4ecd4a2b57fc8c13803ee00cf91ea",
}
# The class of Vault v2 on mainnet, declared in transaction
# 0x04ed68ebf2db1248053c477bac8828dd8196e03f4bf61866d6a6ecc4dcac20e6.
EXPECTED_V2 = {
    "class_hash": "0x024f74a20a7e90264402faf40d94716fa2205a7a5b87757598e5c677f461afc8",
    "compiled_class_hash": "0x039a0c1a535bcad597ee544906c9fa6c3e6236cd7e18cd5593b0845c1fc4d164",
}

PRIME = 2**251 + 17 * 2**192 + 1
failures = []


def check(ok, text):
    print(("  ok    " if ok else "  FAIL  ") + text)
    if not ok:
        failures.append(text)


def same(a, b):
    return int(a, 16) == int(b, 16)


def pad(h):
    return "0x" + format(int(h, 16), "064x")


def run(cmd, env=None):
    r = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit("error: `" + " ".join(cmd) + "` failed\n" + r.stdout + r.stderr)
    return r.stdout + r.stderr


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def pinned():
    out = {}
    with open(os.path.join(REPO, ".tool-versions")) as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2:
                out[parts[0]] = parts[1]
    return out


# The compiled class hash, as Starknet computes it since version 0.14.1 (Blake2s over 32 bit words).
def blake(felts):
    words = []
    for x in felts:
        if x < 2**63:
            words += [x >> 32, x & 0xFFFFFFFF]
        else:
            big = [(x >> (32 * i)) & 0xFFFFFFFF for i in range(7, -1, -1)]
            big[0] |= 0x80000000
            words += big
    data = b"".join(w.to_bytes(4, "little") for w in words)
    return int.from_bytes(hashlib.blake2s(data, digest_size=32).digest(), "little") % PRIME


def short(text):
    return int.from_bytes(text.encode("ascii"), "big")


def entry_points_hash(points):
    flat = []
    for p in points:
        flat += [int(p["selector"], 16), int(p["offset"]), blake([short(b) for b in p["builtins"]])]
    return blake(flat)


def bytecode_node(it, node):
    if isinstance(node, int):
        return node, blake([next(it) for _ in range(node)])
    inner = [bytecode_node(it, child) for child in node]
    flat = []
    for length, h in inner:
        flat += [length, h]
    return sum(length for length, _ in inner), blake(flat) + 1


def compiled_class_hash(casm):
    code = [int(x, 16) for x in casm["bytecode"]]
    lengths = casm.get("bytecode_segment_lengths")
    if lengths is None:
        code_hash = blake(code)
    else:
        total, code_hash = bytecode_node(iter(code), lengths)
        if total != len(code):
            sys.exit("error: the bytecode segments do not cover the bytecode")
    points = casm["entry_points_by_type"]
    return blake(
        [
            short("COMPILED_CLASS_V1"),
            entry_points_hash(points["EXTERNAL"]),
            entry_points_hash(points["L1_HANDLER"]),
            entry_points_hash(points["CONSTRUCTOR"]),
            code_hash,
        ]
    )



def main():
    ap = argparse.ArgumentParser(description="Rebuild Vault v2 and print its class hashes.")
    ap.add_argument("--fresh-cache", action="store_true", help="use an empty Scarb cache, so the dependencies are downloaded again")
    ap.add_argument("--any-version", action="store_true", help="do not stop when scarb or sncast differ from .tool-versions")
    ap.add_argument("--json", action="store_true", help="print only the hashes, as JSON")
    args = ap.parse_args()
    out = sys.stderr if args.json else sys.stdout
    say = lambda text: print(text, file=out)

    def check_(ok, text):
        say(("  ok    " if ok else "  FAIL  ") + text)
        if not ok:
            failures.append(text)

    say("Toolchain")
    want = pinned()
    scarb = run(["scarb", "--version"])
    sncast = run(["sncast", "--version"])
    have = {
        "scarb": re.search(r"scarb (\S+)", scarb).group(1),
        "cairo": re.search(r"cairo: (\S+)", scarb).group(1),
        "sierra": re.search(r"sierra: (\S+)", scarb).group(1),
        "starknet-foundry": re.search(r"sncast (\S+)", sncast).group(1),
    }
    say("  scarb %(scarb)s, cairo %(cairo)s, sierra %(sierra)s, sncast %(starknet-foundry)s" % have)
    for tool in ("scarb", "starknet-foundry"):
        ok = have[tool] == want.get(tool)
        if args.any_version and not ok:
            say("  note  %s is %s, .tool-versions pins %s" % (tool, have[tool], want.get(tool)))
        else:
            check_(ok, "%s %s is the pinned version" % (tool, want.get(tool)))

    say("Sources")
    link = os.path.join(ROOT, "v1", "src")
    check_(
        os.path.realpath(link) == os.path.realpath(os.path.join(REPO, "src")),
        "v1/src is the `src` folder of the repository, not a copy",
    )

    say("Build")
    lock = os.path.join(ROOT, "Scarb.lock")
    before = sha256(lock)
    classes = {"QuantumVaultV2": EXPECTED_V2, "QuantumVault": EXPECTED_V1}
    with tempfile.TemporaryDirectory(prefix="winternitz-v2-build-") as tmp:
        env = dict(os.environ, SCARB_TARGET_DIR=os.path.join(tmp, "target"))
        if args.fresh_cache:
            env["SCARB_CACHE"] = os.path.join(tmp, "cache")
        run(["scarb", "build"], env)
        check_(sha256(lock) == before, "Scarb.lock was used as committed (sha256 %s)" % before[:16])
        built = {}
        for name in classes:
            base = os.path.join(tmp, "target", "dev", "winternitz_vault_v2_" + name)
            text = run(["sncast", "--json", "utils", "class-hash", "--sierra-file", base + ".contract_class.json"])
            class_hash = pad(re.search(r'"class_hash":\s*"(0x[0-9a-fA-F]+)"', text).group(1))
            with open(base + ".compiled_contract_class.json") as f:
                casm = json.load(f)
            built[name] = {"class_hash": class_hash, "compiled_class_hash": pad(hex(compiled_class_hash(casm)))}

    say("Class hashes from this build")
    for name, b in built.items():
        say("  %s" % name)
        say("    class hash           %s" % b["class_hash"])
        say("    compiled class hash  %s" % b["compiled_class_hash"])
    say("Compared with the expected values")
    for key in ("class_hash", "compiled_class_hash"):
        check_(
            same(built["QuantumVault"][key], EXPECTED_V1[key]),
            "the v1 vault built from the linked sources has the %s of the vault on mainnet" % key.replace("_", " "),
        )
    if EXPECTED_V2:
        for key in ("class_hash", "compiled_class_hash"):
            check_(
                same(built["QuantumVaultV2"][key], EXPECTED_V2[key]),
                "QuantumVaultV2 built here has the %s of Vault v2 on mainnet" % key.replace("_", " "),
            )

    if args.json:
        print(json.dumps(built, indent=2, sort_keys=True))
    if failures:
        say("\n%d check(s) failed." % len(failures))
        sys.exit(1)
    say("\nAll checks passed.")


if __name__ == "__main__":
    main()
