#!/usr/bin/env python3
"""Rebuild the contracts and check the class hashes against what is on chain.

    python3 scripts/class_hashes.py                 build, print, compare, ask mainnet and Sepolia
    python3 scripts/class_hashes.py --offline       build, print and compare only
    python3 scripts/class_hashes.py --fresh-cache   also download the dependencies again
    python3 scripts/class_hashes.py --rpc URL --sepolia-rpc URL

Needs scarb, sncast and python3 (standard library only). The versions are pinned
in `.tool-versions`. The build goes into a new temporary folder, so an existing
`target/` is neither used nor changed. Nothing is sent to any network: the
script only reads from the nodes.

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
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Each class hash covers the Sierra program, the entry points and the ABI of the contract.
# The compiled class hash covers the CASM that the sequencer runs.
EXPECTED = {
    "QuantumVault": {
        "class_hash": "0x044b90d90c4c38201355d07579de73879c59444ee4375f13c044c8959a60c7d7",
        "compiled_class_hash": "0x032c5a09ad8e7a5b932d7ba3d78fd20a65d4ecd4a2b57fc8c13803ee00cf91ea",
    },
    "WinternitzAccount": {
        "class_hash": "0x00f239c13c74fa0bd39591c0568447ea96bb9412345f5312aabdab4322626448",
        "compiled_class_hash": "0x008cb392b1e807d6b1a4e275cbfee46691e787219407cc91364577fe392054c5",
    },
}
MAINNET_RPC = "https://starknet-rpc.publicnode.com"
SEPOLIA_RPC = "https://starknet-sepolia-rpc.publicnode.com"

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
    with open(os.path.join(ROOT, ".tool-versions")) as f:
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


def rpc(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"content-type": "application/json", "user-agent": "class-hashes"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def declared(url, class_hash):
    r = rpc(url, "starknet_getClass", ["latest", class_hash])
    if "result" in r:
        return True
    if r.get("error", {}).get("code") == 28:
        return False
    sys.exit("error: the node answered " + json.dumps(r.get("error")))


def main():
    ap = argparse.ArgumentParser(description="Rebuild the contracts and check the class hashes.")
    ap.add_argument("--offline", action="store_true", help="do not ask any node")
    ap.add_argument("--fresh-cache", action="store_true", help="use an empty Scarb cache, so the dependencies are downloaded again")
    ap.add_argument("--any-version", action="store_true", help="do not stop when scarb or sncast differ from .tool-versions")
    ap.add_argument("--rpc", default=os.environ.get("MAINNET_RPC", MAINNET_RPC), help="Starknet mainnet RPC url")
    ap.add_argument("--sepolia-rpc", default=os.environ.get("SEPOLIA_RPC", SEPOLIA_RPC), help="Starknet Sepolia RPC url")
    args = ap.parse_args()

    print("Toolchain")
    want = pinned()
    scarb = run(["scarb", "--version"])
    sncast = run(["sncast", "--version"])
    have = {
        "scarb": re.search(r"scarb (\S+)", scarb).group(1),
        "cairo": re.search(r"cairo: (\S+)", scarb).group(1),
        "sierra": re.search(r"sierra: (\S+)", scarb).group(1),
        "starknet-foundry": re.search(r"sncast (\S+)", sncast).group(1),
    }
    print("  scarb %(scarb)s, cairo %(cairo)s, sierra %(sierra)s, sncast %(starknet-foundry)s" % have)
    for tool in ("scarb", "starknet-foundry"):
        ok = have[tool] == want.get(tool)
        if args.any_version and not ok:
            print("  note  %s is %s, .tool-versions pins %s" % (tool, have[tool], want.get(tool)))
        else:
            check(ok, "%s %s is the pinned version" % (tool, want.get(tool)))

    print("Build")
    lock = os.path.join(ROOT, "Scarb.lock")
    before = sha256(lock)
    with tempfile.TemporaryDirectory(prefix="winternitz-build-") as tmp:
        env = dict(os.environ, SCARB_TARGET_DIR=os.path.join(tmp, "target"))
        if args.fresh_cache:
            env["SCARB_CACHE"] = os.path.join(tmp, "cache")
        run(["scarb", "build"], env)
        check(sha256(lock) == before, "Scarb.lock was used as committed (sha256 %s)" % before[:16])
        built = {}
        for name in EXPECTED:
            base = os.path.join(tmp, "target", "dev", "winternitz_" + name)
            out = run(["sncast", "--json", "utils", "class-hash", "--sierra-file", base + ".contract_class.json"])
            class_hash = pad(re.search(r'"class_hash":\s*"(0x[0-9a-fA-F]+)"', out).group(1))
            with open(base + ".compiled_contract_class.json") as f:
                casm = json.load(f)
            built[name] = {"class_hash": class_hash, "compiled_class_hash": pad(hex(compiled_class_hash(casm))), "casm": casm}

    print("Class hashes from this build")
    for name, b in built.items():
        print("  %s" % name)
        print("    class hash           %s" % b["class_hash"])
        print("    compiled class hash  %s" % b["compiled_class_hash"])
    print("Compared with the expected values")
    for name, b in built.items():
        check(same(b["class_hash"], EXPECTED[name]["class_hash"]), "%s class hash" % name)
        check(same(b["compiled_class_hash"], EXPECTED[name]["compiled_class_hash"]), "%s compiled class hash" % name)

    if not args.offline:
        with open(os.path.join(ROOT, "deployments", "mainnet.json")) as f:
            mainnet = json.load(f)
        vault = mainnet["quantum_vault_address"]
        print("Starknet mainnet (%s)" % args.rpc)
        chain = rpc(args.rpc, "starknet_chainId", []).get("result", "")
        check(same(chain, mainnet["chain_id"]), "the node is on mainnet")
        at = rpc(args.rpc, "starknet_getClassHashAt", ["latest", vault]).get("result", "0x0")
        check(same(at, built["QuantumVault"]["class_hash"]), "the vault at %s runs class %s" % (vault, pad(at)))
        casm = rpc(args.rpc, "starknet_getCompiledCasm", [built["QuantumVault"]["class_hash"]]).get("result")
        if casm:
            local = built["QuantumVault"]["casm"]
            equal = [int(x, 16) for x in casm["bytecode"]] == [int(x, 16) for x in local["bytecode"]]
            check(equal, "the CASM the node holds for that class is the CASM of this build (%d felts)" % len(local["bytecode"]))
        else:
            print("  note  this node does not serve starknet_getCompiledCasm, the CASM was not compared")
        for name, b in built.items():
            print("  %s class is %s on mainnet" % (name, "declared" if declared(args.rpc, b["class_hash"]) else "not declared"))
        print("Starknet Sepolia (%s)" % args.sepolia_rpc)
        for name, b in built.items():
            print("  %s class is %s on Sepolia" % (name, "declared" if declared(args.sepolia_rpc, b["class_hash"]) else "not declared"))

    if failures:
        print("\n%d check(s) failed." % len(failures))
        sys.exit(1)
    print("\nAll checks passed.")


if __name__ == "__main__":
    main()
