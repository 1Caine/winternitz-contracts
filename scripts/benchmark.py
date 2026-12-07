#!/usr/bin/env python3
"""Gas benchmark for the Winternitz contracts.

Runs the `bench_*` snforge tests twice (once tracking sierra gas, once
tracking Cairo steps), subtracts each `*_base` twin from its measured test and
writes BENCHMARK.md and benchmark.json next to Scarb.toml.

Usage, from the contracts folder:

    python3 scripts/benchmark.py

Needs scarb and snforge on PATH. Uses only the Python standard library.
"""

import datetime
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEIGHTS = [4, 8, 12, 16]

# Starknet versioned constants (blockifier, Starknet 0.14.x).
GAS_PER_DATA_FELT = 5120  # L2 gas per calldata or signature felt
ALLOCATION_L2_GAS = 402_000  # L2 gas per newly allocated storage slot
VALIDATE_MAX_SIERRA_GAS = 100_000_000
VALIDATE_MAX_STEPS = 1_000_000
STEP_GAS = 100
BUILTIN_GAS = {"poseidon": 491, "range_check": 70, "pedersen": 4050, "ec_op": 4085}

# WOTS+ parameters.
SIG_HEADER = 66  # leaf index + 65 chain values
WORST_CHAIN_STEPS = 960  # all 62 message digits 0, checksum 930 = (3, 10, 2)

PASS = re.compile(
    r"\[PASS\] \S*::(bench_\w+) \(l1_gas: ~(\d+), l1_data_gas: ~(\d+), l2_gas: ~(\d+)\)"
)


def run(extra):
    cmd = ["snforge", "test", "bench_", "--detailed-resources"] + extra
    out = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    text = out.stdout + out.stderr
    if out.returncode != 0:
        sys.stderr.write(text)
        sys.exit("snforge failed")
    return text


def counts(text):
    """'(A: 1, Builtin(b): 2)' -> {'A': 1, 'b': 2}"""
    return {name: int(value) for name, value in re.findall(r"(\w+)\)?: (\d+)", text)}


def parse(text):
    tests = {}
    current = None
    for line in text.splitlines():
        match = PASS.search(line)
        if match:
            current = {
                "l1_gas": int(match.group(2)),
                "l1_data_gas": int(match.group(3)),
                "l2_gas": int(match.group(4)),
            }
            tests[match.group(1)] = current
            continue
        if current is None:
            continue
        line = line.strip()
        if line.startswith("sierra gas:"):
            current["sierra_gas"] = int(line.split(":")[1])
        elif line.startswith("steps:"):
            current["steps"] = int(line.split(":")[1])
        elif line.startswith("memory holes:"):
            current["memory_holes"] = int(line.split(":")[1])
        elif line.startswith("builtins:"):
            current["builtins"] = counts(line)
        elif line.startswith("syscalls:"):
            current["syscalls"] = counts(line)
        elif line.startswith("events:"):
            current["events"] = counts(line.replace("data size", "data_size"))
    return tests


def diff_counts(a, b):
    keys = sorted(set(a) | set(b))
    out = {k: a.get(k, 0) - b.get(k, 0) for k in keys}
    return {k: v for k, v in out.items() if v != 0}


def delta(gas, steps, name):
    """Measured test minus its `_base` twin."""
    g, gb = gas[name], gas[name + "_base"]
    s, sb = steps[name], steps[name + "_base"]
    builtins = diff_counts(s.get("builtins", {}), sb.get("builtins", {}))
    sierra = g["sierra_gas"] - gb["sierra_gas"]
    l2 = g["l2_gas"] - gb["l2_gas"]
    return {
        "sierra_gas": sierra,
        "l2_gas": l2,
        "l2_gas_events_and_allocations": l2 - sierra,
        "l1_data_gas": g["l1_data_gas"] - gb["l1_data_gas"],
        "steps": s["steps"] - sb["steps"],
        "memory_holes": s.get("memory_holes", 0) - sb.get("memory_holes", 0),
        "poseidon": builtins.get("poseidon", 0),
        "range_check": builtins.get("range_check", 0),
        "builtins": builtins,
        "syscalls": diff_counts(g.get("syscalls", {}), gb.get("syscalls", {})),
        "events": diff_counts(g.get("events", {}), gb.get("events", {})),
    }


def minus_call(row, call):
    """Removes the cost of the test's own call from an entry point measurement."""
    out = dict(row)
    for key in ("sierra_gas", "l2_gas", "steps", "range_check", "memory_holes"):
        out[key] = row[key] - call[key]
    out["builtins"] = diff_counts(row["builtins"], call["builtins"])
    out["syscalls"] = diff_counts(row["syscalls"], call["syscalls"])
    out["raw_sierra_gas"] = row["sierra_gas"]
    out["raw_steps"] = row["steps"]
    return out


def chain_steps():
    """Chain step counts of the benchmark signatures, from the vector file."""
    path = os.path.join(ROOT, "tests", "vectors", "bench.cairo")
    text = open(path).read()
    out = {}
    for h in HEIGHTS:
        start = text.index("pub fn bench_h%d()" % h)
        body = text[start:]
        out[h] = {
            key: int(re.search(key + r"_chain_steps: (\d+)", body).group(1))
            for key in ("sig", "withdraw", "account")
        }
    return out


def solve3(rows, ys):
    """Least squares fit y = a + b*x1 + c*x2 (normal equations, 3 unknowns)."""
    cols = [[1.0, float(x1), float(x2)] for x1, x2 in rows]
    ata = [[sum(r[i] * r[j] for r in cols) for j in range(3)] for i in range(3)]
    aty = [sum(r[i] * y for r, y in zip(cols, ys)) for i in range(3)]
    m = [ata[i] + [aty[i]] for i in range(3)]
    for i in range(3):
        pivot = max(range(i, 3), key=lambda r: abs(m[r][i]))
        m[i], m[pivot] = m[pivot], m[i]
        for r in range(3):
            if r != i:
                factor = m[r][i] / m[i][i]
                m[r] = [x - factor * y for x, y in zip(m[r], m[i])]
    return [m[i][3] / m[i][i] for i in range(3)]


def tool(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
        return out.splitlines()[0] if out else "unknown"
    except OSError:
        return "unknown"


def fmt(n):
    return "{:,}".format(int(round(n)))


def main():
    gas = parse(run([]))
    steps = parse(run(["--tracked-resource", "cairo-steps"]))
    cs = chain_steps()

    empty_call = delta(gas, steps, "bench_empty_call")
    ecdsa_validate = minus_call(delta(gas, steps, "bench_validate_ecdsa"), empty_call)
    ecdsa_bare = delta(gas, steps, "bench_ecdsa")

    heights = {}
    for h in HEIGHTS:
        verify = delta(gas, steps, "bench_verify_h%d" % h)
        withdraw = delta(gas, steps, "bench_withdraw_h%d" % h)
        validate = minus_call(delta(gas, steps, "bench_validate_dual_h%d" % h), empty_call)
        pq_felts = SIG_HEADER + h
        dual_felts = 2 + pq_felts
        verify["chain_steps"] = cs[h]["sig"]
        withdraw["chain_steps"] = cs[h]["withdraw"]
        validate["chain_steps"] = cs[h]["account"]
        withdraw["signature_felts"] = pq_felts
        withdraw["signature_payload_l2_gas"] = pq_felts * GAS_PER_DATA_FELT
        withdraw["l2_gas_with_signature_payload"] = (
            withdraw["l2_gas"] + pq_felts * GAS_PER_DATA_FELT
        )
        validate["signature_felts"] = dual_felts
        validate["signature_payload_l2_gas"] = dual_felts * GAS_PER_DATA_FELT
        validate["l2_gas_with_signature_payload"] = (
            validate["l2_gas"] + dual_felts * GAS_PER_DATA_FELT
        )
        validate["share_of_validate_gas_limit"] = validate["sierra_gas"] / VALIDATE_MAX_SIERRA_GAS
        validate["share_of_validate_step_limit"] = validate["steps"] / VALIDATE_MAX_STEPS
        heights[h] = {
            "h": h,
            "leaves": 2**h,
            "pq_signature_felts": pq_felts,
            "pq_signature_calldata_bytes": pq_felts * 32,
            "dual_signature_felts": dual_felts,
            "dual_signature_calldata_bytes": dual_felts * 32,
            "pq_only_signature_felts": pq_felts,
            "verify": verify,
            "vault_withdraw": withdraw,
            "account_validate_dual": validate,
        }

    # Cost model of the bare verifier, fitted to the four measured points.
    rows = [(h, heights[h]["verify"]["chain_steps"]) for h in HEIGHTS]
    fit_gas = solve3(rows, [heights[h]["verify"]["sierra_gas"] for h in HEIGHTS])
    fit_steps = solve3(rows, [heights[h]["verify"]["steps"] for h in HEIGHTS])
    for h in HEIGHTS:
        for key in ("verify", "vault_withdraw", "account_validate_dual"):
            row = heights[h][key]
            extra = WORST_CHAIN_STEPS - row["chain_steps"]
            row["worst_case_sierra_gas_estimate"] = int(round(row["sierra_gas"] + extra * fit_gas[2]))

    ecdsa_validate["signature_felts"] = 2
    ecdsa_validate["signature_payload_l2_gas"] = 2 * GAS_PER_DATA_FELT
    ecdsa_validate["l2_gas_with_signature_payload"] = (
        ecdsa_validate["l2_gas"] + 2 * GAS_PER_DATA_FELT
    )

    result = {
        "generated": datetime.date.today().isoformat(),
        "toolchain": {
            "scarb": tool(["scarb", "--version"]),
            "snforge": tool(["snforge", "--version"]),
        },
        "constants": {
            "gas_per_data_felt_l2": GAS_PER_DATA_FELT,
            "allocation_l2_gas_per_new_storage_slot": ALLOCATION_L2_GAS,
            "step_gas": STEP_GAS,
            "builtin_gas": BUILTIN_GAS,
            "validate_max_sierra_gas": VALIDATE_MAX_SIERRA_GAS,
            "validate_max_steps": VALIDATE_MAX_STEPS,
            "worst_case_chain_steps": WORST_CHAIN_STEPS,
        },
        "empty_call": empty_call,
        "ecdsa_baseline": {"account_validate_ec_only": ecdsa_validate, "bare_check": ecdsa_bare},
        "verify_cost_model": {
            "formula": "sierra_gas = base + per_tree_level * h + per_chain_step * chain_steps",
            "sierra_gas": {
                "base": round(fit_gas[0], 1),
                "per_tree_level": round(fit_gas[1], 1),
                "per_chain_step": round(fit_gas[2], 1),
            },
            "steps": {
                "base": round(fit_steps[0], 1),
                "per_tree_level": round(fit_steps[1], 1),
                "per_chain_step": round(fit_steps[2], 2),
            },
        },
        "heights": {str(h): heights[h] for h in HEIGHTS},
        "raw": {"sierra_gas_run": gas, "cairo_steps_run": steps},
    }
    with open(os.path.join(ROOT, "benchmark.json"), "w") as f:
        json.dump(result, f, indent=2)
        f.write("\n")

    md = []
    w = md.append
    w("# Winternitz gas benchmark")
    w("")
    w("Generated by `python3 scripts/benchmark.py` on %s with %s and %s." % (
        result["generated"], result["toolchain"]["scarb"], result["toolchain"]["snforge"]))
    w("The same numbers, plus the raw snforge output per test, are in `benchmark.json`.")
    w("")
    w("## Signature size")
    w("")
    w("A WOTS+ signature is `1 + 65 + h` felts: leaf index, 65 chain values, `h` path nodes.")
    w("One felt is 32 bytes of calldata. The protocol charges %s L2 gas per calldata or" % fmt(GAS_PER_DATA_FELT))
    w("signature felt, so the payload column is `felts * %s` (computed, not measured)." % fmt(GAS_PER_DATA_FELT))
    w("")
    w("| h | one-time keys | PQ signature felts | bytes | payload L2 gas | Dual signature felts | bytes | payload L2 gas |")
    w("|---|---|---|---|---|---|---|---|")
    for h in HEIGHTS:
        r = heights[h]
        w("| %d | %s | %d | %s | %s | %d | %s | %s |" % (
            h, fmt(r["leaves"]), r["pq_signature_felts"], fmt(r["pq_signature_calldata_bytes"]),
            fmt(r["pq_signature_felts"] * GAS_PER_DATA_FELT), r["dual_signature_felts"],
            fmt(r["dual_signature_calldata_bytes"]), fmt(r["dual_signature_felts"] * GAS_PER_DATA_FELT)))
    w("| ECDSA | | 2 | 64 | %s | | | |" % fmt(2 * GAS_PER_DATA_FELT))
    w("")

    def table(title, key, note):
        w("## " + title)
        w("")
        for line in note:
            w(line)
        w("")
        w("| h | chain steps | L2 gas | sierra gas | steps | poseidon | range_check | L2 gas incl. signature payload | worst case sierra gas (estimate) |")
        w("|---|---|---|---|---|---|---|---|---|")
        for h in HEIGHTS:
            r = heights[h][key]
            with_payload = r.get("l2_gas_with_signature_payload")
            w("| %d | %d | %s | %s | %s | %s | %s | %s | %s |" % (
                h, r["chain_steps"], fmt(r["l2_gas"]), fmt(r["sierra_gas"]), fmt(r["steps"]),
                fmt(r["poseidon"]), fmt(r["range_check"]),
                fmt(with_payload) if with_payload is not None else "n/a",
                fmt(r["worst_case_sierra_gas_estimate"])))
        w("")

    table("Bare `wots::verify`", "verify", [
        "The library function alone: a harness contract's `verify` entry point minus its",
        "`noop` entry point called with the same calldata. No storage, no events.",
    ])
    table("`QuantumVault.withdraw`", "vault_withdraw", [
        "One call to `withdraw` from another address, as an account's `__execute__` would",
        "make it: the `call_contract` syscall, the reentrancy guard, signature verification,",
        "storage updates, the `Withdrawn` event, the `transfer` call into the token and the",
        "two `balance_of` calls around it that check the amount that left (a standard ERC20",
        "mock here, a real token will differ a little). The recipient holds none of the",
        "token before, so L2 gas includes %s for its new balance slot. A recipient that" % fmt(ALLOCATION_L2_GAS),
        "already holds the token saves that amount.",
    ])
    table("`WinternitzAccount.__validate__`, Dual mode", "account_validate_dual", [
        "The whole entry point for a transaction with one call: one ECDSA check, one WOTS+",
        "verification, the leaf counter write and the `PqLeafUsed` event. The cost of the",
        "test's own call (see `empty call` below) is subtracted, because the protocol",
        "invokes `__validate__` directly.",
    ])

    w("## ECDSA baseline")
    w("")
    w("| what | L2 gas | sierra gas | steps | poseidon | range_check | ec_op | L2 gas incl. signature payload |")
    w("|---|---|---|---|---|---|---|---|")
    w("| `__validate__` of the same account class in EcOnly mode | %s | %s | %s | %s | %s | %s | %s |" % (
        fmt(ecdsa_validate["l2_gas"]), fmt(ecdsa_validate["sierra_gas"]), fmt(ecdsa_validate["steps"]),
        fmt(ecdsa_validate["poseidon"]), fmt(ecdsa_validate["range_check"]),
        fmt(ecdsa_validate["builtins"].get("ec_op", 0)), fmt(ecdsa_validate["l2_gas_with_signature_payload"])))
    w("| bare `check_ecdsa_signature` | %s | %s | %s | %s | %s | %s | n/a |" % (
        fmt(ecdsa_bare["l2_gas"]), fmt(ecdsa_bare["sierra_gas"]), fmt(ecdsa_bare["steps"]),
        fmt(ecdsa_bare["poseidon"]), fmt(ecdsa_bare["range_check"]),
        fmt(ecdsa_bare["builtins"].get("ec_op", 0))))
    w("| empty call (subtracted from the `__validate__` rows) | %s | %s | %s | %s | %s | 0 | n/a |" % (
        fmt(empty_call["l2_gas"]), fmt(empty_call["sierra_gas"]), fmt(empty_call["steps"]),
        fmt(empty_call["poseidon"]), fmt(empty_call["range_check"])))
    w("")
    w("Dual mode validation against the ECDSA only baseline, same account class:")
    w("")
    w("| h | sierra gas ratio | L2 gas incl. signature payload ratio | share of the validate gas limit | share of the validate step limit |")
    w("|---|---|---|---|---|")
    for h in HEIGHTS:
        r = heights[h]["account_validate_dual"]
        w("| %d | %.1fx | %.1fx | %.2f%% | %.2f%% |" % (
            h, r["sierra_gas"] / ecdsa_validate["sierra_gas"],
            r["l2_gas_with_signature_payload"] / ecdsa_validate["l2_gas_with_signature_payload"],
            100 * r["share_of_validate_gas_limit"], 100 * r["share_of_validate_step_limit"]))
    w("")
    w("Validate limits used: %s sierra gas and %s steps (Starknet versioned constants)." % (
        fmt(VALIDATE_MAX_SIERRA_GAS), fmt(VALIDATE_MAX_STEPS)))
    w("")
    w("## Cost model")
    w("")
    w("The cost of a verification depends on the message: digit `d` of the digest costs")
    w("`15 - d` chain steps. A typical signature needs about 495 chain steps, the worst")
    w("case is %d. A least squares fit over the four bare `verify` rows gives:" % WORST_CHAIN_STEPS)
    w("")
    w("    sierra gas = %s + %s * h + %s * chain_steps" % (
        fmt(fit_gas[0]), fmt(fit_gas[1]), fmt(fit_gas[2])))
    w("    steps      = %s + %s * h + %.2f * chain_steps" % (
        fmt(fit_steps[0]), fmt(fit_steps[1]), fit_steps[2]))
    w("")
    w("The `worst case` columns add `(%d - chain steps) * %s` to the measured sierra gas." % (
        WORST_CHAIN_STEPS, fmt(fit_gas[2])))
    w("They are estimates from this fit, not measurements. Fee estimates made with a")
    w("dummy signature should leave that much headroom.")
    w("")
    w("## How each number was measured")
    w("")
    w("- Tool: `snforge test bench_ --detailed-resources` for sierra gas, L2 gas, L1 data")
    w("  gas, syscalls and events, and the same command with `--tracked-resource")
    w("  cairo-steps` for steps and builtin counts. The tests are in")
    w("  `tests/test_bench.cairo`.")
    w("- Every measured test `bench_x` has a twin `bench_x_base` that does the same setup")
    w("  (declare, deploy, open vault, deposit, cheat codes, final check) without the")
    w("  measured call. Every number is `bench_x` minus `bench_x_base`. For the bare")
    w("  `verify` and bare ECDSA rows the twin calls a no-op entry point with the same")
    w("  calldata instead, so only the library function remains.")
    w("- `sierra gas` is the execution cost. `L2 gas` is the L2 gas snforge reports: the")
    w("  sierra gas, plus %s per felt of emitted events (keys count twice), plus %s per" % (
        fmt(GAS_PER_DATA_FELT), fmt(ALLOCATION_L2_GAS)))
    w("  storage slot that goes from zero to non-zero. `L2 gas incl. signature payload`")
    w("  adds `signature felts * %s`. It leaves out everything else a transaction pays" % fmt(GAS_PER_DATA_FELT))
    w("  for: the rest of the calldata, the account's `__execute__`, the fee transfer and")
    w("  state diffs (L1 data gas).")
    w("- `steps`, `poseidon` and `range_check` are Cairo VM resources of the same call,")
    w("  including the steps the OS charges for syscalls. One hades permutation is one")
    w("  poseidon builtin instance.")
    w("- `chain steps` is the number of chain hash steps the verifier runs for the")
    w("  benchmark signature. The signatures are fixed vectors from the Rust crate")
    w("  (`tests/vectors/bench.cairo`), made with the public test mnemonic.")
    w("- Signatures are pre-signed for fixed contract addresses, so the vault and the")
    w("  account are deployed at those addresses with `deploy_at`.")
    w("- Signature sizes are exact. Calldata bytes are `felts * 32`.")
    w("- Not measured here: declare and deploy costs, storage costs on L1, and anything")
    w("  on a live network. These are local snforge numbers.")
    w("")
    with open(os.path.join(ROOT, "BENCHMARK.md"), "w") as f:
        f.write("\n".join(md))
    print("wrote BENCHMARK.md and benchmark.json")


if __name__ == "__main__":
    main()
