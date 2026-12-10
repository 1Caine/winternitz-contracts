#!/usr/bin/env python3
"""Prints the L2 gas of a withdrawal in v1 and in v2.

Runs `snforge test gas_` (tests/test_gas.cairo, on the mainnet fork with the
real STRK and xSTRK contracts) and subtracts each `*_base` twin from its
measured test. What is left is the execution of the `withdraw` call itself:
signature check, storage, events and the token calls. The fixed parts of a
transaction (account validation, calldata, state update) are not in it and
are the same for both versions.

Run from the `vault-v2` folder: `python3 scripts/gas_report.py`.
"""
import re
import subprocess
import sys

ROWS = [
    ("v1 withdraw, STRK", "gas_v1_withdraw_strk"),
    ("v2 withdraw, STRK, first fee of the token", "gas_v2_withdraw_strk"),
    ("v2 withdraw, STRK, fee ledger not empty", "gas_v2_withdraw_strk_warm"),
    ("v2 withdraw, STRK, tier 1 staker named", "gas_v2_withdraw_strk_discount"),
    ("v2 withdraw, xSTRK, no gain", "gas_v2_withdraw_xstrk"),
    ("v2 withdraw, xSTRK, yield fee charged", "gas_v2_withdraw_xstrk_gain"),
]


def main() -> int:
    run = subprocess.run(["snforge", "test", "gas_"], capture_output=True, text=True)
    out = run.stdout + run.stderr
    gas = {}
    for name, l2 in re.findall(r"\[PASS\] \S+::(gas_\w+) \(.*?l2_gas: ~(\d+)\)", out):
        gas[name] = int(l2)
    missing = [n for _, t in ROWS for n in (t, t + "_base") if n not in gas]
    if run.returncode != 0 or missing:
        print(out)
        print("FAILED: missing results for", missing)
        return 1
    base = gas[ROWS[0][1]] - gas[ROWS[0][1] + "_base"]
    print(f"{'operation':42} {'l2_gas':>12} {'vs v1':>8}")
    for label, test in ROWS:
        cost = gas[test] - gas[test + "_base"]
        print(f"{label:42} {cost:>12,} {cost / base:>7.3f}x")
    return 0


if __name__ == "__main__":
    sys.exit(main())
