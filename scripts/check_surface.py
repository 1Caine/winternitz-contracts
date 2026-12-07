#!/usr/bin/env python3
"""Checks what the compiled QuantumVault class can do at all.

Run from the contracts directory after `scarb build`:

    python3 scripts/check_surface.py

It reads the compiled class (Sierra and CASM) under target/dev and the vault
source, and fails with exit code 1 unless all of this holds:

1. The external entry points are exactly the expected list. The only ones
   that need the owner are pause, unpause, set_caps and propose_owner. Every
   selector in the class is the selector of a function of that list, so there
   is no entry point outside the ABI. There is no L1 handler.
2. The Sierra program uses only these system calls: storage read, storage
   write, emit event, get execution info, call contract. In particular it
   does not contain replace_class, library_call, deploy, send_message_to_l1
   or meta_tx. Without replace_class the class of a deployed vault can never
   change, and without library_call it cannot run foreign code in its own
   storage.
3. The CASM bytecode does not contain the selectors of those system calls
   either.
4. In the source, the owner is written in two places: the constructor, and
   `accept_ownership`, which writes the caller after checking that the caller
   is the pending owner. The pending owner is written by `propose_owner`
   (owner only) and cleared by `accept_ownership`. The allowlist is written
   once (constructor), and tokens are moved in exactly two places
   (`transfer_from` in deposit, `transfer` in withdraw).

This is a check on names and on the compiled artifact. It complements the
tests in tests/test_admin.cairo, it does not replace reading the code.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SIERRA = ROOT / "target/dev/winternitz_QuantumVault.contract_class.json"
CASM = ROOT / "target/dev/winternitz_QuantumVault.compiled_contract_class.json"
SOURCE = ROOT / "src/vault.cairo"

# name -> (state mutability, needs the owner)
EXPECTED = {
    "open_vault": ("external", False),
    "deposit": ("external", False),
    "withdraw": ("external", False),
    "rotate_root": ("external", False),
    "pause": ("external", True),
    "unpause": ("external", True),
    "set_caps": ("external", True),
    "propose_owner": ("external", True),
    "accept_ownership": ("external", False),
    "get_vault": ("view", False),
    "balance_of": ("view", False),
    "get_token_info": ("view", False),
    "get_tokens": ("view", False),
    "is_paused": ("view", False),
    "owner": ("view", False),
    "pending_owner": ("view", False),
    "is_low": ("view", False),
    "compute_vault_id": ("view", False),
    "get_withdraw_hash": ("view", False),
    "get_rotate_hash": ("view", False),
}

ALLOWED_SYSCALL_LIBFUNCS = {
    "storage_read_syscall",
    "storage_write_syscall",
    "emit_event_syscall",
    "call_contract_syscall",
    "get_execution_info_syscall",
    "get_execution_info_v2_syscall",
    "get_execution_info_v3_syscall",
}

FORBIDDEN_SYSCALL_LIBFUNCS = [
    "replace_class_syscall",
    "library_call_syscall",
    "deploy_syscall",
    "send_message_to_l1_syscall",
    "meta_tx_v0_syscall",
]

# Selectors the CASM passes to the system call handler.
FORBIDDEN_CASM_SELECTORS = ["ReplaceClass", "LibraryCall", "Deploy", "SendMessageToL1", "MetaTxV0"]
EXPECTED_CASM_SELECTORS = ["StorageRead", "StorageWrite", "EmitEvent", "CallContract", "GetExecutionInfo"]

FORBIDDEN_SOURCE_WORDS = [
    "replace_class",
    "library_call",
    "LibraryDispatcher",
    "deploy_syscall",
    "send_message_to_l1",
    "upgrade",
    "proxy",
    "delegate",
    "transfer_ownership",
    "renounce",
    "set_owner",
    "sweep",
    "rescue",
    "blacklist",
    "freeze",
]


# --- keccak-256 (the original Keccak padding, as used by Starknet selectors) ---

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
_MASK = (1 << 64) - 1


def _rol(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & _MASK if n else x


def _keccak_f(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate:
        padded.append(0x00)
    padded[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        a = _keccak_f(a)
    out = b""
    for i in range(4):
        out += a[i % 5][i // 5].to_bytes(8, "little")
    return out


def selector(name: str) -> int:
    """starknet_keccak: the low 250 bits of keccak256(name)."""
    return int.from_bytes(keccak256(name.encode()), "big") & ((1 << 250) - 1)


def short_string(text: str) -> int:
    return int.from_bytes(text.encode(), "big")


def as_text(value: int):
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    return text if text and all(32 < ord(ch) < 127 for ch in text) else None


def main() -> int:
    failures = []

    def check(ok: bool, text: str):
        print(("ok    " if ok else "FAIL  ") + text)
        if not ok:
            failures.append(text)

    # keccak self test against the well known selectors
    check(
        selector("transfer") == 0x83AFD3F4CAEDC6EEBF44246FE54E38C95E3179A5EC9EA81740ECA5B482D12E
        and selector("__execute__") == 0x15D40A3D6CA2AC30F4031E42BE28DA9B056FEF9BB7357AC5E85627EE876E5AD,
        "selector function reproduces the known selectors of `transfer` and `__execute__`",
    )

    for path in (SIERRA, CASM, SOURCE):
        if not path.exists():
            print(f"missing {path}. Run `scarb build` first.")
            return 1
    sierra = json.loads(SIERRA.read_text())
    casm = json.loads(CASM.read_text())
    source = SOURCE.read_text()

    # 1. entry points
    print("\n[1] entry points of the compiled class")
    functions = {}
    for item in sierra["abi"]:
        if item["type"] == "interface":
            for fn in item["items"]:
                functions[fn["name"]] = fn["state_mutability"]
        elif item["type"] == "function":
            functions[item["name"]] = item["state_mutability"]
    for name in sorted(functions):
        owner = " (owner only)" if EXPECTED.get(name, ("", False))[1] else ""
        print(f"      {functions[name]:8} {name}{owner}")
    check(set(functions) == set(EXPECTED), f"ABI functions are exactly the expected {len(EXPECTED)}")
    check(
        all(functions.get(n) == m for n, (m, _) in EXPECTED.items()),
        "each function has the expected state mutability (view or external)",
    )
    interfaces = [i["name"] for i in sierra["abi"] if i["type"] == "interface"]
    check(interfaces == ["winternitz::interfaces::IQuantumVault"], f"one interface in the ABI: {interfaces}")
    eps = sierra["entry_points_by_type"]
    external = {int(e["selector"], 16) for e in eps["EXTERNAL"]}
    check(external == {selector(n) for n in EXPECTED}, "every external selector in the class belongs to one of them")
    check(len(eps["L1_HANDLER"]) == 0, "no L1 handler")
    check(len(eps["CONSTRUCTOR"]) == 1, "one constructor")
    casm_eps = casm["entry_points_by_type"]
    check(
        {int(e["selector"], 16) for e in casm_eps["EXTERNAL"]} == external and len(casm_eps["L1_HANDLER"]) == 0,
        "the CASM has the same entry points",
    )
    owner_only = sorted(n for n, (_, o) in EXPECTED.items() if o)
    guarded = sorted(re.findall(r"fn (\w+)\([^)]*\)[^{]*\{\s*self\.assert_only_owner\(\);", source))
    check(guarded == owner_only, f"`assert_only_owner` guards exactly {owner_only}: found {guarded}")

    # 2. system calls in the Sierra program
    print("\n[2] system calls in the Sierra program")
    names = set()
    for felt in sierra["sierra_program"]:
        text = as_text(int(felt, 16))
        if text and text.endswith("_syscall"):
            names.add(text)
    for name in sorted(names):
        print(f"      {name}")
    check(len(names) >= 4, "system call names are readable in the Sierra program (control for this check)")
    check(names <= ALLOWED_SYSCALL_LIBFUNCS, "only storage, event, execution info and call_contract system calls")
    for name in FORBIDDEN_SYSCALL_LIBFUNCS:
        check(name not in names, f"no {name}")

    # 3. system call selectors in the CASM
    print("\n[3] system call selectors in the CASM bytecode")
    bytecode = {int(x, 16) for x in casm["bytecode"]}
    for name in EXPECTED_CASM_SELECTORS:
        check(short_string(name) in bytecode, f"{name} is present (control for this check)")
    for name in FORBIDDEN_CASM_SELECTORS:
        check(short_string(name) not in bytecode, f"no {name}")

    # 4. source
    print("\n[4] source, src/vault.cairo")
    code = "\n".join(line.split("//")[0] for line in source.splitlines())
    check(len(re.findall(r"self\s*\.\s*owner\s*\.\s*write\(", code)) == 2, "the owner is written in two places")
    constructor = code[code.index("fn constructor("):code.index("#[abi(embed_v0)]")]
    check("self.owner.write(owner)" in constructor, "one is the constructor")
    accept = re.search(r"fn accept_ownership\(ref self: ContractState\) \{(.*?)\n        \}", code, re.S)
    accept = accept.group(1) if accept else ""
    check("self.owner.write(caller)" in accept, "the other is `accept_ownership`, which writes the caller")
    check(
        accept.index("caller == self.pending_owner.read()") < accept.index("self.owner.write(caller)")
        if "caller == self.pending_owner.read()" in accept and "self.owner.write(caller)" in accept
        else False,
        "`accept_ownership` checks that the caller is the pending owner before it writes",
    )
    check(
        "caller.is_non_zero()" in accept and "let caller = get_caller_address();" in accept,
        "`accept_ownership` refuses the zero address",
    )
    pending_writes = re.findall(r"self\s*\.\s*pending_owner\s*\.\s*write\(([^)]*\)?)\)", code)
    check(
        len(pending_writes) == 2,
        "the pending owner is written in two places (`propose_owner` sets it, `accept_ownership` clears it)",
    )
    propose = re.search(r"fn propose_owner\(.*?\n        \}", code, re.S)
    propose = propose.group(0) if propose else ""
    check(
        "self.assert_only_owner();" in propose
        and "self.pending_owner.write(new_owner)" in propose
        and "self.owner.write" not in propose,
        "`propose_owner` is owner only and does not write the owner",
    )
    check(
        len(re.findall(r"token_allowed\s*\.\s*entry\([^)]*\)\s*\.\s*write\(", code)) == 1
        and "token_allowed.entry(config.token).write(true)" in constructor,
        "the allowlist is written in one place, the constructor",
    )
    check(len(re.findall(r"\.transfer_from\(", code)) == 1, "one `transfer_from` call (deposit)")
    check(len(re.findall(r"\.transfer\(", code)) == 1, "one `transfer` call (withdraw)")
    check(len(re.findall(r"\.approve\(", code)) == 0, "the vault never approves anyone")
    check(len(re.findall(r"reentrancy\.start\(\)", code)) == 3, "three guarded functions: deposit, withdraw, rotate_root")
    check(
        len(re.findall(r"reentrancy\.start\(\)", code)) == len(re.findall(r"reentrancy\.end\(\)", code)),
        "every guard that is taken is released",
    )
    for word in FORBIDDEN_SOURCE_WORDS:
        hits = [i + 1 for i, line in enumerate(code.splitlines()) if word.lower() in line.lower()]
        check(not hits, f"`{word}` does not occur in the code" + (f" (lines {hits})" if hits else ""))

    print()
    if failures:
        print(f"{len(failures)} check(s) FAILED")
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
