#!/usr/bin/env python3
"""Checks what the compiled QuantumVaultV2 class can do at all.

Run from the `vault-v2` folder after `scarb build`:

    python3 scripts/check_surface.py

It reads the compiled class (Sierra and CASM) under target/dev and the vault
source, and fails with exit code 1 unless all of this holds:

1. The external entry points are exactly the expected list, and the ones that
   need the owner are exactly the expected ones. Every selector in the class
   is the selector of a function of that list, so there is no entry point
   outside the ABI. There is no L1 handler.
2. The Sierra program uses only these system calls: storage read, storage
   write, emit event, get execution info, call contract. In particular it
   does not contain replace_class, library_call, deploy, send_message_to_l1
   or meta_tx. Without replace_class the class of a deployed vault can never
   change, and without library_call it cannot run foreign code in its own
   storage.
3. The CASM bytecode does not contain the selectors of those system calls
   either.
4. In the source:
   - the owner is written in two places (constructor and `accept_ownership`);
   - what is fixed at construction is written there and nowhere else (the
     allowlist, the token kinds, the v1 vault address);
   - vault balances, key trees and stakes are written only by the functions
     that a user calls for them;
   - every call to another contract is one of a fixed list, per function;
   - `withdraw`, and every helper it uses, calls nothing but the ERC20
     interface of the token being withdrawn, and has no pause check. Neither
     have `rotate_root` and `unstake`;
   - the hard caps are the constants of the spec and `schedule_fees` checks
     them before it writes anything.

This is a check on names and on the compiled artifact. It complements the
tests in tests/test_owner.cairo and tests/test_liveness.cairo, it does not
replace reading the code.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SIERRA = ROOT / "target/dev/winternitz_vault_v2_QuantumVaultV2.contract_class.json"
CASM = ROOT / "target/dev/winternitz_vault_v2_QuantumVaultV2.compiled_contract_class.json"
SOURCE = ROOT / "src/vault.cairo"

# name -> (state mutability, needs the owner)
EXPECTED = {
    "open_vault": ("external", False),
    "deposit": ("external", False),
    "withdraw": ("external", False),
    "rotate_root": ("external", False),
    "stake": ("external", False),
    "unstake": ("external", False),
    "poke_rate": ("external", False),
    "sweep_fees": ("external", False),
    "sync_wots_supply": ("external", False),
    "pause": ("external", True),
    "unpause": ("external", True),
    "set_caps": ("external", True),
    "open_to_public": ("external", True),
    "schedule_fees": ("external", True),
    "set_fee_wallets": ("external", True),
    "set_buyback_bps": ("external", True),
    "set_wots_token": ("external", True),
    "propose_owner": ("external", True),
    "accept_ownership": ("external", False),
    "get_vault": ("view", False),
    "balance_of": ("view", False),
    "basis_of": ("view", False),
    "get_token_info": ("view", False),
    "get_tokens": ("view", False),
    "get_fees": ("view", False),
    "get_pending_fees": ("view", False),
    "get_fee_wallets": ("view", False),
    "get_wots": ("view", False),
    "get_stake": ("view", False),
    "quote_withdraw": ("view", False),
    "is_paused": ("view", False),
    "owner": ("view", False),
    "pending_owner": ("view", False),
    "is_low": ("view", False),
    "v1_vault": ("view", False),
    "compute_vault_id": ("view", False),
    "get_withdraw_hash": ("view", False),
    "get_rotate_hash": ("view", False),
}

# Every call to another contract in the source, by the function that makes it.
EXPECTED_CALLS = {
    "constructor": ["IV1VaultDispatcher", "IRateSourceDispatcher"],
    "open_vault": ["IV1VaultDispatcher"],
    "deposit": ["IRateSourceDispatcher", "IERC20Dispatcher"],
    "withdraw": ["IERC20Dispatcher"],
    "rotate_root": ["IV1VaultDispatcher"],
    "stake": ["IERC20Dispatcher"],
    "unstake": ["IERC20Dispatcher"],
    "poke_rate": ["IRateSourceDispatcher"],
    "sweep_fees": ["IERC20Dispatcher"],
    "sync_wots_supply": ["IERC20Dispatcher"],
    "set_wots_token": ["IERC20Dispatcher"],
}

# The functions that run inside `withdraw` besides its own body.
WITHDRAW_HELPERS = ["split", "discount_of", "fees_in_force", "checked_leaf", "ceil_div", "tier_amount", "pow2", "low"]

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
    "syscall",
    "upgrade",
    "proxy",
    "delegate",
    "transfer_ownership",
    "renounce",
    "set_owner",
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


def function_bodies(code: str) -> dict:
    """Every `fn` of the source with its text, up to the next `fn` or the end."""
    out = {}
    marks = [(m.start(), m.group(1)) for m in re.finditer(r"\n\s*fn (\w+)\(", code)]
    for i, (pos, name) in enumerate(marks):
        end = marks[i + 1][0] if i + 1 < len(marks) else len(code)
        out[name] = code[pos:end]
    return out


def writes(code: str, field: str) -> int:
    """How often `self.<field>` (plain or map entry) is written."""
    return len(re.findall(r"\b" + field + r"\s*(?:\.\s*entry\((?:[^()]|\([^()]*\))*\)\s*)?\.\s*write\(", code))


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
    check(
        interfaces == ["winternitz_vault_v2::interfaces::IQuantumVaultV2"], f"one interface in the ABI: {interfaces}"
    )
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
    fns = function_bodies(code)
    constructor = fns.get("constructor", "")
    accept = fns.get("accept_ownership", "")

    print("    ownership")
    check(writes(code, "owner") == 2, "the owner is written in two places")
    check("self.owner.write(owner)" in constructor, "one is the constructor")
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
    check(
        writes(code, "pending_owner") == 2
        and writes(fns.get("propose_owner", ""), "pending_owner") == 1
        and writes(accept, "pending_owner") == 1,
        "the pending owner is written in two places (`propose_owner` sets it, `accept_ownership` clears it)",
    )

    print("    fixed at construction")
    for field, what in (
        ("token_allowed", "the allowlist"),
        ("token_is_yield", "the kind of each token"),
        ("v1", "the v1 vault address"),
    ):
        check(
            writes(code, field) == 1 and writes(constructor, field) == 1,
            f"{what} is written in one place, the constructor",
        )
    check(len(re.findall(r"self\.tokens\.push\(", code)) == 1, "the token list grows in one place, the constructor")
    early = fns.get("open_to_public", "")
    check(
        writes(code, "token_early_only") == 2
        and writes(constructor, "token_early_only") == 1
        and "token_early_only.entry(token).write(false)" in early,
        "the early access flag is set in the constructor and only ever cleared after it",
    )
    check(
        writes(code, "wots_token") == 1
        and "assert(self.wots_token.read().is_zero(), Errors::WOTS_SET);" in fns.get("set_wots_token", ""),
        "the $WOTS token is written in one place, which requires it to be unset",
    )

    print("    what users own")

    def only_in(field: str, where: list, what: str):
        total = writes(code, field)
        inside = sum(writes(fns.get(name, ""), field) for name in where)
        check(
            total == inside and all(writes(fns.get(name, ""), field) >= 1 for name in where),
            f"{what} written only by {where} ({total} writes)",
        )

    only_in("balances", ["deposit", "withdraw"], "vault balances are")
    only_in("basis", ["deposit", "withdraw"], "the cost basis is")
    only_in("total_deposited", ["deposit", "withdraw"], "`total_deposited` is")
    only_in("vault_root", ["open_vault", "rotate_root"], "key tree roots are")
    only_in("vault_pub_seed", ["open_vault", "rotate_root"], "public seeds are")
    only_in("vault_meta", ["open_vault", "withdraw", "rotate_root"], "leaf counters and nonces are")
    only_in("stakes", ["stake", "unstake"], "stake positions are")
    only_in("total_staked", ["stake", "unstake"], "`total_staked` is")
    only_in("fees_accrued", ["withdraw", "sweep_fees"], "the fee ledger is")
    only_in("fees", ["constructor", "schedule_fees"], "the fee set is")
    only_in("pending_fees", ["schedule_fees"], "the waiting fee set is")
    only_in("pending_fees_at", ["schedule_fees"], "its time is")
    only_in("rates", ["constructor", "refresh_rate"], "the stored rate is")

    print("    calls to other contracts")
    found = {}
    for name, body in fns.items():
        used = re.findall(r"(\w+Dispatcher) \{", body)
        if used:
            found[name] = used
    check(found == EXPECTED_CALLS, f"dispatchers are built exactly where expected: {found}")
    check(len(re.findall(r"\.transfer_from\(", code)) == 2, "two `transfer_from` calls (deposit, stake)")
    check(
        len(re.findall(r"\.transfer_from\(", fns.get("deposit", "") + fns.get("stake", ""))) == 2,
        "they are in `deposit` and `stake`",
    )
    check(len(re.findall(r"\.transfer\(", code)) == 4, "four `transfer` calls (withdraw, unstake, two in sweep_fees)")
    check(
        [len(re.findall(r"\.transfer\(", fns.get(n, ""))) for n in ("withdraw", "unstake", "sweep_fees")] == [1, 1, 2],
        "they are in `withdraw`, `unstake` and `sweep_fees`",
    )
    check(len(re.findall(r"\.approve\(", code)) == 0, "the vault never approves anyone")
    guarded_fns = sorted(n for n, b in fns.items() if "reentrancy.start()" in b)
    check(
        guarded_fns == ["deposit", "poke_rate", "rotate_root", "stake", "sweep_fees", "unstake", "withdraw"],
        f"the reentrancy guard is taken by {guarded_fns}",
    )
    check(
        len(re.findall(r"reentrancy\.start\(\)", code)) == len(re.findall(r"reentrancy\.end\(\)", code)) == 7,
        "every guard that is taken is released",
    )

    print("    the withdraw path")
    withdraw = fns.get("withdraw", "")
    check(
        "IERC20Dispatcher { contract_address: token }" in withdraw,
        "`withdraw` builds one dispatcher: the ERC20 interface of the token being withdrawn",
    )
    erc20_calls = re.findall(r"erc20\.(\w+)\(", withdraw)
    check(
        sorted(erc20_calls) == ["balance_of", "balance_of", "transfer"],
        f"and calls only `balance_of`, `transfer`, `balance_of` on it: {erc20_calls}",
    )

    def calls(body: str) -> set:
        """Functions of this file that `body` calls: free functions and
        `self.` methods. A call on another value, such as
        `erc20.balance_of(`, is not one of them."""
        inner = body[body.index("{"):] if "{" in body else ""
        free = set(re.findall(r"(?<![\w.])(\w+)\(", inner))
        methods = set(re.findall(r"self\s*\.\s*(\w+)\(", inner))
        return (free | methods) & set(fns)

    # Everything that runs inside `withdraw`, followed through every helper.
    reached, todo = set(), sorted(calls(withdraw))
    while todo:
        name = todo.pop()
        if name not in reached:
            reached.add(name)
            todo += sorted(calls(fns[name]))
    check(
        reached == set(WITHDRAW_HELPERS),
        f"the functions that run inside `withdraw` are exactly {sorted(WITHDRAW_HELPERS)}: found {sorted(reached)}",
    )
    for name in sorted(reached):
        body = fns.get(name, "")
        check(
            bool(body) and "Dispatcher" not in body and "paused" not in body,
            f"its helper `{name}` calls no contract and reads no pause flag",
        )
    for word in ("wots_token", "buyback_wallet", "treasury_wallet", "self.v1", "IRateSource", "IV1Vault"):
        check(word not in withdraw, f"`withdraw` does not touch `{word}`")
    paused_readers = sorted(n for n, b in fns.items() if "paused.read()" in b)
    check(
        paused_readers == ["deposit", "is_paused", "open_vault", "pause", "stake", "unpause"],
        f"the pause flag is read only by {paused_readers}",
    )

    print("    fee limits")
    for pattern, what in (
        (r"pub const MAX_WITHDRAW_FEE_BPS: u16 = 50;", "withdrawal fee cap is 50 bps"),
        (r"pub const MAX_YIELD_FEE_BPS: u16 = 2_000;", "yield fee cap is 2,000 bps"),
        (r"pub const FEE_NOTICE: u64 = 7 \* DAY;", "fee notice is 7 days"),
        (r"const DAY: u64 = 86_400;", "a day is 86,400 seconds"),
        (r"pub const MIN_BUYBACK_BPS: u16 = 3_000;", "buybacks get at least 3,000 bps"),
        (r"pub const RATE_GROWTH_BPS_PER_DAY: u256 = 10;", "the stored rate rises at most 10 bps a day"),
    ):
        check(len(re.findall(pattern, code)) == 1, what)
    sched = fns.get("schedule_fees", "")
    cap = "withdraw_fee_bps <= MAX_WITHDRAW_FEE_BPS && yield_fee_bps <= MAX_YIELD_FEE_BPS"
    check(
        cap in sched and ".write(" in sched and sched.index(cap) < sched.index(".write("),
        "`schedule_fees` checks both caps before it writes anything",
    )
    check(
        "let effective_at = now + FEE_NOTICE;" in sched and "self.pending_fees_at.write(effective_at)" in sched,
        "a waiting set takes effect `FEE_NOTICE` after the call",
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
