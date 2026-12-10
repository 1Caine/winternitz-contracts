# Quantum Vault v2

`QuantumVaultV2` is a second vault contract next to the first one. It holds STRK, ETH, USDC and
xSTRK behind the same hash-based one-time signatures, takes a capped fee on withdrawals and on
xSTRK yield, and lowers those fees for a vault that has $WOTS staked on it. Its full behaviour is
fixed in [`../docs/SPEC-V2.md`](../docs/SPEC-V2.md).

**Status: deployed on Starknet mainnet** at
`0x02b701cec782f06d56042582c48d3dcd95ff380f1bb2f2db26ca07099e17cb94`, with low deposit caps. It has
had no outside review yet, and the caps are raised only after one. The first vault stays deployed,
unchanged and free of fees, and nobody has to move.

## What stays the same

- No owner function can move, freeze or redirect a user's funds.
- Pause blocks new deposits and new stakes. Withdrawals, key rotations and unstaking always work.
- The contract cannot be upgraded. The compiled class has no `replace_class`, no `library_call` and
  no `deploy`, and `scripts/check_surface.py` fails the build if one appears.
- The signature scheme is not copied. v2 verifies with the source files of the first vault: `v1/src`
  is a link to `../src`, and `scripts/class_hashes.py` shows that those files still build the class
  that runs on mainnet.
- A withdrawal calls no contract other than the token being withdrawn. It reads no price and no
  rate, so nothing outside the token itself can stop it.

## What is new

| | start | fixed limit in the code |
|---|---|---|
| withdrawal fee | 0.25% | never above 0.5% |
| yield fee on xSTRK | 10% of the gain | never above 20% |
| half fees | 0.01% of the $WOTS supply staked on the vault | 0.001% to 0.1% |
| no fees | 0.1% of the $WOTS supply staked on the vault | 0.01% to 1% |
| minimum age of a stake | 7 days | 1 to 30 days |
| share of fees that buys back $WOTS | 30% | never below 30% |
| notice before a fee increase | 7 days | fixed |

- Deposits are free. A fee is taken only from a withdrawal as it is paid out, and it stays in a
  ledger inside the contract until anyone calls `sweep_fees`. A broken fee wallet can therefore not
  block a withdrawal.
- The yield fee is taken from what the xSTRK shares gained while they sat in the vault, never from
  what was deposited.
- A signed withdrawal states the least it must pay out (`min_received`). A fee change, a lost
  discount or a rate move between signing and sending can never take more than the signer agreed
  to.
- A change that costs users more (a higher fee, a longer stake age, a higher tier) takes effect
  7 days after it is announced on chain. A change in their favour applies at once.
- The $WOTS token address is set once after deployment and cannot be changed.
- A token can start for stakers only (`early_only`). The owner can open it to everyone and can
  never close it again.

## Keys: v1 and v2 never share a one-time key

A one-time key that signs two different messages is broken, and a v1 message always differs from a
v2 message. The same 24 words therefore give two separate families of key trees:

- trees of a v1 vault are derived with `account = 0`,
- trees of a v2 vault with `account = 0x80000002`, the constant `VAULT_V2_ACCOUNT` of the signer.

On top of the derivation path the two contracts sign different message tags
(`WOTS_VAULT_WITHDRAW_V2` and `WOTS_VAULT_WITHDRAW_V3`), and v2 asks v1 before it accepts a tree:
`open_vault` refuses a tree that opened a v1 vault, and `rotate_root` refuses one that v1 has taken
a signature from. Both revert with `'V1_TREE'`.

What that guard cannot see is written down in the specification (section 3) and tested in
`tests/test_keypath.cairo`: a tree that a v1 vault was rotated to has no id on chain, and v1, which
is deployed and cannot change, does not refuse v2 trees. A stranger can use either fact to open an
empty look-alike vault. A signature made for one contract is still refused by the other, so nothing
can be taken out of a real vault that way.

## Build and test

Needs the tool versions in `../.tool-versions` (Scarb 2.22.0, Starknet Foundry 0.65.0).

    cd vault-v2
    scarb build
    snforge test                       # unit, fuzz and key path tests
    snforge test test_fork_mainnet     # the same contract against the real tokens on a mainnet fork
    python3 scripts/check_surface.py   # what the compiled class can do at all
    python3 scripts/class_hashes.py    # rebuild in a clean folder and print the class hashes

The fork tests read Starknet mainnet through a public node and send nothing. They deposit and
withdraw real STRK, ETH, USDC and xSTRK code, including xSTRK minted through Endur's own contract.

The signer side of the key path is tested in `../signer/tests/keypath.rs`, and the v2 messages
against shared vectors in `../signer/tests/vectors_v3`, which `tests/test_vectors.cairo` reads as
well. The signer and the contract are therefore checked against the same data.

## Class hash

    python3 scripts/class_hashes.py

    QuantumVaultV2 class hash            0x024f74a20a7e90264402faf40d94716fa2205a7a5b87757598e5c677f461afc8

This is the class declared on mainnet and run by the Vault v2 contract at
`0x02b701cec782f06d56042582c48d3dcd95ff380f1bb2f2db26ca07099e17cb94`. The script compares the build
with it, and anyone can ask a node for the class at that address. The declare and deploy
transactions, the constructor values and the caps set at deployment are in
`../deployments/mainnet.json` under `quantum_vault_v2`.

## Files

| path | what it is |
|---|---|
| `src/vault.cairo` | the contract |
| `src/hashes.cairo` | the two v2 messages |
| `src/interfaces.cairo` | the interface, the token calls and the one question asked of v1 |
| `v1/` | a package that points at `../src`, the source of the deployed first vault |
| `tests/test_keypath.cairo` | v1 and v2 trees, signatures and the `V1_TREE` guard, against a real v1 vault |
| `tests/test_vault.cairo` | everything the first vault's tests cover for open, deposit, withdraw and rotate, run against v2 |
| `tests/test_fees.cairo`, `test_staking.cairo` | fees, the yield fee, the stored rate, the signed minimum, stakes, tiers and early access |
| `tests/test_tokens.cairo` | hostile tokens: ones that lie, take a fee, rebase or call back into the vault |
| `tests/test_owner.cairo`, `test_liveness.cairo` | what the owner can and cannot do, and that the way out always works |
| `tests/test_fuzz.cairo` | random sequences against the balance invariant |
| `tests/test_fork_mainnet.cairo`, `test_gas.cairo` | the real tokens on a mainnet fork, and the gas of a withdrawal next to v1 |
| `tests/test_vectors.cairo` | known answers for the two v2 messages, shared with the signer |
| `scripts/` | the class hash, the surface check and the gas report |

## Known limits

- No outside review yet. Caps stay low until there is one.
- xSTRK is issued by Endur and can be upgraded through Endur's timelock with 3 days of notice. The
  vault never calls xSTRK on the way out except to transfer it, and the site watches that timelock,
  but no vault can protect against the token itself.
- The stored xSTRK rate may rise by at most 0.1% per day counted from its last change. After a
  long quiet period the allowance has built up, so one call can lift it by more than a single
  day's worth, never above the live rate. A stored rate that lags is lower than the true one and
  only makes the yield fee smaller.
- The look-alike vaults described under Keys.

## License

MIT, see `../LICENSE`.
