# Audit scope

This document is for an external reviewer of the Winternitz contracts. It fixes the commit, the
files, the deployed code, the toolchain, how to build and test, the threat model we work from and
the limits we already know about.

Written on 10 December 2026. Nothing here has had a third party audit yet. `audit/REVIEW.md` is an
internal attacker review of the first vault only.

## 1. Commit

| | |
|---|---|
| repository | https://github.com/1Caine/winternitz-contracts |
| commit | `3dc6abee8553e407f1e7f9a72280143f757c406b` (branch `main`) |
| license | MIT |

The Cairo and Rust sources at this commit are identical to those at `0cb29c8`, the commit the
mainnet class of Vault v2 was built from. The commit in between only recorded the deployment. This
file was added after the commit above and changes no source file.

    git clone https://github.com/1Caine/winternitz-contracts
    cd winternitz-contracts
    git checkout 3dc6abee8553e407f1e7f9a72280143f757c406b

## 2. Files in scope

nSLOC is the number of lines that are neither blank nor a comment on their own:
`grep -vcE '^\s*(//.*)?$' <file>`. The blob id is what `git rev-parse 3dc6abe:<path>` prints.

### 2.1 Primary: Vault v2 and the signature verification

| file | lines | nSLOC | git blob | what it is |
|---|---|---|---|---|
| `vault-v2/src/vault.cairo` | 1525 | 1182 | `fc84e314de08887c453b919f29635f9c5ba35446` | `QuantumVaultV2`, the whole contract |
| `vault-v2/src/interfaces.cairo` | 220 | 163 | `610efa8628c41fc8550ed2272836bd71434ce67f` | the interface and structs, the token rate call, the one view asked of the first vault |
| `vault-v2/src/hashes.cairo` | 59 | 40 | `10cf52cf84e1d129e6c211b7e0d8bf098b7bf1cb` | the two signed messages of v2 |
| `vault-v2/src/lib.cairo` | 11 | 3 | `82b2fbd6f567a04eef096d1eeb4bc9cd322bc368` | module list |
| `src/wots.cairo` | 324 | 233 | `7b382adbb4acd51f8e6079bb899f346a6a300ef3` | WOTS+ and Merkle path verification (`verify`, `compute_root`, `key_id`, `message_digest`), pure, no storage |
| **total** | **2139** | **1621** | | |

`src/wots.cairo` is shared. Vault v2 does not copy it: `vault-v2/v1/src` is a link to `src`, so v2
verifies with the file the deployed first vault was built from. The specifications are
`docs/SPEC-V2.md` (Vault v2) and `docs/SPEC.md` (signature scheme, key trees, one-time rule, seed
derivation, v1 messages).

### 2.2 Optional: the first vault

Deployed on mainnet since before v2, not upgradeable, no fees. It had the internal review in
`audit/REVIEW.md`.

| file | lines | nSLOC | git blob | what it is |
|---|---|---|---|---|
| `src/vault.cairo` | 701 | 543 | `e0bffa5586939e8b44ff3f067249ec4ef295c5e6` | `QuantumVault` |
| `src/interfaces.cairo` | 249 | 143 | `a5bbe8c13fba33b0550374905856b2e3360f6c0e` | interfaces and structs of the vault and the account |
| `src/hashes.cairo` | 67 | 50 | `4f9a4c230e81202ffbc32a0c48d378942583f235` | the four v1 messages (two vault, two account) |
| `src/lib.cairo` | 13 | 5 | `2b376bcb31fa7b47528c7dd74a7d2e64931a81fd` | module list |
| **total** | **1030** | **741** | | |

### 2.3 Optional: the Winternitz Account

Not declared on mainnet. It will be declared when the Winternitz Account launches. Only its reuse
guard was looked at in the internal review.

| file | lines | nSLOC | git blob | what it is |
|---|---|---|---|---|
| `src/account.cairo` | 779 | 622 | `3adf507bf5cc6b1cf0279f06840c9836f713dbe5` | `WinternitzAccount`, a Starknet account with an EC key and a key tree |

It also uses the account parts of `src/interfaces.cairo` and `src/hashes.cairo` listed above.

### 2.4 Optional: the signer (Rust, off chain)

Several properties below cannot be enforced by a contract and rest on the signer: which key path a
tree comes from, and that a one-time key never signs two messages. The signer is not a contract,
so it is listed last and only if the review should cover those properties end to end.

| file | lines | nSLOC | what it is |
|---|---|---|---|
| `signer/src/seed.rs` | 125 | 76 | seed derivation and the key paths, `VAULT_V2_ACCOUNT` |
| `signer/src/tree.rs` | 223 | 170 | key tree and authentication paths |
| `signer/src/wots.rs` | 206 | 150 | one-time keys and signing |
| `signer/src/msg.rs` | 147 | 115 | the signed messages, v1 and v2 |
| `signer/src/wasm.rs` | 489 | 415 | the WebAssembly interface |
| `signer/src/hash.rs`, `params.rs`, `lib.rs` | 140 | 79 | hash wrapper, parameters, module list |
| **total** | **1330** | **1005** | |

### 2.5 Not in scope

- Tests (`tests/`, `vault-v2/tests/`), scripts, `app/`, `emergency-exit/` and the hosted site. The
  record of which one-time keys a browser has used lives in the site and in `app/`.
- Dependencies: `openzeppelin_security` 4.0.1 (`ReentrancyGuardComponent`),
  `openzeppelin_interfaces` 2.2.0 (the ERC-20 dispatcher) and the Cairo core library
  (`poseidon_hash_span`, `hades_permutation`).
- The token contracts (STRK, ETH, USDC, xSTRK), Endur, and Starknet itself.
- Cryptanalysis of Poseidon. The way the scheme uses it is in scope (section 6.2).

## 3. Deployed code

Starknet mainnet, chain id `0x534e5f4d41494e`. The full record is `deployments/mainnet.json`.

| | Vault v2 | first vault |
|---|---|---|
| contract | `QuantumVaultV2` | `QuantumVault` |
| address | `0x02b701cec782f06d56042582c48d3dcd95ff380f1bb2f2db26ca07099e17cb94` | `0x04c45b7f3e0fa499ef3441c98a6f285093676000c338356c11ba0ab039189666` |
| class hash | `0x024f74a20a7e90264402faf40d94716fa2205a7a5b87757598e5c677f461afc8` | `0x044b90d90c4c38201355d07579de73879c59444ee4375f13c044c8959a60c7d7` |
| compiled class hash | `0x039a0c1a535bcad597ee544906c9fa6c3e6236cd7e18cd5593b0845c1fc4d164` | `0x032c5a09ad8e7a5b932d7ba3d78fd20a65d4ecd4a2b57fc8c13803ee00cf91ea` |
| declare transaction | `0x04ed68ebf2db1248053c477bac8828dd8196e03f4bf61866d6a6ecc4dcac20e6` | |
| deploy transaction | `0x006d2f8c2c3c4ee79ca64cb6fd8bcb6de2fa5045a9a51a3a47dc32922ab6111d` (block 19267356) | `0x025d5e0b4de0bbc04358d746a2074f8e0edc24ffcccd3fc8bc54cc48a3db3631` |
| owner | `0x0539ab4635f19636ef43a86aa2464d6d9a59260b6610ba674e7296b414092835` | the same account |
| source verified on Voyager | yes | yes |

`WinternitzAccount`: class hash `0x00f239c13c74fa0bd39591c0568447ea96bb9412345f5312aabdab4322626448`,
compiled class hash `0x008cb392b1e807d6b1a4e275cbfee46691e787219407cc91364577fe392054c5`, declared on
Sepolia only.

Constructor values of Vault v2 (amounts in whole tokens):

| token | address | kind | cap per vault | cap in total | stakers first |
|---|---|---|---|---|---|
| STRK | `0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d` | plain | 500 | 25,000 | no |
| ETH | `0x049d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7` | plain | 0.1 | 5 | no |
| USDC | `0x033068f6539f8e6e6b131e6b2b814e6c34a5224bc66947c47dab9dfee93b35fb` | plain | 500 | 25,000 | no |
| xSTRK | `0x028d709c875c0ceac3dce7065bec5328186dc89fe254527084d1689910954b0a` | yield (ERC-4626 share) | 200 | 5,000 | yes |

State on 10 December 2026: not paused, fees at their start values (withdrawal 25 bps, yield
1,000 bps, stake age 7 days, tiers 100 and 1,000 ppm, buyback share 3,000 bps), no waiting fee
set, both fee wallets unset, the $WOTS token unset, one vault holding test funds below 1 STRK.

## 4. Toolchain

| | |
|---|---|
| Scarb | 2.22.0 (pinned in `.tool-versions`) |
| Cairo | 2.22.0 |
| Sierra | 1.10.0 |
| Starknet Foundry (`snforge`, `sncast`) | 0.65.0 (pinned in `.tool-versions`) |
| Cairo edition | `2024_07` |
| build profile of the deployed classes | `dev`, plain `scarb build` |
| dependencies | pinned with checksums in `Scarb.lock` and `vault-v2/Scarb.lock` |
| signer | Rust 1.100.1 (`signer/rust-toolchain.toml`), wasm-bindgen 0.2.130, binaryen 130 |

With `asdf` or `mise`, `asdf install` in the repository root installs the two pinned tools.

## 5. Build and test

Vault v2:

    cd vault-v2
    scarb build
    snforge test                       # 125 tests: unit, fuzz, key path, and 4 on a mainnet fork
    python3 scripts/check_surface.py   # entry points, system calls and outside calls of the compiled class
    python3 scripts/class_hashes.py    # clean rebuild, compares the class with the one on mainnet
    python3 scripts/gas_report.py      # gas of a v2 withdrawal next to v1

First vault and account, from the repository root:

    scarb build
    snforge test                       # 240 tests, the fork tests included
    python3 scripts/check_surface.py
    python3 scripts/class_hashes.py    # compares both classes, down to the CASM the node holds

Signer:

    cd signer
    cargo test --release --locked      # 62 tests, with tests/keypath.rs and the shared vectors
    ./build.sh --check                 # reproducible build, compares with the published hash

On 10 December 2026 both test suites, both surface checks and the signer tests were run for this
document at this commit and passed. The class hash comparison and the reproducible signer build
passed in `.github/workflows/verify.yml`, which runs these checks on a clean machine on every
change and once a day. The fork tests read Starknet mainnet and Sepolia through the public
endpoints named in the two `Scarb.toml` files and send nothing. Without network access, run one
group at a time and leave the fork groups out, for example `snforge test test_fees`.

Where the tests of Vault v2 are:

| file | tests | subject |
|---|---|---|
| `tests/test_vault.cairo` | 24 | open, deposit, withdraw, rotate |
| `tests/test_fees.cairo` | 24 | both fees, the stored rate, `min_received`, the fee notice, the ledger |
| `tests/test_staking.cairo` | 13 | stakes, tiers, maturity, early access |
| `tests/test_keypath.cairo` | 15 | v1 and v2 trees and the `V1_TREE` guard against a real v1 vault |
| `tests/test_owner.cairo`, `test_liveness.cairo` | 16 | owner powers and that the way out always works |
| `tests/test_tokens.cairo` | 8 | hostile tokens |
| `tests/test_fuzz.cairo` | 7 | random sequences against the balance invariant |
| `tests/test_fork_mainnet.cairo`, `test_gas.cairo`, `test_vectors.cairo` | 18 | real tokens on a fork, gas, vectors shared with the signer |

Caracal does not run on this compiler version, so no static analyser has been over the code.

## 6. Threat model

### 6.1 What is protected, and from whom

The asset is the token balance of each vault. The only authority over a vault is its key tree: a
withdrawal or a key rotation needs a valid one-time signature from the tree the vault currently
names. We assume an attacker who can

- call any function with any arguments, from any number of accounts and contracts,
- read every signature and every transaction before it lands, and resubmit or reorder them,
- control the owner account,
- control an account that relays a user's signed call,
- break elliptic curve signatures, which is the reason the vault exists. The accounts that send
  transactions, the owner account included, are ordinary Starknet accounts with EC keys.

We do not defend against a broken hash function, a hostile or broken token on the allowlist, a
compromised device or seed phrase, or a failure of Starknet itself.

The claims to test:

1. Nobody without a valid signature of the current tree can move, lock or redirect the balance of
   a vault. The owner cannot either.
2. A withdrawal always works: it has no pause check and depends on nothing but this contract's
   storage and the token's `balance_of` and `transfer`.
3. A withdrawal never pays the recipient less than the `min_received` in the signed message.
4. The fee on a withdrawal never exceeds the hard caps, and a change that costs users more never
   applies sooner than 7 days after the owner's call.
5. Per token, the contract holds at least the sum of all vault balances plus the fee ledger, plus
   all stakes for the $WOTS token.
6. The class cannot change: no `replace_class`, no `library_call`, no `deploy`.

### 6.2 The signature scheme

WOTS+ with `W = 16` and 65 chains per key, over the Starknet Poseidon permutation, under a Merkle
tree of height 2 to 20 (`docs/SPEC.md`, sections 1 to 6). Points a cryptographer may want to look
at, because they differ from XMSS as standardised:

- A chain step is `hades_permutation(x, pub_seed, adrs)` with only the first output kept. It is
  the permutation cut down to one element, not the sponge.
- Leaf compression and tree nodes are the Poseidon sponge with an address as the first element.
  `src/wots.cairo` unrolls the sponge by hand for gas, so its padding must match
  `poseidon_hash_span` exactly. Vectors from the Rust signer check this.
- The message digest is `Hn(adrs, pub_seed, root, m)` cut to 248 bits. There is no per-signature
  randomiser, so the scheme relies on the collision resistance of the hash for the messages a
  signer can be made to sign.
- Every hash call carries an address `(type, leaf, a, b)` and the public seed. The address layout
  and the checksum are in sections 3 and 5 of the specification.

The security level is the one Poseidon gives over a 251 bit field with one capacity element. We
assume it and have no proof for this instantiation.

### 6.3 One-time keys

- The contract accepts a signature only if `leaf >= next_leaf`, then sets `next_leaf = leaf + 1`.
  Skipping forward is allowed. The last leaf of a tree can only sign a rotation.
- A public seed is accepted once per vault (`used_seeds`), so a vault cannot rotate into its own
  tree, a part of it, or a taller tree over it. This was the one weakness the internal review
  found in v1, and v2 has the fix from the start.
- Every message binds the chain id, the contract address, the vault id, the vault nonce and an
  expiry. The nonce moves on every accepted withdrawal and rotation, so at most one message per
  nonce can land.
- What a contract cannot do is record a signature from a call that reverted or was never included.
  That leaf stays unused on chain. Keeping it from signing a second, different message is the
  signer's job (section 7, item 1).

### 6.4 Key separation between v1 and v2

A v1 message and a v2 message always differ, so a one-time key must never serve both contracts.
Three layers, in `docs/SPEC-V2.md` section 3:

- Derivation: v1 trees come from `account = 0`, v2 trees from `account = 0x80000002`
  (`VAULT_V2_ACCOUNT` in `signer/src/seed.rs`). This is the layer that carries the property, and
  it is off chain.
- Message tags: `WOTS_VAULT_WITHDRAW_V3` and `WOTS_VAULT_ROTATE_V3` in v2, `..._V2` in v1, and
  each message contains the address of its contract. A signature for one contract is never valid
  on the other.
- On chain guard: `open_vault` reverts with `'V1_TREE'` when the first vault has a vault under the
  tree's id, and `rotate_root` when the first vault has one under that id with a nonce above zero.

The guard is defence in depth and has known blind spots (section 7, item 4).

### 6.5 Owner powers

The owner is one account, the same for both vaults. Ownership moves in two steps
(`propose_owner`, `accept_ownership`). There is no one-step transfer and no renounce.

| call | effect | limit | notice |
|---|---|---|---|
| `pause`, `unpause` | blocks `open_vault`, `deposit` and `stake` | never read by `withdraw`, `rotate_root` or `unstake` | none |
| `set_caps` | per vault and total cap of a token | any value below 2^128, only read by `deposit` | none |
| `open_to_public` | ends the stakers first phase of a token | one way | none |
| `schedule_fees` | both fees, stake age, both tiers | withdrawal fee at most 50 bps, yield fee at most 2,000 bps, age 1 to 30 days, tiers 10 to 1,000 and 100 to 10,000 ppm | 7 days when any value is worse for users, none otherwise |
| `set_fee_wallets` | where `sweep_fees` sends the fee ledger | not zero, not the vault | none |
| `set_buyback_bps` | share of swept fees that goes to the buyback wallet | 3,000 to 10,000 bps | none |
| `set_wots_token` | names the stake token | once, not a vault token, supply above zero and below 2^128 | none |
| `propose_owner` | names a successor, who must accept | | none |

The worst a hostile owner can do, as we understand it: stop new deposits and stakes, raise the
fees to their caps after 7 days, take the fees that are in the ledger and all later ones, and, as
long as the $WOTS token is unset, name a token of its own and so decide who gets discounts and
early access. It cannot touch a vault balance, a key tree, a nonce or a stake.

### 6.6 Fees and caps

`docs/SPEC-V2.md` section 5. The points the review should try to break:

- The withdrawal fee is `amount * withdraw_fee_bps * (1 - discount)`, rounded down twice.
- The yield fee applies to yield tokens only and to the gain only: the value of the shares at the
  stored rate minus their cost basis, which is booked at deposit, rounded up, and leaves pro rata.
- The fee comes out of the amount being withdrawn and stays in `fees_accrued` inside the
  contract. `sweep_fees` is open to anyone and can move only that ledger.
- If a fee would overflow the ledger, the fee is waived and the withdrawal goes through.
- `min_received` is signed. `staker`, the address whose stake gives the discount, is not signed.
  A relayer that changes it can only make the fee higher, and then `min_received` rejects the call.
- The fee set in force is computed from the block timestamp (`fees_in_force`). A waiting set
  needs no call to take effect and cannot take effect early.
- A discount needs a stake on the same vault that is older than `min_stake_age`. Any `stake`
  restarts the age of the whole position.
- Deposit caps are compared before anything is added. All amounts are kept as `u128` and the
  interface refuses anything above.

### 6.7 The xSTRK rate

`docs/SPEC-V2.md` section 5.3. The contract keeps its own stored rate per yield token.

- `deposit` and `poke_rate` are the only functions that call `convert_to_assets` on the token.
  `withdraw` uses the stored rate and never the live one.
- A lower live rate is taken at once. A higher one is taken only up to 10 bps per day since the
  stored rate last changed. A reading of zero is refused.
- A stored rate that lags is below the true rate, which makes the gain and the yield fee smaller.
- The cost basis of a deposit is booked at the live rate, not the stored one.

What we want tested here: whether a rate that is pushed up for one block, for example by a
donation to the ERC-4626, can make the yield fee take part of what a user deposited, and how far.
Our own bound is the allowance that has built up since the last change times the yield fee, and
`min_received` still holds.

### 6.8 The Endur dependency

xSTRK is Endur's liquid staking share of STRK.

- xSTRK is upgradeable through Endur's timelock,
  `0x065261df7fe10ab989251b315aab95ccdba68fc503855bb557c555a723f828e2`, with a delay of 3 days at the
  time of writing. The class we read when we chose the design is
  `0x05f06dcb8ef65dd934ba261e6f5ddc03ad3707a028236289feef4ef451f01a52`.
- On the way out the vault only calls `balance_of` and `transfer` on xSTRK. If either is changed,
  paused or made to charge a fee, xSTRK withdrawals fail on the exact balance check and the shares
  stay in the contract. No vault design can protect against the token it holds.
- A broken `convert_to_assets` stops xSTRK deposits and `poke_rate`, not withdrawals.
- The hosted site watches the timelock and warns when an operation that touches xSTRK is
  scheduled. That watcher is off chain and out of scope.
- xSTRK starts with the lowest caps and for stakers only.

The same holds in weaker form for STRK, ETH and USDC: each can be changed by whoever governs it,
and the issuer of USDC can freeze an address.

## 7. Known issues and accepted limits

1. **One-time use depends on the signer.** A signature that is public but did not land leaves its
   leaf unused on chain, and the contract would accept another message from that leaf. Two
   signatures from one key make a forgery practical. The signer records each leaf before signing,
   a browser that did not create the current tree rotates before it withdraws, and rotations use
   an expiry on a fixed grid so two devices sign the same message. v2 adds one more way for a
   signed withdrawal to fail after signing (`'MIN_RECEIVED'` after a fee change or a lost
   discount). The answer is a new signature from the next leaf, never a second message from the
   same one. See `audit/REVIEW.md`, finding 2.
2. **The reserved last leaf can be stranded.** If every other leaf is used and the one rotation
   signed by the last leaf expires before it lands, the vault has no unused key left.
   `audit/REVIEW.md`, finding 3.
3. **Anyone can open a vault over public tree values.** It has another id and is empty, and the
   victim's signatures do not work on it. `audit/REVIEW.md`, finding 4.
4. **Blind spots of the `V1_TREE` guard.** A tree that a v1 vault was rotated to has no id in v1,
   so the guard does not see it. The first vault is deployed and cannot change, so it does not
   refuse v2 trees. Separation in those cases rests on the derivation path, the message tags and
   the signer's record of used keys.
5. **`rotate_root` asks the first vault a question.** It is a view on a contract that cannot be
   upgraded. `withdraw` does not depend on it.
6. **The owner is a single key account.** Its powers are those of section 6.5. A change of the
   fee wallets or of the buyback share has no notice.
7. **The $WOTS token is trusted for its own part.** It is called by `stake`, `unstake`,
   `set_wots_token` and `sync_wots_supply`, never by `withdraw`. A hostile stake token could hold
   stakes hostage and hand out discounts. It could not reach a vault balance.
8. **Tier amounts follow the smallest supply seen.** `sync_wots_supply` only takes a lower supply,
   so burns make the tiers cheaper and mints never make them dearer. A supply that drops for a
   moment lowers the tiers for good. Tier amounts round down, and for a supply so small that a
   tier rounds to zero, any mature stake above zero would get the full discount.
9. **The rate allowance builds up.** After a long quiet period one `poke_rate` or deposit can lift
   the stored rate by more than one day's worth, never above the live rate.
10. **Caps can be filled.** Deposits are open to anyone and into any vault. Filling the total cap
    blocks other deposits until the owner raises it, at the cost of the withdrawal fee to the one
    who does it.
11. **Exact balance checks.** A token that takes a fee on transfer or rebases would fail deposits
    and withdrawals. None of the four tokens does today.
12. **Block timestamps.** Expiry, fee notice, stake age and the rate allowance read the block
    timestamp, which the sequencer sets.
13. **No outside review and no static analysis yet.** Vault v2 has only our own tests. The caps
    stay at the values of section 3 until a review is done.

## 8. Reporting

Private reports go through GitHub: the Security tab of the repository, "Report a vulnerability".
Questions about scope can be opened as issues.
