# Quantum Vault v2: specification

This document fixes the behaviour of `QuantumVaultV2`. The signature scheme, key trees and
the one-time key rules are those of `docs/SPEC.md` and are not repeated here. v1 stays
deployed, unchanged and free of fees.

## 1. What v2 adds

- xSTRK (Endur) on the allowlist, next to STRK, ETH and USDC.
- A withdrawal fee and, on xSTRK only, a fee on yield. Both have hard caps in the code.
- Lower or no fees for a vault that has $WOTS staked to it for a minimum time.
- Early access to chosen tokens (xSTRK first) for vaults with such a stake.

## 2. Rules that do not change

- No owner function can move, freeze or redirect a user's funds. The owner can take at most
  the capped fees defined here, and only at the moment a user withdraws.
- Pause blocks new deposits and new stakes. Withdrawals, rotations and unstaking always work.
- The contract is not upgradeable. There is no `replace_class`, no proxy and no delegate call.
- The withdraw path calls no contract other than the token being withdrawn (`balance_of`,
  `transfer`). It reads no price, no rate and no other contract, so nothing outside the token
  itself can stop a withdrawal.
- Fees are never pushed to anyone during a withdrawal. They stay in a ledger inside the
  contract and are paid out by a separate call, so a broken fee wallet cannot block a user.

## 3. Key path: v1 and v2 never share a one-time key

A one-time key that signs two different messages is broken. A v1 message and a v2 message
are always different (section 8), so a key tree used with v1 must never be used with v2.

- v1 vault trees are derived with `account = 0`.
- v2 vault trees are derived with `account = 0x80000002` (2147483650), the constant
  `VAULT_V2_ACCOUNT`. Tree `i` of a v2 vault is `derive_keys(phrase, VAULT_V2_ACCOUNT, i)`.
- The same 24 words therefore give two disjoint families of trees.

Defence in depth, on chain: the v2 constructor takes the address of the v1 vault.
`open_vault` and `rotate_root` compute the id the given tree would have
(`key_id(pub_seed, root, h)`, the same function as v1) and ask v1 about it.

- `open_vault` reverts with `'V1_TREE'` when v1 has a vault under that id. A first tree of a
  v1 vault can therefore not be registered in v2 even by a broken client.
- `rotate_root` reverts with `'V1_TREE'` when v1 has a vault under that id whose nonce is
  above zero, that is, a tree v1 has taken a signature from. A v1 vault that was only opened
  does not stop a rotation: anyone can open any tree in v1 from its public values, and if
  that alone blocked a rotation, a stranger who saw one coming could block it after its
  one-time key was spent.

What the guard cannot see: trees a v1 vault was rotated to have no id on chain, and v1 does
not refuse v2 trees. For those the separation rests on the derivation path, on the different
message tags, and on the signer's record of used keys, which is kept per tree and not per
contract. The first mainnet vault is such a case: it is on its second tree, which v1 does not
list under an id.

## 4. Tokens

The allowlist is fixed at construction. Each token has a kind, a per-vault cap, a global cap
and an `early_only` flag.

```
enum TokenKind { Plain, Yield4626 }
struct TokenConfig { token, kind, vault_cap: u256, global_cap: u256, early_only: bool }
```

- `Plain`: STRK, ETH, USDC.
- `Yield4626`: xSTRK. The token is an ERC-4626 share whose value in its asset is read with
  `convert_to_assets(shares: u256) -> u256` on the token itself.
- Every deposit and withdrawal requires the token to report success and the contract's own
  balance of the token to change by exactly the amount moved, as in v1.
- `early_only`: while set, `deposit` of that token requires the caller to hold a mature
  stake position on the vault (section 7) that reaches tier 1. The owner can clear the flag
  with `open_to_public(token)`. It can never be set again.

## 5. Fees

All rates are in basis points of 10,000.

| parameter | start | hard cap |
|---|---|---|
| `withdraw_fee_bps` | 25 (0.25%) | 50 (0.5%) |
| `yield_fee_bps` | 1,000 (10%) | 2,000 (20%) |

### 5.1 Withdrawal of a plain token

```
discount = discount_bps(vault_id, staker)          // 0, 5,000 or 10,000, section 7
w_bps    = withdraw_fee_bps * (10,000 - discount) / 10,000
fee      = amount * w_bps / 10,000                 // rounded down
received = amount - fee
```

### 5.2 Withdrawal of a yield token

Each vault keeps, per yield token, its share balance `B` and a cost basis `C`: the value of
those shares in the asset at the time they were deposited.

- On deposit of `s` shares: `live = token.convert_to_assets(1e18)`, the stored rate is
  refreshed (5.3), and `C += s * live / 1e18` (rounded up). A failure of the rate call
  fails the deposit, never a withdrawal.
- On withdrawal of `s` of `B` shares, with `r` the stored rate:

```
basis_out = ceil(C * s / B)                        // the part of the basis that leaves
value_out = s * r / 1e18                           // rounded down
gain      = value_out > basis_out ? value_out - basis_out : 0
y_bps     = yield_fee_bps * (10,000 - discount) / 10,000
fee_y     = (gain * y_bps / 10,000) * 1e18 / r     // in shares, rounded down
fee_w     = s * w_bps / 10,000                     // in shares, rounded down
received  = s - fee_y - fee_w
C        -= basis_out ;  B -= s
```

- The yield fee is taken from the gain only. With `r` not above the true rate, `fee_y` is at
  most `yield_fee_bps` of the true gain and never touches what was deposited.
- If `r` is zero (never set) the yield fee is zero.

### 5.3 The stored rate

`poke_rate(token)` can be called by anyone. It reads `live = convert_to_assets(1e18)` and
stores:

- `live` when it is lower than the stored rate (a fall is taken at once);
- otherwise the smaller of `live` and `stored * (1 + 10 bps * seconds elapsed / 86,400)`.
  The allowance grows by the second and has no minimum step, so repeated calls cannot add up
  to more than 0.1% per day. The first call, made in the constructor, stores `live` as it is.
- A reading of zero is refused in the constructor, in `deposit` and in `poke_rate`: a stored
  zero could never rise again.

A stale stored rate is lower than the true rate and makes the yield fee smaller. Withdrawals
never read the live rate.

### 5.4 `min_received`

The signed withdrawal message carries `min_received` (section 8). The contract reverts with
`'MIN_RECEIVED'` when `received < min_received`. A fee change, a lost discount or a rate move
between signing and inclusion can therefore never take more than the signer agreed to.

### 5.5 Changing fees

- `schedule_fees(withdraw_fee_bps, yield_fee_bps, min_stake_age, tier1_ppm, tier2_ppm)`
  (owner). Every value is checked against its limits. If no value is less favourable to users
  than the one in force, the new set applies at once. Otherwise it applies 7 days after the
  call (`FEE_NOTICE = 604,800 s`). A newer call replaces a waiting one and restarts its notice.
- `get_fees()` returns the set in force; `get_pending_fees()` the waiting set and its time.
- The set in force is evaluated lazily from the block timestamp. No call is needed to make a
  waiting set take effect.

Limits: `withdraw_fee_bps <= 50`, `yield_fee_bps <= 2,000`, `min_stake_age` between 1 and
30 days, `tier1_ppm` between 10 and 1,000, `tier2_ppm` between 100 and 10,000,
`tier1_ppm <= tier2_ppm`.

### 5.6 The fee ledger

- Fees accrue per token in `fees_accrued[token]`. They are not part of any vault balance or
  of `total_deposited`.
- `sweep_fees(token)` can be called by anyone. It sends `buyback_bps` of the accrued amount
  to the buyback wallet and the rest to the treasury wallet, and reverts while either wallet
  is unset.
- `set_fee_wallets(buyback, treasury)` and `set_buyback_bps(bps)` (owner). Both wallets must
  be non-zero. `buyback_bps` is between 3,000 and 10,000: buybacks never get less than 30%.
  It starts at 3,000.
- `set_fee_wallets` refuses the vault's own address.
- If a fee would overflow the ledger of its token, the fee is waived and the withdrawal goes
  through. `quote_withdraw` shows the same.
- Invariant, per token: `balance_of(contract) >= total_deposited + fees_accrued`, plus
  `total_staked` for the $WOTS token.

## 6. $WOTS

- `set_wots_token(token)` (owner) can be called once. It stores the address and reads the
  token's `total_supply()`.
- `sync_wots_supply()` can be called by anyone and reads the supply again. Only a lower
  supply is taken: a higher one would raise the tier amounts, which is a fee rise without
  notice.
- `set_wots_token` refuses a token of the vault's own allowlist and a supply of zero or
  above 2^128.
- Tier amounts are a share of that supply, in parts per million:
  `tier_n_amount = wots_supply * tier_n_ppm / 1,000,000`. They start at `tier1_ppm = 100`
  (0.01%, half fees) and `tier2_ppm = 1,000` (0.1%, no fees).
- Tier amounts round down. A position of zero never has a discount.
- Before the token is set there are no stakes and no discounts.

## 7. Staking

A stake position belongs to one vault and one staker address: `(vault_id, staker)`.

- `stake(vault_id, amount)`: the caller's $WOTS moves into the contract (exact balance
  check). The position's amount grows and its `since` time is set to now. Blocked while
  paused.
- `unstake(vault_id, amount)`: the caller takes back all or part of its own position at any
  time. `since` is unchanged. Never blocked.
- A position is mature when `now >= since + min_stake_age` (start: 7 days).
- `discount_bps(vault_id, staker)`: 10,000 when the position is mature and holds at least
  the tier 2 amount, 5,000 when mature and at least tier 1, otherwise 0.
- `withdraw` takes a `staker` argument. It is not signed. A relayer that leaves it out only
  makes the fee higher, and `min_received` then rejects the withdrawal.
- A position counts for its own vault only. The same tokens cannot lower the fees of a
  second vault, and tokens borrowed inside one transaction are never mature.

## 8. Messages

`Hn` is Poseidon over the listed field elements, as in `docs/SPEC.md`.

```
withdraw: Hn('WOTS_VAULT_WITHDRAW_V3', chain_id, vault_address, vault_id, token, recipient,
             amount.low, amount.high, min_received.low, min_received.high, nonce, expiry)
rotate:   Hn('WOTS_VAULT_ROTATE_V3', chain_id, vault_address, vault_id, new_pub_seed,
             new_root, new_h, nonce, expiry)
```

`amount` is the gross amount that leaves the vault balance. v1 uses the tags
`'WOTS_VAULT_WITHDRAW_V2'` and `'WOTS_VAULT_ROTATE_V2'` and has no `min_received`.

## 9. Interface

```
// users, permissionless
fn open_vault(pub_seed, root, h: u32) -> felt252
fn deposit(vault_id, token, amount: u256)
fn withdraw(vault_id, token, recipient, amount: u256, min_received: u256, expiry: u64,
            staker: ContractAddress, sig: Span<felt252>)
fn rotate_root(vault_id, new_pub_seed, new_root, new_h: u32, expiry: u64, sig: Span<felt252>)
fn stake(vault_id, amount: u256)
fn unstake(vault_id, amount: u256)
fn poke_rate(token)
fn sweep_fees(token)
fn sync_wots_supply()

// owner
fn pause() ; fn unpause()
fn set_caps(token, vault_cap: u256, global_cap: u256)
fn open_to_public(token)
fn schedule_fees(withdraw_fee_bps: u16, yield_fee_bps: u16, min_stake_age: u64,
                 tier1_ppm: u32, tier2_ppm: u32)
fn set_fee_wallets(buyback, treasury)
fn set_buyback_bps(bps: u16)
fn set_wots_token(token)
fn propose_owner(new_owner) ; fn accept_ownership()

// views
fn get_vault(vault_id) -> VaultInfo                      // as v1
fn balance_of(vault_id, token) -> u256
fn basis_of(vault_id, token) -> u256                     // yield tokens, in the asset
fn get_token_info(token) -> TokenInfo                    // allowed, kind, caps, total_deposited,
                                                         // early_only, rate, rate_at, fees_accrued
fn get_tokens() -> Array<ContractAddress>
fn get_fees() -> FeeParams ; fn get_pending_fees() -> (FeeParams, u64)
fn get_fee_wallets() -> (ContractAddress, ContractAddress, u16)
fn get_wots() -> WotsInfo                                // token, supply, tier1_amount,
                                                         // tier2_amount, total_staked
fn get_stake(vault_id, staker) -> StakeInfo              // amount, since, mature, discount_bps
fn quote_withdraw(vault_id, token, amount, staker) -> WithdrawQuote
                                                         // fee_withdraw, fee_yield, received
fn is_paused() ; fn owner() ; fn pending_owner() ; fn is_low(vault_id)
fn v1_vault() -> ContractAddress
fn compute_vault_id(pub_seed, root, h) -> felt252
fn get_withdraw_hash(vault_id, token, recipient, amount, min_received, nonce, expiry) -> felt252
fn get_rotate_hash(vault_id, new_pub_seed, new_root, new_h, nonce, expiry) -> felt252
```

Constructor: `(owner, v1_vault, tokens: Array<TokenConfig>)`. Fees start at the values of
section 5, `min_stake_age` at 7 days, the tiers at the values of section 6, `buyback_bps` at
3,000, both fee wallets unset and the $WOTS token unset.

Events: every v1 event, with `Withdrawn` extended by `received`, `fee_withdraw`, `fee_yield`,
`staker` and `discount_bps`, plus `Staked`, `Unstaked`, `RatePoked`, `FeesScheduled`,
`FeesSwept`, `FeeWalletsSet`, `BuybackShareSet`, `WotsTokenSet`, `WotsSupplySynced` and
`OpenedToPublic`.

## 10. Moving from v1 to v2

One wallet transaction with four calls:

1. `v1.withdraw(v1_id, token, recipient = the wallet, amount, expiry, sig)`, signed with a
   key of the v1 tree;
2. `token.approve(v2, amount)`;
3. `v2.open_vault(pub_seed, root, h)` with a tree from the v2 key path (skipped when the v2
   vault exists);
4. `v2.deposit(v2_id, token, amount)`.

The wallet only relays. If any call fails, all four are undone. v2 charges nothing on
deposit.
