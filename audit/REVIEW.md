# QuantumVault attacker review, 7 December 2026

This is the second pass over the vault, made after the hardening by a reviewer
who had not seen the earlier work and was asked to break the contract. It covers
`src/vault.cairo`, `src/wots.cairo`, `src/hashes.cairo` and `src/interfaces.cairo`.
It is an internal review, not a third party audit.

Reviewed and deployed class (Sepolia):
`0x0452672f17b27acd6045c63981e3a9b9edcfae483c591e378ecb51e1be5d29ee`.
The class before the fix below was
`0x0460435c2ca8b27d91e29ca6d00fb2170a04ffcce01562f302649bb44da35688`. It was never deployed.

Tests written for the review: `tests/test_review.cairo`, 9 tests. Full suite after
the fix: 219 passed, 0 failed.

Changes after this review (7 December 2026), see the last section: the vault got
a two-step ownership transfer and the account got the seed based reuse guard.
The classes are now `0x044b90d90c4c38201355d07579de73879c59444ee4375f13c044c8959a60c7d7`
(QuantumVault) and `0x00f239c13c74fa0bd39591c0568447ea96bb9412345f5312aabdab4322626448`
(WinternitzAccount). Neither is declared or deployed yet. Full suite: 240 passed,
0 failed.

## Result in one paragraph

Nobody without the key could move funds, forge or replay a signature, cross a
withdraw message with a rotate message, drain the pooled balance, or reach an
owner or upgrade path. The review found one weakness in the contract, which is
fixed, and three properties that depend on the signer and cannot be enforced by
a contract. Those three are mitigated in the browser signer and stated as limits.

## Findings

### 1. High, fixed: a vault could rotate into a part of its own key tree

Every inner node of an XMSS style tree is the root of a shorter tree over the
same public seed and the same one-time keys. The reuse guard was keyed by
`key_id(pub_seed, root, h)`, and a subtree has another key id. The key holder
could therefore rotate a vault into the left half of its own tree. The leaf
counter went back to 0 and keys that had already signed were accepted again,
against the claim in the contract header that a counter is never rewound. Two
signatures from one WOTS+ key are what a forger needs: the reviewer estimated
the work for a forgery at roughly 2^35 to 2^60 hashes once two signatures of one
key are public, instead of about 2^248.

Only the holder of the key could trigger it, so this needed faulty or hostile
wallet software, not an outside attacker.

Fix: the guard is now keyed by `(vault_id, pub_seed)`. A rotation must bring a
public seed that the vault has never used. Every tree that shares one-time keys
with an earlier tree of the vault shares its public seed, so the same tree, its
subtrees and taller trees that contain it are all refused.
Test: `review_fixed_rotation_into_a_subtree_or_any_tree_with_a_used_seed_is_refused`
(it was the exploit test and now expects the refusal).

What the contract still cannot see: a wallet that builds a new tree from an old
secret seed under a new public seed. The signer derives the public seed from the
secret seed, so the two always change together.

The account contract (`src/account.cairo`) had the same key id based guard. It
was left unchanged in this pass and fixed afterwards, see "Changes after this
review" at the end.

### 2. High, mitigated in the signer: one-time use across devices

The leaf counter moves only when a withdrawal or rotation lands. A signature that
is public but did not land (a reverted transaction, or one that was never
included) leaves its leaf unused on chain, and the contract will accept another
message from that leaf. A contract cannot record anything from a transaction
that reverts, so this cannot be closed on chain. It is the state problem of
every stateful hash-based signature scheme.

On one device the browser signer already prevents it: it records each leaf
before signing and never lets a leaf sign a second, different message. The gap
was a second device (or a browser with cleared storage) restoring the same seed
phrase and choosing a leaf by the chain counter alone.

Mitigation (in the browser signer of the web app, which is not part of this repository):
- A browser that did not put the current tree on chain itself refuses to sign a
  withdrawal. It first rotates the vault to a new tree, and signs that rotation
  with the reserved last leaf, which no withdrawal can ever have used.
- Rotations use an expiry on a fixed 30 day grid, so two devices that rotate the
  same vault at the same nonce sign the identical message.
- The marker that says "this browser knows this tree" is set only when the
  browser opens the vault or rotates into the tree. Signing never sets it.

Tests that show the contract behaviour: `review_known_limit_reverted_signatures_do_not_burn_the_leaf`,
`review_known_limit_failed_withdrawal_stays_live_until_it_expires`.

Considered and not done: making `withdraw` succeed without paying when a
correctly signed message is expired or exceeds the balance, so that the leaf is
burned. It would only cover part of the cases (not a stale nonce, not a
transaction that is never included), it would let a stale rotation burn the last
leaf and strand a vault, and it would add a "succeeded but nothing moved"
outcome to the one function that pays out.

### 3. Medium, mitigated: the reserved last leaf can be stranded

`withdraw` refuses the last leaf so that a rotation is always possible. If every
other leaf is spent and the one rotation signed by the last leaf expires before
it lands, no unused leaf is left, and recovery would need a second signature from
the last leaf.

Mitigation: rotations are valid for 30 to 60 days and anyone may resubmit them,
the vault emits `KeyTreeLow` and the app warns at 90% of the tree, and the signer
re-signs the identical message while it is valid.
Test: `review_known_limit_expired_last_leaf_rotation_leaves_no_unused_key`.

### 4. Low, no change: a stranger can open another vault over a public tree

`open_vault` is open to anyone. A stranger can build a taller tree whose left
half is a victim's tree and whose right half holds the stranger's keys, and open
a vault for it. That vault has another id and the victim's signatures for their
own vault do not work on it. It can only hurt a wallet that recognises "its"
vaults by public seed. This app computes the vault id from the user's own tree.
Test: `review_known_limit_a_stranger_can_open_another_vault_over_a_public_tree`.

## Attacks that failed

- Redirecting a withdrawal: recipient, amount, token, vault id, contract address
  and chain id are all inside the signed hash.
- Withdrawing more than a vault holds, or draining the pooled balance across
  vaults (`review_failed_pool_drain_and_same_nonce_double_spend`).
- Using a withdraw signature as a rotation or the reverse
  (`review_failed_withdraw_and_rotate_messages_do_not_cross`).
- Carrying a signature from a tree to a subtree or a taller tree over the same
  keys (`review_failed_signatures_do_not_carry_over_to_alias_trees`).
- Front running `open_vault` with the victim's tree: the vault that results is
  still the victim's (`review_failed_front_running_open_vault_gives_the_attacker_nothing`).
- Two messages for the same nonce with two leaves: the second dies when the
  first lands.
- Digit bumping, checksum manipulation, zero and all-ones signatures, wrong path
  lengths, out of range leaves and tree heights (already covered by
  `test_sig_safety`, `test_adversarial` and `test_wots`, read again and found correct).
- Owner abuse: `pause` and `set_caps` are not read by `withdraw` or `rotate_root`.
- Upgrade and delegate paths: none in the compiled class (`scripts/check_surface.py`).
- Hostile tokens: false returns, lying about transfers, fees, overcharging,
  reentry through every guarded function.
- Arithmetic: amounts above 2^128 are refused, the packed vault record uses 104
  of 128 bits, and cap checks subtract before they add.

One statement in the reviewer's list of client rules was wrong and is not
repeated here: a leaf below the counter is refused by the contract, so skipping
forward does not leave lower leaves usable.

## Not checked

- Caracal could not run on this compiler version (it stops with an error before any detector starts).
- The hash function is assumed to be collision and preimage resistant.
- The token contracts are assumed to report balances honestly. The allowlist is
  fixed to STRK, ETH and USDC.
- `account.cairo` was not reviewed in this pass. Its reuse guard was changed
  afterwards (below), the rest of it has not had an attacker review.
- The two-step ownership transfer was added after this review and has not been
  read by the reviewer. It is covered by `tests/test_ownership.cairo` and
  `scripts/check_surface.py`.

## Changes after this review

### Two-step ownership transfer in the vault

The owner asked for a way to move ownership to a multisig later. Added to
`src/vault.cairo`:

- `propose_owner(new_owner)`: owner only. Stores the proposed address, replacing
  any earlier proposal. The zero address clears it. Emits `OwnershipProposed`.
- `accept_ownership()`: only the proposed address. Makes the caller the owner,
  clears the proposal, emits `OwnershipTransferred`.
- `pending_owner()`: view.

What did not change: the owner's powers over the vault are `pause`, `unpause`
and `set_caps`. None of the new calls reads or writes a balance, a key tree, a
nonce, a cap or the pause flag, and `withdraw` and `rotate_root` still read
nothing the owner can write. The owner is not part of any signed message, so a
hand over cannot invalidate or redirect a signature. There is no one-step
transfer and no renounce: the owner is written in the constructor and in
`accept_ownership`, where it can only become the caller, and the caller must
equal a non-zero pending address. A proposed address has no powers before it
accepts.

What this adds to the trust model: whoever controls the owner key can hand the
pause and cap powers to another address. That is the same set of powers, so the
worst case of a compromised owner is unchanged: new deposits blocked or caps
set to any value. Funds already in vaults cannot be reached either way.

Tests: `tests/test_ownership.cairo`, 15 tests (one fuzz test, 128 runs).
`tests/test_admin.cairo` and `tests/test_vault.cairo` no longer expect
`propose_owner` and `accept_ownership` to be absent and still check that
`transfer_ownership`, `renounce_ownership` and the other one-step names do not
exist. `scripts/check_surface.py` expects 20 entry points and checks where the
owner and the pending owner are written. The check is `scripts/check_surface.py`.

### Seed based reuse guard in the account

`src/account.cairo` kept `used_trees`, keyed by `key_id(pub_seed, root, h)`, so
an account could rotate into a subtree of a used tree with the leaf counter back
at 0 (finding 1 above, in the account). It now keeps `used_seeds`, keyed by the
public seed. The seed is marked in the constructor, checked and marked in
`rotate_pq_root`, checked in `propose_recovery`, and checked and marked in
`execute_recovery`. The validation rule for the last leaf uses the same check,
so the last leaf does not sign a rotation into a used seed. The error stays
`'Account: tree already used'`.

Tests: six new tests in `tests/test_account.cairo` (subtree of the current tree,
same seed with another root or a taller tree, rotating back to any earlier seed,
a fresh seed restarting the counter at 0, the last leaf rule, and recovery at
proposal and at execution time).

Not covered: an account deployed in `EcOnly` mode without a PQ key has no seed
to mark, and a recovery that removes the PQ key (root 0, allowed in `EcOnly`
only) marks nothing. In both cases there is no tree, so no counter is rewound.

