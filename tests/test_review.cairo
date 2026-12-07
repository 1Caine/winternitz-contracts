//! Independent security review of QuantumVault.
//!
//! Tests named `review_exploit_*` pass when the described weakness is real.
//! Tests named `review_failed_*` record attacks that the contract stopped.
//! Every signature in this file is made with the key of the party that the
//! test names as the signer. No test builds a signature without its key.

use snforge_std::{
    start_cheat_block_timestamp_global, start_cheat_caller_address, stop_cheat_caller_address,
};
use winternitz::hashes;
use winternitz::interfaces::{IQuantumVaultDispatcherTrait, IQuantumVaultSafeDispatcherTrait};
use winternitz::wots;
use crate::signer;
use crate::utils::{
    ALICE, BOB, CHAIN_ID, EXPIRY, RELAYER, addr, balance, expect_err, fund_and_deposit, open,
    setup, sign_rotate, sign_rotate_full, sign_withdraw, sign_withdraw_until, tree_a, tree_b,
    tree_c, tree_h4,
};

fn first_leaves(nodes: @Array<felt252>, count: u32) -> Array<felt252> {
    let mut out: Array<felt252> = array![];
    for i in 0..count {
        out.append(*nodes.at(i));
    }
    out
}

// ---------------------------------------------------------------------------
// Weaknesses that are real on chain
// ---------------------------------------------------------------------------

/// A signature that reaches the chain in a reverted transaction is public,
/// but the leaf counter does not move. The contract then accepts a second,
/// different message from the same one-time key.
#[test]
#[feature("safe_dispatcher")]
fn review_known_limit_reverted_signatures_do_not_burn_the_leaf() {
    let s = setup();
    let tree = tree_a();
    let vault_id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);
    let v = s.vault.contract_address;

    // Six attempts with a one minute expiry, each included too late. Each
    // one is a different message (the expiry differs) signed by leaf 0.
    for j in 0..6_u32 {
        let step: u64 = j.into();
        let expiry: u64 = 1000 + 60 * step;
        let sig = sign_withdraw_until(@tree, 0, v, vault_id, s.token, BOB(), 100, 0, expiry);
        start_cheat_block_timestamp_global(expiry + 1);
        expect_err(
            s.safe.withdraw(vault_id, s.token, BOB(), 100, expiry, sig.span()),
            'Vault: signature expired',
        );
    }
    let info = s.vault.get_vault(vault_id);
    assert(info.next_leaf == 0, 'leaf counter moved');
    assert(info.nonce == 0, 'nonce moved');

    // The chain still says "use leaf 0", and a seventh message from the same
    // one-time key is accepted.
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 100, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, sig.span());
    assert(balance(s.token, BOB()) == 100, 'seventh message not accepted');
}

/// A withdrawal that reverted for a reason other than expiry stays valid. Any
/// later deposit can make it payable, and anyone can submit it.
#[test]
#[feature("safe_dispatcher")]
fn review_known_limit_failed_withdrawal_stays_live_until_it_expires() {
    let s = setup();
    let tree = tree_a();
    let vault_id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);
    let v = s.vault.contract_address;

    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 1500, 0);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 1500, EXPIRY, sig.span()),
        'Vault: insufficient balance',
    );
    assert(s.vault.get_vault(vault_id).next_leaf == 0, 'leaf counter moved');

    // Much later the owner of the vault tops it up for another purpose.
    start_cheat_block_timestamp_global(1_000_000);
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 2000);

    // Bob (or anyone) replays the old calldata.
    start_cheat_caller_address(v, BOB());
    s.vault.withdraw(vault_id, s.token, BOB(), 1500, EXPIRY, sig.span());
    stop_cheat_caller_address(v);
    assert(balance(s.token, BOB()) == 1500, 'stale message did not pay');
    assert(s.vault.balance_of(vault_id, s.token) == 1500, 'wrong vault balance');
}

/// The last leaf is reserved for rotation. If the one rotation it signs does
/// not land (here it expires), the vault can only be moved by a second
/// signature of the same one-time key.
#[test]
#[feature("safe_dispatcher")]
fn review_known_limit_expired_last_leaf_rotation_leaves_no_unused_key() {
    let s = setup();
    let tree = tree_a();
    let vault_id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);
    let v = s.vault.contract_address;

    for leaf in 0..3_u32 {
        let nonce: u64 = leaf.into();
        let sig = sign_withdraw(@tree, leaf, v, vault_id, s.token, BOB(), 10, nonce);
        s.vault.withdraw(vault_id, s.token, BOB(), 10, EXPIRY, sig.span());
    }
    let info = s.vault.get_vault(vault_id);
    assert(info.next_leaf == 3 && info.withdrawals_left == 0, 'not on the last leaf');

    // The rotation is signed with a short expiry and is included too late.
    let first = sign_rotate_full(@tree, 3, CHAIN_ID, v, vault_id, @tree_b(), 3, 5000);
    start_cheat_block_timestamp_global(5001);
    let b = tree_b();
    expect_err(
        s.safe.rotate_root(vault_id, b.pub_seed, b.root, b.h, 5000, first.span()),
        'Vault: signature expired',
    );

    // 970 tokens are still inside. No withdrawal is possible.
    let w = sign_withdraw(@tree, 3, v, vault_id, s.token, BOB(), 10, 3);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 10, EXPIRY, w.span()),
        'Vault: last leaf rotates only',
    );
    let w = sign_withdraw(@tree, 2, v, vault_id, s.token, BOB(), 10, 3);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 10, EXPIRY, w.span()),
        'Vault: leaf already used',
    );

    // The only way out is a second message from leaf 3, which has by now
    // signed a rotation and a withdrawal attempt in public.
    let c = tree_c();
    let second = sign_rotate(@tree, 3, v, vault_id, @c, 3);
    s.vault.rotate_root(vault_id, c.pub_seed, c.root, c.h, EXPIRY, second.span());
    assert(s.vault.get_vault(vault_id).root == c.root, 'second use not accepted');
}

/// FIXED. The left subtree of a key tree is itself a valid commitment
/// `(pub_seed, node(L, 0), L)` over the same one-time keys, with another key
/// id. Before the fix the reuse guard was keyed by key id, so a vault could
/// rotate into its own left half with the leaf counter back at 0 and sign
/// again with keys that had already signed. The guard is now keyed by the
/// public seed, which every such tree shares.
#[test]
#[feature("safe_dispatcher")]
fn review_fixed_rotation_into_a_subtree_or_any_tree_with_a_used_seed_is_refused() {
    let s = setup();
    let big = tree_h4();
    // Level 0 holds nodes 0..15, level 1 nodes 16..23, level 2 nodes 24..27.
    let half = signer::tree_from_leaves(
        big.sk_seed, big.pub_seed, 2, first_leaves(@big.nodes, 4).span(),
    );
    assert(half.root == *big.nodes.at(24), 'not the inner node');
    assert(half.root != big.root, 'same root');
    assert(*half.nodes.at(0) == *big.nodes.at(0), 'leaf 0 is another key');

    let vault_id = open(s.vault, @big);
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);
    let v = s.vault.contract_address;

    let sig = sign_withdraw(@big, 0, v, vault_id, s.token, BOB(), 10, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 10, EXPIRY, sig.span());

    // Rotation into the left half: a correct signature of the current tree, refused.
    let sig = sign_rotate(@big, 1, v, vault_id, @half, 1);
    expect_err(
        s.safe.rotate_root(vault_id, half.pub_seed, half.root, half.h, EXPIRY, sig.span()),
        'Vault: tree already used',
    );

    // A taller tree that contains the current one as its left half: refused.
    let mut leaves = first_leaves(@big.nodes, 16);
    for leaf in 16..32_u32 {
        leaves.append(signer::leaf_public_key('other sk seed', big.pub_seed, leaf));
    }
    let tall = signer::tree_from_leaves(big.sk_seed, big.pub_seed, 5, leaves.span());
    let sig = sign_rotate(@big, 2, v, vault_id, @tall, 1);
    expect_err(
        s.safe.rotate_root(vault_id, tall.pub_seed, tall.root, tall.h, EXPIRY, sig.span()),
        'Vault: tree already used',
    );

    // Nothing moved: the counter stands where the one landed withdrawal left it.
    let info = s.vault.get_vault(vault_id);
    assert(info.next_leaf == 1, 'counter moved');
    assert(info.nonce == 1, 'nonce moved');
    assert(info.root == big.root, 'root changed');

    // A tree with its own seed is accepted, and afterwards the old seed stays refused.
    let fresh = tree_b();
    let sig = sign_rotate(@big, 3, v, vault_id, @fresh, 1);
    s.vault.rotate_root(vault_id, fresh.pub_seed, fresh.root, fresh.h, EXPIRY, sig.span());
    let sig = sign_rotate(@fresh, 0, v, vault_id, @half, 2);
    expect_err(
        s.safe.rotate_root(vault_id, half.pub_seed, half.root, half.h, EXPIRY, sig.span()),
        'Vault: tree already used',
    );
}

/// Anyone can build a taller tree whose left half is a victim's tree and
/// whose right half is made of the builder's own keys, under the victim's
/// public seed. The vault opened for it shows the victim's `pub_seed` in
/// `VaultOpened`, the victim's key signs for it, and so does the builder's.
/// A wallet that recognises "its" vaults by `pub_seed` deposits into a vault
/// that a stranger can empty.
#[test]
#[feature("safe_dispatcher")]
fn review_known_limit_a_stranger_can_open_another_vault_over_a_public_tree() {
    let s = setup();
    let victim = tree_a();
    let mallory = addr('mallory');
    let v = s.vault.contract_address;

    // Mallory needs only public data: the victim's pub_seed and leaf nodes
    // (or just the root, the result is the same commitment).
    let mut leaves = first_leaves(@victim.nodes, 4);
    for leaf in 4..8_u32 {
        leaves.append(signer::leaf_public_key('mallory sk seed', victim.pub_seed, leaf));
    }
    let tall = signer::tree_from_leaves('mallory sk seed', victim.pub_seed, 3, leaves.span());
    // Level 0 holds nodes 0..7, level 1 nodes 8..11, level 2 nodes 12..13.
    assert(*tall.nodes.at(12) == victim.root, 'left half is not the victim');

    start_cheat_caller_address(v, mallory);
    let tall_id = s.vault.open_vault(tall.pub_seed, tall.root, tall.h);
    stop_cheat_caller_address(v);
    assert(s.vault.get_vault(tall_id).pub_seed == victim.pub_seed, 'other pub_seed');

    // The victim's wallet takes the vault for its own and funds it.
    fund_and_deposit(s.vault, s.token, tall_id, ALICE(), 500);

    // The victim's key really does sign for it (leaf 1 of both trees)...
    let as_victim = signer::tree_from_nodes(victim.sk_seed, victim.pub_seed, 3, tall.nodes.span());
    let sig = sign_withdraw(@as_victim, 1, v, tall_id, s.token, ALICE(), 1, 0);
    s.vault.withdraw(tall_id, s.token, ALICE(), 1, EXPIRY, sig.span());

    // ...and so does Mallory's, with a leaf of the right half.
    let sig = sign_withdraw(@tall, 4, v, tall_id, s.token, mallory, 499, 1);
    s.vault.withdraw(tall_id, s.token, mallory, 499, EXPIRY, sig.span());
    assert(balance(s.token, mallory) == 499, 'stranger could not withdraw');
}

// ---------------------------------------------------------------------------
// Attacks that failed
// ---------------------------------------------------------------------------

/// Front-running `open_vault` with the victim's tree only makes the victim's
/// own call revert. The vault that results is the victim's.
#[test]
#[feature("safe_dispatcher")]
fn review_failed_front_running_open_vault_gives_the_attacker_nothing() {
    let s = setup();
    let tree = tree_a();
    let mallory = addr('mallory');
    let v = s.vault.contract_address;

    start_cheat_caller_address(v, mallory);
    let vault_id = s.vault.open_vault(tree.pub_seed, tree.root, tree.h);
    stop_cheat_caller_address(v);
    expect_err(s.safe.open_vault(tree.pub_seed, tree.root, tree.h), 'Vault: already exists');

    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 1000, 0);
    // Mallory may relay it, but cannot change where it pays.
    start_cheat_caller_address(v, mallory);
    expect_err(
        s.safe.withdraw(vault_id, s.token, mallory, 1000, EXPIRY, sig.span()),
        'Vault: invalid signature',
    );
    s.vault.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, sig.span());
    stop_cheat_caller_address(v);
    assert(balance(s.token, BOB()) == 1000, 'victim lost the vault');
}

/// A withdraw signature is not a rotate signature and the other way round,
/// whatever values are put in the free fields.
#[test]
#[feature("safe_dispatcher")]
fn review_failed_withdraw_and_rotate_messages_do_not_cross() {
    let s = setup();
    let tree = tree_a();
    let vault_id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);
    let v = s.vault.contract_address;

    let w = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 2, 0);
    // token as new_pub_seed, recipient as new_root, amount.low as new_h
    expect_err(
        s.safe.rotate_root(vault_id, s.token.into(), BOB().into(), 2, EXPIRY, w.span()),
        'Vault: invalid signature',
    );

    let b = tree_b();
    let r = sign_rotate(@tree, 0, v, vault_id, @b, 0);
    // new_pub_seed as token is not allowlisted, so try the fields that can vary
    expect_err(
        s.safe.withdraw(vault_id, s.token, addr(b.root), 2, EXPIRY, r.span()),
        'Vault: invalid signature',
    );
    assert(s.vault.get_vault(vault_id).nonce == 0, 'nonce moved');
}

/// Signatures of a tree do not carry over to vaults opened for its left half
/// or for a taller tree built on top of it, even though the one-time keys
/// and the leaf index are the same.
#[test]
#[feature("safe_dispatcher")]
fn review_failed_signatures_do_not_carry_over_to_alias_trees() {
    let s = setup();
    let big = tree_h4();
    let v = s.vault.contract_address;
    let big_id = open(s.vault, @big);
    fund_and_deposit(s.vault, s.token, big_id, ALICE(), 1000);

    // A stranger opens a vault for the left half and someone funds it.
    let half = signer::tree_from_leaves(
        big.sk_seed, big.pub_seed, 2, first_leaves(@big.nodes, 4).span(),
    );
    let half_id = s.vault.open_vault(half.pub_seed, half.root, 2);
    fund_and_deposit(s.vault, s.token, half_id, ALICE(), 1000);

    // A public signature of the big vault, cut down to the short path.
    let sig = sign_withdraw(@big, 1, v, big_id, s.token, BOB(), 10, 0);
    let mut cut: Array<felt252> = array![];
    for i in 0..68_u32 {
        cut.append(*sig.at(i));
    }
    expect_err(
        s.safe.withdraw(half_id, s.token, BOB(), 10, EXPIRY, cut.span()),
        'Vault: invalid signature',
    );

    // The same signed message, but for the half vault, with the long path.
    let for_half = sign_withdraw(@half, 1, v, half_id, s.token, BOB(), 10, 0);
    let mut long: Array<felt252> = array![];
    for i in 0..68_u32 {
        long.append(*for_half.at(i));
    }
    long.append(*sig.at(68));
    long.append(*sig.at(69));
    expect_err(
        s.safe.withdraw(big_id, s.token, BOB(), 10, EXPIRY, long.span()),
        'Vault: invalid signature',
    );
    // The digest binds the root, so the two commitments never share a digest.
    let msg = hashes::vault_withdraw_hash(CHAIN_ID, v, big_id, s.token, BOB(), 10, 0, EXPIRY);
    assert(
        wots::message_digest(big.pub_seed, big.root, 1, msg)
            != wots::message_digest(big.pub_seed, half.root, 1, msg),
        'digest ignores the root',
    );
}

/// A vault cannot take more than its own balance out of the pooled tokens,
/// and a second message at the same nonce dies when the first one lands.
#[test]
#[feature("safe_dispatcher")]
fn review_failed_pool_drain_and_same_nonce_double_spend() {
    let s = setup();
    let mine = tree_a();
    let theirs = tree_b();
    let my_id = open(s.vault, @mine);
    let their_id = open(s.vault, @theirs);
    fund_and_deposit(s.vault, s.token, my_id, ALICE(), 100);
    fund_and_deposit(s.vault, s.token, their_id, ALICE(), 5000);
    let v = s.vault.contract_address;

    let sig = sign_withdraw(@mine, 0, v, my_id, s.token, BOB(), 101, 0);
    expect_err(
        s.safe.withdraw(my_id, s.token, BOB(), 101, EXPIRY, sig.span()),
        'Vault: insufficient balance',
    );
    // My key against their vault id.
    let sig = sign_withdraw(@mine, 0, v, their_id, s.token, BOB(), 100, 0);
    expect_err(
        s.safe.withdraw(their_id, s.token, BOB(), 100, EXPIRY, sig.span()),
        'Vault: invalid signature',
    );

    // Two messages signed at nonce 0 with leaves 1 and 2. Only one pays.
    let first = sign_withdraw(@mine, 1, v, my_id, s.token, BOB(), 60, 0);
    let second = sign_withdraw(@mine, 2, v, my_id, s.token, BOB(), 40, 0);
    start_cheat_caller_address(v, RELAYER());
    s.vault.withdraw(my_id, s.token, BOB(), 60, EXPIRY, first.span());
    expect_err(
        s.safe.withdraw(my_id, s.token, BOB(), 40, EXPIRY, second.span()),
        'Vault: invalid signature',
    );
    stop_cheat_caller_address(v);
    assert(balance(s.token, BOB()) == 60, 'paid twice');
    assert(s.vault.balance_of(their_id, s.token) == 5000, 'other vault touched');
}
