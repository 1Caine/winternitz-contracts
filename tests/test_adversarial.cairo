//! Adversarial tests (hardening list, item 11): forged signatures, wrong
//! chain id, wrong contract address, replayed messages, expired messages,
//! malformed proofs, the largest values and the edges of the caps.
//!
//! The checksum forgeries, the binding of each message field and the leaf
//! and length rules have their own file, `test_sig_safety.cairo`.

use core::poseidon::poseidon_hash_span;
use openzeppelin_interfaces::token::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
use snforge_std::{
    start_cheat_block_timestamp_global, start_cheat_caller_address, start_cheat_chain_id,
    stop_cheat_caller_address,
};
use starknet::ContractAddress;
use winternitz::hashes;
use winternitz::interfaces::{
    IQuantumVaultDispatcher, IQuantumVaultDispatcherTrait, IQuantumVaultSafeDispatcherTrait,
    TokenConfig,
};
use winternitz::wots;
use crate::mocks::{IMintableDispatcher, IMintableDispatcherTrait};
use crate::signer;
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, CHAIN_ID, EXPIRY, GLOBAL_CAP, OTHER_CHAIN_ID, OWNER, RELAYER, Setup, VAULT_CAP,
    addr, balance, deploy_vault_with, expect_err, fund_and_deposit, open, safe, setup, sign_rotate,
    sign_rotate_full, sign_withdraw, sign_withdraw_for, sign_withdraw_full, sign_withdraw_until,
    tree_a, tree_b, tree_c, tree_h4,
};

const U128_MAX: u256 = 0xffffffffffffffffffffffffffffffff;
const U256_MAX: u256 = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff;

/// A vault for tree A holding 1000 of `token`.
fn funded() -> (Setup, Tree, felt252) {
    let s = setup();
    let tree = tree_a();
    let vault_id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);
    (s, tree, vault_id)
}

/// Mints, approves and tries a deposit, returning the result.
#[feature("safe_dispatcher")]
fn try_deposit(
    s: Setup, vault_id: felt252, token: ContractAddress, amount: u256,
) -> Result<(), Array<felt252>> {
    let v = s.vault.contract_address;
    if amount <= U128_MAX {
        IMintableDispatcher { contract_address: token }.mint(ALICE(), amount);
    }
    start_cheat_caller_address(token, ALICE());
    IERC20Dispatcher { contract_address: token }.approve(v, amount);
    stop_cheat_caller_address(token);
    start_cheat_caller_address(v, ALICE());
    let result = s.safe.deposit(vault_id, token, amount);
    stop_cheat_caller_address(v);
    result
}

fn set_caps(s: Setup, token: ContractAddress, vault_cap: u256, global_cap: u256) {
    start_cheat_caller_address(s.vault.contract_address, OWNER());
    s.vault.set_caps(token, vault_cap, global_cap);
    stop_cheat_caller_address(s.vault.contract_address);
}

fn swap(sig: Span<felt252>, i: u32, j: u32) -> Array<felt252> {
    let mut out: Array<felt252> = array![];
    for k in 0..sig.len() {
        if k == i {
            out.append(*sig.at(j));
        } else if k == j {
            out.append(*sig.at(i));
        } else {
            out.append(*sig.at(k));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// forged signatures
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn forged_signatures_are_rejected() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let msg = hashes::vault_withdraw_hash(CHAIN_ID, v, vault_id, s.token, BOB(), 1000, 0, EXPIRY);
    let good = signer::sign(@tree, 0, msg);
    let mut forgeries: Array<Array<felt252>> = array![];

    // all zeros, all ones
    let mut zeros: Array<felt252> = array![];
    let mut ones: Array<felt252> = array![0];
    for _ in 0..68_u32 {
        zeros.append(0);
    }
    for _ in 0..67_u32 {
        ones.append(1);
    }
    forgeries.append(zeros);
    forgeries.append(ones);

    // a real path under made up chain values
    let mut real_path: Array<felt252> = array![0];
    for i in 0..65_u32 {
        real_path.append(poseidon_hash_span(['guess', i.into()].span()));
    }
    real_path.append(*good.at(66));
    real_path.append(*good.at(67));
    forgeries.append(real_path);

    // what everyone can compute: the public ends of the 65 chains
    let mut public_ends: Array<felt252> = array![0];
    let dg = signer::digits(wots::message_digest(tree.pub_seed, tree.root, 0, msg));
    for i in 0..65_u32 {
        public_ends.append(signer::chain(*good.at(1 + i), tree.pub_seed, 0, i, *dg.at(i), 15));
    }
    public_ends.append(*good.at(66));
    public_ends.append(*good.at(67));
    forgeries.append(public_ends);

    // a valid signature of the same message by a stranger's tree
    forgeries.append(signer::sign(@tree_c(), 0, msg));
    // the stranger's chains under the owner's path
    let stranger = signer::sign(@tree_c(), 0, msg);
    let mut mixed: Array<felt252> = array![];
    for i in 0..66_u32 {
        mixed.append(*stranger.at(i));
    }
    mixed.append(*good.at(66));
    mixed.append(*good.at(67));
    forgeries.append(mixed);

    // the owner's signature made with leaf 1, presented as leaf 0
    let leaf_one = signer::sign(@tree, 1, msg);
    forgeries.append(signer::replace(leaf_one.span(), 0, 0));
    // the owner's signature with two chain values swapped, and two path nodes swapped
    forgeries.append(swap(good.span(), 1, 2));
    forgeries.append(swap(good.span(), 30, 65));
    forgeries.append(swap(good.span(), 66, 67));
    // a chain value moved into the path
    forgeries.append(swap(good.span(), 65, 66));
    // every chain value replaced by the first one
    let mut repeated: Array<felt252> = array![0];
    for _ in 0..65_u32 {
        repeated.append(*good.at(1));
    }
    repeated.append(*good.at(66));
    repeated.append(*good.at(67));
    forgeries.append(repeated);

    let count = forgeries.len();
    start_cheat_caller_address(v, RELAYER());
    for f in forgeries {
        assert_eq!(f.len(), 68);
        expect_err(
            s.safe.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, f.span()),
            'Vault: invalid signature',
        );
    }
    assert!(count >= 12);
    // Nothing was consumed, and the honest signature still pays.
    assert_eq!(s.vault.get_vault(vault_id).nonce, 0);
    assert_eq!(s.vault.get_vault(vault_id).next_leaf, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, good.span());
    assert_eq!(balance(s.token, BOB()), 1000);
    assert_eq!(balance(s.token, RELAYER()), 0);
}

#[test]
#[fuzzer(runs: 64)]
#[feature("safe_dispatcher")]
fn fuzz_random_signatures_are_rejected(seed: felt252, leaf_seed: u8, rotate: bool) {
    // 67 random felts behind a valid leaf index, against withdraw and rotate.
    let (s, tree, vault_id) = funded();
    let leaf: u32 = (leaf_seed % 4).into();
    let mut sig: Array<felt252> = array![leaf.into()];
    for i in 0..67_u32 {
        sig.append(poseidon_hash_span([seed, i.into()].span()));
    }
    if rotate {
        expect_err(
            s.safe.rotate_root(vault_id, seed, seed + 1, 2, EXPIRY, sig.span()),
            'Vault: invalid signature',
        );
    } else if leaf == 3 {
        expect_err(
            s.safe.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, sig.span()),
            'Vault: last leaf rotates only',
        );
    } else {
        expect_err(
            s.safe.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, sig.span()),
            'Vault: invalid signature',
        );
    }
    assert_eq!(s.vault.get_vault(vault_id).root, tree.root);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 1000);
}

#[test]
#[fuzzer(runs: 64)]
#[feature("safe_dispatcher")]
fn fuzz_one_changed_felt_breaks_a_rotation(index_seed: u16, delta: felt252) {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let b = tree_b();
    let sig = sign_rotate(@tree, 0, v, vault_id, @b, 0);
    let index: u32 = 1 + (index_seed % 67).into();
    if delta != 0 {
        let bad = signer::tamper(sig.span(), index, delta);
        expect_err(
            s.safe.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, bad.span()),
            'Vault: invalid signature',
        );
        assert_eq!(s.vault.get_vault(vault_id).root, tree.root);
    }
}

// ---------------------------------------------------------------------------
// wrong chain id, wrong contract address
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn a_signature_for_another_chain_is_rejected() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    // same contract address, vault id, token, recipient, amount, nonce and expiry
    let mainnet = sign_withdraw_for(
        @tree, 0, OTHER_CHAIN_ID, v, vault_id, s.token, BOB(), 1000, 0,
    );
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, mainnet.span()),
        'Vault: invalid signature',
    );
    // chain id zero, and the chain id with one bit changed
    for chain in array![0, CHAIN_ID + 1, 'SN_SEPOLIA2', 'sn_sepolia'] {
        let sig = sign_withdraw_for(@tree, 0, chain, v, vault_id, s.token, BOB(), 1000, 0);
        expect_err(
            s.safe.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, sig.span()),
            'Vault: invalid signature',
        );
    }
    // And the other way round: a Sepolia signature on a vault that runs on mainnet.
    let sepolia = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 1000, 0);
    start_cheat_chain_id(v, OTHER_CHAIN_ID);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, sepolia.span()),
        'Vault: invalid signature',
    );
    s.vault.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, mainnet.span());
    assert_eq!(balance(s.token, BOB()), 1000);
}

#[test]
#[feature("safe_dispatcher")]
fn a_signature_for_another_vault_contract_is_rejected() {
    // Two real deployments of the vault with the same token. The same tree
    // opens the same vault id in both, both hold 1000, both are at nonce 0.
    // Only the contract address tells the two messages apart.
    let s = setup();
    let first = s.vault;
    let second: IQuantumVaultDispatcher = deploy_vault_with(
        array![TokenConfig { token: s.token, vault_cap: VAULT_CAP, global_cap: GLOBAL_CAP }],
    );
    let tree = tree_a();
    let b = tree_b();
    let vault_id = open(first, @tree);
    assert_eq!(open(second, @tree), vault_id);
    assert!(first.contract_address != second.contract_address);
    fund_and_deposit(first, s.token, vault_id, ALICE(), 1000);
    fund_and_deposit(second, s.token, vault_id, ALICE(), 1000);

    let for_first = sign_withdraw(
        @tree, 0, first.contract_address, vault_id, s.token, BOB(), 1000, 0,
    );
    let rot_for_first = sign_rotate(@tree, 1, first.contract_address, vault_id, @b, 1);
    // on the second deployment: refused
    expect_err(
        safe(second).withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, for_first.span()),
        'Vault: invalid signature',
    );
    // on the first: paid
    first.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, for_first.span());
    // replayed on the second after it was used on the first: still refused
    expect_err(
        safe(second).withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, for_first.span()),
        'Vault: invalid signature',
    );
    // the rotation for the first deployment does not rotate the second, even
    // when the second vault is brought to the same nonce
    let for_second = sign_withdraw(
        @tree, 0, second.contract_address, vault_id, s.token, BOB(), 1, 0,
    );
    second.withdraw(vault_id, s.token, BOB(), 1, EXPIRY, for_second.span());
    expect_err(
        safe(second).rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, rot_for_first.span()),
        'Vault: invalid signature',
    );
    first.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, rot_for_first.span());
    assert_eq!(first.get_vault(vault_id).root, b.root);
    assert_eq!(second.get_vault(vault_id).root, tree.root);
    assert_eq!(second.balance_of(vault_id, s.token), 999);
    assert_eq!(balance(s.token, BOB()), 1001);
}

// ---------------------------------------------------------------------------
// replayed messages
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn replayed_withdrawals_never_pay_twice() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 100, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, sig.span());

    // straight replay, by anyone
    for who in array![RELAYER(), BOB(), ALICE(), OWNER()] {
        start_cheat_caller_address(v, who);
        expect_err(
            s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, sig.span()),
            'Vault: leaf already used',
        );
    }
    stop_cheat_caller_address(v);
    // the same signed message with its leaf index moved to an unused leaf
    for leaf in array![1_felt252, 2] {
        expect_err(
            s
                .safe
                .withdraw(
                    vault_id,
                    s.token,
                    BOB(),
                    100,
                    EXPIRY,
                    signer::replace(sig.span(), 0, leaf).span(),
                ),
            'Vault: invalid signature',
        );
    }
    // the same message signed again with a fresh leaf: the nonce has moved
    let again = sign_withdraw(@tree, 1, v, vault_id, s.token, BOB(), 100, 0);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, again.span()),
        'Vault: invalid signature',
    );
    // replay against the other token of the same vault
    fund_and_deposit(s.vault, s.token2, vault_id, ALICE(), 1000);
    expect_err(
        s.safe.withdraw(vault_id, s.token2, BOB(), 100, EXPIRY, sig.span()),
        'Vault: leaf already used',
    );
    let other_token = sign_withdraw(@tree, 1, v, vault_id, s.token, BOB(), 100, 1);
    expect_err(
        s.safe.withdraw(vault_id, s.token2, BOB(), 100, EXPIRY, other_token.span()),
        'Vault: invalid signature',
    );
    assert_eq!(balance(s.token, BOB()), 100);
    assert_eq!(balance(s.token2, BOB()), 0);
    assert_eq!(s.vault.get_vault(vault_id).nonce, 1);
}

#[test]
#[feature("safe_dispatcher")]
fn replayed_rotations_and_old_tree_signatures_are_dead() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let b = tree_b();
    let c = tree_c();
    // Signed before the rotation and never submitted: a withdrawal at nonce 0
    // and one at nonce 1.
    let unused_0 = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 500, 0);
    let unused_1 = sign_withdraw(@tree, 2, v, vault_id, s.token, BOB(), 500, 1);
    let rot = sign_rotate(@tree, 1, v, vault_id, @b, 0);
    s.vault.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, rot.span());

    // the rotation itself, again
    expect_err(
        s.safe.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, rot.span()),
        'Vault: tree already used',
    );
    // The leaf counter went back to 0 with the new tree. The old tree's
    // signatures do not come back to life with it.
    assert_eq!(s.vault.get_vault(vault_id).next_leaf, 0);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 500, EXPIRY, unused_0.span()),
        'Vault: invalid signature',
    );
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 500, EXPIRY, unused_1.span()),
        'Vault: invalid signature',
    );
    // The old tree can never be installed again, so they stay dead: not by
    // the new tree's own signature, and not through a third tree.
    let back = sign_rotate(@b, 0, v, vault_id, @tree, 1);
    expect_err(
        s.safe.rotate_root(vault_id, tree.pub_seed, tree.root, tree.h, EXPIRY, back.span()),
        'Vault: tree already used',
    );
    let on = sign_rotate(@b, 0, v, vault_id, @c, 1);
    s.vault.rotate_root(vault_id, c.pub_seed, c.root, c.h, EXPIRY, on.span());
    let back = sign_rotate(@c, 0, v, vault_id, @tree, 2);
    expect_err(
        s.safe.rotate_root(vault_id, tree.pub_seed, tree.root, tree.h, EXPIRY, back.span()),
        'Vault: tree already used',
    );
    let back_to_b = sign_rotate(@c, 0, v, vault_id, @b, 2);
    expect_err(
        s.safe.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, back_to_b.span()),
        'Vault: tree already used',
    );
    assert_eq!(s.vault.balance_of(vault_id, s.token), 1000);
    assert_eq!(balance(s.token, BOB()), 0);
}

#[test]
#[feature("safe_dispatcher")]
fn a_message_for_one_vault_does_not_work_on_another_vault_with_the_same_key() {
    // Vault X was opened by tree A and rotated to tree C. Vault Y was opened
    // by tree C directly. Both are now controlled by tree C. A message that
    // tree C signed for Y is presented to X.
    let s = setup();
    let v = s.vault.contract_address;
    let a = tree_a();
    let c = tree_c();
    let x = open(s.vault, @a);
    let rot = sign_rotate(@a, 0, v, x, @c, 0);
    s.vault.rotate_root(x, c.pub_seed, c.root, c.h, EXPIRY, rot.span());
    let y = open(s.vault, @c);
    assert!(x != y);
    fund_and_deposit(s.vault, s.token, x, ALICE(), 1000);
    fund_and_deposit(s.vault, s.token, y, ALICE(), 1000);
    // bring both vaults to the same nonce (1) and the same next leaf (1)
    let sync = sign_withdraw(@c, 0, v, y, s.token, BOB(), 1, 0);
    s.vault.withdraw(y, s.token, BOB(), 1, EXPIRY, sync.span());
    let sync = sign_withdraw(@c, 0, v, x, s.token, BOB(), 1, 1);
    s.vault.withdraw(x, s.token, BOB(), 1, EXPIRY, sync.span());
    assert_eq!(s.vault.get_vault(x).nonce, 2);
    assert_eq!(s.vault.get_vault(y).nonce, 1);

    let for_y = sign_withdraw(@c, 1, v, y, s.token, BOB(), 999, 1);
    expect_err(
        s.safe.withdraw(x, s.token, BOB(), 999, EXPIRY, for_y.span()), 'Vault: invalid signature',
    );
    // also with the nonce of X in the message for Y
    let for_y_nonce_x = sign_withdraw(@c, 1, v, y, s.token, BOB(), 999, 2);
    expect_err(
        s.safe.withdraw(x, s.token, BOB(), 999, EXPIRY, for_y_nonce_x.span()),
        'Vault: invalid signature',
    );
    s.vault.withdraw(y, s.token, BOB(), 999, EXPIRY, for_y.span());
    assert_eq!(s.vault.balance_of(x, s.token), 999);
    assert_eq!(s.vault.balance_of(y, s.token), 0);
}

// ---------------------------------------------------------------------------
// expired messages
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn expired_messages_stay_expired_and_do_not_burn_the_leaf() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let b = tree_b();
    let t0: u64 = 1_900_000_000;
    start_cheat_block_timestamp_global(t0);
    let w = sign_withdraw_until(@tree, 0, v, vault_id, s.token, BOB(), 1000, 0, t0 + 300);
    let r = sign_rotate_full(@tree, 0, CHAIN_ID, v, vault_id, @b, 0, t0 + 300);

    // held back by a relayer until it has expired, then tried by everyone
    start_cheat_block_timestamp_global(t0 + 301);
    for who in array![RELAYER(), BOB(), OWNER()] {
        start_cheat_caller_address(v, who);
        expect_err(
            s.safe.withdraw(vault_id, s.token, BOB(), 1000, t0 + 300, w.span()),
            'Vault: signature expired',
        );
        expect_err(
            s.safe.rotate_root(vault_id, b.pub_seed, b.root, b.h, t0 + 300, r.span()),
            'Vault: signature expired',
        );
    }
    stop_cheat_caller_address(v);
    // The owner of the vault is not locked out: leaf 0 and nonce 0 are still
    // free, and a new message with a new expiry goes through.
    let info = s.vault.get_vault(vault_id);
    assert_eq!(info.next_leaf, 0);
    assert_eq!(info.nonce, 0);
    let renewed = sign_withdraw_until(@tree, 0, v, vault_id, s.token, BOB(), 1000, 0, t0 + 900);
    s.vault.withdraw(vault_id, s.token, BOB(), 1000, t0 + 900, renewed.span());
    assert_eq!(balance(s.token, BOB()), 1000);
}

// ---------------------------------------------------------------------------
// malformed proofs
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn malformed_merkle_proofs_are_rejected() {
    // h = 4: the proof is the last 4 felts of a 70 felt signature.
    let s = setup();
    let v = s.vault.contract_address;
    let tree = tree_h4();
    let vault_id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);
    let leaf: u32 = 5;
    let good = sign_withdraw(@tree, leaf, v, vault_id, s.token, BOB(), 1000, 0);
    assert_eq!(good.len(), 70);

    // too short: 0 to 3 siblings
    for keep in 0..4_u32 {
        let short = good.span().slice(0, 66 + keep);
        expect_err(
            s.safe.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, short),
            'Vault: malformed signature',
        );
    }
    // too long: a repeated sibling, a zero, sixteen extra nodes
    let mut long = signer::replace(good.span(), 0, leaf.into());
    long.append(*good.at(69));
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, long.span()),
        'Vault: malformed signature',
    );
    let mut long = signer::replace(good.span(), 0, leaf.into());
    long.append(0);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, long.span()),
        'Vault: malformed signature',
    );
    let mut long = signer::replace(good.span(), 0, leaf.into());
    for _ in 0..16_u32 {
        long.append(tree.root);
    }
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, long.span()),
        'Vault: malformed signature',
    );

    // right length, wrong content
    let mut wrong: Array<Array<felt252>> = array![];
    for level in 0..4_u32 {
        // one sibling off by one, zeroed, replaced by the root
        wrong.append(signer::tamper(good.span(), 66 + level, 1));
        wrong.append(signer::replace(good.span(), 66 + level, 0));
        wrong.append(signer::replace(good.span(), 66 + level, tree.root));
    }
    // siblings in the wrong order
    wrong.append(swap(good.span(), 66, 67));
    wrong.append(swap(good.span(), 66, 69));
    wrong.append(swap(good.span(), 68, 69));
    // the path of another leaf under this leaf's chains
    let other_path = signer::path(@tree, 6);
    let mut grafted: Array<felt252> = array![];
    for i in 0..66_u32 {
        grafted.append(*good.at(i));
    }
    for p in other_path {
        grafted.append(p);
    }
    wrong.append(grafted);
    // the right path, claimed for the neighbouring leaf
    wrong.append(signer::replace(good.span(), 0, 4));
    // the leaf's own public key in place of its sibling
    wrong.append(signer::replace(good.span(), 66, *tree.nodes.at(leaf)));
    for w in wrong {
        assert_eq!(w.len(), 70);
        expect_err(
            s.safe.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, w.span()),
            'Vault: invalid signature',
        );
    }
    assert_eq!(s.vault.get_vault(vault_id).nonce, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, good.span());
    assert_eq!(balance(s.token, BOB()), 1000);
}

#[test]
#[feature("safe_dispatcher")]
fn a_proof_for_a_shorter_or_taller_tree_is_rejected() {
    // A valid h = 2 signature against an h = 4 vault and the reverse. The
    // length is fixed by the height the vault stores, not by the caller.
    let s = setup();
    let v = s.vault.contract_address;
    let small = tree_a();
    let tall = tree_h4();
    let small_id = open(s.vault, @small);
    let tall_id = open(s.vault, @tall);
    fund_and_deposit(s.vault, s.token, small_id, ALICE(), 10);
    fund_and_deposit(s.vault, s.token, tall_id, ALICE(), 10);
    let by_small = sign_withdraw(@small, 0, v, tall_id, s.token, BOB(), 10, 0);
    let by_tall = sign_withdraw(@tall, 0, v, small_id, s.token, BOB(), 10, 0);
    expect_err(
        s.safe.withdraw(tall_id, s.token, BOB(), 10, EXPIRY, by_small.span()),
        'Vault: malformed signature',
    );
    expect_err(
        s.safe.withdraw(small_id, s.token, BOB(), 10, EXPIRY, by_tall.span()),
        'Vault: malformed signature',
    );
    // padded or cut to the expected length they fail the signature check
    let mut padded = signer::replace(by_small.span(), 0, 0);
    padded.append(0);
    padded.append(0);
    expect_err(
        s.safe.withdraw(tall_id, s.token, BOB(), 10, EXPIRY, padded.span()),
        'Vault: invalid signature',
    );
    expect_err(
        s.safe.withdraw(small_id, s.token, BOB(), 10, EXPIRY, by_tall.span().slice(0, 68)),
        'Vault: invalid signature',
    );
}

// ---------------------------------------------------------------------------
// the largest values
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn the_largest_amount_goes_in_and_out() {
    // 2^128 - 1 is the largest amount the vault books.
    let s = setup();
    let v = s.vault.contract_address;
    let tree = tree_a();
    let vault_id = open(s.vault, @tree);
    set_caps(s, s.token, U128_MAX, U128_MAX);
    try_deposit(s, vault_id, s.token, U128_MAX).unwrap();
    assert_eq!(s.vault.balance_of(vault_id, s.token), U128_MAX);
    assert_eq!(s.vault.get_token_info(s.token).total_deposited, U128_MAX);
    assert_eq!(balance(s.token, v), U128_MAX);
    // one more unit anywhere does not fit
    let other = open(s.vault, @tree_b());
    expect_err(try_deposit(s, vault_id, s.token, 1), 'Vault: vault cap exceeded');
    expect_err(try_deposit(s, other, s.token, 1), 'Vault: global cap exceeded');

    // more than the balance: 2^128, 2^128 + balance, the largest u256
    for amount in array![U128_MAX + 1, U128_MAX + U128_MAX, U256_MAX] {
        let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), amount, 0);
        expect_err(
            s.safe.withdraw(vault_id, s.token, BOB(), amount, EXPIRY, sig.span()),
            'Vault: insufficient balance',
        );
    }
    // An amount whose low half equals the balance is not the balance.
    let wrapped = u256 { low: U128_MAX.low, high: 1 };
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), wrapped, 0);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), wrapped, EXPIRY, sig.span()),
        'Vault: insufficient balance',
    );
    // A signature for the full amount does not pay a truncated amount.
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), U128_MAX, 0);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 1, EXPIRY, sig.span()), 'Vault: invalid signature',
    );
    s.vault.withdraw(vault_id, s.token, BOB(), U128_MAX, EXPIRY, sig.span());
    assert_eq!(balance(s.token, BOB()), U128_MAX);
    assert_eq!(balance(s.token, v), 0);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 0);
    assert_eq!(s.vault.get_token_info(s.token).total_deposited, 0);
}

#[test]
#[feature("safe_dispatcher")]
fn amounts_above_the_largest_are_rejected_without_overflow() {
    let (s, _tree, vault_id) = funded();
    set_caps(s, s.token, U128_MAX, U128_MAX);
    // The vault already holds 1000, so `balance + amount` would pass 2^256
    // for the largest amounts. Each one stops at the cap check.
    for amount in array![U128_MAX, U128_MAX + 1, U256_MAX - 999, U256_MAX - 1, U256_MAX] {
        expect_err(try_deposit(s, vault_id, s.token, amount), 'Vault: vault cap exceeded');
    }
    // The global cap alone catches it as well.
    set_caps(s, s.token, U128_MAX, 2000);
    expect_err(try_deposit(s, vault_id, s.token, 1001), 'Vault: global cap exceeded');
    // exactly up to the largest balance is fine
    set_caps(s, s.token, U128_MAX, U128_MAX);
    try_deposit(s, vault_id, s.token, U128_MAX - 1000).unwrap();
    assert_eq!(s.vault.balance_of(vault_id, s.token), U128_MAX);
    // caps above 2^128 - 1 cannot be set
    start_cheat_caller_address(s.vault.contract_address, OWNER());
    expect_err(s.safe.set_caps(s.token, U256_MAX, 1), 'Vault: amount above 2^128');
    expect_err(s.safe.set_caps(s.token, 1, U256_MAX), 'Vault: amount above 2^128');
    expect_err(s.safe.set_caps(s.token, U128_MAX + 1, U128_MAX + 1), 'Vault: amount above 2^128');
}

#[test]
#[feature("safe_dispatcher")]
fn tree_height_bounds() {
    let s = setup();
    let v = s.vault.contract_address;
    // open: only 2 to 20
    for h in array![0_u32, 1, 21, 22, 32, 255, 256, 0xffffffff] {
        expect_err(s.safe.open_vault('seed', 'root', h), 'Vault: h out of range');
    }
    let low = s.vault.open_vault('seed', 'root', 2);
    let high = s.vault.open_vault('seed', 'root', 20);
    assert!(low != high);
    assert_eq!(s.vault.get_vault(low).leaves_left, 4);
    assert_eq!(s.vault.get_vault(low).withdrawals_left, 3);
    assert_eq!(s.vault.get_vault(high).leaves_left, 1_048_576);
    assert_eq!(s.vault.get_vault(high).withdrawals_left, 1_048_575);
    assert_eq!(wots::signature_length(2), 68);
    assert_eq!(wots::signature_length(20), 86);

    // rotate: the new height has the same bounds, checked before the signature
    let tree = tree_a();
    let vault_id = open(s.vault, @tree);
    for h in array![0_u32, 1, 21, 0xffffffff] {
        let msg = hashes::vault_rotate_hash(CHAIN_ID, v, vault_id, 'seed', 'root', h, 0, EXPIRY);
        let sig = signer::sign(@tree, 0, msg);
        expect_err(
            s.safe.rotate_root(vault_id, 'seed', 'root', h, EXPIRY, sig.span()),
            'Vault: h out of range',
        );
    }
    // a height that is valid but not the signed one
    let msg = hashes::vault_rotate_hash(CHAIN_ID, v, vault_id, 'seed', 'root', 20, 0, EXPIRY);
    let sig = signer::sign(@tree, 0, msg);
    expect_err(
        s.safe.rotate_root(vault_id, 'seed', 'root', 19, EXPIRY, sig.span()),
        'Vault: invalid signature',
    );
    s.vault.rotate_root(vault_id, 'seed', 'root', 20, EXPIRY, sig.span());
    assert_eq!(s.vault.get_vault(vault_id).h, 20);
    assert_eq!(s.vault.get_vault(vault_id).leaves_left, 1_048_576);
}

/// An h = 20 vault of which one leaf can sign, holding 1000.
fn tall_vault(s: Setup, name: felt252, leaf: u32) -> (signer::SparseTree, felt252) {
    let tree = signer::sparse_tree(name, poseidon_hash_span(['WOTS_PUB_V1', name].span()), 20, leaf);
    let vault_id = s.vault.open_vault(tree.pub_seed, tree.root, 20);
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);
    (tree, vault_id)
}

#[test]
#[feature("safe_dispatcher")]
fn the_tallest_tree_first_and_highest_leaves() {
    // h = 20: 1,048,576 leaves, an 86 felt signature with a 20 node proof.
    let s = setup();
    let v = s.vault.contract_address;
    let top: u32 = 1_048_575;

    // leaf 0
    let (tree, id) = tall_vault(s, 'tall first', 0);
    let msg = hashes::vault_withdraw_hash(CHAIN_ID, v, id, s.token, BOB(), 10, 0, EXPIRY);
    let sig = signer::sign_sparse(@tree, msg);
    assert_eq!(sig.len(), 86);
    s.vault.withdraw(id, s.token, BOB(), 10, EXPIRY, sig.span());
    assert_eq!(s.vault.get_vault(id).next_leaf, 1);
    assert_eq!(balance(s.token, BOB()), 10);

    // the highest leaf that may withdraw: 2^20 - 2
    let (tree, id) = tall_vault(s, 'tall high', top - 1);
    let msg = hashes::vault_withdraw_hash(CHAIN_ID, v, id, s.token, BOB(), 10, 0, EXPIRY);
    let sig = signer::sign_sparse(@tree, msg);
    // one sibling wrong, at the top and at the bottom of the proof
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 10, EXPIRY, signer::tamper(sig.span(), 66, 1).span()),
        'Vault: invalid signature',
    );
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 10, EXPIRY, signer::tamper(sig.span(), 85, 1).span()),
        'Vault: invalid signature',
    );
    // 85 and 87 felts
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 10, EXPIRY, sig.span().slice(0, 85)),
        'Vault: malformed signature',
    );
    // the same signature claimed for leaf 2^20 and for the largest u32
    expect_err(
        s
            .safe
            .withdraw(
                id, s.token, BOB(), 10, EXPIRY, signer::replace(sig.span(), 0, 1_048_576).span(),
            ),
        'Vault: leaf out of range',
    );
    expect_err(
        s
            .safe
            .withdraw(
                id, s.token, BOB(), 10, EXPIRY, signer::replace(sig.span(), 0, 0xffffffff).span(),
            ),
        'Vault: leaf out of range',
    );
    s.vault.withdraw(id, s.token, BOB(), 10, EXPIRY, sig.span());
    let info = s.vault.get_vault(id);
    assert_eq!(info.next_leaf, top);
    assert_eq!(info.leaves_left, 1);
    assert_eq!(info.withdrawals_left, 0);
    assert!(s.vault.is_low(id));

    // the highest leaf of all, 2^20 - 1: it rotates and does nothing else
    let (tree, id) = tall_vault(s, 'tall last', top);
    let msg = hashes::vault_withdraw_hash(CHAIN_ID, v, id, s.token, BOB(), 10, 0, EXPIRY);
    let sig = signer::sign_sparse(@tree, msg);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 10, EXPIRY, sig.span()),
        'Vault: last leaf rotates only',
    );
    let b = tree_b();
    let msg = hashes::vault_rotate_hash(CHAIN_ID, v, id, b.pub_seed, b.root, b.h, 0, EXPIRY);
    let sig = signer::sign_sparse(@tree, msg);
    s.vault.rotate_root(id, b.pub_seed, b.root, b.h, EXPIRY, sig.span());
    let info = s.vault.get_vault(id);
    assert_eq!(info.root, b.root);
    assert_eq!(info.h, 2);
    assert_eq!(info.next_leaf, 0);
    // the smaller tree now pays, with a 68 felt signature
    let sig = sign_withdraw(@b, 0, v, id, s.token, BOB(), 1000, 1);
    s.vault.withdraw(id, s.token, BOB(), 1000, EXPIRY, sig.span());
    assert_eq!(s.vault.balance_of(id, s.token), 0);
}

#[test]
#[feature("safe_dispatcher")]
fn the_largest_nonce_and_expiry_values_are_bound() {
    // Nonce and expiry are u64. The largest values hash without wrapping.
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let max: u64 = 0xffffffffffffffff;
    assert!(
        hashes::vault_withdraw_hash(CHAIN_ID, v, vault_id, s.token, BOB(), 1, max, 0)
            != hashes::vault_withdraw_hash(CHAIN_ID, v, vault_id, s.token, BOB(), 1, 0, max),
    );
    assert!(
        hashes::vault_withdraw_hash(CHAIN_ID, v, vault_id, s.token, BOB(), 1, 0, max)
            != hashes::vault_withdraw_hash(CHAIN_ID, v, vault_id, s.token, BOB(), 1, 0, max - 1),
    );
    // a message for the largest nonce is not valid at nonce 0
    let far = sign_withdraw_full(
        @tree, 0, CHAIN_ID, v, vault_id, s.token, BOB(), 1000, max, EXPIRY,
    );
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, far.span()),
        'Vault: invalid signature',
    );
    // the largest expiry is accepted when it is the signed one
    let sig = sign_withdraw_until(@tree, 0, v, vault_id, s.token, BOB(), 1000, 0, max);
    s.vault.withdraw(vault_id, s.token, BOB(), 1000, max, sig.span());
    assert_eq!(balance(s.token, BOB()), 1000);
}

// ---------------------------------------------------------------------------
// cap edge cases
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn vault_cap_is_exact() {
    let s = setup();
    let v = s.vault.contract_address;
    let tree = tree_a();
    let id = open(s.vault, @tree);
    // one unit over in a single deposit
    expect_err(try_deposit(s, id, s.token, VAULT_CAP + 1), 'Vault: vault cap exceeded');
    // exactly the cap, in two parts
    try_deposit(s, id, s.token, VAULT_CAP - 1).unwrap();
    expect_err(try_deposit(s, id, s.token, 2), 'Vault: vault cap exceeded');
    try_deposit(s, id, s.token, 1).unwrap();
    assert_eq!(s.vault.balance_of(id, s.token), VAULT_CAP);
    expect_err(try_deposit(s, id, s.token, 1), 'Vault: vault cap exceeded');
    // the cap is per token: the second token has its own room
    try_deposit(s, id, s.token2, VAULT_CAP).unwrap();
    expect_err(try_deposit(s, id, s.token2, 1), 'Vault: vault cap exceeded');
    // a withdrawal makes room for exactly what left
    let sig = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 7, 0);
    s.vault.withdraw(id, s.token, BOB(), 7, EXPIRY, sig.span());
    expect_err(try_deposit(s, id, s.token, 8), 'Vault: vault cap exceeded');
    try_deposit(s, id, s.token, 7).unwrap();
    assert_eq!(s.vault.balance_of(id, s.token), VAULT_CAP);
}

#[test]
#[feature("safe_dispatcher")]
fn global_cap_is_exact_across_vaults() {
    let s = setup();
    let v = s.vault.contract_address;
    let a = tree_a();
    let ids: Array<felt252> = array![
        open(s.vault, @a), open(s.vault, @tree_b()), open(s.vault, @tree_c()),
        open(s.vault, @tree_h4()),
    ];
    // three vaults at their cap fill the global cap exactly
    assert_eq!(GLOBAL_CAP, VAULT_CAP * 3);
    for i in 0..3_u32 {
        try_deposit(s, *ids.at(i), s.token, VAULT_CAP).unwrap();
    }
    assert_eq!(s.vault.get_token_info(s.token).total_deposited, GLOBAL_CAP);
    // the fourth vault is empty and still cannot take one unit
    expect_err(try_deposit(s, *ids.at(3), s.token, 1), 'Vault: global cap exceeded');
    // the other token is not affected
    try_deposit(s, *ids.at(3), s.token2, 1).unwrap();
    // one unit leaves the first vault: exactly one unit of room, anywhere
    let sig = sign_withdraw(@a, 0, v, *ids.at(0), s.token, BOB(), 1, 0);
    s.vault.withdraw(*ids.at(0), s.token, BOB(), 1, EXPIRY, sig.span());
    expect_err(try_deposit(s, *ids.at(3), s.token, 2), 'Vault: global cap exceeded');
    try_deposit(s, *ids.at(3), s.token, 1).unwrap();
    expect_err(try_deposit(s, *ids.at(0), s.token, 1), 'Vault: global cap exceeded');
    assert_eq!(s.vault.get_token_info(s.token).total_deposited, GLOBAL_CAP);
    assert_eq!(balance(s.token, v), GLOBAL_CAP);
}

#[test]
#[feature("safe_dispatcher")]
fn caps_set_to_zero_or_below_the_balance_block_deposits_only() {
    let s = setup();
    let v = s.vault.contract_address;
    let tree = tree_a();
    let id = open(s.vault, @tree);
    try_deposit(s, id, s.token, VAULT_CAP).unwrap();

    // caps to zero
    set_caps(s, s.token, 0, 0);
    expect_err(try_deposit(s, id, s.token, 1), 'Vault: vault cap exceeded');
    // the balance above the cap is untouched and can leave in full or in part
    assert_eq!(s.vault.balance_of(id, s.token), VAULT_CAP);
    let sig = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 600_000, 0);
    s.vault.withdraw(id, s.token, BOB(), 600_000, EXPIRY, sig.span());
    assert_eq!(s.vault.balance_of(id, s.token), 400_000);

    // caps to half of the old cap: the vault holds 400,000 of 500,000
    set_caps(s, s.token, 500_000, 500_000);
    expect_err(try_deposit(s, id, s.token, 100_001), 'Vault: vault cap exceeded');
    try_deposit(s, id, s.token, 100_000).unwrap();
    expect_err(try_deposit(s, id, s.token, 1), 'Vault: vault cap exceeded');

    // a cap equal to the balance, then one below it
    set_caps(s, s.token, 500_000, 500_000);
    expect_err(try_deposit(s, id, s.token, 1), 'Vault: vault cap exceeded');
    set_caps(s, s.token, 499_999, 499_999);
    expect_err(try_deposit(s, id, s.token, 1), 'Vault: vault cap exceeded');
    let sig = sign_withdraw(@tree, 1, v, id, s.token, BOB(), 500_000, 1);
    s.vault.withdraw(id, s.token, BOB(), 500_000, EXPIRY, sig.span());
    assert_eq!(balance(s.token, BOB()), 1_100_000);
    assert_eq!(s.vault.balance_of(id, s.token), 0);
}

#[test]
#[feature("safe_dispatcher")]
fn global_cap_below_vault_cap_and_caps_on_unlisted_tokens() {
    let s = setup();
    let id = open(s.vault, @tree_a());
    // the global cap is the tighter one
    set_caps(s, s.token, 1000, 10);
    expect_err(try_deposit(s, id, s.token, 11), 'Vault: global cap exceeded');
    try_deposit(s, id, s.token, 10).unwrap();
    expect_err(try_deposit(s, id, s.token, 1), 'Vault: global cap exceeded');
    // the global cap is below what is already deposited
    set_caps(s, s.token, 1000, 5);
    expect_err(try_deposit(s, id, s.token, 1), 'Vault: global cap exceeded');
    // a vault cap of zero with a large global cap
    set_caps(s, s.token, 0, 1000);
    expect_err(try_deposit(s, id, s.token, 1), 'Vault: vault cap exceeded');
    // caps cannot be given to a token that is not on the list, so the owner
    // cannot add a token this way
    let unlisted = addr('unlisted token');
    start_cheat_caller_address(s.vault.contract_address, OWNER());
    expect_err(s.safe.set_caps(unlisted, 1000, 1000), 'Vault: token not allowed');
    expect_err(s.safe.set_caps(addr(0), 1000, 1000), 'Vault: token not allowed');
    stop_cheat_caller_address(s.vault.contract_address);
    assert!(!s.vault.get_token_info(unlisted).allowed);
    assert_eq!(s.vault.get_token_info(unlisted).vault_cap, 0);
    assert_eq!(s.vault.get_tokens().len(), 2);
    // a zero deposit is refused whatever the caps are
    set_caps(s, s.token, 1000, 1000);
    expect_err(try_deposit(s, id, s.token, 0), 'Vault: amount is zero');
}
